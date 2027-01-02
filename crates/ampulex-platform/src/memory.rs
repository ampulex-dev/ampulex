//! Memory figures for the panel. Zero means the system did not say.

/// Resident memory of a process; `None` is this process.
pub fn resident(pid: Option<u32>) -> u64 {
    imp::resident(pid).unwrap_or(0)
}

/// Memory that this process can still use without swapping. In a container or a
/// service with a limit, that is what the limit leaves.
pub fn available() -> u64 {
    imp::available().unwrap_or(0)
}

/// All memory of this machine.
pub fn total() -> u64 {
    imp::total().unwrap_or(0)
}

/// Buffers of at least this size always go back to the system when freed. Lists
/// need several megabytes. At 256 KiB, the tables behind the statistics page
/// would be mapped anew for every request, which doubles its cost.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const MAPPED_FROM: libc::c_int = 1 << 20;

/// Keeps glibc from holding on to freed memory. Call it before starting
/// threads. Other systems need nothing.
pub fn share_heaps() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: mallopt has no preconditions. A value that it refuses changes nothing.
    unsafe {
        // By default each thread gets a heap of its own.
        libc::mallopt(libc::M_ARENA_MAX, 2);
        // By default the first large buffer that is freed raises this limit to
        // its size, and later ones come from the heap and stay there.
        libc::mallopt(libc::M_MMAP_THRESHOLD, MAPPED_FROM);
    }
}

/// Whether freed memory stays with this process until [`trim`] is called.
pub const KEEPS_FREED: bool = cfg!(all(target_os = "linux", target_env = "gnu"));

/// Returns freed memory to the system after a large temporary allocation, or
/// after many small ones. Other threads cannot allocate for a part of the time.
pub fn trim() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim has no preconditions.
    unsafe {
        libc::malloc_trim(0);
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::{fs, path::Path};

    pub fn resident(pid: Option<u32>) -> Option<u64> {
        let process = pid.map_or("self".into(), |pid| pid.to_string());
        let text = fs::read_to_string(format!("/proc/{process}/statm")).ok()?;
        let pages: u64 = text.split(' ').nth(1)?.parse().ok()?;
        // SAFETY: sysconf has no preconditions.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        Some(pages * u64::try_from(page).ok()?)
    }

    fn of_machine(field: &str) -> Option<u64> {
        let text = fs::read_to_string("/proc/meminfo").ok()?;
        let line = text.lines().find_map(|l| l.strip_prefix(field))?;
        Some(line.split_whitespace().next()?.parse::<u64>().ok()? * 1024)
    }

    pub fn total() -> Option<u64> {
        of_machine("MemTotal:")
    }

    pub fn available() -> Option<u64> {
        let machine = of_machine("MemAvailable:")?;
        let groups = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        Some(left_by_limits(Path::new("/sys/fs/cgroup"), &groups).map_or(machine, |left| left.min(machine)))
    }

    /// Files with the limit, the use and the statistics of a control group, and
    /// the fields for pages of files. Those of version 1 without `total_` leave
    /// out the groups below.
    struct Files(&'static str, &'static str, [&'static str; 2]);
    const VERSION_1: Files = Files(
        "memory.limit_in_bytes",
        "memory.usage_in_bytes",
        ["total_active_file ", "total_inactive_file "],
    );
    const VERSION_2: Files = Files("memory.max", "memory.current", ["active_file ", "inactive_file "]);

    /// What the limits of the control groups in `groups`, which has the format
    /// of `/proc/self/cgroup`, and of those above them leave; `None` without a
    /// limit. Never 0, which would mean "unknown".
    pub(super) fn left_by_limits(root: &Path, groups: &str) -> Option<u64> {
        // Systems with both versions have the limits in version 1.
        let left = groups.lines().filter_map(|line| {
            let mut parts = line.splitn(3, ':').skip(1);
            let (controllers, group) = (parts.next()?, parts.next()?.trim_start_matches('/'));
            if controllers.is_empty() {
                left_in(root, group, &VERSION_2)
            } else if controllers.split(',').any(|controller| controller == "memory") {
                left_in(&root.join("memory"), group, &VERSION_1)
            } else {
                None
            }
        });
        left.min()
    }

    fn left_in(root: &Path, group: &str, Files(limit, used, file_pages): &Files) -> Option<u64> {
        let number = |path: &Path| fs::read_to_string(path).ok()?.trim().parse::<u64>().ok();
        let group = root.join(group);
        let groups = group.ancestors().take_while(|directory| directory.starts_with(root));
        let left = groups.filter_map(|directory| {
            // Without a limit it says "max", or a number beyond any memory.
            let limit = number(&directory.join(limit))?;
            let used = number(&directory.join(used))?;
            // Pages of files count as used, but the kernel drops them first.
            // Files on a RAM disk are not among them.
            let stat = fs::read_to_string(directory.join("memory.stat")).unwrap_or_default();
            let files = file_pages.iter().filter_map(|field| {
                stat.lines().find_map(|line| line.strip_prefix(field))?.parse::<u64>().ok()
            });
            Some(limit.saturating_sub(used.saturating_sub(files.sum())))
        });
        left.min().map(|left| left.max(1))
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        System::{
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
            Threading::{GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
        },
    };

    fn query(process: HANDLE) -> Option<u64> {
        let mut counters = PROCESS_MEMORY_COUNTERS::default();
        let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        // SAFETY: the handle is valid and `counters` has the size passed.
        let ok = unsafe { K32GetProcessMemoryInfo(process, &mut counters, size) };
        (ok != 0).then_some(counters.WorkingSetSize as u64)
    }

    pub fn resident(pid: Option<u32>) -> Option<u64> {
        let Some(pid) = pid else {
            // SAFETY: returns a pseudo handle that needs no closing.
            return query(unsafe { GetCurrentProcess() });
        };
        // SAFETY: a null result is checked, and the handle is closed once.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return None;
            }
            let resident = query(process);
            CloseHandle(process);
            resident
        }
    }

    fn of_machine() -> Option<MEMORYSTATUSEX> {
        let mut status =
            MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
        // SAFETY: `dwLength` holds the size of the structure, as required.
        let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
        (ok != 0).then_some(status)
    }

    pub fn total() -> Option<u64> {
        of_machine().map(|status| status.ullTotalPhys)
    }

    pub fn available() -> Option<u64> {
        of_machine().map(|status| status.ullAvailPhys)
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    pub fn resident(_: Option<u32>) -> Option<u64> {
        None
    }
    pub fn total() -> Option<u64> {
        None
    }
    pub fn available() -> Option<u64> {
        None
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    #[test]
    fn reports_this_process_and_machine() {
        let resident = super::resident(None);
        assert!(resident > 100 << 10, "{resident}");
        assert_eq!(super::resident(Some(u32::MAX - 1)), 0);
        assert!(super::available() > resident);
        assert!(super::total() > super::available());
    }

    #[test]
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn large_buffers_go_back_to_the_system() {
        const SIZE: usize = 24 << 20;
        super::share_heaps();
        // Without the fixed limit, freeing this one keeps the next on the heap.
        drop(std::hint::black_box(vec![1u8; SIZE]));
        let before = super::resident(None);
        let large = std::hint::black_box(vec![1u8; SIZE]);
        // A small allocation behind the buffer keeps the heap from shrinking.
        let small = std::hint::black_box(vec![1u8; 64]);
        drop(large);
        let kept = super::resident(None).saturating_sub(before);
        drop(small);
        assert!(kept < SIZE as u64 / 4, "memory kept after freeing {SIZE} bytes: {kept} | expected: little");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_tightest_limit_of_the_control_groups_decides() {
        use super::imp::left_by_limits;
        use std::fs;
        const MIB: u64 = 1 << 20;
        let root = std::env::temp_dir().join(format!("ampulex-groups-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let service = root.join("system.slice/ampulexd.service");
        fs::create_dir_all(&service).unwrap();
        let left = || left_by_limits(&root, "0::/system.slice/ampulexd.service\n");
        assert_eq!(left(), None, "no group says anything");

        fs::write(service.join("memory.max"), "max\n").unwrap();
        fs::write(service.join("memory.current"), format!("{}\n", 9 * MIB)).unwrap();
        assert_eq!(left(), None, "a group without a limit");

        fs::write(service.join("memory.max"), format!("{}\n", 16 * MIB)).unwrap();
        assert_eq!(left(), Some(7 * MIB));
        let stat = format!("file {}\nshmem {MIB}\ninactive_file {MIB}\nactive_file {}\n", 4 * MIB, 2 * MIB);
        fs::write(service.join("memory.stat"), stat).unwrap();
        assert_eq!(left(), Some(10 * MIB), "pages of files can go, those on a RAM disk cannot");

        // A container sees its own group as the root.
        fs::write(root.join("memory.max"), format!("{}\n", 8 * MIB)).unwrap();
        fs::write(root.join("memory.current"), format!("{}\n", 5 * MIB)).unwrap();
        assert_eq!(left_by_limits(&root, "0::/\n"), Some(3 * MIB));
        assert_eq!(left(), Some(3 * MIB), "a tighter limit above the group");

        fs::write(root.join("memory.current"), format!("{}\n", 9 * MIB)).unwrap();
        assert_eq!(left(), Some(1), "0 would mean that the system did not say");

        // Version 1: a container sees the path of the host, but its own files.
        let memory = root.join("memory");
        fs::create_dir_all(&memory).unwrap();
        fs::write(memory.join("memory.limit_in_bytes"), format!("{}\n", 128 * MIB)).unwrap();
        fs::write(memory.join("memory.usage_in_bytes"), format!("{}\n", 40 * MIB)).unwrap();
        let stat = format!("active_file 0\ntotal_active_file {MIB}\ntotal_inactive_file {MIB}\n");
        fs::write(memory.join("memory.stat"), stat).unwrap();
        let groups = "5:cpu,cpuacct:/docker/ab\n4:memory:/docker/ab\n";
        assert_eq!(left_by_limits(&root, groups), Some(90 * MIB));
        fs::remove_dir_all(&root).unwrap();
    }
}
