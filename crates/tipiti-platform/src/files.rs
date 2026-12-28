//! File writes that survive crashes and keep secrets private.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::Path,
};

fn replace(path: &Path, bytes: &[u8], private: bool) -> io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".tmp");
    let temporary = path.with_file_name(name);
    // A leftover could carry wider permissions than wanted.
    let _ = fs::remove_file(&temporary);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let result = options.open(&temporary).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    });
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Replaces a file atomically.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace(path, bytes, false).or_else(|error| {
        // A single file mounted into a container cannot be replaced by rename.
        if path.is_file() { File::create(path)?.write_all(bytes) } else { Err(error) }
    })
}

/// Replaces a file atomically; on Unix only the owner may read it. On Windows
/// it inherits the access list of [`create_private_directory`].
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace(path, bytes, true)
}

/// Whether files at a path take memory instead of space on a disk.
pub fn is_in_memory(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        const RAMFS_MAGIC: u32 = 0x8584_58f6;
        let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
        // SAFETY: the structure consists of integers, for which zero is valid.
        let mut found: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: the path ends with a zero byte, and the kernel writes one structure.
        let result = unsafe { libc::statfs(path.as_ptr(), &raw mut found) };
        // The type of the field depends on the C library and the processor.
        result == 0 && [libc::TMPFS_MAGIC as u32, RAMFS_MAGIC].contains(&(found.f_type as u32))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

/// Gives back the space of the first bytes of a file, which then read as zeros.
/// Does nothing where the system cannot do that.
pub fn release_start(file: &File, bytes: u64) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let Ok(length) = libc::off64_t::try_from(bytes) else { return };
        let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
        // SAFETY: the call has no preconditions, and a refusal changes nothing.
        unsafe { libc::fallocate64(file.as_raw_fd(), mode, 0, length) };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (file, bytes);
}

/// Creates a directory that only its owner may enter, or closes an existing one
/// to others. On Windows, administrators and the system keep their access.
pub fn create_private_directory(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(windows)]
    crate::access::make_private(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn a_ram_disk_is_recognized() {
        assert!(is_in_memory(Path::new("/dev/shm")), "/dev/shm is a RAM disk");
        assert!(!is_in_memory(Path::new("/proc")), "/proc is none");
        assert!(!is_in_memory(Path::new("/does/not/exist")));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_start_of_a_file_can_be_released() {
        use std::os::unix::fs::MetadataExt;
        let path = Path::new("/dev/shm").join(format!("tipiti-release-{}", std::process::id()));
        fs::write(&path, vec![7; 1 << 20]).unwrap();
        let file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        fs::remove_file(&path).unwrap();
        release_start(&file, 3 << 18);
        let left = file.metadata().unwrap();
        assert_eq!((left.len(), left.blocks() * 512), (1 << 20, 1 << 18), "size and space in memory");
    }

    #[test]
    fn replaces_content_and_leaves_nothing_behind() {
        let directory = std::env::temp_dir().join(format!("tipiti-files-{}", std::process::id()));
        create_private_directory(&directory).unwrap();
        let path = directory.join("secret.json");
        write_private(&path, b"one").unwrap();
        write_private(&path, b"two").unwrap();
        write_atomic(&path, b"three").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"three");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            write_private(&path, b"four").unwrap();
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn other_users_of_windows_cannot_read_private_files() {
        // The language of the system does not change these.
        const EVERYONE: &str = "*S-1-1-0";
        let icacls = |path: &Path, arguments: &[&str]| {
            let output = std::process::Command::new("icacls").arg(path).args(arguments).output().unwrap();
            assert!(output.status.success(), "icacls {path:?} {arguments:?}: {output:?}");
        };
        let directory = std::env::temp_dir().join(format!("tipiti-private-{}", std::process::id()));
        let (old, new) = (directory.join("proxy").join("old-key.pem"), directory.join("new-key.pem"));
        // An installation from before, below a directory that everybody can read.
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        icacls(&directory, &["/grant", &format!("{EVERYONE}:(OI)(CI)(RX)")]);
        fs::write(&old, "secret").unwrap();
        assert!(crate::access::sddl(&old).unwrap().contains(";;;WD)"), "everyone can read it at first");

        create_private_directory(&directory).unwrap();
        write_private(&new, b"secret").unwrap();
        for path in [&directory, &old, &new] {
            let list = crate::access::sddl(path).unwrap();
            let entries: Vec<_> = list.split('(').skip(1).collect();
            assert_eq!(entries.len(), 3, "{path:?}: {list} | expected: system, administrators and owner");
            for other in ["WD", "BU", "AU", "IU"] {
                assert!(!list.contains(&format!(";;;{other})")), "{path:?}: {list} | expected: no {other}");
            }
            assert!(path.is_dir() || fs::read(path).unwrap() == b"secret", "the owner can read {path:?}");
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[cfg(windows)]
    fn a_directory_behind_a_link_becomes_private() {
        let directory = std::env::temp_dir().join(format!("tipiti-link-{}", std::process::id()));
        let (target, link) = (directory.join("target"), directory.join("link"));
        fs::create_dir_all(&target).unwrap();
        let output =
            std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&target).output();
        let output = output.unwrap();
        assert!(output.status.success(), "mklink: {output:?}");
        create_private_directory(&link).unwrap();
        let list = crate::access::sddl(&target).unwrap();
        assert_eq!(list.matches('(').count(), 3, "{list} | expected: system, administrators and owner");
        fs::remove_dir_all(directory).unwrap();
    }

    /// An owner may always change the access list. A call that also sets the
    /// owner needs a right that directories at the root of a drive do not give.
    /// Administrators always have it, so only other accounts can see this fail.
    #[test]
    #[cfg(windows)]
    fn an_owner_without_the_right_to_set_the_owner_can_make_a_directory_private() {
        let directory = std::env::temp_dir().join(format!("tipiti-owner-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let icacls = std::process::Command::new("icacls")
            .arg(&directory)
            .args(["/inheritance:r", "/grant:r", "*S-1-1-0:(OI)(CI)(M)", "/deny", "*S-1-1-0:(WO)"])
            .output()
            .unwrap();
        assert!(icacls.status.success(), "icacls: {icacls:?}");
        create_private_directory(&directory).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }
}
