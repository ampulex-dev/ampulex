//! The log on disk.

use super::{
    Age,
    block::{Block, Entry, MAX_BLOCK, OpenBlock, Wanted},
    pieces,
};
use ampulex_platform::lock;
use ampulex_protocol::api::QueryEntry;
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tokio::sync::Notify;

/// The disk log is split so that dropping old entries is deleting a file.
const SEGMENTS: u64 = 8;
/// When this much waits for the disk, it is written at once.
pub(super) const WRITE_BUFFER: usize = 128 << 10;
/// Entries that wait for a slow disk take no more memory than this, about.
const MAX_PENDING: u64 = 1 << 20;

/// Entries in numbered files named after their first id. New entries wait in
/// memory until [`Self::flush`]. Only that, a clear, an expiry and a search
/// wait for the disk.
pub(super) struct DiskLog {
    /// Every DNS answer needs it while the disk log is on.
    pending: Mutex<Pending>,
    /// Locked while the disk works. Whoever needs other locks too takes this one
    /// first. That also keeps the entries in order.
    files: Mutex<Files>,
    /// Why the last write failed. Its own lock, so that asking never waits for
    /// the disk.
    problem: Mutex<Option<String>>,
    /// Entries or a new limit wait for a flush.
    pub(super) is_waiting: Notify,
    /// They should not wait for more.
    pub(super) is_urgent: Notify,
}

/// What waits for a flush.
#[derive(Default)]
struct Pending {
    limit: u64,
    age: Age,
    /// Full blocks, as files have them.
    pieces: Vec<u8>,
    open: Option<OpenBlock>,
    first_id: u64,
    /// Size of the pieces that a flush is writing.
    writing: usize,
    /// Size of all files after the last flush.
    written: u64,
    /// Entries that found no room since the last flush.
    lost: u64,
}

struct Files {
    directory: PathBuf,
    /// The last one that was not 0.
    limit: u64,
    age: Age,
    /// Oldest first.
    segments: VecDeque<Segment>,
    /// The newest one, open for more.
    current: Option<File>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Segment {
    first_id: u64,
    size: u64,
}

impl Segment {
    /// The last whole entry, because a power loss can damage the end. A file
    /// without any has the id of its name.
    fn last_id(&self, directory: &Path) -> io::Result<u64> {
        let mut file = File::open(self.path(directory))?;
        Ok(pieces::last_id(&mut file)?.unwrap_or(self.first_id))
    }

    fn path(&self, directory: &Path) -> PathBuf {
        directory.join(format!("queries-{:016}.blocks", self.first_id))
    }

    fn of_file(file: &fs::DirEntry) -> Option<Self> {
        let name = file.file_name().into_string().ok()?;
        let first_id = name.strip_prefix("queries-")?.strip_suffix(".blocks")?;
        Some(Self { first_id: first_id.parse().ok()?, size: file.metadata().ok()?.len() })
    }
}

impl DiskLog {
    pub(super) fn open(directory: PathBuf, limit: u64, age: Age) -> Self {
        let log = Self {
            pending: Mutex::new(Pending { limit, age, ..Pending::default() }),
            files: Mutex::new(Files::open(directory)),
            problem: Mutex::default(),
            is_waiting: Notify::new(),
            is_urgent: Notify::new(),
        };
        log.flush();
        log
    }

    pub(super) fn problem(&self) -> Option<String> {
        lock(&self.problem).clone()
    }

    /// Prints when writing starts to fail, fails for another reason, or works again.
    fn note(&self, written: Option<String>) {
        let mut last = lock(&self.problem);
        if *last == written {
            return;
        }
        match &written {
            Some(problem) => eprintln!("ampulexd: {problem}"),
            None => eprintln!("ampulexd: the query log is written to disk again"),
        }
        *last = written;
    }

    pub(super) fn set_limit(&self, limit: u64) {
        let old = std::mem::replace(&mut lock(&self.pending).limit, limit);
        if old != limit {
            self.is_waiting.notify_one();
            self.is_urgent.notify_one();
        }
    }

    pub(super) fn set_age(&self, age: Age) {
        lock(&self.pending).age = age;
    }

    /// Deletes the files that have only entries from before `cutoff`.
    pub(super) fn expire(&self, cutoff: u64) {
        let mut files = lock(&self.files);
        files.expire(cutoff);
        lock(&self.pending).written = files.used();
    }

    pub(super) fn used(&self) -> u64 {
        let pending = lock(&self.pending);
        pending.written + (pending.writing + pending.exact_size()) as u64
    }

    /// The first ids of the files that would expire.
    #[cfg(test)]
    pub(super) fn expired(&self, cutoff: u64) -> Vec<u64> {
        lock(&self.files).expired(cutoff).iter().map(|segment| segment.first_id).collect()
    }

    /// About how many bytes wait for a flush.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        lock(&self.pending).size()
    }

    pub(super) fn last_id(&self) -> u64 {
        lock(&self.files).last_id()
    }

    /// The files that begin before an id, newest first. Reading them holds no lock.
    fn files_before(&self, before: u64) -> impl Iterator<Item = PathBuf> {
        let files = lock(&self.files);
        let (directory, segments) = (files.directory.clone(), files.segments.clone());
        let older = segments.into_iter().rev().filter(move |segment| segment.first_id < before);
        older.map(move |segment| segment.path(&directory))
    }

    /// Adds matching entries older than `before`, newest first, until there are
    /// as many as the filter wants.
    pub(super) fn search(&self, wanted: &Wanted<'_>, before: u64, entries: &mut Vec<QueryEntry>) {
        self.flush();
        // What was read of a file before an error still counts.
        for mut file in self.files_before(before).filter_map(|path| File::open(path).ok()) {
            if wanted.is_done(entries.len()) {
                break;
            }
            let _ = pieces::read(&mut file, wanted, before, entries);
        }
    }

    /// Calls `visit` with the blocks of the files that begin before the id
    /// `before`, newest first, until it returns `false`. Stops at a file that
    /// cannot be read, so that none is left out in between.
    pub(super) fn blocks_backwards(&self, before: u64, mut visit: impl FnMut(Block) -> bool) {
        let mut goes_on = true;
        for path in self.files_before(before) {
            let read = File::open(path).and_then(|mut file| {
                pieces::blocks_backwards(&mut file, before, |block| {
                    goes_on = visit(block);
                    goes_on
                })
            });
            if read.is_err() || !goes_on {
                break;
            }
        }
    }

    pub(super) fn write(&self, id: u64, entry: &Entry<'_>) {
        let mut pending = lock(&self.pending);
        let before = pending.size();
        pending.add(id, entry);
        let after = pending.size();
        drop(pending);
        if before == 0 && after > 0 {
            self.is_waiting.notify_one();
        }
        if before < WRITE_BUFFER && after >= WRITE_BUFFER {
            self.is_urgent.notify_one();
        }
    }

    pub(super) fn flush(&self) {
        self.flush_with(|| {});
    }

    /// `pause` runs when the pieces are about to be written, as if the disk were slow.
    fn flush_with(&self, pause: impl FnOnce()) {
        let mut files = lock(&self.files);
        let (pieces, first_id, limit, age, lost) = {
            let mut pending = lock(&self.pending);
            pending.close();
            let pieces = std::mem::take(&mut pending.pieces);
            pending.writing = pieces.len();
            (pieces, pending.first_id, pending.limit, pending.age, std::mem::take(&mut pending.lost))
        };
        pause();
        match files.append(&pieces, first_id, limit, age) {
            Some(Err(error)) => {
                let directory = files.directory.display();
                self.note(Some(format!("the query log cannot be written to {directory}: {error}")));
            }
            // With the disk log off, nothing is left to fail.
            Some(Ok(())) => self.note(None),
            None if limit == 0 => self.note(None),
            None => {}
        }
        {
            let mut pending = lock(&self.pending);
            pending.writing = 0;
            pending.written = files.used();
        }
        if lost > 0 {
            eprintln!("ampulexd: the disk is too slow for the query log: {lost} entries were not written");
        }
    }

    /// Waits for a flush under way, so that its entries leave too. `clear_memory`
    /// returns the lock of the log in memory, so that no entry can come between.
    pub(super) fn clear_with<T>(&self, clear_memory: impl FnOnce() -> T) -> io::Result<()> {
        let mut files = lock(&self.files);
        let memory = clear_memory();
        lock(&self.pending).clear();
        drop(memory);
        let result = files.clear();
        lock(&self.pending).written = files.used();
        result
    }
}

impl Pending {
    /// About the bytes that wait, without counting shapes of the open block.
    fn size(&self) -> usize {
        self.pieces.len() + self.open.as_ref().map_or(0, |open| open.block().len())
    }

    fn add(&mut self, id: u64, entry: &Entry<'_>) {
        if self.limit == 0 {
            return;
        }
        let (size, more) = (self.size(), entry.max_size());
        if size == 0 {
            self.first_id = id;
        } else if (size + more) as u64 > MAX_PENDING.min(self.limit / 4) {
            // A slow disk loses log entries, never DNS service. All pieces go to
            // one file, which must stay a small part of the log.
            self.lost += 1;
            return;
        }
        if !self.open.as_ref().is_some_and(|open| open.has_room(entry)) {
            self.close();
        }
        self.open.get_or_insert_with(|| OpenBlock::new(more.max(MAX_BLOCK))).push(id, entry);
    }

    /// Makes a piece of the open block.
    fn close(&mut self) {
        if let Some(open) = self.open.take() {
            pieces::put_piece(&mut self.pieces, open.block());
        }
    }

    /// Exactly what a flush would write now.
    fn exact_size(&self) -> usize {
        let mut last = Vec::new();
        if let Some(open) = &self.open {
            pieces::put_piece(&mut last, open.block());
        }
        self.pieces.len() + last.len()
    }

    fn clear(&mut self) {
        self.pieces = Vec::new();
        self.open = None;
    }
}

impl Files {
    fn open(directory: PathBuf) -> Self {
        let files = fs::read_dir(&directory).into_iter().flatten().flatten();
        let mut segments: Vec<_> = files.filter_map(|file| Segment::of_file(&file)).collect();
        segments.sort_unstable();
        Self { directory, limit: 0, age: Age::default(), segments: segments.into(), current: None }
    }

    fn used(&self) -> u64 {
        self.segments.iter().map(|segment| segment.size).sum()
    }

    /// Ids must keep growing across restarts, even if the clock went back.
    fn last_id(&self) -> u64 {
        self.segments.back().map_or(0, |segment| segment.last_id(&self.directory).unwrap_or(segment.first_id))
    }

    /// The files that have only entries from before `cutoff`. One that cannot be
    /// read now, for example because too many files are open, may have newer ones.
    fn expired(&self, cutoff: u64) -> Vec<Segment> {
        let is_expired = |segment: &&Segment| {
            segment.first_id < cutoff
                && match segment.last_id(&self.directory) {
                    Ok(last) => last < cutoff,
                    Err(error) => error.kind() == io::ErrorKind::NotFound,
                }
        };
        self.segments.iter().filter(is_expired).copied().collect()
    }

    fn expire(&mut self, cutoff: u64) {
        let expired = self.expired(cutoff);
        if expired.last() == self.segments.back() {
            self.current = None;
        }
        for segment in expired {
            match fs::remove_file(segment.path(&self.directory)) {
                // It gets another try later.
                Err(error) if error.kind() != io::ErrorKind::NotFound => {}
                _ => self.segments.retain(|other| *other != segment),
            }
        }
    }

    /// Writes whole pieces and applies the limit. A limit of 0 means that the log
    /// was turned off after these pieces came. `None` if there was nothing to write.
    fn append(&mut self, pieces: &[u8], first_id: u64, limit: u64, age: Age) -> Option<io::Result<()>> {
        if limit > 0 {
            self.limit = limit;
        }
        self.age = age;
        let written = (!pieces.is_empty())
            .then(|| self.write_with(pieces, first_id, |file, pieces| file.write_all(pieces)));
        self.enforce_limit();
        if limit == 0 {
            self.current = None;
        }
        written
    }

    fn write_with(
        &mut self,
        pieces: &[u8],
        first_id: u64,
        write_all: impl FnOnce(&mut File, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let most = self.limit / SEGMENTS;
        let has_room =
            |segment: &Segment| segment.size < most && !self.age.is_split_due(segment.first_id, first_id);
        if !self.segments.back().is_some_and(has_room) {
            self.current = None;
            self.segments.push_back(Segment { first_id, size: 0 });
        }
        let Some(segment) = self.segments.back_mut() else { return Ok(()) };
        let file = match &mut self.current {
            Some(file) => file,
            None => {
                ampulex_platform::files::create_private_directory(&self.directory)?;
                let path = segment.path(&self.directory);
                self.current.insert(OpenOptions::new().create(true).append(true).open(path)?)
            }
        };
        // A full disk loses log entries, never DNS service.
        let written = write_all(file, pieces);
        segment.size = match written {
            Ok(()) => segment.size + pieces.len() as u64,
            // A part may be in the file. Readers skip it.
            Err(_) => file.metadata().map_or(segment.size, |file| file.len()),
        };
        written
    }

    fn enforce_limit(&mut self) {
        // With the disk log off, existing files stay until they expire or the
        // user clears the log.
        let mut at = 0;
        while self.limit > 0 && self.used() > self.limit && at < self.segments.len() {
            // Another program can hold a file. It still counts and gets another
            // try with the next write, and the ones after it make room.
            if self.remove(at).is_err() {
                at += 1;
            }
        }
    }

    /// Deletes a file and forgets it, unless it is still there.
    fn remove(&mut self, at: usize) -> io::Result<()> {
        if at + 1 == self.segments.len() {
            self.current = None;
        }
        match fs::remove_file(self.segments[at].path(&self.directory)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => self.segments.remove(at),
        };
        Ok(())
    }

    fn clear(&mut self) -> io::Result<()> {
        self.current = None;
        let mut result = Ok(());
        // From the end, so that the places of the others stay.
        for at in (0..self.segments.len()).rev() {
            result = self.remove(at).and(result);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{tests::*, unix_micros},
        *,
    };
    use crate::journal::Journal;
    use ampulex_api::QueryFilter;
    use ampulex_protocol::{ByteSize, api::Outcome};
    use std::time::Duration;

    fn write(log: &DiskLog, id: u64, domain: &str) {
        log.write(id, &Sample { domain: domain.into(), ..Sample::default() }.entry());
    }

    #[test]
    fn nothing_waits_for_a_write_and_the_order_stays() {
        let test = TestJournal::new("during-write", |c| c.limits.log_disk = ByteSize::mib(1));
        test.add("1.example", Outcome::Cached);
        let mut used = test.journal.disk_used();
        assert!(used > 0, "bytes of an entry that waits");
        test.journal.disk.flush_with(|| {
            // These would hang if they needed the lock of the files.
            assert_eq!(test.journal.disk_used(), used, "bytes while they are written");
            test.add("2.example", Outcome::Cached);
            test.add("3.example", Outcome::Cached);
            used = test.journal.disk_used();
            test.journal.configure(&test.config);
        });
        assert_eq!(test.on_disk(), ["1.example"]);
        assert_eq!(test.journal.disk_used(), used, "bytes on disk and of the entries that wait");
        test.journal.flush();
        assert_eq!(test.on_disk(), ["1.example", "2.example", "3.example"]);
        assert_eq!(test.journal.disk_used(), used, "bytes on disk");
    }

    /// Runs `other` in a second thread while a flush is stuck, and lets the flush
    /// end only after `other` had time to overtake it.
    fn during_a_slow_write(test: &TestJournal, other: impl FnOnce() + Send) {
        std::thread::scope(|scope| {
            test.journal.disk.flush_with(|| {
                let (sender, started) = std::sync::mpsc::channel();
                scope.spawn(move || {
                    sender.send(()).unwrap();
                    other();
                });
                started.recv().unwrap();
                std::thread::sleep(Duration::from_millis(50));
            });
        });
    }

    #[test]
    fn a_flush_at_shutdown_waits_for_the_one_under_way() {
        let test = TestJournal::new("shutdown", |c| c.limits.log_disk = ByteSize::mib(1));
        test.add("1.example", Outcome::Cached);
        during_a_slow_write(&test, || {
            test.add("2.example", Outcome::Cached);
            test.journal.flush();
            assert_eq!(test.on_disk(), ["1.example", "2.example"], "on disk when the last flush returns");
        });
    }

    #[test]
    fn clearing_the_log_also_deletes_what_is_being_written() {
        let test = TestJournal::new("clear-write", |c| c.limits.log_disk = ByteSize::mib(1));
        test.add("1.example", Outcome::Cached);
        during_a_slow_write(&test, || {
            test.add("2.example", Outcome::Cached);
            test.journal.clear().unwrap();
        });
        assert_eq!(test.all(QueryFilter::default()), [""; 0], "entries after clearing");
        assert_eq!(fs::read_dir(&test.directory).unwrap().count(), 0, "files after clearing");
        assert_eq!(test.journal.disk_used(), 0, "bytes used after clearing");
        test.add("3.example", Outcome::Cached);
        test.journal.flush();
        assert_eq!(test.on_disk(), ["3.example"]);
    }

    #[test]
    fn entries_that_wait_for_a_slow_disk_have_a_limit() {
        let limit = 1 << 20;
        for (log_disk, most) in [(limit, limit as usize / 4), (64 * limit, MAX_PENDING as usize)] {
            let test = TestJournal::new(&format!("pending-{log_disk}"), |c| {
                c.limits.log_disk = ByteSize(log_disk);
            });
            let long = "x".repeat(10_000);
            let disk = &test.journal.disk;
            let expected = most / 10_100;
            write(disk, 1, "first.example");
            disk.flush_with(|| {
                for n in 0..expected as u64 + 20 {
                    write(disk, 2 + n, &format!("{n:03}.{long}"));
                    let waiting = lock(&disk.pending).exact_size();
                    assert!(waiting <= most, "{waiting} bytes wait | expected: at most {most}");
                }
            });
            let lost = lock(&disk.pending).lost as usize;
            assert!((18..=22).contains(&lost), "{lost} entries without room | expected: about 20");
            disk.flush();
            assert_eq!(lock(&disk.pending).lost, 0, "lost entries after they were reported");
            write(disk, 1_000, "last.example");
            disk.flush();
            let found = test.on_disk();
            assert_eq!(found.len(), expected + 20 - lost + 2, "entries on disk, all but the lost ones");
            assert_eq!((&*found[0], found.last().unwrap().as_str()), ("first.example", "last.example"));
            // Larger than the limit, but alone.
            write(disk, 1_001, &"x".repeat(most));
            disk.flush();
            assert_eq!(test.on_disk().last().map(String::len), Some(most), "bytes of the longest name");
            assert!(test.journal.disk_used() <= log_disk);
        }
    }

    #[test]
    fn a_new_disk_limit_applies_at_the_next_flush() {
        let mut test = TestJournal::new("new-limit", |c| c.limits.log_disk = ByteSize::mib(4));
        let set = |test: &mut TestJournal, limit| {
            test.config.limits.log_disk = limit;
            test.journal.configure(&test.config);
            test.journal.flush();
        };
        for n in 0..70_000 {
            test.add(&format!("host{n}.example"), Outcome::Cached);
        }
        set(&mut test, ByteSize::mib(1));
        let used = test.journal.disk_used();
        assert!((1 << 19..=1 << 20).contains(&used), "{used} bytes used | expected: up to 1 MiB");
        test.add("last.example", Outcome::Cached);
        set(&mut test, ByteSize(0));
        let kept = test.on_disk();
        assert_eq!(kept.last().unwrap(), "last.example", "the newest entry from before the log was off");
        test.add("off.example", Outcome::Cached);
        test.journal.flush();
        assert_eq!(test.on_disk(), kept, "files with the log off");
        assert!(lock(&test.journal.disk.files).current.is_none(), "an open file with the log off");
    }

    #[test]
    fn a_file_that_cannot_be_deleted_still_counts() {
        let test = TestJournal::new("held", |c| c.limits.log_disk = ByteSize::mib(1));
        let fill = |from: u64| {
            for n in from..from + 30_000 {
                test.add(&format!("host{n}.example"), Outcome::Cached);
            }
            test.journal.flush();
        };
        fill(0);
        let oldest = || *lock(&test.journal.disk.files).segments.front().unwrap();
        // Like a file that another program holds, a directory cannot be deleted as a file.
        let hold = |segment: Segment| {
            fs::remove_file(segment.path(&test.directory)).unwrap();
            fs::create_dir(segment.path(&test.directory)).unwrap();
        };
        let held = oldest();
        hold(held);
        fill(30_000);
        assert!(oldest() == held, "the log forgot a file that is still there");
        let used = test.journal.disk_used();
        assert!(used <= 1 << 20, "{used} bytes used while a file is held | expected: up to 1 MiB");

        fs::remove_dir(held.path(&test.directory)).unwrap();
        fill(60_000);
        assert!(oldest() != held, "a file that is gone still counts");

        hold(oldest());
        assert!(test.journal.clear().is_err(), "clearing left a file and said nothing");
        assert_eq!(lock(&test.journal.disk.files).segments.len(), 1, "files left after clearing");
    }

    #[tokio::test(start_paused = true)]
    async fn the_writer_rests_until_there_is_something_to_write() {
        let delay = Duration::from_secs(5);
        let mut test = TestJournal::new("writer", |c| c.limits.log_disk = ByteSize::mib(1));
        let writer = tokio::spawn(test.journal.clone().write_disk_log(delay));
        // Returns the time until the disk has everything.
        async fn time_to_write(test: &TestJournal) -> Duration {
            let start = tokio::time::Instant::now();
            loop {
                let pending = test.journal.disk.waiting();
                if pending == 0 && lock(&test.journal.disk.files).limit == test.config.limits.log_disk.0 {
                    return start.elapsed();
                }
                assert!(
                    start.elapsed() < Duration::from_secs(60),
                    "{pending} bytes still wait after a minute"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        for _ in 0..2 {
            tokio::time::sleep(3 * delay).await;
            assert!(!test.directory.exists(), "the writer must not touch the disk without entries");
        }
        for name in ["1.example", "2.example"] {
            test.add(name, Outcome::Cached);
            let time = time_to_write(&test).await;
            assert!(
                (delay..delay * 2).contains(&time),
                "{name} on disk after {time:?} | expected: {delay:?}"
            );
        }
        assert_eq!(test.on_disk(), ["1.example", "2.example"]);

        while test.journal.disk.waiting() < WRITE_BUFFER {
            let id = unix_micros();
            write(&test.journal.disk, id, &format!("{id}{}", "x".repeat(1_000)));
        }
        let time = time_to_write(&test).await;
        assert!(time < delay / 2, "a full buffer on disk after {time:?} | expected: at once");

        test.config.limits.log_disk = ByteSize::mib(2);
        test.journal.configure(&test.config);
        let time = time_to_write(&test).await;
        assert!(time < delay / 2, "a new limit applied after {time:?} | expected: at once");
        writer.abort();
    }

    #[test]
    fn a_file_with_another_extension_is_left_alone() {
        let mut test = TestJournal::new("leftover", |c| c.limits.log_disk = ByteSize::mib(1));
        fs::create_dir_all(&test.directory).unwrap();
        // Something that the user put next to the log.
        let leftover = test.directory.join("queries-9999999999999999.jsonl");
        fs::write(&leftover, "{\"id\":9999999999999999}\n").unwrap();

        test.journal = Journal::new(test.directory.clone(), &test.config);
        assert_eq!((test.journal.disk_used(), test.journal.disk.last_id()), (0, 0), "bytes and last id");
        test.add("new.example", Outcome::Cached);
        test.journal.flush();
        assert_eq!(test.on_disk(), ["new.example"]);
        test.journal.clear().unwrap();
        assert!(leftover.exists(), "a file that is not part of the log was deleted");
    }

    /// A disk with room for so many bytes more.
    struct NearlyFullDisk {
        room: usize,
    }

    impl NearlyFullDisk {
        fn write_all(&self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
            file.write_all(&bytes[..self.room.min(bytes.len())])?;
            if bytes.len() > self.room { Err(io::ErrorKind::StorageFull.into()) } else { Ok(()) }
        }
    }

    #[test]
    fn a_write_that_fails_partway_loses_only_its_own_entries() {
        let both: Vec<u8> = [(2, "second.example"), (3, "third.example")]
            .into_iter()
            .flat_map(|(id, domain)| {
                let mut open = OpenBlock::new(MAX_BLOCK);
                open.push(id, &Sample { domain: domain.into(), ..Sample::default() }.entry());
                let mut piece = Vec::new();
                pieces::put_piece(&mut piece, open.block());
                piece
            })
            .collect();
        // The first name is one byte longer.
        let one = both.len() / 2 + 1;
        for (room, expected) in [
            (0, vec!["first.example", "last.example"]),
            (one / 2, vec!["first.example", "last.example"]),
            (one, vec!["first.example", "second.example", "last.example"]),
            (one + 5, vec!["first.example", "second.example", "last.example"]),
            (both.len(), vec!["first.example", "second.example", "third.example", "last.example"]),
        ] {
            let test = TestJournal::new("partial-write", |c| c.limits.log_disk = ByteSize::mib(1));
            let log = &test.journal.disk;
            write(log, 1, "first.example");
            log.flush();
            let disk = NearlyFullDisk { room };
            let written = lock(&log.files).write_with(&both, 2, |file, bytes| disk.write_all(file, bytes));
            assert_eq!(written.is_err(), room < both.len(), "room for {room} bytes: {written:?}");
            let path = lock(&log.files).segments[0].path(&test.directory);
            let size = || fs::metadata(&path).unwrap().len();
            assert_eq!(
                lock(&log.files).used(),
                size(),
                "bytes counted after {room} of {} were written",
                both.len()
            );

            write(log, 4, "last.example");
            log.flush();
            assert_eq!(log.used(), size(), "bytes counted after the next write, room {room}");
            assert_eq!(test.on_disk(), expected, "entries after {room} of {} bytes were written", both.len());
        }
    }

    #[test]
    fn a_write_that_fails_is_reported_until_one_works() {
        let mut test = TestJournal::new("blocked", |c| c.limits.log_disk = ByteSize::mib(1));
        // A file in place of the directory, so that no file can be made in it.
        fs::write(&test.directory, "in the way").unwrap();
        assert_eq!(test.journal.disk_problem(), None);
        test.add("1.example", Outcome::Cached);
        test.journal.flush();
        let problem = test.journal.disk_problem().expect("a problem after a failed write");
        let expected = format!("the query log cannot be written to {}: ", test.directory.display());
        assert!(problem.starts_with(&expected), "{problem} | expected to start with: {expected}");
        // A flush without entries tells nothing about the disk.
        test.journal.flush();
        assert_eq!(test.journal.disk_problem(), Some(problem));
        fs::remove_file(&test.directory).unwrap();
        test.add("2.example", Outcome::Cached);
        test.journal.flush();
        assert_eq!(test.journal.disk_problem(), None, "after a write that worked");

        fs::remove_dir_all(&test.directory).unwrap();
        fs::write(&test.directory, "in the way").unwrap();
        lock(&test.journal.disk.files).current = None;
        test.add("3.example", Outcome::Cached);
        test.journal.flush();
        assert!(test.journal.disk_problem().is_some(), "no problem after another failed write");
        test.config.limits.log_disk = ByteSize(0);
        test.journal.configure(&test.config);
        test.journal.flush();
        assert_eq!(test.journal.disk_problem(), None, "with the disk log off");
        fs::remove_file(&test.directory).unwrap();
    }

    #[test]
    fn new_ids_start_after_the_last_whole_one() {
        let test = TestJournal::new("last-id", |c| c.limits.log_disk = ByteSize::mib(1));
        // Ids far in the future, as if the clock had gone back since.
        let last = 1 << 60;
        write(&test.journal.disk, last - 1, "a.example");
        test.journal.flush();
        write(&test.journal.disk, last, "b.example");
        test.journal.flush();
        let newest = lock(&test.journal.disk.files).segments[0];
        let whole = fs::read(newest.path(&test.directory)).unwrap();
        fs::remove_file(newest.path(&test.directory)).unwrap();
        let path = Segment { first_id: 5, size: 0 }.path(&test.directory);
        for damage in [Vec::new(), b"not a piece".to_vec(), vec![0; 200_000], whole[..20].to_vec()] {
            fs::write(&path, [whole.clone(), damage.clone()].concat()).unwrap();
            let reopened = DiskLog::open(test.directory.clone(), 1 << 20, Age::default());
            assert_eq!(reopened.last_id(), last, "after {} bytes of damage", damage.len());
        }
        for content in ["", "no entry here"] {
            fs::write(&path, content).unwrap();
            let reopened = DiskLog::open(test.directory.clone(), 1 << 20, Age::default());
            assert_eq!(reopened.last_id(), 5, "a file with {content:?} has only the id in its name");
        }
    }
}
