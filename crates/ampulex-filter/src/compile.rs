use crate::{
    parse::{PARSER_REVISION, Rule, Scope, is_domain_rule, parse_line},
    pattern::{MAX_PATTERNS, RECORD, Record, canonical, is_intact, key, max_size},
    regex::{MAX_REGEXES, MAX_SIZE, size},
    set::{
        CHECKSUM_AT, DomainSet, FormatError, HEADER_LEN, KEY_BITS, Keys, LAST_KEY, MAGIC, PRECEDENCE,
        SECTIONS, VERSION, bucket, combo_size, directory_size, name_hash, rest_size, scope_key,
    },
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    fmt, fs,
    io::{self, BufRead, Seek, SeekFrom, Write},
    iter::Peekable,
    path::Path,
};
use xxhash_rust::xxh3::Xxh3;

/// Longer lines are never domain rules.
const MAX_LINE: usize = 4096;
/// A list may cancel this many rules. Others count as skipped, so that they
/// cannot take memory that nobody planned for. Real lists cancel a few.
const MAX_CANCELLED: usize = 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListCount {
    pub domains: u64,
    /// Rules that domain filtering cannot express.
    pub skipped: u64,
    /// Whether this is a list at all, and not a web page or other text. Lists
    /// of only cosmetic or URL rules have no domains but are fine.
    pub is_list: bool,
    /// Bytes that its regular expressions take in a set, see `regex.rs`.
    pub regex_bytes: u64,
}

#[derive(Debug)]
pub enum CompileError {
    /// The set would exceed the configured limit; nothing was written.
    TooLarge {
        needed: u64,
        limit: u64,
    },
    Io(io::Error),
    Format(FormatError),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { needed, limit } => {
                write!(f, "compiled lists need {needed} bytes | expected: at most {limit} (limits.lists)")
            }
            Self::Io(error) => write!(f, "cannot write compiled lists: {error}"),
            Self::Format(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for CompileError {}
impl From<io::Error> for CompileError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Collects rules from any number of lists and writes one [`DomainSet`].
pub struct Compiler {
    seed: u64,
    limit: u64,
    lists: Vec<String>,
    /// For each section, the keys of every list that has any.
    runs: [Vec<Run>; SECTIONS],
    /// List, section and key of rules to remove once their list is complete,
    /// because they may come after the line that cancels them.
    cancelled: Vec<(u8, usize, u64)>,
    patterns: Patterns,
    cancelled_patterns: Vec<(u8, PatternKey)>,
    kept: Option<Kept>,
}

/// Rules for parts of names, and their lists as bits.
type Patterns = BTreeMap<PatternKey, u64>;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct PatternKey {
    /// The characters by which a lookup finds the pattern. Records have to be
    /// in their order.
    key: u32,
    section: usize,
    text: Box<[u8]>,
}

fn size_of_patterns(patterns: &Patterns) -> u64 {
    patterns.keys().map(|pattern| (RECORD + pattern.text.len()) as u64).sum()
}

/// Rules of an earlier set.
struct Kept {
    set: DomainSet,
    /// For each combo of that set, its lists in the new one.
    masks: Vec<u64>,
}

/// Keys of one list in one section. Storing the list with each key would
/// double the memory.
struct Run {
    list: u8,
    /// Once settled, from the largest to the smallest.
    keys: Vec<u64>,
}

impl Run {
    /// Sorts the keys and frees the memory of duplicates. The first ones to be
    /// written come last, where a vector can give back memory.
    fn settle(&mut self) {
        self.keys.sort_unstable_by(|a, b| b.cmp(a));
        self.keys.dedup();
        self.keys.shrink_to_fit();
    }
}

impl Compiler {
    /// `lists` are the ids behind each bit; at most 64.
    pub fn new(seed: u64, lists: Vec<String>) -> Self {
        assert!(lists.len() <= 64, "invalid list count: {} | expected: at most 64", lists.len());
        Self {
            seed,
            limit: u64::MAX,
            lists,
            runs: Default::default(),
            cancelled: Vec::new(),
            patterns: Patterns::new(),
            cancelled_patterns: Vec::new(),
            kept: None,
        }
    }

    pub fn limit(mut self, bytes: u64) -> Self {
        self.limit = bytes;
        self
    }

    /// Takes the rules of unchanged lists from an earlier set, which costs
    /// neither the reading of those lists nor memory for their keys. `places`
    /// has the new index of each list of that set, or `None` to leave it out.
    /// The new set hashes with the seed of the earlier one, so this has to come
    /// before the first rule.
    ///
    /// Returns `false` if the set cannot be kept, see [`DomainSet::can_be_kept`].
    pub fn keep(&mut self, set: DomainSet, places: &[Option<u8>]) -> bool {
        assert!(self.runs.iter().all(Vec::is_empty), "rules were added before those of the earlier set");
        if !set.can_be_kept() {
            return false;
        }
        let moved = |mask: u64| {
            let old_bits = places.iter().enumerate().filter(|(old, _)| mask >> old & 1 == 1);
            old_bits.filter_map(|(_, new)| *new).fold(0, |lists, new| lists | 1 << new)
        };
        self.seed = set.seed();
        for record in set.patterns() {
            let lists = moved(record.lists);
            if lists != 0 {
                let (key, section, text) = (record.key, record.section, record.text.into());
                self.patterns.insert(PatternKey { key, section, text }, lists);
            }
        }
        self.kept = Some(Kept { masks: set.combos().map(moved).collect(), set });
        true
    }

    /// Whether the set will be within the limit and [`Plan::can_be_kept`], even
    /// if `lists` more lists with `rules` rules in all have nothing in common
    /// with the others. Their regular expressions take `regex_bytes`, see
    /// [`ListCount::regex_bytes`].
    pub fn surely_fits(&self, lists: u32, rules: u64, regex_bytes: u64) -> bool {
        const MAX_ENTRY: u64 = 7 + 2;
        const TABLES: u64 = 64 << 10;
        let known = self.runs.iter().flatten().map(|run| run.keys.len()).sum::<usize>()
            + self.kept.as_ref().map_or(0, |kept| kept.set.len());
        let combos = self.kept.as_ref().map_or(0, |kept| kept.masks.len());
        let new_rules = rules;
        let rules = rules.saturating_add(known as u64);
        // Every new list can at most double the groups of lists.
        let has_few_combos = (MAX_COMBOS / 4).checked_shr(lists).is_some_and(|most| combos < most);
        // A directory takes at most a byte for each key, and usually a quarter.
        let size = rules.saturating_mul(MAX_ENTRY + 1).saturating_add(TABLES);
        // Any of the new rules may be a pattern, up to the most that a list can have.
        let new_patterns = u64::from(lists) * max_size(new_rules);
        let size = size.saturating_add(new_patterns + size_of_patterns(&self.patterns));
        let texts = self.patterns.keys().filter_map(|pattern| str::from_utf8(&pattern.text).ok());
        let expressions = texts.filter(|text| text.starts_with('/')).filter_map(self::size).sum::<usize>();
        let has_regex_room = regex_bytes.saturating_add(expressions as u64) <= MAX_SIZE as u64;
        has_few_combos && has_regex_room && size <= self.limit.min(u32::MAX.into())
    }

    pub fn add_rule(&mut self, list: u8, rule: Rule<'_>) {
        let section = PRECEDENCE.iter().position(|p| *p == (rule.allow, rule.important));
        let section = section.unwrap_or(SECTIONS - 1);
        if rule.scope == Scope::Pattern {
            let Some(text) = canonical(rule.domain) else { return };
            let Some(key) = key(text.as_bytes()) else { return };
            let pattern = PatternKey { key, section, text: text.into_bytes().into() };
            if rule.cancels {
                self.cancelled_patterns.push((list, pattern));
            } else {
                *self.patterns.entry(pattern).or_default() |= 1 << list;
            }
            return;
        }
        let mut name = [0u8; 253];
        let Some(name) = name.get_mut(..rule.domain.len()) else { return };
        name.copy_from_slice(rule.domain.as_bytes());
        name.make_ascii_lowercase();
        let Some(hash) = name_hash(name, self.seed) else { return };
        let key = scope_key(hash, rule.scope);
        if rule.cancels {
            self.cancelled.push((list, section, key));
            return;
        }
        let runs = &mut self.runs[section];
        // Lists usually come one after the other, so try the last run first.
        match runs.iter_mut().rev().find(|run| run.list == list) {
            Some(run) => run.keys.push(key),
            None => runs.push(Run { list, keys: vec![key] }),
        }
    }

    /// Removes the cancelled rules from their own lists. Others keep theirs.
    fn apply_cancelled(&mut self) {
        let mut cancelled = std::mem::take(&mut self.cancelled);
        cancelled.sort_unstable();
        for (list, pattern) in std::mem::take(&mut self.cancelled_patterns) {
            if let Some(lists) = self.patterns.get_mut(&pattern) {
                *lists &= !(1 << list);
            }
        }
        self.patterns.retain(|_, lists| *lists != 0);
        for (section, runs) in self.runs.iter_mut().enumerate() {
            for run in runs {
                let is_affected = cancelled.iter().any(|(list, of, _)| (*list, *of) == (run.list, section));
                if is_affected {
                    run.keys.retain(|key| cancelled.binary_search(&(run.list, section, *key)).is_err());
                }
            }
        }
    }

    /// Reads a list line by line. With `allow`, every rule becomes an exception.
    pub fn add_list(&mut self, list: u8, allow: bool, reader: impl BufRead) -> io::Result<ListCount> {
        let add = |mut rule: Rule<'_>| {
            rule.allow |= allow;
            self.add_rule(list, rule);
        };
        let count = read_rules(reader, add, |_| {})?;
        self.apply_cancelled();
        // Free the duplicates before the next list needs memory.
        self.runs.iter_mut().flatten().filter(|run| run.list == list).for_each(Run::settle);
        Ok(count)
    }

    /// Works out what the file will hold, or reports the size it would have
    /// needed. Writes nothing.
    pub fn plan(mut self) -> Result<Plan, CompileError> {
        self.apply_cancelled();
        // One pattern that a set refuses would cost all its rules.
        let (mut regex_size, mut lacks_room) = (0, false);
        self.patterns.retain(|pattern, _| {
            let Some(text) = str::from_utf8(&pattern.text).ok().filter(|text| is_intact(text)) else {
                return false;
            };
            if !text.starts_with('/') {
                return true;
            }
            let Some(size) = size(text) else { return false };
            regex_size += size;
            lacks_room |= regex_size > MAX_SIZE;
            regex_size <= MAX_SIZE
        });
        // `add_rule` leaves runs unsorted, and merging those would lose rules.
        self.runs.iter_mut().flatten().for_each(Run::settle);
        let mut combos = Combos::default();
        let mut counts = [0; SECTIONS];
        for (section, count) in counts.iter_mut().enumerate() {
            for (_, mask) in Merge::new(borrowed(&self.runs[section]), self.kept.as_ref(), section) {
                *count += 1;
                combos.add(mask);
            }
        }
        let names = self.lists.iter().fold(String::new(), |all, id| all + id + "\n");
        let combo_size = combo_size(combos.masks.len());
        let sections = counts.map(|count| SectionPlan::new(count, combo_size));
        let sections_size: u64 = sections.iter().map(|section| section.size).sum();
        let needed = (HEADER_LEN + combos.masks.len() * 8 + names.len()) as u64
            + sections_size
            + size_of_patterns(&self.patterns);
        // A directory counts entries with 32 bits, and a smaller file has fewer.
        let limit = self.limit.min(u32::MAX.into());
        if needed > limit {
            return Err(CompileError::TooLarge { needed, limit });
        }
        let (runs, patterns, kept) = (self.runs, self.patterns, self.kept);
        let is_partial = lacks_room || combos.is_full;
        let lists = self.lists.len();
        Ok(Plan { seed: self.seed, lists, names, runs, patterns, kept, sections, combos, is_partial })
    }

    /// Builds the set in memory; meant for short custom rule sets.
    pub fn build(self) -> Result<DomainSet, CompileError> {
        DomainSet::from_bytes(self.plan()?.into_bytes()?.into()).map_err(CompileError::Format)
    }

    /// See [`Plan::write`].
    pub fn write(self, path: &Path) -> Result<DomainSet, CompileError> {
        self.plan()?.write(path)
    }
}

/// A set that is ready to be written: what the header needs, and the runs to
/// write after it. The lists are not needed any more.
pub struct Plan {
    seed: u64,
    lists: usize,
    names: String,
    runs: [Vec<Run>; SECTIONS],
    patterns: Patterns,
    kept: Option<Kept>,
    sections: [SectionPlan; SECTIONS],
    combos: Combos,
    /// Expressions or lists of rules were left out for lack of room.
    is_partial: bool,
}

struct SectionPlan {
    /// Distinct keys.
    count: usize,
    /// There are `1 << bits` buckets.
    bits: u32,
    /// Bytes of the entries and the directory.
    size: u64,
}

impl SectionPlan {
    /// Aims for 16 to 32 keys in a bucket: a lookup then reads one or two cache
    /// lines, and the directory adds at most a quarter of a byte per key. If
    /// more buckets save a byte of every key and that pays for them, they win.
    fn new(count: usize, combo_size: usize) -> Self {
        if count == 0 {
            return Self { count, bits: 0, size: 0 };
        }
        let with_bits = |bits| {
            let size = count as u64 * (rest_size(bits) + combo_size) as u64 + directory_size(bits);
            Self { count, bits, size }
        };
        let bits = (count / 16).max(1).ilog2();
        let (few, many) = (with_bits(bits), with_bits(bits + (KEY_BITS - bits) % 8));
        if many.size <= few.size { many } else { few }
    }
}

impl Plan {
    /// Whether [`Compiler::keep`] will accept the set.
    pub fn can_be_kept(&self) -> bool {
        !self.is_partial
    }

    /// Bytes that the file takes beyond the memory that its keys give back while
    /// it is written.
    pub fn extra_bytes(&self) -> u64 {
        let entries: u64 = self.sections.iter().map(|section| section.size).sum();
        let tables = HEADER_LEN + self.combos.masks.len() * 8 + self.names.len();
        let keys: usize = self.runs.iter().flatten().map(|run| run.keys.len() * size_of::<u64>()).sum();
        (entries + tables as u64 + size_of_patterns(&self.patterns)).saturating_sub(keys as u64)
    }

    /// Writes the set next to `path`, then renames it into place. Readers of
    /// the previous file keep working.
    pub fn write(self, path: &Path) -> Result<DomainSet, CompileError> {
        let temporary = path.with_extension("tmp");
        if let Err(error) = self.replace_file(&temporary, path) {
            // On a full disk, a partial file would take what little is left.
            let _ = fs::remove_file(&temporary);
            return Err(error.into());
        }
        DomainSet::open(path).map_err(CompileError::Format)
    }

    fn into_bytes(self) -> io::Result<Vec<u8>> {
        let mut out = io::Cursor::new(Vec::new());
        self.write_to(&mut out)?;
        Ok(out.into_inner())
    }

    fn replace_file(self, temporary: &Path, path: &Path) -> io::Result<()> {
        let mut file = fs::File::create(temporary)?;
        self.write_to(&mut file)?;
        file.sync_all()?;
        drop(file);
        fs::rename(temporary, path)
    }

    /// Writes from start to end through a small buffer, except for the checksum.
    /// Keys leave memory soon after they are written, because on a RAM disk the
    /// set takes its place.
    fn write_to(mut self, out: &mut (impl Write + Seek)) -> io::Result<()> {
        out.write_all(&MAGIC)?;
        out.write_all(&VERSION.to_le_bytes())?;
        out.write_all(&(self.lists as u32).to_le_bytes())?;
        out.write_all(&self.seed.to_le_bytes())?;
        out.write_all(&[0; 8])?;

        let mut body = io::BufWriter::new(Checksummed { out: &mut *out, checksum: Xxh3::with_seed(0) });
        let mut push = |value: u64| body.write_all(&value.to_le_bytes());
        let mut at = HEADER_LEN as u64;
        for section in &self.sections {
            push(section.count as u64)?;
            push(section.bits.into())?;
            push(at)?;
            at += section.size;
        }
        let combo_count = self.combos.masks.len() as u64;
        push(combo_count)?;
        push(at)?;
        push(at + combo_count * 8)?;
        push(self.names.len() as u64)?;
        push(self.patterns.len() as u64)?;
        push(at + combo_count * 8 + self.names.len() as u64)?;
        push(self.is_partial.into())?;
        for number in 0..SECTIONS {
            if self.sections[number].count > 0 {
                self.write_section(number, &mut body)?;
            }
        }
        for mask in &self.combos.masks {
            body.write_all(&mask.to_le_bytes())?;
        }
        body.write_all(self.names.as_bytes())?;
        let mut text_at = 0;
        for (pattern, lists) in &self.patterns {
            let (key, section, text) = (pattern.key, pattern.section, &*pattern.text);
            body.write_all(&Record { key, lists: *lists, section, text }.header(text_at))?;
            text_at += text.len() as u32;
        }
        self.patterns.keys().try_for_each(|pattern| body.write_all(&pattern.text))?;
        let checksum = body.into_inner().map_err(io::IntoInnerError::into_error)?.checksum.digest();
        out.seek(SeekFrom::Start(CHECKSUM_AT as u64))?;
        out.write_all(&checksum.to_le_bytes())
    }

    fn write_section(&mut self, number: usize, out: &mut impl Write) -> io::Result<()> {
        let runs = std::mem::take(&mut self.runs[number]);
        let runs = runs.into_iter().map(|run| (run.list, run.keys)).collect();
        let section = &self.sections[number];
        let merged = Merge::new(runs, self.kept.as_ref(), number);
        let (rest, combo_size) = (rest_size(section.bits), combo_size(self.combos.masks.len()));
        let buckets = 1 << section.bits;
        // Where each bucket starts; empty ones start where the next one does.
        let mut directory: Vec<u32> = Vec::with_capacity(buckets + 1);
        for (n, (key, mask)) in merged.enumerate() {
            let reached = bucket(key, section.bits) + 1;
            if directory.len() < reached {
                directory.resize(reached, n as u32);
            }
            let mut entry = [0; 10];
            entry[..8].copy_from_slice(&key.to_le_bytes());
            entry[rest..rest + 2].copy_from_slice(&self.combos.index(mask).to_le_bytes());
            out.write_all(&entry[..rest + combo_size])?;
        }
        directory.resize(buckets + 1, section.count as u32);
        directory.iter().try_for_each(|offset| out.write_all(&offset.to_le_bytes()))
    }
}

/// Computes the checksum of everything written through it.
struct Checksummed<W> {
    out: W,
    checksum: Xxh3,
}

impl<W: Write> Write for Checksummed<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.out.write(bytes)?;
        self.checksum.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Keys from the largest to the smallest, taken from the end.
trait Descending: AsRef<[u64]> {
    fn shorten(&mut self, count: usize);
}

impl Descending for &[u64] {
    fn shorten(&mut self, count: usize) {
        *self = &self[..self.len() - count];
    }
}

/// Frees the memory of keys that were taken.
impl Descending for Vec<u64> {
    fn shorten(&mut self, count: usize) {
        const STEP: usize = (64 << 10) / size_of::<u64>();
        self.truncate(self.len() - count);
        if self.capacity() - self.len() >= STEP {
            self.shrink_to_fit();
        }
    }
}

fn borrowed(runs: &[Run]) -> Vec<(u8, &[u64])> {
    runs.iter().map(|run| (run.list, &run.keys[..])).collect()
}

/// Every distinct key of settled runs, in order, with the lists that have it.
struct Merge<'a, K> {
    /// Each list, as a bit, and its keys after `last`.
    rest: Vec<(u64, K)>,
    /// Keys of the earlier set after `last`.
    kept: Option<Peekable<Keys<'a>>>,
    /// `(key, lists)` for a short range of keys. Sorting such a range costs less
    /// than to compare up to 64 lists for every key.
    window: Vec<(u64, u64)>,
    /// How much of the window was returned.
    done: usize,
    /// The last key that the window can hold.
    last: u64,
    /// Keys are uniform, so equal ranges hold about `WINDOW` of them.
    step: u64,
}

impl<'a, K: Descending> Merge<'a, K> {
    const WINDOW: usize = 512;

    fn new(runs: Vec<(u8, K)>, kept: Option<&'a Kept>, section: usize) -> Self {
        let rest: Vec<_> = runs.into_iter().map(|(list, keys)| (1 << list, keys)).collect();
        let kept_count = kept.map_or(0, |kept| kept.set.section_len(section));
        let total = kept_count + rest.iter().map(|(_, keys)| keys.as_ref().len()).sum::<usize>();
        let kept = kept.map(|kept| kept.set.keys(section, &kept.masks).peekable());
        let step = LAST_KEY / (total / Self::WINDOW).max(1) as u64;
        Self { rest, kept, window: Vec::new(), done: 0, last: 0, step }
    }

    fn has_more(&mut self) -> bool {
        self.rest.iter().any(|(_, keys)| !keys.as_ref().is_empty())
            || self.kept.as_mut().is_some_and(|kept| kept.peek().is_some())
    }

    /// Moves on to the next range that has keys. The window stays empty when
    /// there is none.
    fn refill(&mut self) {
        self.window.clear();
        self.done = 0;
        while self.window.is_empty() && self.has_more() {
            self.last = self.last.saturating_add(self.step);
            while let Some(entry) = self.kept.as_mut().and_then(|k| k.next_if(|(key, _)| *key <= self.last)) {
                self.window.push(entry);
            }
            for (list, keys) in &mut self.rest {
                let next = keys.as_ref().iter().rev().take_while(|key| **key <= self.last);
                let before = self.window.len();
                self.window.extend(next.map(|key| (*key, *list)));
                keys.shorten(self.window.len() - before);
            }
        }
        self.window.sort_unstable_by_key(|(key, _)| *key);
    }
}

impl<K: Descending> Iterator for Merge<'_, K> {
    /// `(key, mask of its lists)`
    type Item = (u64, u64);

    fn next(&mut self) -> Option<(u64, u64)> {
        if self.done == self.window.len() {
            self.refill();
        }
        let (key, _) = *self.window.get(self.done)?;
        let mut mask = 0;
        while let Some((_, lists)) = self.window.get(self.done).filter(|(next, _)| *next == key) {
            mask |= lists;
            self.done += 1;
        }
        Some((key, mask))
    }
}

/// Combo indexes have 16 bits.
pub(crate) const MAX_COMBOS: usize = 1 << 16;

/// Distinct groups of lists, numbered in the order in which they first appear.
#[derive(Default)]
struct Combos {
    masks: Vec<u64>,
    indexes: HashMap<u64, u16>,
    is_full: bool,
}

impl Combos {
    fn add(&mut self, mask: u64) {
        if self.is_full || self.indexes.contains_key(&mask) {
            return;
        }
        if self.masks.len() < MAX_COMBOS {
            self.push(mask);
            return;
        }
        // `index` now has to fall back to single lists, so each needs a place.
        self.is_full = true;
        for dropped in self.masks.split_off(MAX_COMBOS - 64) {
            self.indexes.remove(&dropped);
        }
        for single in (0..64).map(|list| 1 << list) {
            if !self.indexes.contains_key(&single) {
                self.push(single);
            }
        }
    }

    fn push(&mut self, mask: u64) {
        self.indexes.insert(mask, self.masks.len() as u16);
        self.masks.push(mask);
    }

    /// The place of an added mask. Out of places, the first of its lists stands
    /// for all of them, so that the domain still counts.
    fn index(&self, mask: u64) -> u16 {
        let first_list = mask & mask.wrapping_neg();
        self.indexes.get(&mask).copied().unwrap_or_else(|| self.indexes[&first_list])
    }
}

/// What one pass over a list finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inspection {
    pub count: ListCount,
    /// Hash of the lines with domain rules. With the same hash, a list gives
    /// the same rules to a [`DomainSet`].
    pub domain_hash: u64,
    /// Hash of the lines for the URL engine, without comments.
    pub url_hash: u64,
}

/// The [`Inspection::url_hash`] of a list without rules for the URL engine.
pub fn url_hash_of_nothing() -> u64 {
    Xxh3::new().digest()
}

/// Counts the rules of a list as [`Compiler::add_list`] does and hashes them,
/// without keeping them.
pub fn inspect_list(reader: impl BufRead) -> io::Result<Inspection> {
    let (mut domain_hash, mut url_hash) = (Xxh3::new(), Xxh3::new());
    // Another parser finds other rules in the same lines. Without this, a list
    // that loses a line which the earlier one ignored would look unchanged.
    domain_hash.update(&PARSER_REVISION.to_le_bytes());
    let count = read_rules(
        reader,
        |_| {},
        |piece| match piece {
            Piece::Line { text, has_domains, has_pattern } => {
                if has_domains {
                    domain_hash.update(text.as_bytes());
                    domain_hash.update(b"\n");
                }
                // Most lines are `||name^`, and their name was checked already.
                let is_name = has_domains && text.starts_with("||") && text.ends_with('^');
                let is_left_out = is_name && !has_pattern && !text.contains('*') || is_domain_rule(text);
                if !is_left_out && !is_comment(text) {
                    url_hash.update(text.as_bytes());
                    url_hash.update(b"\n");
                }
            }
            Piece::Excess(bytes) => url_hash.update(bytes),
        },
    )?;
    Ok(Inspection { count, domain_hash: domain_hash.digest(), url_hash: url_hash.digest() })
}

/// Comments with a date change in every edition of a list. The URL engine may
/// take `#text` for a rule, so that is none.
fn is_comment(line: &str) -> bool {
    match line.as_bytes() {
        [b'!', ..] | [b'#'] => true,
        [b'#', next, ..] => next.is_ascii_whitespace(),
        _ => false,
    }
}

enum Piece<'a> {
    /// A line, or its first [`MAX_LINE`] bytes, as the proxy reads it.
    Line { text: &'a str, has_domains: bool, has_pattern: bool },
    /// Some of the bytes after those, which come before their line.
    Excess(&'a [u8]),
}

/// Passes on every domain rule of a list, line by line, and all of its text.
fn read_rules(
    mut reader: impl BufRead,
    mut emit: impl FnMut(Rule<'_>),
    mut see: impl FnMut(Piece<'_>),
) -> io::Result<ListCount> {
    let mut count = ListCount::default();
    let mut line = Vec::new();
    let (mut is_page, mut has_other_rules) = (None, false);
    let (mut cancelled, mut patterns, mut regexes, mut regex_size) = (0, 0, 0, 0);
    loop {
        line.clear();
        if read_line(&mut reader, &mut line, |bytes| see(Piece::Excess(bytes)))? == 0 {
            // A page can have lines that look like rules, as `.class` in a style.
            count.is_list = is_page != Some(true) && (count.domains > 0 || has_other_rules);
            return Ok(count);
        }
        // One rule of either kind is enough, so most lines are not looked at.
        if count.domains == 0 && !has_other_rules {
            is_page = is_page.or_else(|| starts_page(&line));
            has_other_rules = looks_like_rule(&line);
        }
        let (mut has_domains, mut has_pattern) = (false, false);
        let text = std::str::from_utf8(&line).map_or_else(|_| String::from_utf8_lossy(&line), Cow::Borrowed);
        let mut is_excess = false;
        let understood = line.len() < MAX_LINE
            && matches!(text, Cow::Borrowed(_))
            && parse_line(&text, |rule| {
                let is_pattern = rule.scope == Scope::Pattern;
                let mut regex_bytes = 0;
                if is_pattern && rule.domain.starts_with('/') {
                    regexes += 1;
                    let size = if regexes <= MAX_REGEXES { size(rule.domain) } else { None };
                    regex_bytes = size.unwrap_or(0);
                    regex_size += regex_bytes;
                    is_excess = size.is_none() || regex_size > MAX_SIZE;
                } else if is_pattern {
                    patterns += 1;
                    is_excess = patterns > MAX_PATTERNS;
                }
                cancelled += usize::from(rule.cancels);
                is_excess |= rule.cancels && cancelled > MAX_CANCELLED;
                if is_excess {
                    return;
                }
                count.regex_bytes += regex_bytes as u64;
                emit(rule);
                (has_domains, has_pattern) = (true, is_pattern);
                count.domains += u64::from(!rule.cancels);
            })
            && !is_excess;
        count.skipped += u64::from(!understood);
        see(Piece::Line { text: &text, has_domains, has_pattern });
    }
}

/// Whether the first line with any text is one of a web page. Servers like to
/// answer errors with a friendly page and status 200.
fn starts_page(line: &[u8]) -> Option<bool> {
    let line = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line).trim_ascii_start();
    line.first().map(|first| *first == b'<')
}

/// Whether a line has the form of a URL rule or a cosmetic rule.
fn looks_like_rule(line: &[u8]) -> bool {
    line.starts_with(b"||") || line.starts_with(b"@@") || line.windows(2).any(|pair| pair == b"##")
}

/// Like `read_until(b'\n')`, but keeps at most [`MAX_LINE`] bytes of a line and
/// passes on the others. Returns how many bytes were consumed.
fn read_line(
    reader: &mut impl BufRead,
    line: &mut Vec<u8>,
    mut excess: impl FnMut(&[u8]),
) -> io::Result<usize> {
    let mut consumed = 0;
    loop {
        let buffer = match reader.fill_buf() {
            Ok(buffer) => buffer,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if buffer.is_empty() {
            return Ok(consumed);
        }
        let newline = memchr::memchr(b'\n', buffer);
        let part = newline.unwrap_or(buffer.len());
        let (kept, rest) = buffer[..part].split_at(part.min(MAX_LINE - line.len()));
        line.extend_from_slice(kept);
        if !rest.is_empty() {
            excess(rest);
        }
        let used = newline.map_or(part, |at| at + 1);
        reader.consume(used);
        consumed += used;
        if newline.is_some() {
            return Ok(consumed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use xxhash_rust::xxh3::xxh3_64_with_seed;

    const ALL: u64 = u64::MAX;

    fn compile(lists: &[&str]) -> DomainSet {
        let ids = (0..lists.len()).map(|n| format!("list{n}")).collect();
        let mut compiler = Compiler::new(42, ids);
        for (n, text) in lists.iter().enumerate() {
            compiler.add_list(n as u8, false, text.as_bytes()).unwrap();
        }
        compiler.build().unwrap()
    }

    fn rule(set: &DomainSet, name: &str, enabled: u64) -> Option<String> {
        set.lookup(name.as_bytes(), enabled).map(|hit| set.rule(&hit, name))
    }

    #[test]
    fn scopes() {
        let set = compile(&["||suffix.com^\n0.0.0.0 exact.com\n||*.below.com^"]);
        for (name, expected) in [
            ("suffix.com", Some("||suffix.com^")),
            ("a.b.suffix.com", Some("||suffix.com^")),
            ("notsuffix.com", None),
            ("exact.com", Some("|exact.com^")),
            ("a.exact.com", None),
            ("below.com", None),
            ("x.below.com", Some("||*.below.com^")),
            ("com", None),
            ("", None),
        ] {
            assert_eq!(rule(&set, name, ALL).as_deref(), expected, "{name:?}");
        }
    }

    #[test]
    fn precedence() {
        let set = compile(&[
            "||a.com^\n@@||ok.a.com^\n||forced.ok.a.com^$important\n@@||always.forced.ok.a.com^$important",
        ]);
        let allowed = |name: &str| set.lookup(name.as_bytes(), ALL).map(|hit| hit.allow);
        assert_eq!(allowed("a.com"), Some(false));
        assert_eq!(allowed("ok.a.com"), Some(true));
        assert_eq!(allowed("forced.ok.a.com"), Some(false));
        assert_eq!(allowed("always.forced.ok.a.com"), Some(true));
    }

    #[test]
    fn attribution_covers_every_list_and_respects_the_mask() {
        let set = compile(&["||x.com^", "||x.com^\n||y.com^", "@@||x.com^"]);
        assert_eq!(set.lookup(b"x.com", 0b011).unwrap().lists, 0b011);
        assert_eq!(set.lookup(b"x.com", 0b010).unwrap().lists, 0b010);
        assert!(set.lookup(b"x.com", ALL).unwrap().allow);
        assert_eq!(set.lookup(b"y.com", 0b001), None);
        assert_eq!(set.mask(|id| id != "list1"), 0b101);
    }

    #[test]
    fn badfilter_removes_the_same_rule_of_its_list_only() {
        let set = compile(&[
            "||early.com^$badfilter\n||early.com^\n||late.com^\n||late.com^$badfilter\n||other.com^",
            "||late.com^\n||other.com^$important\n||other.com^$badfilter",
            "@@||good.com^\n@@||good.com^$badfilter\n|exact.com^\n||exact.com^$badfilter",
        ]);
        for (name, lists) in [
            ("early.com", None),
            ("late.com", Some(0b010)),
            ("other.com", Some(0b010)),
            ("good.com", None),
            ("exact.com", Some(0b100)),
        ] {
            assert_eq!(set.lookup(name.as_bytes(), ALL).map(|hit| hit.lists), lists, "lists for {name}");
        }
        assert_eq!(set.lookup(b"other.com", 0b001).map(|hit| hit.lists), Some(0b001), "in the first list");
        // Rules that are added one by one, as those of the user are.
        let mut compiler = Compiler::new(1, vec!["own".into()]);
        for line in ["||a.com^$badfilter", "||a.com^", "||b.com^"] {
            parse_line(line, |rule| compiler.add_rule(0, rule));
        }
        let set = compiler.build().unwrap();
        assert_eq!((rule(&set, "a.com", ALL), set.len()), (None, 1));
    }

    /// Each takes memory until its list is complete, but is no domain that the
    /// estimates count.
    #[test]
    fn a_list_can_cancel_only_so_many_rules() {
        let cancelled: String = (0..MAX_CANCELLED + 5).map(|n| format!("||a{n}.com^$badfilter\n")).collect();
        let count = inspect_list(cancelled.as_bytes()).unwrap().count;
        assert_eq!((count.domains, count.skipped), (0, 5));
        let set = compile(&[&format!("{cancelled}||a0.com^\n||a{MAX_CANCELLED}.com^\n")]);
        assert_eq!(set.len(), 1, "the rule that nothing could cancel any more");
    }

    #[test]
    fn patterns_follow_the_same_precedence_and_name_their_rule() {
        let set = compile(&[
            "||api*.a.com^\n@@||api-ok*.a.com^\n||API-ok-not*.a.com^$important\n|x*.b.com^\n||c*.org^",
            "||api*.a.com^\n||api1.a.com^\n||c*.org^\n||c*.org^$badfilter",
        ]);
        for (name, expected, lists) in [
            ("api2.a.com", Some("||api*.a.com^"), 0b11),
            ("x.api2.a.com", Some("||api*.a.com^"), 0b11),
            ("api1.a.com", Some("||api1.a.com^"), 0b10),
            ("api-ok1.a.com", Some("@@||api-ok*.a.com^"), 0b01),
            ("api-ok-not.a.com", Some("||api-ok-not*.a.com^$important"), 0b01),
            ("x1.b.com", Some("|x*.b.com^"), 0b01),
            ("y.x1.b.com", None, 0),
            ("cd.org", Some("||c*.org^"), 0b01),
            ("a.com", None, 0),
        ] {
            assert_eq!(rule(&set, name, ALL).as_deref(), expected, "{name:?}");
            assert_eq!(set.lookup(name.as_bytes(), ALL).map_or(0, |hit| hit.lists), lists, "{name:?}");
        }
        assert_eq!(rule(&set, "api1.a.com", 0b01).as_deref(), Some("||api*.a.com^"), "in the first list");
        assert_eq!(set.lookup(b"cd.org", 0b10), None, "cancelled in the second list");
        assert_eq!(set.len(), 6);
    }

    /// Every lookup of a name below their literal end has to try them all.
    #[test]
    fn a_list_can_have_only_so_many_patterns() {
        let text: String =
            (0..MAX_PATTERNS + 5).map(|n| format!("||a{n}-*.com^\n")).collect::<String>() + "||b.com^";
        let count = inspect_list(text.as_bytes()).unwrap().count;
        assert_eq!((count.domains, count.skipped), (MAX_PATTERNS as u64 + 1, 5));
        let set = compile(&[&text]);
        assert_eq!(set.len(), MAX_PATTERNS + 1);
        assert!(rule(&set, &format!("a{}-x.com", MAX_PATTERNS - 1), ALL).is_some());
        assert_eq!(rule(&set, &format!("a{MAX_PATTERNS}-x.com"), ALL), None);
    }

    #[test]
    fn regular_expressions_follow_the_same_precedence_and_name_their_rule() {
        let set = compile(&[
            "/^ad[0-9]+[.]/\n@@/^ad1[0-9]?[.]/\n||ad*.b.com^\n||ad5.b.com^\n/x{4}/$important",
            "/^ad[0-9]+[.]/\n/^no[.]/\n/^no[.]/$badfilter",
        ]);
        for (name, expected, lists) in [
            ("ad2.com", Some("/^ad[0-9]+[.]/"), 0b11),
            ("ad12.com", Some("@@/^ad1[0-9]?[.]/"), 0b01),
            ("ad12.xxxx", Some("/x{4}/$important"), 0b01),
            ("ad3.b.com", Some("||ad*.b.com^"), 0b01),
            ("ad5.b.com", Some("||ad5.b.com^"), 0b01),
            ("no.com", None, 0),
        ] {
            assert_eq!(rule(&set, name, ALL).as_deref(), expected, "{name:?}");
            assert_eq!(set.lookup(name.as_bytes(), ALL).map_or(0, |hit| hit.lists), lists, "{name:?}");
        }
        assert_eq!(rule(&set, "ad12.com", 0b10).as_deref(), Some("/^ad[0-9]+[.]/"), "in the second list");
        assert_eq!(set.len(), 5);
        let only = compile(&["/^ad[.]/"]);
        assert_eq!(rule(&only, "ad.com", ALL).as_deref(), Some("/^ad[.]/"), "in a set without other rules");
        let mut compiler = Compiler::new(1, vec!["new".into(), "old".into()]);
        assert!(compiler.keep(only, &[Some(1)]));
        assert_eq!(compiler.build().unwrap().lookup(b"ad.com", ALL).map(|hit| hit.lists), Some(0b10), "kept");
    }

    #[test]
    fn addresses_have_rules_of_their_own() {
        let set = compile(&[
            "||7.7.7.7*\n||2001:db9::*\n||51.*\n||1.2.3.4^\n||5.6.7.\n@@||5.6.7.8^\n||2001:db8::1^\n/^9\\.9\\.9\\.[1-3]$/\n/^[0-9]+[.]/\n||a.com^",
            "||1.2.3.4^",
        ]);
        for (address, expected, lists) in [
            ("1.2.3.4", Some("||1.2.3.4^"), 0b11),
            ("::ffff:1.2.3.4", Some("||1.2.3.4^"), 0b11),
            ("1.2.3.40", None, 0),
            ("5.6.7.9", Some("||5.6.7."), 0b01),
            ("15.6.7.9", None, 0),
            ("5.6.7.8", Some("@@||5.6.7.8^"), 0b01),
            ("2001:db8::1", Some("||2001:db8::1^"), 0b01),
            ("2001:db8::10", None, 0),
            ("9.9.9.2", Some(r"/^9\.9\.9\.[1-3]$/"), 0b01),
            ("9.9.9.9", None, 0),
            ("7.7.7.70", Some("||7.7.7.7*"), 0b01),
            ("2001:db9::5", Some("||2001:db9::*"), 0b01),
            ("51.1.2.3", None, 0),
        ] {
            let ip: std::net::IpAddr = address.parse().unwrap();
            let hit = set.lookup_address(ip, ALL);
            let rule = hit.map(|hit| set.rule(&hit, &ip.to_canonical().to_string()));
            assert_eq!(rule.as_deref(), expected, "{address}");
            assert_eq!(hit.map_or(0, |hit| hit.lists), lists, "{address}");
        }
        assert_eq!(rule(&set, "5.6.7.in-addr.arpa", ALL).as_deref(), Some("/^[0-9]+[.]/"), "a name");
        assert_eq!(rule(&set, "51.la", ALL).as_deref(), Some("||51."), "a name");
        assert!(set.has_address_rules());
        assert!(!compile(&["||a.com^\n-ads1.\n/^[0-9]+[.]/"]).has_address_rules());
    }

    #[test]
    fn a_list_can_have_only_so_many_regular_expressions() {
        for (text, applied, skipped) in [
            ((0..MAX_REGEXES + 5).map(|n| format!("/^a{n}[.]/\n")).collect::<String>(), MAX_REGEXES, 5),
            ("/((a{99}){99}){99}/\n".repeat(MAX_REGEXES) + "/a/", 0, MAX_REGEXES as u64 + 1),
        ] {
            let count = inspect_list(text.as_bytes()).unwrap().count;
            assert_eq!((count.domains, count.skipped), (applied as u64, skipped));
            assert_eq!(compile(&[&text]).len(), applied);
        }
        let large = |list| (0..10).map(|n| format!("/^{list}{n}.{{500}}/\n")).collect::<String>();
        let size = size("/^00.{500}/").unwrap();
        let count = inspect_list(large(0).as_bytes()).unwrap().count;
        assert_eq!(count.domains, (MAX_SIZE / size) as u64, "expressions of {size} bytes in a list");
        let lists: Vec<_> = (0..5).map(large).collect();
        let set = compile(&lists.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(set.len(), MAX_SIZE / size, "expressions of {size} bytes in a set");
    }

    /// Only the automaton refuses some of them, and that would cost the set.
    #[test]
    fn an_invalid_regular_expression_costs_only_itself() {
        let text = "||good.com^\n1.2.3.4*\n/(?u)\\bads\\b/\n/(/\n/^ok[.]/\n";
        assert_eq!(
            inspect_list(text.as_bytes()).unwrap().count,
            ListCount {
                domains: 3,
                skipped: 2,
                is_list: true,
                regex_bytes: size("/^ok[.]/").unwrap() as u64
            }
        );
        let mut compiler = Compiler::new(1, vec!["own".into()]);
        for line in text.lines() {
            parse_line(line, |rule| compiler.add_rule(0, rule));
        }
        for set in [compile(&[text]), compiler.build().unwrap()] {
            assert_eq!(set.len(), 3);
            assert!(set.lookup(b"good.com", ALL).is_some() && set.lookup(b"ok.com", ALL).is_some());
        }
        let page = "<html>\n<script>\n//////////////////\nfoo();\n";
        assert!(!inspect_list(page.as_bytes()).unwrap().count.is_list, "a page is no list");
    }

    #[test]
    fn allow_lists_invert_rules_and_case_is_ignored() {
        let mut compiler = Compiler::new(1, vec!["good".into()]);
        let count = compiler.add_list(0, true, &b"||Example.COM^\n||bad.com^$third-party\n"[..]).unwrap();
        assert_eq!(count, ListCount { domains: 1, skipped: 1, is_list: true, regex_bytes: 0 });
        assert!(compiler.build().unwrap().lookup(b"www.example.com", ALL).unwrap().allow);
    }

    #[test]
    fn large_sets_find_everything_and_nothing_else() {
        let text: String = (0..50_000).map(|n| format!("||host{n}.example^\n")).collect();
        let set = compile(&[&text]);
        assert_eq!(set.len(), 50_000);
        for n in 0..50_000 {
            assert!(set.lookup(format!("host{n}.example").as_bytes(), ALL).is_some(), "host{n}.example");
            assert!(set.lookup(format!("miss{n}.example").as_bytes(), ALL).is_none(), "miss{n}.example");
        }
        // 6 bytes for each domain and up to a quarter for the directory.
        assert!(set.size_bytes() < 50_000 * 25 / 4 + 1024, "{}", set.size_bytes());
    }

    #[test]
    fn limit_is_exact_and_keeps_the_previous_file() {
        let directory = std::env::temp_dir().join(format!("ampulex-filter-limit-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("domains.bin");
        let compiler = |rules: &str, limit| {
            let mut compiler = Compiler::new(7, vec!["a".into()]).limit(limit);
            compiler.add_list(0, false, rules.as_bytes()).unwrap();
            compiler
        };
        let size = compiler("||one.com^", u64::MAX).build().unwrap().size_bytes() as u64;
        compiler("||one.com^", size).write(&path).unwrap();
        let error = compiler("||one.com^\n||two.com^", size).write(&path).unwrap_err();
        assert!(matches!(error, CompileError::TooLarge { needed, limit } if needed > limit), "{error}");
        assert!(DomainSet::open(&path).unwrap().lookup(b"one.com", ALL).is_some());
        let names = || fs::read_dir(&directory).unwrap().map(|e| e.unwrap().file_name()).collect::<Vec<_>>();
        assert_eq!(names(), ["domains.bin"], "files after a set that is too large");
        // A directory cannot be replaced, which fails after the file is written.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let error = compiler("||one.com^", size).write(&path).unwrap_err();
        assert!(matches!(error, CompileError::Io(_)), "{error}");
        assert_eq!(names(), ["domains.bin"], "files after a failed rename");
        fs::remove_dir_all(directory).unwrap();
    }

    /// Keys and lists of each section, collected the simple way.
    fn reference(seed: u64, rules: &[(u8, Rule<'_>)]) -> [Vec<(u64, u64)>; SECTIONS] {
        let mut sections: [BTreeMap<u64, u64>; SECTIONS] = Default::default();
        for (list, rule) in rules {
            let section = PRECEDENCE.iter().position(|p| *p == (rule.allow, rule.important)).unwrap();
            let hash = name_hash(rule.domain.as_bytes(), seed).unwrap();
            *sections[section].entry(scope_key(hash, rule.scope)).or_default() |= 1 << list;
        }
        sections.map(|keys| keys.into_iter().collect())
    }

    /// Repeatable random numbers.
    fn random_numbers() -> impl FnMut() -> u64 {
        let mut state = 1;
        move || {
            state = xxh3_64_with_seed(b"next", state);
            state
        }
    }

    #[test]
    fn sets_match_a_simple_reference() {
        const SCOPES: [Scope; 3] = [Scope::Suffix, Scope::Exact, Scope::Subdomains];
        let lists: Vec<String> = (0..5).map(|n| format!("list{n}")).collect();
        let names: Vec<String> = (0..300).map(|n| format!("host{n}.example")).collect();
        // There are fewer different rules than this makes, so many repeat.
        let mut number = random_numbers();
        let mut random = |below: usize| (number() % below as u64) as usize;
        let rules: Vec<(u8, Rule<'_>)> = (0..30_000)
            .map(|_| {
                let (allow, important) = PRECEDENCE[random(SECTIONS)];
                let (domain, scope) = (&names[random(names.len())], SCOPES[random(3)]);
                (random(lists.len()) as u8, Rule { domain, scope, allow, important, cancels: false })
            })
            .collect();
        let expected = reference(42, &rules);

        let mut one_by_one = Compiler::new(42, lists.clone());
        rules.iter().for_each(|(list, rule)| one_by_one.add_rule(*list, *rule));
        let one_by_one = one_by_one.build().unwrap();
        assert!(one_by_one.rules() == expected, "add_rule changed the {} rules", one_by_one.len());
        assert_eq!(one_by_one.lists(), lists);

        let mut whole_lists = Compiler::new(42, lists.clone());
        for list in 0..lists.len() as u8 {
            let own = rules.iter().filter(|(owner, _)| *owner == list).map(|(_, rule)| rule);
            let text: String =
                own.map(|r| Rule::describe(r.domain, r.scope, r.allow, r.important) + "\n").collect();
            let count = whole_lists.add_list(list, false, text.as_bytes()).unwrap();
            assert_eq!(count.skipped, 0, "rules of list {list} that were not understood");
        }
        let whole_lists = whole_lists.build().unwrap();
        assert!(whole_lists.rules() == expected, "add_list changed the {} rules", whole_lists.len());
    }

    /// Nothing is lost: every size of entry gives back the whole key.
    #[test]
    fn keys_survive_every_number_of_buckets_and_combos() {
        for (count, combos, stride) in [
            (1, 1, 7),
            (100, 2, 8),
            (400, 300, 8),
            (3_000, 1, 6),
            (3_000, 256, 7),
            (3_000, 257, 8),
            (250_000, 1, 5),
            (250_000, 3, 6),
            (250_000, 300, 7),
        ] {
            let mut keys: Vec<u64> =
                std::iter::repeat_with(random_numbers()).map(|key| key & LAST_KEY).take(count).collect();
            // Both ends of the range, and two keys that differ only in the last bit.
            keys.extend([0, 1, LAST_KEY]);
            keys.sort_unstable();
            let expected: Vec<(u64, u64)> =
                keys.iter().enumerate().map(|(n, key)| (*key, (n % combos) as u64 + 1)).collect();
            let mut compiler = Compiler::new(1, (0..9).map(|n| format!("list{n}")).collect());
            for list in 0..9 {
                let own = expected.iter().filter(|(_, mask)| mask >> list & 1 == 1);
                compiler.runs[3].push(Run { list, keys: own.map(|(key, _)| *key).collect() });
            }
            let set = compiler.build().unwrap();
            let case = format!("{count} keys in {combos} groups");
            assert!(set.rules()[3] == expected, "{case} are different after compiling");
            assert_eq!(set.stride(3), stride, "bytes for each of {case}");
            for (key, mask) in &expected {
                assert_eq!(set.lists_with(3, *key), *mask, "lists with {key:x} of {case}");
                let missing = key ^ 2;
                if keys.binary_search(&missing).is_err() {
                    assert_eq!(set.lists_with(3, missing), 0, "lists with {missing:x}, not in {case}");
                }
            }
        }
    }

    #[test]
    fn bucket_counts_keep_sets_small() {
        for (count, bits) in [
            (0, 0),
            (1, 0),
            (100, 2),
            (1_000, 6),
            (5_000, 8),
            (50_000, 11),
            (200_000, 14),
            (400_000, 14),
            (2_000_000, 16),
            (5_000_000, 18),
        ] {
            let plan = SectionPlan::new(count, 0);
            assert_eq!(plan.bits, bits, "bits for {count} keys");
            // A whole key and a quarter of a byte, even for the smallest sets.
            let most = count as u64 * 29 / 4 + 8;
            assert!(plan.size <= most, "{} bytes for {count} keys | expected: at most {most}", plan.size);
        }
    }

    /// Few labels take a shorter path than many.
    #[test]
    fn names_of_any_depth_find_their_parents() {
        let set = compile(&["||x.example^"]);
        for labels in [1, 13, 14, 15, 16, 100, 121] {
            let name = "a.".repeat(labels) + "x.example";
            assert_eq!(rule(&set, &name, ALL).as_deref(), Some("||x.example^"), "{labels} labels below");
            let name = "a.".repeat(labels) + "y.example";
            assert_eq!(rule(&set, &name, ALL), None, "{labels} labels below another name");
        }
    }

    #[test]
    fn merge_joins_the_lists_of_each_key() {
        let run = |list, keys: &[u64]| {
            let mut run = Run { list, keys: keys.to_vec() };
            run.settle();
            run
        };
        let runs = [run(5, &[1, 3, 9]), run(0, &[]), run(63, &[3]), run(2, &[0, 3, LAST_KEY])];
        let merged: Vec<_> = Merge::new(borrowed(&runs), None, 0).collect();
        let all_three = 1 << 5 | 1 << 63 | 1 << 2;
        assert_eq!(merged, [(0, 1 << 2), (1, 1 << 5), (3, all_three), (9, 1 << 5), (LAST_KEY, 1 << 2)]);
        assert_eq!(Merge::new(borrowed(&[]), None, 0).next(), None);

        // Several windows, with keys at both ends and a long gap between them.
        let count = Merge::<&[u64]>::WINDOW as u64 * 3;
        let keys: Vec<u64> = (0..count).chain(LAST_KEY - count..=LAST_KEY).collect();
        let runs = [run(0, &keys), run(1, &keys)];
        let expected: Vec<_> = keys.iter().map(|key| (*key, 0b11)).collect();
        assert!(
            Merge::new(borrowed(&runs), None, 0).eq(expected),
            "merging a run with itself changed its keys"
        );
    }

    /// The window is memory on top of the keys, so it must not grow with them.
    #[test]
    fn a_merge_holds_few_keys_at_once() {
        let text: String = (0..100_000).map(|n| format!("||host{n}.example^\n")).collect();
        let mut compiler = Compiler::new(1, vec!["a".into()]);
        compiler.add_list(0, false, text.as_bytes()).unwrap();
        let plan = compiler.plan().unwrap();
        let mut merge = Merge::new(borrowed(&plan.runs[3]), None, 3);
        let (mut largest, limit) = (0, 2 * Merge::<&[u64]>::WINDOW);
        while merge.next().is_some() {
            largest = largest.max(merge.window.len());
        }
        assert!((1..=limit).contains(&largest), "{largest} keys in a window | expected: at most {limit}");
    }

    #[test]
    fn a_plan_knows_what_it_needs_beyond_its_keys() {
        let text: String = (0..50_000).map(|n| format!("||host{n}.example^\n")).collect();
        let compiler = |kept: Option<DomainSet>, text: &str| {
            let mut compiler = Compiler::new(1, vec!["a".into(), "b".into()]);
            assert!(kept.is_none_or(|set| compiler.keep(set, &[Some(0), None])));
            compiler.add_list(1, false, text.as_bytes()).unwrap();
            compiler
        };
        // Eight bytes of a key become six or so in the file.
        assert_eq!(compiler(None, &text).plan().unwrap().extra_bytes(), 0);
        let set = compiler(None, "").build().unwrap();
        assert_eq!(compiler(None, "").plan().unwrap().extra_bytes(), set.size_bytes() as u64);
        let mut first = Compiler::new(1, vec!["a".into(), "b".into()]);
        first.add_list(0, false, text.as_bytes()).unwrap();
        let first = first.build().unwrap();
        let plan = compiler(Some(first), "||new.example^\n").plan().unwrap();
        let (extra, size) = (plan.extra_bytes(), plan.into_bytes().unwrap().len() as u64);
        assert_eq!(extra, size - 8, "the file takes all but one key more");
    }

    #[test]
    fn written_keys_leave_memory() {
        let mut keys: Vec<u64> = (0..100_000).rev().collect();
        for taken in [1, 9_000, 40_000, 0, 50_999] {
            let expected = keys[..keys.len() - taken].to_vec();
            keys.shorten(taken);
            assert!(keys == expected, "other keys than the last {taken} are gone");
            assert!(keys.capacity() < keys.len() + 10_000, "{} for {} keys", keys.capacity(), keys.len());
        }
    }

    #[test]
    fn a_set_that_surely_fits_does_fit() {
        for (count, limit) in [(0, 80 << 10), (1, 80 << 10), (5_000, 640 << 10), (60_000, 2 << 20)] {
            let text: String = (0..count).map(|n| format!("||host{n}.example^\n")).collect();
            let mut compiler = Compiler::new(1, vec!["a".into(), "b".into()]).limit(limit);
            assert!(compiler.surely_fits(2, 2 * count, 0), "{count} rules twice in {limit} bytes");
            for list in 0..2 {
                compiler.add_list(list, list == 1, text.as_bytes()).unwrap();
            }
            assert!(compiler.surely_fits(0, 0, 0), "{count} known rules in {limit} bytes");
            assert!(compiler.plan().is_ok_and(|plan| plan.can_be_kept()));
        }
        // Patterns take far more room than other rules.
        let long = |n| format!("||{n:04}{}*.example^\n", "a".repeat(80));
        let text: String = (0..MAX_PATTERNS).map(long).collect();
        let mut compiler = Compiler::new(1, vec!["a".into()]).limit(280 << 10);
        assert!(compiler.surely_fits(1, MAX_PATTERNS as u64, 0));
        compiler.add_list(0, false, text.as_bytes()).unwrap();
        assert!(!compiler.surely_fits(1, MAX_PATTERNS as u64, 0), "as many patterns again");
        let plan = compiler.plan().unwrap();
        assert!(plan.extra_bytes() > 110 << 10, "{} bytes for patterns", plan.extra_bytes());
        let compiler = Compiler::new(1, Vec::new()).limit(1 << 20);
        assert!(!compiler.surely_fits(1, 200_000, 0), "200,000 rules do not fit into 1 MiB");
        assert!(!compiler.surely_fits(1, u64::MAX, 0));
        assert!(!Compiler::new(1, Vec::new()).surely_fits(16, 100, 0), "16 lists can form 65,536 groups");
        assert!(!Compiler::new(1, Vec::new()).surely_fits(64, 100, 0));
        let mut one = Compiler::new(1, vec!["a".into()]);
        one.add_list(0, false, &b"||a.com^\n"[..]).unwrap();
        let mut compiler = Compiler::new(1, vec!["a".into()]);
        assert!(compiler.keep(one.build().unwrap(), &[Some(0)]));
        assert!(!compiler.surely_fits(63, 100, 0), "63 lists double the one known group 63 times");
    }

    /// Without its text, a list whose expression is left out could only be
    /// downloaded again, over and over.
    #[test]
    fn a_set_surely_fits_only_with_room_for_every_expression() {
        let rule = "/(.?){400}first/";
        let bytes = inspect_list(rule.as_bytes()).unwrap().count.regex_bytes;
        assert_eq!(bytes, size(rule).unwrap() as u64);
        let room = MAX_SIZE as u64;
        let mut compiler = Compiler::new(1, vec!["a".into()]);
        for (new, expected) in [(room, true), (room + 1, false), (u64::MAX, false)] {
            let fits = compiler.surely_fits(1, 1, new);
            assert_eq!(fits, expected, "{new} bytes of expressions fit: {fits} | expected: {expected}");
        }
        compiler.add_list(0, false, rule.as_bytes()).unwrap();
        assert!(compiler.surely_fits(1, 1, room - bytes), "no room beside the known expression");
        assert!(!compiler.surely_fits(1, 1, room - bytes + 1), "the known expression takes no room");
    }

    /// `count` random rules of every kind for up to `hosts` names.
    fn random_list(number: &mut impl FnMut() -> u64, count: usize, hosts: u64) -> String {
        const FORMS: [(&str, &str); 8] = [
            ("||*-", "^"),
            ("@@||a*.", "^"),
            ("||", "^"),
            ("|", "^"),
            ("||*.", "^"),
            ("@@||", "^"),
            ("||", "^$important"),
            ("@@|", "^$important"),
        ];
        let line = |_| {
            let (before, after) = FORMS[number() as usize % FORMS.len()];
            format!("{before}host{}.example{after}\n", number() % hosts)
        };
        (0..count).map(line).collect()
    }

    #[test]
    fn kept_lists_give_the_same_file_as_lists_that_are_read() {
        let mut number = random_numbers();
        // Many, some and hardly any names that lists share.
        for hosts in [50, 5_000, 1_000_000] {
            let old: Vec<String> = (0..4).map(|_| random_list(&mut number, 3_000, hosts)).collect();
            let mut first = Compiler::new(5, (0..4).map(|n| format!("list{n}")).collect());
            for (n, list) in old.iter().enumerate() {
                first.add_list(n as u8, n == 3, list.as_bytes()).unwrap();
            }
            let first = first.plan().unwrap().into_bytes().unwrap();
            let first = || DomainSet::from_bytes(first.clone().into()).unwrap();
            // List 0 leaves, 1 and 3 get other places, 2 changes, and one is new.
            let (changed, new) =
                (random_list(&mut number, 3_000, hosts), random_list(&mut number, 3_000, hosts));
            let ids = || ["list3", "list2", "new", "list1"].map(str::to_owned).to_vec();
            let (mut full, mut quick) = (Compiler::new(5, ids()), Compiler::new(6, ids()));
            assert!(quick.keep(first(), &[None, Some(3), None, Some(0)]));
            for (n, list) in [(1, &changed), (2, &new)] {
                full.add_list(n, false, list.as_bytes()).unwrap();
                quick.add_list(n, false, list.as_bytes()).unwrap();
            }
            full.add_list(0, true, old[3].as_bytes()).unwrap();
            full.add_list(3, false, old[1].as_bytes()).unwrap();
            let bytes = |compiler: Compiler| compiler.plan().unwrap().into_bytes().unwrap();
            assert!(bytes(quick) == bytes(full), "{hosts} hosts: the files differ");

            let mut nothing = Compiler::new(6, Vec::new());
            assert!(nothing.keep(first(), &[None; 4]));
            assert!(nothing.build().unwrap().is_empty(), "lists without a place are still there");
        }
    }

    #[test]
    fn settled_runs_are_sorted_without_duplicates() {
        let mut run = Run { list: 0, keys: vec![3, 1, 3, 2, 1] };
        run.settle();
        assert_eq!(run.keys, [3, 2, 1]);
    }

    /// Without room for a new group, its domain keeps the first of its lists.
    #[test]
    fn groups_of_lists_beyond_the_limit_keep_one_list() {
        // No domain is in a single list, so no such group exists beforehand.
        let groups = || (3u64..).filter(|mask| !mask.is_power_of_two()).take(MAX_COMBOS + 100);
        let mut compiler = Compiler::new(1, (0..64).map(|n| format!("list{n}")).collect());
        for mask in groups() {
            let domain = format!("host{mask}.example");
            for list in (0..64).filter(|list| mask >> list & 1 == 1) {
                let rule = Rule {
                    domain: &domain,
                    scope: Scope::Suffix,
                    allow: false,
                    important: false,
                    cancels: false,
                };
                compiler.add_rule(list, rule);
            }
        }
        let set = compiler.build().unwrap();
        let mut shortened = 0;
        for mask in groups() {
            let lists = set.lookup(format!("host{mask}.example").as_bytes(), ALL).map_or(0, |hit| hit.lists);
            let first = mask & mask.wrapping_neg();
            assert!(lists == mask || lists == first, "lists: {lists:b} | expected: {mask:b} or {first:b}");
            shortened += usize::from(lists != mask);
        }
        let mut next = Compiler::new(1, Vec::new());
        assert!(!next.keep(set, &[None; 64]), "kept a set that has forgotten lists");
        // The single lists take 64 of the places.
        assert_eq!(shortened, 164, "domains with one list left");
    }

    /// Single lists that are among the groups already need no new place, so the
    /// count of groups ends below the most that there can be.
    #[test]
    fn a_set_that_forgot_lists_cannot_be_kept_whatever_its_count() {
        let mut compiler = Compiler::new(1, (0..17).map(|n| format!("list{n}")).collect());
        for mask in 1u64..70_000 {
            let domain = format!("host{mask}.example");
            let rule = Rule {
                domain: &domain,
                scope: Scope::Suffix,
                allow: false,
                important: false,
                cancels: false,
            };
            (0..17).filter(|list| mask >> list & 1 == 1).for_each(|list| compiler.add_rule(list, rule));
        }
        let plan = compiler.plan().unwrap();
        assert!(!plan.can_be_kept(), "a plan with forgotten lists can be kept | expected: it cannot");
        let set = DomainSet::from_bytes(plan.into_bytes().unwrap().into()).unwrap();
        let groups = set.combos().len();
        assert!(groups < MAX_COMBOS, "{groups} groups | expected: fewer than {MAX_COMBOS}");
        assert!(!set.can_be_kept(), "a set with forgotten lists can be kept | expected: it cannot");
        assert!(!Compiler::new(1, Vec::new()).keep(set, &[None; 17]), "kept a set with forgotten lists");
    }

    #[test]
    fn a_set_that_dropped_an_expression_cannot_be_kept() {
        let lists = ["/(.?){400}first/", "/(.?){400}second/", "/(.?){400}third/"];
        let sizes = lists.map(|rule| size(rule).unwrap());
        assert!(sizes.iter().all(|bytes| *bytes <= MAX_SIZE), "{sizes:?} | expected: each fits alone");
        assert!(sizes.iter().sum::<usize>() > MAX_SIZE, "{sizes:?} | expected: not all together");
        let set = compile(&lists);
        assert_eq!(set.len(), 2);
        assert!(!set.can_be_kept(), "a set without one of its expressions can be kept");
        assert!(compile(&lists[..2]).can_be_kept(), "a set with all its expressions cannot be kept");
    }

    #[test]
    fn exactly_as_many_groups_as_fit_are_all_kept() {
        let mut combos = Combos::default();
        (1..=MAX_COMBOS as u64).for_each(|mask| combos.add(mask));
        for mask in 1..=MAX_COMBOS as u64 {
            assert_eq!(combos.masks[usize::from(combos.index(mask))], mask);
        }
    }

    #[test]
    fn the_checksum_covers_only_what_was_written() {
        let mut room = [0; 4];
        let mut out = Checksummed { out: &mut room[..], checksum: Xxh3::with_seed(0) };
        assert_eq!(out.write(b"abcdef").unwrap(), 4);
        assert_eq!(out.checksum.digest(), xxh3_64_with_seed(b"abcd", 0));
    }

    #[test]
    fn counting_agrees_with_adding() {
        let list = b"||a.com^\n||a.com^\n# comment\n0.0.0.0 b.com c.com\nx.com##.ad\n\xff\xfe\n@@||d.com^";
        let expected = ListCount { domains: 5, skipped: 2, is_list: true, regex_bytes: 0 };
        assert_eq!(inspect_list(&list[..]).unwrap().count, expected);
        assert_eq!(Compiler::new(0, vec!["a".into()]).add_list(0, false, &list[..]).unwrap(), expected);
    }

    #[test]
    fn damaged_files_are_rejected_without_panicking() {
        let mut compiler = Compiler::new(3, vec!["a".into(), "b".into()]);
        compiler.add_rule(
            0,
            Rule { domain: "x.com", scope: Scope::Suffix, allow: false, important: false, cancels: false },
        );
        let bytes = compiler.plan().unwrap().into_bytes().unwrap();
        assert!(DomainSet::from_bytes(bytes.clone().into()).is_ok());
        for at in 0..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[at] ^= 0x41;
            // The list count is informative and the seed only changes hashes.
            if !(12..24).contains(&at) {
                assert!(DomainSet::from_bytes(damaged.into()).is_err(), "byte {at}");
            }
            assert!(DomainSet::from_bytes(bytes[..at].into()).is_err(), "length {at}");
        }
    }

    /// Writes `values` over the file and makes the checksum fit again.
    fn forge(bytes: &[u8], values: &[(usize, &[u8])]) -> Result<DomainSet, FormatError> {
        let mut bytes = bytes.to_vec();
        for (at, value) in values {
            bytes[*at..at + value.len()].copy_from_slice(value);
        }
        let checksum = xxh3_64_with_seed(&bytes[CHECKSUM_AT + 8..], 0);
        bytes[CHECKSUM_AT..CHECKSUM_AT + 8].copy_from_slice(&checksum.to_le_bytes());
        DomainSet::from_bytes(bytes.into())
    }

    /// 100 blocked names in three groups of lists, in four buckets, and two
    /// patterns.
    fn intact_file() -> Vec<u8> {
        let mut compiler = Compiler::new(3, vec!["a".into(), "b".into()]);
        for n in 0..100 {
            let domain = format!("host{n}.example");
            let rule = Rule {
                domain: &domain,
                scope: Scope::Suffix,
                allow: false,
                important: false,
                cancels: false,
            };
            (0..2).filter(|list| (n % 3 + 1) >> list & 1 == 1).for_each(|list| compiler.add_rule(list, rule));
        }
        compiler.add_list(1, false, &b"||ho*1.example^\n||a*.b.example^"[..]).unwrap();
        compiler.plan().unwrap().into_bytes().unwrap()
    }

    #[test]
    fn hostile_files_are_rejected_for_the_right_reason() {
        const SECTION: usize = 32 + 3 * 24;
        const TAIL: usize = SECTION + 24;
        const PATTERNS: usize = HEADER_LEN - 24;
        const DIRECTORY: usize = HEADER_LEN + 100 * 8;
        let bytes = intact_file();
        assert_eq!(forge(&bytes, &[]).unwrap().len(), 102);
        let pattern =
            usize::try_from(u64::from_le_bytes(*bytes[PATTERNS + 8..].first_chunk().unwrap())).unwrap();
        let max = &u64::MAX.to_le_bytes()[..];
        for (at, value, expected) in [
            (SECTION, max, "out of range"),
            (SECTION, &101u64.to_le_bytes(), "directory out of order"),
            (SECTION + 8, &33u64.to_le_bytes(), "too many buckets"),
            (SECTION + 8, max, "out of range|too many buckets"),
            (SECTION + 8, &32u64.to_le_bytes(), "directory out of range"),
            (SECTION + 16, max, "out of range"),
            (SECTION + 16, &(bytes.len() as u64 - 8).to_le_bytes(), "section out of range"),
            (TAIL, max, "out of range"),
            (TAIL, &2u64.to_le_bytes(), "combo out of range"),
            (TAIL + 8, max, "out of range"),
            (TAIL + 16, max, "out of range"),
            (TAIL + 24, max, "out of range"),
            (PATTERNS, max, "out of range|patterns"),
            (PATTERNS, &3u64.to_le_bytes(), "patterns"),
            (PATTERNS + 8, max, "out of range|patterns"),
            (pattern, max, "patterns"),
            (pattern + 16, max, "patterns"),
            (pattern + 17, &[4], "patterns"),
            (bytes.len() - 1, &[0xff], "patterns"),
            (HEADER_LEN + 7, &[3], "combo out of range"),
            (DIRECTORY, &[1], "directory out of order"),
            (DIRECTORY + 4, &[101], "directory out of order"),
            (DIRECTORY + 8, &[0; 4], "directory out of order"),
            (DIRECTORY + 16, &[99], "directory out of order"),
            (DIRECTORY + 16, &[101], "directory out of order"),
        ] {
            let error = forge(&bytes, &[(at, value)]).map_err(|error| error.to_string());
            let error = error.expect_err(&format!("{value:?} at byte {at} was accepted"));
            assert!(
                expected.split('|').any(|part| error.contains(part)),
                "{value:?} at byte {at}: {error} | expected: {expected}"
            );
        }
    }

    #[test]
    fn files_of_an_earlier_format_are_refused() {
        let error = forge(&intact_file(), &[(8, &5u32.to_le_bytes())]).unwrap_err().to_string();
        assert!(error.contains("different format version"), "{error}");
        // An empty set of version 5 is shorter than the header of this one.
        let mut old = vec![0; HEADER_LEN - 8];
        old[..8].copy_from_slice(&MAGIC);
        old[8..12].copy_from_slice(&5u32.to_le_bytes());
        assert!(DomainSet::from_bytes(old.into()).is_err(), "a short file of version 5 was accepted");
    }

    /// Like the fuzz target `domain_set`, but part of every test run.
    #[test]
    fn forged_files_never_panic() {
        let bytes = intact_file();
        let mut number = random_numbers();
        let mut accepted = 0;
        for _ in 0..20_000 {
            let at = number() as usize % (bytes.len() - 8);
            // Small numbers get further than large ones.
            let value = (number() >> (number() % 64)).to_le_bytes();
            let length = [1, 4, 8][number() as usize % 3];
            let Ok(set) = forge(&bytes, &[(at, &value[..length])]) else { continue };
            accepted += 1;
            for n in 0..100 {
                let name = format!("host{n}.example");
                if let Some(hit) = set.lookup(name.as_bytes(), ALL) {
                    set.rule(&hit, &name);
                }
            }
        }
        assert!(accepted > 1_000, "accepted files: {accepted} | expected: more than 1000");
    }

    #[test]
    fn overlong_lines_are_skipped() {
        let mut compiler = Compiler::new(3, vec!["a".into()]);
        let text = format!("{}\n||ok.com^\n", "a".repeat(MAX_LINE * 3));
        let count = compiler.add_list(0, false, io::BufReader::with_capacity(16, text.as_bytes())).unwrap();
        assert_eq!(count, ListCount { domains: 1, skipped: 1, is_list: true, regex_bytes: 0 });
    }

    fn inspect(text: &str, buffer: usize) -> Inspection {
        inspect_list(io::BufReader::with_capacity(buffer, text.as_bytes())).unwrap()
    }

    #[test]
    fn hashes_change_only_with_the_rules_they_stand_for() {
        let list = "! v1\n# v1\n||a.com^\nb.com##.ad\n/banner/*$script\n0.0.0.0 c.com\n#\nd.com\n";
        let before = inspect(list, 100);
        // Lines split at every place must give the same hashes.
        for size in 1..60 {
            assert_eq!(inspect(list, size), before, "read in parts of {size} bytes");
        }
        for (what, from, to, domains, urls) in [
            ("a comment", "! v1", "! version 2", false, false),
            ("a comment of a hosts file", "# v1", "# version 2\n#\t3", false, false),
            ("a domain rule", "||a.com^", "||z.com^", true, false),
            ("a domain in a hosts file", "c.com", "c.com e.com", true, false),
            ("one domain less", "d.com\n", "", true, false),
            ("a cosmetic rule", ".ad", ".ae", false, true),
            ("a URL rule", "$script", "", false, true),
            ("a commented rule", "#\n", "#/x/\n", false, true),
            // DNS cannot decide by the kind of request, so another part applies it.
            ("only subdomains", "||a.com^", "||*.a.com^", true, true),
            ("an option", "||a.com^", "||a.com^$third-party", true, true),
            ("a cancelled rule", "d.com\n", "d.com\n||a.com^$badfilter\n", true, true),
            ("an exception", "||a.com^", "@@||a.com^", true, true),
        ] {
            let after = inspect(&list.replacen(from, to, 1), 100);
            let changed = (after.domain_hash != before.domain_hash, after.url_hash != before.url_hash);
            assert_eq!(changed, (domains, urls), "(domain hash, URL hash) changed with {what}");
        }
    }

    /// The hash covers the lines that the proxy gets, and it uses `is_domain_rule`.
    #[test]
    fn the_url_hash_leaves_out_exactly_the_rules_of_the_core() {
        let empty = inspect("", 10).url_hash;
        assert_eq!(empty, url_hash_of_nothing());
        for line in [
            "||a.com^",
            "  ||a.com^\r",
            "||a.com^|",
            "||*.a.com^",
            "||a*.b.com^",
            "||a..com^",
            "-ads.a.com",
            "||*^",
            "||1.2.3.4^",
            "||a.com^$important",
            "|a.com^",
            "@@||a.com^",
            "a.com",
            "*.a.com",
            "a.com # note",
            "0.0.0.0 a.com",
            "0.0.0.0 a.com *",
            "address=/a.com/",
            "localhost",
            "-ad-banner.",
            "\u{feff}||a.com^",
        ] {
            let (is_left_out, expected) = (inspect(line, 10).url_hash == empty, is_domain_rule(line));
            assert_eq!(is_left_out, expected, "{line:?} is left out: {is_left_out} | expected: {expected}");
        }
    }

    #[test]
    fn hashes_cover_the_end_of_overlong_lines() {
        let list = |end: &str| format!("/{}{end}\n||a.com^\n", "x".repeat(MAX_LINE * 2));
        let before = inspect(&list("a"), 100);
        assert_eq!(inspect(&list("a"), 9000), before);
        assert_ne!(inspect(&list("b"), 100).url_hash, before.url_hash);
    }

    #[test]
    fn web_pages_and_other_texts_are_not_lists() {
        let long_page = format!("<html>{}\n||x^$script\n", "a".repeat(MAX_LINE * 3));
        let spaces = " ".repeat(MAX_LINE * 3);
        for (text, expected) in [
            ("||ads.example^", true),
            ("x.example##.ad", true),
            ("! note\n\n||x.example/ads/*", true),
            ("@@||x.example^$script\r\n", true),
            ("\u{feff}! note\n##.ad\n", true),
            ("-ad-banner.\n<x>\n##.ad", true),
            ("", false),
            ("Service unavailable\n", false),
            ("<!doctype html><p>||x^", false),
            ("<!doctype html>\n||x^$script\n#a##b", false),
            ("\n \r\n\t <html>\n##.ad", false),
            ("\u{feff}<html>\n##.ad", false),
            // Style sheets and scripts of a page have lines that look like rules.
            ("<!doctype html>\n<style>\n.container\n</style>", false),
            ("<html>\n||x.example^\n", false),
            (&long_page, false),
            (&format!("{spaces}\n<html>\n##.ad"), false),
        ] {
            for size in [1, 7, 8192] {
                let count = inspect(text, size).count;
                let start: String = text.chars().take(40).collect();
                assert_eq!(count.is_list, expected, "{start:?} is a list, read in parts of {size} bytes");
            }
        }
    }
}
