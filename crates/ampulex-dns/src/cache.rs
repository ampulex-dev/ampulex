//! Answer cache bounded in bytes. Answers lie one after another in segments, so
//! an entry costs little more than its message. When the cache is full, the
//! oldest segment goes, and entries hit since they were written move to the
//! newest one. A hit only sets a flag, so one-time names leave before popular ones.

use crate::wire::{Answer, HEADER, Query};
use ampulex_platform::lock;
use hashbrown::HashTable;
use std::{
    borrow::Borrow,
    collections::VecDeque,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;
use xxhash_rust::xxh3::xxh3_64_with_seed;

/// Small enough for a router, large enough that threads rarely meet.
const SHARDS: usize = 8;
/// A little below 16 KiB, so that it fits into a size class of musl's allocator.
const MAX_SEGMENT: usize = (16 << 10) - 64;
/// Hits after which a name is worth refreshing before it expires.
const POPULAR: u8 = 3;
/// Segments that one insert may search for entries without a hit. When a burst
/// hit them all, the oldest go anyway, so that no query waits for long.
const MAX_SEARCHED: usize = 8;

/// A name of 253 characters in wire form, type, class, pool and flags.
const MAX_KEY: usize = 255 + 4 + POOL + 1;
/// The bytes of the number of a pool.
const POOL: usize = size_of::<u32>();
/// The flag of a key with the number of a pool. Without it, there is none, so
/// that answers of the first pool take no more room.
const HAS_POOL: u8 = 4;

/// Everything that makes two queries interchangeable: the question as it stands
/// in a message, in lowercase, the pool if it is not the first one, then a byte
/// of flags. Made without allocating.
pub struct Question {
    bytes: [u8; MAX_KEY],
    length: usize,
}

impl Question {
    pub fn new(query: &Query, pool: usize) -> Self {
        let mut bytes = [0; MAX_KEY];
        let name = query.name.as_bytes();
        let mut length = 0;
        if !name.is_empty() {
            // Every dot, and one before the name, becomes the length of its label.
            bytes[1..=name.len()].copy_from_slice(name);
            length = 1 + name.len();
            let mut dot = 0;
            for at in 1..length {
                if bytes[at] == b'.' {
                    bytes[dot] = (at - dot - 1) as u8;
                    dot = at;
                }
            }
            bytes[dot] = (length - dot - 1) as u8;
        }
        // The empty label at the end is already zero.
        length += 1;
        for part in [query.qtype.to_be_bytes(), query.qclass.to_be_bytes()] {
            bytes[length..length + part.len()].copy_from_slice(&part);
            length += part.len();
        }
        let mut flags = u8::from(query.dnssec_ok()) | u8::from(query.checking_disabled) << 1;
        if pool != 0 {
            flags |= HAS_POOL;
            bytes[length..length + POOL].copy_from_slice(&(pool as u32).to_be_bytes());
            length += POOL;
        }
        bytes[length] = flags;
        length += 1;
        Self { bytes, length }
    }

    pub fn as_key(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

/// A [`Question`] to keep.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Key(Arc<[u8]>);

impl From<&Question> for Key {
    fn from(question: &Question) -> Self {
        Self(question.as_key().into())
    }
}

impl Borrow<[u8]> for Key {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

/// A key taken apart, which a lookup does only once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Parts<'a> {
    question: &'a [u8],
    /// 0 without [`HAS_POOL`].
    pool: u32,
    flags: u8,
}

impl<'a> Parts<'a> {
    fn of_key(key: &'a [u8]) -> Option<Self> {
        let (&flags, question) = key.split_last()?;
        if flags & HAS_POOL == 0 {
            return Some(Self { question, pool: 0, flags });
        }
        let (question, pool) = question.split_last_chunk::<POOL>()?;
        Some(Self { question, pool: u32::from_be_bytes(*pool), flags })
    }

    /// The key of an entry.
    fn of_entry(meta: Meta, stored: &'a [u8]) -> Self {
        let (message, pool) = split_stored(meta, stored);
        Self { question: question_of(message), pool, flags: meta.flags() }
    }

    fn hash(self, seed: u64) -> u64 {
        xxh3_64_with_seed(self.question, seed ^ u64::from(self.flags) ^ u64::from(self.pool) << 8)
    }
}

/// What stands before each message.
#[derive(Clone, Copy)]
struct Meta {
    /// Tenths of a second since the cache was made.
    stored: u32,
    ttl: u32,
    length: u16,
    state: u8,
    /// The response code, and the flags of the key above it.
    code: u8,
}

const META: usize = 12;
const VISITED: u8 = 1;
const REFRESHING: u8 = 2;
const HAS_CNAME: u8 = 4;
/// Replaced or expired; the segment still has it.
const DEAD: u8 = 8;
/// The upper half of `state` counts hits.
const HITS_SHIFT: u8 = 4;
const MAX_HITS: u8 = 15;

impl Meta {
    fn from_bytes([a, b, c, d, e, f, g, h, i, j, state, code]: [u8; META]) -> Self {
        Self {
            stored: u32::from_le_bytes([a, b, c, d]),
            ttl: u32::from_le_bytes([e, f, g, h]),
            length: u16::from_le_bytes([i, j]),
            state,
            code,
        }
    }

    fn to_bytes(self) -> [u8; META] {
        let ([a, b, c, d], [e, f, g, h]) = (self.stored.to_le_bytes(), self.ttl.to_le_bytes());
        let [i, j] = self.length.to_le_bytes();
        [a, b, c, d, e, f, g, h, i, j, self.state, self.code]
    }

    fn size(self) -> usize {
        META + usize::from(self.length)
    }

    fn hits(self) -> u8 {
        self.state >> HITS_SHIFT
    }

    fn flags(self) -> u8 {
        self.code >> 4
    }
}

/// The entry that starts at `at`: what stands before the message, and the message
/// with the number of its pool behind it, if it has one.
fn entry_at(segment: &[u8], at: usize) -> Option<(Meta, &[u8])> {
    let (meta, rest) = segment.get(at..)?.split_first_chunk::<META>()?;
    let meta = Meta::from_bytes(*meta);
    Some((meta, rest.get(..usize::from(meta.length))?))
}

/// The message of an entry, and its pool.
fn split_stored(meta: Meta, stored: &[u8]) -> (&[u8], u32) {
    if meta.flags() & HAS_POOL == 0 {
        return (stored, 0);
    }
    stored
        .split_last_chunk::<POOL>()
        .map_or((stored, 0), |(message, pool)| (message, u32::from_be_bytes(*pool)))
}

/// The question of a stored message, which was checked when it was stored.
fn question_of(message: &[u8]) -> &[u8] {
    let mut end = HEADER;
    while let Some(&length @ 1..) = message.get(end) {
        end += 1 + usize::from(length);
    }
    message.get(HEADER..end + 5).unwrap_or_default()
}

/// What the cache knows about an answer besides its message.
#[derive(Clone, Copy, Debug)]
pub struct Cached {
    pub code: u8,
    pub has_cname: bool,
    /// Seconds since it was stored.
    pub age: u32,
    /// Seconds since it expired.
    pub expired: Option<u32>,
    /// The caller should refresh this entry now, for a reason in [`Refresh`].
    /// Reported once for each stored answer.
    pub refresh: bool,
}

/// What the caller wants to refresh. Without a refresh, the one report of an
/// entry would be lost.
#[derive(Clone, Copy, Debug, Default)]
pub struct Refresh {
    /// Popular entries that expire soon.
    pub popular: bool,
    pub expired: bool,
}

/// Which entries of the oldest segment move to the newest one.
#[derive(Clone, Copy, PartialEq)]
enum Keep {
    All,
    /// Those with a hit since they were written or moved.
    Hit,
    None,
}

struct Shard {
    /// Places of entries: the number of the segment, then the offset in it.
    index: HashTable<u32>,
    /// Oldest first.
    segments: VecDeque<Vec<u8>>,
    /// The number of the oldest segment. It wraps, so only differences count.
    first: u16,
    /// Capacity of all segments.
    allocated: usize,
    /// Bytes of dead entries.
    dead: usize,
    limit: usize,
    seed: u64,
}

fn place(number: u16, at: usize) -> u32 {
    u32::from(number) << 16 | at as u32
}

/// Position in the list of segments and offset of a place.
fn locate(place: u32, first: u16) -> (usize, usize) {
    (((place >> 16) as u16).wrapping_sub(first).into(), (place & 0xffff) as usize)
}

/// Finds the hash of an entry again when the index grows.
fn hash_places(segments: &VecDeque<Vec<u8>>, first: u16, seed: u64) -> impl Fn(&u32) -> u64 {
    move |&place| {
        let (segment, at) = locate(place, first);
        let entry = segments.get(segment).and_then(|segment| entry_at(segment, at));
        entry.map_or(0, |(meta, stored)| Parts::of_entry(meta, stored).hash(seed))
    }
}

impl Shard {
    fn new(limit: usize, seed: u64) -> Self {
        let (index, segments) = (HashTable::new(), VecDeque::new());
        Self { index, segments, first: 0, allocated: 0, dead: 0, limit, seed }
    }

    /// Everything the shard holds in memory.
    fn used(&self) -> usize {
        let list = self.segments.capacity() * size_of::<Vec<u8>>();
        self.allocated + list + self.index.allocation_size()
    }

    /// Small caches have small segments, because one leaves at a time.
    fn segment_size(&self) -> usize {
        (self.limit / 16).clamp(1 << 10, MAX_SEGMENT)
    }

    fn entry(&self, place: u32) -> Option<(Meta, &[u8])> {
        let (segment, at) = locate(place, self.first);
        entry_at(self.segments.get(segment)?, at)
    }

    /// Changes an entry, whose size must stay the same.
    fn write(&mut self, place: u32, meta: Meta, message: Option<&[u8]>) {
        let (segment, at) = locate(place, self.first);
        let Some(room) = self.segments.get_mut(segment).and_then(|s| s.get_mut(at..at + meta.size())) else {
            return;
        };
        let (head, body) = room.split_at_mut(META);
        head.copy_from_slice(&meta.to_bytes());
        if let Some(message) = message {
            body.copy_from_slice(message);
        }
    }

    fn find(&self, hash: u64, key: Parts<'_>) -> Option<u32> {
        let Parts { question, pool, flags } = key;
        let is_same = |&place: &u32| {
            self.entry(place).is_some_and(|(meta, stored)| {
                meta.flags() == flags
                    && stored.get(HEADER..HEADER + question.len()) == Some(question)
                    && (pool == 0 || split_stored(meta, stored).1 == pool)
            })
        };
        self.index.find(hash, is_same).copied()
    }

    fn remove(&mut self, hash: u64, place: u32) {
        if let Ok(occupied) = self.index.find_entry(hash, |&p| p == place) {
            occupied.remove();
        }
        if self.index.is_empty() {
            *self = Self::new(self.limit, self.seed);
        } else if let Some((mut meta, _)) = self.entry(place) {
            meta.state |= DEAD;
            self.write(place, meta, None);
            self.dead += meta.size();
        }
    }

    fn has_room(&self, size: usize) -> bool {
        self.segments.back().is_some_and(|s| s.capacity() - s.len() >= size)
    }

    fn add_segment(&mut self, size: usize) {
        let segment = Vec::with_capacity(size.max(self.segment_size()));
        self.allocated += segment.capacity();
        self.segments.push_back(segment);
    }

    /// Appends to the newest segment, which must have room. Returns the place.
    fn append(&mut self, meta: Meta, message: &[u8]) -> u32 {
        let newest = self.first.wrapping_add(self.segments.len() as u16).wrapping_sub(1);
        let Some(segment) = self.segments.back_mut() else { return 0 };
        let place = place(newest, segment.len());
        segment.extend_from_slice(&meta.to_bytes());
        segment.extend_from_slice(message);
        place
    }

    /// Frees the oldest segment.
    fn reclaim(&mut self, keep: Keep) {
        let Some(old) = self.segments.pop_front() else { return };
        let number = self.first;
        self.first = number.wrapping_add(1);
        self.allocated -= old.capacity();
        let mut at = 0;
        while let Some((mut meta, message)) = entry_at(&old, at) {
            let place = place(number, at);
            at += meta.size();
            if meta.state & DEAD != 0 {
                self.dead -= meta.size();
                continue;
            }
            let hash = Parts::of_entry(meta, message).hash(self.seed);
            let is_kept = match keep {
                Keep::All => true,
                Keep::Hit => meta.state & VISITED != 0,
                Keep::None => false,
            };
            let new = is_kept.then(|| {
                if keep == Keep::Hit {
                    meta.state &= !VISITED;
                }
                if !self.has_room(meta.size()) {
                    self.add_segment(meta.size());
                }
                self.append(meta, message)
            });
            if let Ok(mut occupied) = self.index.find_entry(hash, |&p| p == place) {
                match new {
                    Some(new) => *occupied.get_mut() = new,
                    None => drop(occupied.remove()),
                }
            }
        }
    }

    /// Reserves everything that one more entry needs, so that `used` does not
    /// grow when it is written.
    fn reserve(&mut self) {
        let hash_place = hash_places(&self.segments, self.first, self.seed);
        self.index.reserve(1, hash_place);
        self.segments.reserve(1);
    }

    /// Makes room for an entry in the newest segment. The work has a bound: at
    /// most `MAX_SEARCHED` segments are searched for entries without a hit.
    fn make_room(&mut self, size: usize) {
        let wanted = size.max(self.segment_size());
        self.reserve();
        if !self.has_room(size) && self.dead > wanted + self.allocated / 8 {
            self.reclaim(Keep::All);
        }
        let mut searched = 0;
        loop {
            let missing = if self.has_room(size) { 0 } else { wanted };
            if self.used() + missing <= self.limit {
                break;
            }
            if self.segments.is_empty() {
                // What is left belongs to the index of a much larger cache.
                *self = Self::new(self.limit, self.seed);
                self.reserve();
                break;
            }
            self.reclaim(if searched < MAX_SEARCHED { Keep::Hit } else { Keep::None });
            searched += 1;
        }
        if !self.has_room(size) {
            self.add_segment(size);
        }
    }

    fn insert(&mut self, hash: u64, key: Parts<'_>, mut meta: Meta, message: &[u8]) {
        if let Some(place) = self.find(hash, key)
            && let Some((old, _)) = self.entry(place)
        {
            // Someone asked again, so it has earned to stay for a while.
            meta.state |= VISITED | (old.hits() / 2) << HITS_SHIFT;
            if old.length == meta.length {
                return self.write(place, meta, Some(message));
            }
            self.remove(hash, place);
        }
        // Room for the index and the list of segments, too.
        if meta.size().max(self.segment_size()) + self.segment_size() > self.limit {
            return;
        }
        self.make_room(meta.size());
        let place = self.append(meta, message);
        let hash_place = hash_places(&self.segments, self.first, self.seed);
        self.index.insert_unique(hash, place, hash_place);
    }

    fn resize(&mut self, limit: usize) {
        self.limit = limit;
        while self.used() > self.limit && !self.segments.is_empty() {
            self.reclaim(Keep::Hit);
        }
        if self.index.is_empty() {
            *self = Self::new(self.limit, self.seed);
        }
    }
}

/// How often the cache had been cleared when a resolution began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Generation(u64);

pub struct Cache {
    shards: [Mutex<Shard>; SHARDS],
    cleared: AtomicU64,
    seed: u64,
    epoch: Instant,
}

/// The limit of one shard. Places can tell 65,536 segments apart; half of that
/// is a cache of 4 GiB.
fn shard_limit(limit: usize) -> usize {
    (limit / SHARDS).min(usize::from(u16::MAX) / 2 * MAX_SEGMENT)
}

impl Cache {
    pub fn new(limit: usize, seed: u64) -> Self {
        let shards = std::array::from_fn(|_| Mutex::new(Shard::new(shard_limit(limit), seed)));
        Self { shards, cleared: AtomicU64::new(0), seed, epoch: Instant::now() }
    }

    fn shard(&self, hash: u64) -> MutexGuard<'_, Shard> {
        // The index uses the lowest and the highest bits.
        lock(&self.shards[(hash >> 48) as usize % SHARDS])
    }

    /// In tenths of a second.
    fn now(&self) -> u32 {
        (self.epoch.elapsed().as_millis() / 100).min(u32::MAX.into()) as u32
    }

    /// Take this before a resolution and pass it to [`Self::insert`].
    pub fn generation(&self) -> Generation {
        Generation(self.cleared.load(Ordering::Acquire))
    }

    /// Replaces the contents of `message` with the stored answer. `key` comes
    /// from a [`Question`]. `stale` is how long after expiry an answer may
    /// still be returned.
    pub fn get(&self, key: &[u8], stale: u32, wanted: Refresh, message: &mut Vec<u8>) -> Option<Cached> {
        let key = Parts::of_key(key)?;
        let hash = key.hash(self.seed);
        let now = self.now();
        let mut shard = self.shard(hash);
        let place = shard.find(hash, key)?;
        let (mut meta, stored) = shard.entry(place)?;
        let age = now.saturating_sub(meta.stored) / 10;
        let expired = age.checked_sub(meta.ttl);
        if expired.is_some_and(|since| since >= stale) {
            shard.remove(hash, place);
            return None;
        }
        message.clear();
        message.extend_from_slice(split_stored(meta, stored).0);
        let hits = (meta.hits() + 1).min(MAX_HITS);
        let nearly_expired = meta.ttl >= 10 && meta.ttl - age.min(meta.ttl) <= meta.ttl / 10;
        let is_due = match expired {
            Some(_) => wanted.expired,
            None => wanted.popular && nearly_expired && hits >= POPULAR,
        };
        let refresh = is_due && meta.state & REFRESHING == 0;
        let marks = VISITED | if refresh { REFRESHING } else { 0 };
        meta.state = meta.state & (REFRESHING | HAS_CNAME) | marks | hits << HITS_SHIFT;
        shard.write(place, meta, None);
        let (code, has_cname) = (meta.code & 0xf, meta.state & HAS_CNAME != 0);
        Some(Cached { code, has_cname, age, expired, refresh })
    }

    /// Stores an answer, unless the cache was cleared since `generation`.
    pub fn insert(&self, key: &[u8], answer: &Answer, generation: Generation) {
        if answer.ttl == 0 || answer.truncated {
            return;
        }
        let Some(key) = Parts::of_key(key) else { return };
        let Parts { question, pool, flags } = key;
        // The question in the message serves as the key, so it must look like it.
        let place = HEADER..HEADER + question.len();
        let Some(own) = answer.message.get(place.clone()) else { return };
        let mut changed = Vec::new();
        let stored = if own == question && pool == 0 {
            &*answer.message
        } else if own.eq_ignore_ascii_case(question) {
            changed.reserve_exact(answer.message.len() + POOL);
            changed.extend_from_slice(&answer.message);
            changed[place].copy_from_slice(question);
            if pool != 0 {
                changed.extend_from_slice(&pool.to_be_bytes());
            }
            &changed
        } else {
            return;
        };
        let Ok(length) = u16::try_from(stored.len()) else { return };
        let meta = Meta {
            stored: self.now(),
            ttl: answer.ttl,
            length,
            state: if answer.has_cname { HAS_CNAME } else { 0 },
            code: answer.code & 0xf | flags << 4,
        };
        let hash = key.hash(self.seed);
        let mut shard = self.shard(hash);
        // Checked under the lock: `clear` counts first and empties each shard
        // later, so it also removes what is stored before the count is seen.
        if self.generation() == generation {
            shard.insert(hash, key, meta, stored);
        }
    }

    /// Changes the size, evicting entries when it shrinks.
    pub fn resize(&self, limit: usize) {
        for shard in &self.shards {
            lock(shard).resize(shard_limit(limit));
        }
    }

    /// Forgets everything, including the answers of resolutions still running.
    pub fn clear(&self) {
        self.cleared.fetch_add(1, Ordering::AcqRel);
        for shard in &self.shards {
            let mut shard = lock(shard);
            *shard = Shard::new(shard.limit, shard.seed);
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.shards.iter().map(|s| lock(s).used()).sum()
    }
}

/// How long a refresh may keep a client waiting before it gets the stale answer.
pub const STALE_AFTER: Duration = Duration::from_millis(400);
/// After no upstream could be reached, clients wait less for this long, unless
/// one answers. Every query still looks for them in the background.
pub const RETRY_WAITING_AFTER: Duration = Duration::from_secs(300);
/// TTL of stale answers, as RFC 8767 recommends.
pub const STALE_TTL: u32 = 30;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Edns, Name, qtype};
    use std::collections::HashMap;

    fn question(name: &str) -> Question {
        question_to(name, 0)
    }

    fn question_to(name: &str, pool: usize) -> Question {
        Question::new(&Query::new(name.parse().unwrap(), qtype::A), pool)
    }

    /// An answer to `name` whose message has `size` bytes after the question.
    fn answer(name: &str, ttl: u32, size: usize) -> Answer {
        let (key, mut message) = (question(name), vec![0; HEADER]);
        message.extend_from_slice(&key.as_key()[..key.length - 1]);
        message.resize(message.len() + size, 0xab);
        Answer { message: message.into(), code: 0, ttl, has_cname: false, truncated: false, bogus: false }
    }

    fn store(cache: &Cache, name: &str, answer: &Answer) {
        cache.insert(question(name).as_key(), answer, cache.generation());
    }

    fn get(cache: &Cache, name: &str, stale: u32) -> Option<Cached> {
        cache.get(question(name).as_key(), stale, Refresh { popular: true, expired: true }, &mut Vec::new())
    }

    /// Walks through all segments and compares them with the books.
    fn audit(cache: &Cache) {
        for shard in &cache.shards {
            let shard = shard.lock().unwrap();
            let (mut live, mut dead, mut allocated) = (0, 0, 0);
            for segment in &shard.segments {
                allocated += segment.capacity();
                let mut at = 0;
                while let Some((meta, _)) = entry_at(segment, at) {
                    at += meta.size();
                    if meta.state & DEAD == 0 { live += 1 } else { dead += meta.size() }
                }
                assert_eq!(at, segment.len(), "the end of the last entry");
            }
            let books = (shard.index.len(), shard.dead, shard.allocated);
            assert_eq!(books, (live, dead, allocated), "entries, dead bytes, allocated bytes");
            assert!(
                shard.index.iter().all(|&place| shard.entry(place).is_some_and(|e| e.0.state & DEAD == 0))
            );
            assert!(
                shard.used() <= shard.limit,
                "{} bytes | expected: at most {}",
                shard.used(),
                shard.limit
            );
        }
    }

    /// Repeatable numbers below `limit`.
    fn dice(state: &mut u64, limit: u64) -> u64 {
        *state = crate::health::mix(*state);
        *state % limit
    }

    #[test]
    fn a_question_looks_like_the_one_in_a_message() {
        let long = [&"a".repeat(63), "bc", &"d".repeat(63), &"e".repeat(63), &"f".repeat(58)].join(".");
        assert_eq!(long.len(), 253);
        for name in ["", "com", "example.com", "a.b.c.d.example", &long] {
            let mut query = Query::new(name.parse::<Name>().unwrap(), qtype::HTTPS);
            let encoded = query.encode(0, false);
            let question = Question::new(&query, 0);
            let (flags, wire) = question.as_key().split_last().unwrap();
            assert_eq!((*flags, wire), (0, &encoded[HEADER..HEADER + wire.len()]), "{name:?}");
            assert_eq!(question_of(&encoded), wire, "{name:?}");
            // DO and CD change the answer, the other parts of EDNS do not.
            query.edns = Some(Edns { udp_payload: 1232, dnssec_ok: false });
            assert_eq!(Question::new(&query, 0).as_key(), question.as_key());
            query.edns = Some(Edns { udp_payload: 1232, dnssec_ok: true });
            assert_eq!(Question::new(&query, 0).as_key().last(), Some(&1));
            query.checking_disabled = true;
            assert_eq!(Question::new(&query, 0).as_key().last(), Some(&3));
            // The longest name has room for the pool, too.
            let other = Question::new(&query, 0x0102_0304);
            let parts = Parts { question: wire, pool: 0x0102_0304, flags: 7 };
            assert_eq!(Parts::of_key(other.as_key()), Some(parts), "{name:?}");
        }
    }

    #[test]
    fn answers_of_pools_are_kept_apart() {
        // The last two differ only in the highest byte of their number.
        const POOLS: [usize; 5] = [0, 1, 2, 256, 256 + (1 << 24)];
        let cache = Cache::new(1 << 20, 1);
        for (size, pool) in POOLS.into_iter().enumerate() {
            let key = question_to("a.com", pool);
            assert!(cache.get(key.as_key(), 0, Refresh::default(), &mut Vec::new()).is_none(), "{pool}");
            cache.insert(key.as_key(), &answer("a.com", 60, 50 + size), cache.generation());
        }
        for (size, pool) in POOLS.into_iter().enumerate() {
            let mut message = Vec::new();
            let key = question_to("a.com", pool);
            cache.get(key.as_key(), 0, Refresh::default(), &mut message).unwrap();
            assert_eq!(message, *answer("a.com", 60, 50 + size).message, "pool {pool}");
        }
        audit(&cache);
    }

    #[test]
    fn the_pool_counts_even_if_the_hashes_are_the_same() {
        let mut shard = Shard::new(1 << 20, 1);
        let (stored, other) = (question_to("a.com", 1), question_to("a.com", 2));
        let [stored, other] = [&stored, &other].map(|question| Parts::of_key(question.as_key()).unwrap());
        let mut message = answer("a.com", 60, 50).message.to_vec();
        message.extend_from_slice(&1u32.to_be_bytes());
        let meta = Meta { stored: 0, ttl: 60, length: message.len() as u16, state: 0, code: HAS_POOL << 4 };
        shard.insert(7, stored, meta, &message);
        assert!(shard.find(7, stored).is_some());
        assert_eq!(shard.find(7, other), None, "the answer of another pool");
    }

    #[test]
    fn answers_of_the_first_pool_take_no_room_for_it() {
        let size_in = |pool: usize| {
            let (cache, answer) = (Cache::new(1 << 20, 1), answer("a.com", 60, 50));
            let key = question_to("a.com", pool);
            cache.insert(key.as_key(), &answer, cache.generation());
            let shards =
                cache.shards.iter().map(|shard| lock(shard).segments.iter().map(Vec::len).sum::<usize>());
            (key.as_key().len(), shards.sum::<usize>() - META - answer.message.len())
        };
        // One label of one letter, "com", the root, type, class and flags.
        assert_eq!(size_in(0), (2 + 4 + 1 + 4 + 1, 0), "length of the key, bytes beside the message");
        assert_eq!(size_in(1), (12 + POOL, POOL));
    }

    #[test]
    fn an_answer_too_long_for_an_entry_with_its_pool_is_ignored() {
        let cache = Cache::new(64 << 20, 1);
        for (pool, is_stored) in [(0, true), (1, false)] {
            let key = question_to("a.com", pool);
            let question = key.as_key().len() - 1 - if pool == 0 { 0 } else { POOL };
            let longest = answer("a.com", 60, usize::from(u16::MAX) - HEADER - question);
            cache.insert(key.as_key(), &longest, cache.generation());
            let found = cache.get(key.as_key(), 0, Refresh::default(), &mut Vec::new());
            assert_eq!(found.is_some(), is_stored, "pool {pool}");
        }
    }

    #[test]
    fn answers_for_do_and_cd_are_kept_apart() {
        let cache = Cache::new(1 << 20, 1);
        let queries: Vec<_> = [(false, false), (true, false), (false, true), (true, true)]
            .map(|(dnssec_ok, checking_disabled)| Query {
                edns: Some(Edns { udp_payload: 1232, dnssec_ok }),
                checking_disabled,
                ..Query::new("a.com".parse().unwrap(), qtype::A)
            })
            .into();
        for (size, query) in queries.iter().enumerate() {
            let answer = Answer { code: size as u8, ..answer("a.com", 60, 50 + size) };
            cache.insert(Question::new(query, 0).as_key(), &answer, cache.generation());
        }
        for (size, query) in queries.iter().enumerate() {
            let mut message = Vec::new();
            let cached =
                cache.get(Question::new(query, 0).as_key(), 0, Refresh::default(), &mut message).unwrap();
            assert_eq!((message, cached.code), (answer("a.com", 60, 50 + size).message.to_vec(), size as u8));
        }
    }

    #[test]
    fn an_answer_from_before_a_clear_is_not_stored() {
        let cache = Cache::new(1 << 20, 1);
        let before = cache.generation();
        cache.clear();
        cache.insert(question("a.com").as_key(), &answer("a.com", 60, 50), before);
        assert!(get(&cache, "a.com", 0).is_none());
        store(&cache, "a.com", &answer("a.com", 60, 50));
        assert!(get(&cache, "a.com", 0).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_staleness_and_age() {
        let cache = Cache::new(1 << 20, 1);
        store(&cache, "a.com", &answer("a.com", 60, 50));
        tokio::time::advance(Duration::from_secs(30)).await;
        let hit = get(&cache, "a.com", 100).unwrap();
        assert_eq!((hit.age, hit.expired), (30, None));
        tokio::time::advance(Duration::from_secs(40)).await;
        let hit = get(&cache, "a.com", 100).unwrap();
        assert_eq!((hit.expired, hit.refresh), (Some(10), true));
        assert!(!get(&cache, "a.com", 100).unwrap().refresh, "reported twice");
        tokio::time::advance(Duration::from_secs(90)).await;
        assert!(get(&cache, "a.com", 100).is_none());
        assert_eq!(cache.used_bytes(), 0);
    }

    #[test]
    fn uncacheable_answers_are_ignored() {
        let cache = Cache::new(1 << 20, 1);
        store(&cache, "zero.com", &answer("zero.com", 0, 50));
        store(&cache, "cut.com", &Answer { truncated: true, ..answer("cut.com", 60, 50) });
        store(&cache, "asked.com", &answer("other.com", 60, 50));
        for name in ["zero.com", "cut.com", "asked.com", "other.com"] {
            assert!(get(&cache, name, 100).is_none(), "{name}");
        }
    }

    #[test]
    fn an_answer_that_repeats_the_question_in_capitals_is_found() {
        let cache = Cache::new(1 << 20, 1);
        let mut shouted = answer("a.com", 60, 50);
        Arc::make_mut(&mut shouted.message)[HEADER + 1] = b'A';
        store(&cache, "a.com", &shouted);
        let mut message = b"left from the last query".to_vec();
        cache.get(question("a.com").as_key(), 0, Refresh::default(), &mut message).unwrap();
        assert_eq!(message, *answer("a.com", 60, 50).message);
    }

    #[test]
    fn size_never_exceeds_the_limit() {
        let limit = 256 << 10;
        let cache = Cache::new(limit, 1);
        for n in 0..20_000 {
            let name = format!("host{n}.example");
            store(&cache, &name, &answer(&name, 60, 100 + n % 300));
            assert!(cache.used_bytes() <= limit);
        }
        audit(&cache);
        assert!(cache.used_bytes() > limit * 9 / 10, "{}", cache.used_bytes());
        cache.resize(limit / 4);
        audit(&cache);
        assert!(cache.used_bytes() <= limit / 4);
        store(&cache, "huge.example", &answer("huge.example", 60, limit / 8));
        assert!(get(&cache, "huge.example", 0).is_none(), "an entry above the limit is not stored");
        cache.resize(limit);
        for n in 0..20_000 {
            let name = format!("again{n}.example");
            store(&cache, &name, &answer(&name, 60, 100));
        }
        audit(&cache);
        assert!(cache.used_bytes() > limit * 9 / 10, "{}", cache.used_bytes());
        cache.clear();
        assert_eq!(cache.used_bytes(), 0);
    }

    #[test]
    fn popular_names_survive_a_scan() {
        let cache = Cache::new(256 << 10, 1);
        let popular: Vec<_> = (0..50).map(|n| format!("popular{n}.example")).collect();
        for name in &popular {
            store(&cache, name, &answer(name, 60, 100));
        }
        for n in 0..5_000 {
            let name = format!("scan{n}.example");
            store(&cache, &name, &answer(&name, 60, 100));
            get(&cache, &popular[n % 50], 0);
        }
        assert_eq!(popular.iter().filter(|name| get(&cache, name, 0).is_some()).count(), 50);
    }

    #[tokio::test(start_paused = true)]
    async fn popular_entries_ask_for_one_refresh() {
        let cache = Cache::new(1 << 20, 1);
        store(&cache, "a.com", &answer("a.com", 100, 50));
        for _ in 0..3 {
            assert!(!get(&cache, "a.com", 0).unwrap().refresh);
        }
        tokio::time::advance(Duration::from_secs(95)).await;
        assert!(get(&cache, "a.com", 0).unwrap().refresh);
        assert!(!get(&cache, "a.com", 0).unwrap().refresh);
        store(&cache, "a.com", &answer("a.com", 100, 50));
        assert_eq!(get(&cache, "a.com", 0).unwrap().age, 0);
        tokio::time::advance(Duration::from_secs(95)).await;
        assert!(get(&cache, "a.com", 0).unwrap().refresh, "the new answer asks again");
    }

    /// Compares the cache with a plain map through inserts, replacements of
    /// other sizes, hits, evictions and new limits.
    #[test]
    fn entries_come_back_whole_or_not_at_all() {
        let cache = Cache::new(256 << 10, 7);
        for shard in &cache.shards {
            // Segment numbers wrap around during the test.
            shard.lock().unwrap().first = u16::MAX - 5;
        }
        let (mut latest, mut state, mut found) = (HashMap::new(), 1, 0);
        for round in 0..60_000u32 {
            let name = format!("host{}.example", dice(&mut state, 1_500));
            let pool = dice(&mut state, 2) as usize;
            if dice(&mut state, 3) == 0 {
                let size =
                    if dice(&mut state, 200) == 0 { 9_000 } else { 1 + dice(&mut state, 300) as usize };
                let mut new = answer(&name, 60, size);
                if let Some(last) = Arc::make_mut(&mut new.message).last_mut() {
                    *last = round as u8;
                }
                cache.insert(question_to(&name, pool).as_key(), &new, cache.generation());
                latest.insert((name, pool), new.message);
            } else {
                let mut message = Vec::new();
                let key = question_to(&name, pool);
                if cache.get(key.as_key(), 0, Refresh::default(), &mut message).is_some() {
                    found += 1;
                    let expected = &*latest[&(name, pool)];
                    assert_eq!(message, expected, "message from pool {pool} in round {round}");
                }
            }
            if round % 10_000 == 9_999 {
                cache.resize((64 + 64 * dice(&mut state, 6) as usize) << 10);
            }
            if round % 100 == 0 {
                audit(&cache);
            }
        }
        assert!(found > 5_000, "{found} hits | expected: more than 5,000");
        let wrapped = cache.shards.iter().any(|s| (1..u16::MAX / 2).contains(&s.lock().unwrap().first));
        assert!(wrapped, "no segment number wrapped around");
    }

    #[test]
    fn one_insert_does_bounded_work_even_when_every_entry_was_hit() {
        let mut shard = Shard::new(4 << 20, 1);
        let insert = |shard: &mut Shard, n: u32, size: usize| {
            let name = format!("host{n}.example");
            let (key, answer) = (question(&name), answer(&name, 60, size));
            let key = Parts::of_key(key.as_key()).unwrap();
            let meta =
                Meta { stored: 0, ttl: 60, length: answer.message.len() as u16, state: VISITED, code: 0 };
            let (before, index_before) = (shard.first, shard.index.allocation_size());
            shard.insert(key.hash(1), key, meta, &answer.message);
            let freed = usize::from(shard.first.wrapping_sub(before));
            // A larger index takes the place of segments. How large it is
            // depends on the processor.
            let grown = shard.index.allocation_size().saturating_sub(index_before);
            let needed = (grown + meta.size()).div_ceil(shard.segment_size()) + 1;
            assert!(freed <= MAX_SEARCHED + needed, "{freed} segments for one insert, {needed} needed");
            freed
        };
        let mut most = 0;
        for n in 0..60_000 {
            // Entries count as hit from the start, which is the worst case.
            most = most.max(insert(&mut shard, n, 100));
        }
        assert!(shard.used() > (4 << 20) * 9 / 10, "{} bytes in use", shard.used());
        most = most.max(insert(&mut shard, 60_000, 60_000));
        assert!(most > 1, "nothing was evicted");
    }

    #[test]
    fn replacing_an_entry_does_not_leak() {
        let cache = Cache::new(1 << 20, 1);
        store(&cache, "a.com", &answer("a.com", 60, 50));
        let used = cache.used_bytes();
        for n in 0..10_000 {
            store(&cache, "a.com", &answer("a.com", 60, 50 + n % 2));
            assert!(cache.used_bytes() <= used * 2, "{} bytes after {n} rounds", cache.used_bytes());
        }
        audit(&cache);
    }
}
