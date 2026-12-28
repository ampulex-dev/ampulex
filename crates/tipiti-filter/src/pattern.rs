//! Rules with a `*` inside the name, such as `||api*.example.com^`. Hashes
//! cannot find these, so a set keeps their text. They are few, and the labels
//! after the last `*` tell which of them a name can match.
//!
//! In a compiled file, every pattern has a record, and the text follows the
//! last one:
//!
//! ```text
//! key:u64 lists:u64 text_at:u32 text_len:u8 section:u8 is_exact:u8 0:u8
//! ```

use crate::parse::{Scope, is_domain};
use memchr::memmem;

/// A list may have this many, and the text may be this long. Others count as
/// skipped. A list with only patterns for `.com` would slow down every lookup.
pub(crate) const MAX_PATTERNS: usize = 1024;
const MAX_TEXT: usize = 96;
pub(crate) const RECORD: usize = 24;
/// Bytes that one pattern can take in a file.
pub(crate) const MAX_SIZE: usize = RECORD + MAX_TEXT;

/// The whole labels after the last `*`: `example.com` of `api*.example.com`.
pub(crate) fn literal_end(pattern: &str) -> &str {
    let after = pattern.rsplit_once('*').map_or(pattern, |(_, after)| after);
    after.split_once('.').map_or("", |(_, labels)| labels)
}

/// Whether a domain with `*` in it can be a rule. Without a literal end it
/// would concern every name.
pub(crate) fn is_pattern(text: &str) -> bool {
    text.len() <= MAX_TEXT
        && text.contains('*')
        && text.split('.').all(|label| !label.is_empty())
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'*'))
        && is_domain(literal_end(text))
}

/// Where each label of a name starts, from the left.
pub(crate) fn label_starts(name: &[u8]) -> impl Iterator<Item = usize> {
    std::iter::once(0).chain(memchr::memchr_iter(b'.', name).map(|at| at + 1))
}

/// Whether a pattern matches a name from the start of one of its labels, or
/// with [`Scope::Exact`] only the whole name. `labels` are those starts, from the
/// left. A `*` stands for any characters, also dots.
///
/// The time grows only with the lengths, because a list can come from anyone:
/// each part goes to the first place where it fits. A later one, also a later
/// label, could only leave less for the parts that follow.
fn is_found(pattern: &[u8], scope: Scope, name: &[u8], labels: impl Iterator<Item = usize>) -> bool {
    let Some(star) = memchr::memchr(b'*', pattern) else { return false };
    let (start, rest) = (&pattern[..star], &pattern[star + 1..]);
    let mut labels = labels.take(if scope == Scope::Exact { 1 } else { usize::MAX });
    let has_start = |at: &usize| name.get(*at..).is_some_and(|name| name.starts_with(start));
    let Some(mut name) = labels.find(has_start).map(|at| &name[at + start.len()..]) else { return false };
    let mut parts = rest.split(|byte| *byte == b'*');
    let Some(mut part) = parts.next() else { return false };
    for next in parts {
        let Some(at) = memmem::find(name, part) else { return false };
        name = &name[at + part.len()..];
        part = next;
    }
    name.ends_with(part)
}

/// One pattern of a file.
#[derive(Clone, Copy)]
pub(crate) struct Record<'a> {
    pub key: u64,
    pub lists: u64,
    pub section: usize,
    pub scope: Scope,
    /// Always ASCII, see [`is_pattern`].
    pub text: &'a [u8],
}

impl Record<'_> {
    pub fn header(&self, text_at: u32) -> [u8; RECORD] {
        let mut out = [0; RECORD];
        out[..8].copy_from_slice(&self.key.to_le_bytes());
        out[8..16].copy_from_slice(&self.lists.to_le_bytes());
        out[16..20].copy_from_slice(&text_at.to_le_bytes());
        out[20] = self.text.len() as u8;
        out[21] = self.section as u8;
        out[22] = u8::from(self.scope == Scope::Exact);
        out
    }

    pub fn matches(&self, name: &[u8], labels: impl Iterator<Item = usize>) -> bool {
        is_found(self.text, self.scope, name, labels)
    }
}

/// The patterns of a file: where they are, and a filter for their keys.
#[derive(Default)]
pub(crate) struct Table {
    at: usize,
    count: usize,
    /// One bit for the first bits of each key. Nearly every lookup ends here.
    filter: Option<Box<[u64; 64]>>,
}

impl Table {
    /// `None` if the table is damaged. `bytes` is the whole file.
    pub fn parse(bytes: &[u8], at: usize, count: usize, sections: usize) -> Option<Self> {
        if count == 0 {
            return Some(Self::default());
        }
        bytes.get(at..at.checked_add(count.checked_mul(RECORD)?)?)?;
        let mut table = Self { at, count, filter: None };
        let mut filter = Box::new([0; 64]);
        let mut last = 0;
        for index in 0..count {
            let record = table.get(bytes, index).filter(|r| r.section < sections)?;
            if !std::str::from_utf8(record.text).is_ok_and(is_pattern) {
                return None;
            }
            if record.key < last {
                return None;
            }
            last = record.key;
            let (word, bit) = Self::place(record.key);
            filter[word] |= bit;
        }
        table.filter = Some(filter);
        Some(table)
    }

    fn place(key: u64) -> (usize, u64) {
        ((key >> 58) as usize, 1 << (key >> 52 & 63))
    }

    pub fn len(&self) -> usize {
        self.count
    }

    fn may_have(&self, key: u64) -> bool {
        let (word, bit) = Self::place(key);
        self.filter.as_ref().is_some_and(|filter| filter[word] & bit != 0)
    }

    pub fn get<'a>(&self, bytes: &'a [u8], index: usize) -> Option<Record<'a>> {
        if index >= self.count {
            return None;
        }
        let record: &[u8; RECORD] = bytes[self.at + index * RECORD..].first_chunk()?;
        let word = |at: usize| u64::from_le_bytes(std::array::from_fn(|n| record[at + n]));
        let text_at = self.at + self.count * RECORD + (word(16) as u32) as usize;
        let text = bytes.get(text_at..text_at + usize::from(record[20]))?;
        Some(Record {
            key: word(0),
            lists: word(8),
            section: record[21].into(),
            scope: if record[22] == 0 { Scope::Suffix } else { Scope::Exact },
            text,
        })
    }

    /// The matching pattern that takes precedence, and its index. `suffixes`
    /// are the name and its parents, each with its hash and where it starts.
    pub fn lookup<'a>(
        &self,
        bytes: &'a [u8],
        name: &[u8],
        suffixes: &[(u64, u8)],
        enabled: u64,
    ) -> Option<(usize, Record<'a>)> {
        let mut best: Option<(usize, Record<'a>)> = None;
        for &(key, _) in suffixes.iter().filter(|(key, _)| self.may_have(*key)) {
            let (mut low, mut high) = (0, self.count);
            while low < high {
                let middle = low + (high - low) / 2;
                if self.get(bytes, middle)?.key < key { low = middle + 1 } else { high = middle }
            }
            let same_key = (low..self.count).map_while(|n| Some((n, self.get(bytes, n)?)));
            for (index, record) in same_key.take_while(|(_, record)| record.key == key) {
                let is_better = best.as_ref().is_none_or(|(_, best)| record.section < best.section);
                if is_better
                    && record.lists & enabled != 0
                    && record.matches(name, suffixes.iter().rev().map(|(_, start)| usize::from(*start)))
                {
                    best = Some((index, record));
                }
            }
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(name: &str) -> impl Iterator<Item = usize> {
        label_starts(name.as_bytes())
    }

    #[test]
    fn a_star_stands_for_any_characters() {
        for (pattern, name, expected) in [
            ("api*.a.com", "api.a.com", true),
            ("api*.a.com", "api2.a.com", true),
            ("api*.a.com", "api.eu.a.com", true),
            ("api*.a.com", "x.api2.a.com", true),
            ("api*.a.com", "xapi2.a.com", false),
            ("api*.a.com", "a.com", false),
            ("api*.a.com", "api2.a.com.evil", false),
            ("ad.*.b.net", "ad.x.b.net", true),
            ("ad.*.b.net", "ad.b.net", false),
            ("a*-x-*.b.c", "a1-x-x-2.b.c", true),
            ("a*-x-*.b.c", "a1-x2.b.c", false),
            ("*ads.b.c", "myads.b.c", true),
            ("w*s.info", "wabcs.info", true),
            ("a**.b.c", "a.b.c", true),
        ] {
            let received = is_found(pattern.as_bytes(), Scope::Suffix, name.as_bytes(), labels(name));
            assert_eq!(received, expected, "{pattern:?} matches {name:?}: {received} | expected: {expected}");
        }
        for (name, expected) in [("a1.b.c", true), ("x.a1.b.c", false)] {
            let received = is_found(b"a*.b.c", Scope::Exact, name.as_bytes(), labels(name));
            assert_eq!(received, expected, "a*.b.c matches exactly {name:?}: {received}");
        }
    }

    /// The names that take longest have many places where a pattern may start.
    #[test]
    fn no_pattern_takes_long() {
        let name = "a.".repeat(124) + "com";
        for pattern in ["*".to_owned() + &"a.".repeat(40) + "b*.com", "a*".repeat(40) + "b*.com"] {
            let started = std::time::Instant::now();
            for _ in 0..MAX_PATTERNS {
                assert!(!is_found(pattern.as_bytes(), Scope::Suffix, name.as_bytes(), labels(&name)));
            }
            let elapsed = started.elapsed();
            assert!(
                elapsed.as_millis() < 200,
                "{pattern:?} of a whole list: {elapsed:?} | expected: < 200 ms"
            );
        }
    }

    /// The first place for each part is enough.
    #[test]
    fn matching_agrees_with_trying_every_place() {
        fn simple(pattern: &[u8], text: &[u8]) -> bool {
            match pattern.split_first() {
                None => text.is_empty(),
                Some((b'*', rest)) => (0..=text.len()).any(|at| simple(rest, &text[at..])),
                Some((first, rest)) => text.first() == Some(first) && simple(rest, &text[1..]),
            }
        }
        let texts = |alphabet: &'static [u8], length: u32| {
            let count = alphabet.len().pow(length);
            (0..count).map(move |n| -> Vec<u8> {
                (0..length).map(|place| alphabet[n / alphabet.len().pow(place) % alphabet.len()]).collect()
            })
        };
        for pattern in (1..=5).flat_map(|length| texts(b"ab.*", length)).filter(|p| p.contains(&b'*')) {
            for name in (1..=5).flat_map(|length| texts(b"ab.", length)) {
                let text = str::from_utf8(&name).unwrap();
                let expected = labels(text).any(|at| simple(&pattern, &name[at..]));
                let received = is_found(&pattern, Scope::Suffix, &name, labels(text));
                let pattern = pattern.escape_ascii();
                assert_eq!(received, expected, "{pattern} matches {text}: {received} | expected: {expected}");
            }
        }
    }

    #[test]
    fn patterns_need_whole_labels_at_their_end() {
        for (text, end) in
            [("api*.a.com", "a.com"), ("w*s.info", "info"), ("ad.*.b.net", "b.net"), ("a*b*.hu", "hu")]
        {
            assert!(is_pattern(text), "{text:?} is no pattern | expected: one");
            assert_eq!(literal_end(text), end, "literal end of {text:?}");
        }
        let long = format!("{}*.a.com", "a".repeat(MAX_TEXT));
        for text in [
            "a.com", "a*", "a.*com", "*", "a*..com", ".a*.com", "a*.com.", "a*/b.com", "10*.1", "ä*.com",
            &long,
        ] {
            assert!(!is_pattern(text), "{text:?} is a pattern | expected: none");
        }
    }
}
