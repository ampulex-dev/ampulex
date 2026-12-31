//! Rules for parts of names, such as `||api*.example.com^`, `||metrics.` and
//! `-ads1.`. Hashes of whole labels cannot find these, so a set keeps their
//! text. Four characters of each, its key, tell which names it can match.
//!
//! Such a rule is a text to look for in [`Name`], which marks both ends of a
//! name. That leaves one kind of rule, whose parts between each `*` have to
//! follow one another:
//!
//! ```text
//! ||ads*.a.com^   .ads*.a.com^     at the start of a label
//! |ads.           |.ads.           at the start of the name
//! -ads.a.com^     *-ads.a.com^     anywhere, but after the marks
//! ```
//!
//! Regular expressions, `/^ads?[0-9]*[.-]/`, are in the same table. They have
//! no key, so they come first. See `regex.rs`.
//!
//! In a compiled file, every pattern has a record, and the text follows the
//! last one:
//!
//! ```text
//! key:u32 text_at:u32 lists:u64 text_len:u8 section:u8 0:u16
//! ```

use crate::regex::{MAX_REGEXES, Regexes, expression};
use memchr::memmem;
use std::net::IpAddr;

/// A list may have this many without regular expressions, and the text may be
/// this long. Others count as
/// skipped. A list with only patterns for `.com` would slow down every lookup.
pub(crate) const MAX_PATTERNS: usize = 1024;
const MAX_TEXT: usize = 96;
pub(crate) const RECORD: usize = 20;
/// A regular expression may be longer, but its length has to fit into a byte.
const MAX_REGEX: usize = 255;

/// The most bytes that `rules` new rules of a list can take in a file because
/// they are patterns.
pub(crate) fn max_size(rules: u64) -> u64 {
    let (patterns, regexes) = (rules.min(MAX_PATTERNS as u64), rules.min(MAX_REGEXES as u64));
    patterns * (RECORD + MAX_TEXT) as u64 + regexes * (RECORD + MAX_REGEX) as u64
}

const KEY_LEN: usize = 4;
/// What most names have. Keys without these are in fewer names.
const COMMON: &[u8] = b"|.^comnetwaris";

/// Whether a pattern is for the addresses in answers. It has to name at least
/// two numbers of one: `||360.` is for names, and `/^[0-9]/` would concern
/// every server.
fn is_for_addresses(text: &str) -> bool {
    if let Some(expression) = text.strip_prefix('/') {
        return is_expression_for_addresses(&expression.replace("[.]", ".").replace('\\', ""));
    }
    let Some(body) = text.strip_prefix("|.").or_else(|| text.strip_prefix('.')) else { return false };
    let body = body.strip_suffix('^').unwrap_or(body);
    is_part_of_v6(body)
        || body.matches('.').count() >= 2 && body.bytes().all(|b| matches!(b, b'0'..=b'9' | b'.' | b'*'))
}

/// With one colon it could be a port.
fn is_part_of_v6(text: &str) -> bool {
    text.matches(':').count() >= 2 && text.bytes().all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'*'))
}

/// `^1.2.3.[4-7]$` has a whole number between two dots, `^188.4[2-3].` begins
/// with one and a digit after its dot, and `^2001:db8:` begins with a group.
fn is_expression_for_addresses(text: &str) -> bool {
    let is_number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let mut parts = text.split('.').skip(1).peekable();
    if std::iter::from_fn(|| parts.next().filter(|_| parts.peek().is_some())).any(is_number) {
        return true;
    }
    let Some(start) = text.strip_prefix('^') else { return false };
    let has_number = start
        .split_once('.')
        .is_some_and(|(first, rest)| is_number(first) && rest.starts_with(|c: char| c.is_ascii_digit()));
    let has_group = start
        .split_once(':')
        .is_some_and(|(first, _)| !first.is_empty() && first.bytes().all(|b| b.is_ascii_hexdigit()));
    has_number || has_group
}

/// How a set keeps a pattern, or `None` if it is none, such as a URL or a text
/// so short that it would concern nearly every name. Whether a regular
/// expression is valid is up to `regex::size`, which takes longer.
pub(crate) fn canonical(written: &str) -> Option<String> {
    if written.starts_with('/') {
        return (written.len() <= MAX_REGEX && expression(written).is_some()).then(|| written.to_owned());
    }
    let (start, body) = if let Some(rest) = written.strip_prefix("||") {
        (".", rest)
    } else if let Some(rest) = written.strip_prefix('|').or_else(|| written.strip_prefix("://")) {
        ("|.", rest)
    } else {
        ("*", written.trim_start_matches('*'))
    };
    let open = body.strip_suffix('|').unwrap_or(body);
    let open = open.strip_suffix('^').unwrap_or(open);
    let has_end = open.len() < body.len() && !open.ends_with('*');
    let body = open.trim_end_matches('*');
    // `||1.2.3.1*` is not only for 1.2.3.1.
    if body.len() == open.len()
        && let Ok(address) = body.parse::<IpAddr>()
    {
        return (start != "*").then(|| format!("|.{}^", address.to_canonical()));
    }
    let text = format!("{start}{body}{}", if has_end { "^" } else { "" }).to_ascii_lowercase();
    let has_valid_bytes = is_part_of_v6(body) && start != "*"
        || body.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'*'));
    let is_valid =
        has_valid_bytes && body.bytes().any(|b| b.is_ascii_alphanumeric()) && text.len() <= MAX_TEXT;
    // No label of an address is another address: `||2.3.4.` is not for 1.2.3.4.
    let text = if start == "." && is_for_addresses(&text) { format!("|{text}") } else { text };
    (is_valid && key(text.as_bytes()).is_some()).then_some(text)
}

/// Whether [`Table::parse`] accepts a pattern.
pub(crate) fn is_intact(text: &str) -> bool {
    canonical(&written(text)).as_deref() == Some(text)
}

/// The rule as lists write it.
pub(crate) fn written(text: &str) -> String {
    // Without the `*`, a whole address would mean only itself.
    let end = |rest: &str| if rest.parse::<IpAddr>().is_ok() { "*" } else { "" };
    if let Some(rest) = text.strip_prefix("|.") {
        if is_for_addresses(text) {
            return format!("||{rest}{}", end(rest));
        }
        format!("|{rest}")
    } else if let Some(rest) = text.strip_prefix('.') {
        format!("||{rest}")
    } else {
        let rest = text.trim_start_matches('*');
        format!("{rest}{}", end(rest))
    }
}

/// The characters by which a lookup finds a pattern: those that the fewest
/// names have, or `None` if there are not enough in a row. Regular expressions
/// have the key 0.
pub(crate) fn key(text: &[u8]) -> Option<u32> {
    if text.starts_with(b"/") {
        return Some(0);
    }
    let windows = text.array_windows::<KEY_LEN>().filter(|window| !window.contains(&b'*'));
    let rarest = windows.min_by_key(|window| window.iter().filter(|b| COMMON.contains(b)).count());
    rarest.map(|window| u32::from_le_bytes(*window))
}

/// A name as patterns see it: `|.www.example.com^`.
pub(crate) struct Name {
    bytes: [u8; 258],
    len: usize,
}

impl Name {
    /// `None` if the name is longer than any in DNS.
    pub fn new(name: &[u8]) -> Option<Self> {
        let len = name.len() + 3;
        let mut bytes = [0; 258];
        bytes.get_mut(2..len - 1)?.copy_from_slice(name);
        (bytes[0], bytes[1]) = (b'|', b'.');
        *bytes.get_mut(len - 1)? = b'^';
        Some(Self { bytes, len })
    }

    fn text(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Whether the pattern matches. The time grows only with the lengths,
    /// because a list can come from anyone: each part goes to the first place
    /// where it fits. A later one could only leave less for those that follow.
    pub fn has(&self, pattern: &[u8]) -> bool {
        let (mut rest, pattern) = match pattern.strip_prefix(b"*") {
            // `.example.com` needs something before the dot.
            Some(pattern) => (&self.text()[2..], pattern),
            None => (self.text(), pattern),
        };
        pattern.split(|byte| *byte == b'*').all(|part| match memmem::find(rest, part) {
            Some(at) => {
                rest = &rest[at + part.len()..];
                true
            }
            None => false,
        })
    }
}

/// One pattern of a file.
#[derive(Clone, Copy)]
pub(crate) struct Record<'a> {
    pub key: u32,
    pub lists: u64,
    pub section: usize,
    /// As [`canonical`] returns it.
    pub text: &'a [u8],
}

impl Record<'_> {
    pub fn header(&self, text_at: u32) -> [u8; RECORD] {
        let mut out = [0; RECORD];
        out[..4].copy_from_slice(&self.key.to_le_bytes());
        out[4..8].copy_from_slice(&text_at.to_le_bytes());
        out[8..16].copy_from_slice(&self.lists.to_le_bytes());
        out[16] = self.text.len() as u8;
        out[17] = self.section as u8;
        out
    }
}

/// A pattern that matches, and its index.
type Best<'a> = Option<(usize, Record<'a>)>;

/// The patterns of a file: where they are, and a filter for their keys.
#[derive(Default)]
pub(crate) struct Table {
    at: usize,
    count: usize,
    /// One bit for the hash of each key. Nearly every lookup ends here.
    filter: Option<Box<[u64; 256]>>,
    /// The first records of the table, if they are regular expressions.
    regexes: Option<Box<Regexes>>,
    has_addresses: bool,
}

/// What a lookup is about.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Subject {
    Name,
    Address,
}

impl Subject {
    fn has(self, text: &[u8]) -> bool {
        let is_for_addresses = std::str::from_utf8(text).is_ok_and(is_for_addresses);
        // The numbers of a regular expression may be in a name, too.
        is_for_addresses == (self == Self::Address) || self == Self::Name && text.starts_with(b"/")
    }
}

impl Table {
    /// `None` if the table is damaged. `bytes` is the whole file.
    pub fn parse(bytes: &[u8], at: usize, count: usize, sections: usize) -> Option<Self> {
        if count == 0 {
            return Some(Self::default());
        }
        bytes.get(at..at.checked_add(count.checked_mul(RECORD)?)?)?;
        let mut table = Self { at, count, ..Self::default() };
        let mut regexes = Vec::new();
        let mut filter = Box::new([0; 256]);
        let mut last = 0;
        for index in 0..count {
            let record = table.get(bytes, index)?;
            let text = std::str::from_utf8(record.text).ok()?;
            let is_intact = record.section < sections
                && record.key >= last
                && key(record.text) == Some(record.key)
                && is_intact(text);
            if !is_intact {
                return None;
            }
            last = record.key;
            table.has_addresses |= is_for_addresses(text);
            if record.key == 0 {
                regexes.push(text);
                continue;
            }
            let (word, bit) = Self::place(record.key);
            filter[word] |= bit;
        }
        if regexes.len() < count {
            table.filter = Some(filter);
        }
        if !regexes.is_empty() {
            table.regexes = Some(Box::new(Regexes::new(&regexes)?));
        }
        Some(table)
    }

    fn place(key: u32) -> (usize, u64) {
        let hash = key.wrapping_mul(0x9e37_79b1);
        ((hash >> 24) as usize, 1 << (hash >> 18 & 63))
    }

    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether any pattern is for addresses.
    pub fn has_addresses(&self) -> bool {
        self.has_addresses
    }

    pub fn get<'a>(&self, bytes: &'a [u8], index: usize) -> Option<Record<'a>> {
        if index >= self.count {
            return None;
        }
        let record: &[u8; RECORD] = bytes[self.at + index * RECORD..].first_chunk()?;
        let word = |at: usize| u32::from_le_bytes(std::array::from_fn(|n| record[at + n]));
        let texts = bytes.get(self.at + self.count * RECORD..)?;
        let text = texts.get(word(4) as usize..)?.get(..record[16].into())?;
        let lists = u64::from(word(8)) | u64::from(word(12)) << 32;
        Some(Record { key: word(0), lists, section: record[17].into(), text })
    }

    /// The matching pattern that takes precedence, and its index.
    pub fn lookup<'a>(&self, bytes: &'a [u8], name: &[u8], enabled: u64, subject: Subject) -> Best<'a> {
        let mut best = None;
        self.find_texts(bytes, name, enabled, subject, &mut best);
        let found = self.regexes.as_ref().and_then(|regexes| regexes.matches(name));
        for index in found.iter().flat_map(|found| found.iter()) {
            if let Some(record) = self.get(bytes, index.as_usize()) {
                Self::improve(&mut best, index.as_usize(), record, enabled, || subject.has(record.text));
            }
        }
        best
    }

    /// Whether the pattern with this index matches a name.
    pub fn matches(&self, bytes: &[u8], index: usize, name: &[u8]) -> bool {
        match self.get(bytes, index) {
            Some(record) if record.key == 0 => {
                let found = self.regexes.as_ref().and_then(|regexes| regexes.matches(name));
                found.is_some_and(|found| found.iter().any(|pattern| pattern.as_usize() == index))
            }
            Some(record) => Name::new(name).is_some_and(|name| name.has(record.text)),
            None => false,
        }
    }

    fn improve<'a>(
        best: &mut Best<'a>,
        index: usize,
        record: Record<'a>,
        enabled: u64,
        matches: impl FnOnce() -> bool,
    ) {
        let is_better = best.as_ref().is_none_or(|(_, best)| record.section < best.section);
        if is_better && record.lists & enabled != 0 && matches() {
            *best = Some((index, record));
        }
    }

    /// Finds all patterns but the regular expressions.
    fn find_texts<'a>(
        &self,
        bytes: &'a [u8],
        name: &[u8],
        enabled: u64,
        subject: Subject,
        best: &mut Best<'a>,
    ) -> Option<()> {
        let filter = self.filter.as_ref()?;
        let name = Name::new(name)?;
        for (at, window) in name.text().array_windows::<KEY_LEN>().enumerate() {
            let key = u32::from_le_bytes(*window);
            let (word, bit) = Self::place(key);
            if filter[word] & bit == 0 {
                continue;
            }
            let (mut low, mut high) = (0, self.count);
            while low < high {
                let middle = low + (high - low) / 2;
                if self.get(bytes, middle)?.key < key { low = middle + 1 } else { high = middle }
            }
            let mut same_key = (low..self.count)
                .map_while(|index| Some((index, self.get(bytes, index)?)))
                .take_while(|(_, record)| record.key == key)
                .peekable();
            // In `a.a.a.a.com`, trying them once is enough.
            if same_key.peek().is_none() || memmem::find(name.text(), window) != Some(at) {
                continue;
            }
            for (index, record) in same_key {
                let matches = || name.has(record.text) && subject.has(record.text);
                Self::improve(best, index, record, enabled, matches);
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_as_written() {
        for (pattern, name, expected) in [
            ("||api*.a.com^", "api.a.com", true),
            ("||api*.a.com^", "api2.a.com", true),
            ("||api*.a.com^", "api.eu.a.com", true),
            ("||api*.a.com^", "x.api2.a.com", true),
            ("||api*.a.com^", "xapi2.a.com", false),
            ("||api*.a.com^", "a.com", false),
            ("||api*.a.com^", "api2.a.com.evil", false),
            ("||ad.*.b.net^", "ad.x.b.net", true),
            ("||ad.*.b.net^", "ad.b.net", false),
            ("||a*-x-*.b.c^", "a1-x-x-2.b.c", true),
            ("||a*-x-*.b.c^", "a1-x2.b.c", false),
            ("||*ads.b.c^", "myads.b.c", true),
            ("||w*s.info^", "wabcs.info", true),
            ("||a**.b.c^", "a.b.c", true),
            ("|a*.b.c^", "a1.b.c", true),
            ("|a*.b.c^|", "x.a1.b.c", false),
            ("||metrics.", "metrics.a.com", true),
            ("||metrics.", "x.metrics.a.com", true),
            ("||metrics.", "metrics", false),
            ("||metrics.", "xmetrics.a.com", false),
            ("||a.example", "a.example.org", true),
            ("||a.example|", "a.example.org", false),
            ("||buzzer.a*", "buzzer.ab.com", true),
            ("|load.gtm.", "load.gtm.a.com", true),
            ("|load.gtm.", "x.load.gtm.a.com", false),
            ("://mine.a.com^", "mine.a.com", true),
            ("://mine.a.com^", "x.mine.a.com", false),
            ("-ads1.", "x-ads1.a.com", true),
            ("-ads1.", "x-ads1", false),
            ("-ads-*.a.com^", "x-ads-1.a.com", true),
            (".a.com^", "x.a.com", true),
            (".a.com^", "a.com", false),
            (".a.com^", "xa.com", false),
            ("ads.a.com^", "myads.a.com", true),
        ] {
            let text = canonical(pattern).unwrap_or_else(|| panic!("{pattern:?} is no pattern"));
            let received = Name::new(name.as_bytes()).unwrap().has(text.as_bytes());
            assert_eq!(received, expected, "{pattern:?} matches {name:?}: {received} | expected: {expected}");
        }
        assert!(Name::new(&[b'a'; 255]).is_some_and(|name| name.has(b"|.aaa")), "the longest name");
        assert!(Name::new(&[b'a'; 256]).is_none(), "a name of 256 bytes | expected: none");
    }

    #[test]
    fn rules_are_shown_as_lists_write_them() {
        for (pattern, expected) in [
            ("||API*.a.com^", "||api*.a.com^"),
            ("|load.gtm.", "|load.gtm."),
            ("://mine.a.com^|", "|mine.a.com^"),
            ("*-ads1.*", "-ads1."),
            (".a.com|", ".a.com^"),
        ] {
            assert_eq!(canonical(pattern).as_deref().map(written).as_deref(), Some(expected), "{pattern:?}");
        }
        let long = format!("||{}*.a.com^", "a".repeat(MAX_TEXT));
        for text in [
            "",
            "*",
            "||^",
            "||a*",
            "||ad*",
            "||a*b*c*",
            "-----",
            "||a.com/ads",
            "https://a.com",
            "1.2.3.4^",
            "||\u{e4}bc*.com^",
            "||a.com^b.com^",
            &long,
        ] {
            assert_eq!(canonical(text), None, "{text:?} | expected: no pattern");
        }
    }

    #[test]
    fn rules_for_addresses_are_told_from_those_for_names() {
        for (pattern, expected) in [
            ("||1.2.3.4^", "||1.2.3.4^"),
            ("||1.2.3.4", "||1.2.3.4^"),
            ("|1.2.3.", "||1.2.3."),
            ("||1.2.3.1*", "||1.2.3.1*"),
            ("||2001:db8::*", "||2001:db8::*"),
            (r"/^188\.4[2-3]\.\d+\.\d+$/", r"/^188\.4[2-3]\.\d+\.\d+$/"),
            ("/^1[.]2[.]3[.]4$/", "/^1[.]2[.]3[.]4$/"),
            ("/^2001:db8:/", "/^2001:db8:/"),
            ("||2001:DB8:0::1^", "||2001:db8::1^"),
            ("||::ffff:1.2.3.4^", "||1.2.3.4^"),
            (r"/^1\.2\.3\.[4-7]$/", r"/^1\.2\.3\.[4-7]$/"),
            ("/62.76.25.2(7|8)/", "/62.76.25.2(7|8)/"),
        ] {
            let text = canonical(pattern).unwrap_or_else(|| panic!("{pattern:?} is no pattern"));
            assert!(is_for_addresses(&text), "{pattern:?} is for names | expected: for addresses");
            assert_eq!(written(&text), expected, "{pattern:?}");
        }
        for pattern in [
            "||360.",
            "||51.1*",
            "||104.16",
            r"/^360\.cn/",
            r"/^51\./",
            "||a1.2.3.4^",
            "||1.2.3.4.a.com^",
            ".1.2.",
            "/^[0-9]/",
            r"/[0-9]+\.[0-9]+\./",
            "/^ad1[.]/",
        ] {
            let text = canonical(pattern).unwrap_or_else(|| panic!("{pattern:?} is no pattern"));
            assert!(!is_for_addresses(&text), "{pattern:?} is for addresses | expected: for names");
        }
    }

    /// A set refuses a file with a pattern that does not survive this.
    #[test]
    fn every_pattern_survives_being_written() {
        const PARTS: [&str; 13] =
            ["", "||", "|", "://", "*", "1.2.3.4", "1.2.", "::1", "2001:db8:", "a", ".", "^", "-ads"];
        let mut count = 0;
        for n in 0..PARTS.len().pow(5) {
            let rule: String = (0..5).map(|place| PARTS[n / PARTS.len().pow(place) % PARTS.len()]).collect();
            if let Some(text) = canonical(&rule) {
                count += 1;
                let again = canonical(&written(&text));
                assert_eq!(again.as_ref(), Some(&text), "{rule:?}, written as {:?}", written(&text));
            }
        }
        assert!(count > 10_000, "{count} patterns | expected: more than 10,000");
    }

    #[test]
    fn keys_are_the_least_common_part() {
        for (text, expected) in [(".ads-hub*.com^", "-hub"), (".t*.co^", ".co^"), ("*-x9z.com^", "-x9z")] {
            let key = key(text.as_bytes()).map(u32::to_le_bytes);
            assert_eq!(key.as_ref().map(|key| key.as_slice()), Some(expected.as_bytes()), "{text:?}");
        }
        assert_eq!(key(b".ad*.co*^"), None, "no four characters in a row");
    }

    /// The names that take longest have many places where a part may be.
    #[test]
    fn no_pattern_takes_long() {
        let name = Name::new(("a.".repeat(124) + "com").as_bytes()).unwrap();
        for pattern in
            ["*".to_owned() + &"a.".repeat(40) + "b*.com^", ".".to_owned() + &"a*".repeat(40) + "b*.com^"]
        {
            let started = std::time::Instant::now();
            for _ in 0..MAX_PATTERNS {
                assert!(!name.has(pattern.as_bytes()));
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
        fn starts(pattern: &[u8], text: &[u8]) -> bool {
            match pattern.split_first() {
                None => true,
                Some((b'*', rest)) => (0..=text.len()).any(|at| starts(rest, &text[at..])),
                Some((first, rest)) => text.first() == Some(first) && starts(rest, &text[1..]),
            }
        }
        let texts = |alphabet: &'static [u8], length: u32| {
            let count = alphabet.len().pow(length);
            (0..count).map(move |n| -> Vec<u8> {
                (0..length).map(|place| alphabet[n / alphabet.len().pow(place) % alphabet.len()]).collect()
            })
        };
        for pattern in (1..=5).flat_map(|length| texts(b"ab.*^", length)).filter(|p| p[0] != b'*') {
            for name in (1..=5).flat_map(|length| texts(b"ab.", length)) {
                let name = Name::new(&name).unwrap();
                let expected = (0..name.len).any(|at| starts(&pattern, &name.text()[at..]));
                let (received, pattern) = (name.has(&pattern), pattern.escape_ascii());
                let text = name.text().escape_ascii();
                assert_eq!(received, expected, "{pattern} matches {text}: {received} | expected: {expected}");
            }
        }
    }
}
