//! Rules such as `/^ads?[0-9]*[.-]/`. All those of a set become one automaton,
//! so a name takes about as long with a hundred of them as with one.
//!
//! The automaton is built while names come in, and only as far as they need
//! it. That takes little memory, and no expression can make it backtrack.

use regex_automata::{
    Input, MatchKind, PatternSet,
    hybrid::dfa::{Cache, DFA},
    nfa::thompson::{NFA, WhichCaptures},
    util::syntax,
};
use std::sync::{Mutex, PoisonError};

/// Bytes that the finished part of the automaton can take. It starts over when
/// there are more, unless a set has so many expressions that they need more.
const CACHE: usize = 128 << 10;
/// Bytes that the expressions of a list may take, and those of a whole set.
/// Others count as skipped. A search can need a step for each part of every
/// expression at each character, so this also bounds the time.
pub(crate) const MAX_SIZE: usize = 64 << 10;
/// So many expressions of a list are looked at. Refusing one takes time too.
pub(crate) const MAX_REGEXES: usize = 256;

/// Without Unicode, a name is only bytes. Names have no upper case, but the
/// expressions may.
fn syntax() -> syntax::Config {
    syntax::Config::new().unicode(false).utf8(false).case_insensitive(true)
}

fn nfa_config() -> regex_automata::nfa::thompson::Config {
    NFA::config().utf8(false).which_captures(WhichCaptures::None)
}

fn dfa_config() -> regex_automata::hybrid::dfa::Config {
    DFA::config().match_kind(MatchKind::All).cache_capacity(CACHE).skip_cache_capacity_check(true)
}

/// The expression of `/text/`, or `None` if it cannot be for names or if other
/// blockers read it in another way: `\<` is the start of a word only here, and
/// `[a&&b]` and `[a--b]` are sets only here.
pub(crate) fn expression(rule: &str) -> Option<&str> {
    let text = rule.strip_prefix('/')?.strip_suffix('/').filter(|text| !text.is_empty())?;
    let is_set = text.contains('[') && ["&&", "--", "~~"].iter().any(|operator| text.contains(operator));
    let is_other = text.contains('/') || text.contains("\\<") || text.contains("\\>") || is_set;
    (!is_other).then_some(text)
}

/// The bytes that a rule needs, or `None` if it is no expression that an
/// automaton can have. This takes far longer than reading any other rule.
pub(crate) fn size(rule: &str) -> Option<usize> {
    // A repetition such as `(a{999}){999}` has to end early.
    let config = nfa_config().nfa_size_limit(Some(MAX_SIZE));
    let nfa = NFA::compiler().syntax(syntax()).configure(config).build(expression(rule)?).ok()?;
    // Without what an automaton has only once, for all its expressions.
    let size = nfa.memory_usage().saturating_sub(NFA::always_match().memory_usage());
    // `(?u)\b` passes until here.
    DFA::builder().configure(dfa_config()).build_from_nfa(nfa).ok()?;
    Some(size)
}

pub(crate) struct Regexes {
    automaton: DFA,
    /// A search extends it. With usual expressions that takes far less time than
    /// the rest of a query, so threads hardly ever wait.
    cache: Mutex<Cache>,
}

impl Regexes {
    /// `None` if [`size`] refuses a rule.
    pub fn new(rules: &[&str]) -> Option<Self> {
        let texts: Vec<_> = rules.iter().map(|rule| expression(rule)).collect::<Option<_>>()?;
        let mut builder = DFA::builder();
        let automaton = builder.configure(dfa_config()).syntax(syntax()).thompson(nfa_config());
        let automaton = automaton.build_many(&texts).ok()?;
        Some(Self { cache: Mutex::new(automaton.create_cache()), automaton })
    }

    /// The numbers of all rules that match, or `None` if there are none.
    pub fn matches(&self, name: &[u8]) -> Option<PatternSet> {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let input = Input::new(name);
        let first = self.automaton.try_search_fwd(&mut cache, &input.clone().earliest(true));
        // It fails only for settings that are not in use here.
        first.ok()??;
        let mut found = PatternSet::new(self.automaton.pattern_len());
        self.automaton.try_which_overlapping_matches(&mut cache, &input, &mut found).ok()?;
        Some(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_matching_rule_is_reported() {
        let rules = ["/^ads?[0-9]*[_.-]/", r"/\.TRACK\.[^.]+$/", "/^(.+[_.-])?telemetry[.]/", "/x{3}/"];
        let regexes = Regexes::new(&rules).unwrap();
        for (name, expected) in [
            ("ad.example.com", vec![0]),
            ("ads12-eu.example.com", vec![0]),
            ("my.ads.example.com", vec![]),
            ("a.track.com", vec![1]),
            ("a.track.co.uk", vec![]),
            ("ad.telemetry.track.xxxx", vec![0, 1, 2, 3]),
            ("", vec![]),
        ] {
            let found = regexes.matches(name.as_bytes());
            let found: Vec<_> =
                found.iter().flat_map(PatternSet::iter).map(|pattern| pattern.as_usize()).collect();
            assert_eq!(found, expected, "rules that match {name:?}");
        }
    }

    #[test]
    fn only_expressions_that_can_match_names_are_rules() {
        for rule in ["/a/", "/^count(er)?s?[0-9]*[[:space:]_.-]/", r"/\bads\b/", "/.{100,}/", "/ads--x/"] {
            assert!(size(rule).is_some(), "{rule:?} | expected: a rule");
        }
        for rule in [
            "/",
            "//",
            "a",
            "/a",
            "/*/",
            "/(/",
            "/(?!a)b/",
            r"/(a)\1/",
            r"/^a\/b$/",
            r"/^https?:\/\/a/",
            "////",
            r"/(?u)\bads\b/",
            r"/(?u:\b{start})ads/",
            r"/\<ads/",
            "/[a-z&&b]/",
            "/[a-z--b]/",
            "/(a{500}){500}/",
            "/((a{99}){99}){99}/",
        ] {
            assert_eq!(size(rule), None, "{rule:?} | expected: no rule");
        }
    }

    /// Expressions that keep many states active, which would take forever if a
    /// search tried one after the other.
    #[test]
    fn no_expression_takes_long() {
        let rules = ["/(.?){400}a?zQ/", "/(.*a.*){90}b/", "/(a?){200}a{200}c/"];
        let total: usize =
            rules.iter().map(|rule| size(rule).unwrap_or_else(|| panic!("{rule:?} is no rule"))).sum();
        assert!(total <= MAX_SIZE, "{total} bytes | expected: as a set may have");
        let regexes = Regexes::new(&rules).unwrap();
        let started = std::time::Instant::now();
        for n in 0..10 {
            assert!(regexes.matches(format!("{n}{}", "a.a".repeat(80)).as_bytes()).is_none());
        }
        let elapsed = started.elapsed() / 10;
        assert!(elapsed.as_millis() < 500, "{elapsed:?} for a name, unoptimized | expected: < 500 ms");
    }
}
