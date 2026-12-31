//! Parsing of hosts files, plain domain lists, dnsmasq and Adblock syntax.

use crate::{pattern::canonical, regex::size};
use std::net::IpAddr;

/// Which names a domain rule covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The domain and its subdomains.
    Suffix,
    Exact,
    /// Subdomains, but not the domain itself.
    Subdomains,
    /// Names with this text in a certain place, see `pattern.rs`.
    Pattern,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule<'a> {
    /// As written; compare case-insensitively. With [`Scope::Pattern`], the
    /// whole rule without its options.
    pub domain: &'a str,
    pub scope: Scope,
    pub allow: bool,
    pub important: bool,
    /// Removes the same rule from its list instead of adding one (`$badfilter`).
    pub cancels: bool,
}

impl<'a> Rule<'a> {
    /// A rule without options.
    pub fn blocking(domain: &'a str, scope: Scope) -> Self {
        Self { domain, scope, allow: false, important: false, cancels: false }
    }

    /// Canonical text of the rule, shown as the reason for a decision.
    pub fn describe(domain: &str, scope: Scope, allow: bool, important: bool) -> String {
        let body = match scope {
            Scope::Suffix => format!("||{domain}^"),
            Scope::Exact => format!("|{domain}^"),
            Scope::Subdomains => format!("||*.{domain}^"),
            Scope::Pattern => domain.to_owned(),
        };
        format!("{}{body}{}", if allow { "@@" } else { "" }, if important { "$important" } else { "" })
    }
}

/// Names every hosts file maps for the machine itself.
const HOSTS_BOILERPLATE: [&str; 13] = [
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
    "loopback",
];

/// Labels of 1 to 63 letters, digits, `-` and `_`. One pass, because lists have
/// hundreds of thousands of names.
pub(crate) fn is_domain(text: &str) -> bool {
    // An address is not a name, even though its characters are valid.
    let (mut label, mut is_address) = (0, true);
    for byte in text.bytes() {
        match byte {
            b'.' if (1..=63).contains(&label) => label = 0,
            b'0'..=b'9' => label += 1,
            b'a'..=b'z' | b'A'..=b'Z' | b'-' | b'_' => (label, is_address) = (label + 1, false),
            _ => return false,
        }
    }
    (1..=63).contains(&label) && !is_address && text.len() <= 253
}

/// Has to grow when [`parse_line`] reads any line in another way, because sets
/// compiled earlier then no longer have the rules of their lists.
pub const PARSER_REVISION: u32 = 11;

/// Whether a hosts line with this address blocks its names. Any other address
/// asks for an answer with it, which is what `dns.record` is for.
fn blocks(address: IpAddr) -> bool {
    address.is_unspecified() || address.is_loopback()
}

/// Whether a hosts line gives a name an address that does not block it, so that
/// the line has no effect.
pub fn is_redirect(line: &str) -> bool {
    let mut words = line.split('#').next().unwrap_or_default().split_ascii_whitespace();
    let address = words.next().and_then(|word| word.parse().ok());
    address.is_some_and(|address| !blocks(address)) && words.any(|name| !HOSTS_BOILERPLATE.contains(&name))
}

/// Whether a line has no rule, or only rules that apply to names.
pub fn is_applicable(line: &str) -> bool {
    let mut is_valid = true;
    let is_understood = parse_line(line, |rule| {
        let is_regex = rule.scope == Scope::Pattern && rule.domain.starts_with('/');
        is_valid &= !is_regex || size(rule.domain).is_some();
    });
    is_understood && is_valid
}

/// Reports the domain rules of one line. Returns `false` when the line is a
/// rule that domain filtering cannot express, so callers can count it. A
/// regular expression may still turn out to be invalid.
pub fn parse_line<'a>(line: &'a str, mut emit: impl FnMut(Rule<'a>)) -> bool {
    // Most lines of the usual lists look like this. The rest of this function
    // would come to the same result.
    if let Some(domain) = line.strip_prefix("||").and_then(|rest| rest.strip_suffix('^'))
        && is_domain(domain)
    {
        emit(Rule::blocking(domain, Scope::Suffix));
        return true;
    }
    let line = line.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\u{feff}');
    let Some(&first) = line.as_bytes().first() else { return true };
    if first == b'!' || first == b'[' {
        return true;
    }
    // `##`, `#@#`, `#?#` and `#$#` start cosmetic rules; any other `#` is a comment.
    if first == b'#' {
        return !matches!(line.as_bytes().get(1), Some(b'#' | b'@' | b'?' | b'$'));
    }
    if line.starts_with("@@") || matches!(first, b'|' | b'/') {
        return parse_adblock(line, emit);
    }
    // dnsmasq: `address` answers for a domain, `server` and `local` forward it.
    for (prefix, is_answer) in [("address=/", true), ("local=/", false), ("server=/", false)] {
        if let Some(rest) = line.strip_prefix(prefix) {
            let Some((domain, target)) = rest.split_once('/') else { return false };
            let allow = match target {
                "" => false,
                // Answered with no address, or forwarded to the usual servers,
                // which excepts the domain from a rule for one above it.
                "#" => !is_answer,
                "0.0.0.0" | "::" | "127.0.0.1" if is_answer => false,
                // Another server or address, which is not for filtering to say.
                _ => return false,
            };
            if !is_domain(domain) {
                return false;
            }
            emit(Rule { allow, ..Rule::blocking(domain, Scope::Suffix) });
            return true;
        }
    }

    let content = match line.find('#') {
        // `example.com##.ad` hides elements; it is not a comment.
        Some(at) if at > 0 && !line.as_bytes()[at - 1].is_ascii_whitespace() => return false,
        Some(at) => &line[..at],
        None => line,
    };
    let mut words = content.split_ascii_whitespace();
    let Some(word) = words.next() else { return true };
    if let Ok(address) = word.parse() {
        let mut valid = true;
        for domain in words {
            if HOSTS_BOILERPLATE.contains(&domain) {
                continue;
            }
            if blocks(address) && is_domain(domain) {
                emit(Rule::blocking(domain, Scope::Exact));
            } else {
                valid = false;
            }
        }
        return valid;
    }
    if words.next().is_some() {
        return false;
    }
    // Wildcard domain lists use `*.example.com` for the domain and everything below it.
    let (domain, scope) = match word.strip_prefix("*.") {
        Some(domain) => (domain, Scope::Suffix),
        None => (word, Scope::Exact),
    };
    // `-ads.a.com` and `.example.com^` are for parts of names. A name that ends
    // with a dot is none, because it would match in the middle of others.
    let is_name = domain.contains('.') && is_domain(domain) && !word.starts_with('-');
    if !is_name && (word.starts_with(['-', '_', '.', ':']) || word.contains(['^', '*'])) {
        return parse_adblock(word, emit);
    }
    if !is_name {
        return false;
    }
    emit(Rule::blocking(domain, scope));
    true
}

/// `||example.com^`, `example.com` or `0.0.0.0 example.com`, without options.
/// The core applies these to whole connections, so the URL engine leaves them
/// out. Both use this function, so they agree on which rules those are.
///
/// `-ad-banner.a.com` and `housead-` are URL patterns that only look like names.
/// A word such as `localhost` counts as a name, although the core ignores it:
/// as a pattern it would match in the middle of any URL.
pub fn is_domain_rule(line: &str) -> bool {
    // `example.com # note`. Without a space before it, `##` hides elements.
    let is_note = |&(at, _): &(usize, &str)| line[..at].ends_with(char::is_whitespace);
    let line = line.match_indices('#').next().filter(is_note).map_or(line, |(at, _)| &line[..at]).trim();
    let is_address = |text: &str| text.parse::<IpAddr>().is_ok();
    if let Some((address, _)) = line.split_once(char::is_whitespace) {
        return is_address(address);
    }
    if let Some(domain) = line.strip_prefix("||").and_then(|rest| rest.strip_suffix('^')) {
        return is_domain(domain);
    }
    let is_part_of_name = line.starts_with(['-', '_']) || line.ends_with(['-', '_']);
    is_address(line) || is_domain(line) && !line.starts_with('-') && (line.contains('.') || !is_part_of_name)
}

/// Whether the answer that a rule asks for only blocks. The host is a page of
/// AdGuard that says so. Any other answer could lead a name to a server of the
/// list's choice, so such rules are not applied.
fn is_block(answer: &str) -> bool {
    const BLOCKED: [&str; 7] =
        ["ad-block.dns.adguard.com", "0.0.0.0", "::", "NXDOMAIN", "NXDOMAIN;;", "REFUSED", "REFUSED;;"];
    BLOCKED.contains(&answer)
}

fn parse_adblock<'a>(line: &'a str, mut emit: impl FnMut(Rule<'a>)) -> bool {
    let (allow, body) = match line.strip_prefix("@@") {
        Some(body) => (true, body),
        None => (false, line),
    };
    // `/ads$/` has a `$` that starts no options.
    let from = if body.starts_with('/') { body.rfind('/').unwrap_or(0) } else { 0 };
    let (pattern, options) = match body[from..].find('$') {
        Some(at) => (&body[..from + at], &body[from + at + 1..]),
        None => (body, ""),
    };
    let (mut important, mut cancels, mut has_ignored) = (false, false, false);
    for option in options.split(',').filter(|o| !o.is_empty()) {
        match option {
            "important" => important = true,
            "badfilter" => cancels = true,
            "all" | "document" | "doc" => has_ignored = true,
            // An exception only cancels rewrites, not blocks.
            _ if !allow && option.strip_prefix("dnsrewrite=").is_some_and(is_block) => has_ignored = true,
            // Options such as `third-party` depend on the request, which DNS cannot see.
            _ => return false,
        }
    }
    // It cancels a rule with the same options, and here all of them look alike.
    if cancels && has_ignored {
        return false;
    }
    let anchored = match pattern.strip_prefix("||") {
        Some(rest) => Some((Scope::Suffix, rest)),
        None => pattern.strip_prefix('|').map(|rest| (Scope::Exact, rest)),
    };
    // Without the separator, `||example.co` also matches `example.com`.
    let name = anchored.and_then(|(scope, rest)| {
        let name = rest.strip_suffix("^|").or(rest.strip_suffix(['^', '|']))?;
        match name.strip_prefix("*.") {
            Some(parent) if is_domain(parent) => Some((Scope::Subdomains, parent)),
            _ => is_domain(name).then_some((scope, name)),
        }
    });
    let (scope, domain) = match name {
        Some(name) => name,
        None if canonical(pattern).is_some() => (Scope::Pattern, pattern),
        None => return false,
    };
    emit(Rule { domain, scope, allow, important, cancels });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> (bool, Vec<String>) {
        let mut rules = Vec::new();
        let understood =
            parse_line(line, |r| rules.push(Rule::describe(r.domain, r.scope, r.allow, r.important)));
        (understood, rules)
    }

    #[test]
    fn names_have_labels_of_valid_characters_and_are_no_addresses() {
        let simple = |text: &str| {
            text.len() <= 253
                && !text.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                && text.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
        };
        let mut names = vec!["\u{e4}.com".to_owned(), "a b".into(), "1.2.3.4".into(), "Az-_09.x".into()];
        for length in [62, 63, 64, 252, 253, 254] {
            names.push("a".repeat(length));
            names.push("a".repeat(length) + ".b");
            names.push("a.".repeat(length / 2) + &"b".repeat(length % 2));
            names.push("a.".repeat(length / 2 - 1) + &"b".repeat(length % 2 + 2));
        }
        // Every text of up to 5 of these characters.
        for n in 0..6usize.pow(5) {
            let digits = (0..5).map(|place| n / 6usize.pow(place) % 6);
            names.push(digits.map_while(|digit| ['a', '1', '.', '_', '*'].get(digit)).collect());
        }
        for name in names {
            let (received, expected) = (is_domain(&name), simple(&name));
            assert_eq!(received, expected, "{name:?} is a name: {received} | expected: {expected}");
        }
    }

    /// White space before a line keeps it from the quick path. The fuzz target
    /// `lists` compares them too.
    #[test]
    fn the_quick_path_agrees_with_the_general_one() {
        for line in [
            "||ads.example.com^",
            "||ADS.example^",
            "||zip^",
            "||^",
            "||^^",
            "||||a.com^",
            "||a.com^^",
            "||a.com|^",
            "||*.a.com^",
            "||1.2.3.4^",
            "||a.com$^",
            "||a.com^$important^",
            "||a..com^",
            "||a com^",
            "||a.com#^",
            "||a.com##^",
        ] {
            assert_eq!(
                parse(line),
                parse(&format!(" {line}")),
                "{line:?} | expected: as with a space before"
            );
        }
    }

    #[test]
    fn supported_syntaxes() {
        for (line, expected) in [
            ("||ads.example.com^", vec!["||ads.example.com^"]),
            ("  ||ads.example.com^$important \r", vec!["||ads.example.com^$important"]),
            ("@@||good.example.com^", vec!["@@||good.example.com^"]),
            ("@@|exact.example.com^|", vec!["@@|exact.example.com^"]),
            ("||*.sub.example.com^", vec!["||*.sub.example.com^"]),
            ("||zip^", vec!["||zip^"]),
            ("||ad*.example.com^", vec!["||ad*.example.com^"]),
            ("@@|ad.*.example.com^|", vec!["@@|ad.*.example.com^|"]),
            ("||*.ad*.example.com^$important", vec!["||*.ad*.example.com^$important"]),
            ("||a.com^$dnsrewrite=ad-block.dns.adguard.com", vec!["||a.com^"]),
            ("||a.com^$dnsrewrite=NXDOMAIN;;,important", vec!["||a.com^$important"]),
            ("|a.com^$dnsrewrite=0.0.0.0", vec!["|a.com^"]),
            ("||metrics.", vec!["||metrics."]),
            ("||a.example", vec!["||a.example"]),
            ("@@||a.example^|", vec!["@@||a.example^"]),
            ("||a.example|", vec!["||a.example^"]),
            ("|load.gtm.$important", vec!["|load.gtm.$important"]),
            ("-ads1.", vec!["-ads1."]),
            ("-ads.a.com", vec!["-ads.a.com"]),
            ("-ads-*.a.com^", vec!["-ads-*.a.com^"]),
            (".a.com^", vec![".a.com^"]),
            ("://mine.a.com^", vec!["://mine.a.com^"]),
            ("@@-ads.a.com^|", vec!["@@-ads.a.com^|"]),
            ("||1.2.3.4^", vec!["||1.2.3.4^"]),
            ("||2001:db8::1^", vec!["||2001:db8::1^"]),
            ("/^Ads?[0-9]+[.]/", vec!["/^Ads?[0-9]+[.]/"]),
            ("@@/ads$/$important", vec!["@@/ads$/$important"]),
            ("0.0.0.0 a.com b.com # note", vec!["|a.com^", "|b.com^"]),
            ("127.0.0.1\tlocalhost", vec![]),
            ("::1 ip6-localhost ip6-loopback", vec![]),
            ("tracker.example.net", vec!["|tracker.example.net^"]),
            ("*.wild.example.net", vec!["||wild.example.net^"]),
            ("address=/ads.example/0.0.0.0", vec!["||ads.example^"]),
            ("local=/ads.example/", vec!["||ads.example^"]),
            ("! comment", vec![]),
            ("# comment", vec![]),
            ("[Adblock Plus 2.0]", vec![]),
            ("", vec![]),
            ("\u{feff}! byte order mark", vec![]),
        ] {
            assert_eq!(parse(line), (true, expected.iter().map(|s| s.to_string()).collect()), "{line:?}");
        }
    }

    #[test]
    fn dnsmasq_lines_block_only_without_a_server_to_ask() {
        let block = Some("||x.example^");
        for (line, rule) in [
            ("address=/x.example/", block),
            ("address=/x.example/#", block),
            ("address=/x.example/0.0.0.0", block),
            ("address=/x.example/::", block),
            ("address=/x.example/127.0.0.1", block),
            ("local=/x.example/", block),
            ("server=/x.example/", block),
            // `#` stands for the usual servers, so this excepts the domain.
            ("server=/x.example/#", Some("@@||x.example^")),
            ("local=/x.example/#", Some("@@||x.example^")),
            ("address=/x.example/192.0.2.1", None),
            ("server=/x.example/127.0.0.1", None),
            ("server=/x.example/0.0.0.0", None),
            ("local=/x.example/::", None),
            ("server=/x.example/192.0.2.1#5353", None),
        ] {
            let expected = (rule.is_some(), rule.into_iter().map(str::to_owned).collect::<Vec<_>>());
            assert_eq!(parse(line), expected, "{line:?} | expected: (understood, rules) as here");
        }
    }

    #[test]
    fn invalid_expressions_do_not_apply() {
        for (line, expected) in [
            ("/ads[.]/", true),
            ("||a.com^", true),
            ("! /ads(/", true),
            ("/ads(/", false),
            ("||a.com/x", false),
        ] {
            assert_eq!(is_applicable(line), expected, "{line:?}");
        }
    }

    #[test]
    fn badfilter_cancels_the_rule_without_it() {
        for (line, same_rule) in [
            ("||a.com^$badfilter", "||a.com^"),
            ("||a.com^$important,badfilter", "||a.com^$important"),
            ("@@|a.com^$badfilter,important", "@@|a.com^$important"),
        ] {
            let mut received = Vec::new();
            assert!(parse_line(line, |rule| received.push(rule)), "{line:?} was not understood");
            parse_line(same_rule, |rule| {
                assert_eq!(received, [Rule { cancels: true, ..rule }], "{line:?}");
            });
        }
        for line in ["||a.com^$third-party,badfilter", "||a.com^$all,badfilter", "||a.com^$badfilter,doc"] {
            assert_eq!(parse(line), (false, vec![]), "{line:?} cancels another rule than ||a.com^");
        }
    }

    #[test]
    fn rules_dns_cannot_express_are_reported_and_never_guessed() {
        for line in [
            "||example.com^$third-party",
            "||example.com/ads/*",
            "||example.com^$dnsrewrite=1.2.3.4",
            "||example.com^$dnsrewrite=NOERROR;A;1.2.3.4",
            "||example.com^$dnsrewrite=other.example",
            "||example.com^$dnsrewrite=",
            "||example.com^$dnsrewrite",
            "||example.com^$dnsrewrite=NXDOMAIN,badfilter",
            "@@||example.com^$dnsrewrite=NXDOMAIN",
            "||ad*^",
            "||a.com/*",
            "example.com.",
            "a-banner.",
            "@@example.com^$third-party",
            "||ad*.example.com^$third-party",
            "/banner.js",
            "/banner[0-9]+/$third-party",
            "/ads/ # note",
            "example.com##.ad",
            "##.ad",
            "#@#.ad",
            "two words",
            "-ad-banner. 2",
            "||exämple.com^",
            "server=/lan/192.168.1.1",
            "1.2.3.4^",
            "nodot",
            "||^",
            "@@",
            "|",
        ] {
            assert_eq!(parse(line), (false, vec![]), "{line:?}");
        }
    }

    #[test]
    fn hosts_lines_block_only_with_an_address_that_leads_nowhere() {
        for (line, blocked, redirects) in [
            ("0.0.0.0 ads.example", 1, false),
            (":: ads.example", 1, false),
            ("127.0.0.2 ads.example", 1, false),
            ("::1 ads.example", 1, false),
            ("192.168.1.10 nas.example # note", 0, true),
            ("2001:db8::1 nas.example", 0, true),
            ("255.255.255.255 broadcasthost", 0, false),
            ("192.168.1.10 # nas.example", 0, false),
        ] {
            let (understood, rules) = parse(line);
            assert_eq!(
                (understood, rules.len(), is_redirect(line)),
                (!redirects, blocked, redirects),
                "{line:?}"
            );
        }
    }

    #[test]
    fn only_rules_for_whole_domains_are_domain_rules() {
        for (line, expected) in [
            ("||ads.example^", true),
            (" ||ads.example^\r\n", true),
            ("bare.example\n", true),
            ("0.0.0.0 hosts.example", true),
            ("::1\tlocalhost", true),
            ("||ads.example^$third-party", false),
            ("||ads.example", false),
            ("||ads.example/banner^", false),
            ("@@||good.example^", false),
            ("/banner.js", false),
            ("site.example##.ad", false),
            ("! comment", false),
            ("example.com # note", true),
            ("example.com\t## note", true),
            ("example.com /ad # note", false),
            ("two words", false),
            ("\n", false),
            ("localhost", true),
            ("_dmarc.example.com", true),
            ("192.0.2.1", true),
            ("||192.0.2.1^", false),
            ("-ad-banner.", false),
            ("_ad_leaderboard.", false),
            ("-housead-", false),
        ] {
            let received = is_domain_rule(line);
            assert_eq!(received, expected, "{line:?} is a domain rule: {received} | expected: {expected}");
        }
    }
}
