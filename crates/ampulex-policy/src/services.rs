//! Well-known services such as YouTube, which a policy blocks by their ids. The
//! catalog is part of the program, compressed, and only in memory while it is
//! read: `bun run services` in `ui` updates `services.txt`.

use ampulex_filter::{Compiler, DomainSet, Hit, parse_line};
use ampulex_protocol::{Config, api::Service};
use std::collections::HashSet;

static PACKED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/services.deflate"));

/// Stands before the name of a service in [`Reason::lists`]. No list can have
/// such an id, because of the colon.
///
/// [`Reason::lists`]: ampulex_protocol::api::Reason::lists
const SERVICE: &str = "service:";

/// Services in one set, which has a bit for each.
const SERVICES_PER_SET: usize = 64;

/// The catalog as text: `[id group] Name`, and below it the rules, one per line.
fn unpacked() -> String {
    let (size, packed) = PACKED.split_first_chunk().unwrap_or((&[0; 4], &[]));
    let mut text = Vec::with_capacity(u32::from_le_bytes(*size) as usize);
    // The build wrote both, and a test reads all of it.
    let _ = flate2::Decompress::new(false).decompress_vec(packed, &mut text, flate2::FlushDecompress::Finish);
    String::from_utf8(text).unwrap_or_default()
}

struct Entry<'a> {
    id: &'a str,
    group: &'a str,
    name: &'a str,
    rules: &'a str,
}

fn entries(catalog: &str) -> impl Iterator<Item = Entry<'_>> {
    // No rule begins with a bracket.
    catalog.split("\n[").filter_map(|entry| {
        let (head, rules) = entry.split_once('\n')?;
        let (key, name) = head.strip_prefix('[').unwrap_or(head).split_once("] ")?;
        let (id, group) = key.split_once(' ')?;
        Some(Entry { id, group, name, rules })
    })
}

/// All services that a policy can block, sorted by id.
pub fn services() -> Vec<Service> {
    let service = |entry: Entry<'_>| Service {
        id: entry.id.into(),
        name: entry.name.into(),
        group: entry.group.into(),
    };
    entries(&unpacked()).map(service).collect()
}

/// The policies that name services which the catalog does not have, each with
/// the id. They can disappear from it with an update.
pub fn unknown_services(config: &Config) -> Vec<(&str, &str)> {
    if config.policy.iter().all(|policy| policy.services.is_empty()) {
        return Vec::new();
    }
    let catalog = unpacked();
    let known: HashSet<_> = entries(&catalog).map(|entry| entry.id).collect();
    let chosen =
        config.policy.iter().flat_map(|p| p.services.iter().map(|id| (p.name.as_str(), id.as_str())));
    chosen.filter(|(_, id)| !known.contains(id)).collect()
}

/// The rules of the services that a policy blocks. Takes no memory without any.
#[derive(Default)]
pub(crate) struct BlockedServices {
    sets: Vec<DomainSet>,
}

impl BlockedServices {
    /// For each list of ids, its services. Reads the catalog once, and only if
    /// there is an id.
    pub fn of_all<'a>(chosen: impl Iterator<Item = &'a [String]> + Clone) -> Vec<Self> {
        let catalog = if chosen.clone().all(<[_]>::is_empty) { String::new() } else { unpacked() };
        chosen.map(|ids| Self::new(&catalog, ids)).collect()
    }

    fn new(catalog: &str, ids: &[String]) -> Self {
        if ids.is_empty() {
            return Self::default();
        }
        let chosen: Vec<_> = entries(catalog).filter(|entry| ids.iter().any(|id| id == entry.id)).collect();
        let sets = chosen.chunks(SERVICES_PER_SET).map(|services| {
            // The set keeps the names for the log.
            let names = services.iter().map(|service| format!("{SERVICE}{}", service.name)).collect();
            let mut compiler = Compiler::new(0, names);
            for (bit, service) in services.iter().enumerate() {
                for line in service.rules.lines() {
                    parse_line(line, |rule| compiler.add_rule(bit as u8, rule));
                }
            }
            compiler.build().unwrap_or_default()
        });
        Self { sets: sets.collect() }
    }

    /// The rule that blocks a name, and the number of its set.
    pub fn lookup(&self, name: &[u8]) -> Option<(u8, Hit)> {
        self.sets.iter().enumerate().find_map(|(number, set)| {
            let mut services = u64::MAX;
            loop {
                let hit = set.lookup(name, services)?;
                if !hit.allow {
                    return Some((number as u8, hit));
                }
                // An exception is for its own service: that QQ goes without
                // wx.qq.com does not allow it when WeChat is blocked as well.
                services &= !hit.lists;
            }
        })
    }

    /// The services that have a rule, for [`Reason::lists`], and its text.
    ///
    /// [`Reason::lists`]: ampulex_protocol::api::Reason::lists
    pub fn describe(&self, number: u8, hit: &Hit, name: &str) -> (Vec<String>, String) {
        // The policy can have changed since the lookup.
        let Some(set) = self.sets.get(usize::from(number)) else { return Default::default() };
        (set.lists_of(hit), set.rule(hit, name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ampulex_filter::is_applicable;
    use ampulex_protocol::config::PolicyConfig;

    fn ids(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|id| (*id).to_owned()).collect()
    }

    /// The names of the services that block `name`, or nothing if it is not blocked.
    fn blockers(blocked: &BlockedServices, name: &str) -> Vec<String> {
        let found = blocked.lookup(name.as_bytes());
        found.map(|(number, hit)| blocked.describe(number, &hit, name).0).unwrap_or_default()
    }

    #[test]
    fn the_whole_catalog_can_be_read_and_applied() {
        let catalog = unpacked();
        let source = include_str!("services.txt").lines().filter(|line| !line.starts_with('#'));
        assert!(catalog.lines().eq(source), "the program has another catalog than services.txt");
        let services = services();
        assert_eq!(services.len(), catalog.lines().filter(|line| line.starts_with('[')).count());
        assert!(services.is_sorted_by(|a, b| a.id < b.id), "expected: sorted by id, each once");
        for entry in entries(&catalog) {
            let mut config = Config::default();
            let services = ids(&[entry.id]);
            config.policy = vec![PolicyConfig { name: "kids".into(), services, ..Default::default() }];
            assert_eq!(config.validate(), [], "{:?} | expected: an id for policy.services", entry.id);
            assert!(!entry.name.is_empty() && !entry.group.is_empty(), "{} has no name or group", entry.id);
            assert!(!entry.rules.is_empty(), "{} has no rules", entry.id);
            for rule in entry.rules.lines() {
                let mut count = 0;
                let is_understood = parse_line(rule, |_| count += 1);
                assert!(
                    is_understood && count == 1 && is_applicable(rule),
                    "{rule:?} of {} is no rule",
                    entry.id
                );
            }
        }
    }

    /// More than fit into one set, so each limit of a set is passed here.
    #[test]
    fn every_service_can_be_blocked_at_once() {
        let catalog = unpacked();
        let all: Vec<_> = entries(&catalog).map(|entry| entry.id.to_owned()).collect();
        let blocked = BlockedServices::new(&catalog, &all);
        assert_eq!(blocked.sets.len(), all.len().div_ceil(SERVICES_PER_SET));
        for entry in entries(&catalog) {
            for rule in entry.rules.lines().filter(|rule| !rule.starts_with("@@")) {
                // A `*` also stands for nothing.
                let name = rule.trim_matches(['|', '^', '*']).replace('*', "");
                assert!(blocked.lookup(name.as_bytes()).is_some(), "{name} is allowed | expected: {rule}");
            }
        }
        let size: usize = blocked.sets.iter().map(DomainSet::size_bytes).sum();
        assert!(size < 64 << 10, "all services take {size} bytes | expected: less than 64 KiB");
    }

    #[test]
    fn a_set_has_room_for_64_services_and_the_next_gets_the_others() {
        let catalog: String = (0..65).map(|n| format!("[s{n} x] S{n}\n||s{n}.example^\n")).collect();
        for (count, sets) in [(0, 0), (1, 1), (64, 1), (65, 2)] {
            let chosen: Vec<_> = (0..count).map(|n| format!("s{n}")).collect();
            let blocked = BlockedServices::new(&catalog, &chosen);
            assert_eq!(blocked.sets.len(), sets, "sets for {count} services");
            for n in 0..65 {
                let expected = if n < count { vec![format!("service:S{n}")] } else { vec![] };
                assert_eq!(blockers(&blocked, &format!("www.s{n}.example")), expected, "{count} services");
            }
        }
    }

    #[test]
    fn rules_for_whole_domains_exact_names_and_parts_of_names_work() {
        let catalog = "[a x] A\n||whole.example^\n|exact.example^\n||img-*.cdn.example^\n*-video.cdn.example^\n\
                       [b x] B\n||whole.example^\n";
        let blocked = BlockedServices::new(catalog, &ids(&["a"]));
        for (name, rule) in [
            ("whole.example", Some("||whole.example^")),
            ("www.whole.example", Some("||whole.example^")),
            ("notwhole.example", None),
            ("exact.example", Some("|exact.example^")),
            ("www.exact.example", None),
            ("img-7.cdn.example", Some("||img-*.cdn.example^")),
            ("x.img-7.cdn.example", Some("||img-*.cdn.example^")),
            ("img.cdn.example", None),
            ("my-video.cdn.example", Some("-video.cdn.example^")),
        ] {
            let found = blocked.lookup(name.as_bytes()).map(|(n, hit)| blocked.describe(n, &hit, name).1);
            assert_eq!(found.as_deref(), rule, "rule for {name}");
        }
        let both = BlockedServices::new(catalog, &ids(&["b", "a", "gone"]));
        assert_eq!(blockers(&both, "whole.example"), ["service:A", "service:B"]);
    }

    #[test]
    fn an_exception_is_only_for_its_own_service() {
        let catalog = "[qq x] QQ\n@@||wx.qq.example^\n||qq.example^\n[wechat x] WeChat\n||wx.qq.example^\n";
        for (chosen, expected) in [
            (&["qq"][..], &[][..]),
            (&["wechat"], &["service:WeChat"]),
            (&["qq", "wechat"], &["service:WeChat"]),
        ] {
            let blocked = BlockedServices::new(catalog, &ids(chosen));
            assert_eq!(blockers(&blocked, "a.wx.qq.example"), expected, "with {chosen:?}");
            let is_blocked = blocked.lookup(b"www.qq.example").is_some();
            assert_eq!(is_blocked, chosen.contains(&"qq"), "www.qq.example with {chosen:?}");
        }
    }

    #[test]
    fn unknown_ids_are_found_in_every_policy() {
        let mut config = Config::default();
        let policy = |name: &str, services| PolicyConfig {
            name: name.into(),
            services: ids(services),
            ..Default::default()
        };
        config.policy = vec![policy("none", &[])];
        assert_eq!(unknown_services(&config), []);
        config.policy = vec![policy("none", &[]), policy("kids", &["youtube", "gone", "tiktok"])];
        assert_eq!(unknown_services(&config), [("kids", "gone")]);
        config.policy.push(policy("guests", &["YouTube"]));
        assert_eq!(unknown_services(&config), [("kids", "gone"), ("guests", "YouTube")]);
    }

    #[test]
    fn without_services_nothing_is_read_or_kept() {
        let none: [&[String]; 2] = [&[], &[]];
        let blocked = BlockedServices::of_all(none.into_iter());
        assert!(blocked.len() == 2 && blocked.iter().all(|services| services.sets.capacity() == 0));
        let chosen = ids(&["youtube"]);
        let blocked = BlockedServices::of_all([&chosen[..], &[]].into_iter());
        assert_eq!(blockers(&blocked[0], "www.youtube.com"), ["service:YouTube"]);
        assert_eq!(blockers(&blocked[1], "www.youtube.com"), [""; 0]);
    }
}
