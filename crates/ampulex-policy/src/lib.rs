//! `(device, host, state) -> action`. Nothing here does I/O or reads a clock,
//! so the DNS core, the proxy and future clients decide alike.

mod safe_search;
mod services;

use ampulex_filter::{Compiler, DomainSet, Hit, Rule, Scope, parse_line};
use ampulex_protocol::{
    api::Reason,
    config::{
        BlockMode, Config, DEFAULT_POLICY, Level, ListConfig, ListKind, LogMode, PolicyConfig,
        RefusedCertificate, YoutubeMode,
    },
    net::{Cidr, canonical, parse_mac},
};
use services::BlockedServices;
use std::{collections::HashMap, fmt, net::IpAddr, sync::Arc};

pub use services::{services, unknown_services};

const DEFAULT_EXCLUSIONS: &str = include_str!("exclusions.txt");
/// Name shown for the user's own rules.
pub const CUSTOM_LIST: &str = "custom";
/// Stands for a list in the reason of [`Verdict::Rebinding`]. No list can have
/// this id, because of the dot.
pub const REBIND_PROTECTION: &str = "dns.rebind_protection";
/// The same for [`Verdict::DevicePaused`].
pub const DEVICE_PAUSE: &str = "pause:device";
/// The same for [`Verdict::SafeSearch`].
pub const SAFE_SEARCH: &str = "policy.safe_search";

/// Lowercases a host and drops the trailing dot.
pub fn normalize_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

fn suffix_set<'a>(domains: impl IntoIterator<Item = &'a str>) -> DomainSet {
    let mut compiler = Compiler::new(0, vec![CUSTOM_LIST.into()]);
    for domain in domains {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        compiler.add_rule(0, Rule::blocking(domain, Scope::Suffix));
    }
    compiler.build().unwrap_or_default()
}

/// What a policy says about answers: settings of the network that it can have for
/// itself, and safe search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choices {
    pub block_ipv6: bool,
    pub block_mode: BlockMode,
    pub block_private_relay: bool,
    pub log_queries: LogMode,
    pub safe_search: bool,
    pub youtube: Option<YoutubeMode>,
}

impl Choices {
    /// Those of `policy`, and where it has none, or without one, those of the
    /// network.
    fn new(config: &Config, policy: Option<&PolicyConfig>) -> Self {
        let dns = &config.dns;
        Self {
            block_ipv6: policy.and_then(|p| p.block_ipv6).unwrap_or(dns.block_ipv6),
            block_mode: policy.and_then(|p| p.block_mode).unwrap_or(dns.block.mode),
            block_private_relay: policy
                .and_then(|p| p.block_private_relay)
                .unwrap_or(dns.block_private_relay),
            log_queries: policy.and_then(|p| p.log_queries).unwrap_or(config.log.queries),
            safe_search: policy.is_some_and(|p| p.safe_search),
            youtube: policy.and_then(|p| p.youtube),
        }
    }

    /// The name whose addresses devices get instead of those of `host`, which
    /// must be lowercase, without a trailing dot.
    pub fn safe_name(&self, host: &str) -> Option<&'static str> {
        let search = if self.safe_search { safe_search::search_name(host) } else { None };
        search.or_else(|| safe_search::youtube_name(host, self.youtube?))
    }
}

struct Policy {
    name: String,
    blocking: bool,
    /// Lists this policy uses; `None` means all of them.
    lists: Option<Vec<String>>,
    /// Those of them that are enabled and have URL rules for the proxy. `None`
    /// if that is all of the enabled ones.
    url_lists: Option<Vec<String>>,
    block: DomainSet,
    services: BlockedServices,
    allow: DomainSet,
    choices: Choices,
    /// Hosts whose certificate a device refuses are inspected all the same.
    blocks_refused: bool,
}

struct Device {
    id: String,
    name: String,
    policy: usize,
    level: Option<Level>,
}

/// Who is asking, resolved once for each client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Client {
    device: Option<usize>,
    policy: usize,
    pub level: Level,
}

/// Domain rules in effect. Rebuilt when lists change, shared by all policies.
#[derive(Default)]
pub struct DomainRules {
    compiled: Arc<DomainSet>,
    custom: DomainSet,
    /// Lists each policy uses, as a mask of `compiled`; indexed like the policies.
    masks: Vec<u64>,
}

impl DomainRules {
    pub fn compiled(&self) -> &Arc<DomainSet> {
        &self.compiled
    }

    /// Whether any rule is for the addresses of servers.
    pub fn has_address_rules(&self) -> bool {
        self.compiled.has_address_rules() || self.custom.has_address_rules()
    }

    fn mask(&self, client: Client) -> u64 {
        self.masks.get(client.policy).copied().unwrap_or(u64::MAX)
    }
}

/// Outcome for one domain. Copyable so the hot path never allocates; turn it
/// into text with [`PolicyEngine::reason`] only when it is logged or shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No rule matched, or blocking is off.
    Default,
    Allowed(Source, Hit),
    Blocked(Source, Hit),
    /// A public name led to this address of the local network.
    Rebinding(IpAddr),
    /// Blocking is paused for the device that asks.
    DevicePaused,
    /// Not blocked, and answered with the addresses of this name.
    SafeSearch {
        name: &'static str,
        /// A rule allows the name that was asked for, or blocking is paused.
        is_allowed: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Policy(usize),
    /// The services that a policy blocks, and which of their sets.
    Services {
        policy: usize,
        set: u8,
    },
    Custom,
    Lists,
}

impl Verdict {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked(..) | Self::Rebinding(_))
    }

    /// The same for a name that is answered with the addresses of `name`.
    pub fn with_safe_search(self, name: &'static str) -> Self {
        Self::SafeSearch { name, is_allowed: matches!(self, Self::Allowed(..) | Self::DevicePaused) }
    }

    /// Whether no rule decided about the name, so that those about the aliases
    /// and addresses in its answer count.
    pub fn is_undecided(&self) -> bool {
        matches!(self, Self::Default | Self::SafeSearch { is_allowed: false, .. })
    }

    fn from_hit(source: Source, hit: Hit) -> Self {
        if hit.allow { Self::Allowed(source, hit) } else { Self::Blocked(source, hit) }
    }
}

/// What the proxy does with a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Block,
    Passthrough,
    Inspect,
}

pub struct PolicyEngine {
    policies: Vec<Policy>,
    devices: Vec<Device>,
    by_ip: HashMap<IpAddr, usize>,
    by_mac: HashMap<[u8; 6], usize>,
    /// Longest prefix first.
    by_network: Vec<(Cidr, usize)>,
    default_level: Level,
    exclusions: DomainSet,
    custom_rules: Arc<[String]>,
}

impl fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PolicyEngine({} policies, {} devices)", self.policies.len(), self.devices.len())
    }
}

impl PolicyEngine {
    /// Expects a configuration that passed validation; invalid parts are ignored.
    pub fn new(config: &Config) -> Self {
        // The proxy does not use lists of exceptions.
        let has_urls = |list: &&ListConfig| list.enabled && list.kind == ListKind::Block;
        let all_url_lists: Vec<_> = config.filter.list.iter().filter(has_urls).map(|l| &l.id).collect();
        let url_lists = |lists: &Vec<String>| {
            let chosen: Vec<_> =
                all_url_lists.iter().copied().filter(|id| lists.contains(id)).cloned().collect();
            (chosen.len() < all_url_lists.len()).then_some(chosen)
        };
        let services = BlockedServices::of_all(config.policy.iter().map(|p| &p.services[..]));
        let mut policies: Vec<Policy> = config
            .policy
            .iter()
            .zip(services)
            .map(|(p, services)| Policy {
                name: p.name.clone(),
                blocking: p.blocking,
                lists: p.lists.clone(),
                url_lists: p.lists.as_ref().and_then(url_lists),
                block: suffix_set(p.block.iter().map(String::as_str)),
                services,
                allow: suffix_set(p.allow.iter().map(String::as_str)),
                choices: Choices::new(config, Some(p)),
                blocks_refused: p.refused_certificate == RefusedCertificate::Block,
            })
            .collect();
        // Index 0 is always the default policy, configured or not.
        match policies.iter().position(|p| p.name == DEFAULT_POLICY) {
            Some(at) => policies.swap(0, at),
            None => policies.insert(
                0,
                Policy {
                    name: DEFAULT_POLICY.into(),
                    blocking: true,
                    lists: None,
                    url_lists: None,
                    block: DomainSet::default(),
                    services: BlockedServices::default(),
                    allow: DomainSet::default(),
                    choices: Choices::new(config, None),
                    blocks_refused: false,
                },
            ),
        }

        let mut engine = Self {
            devices: Vec::with_capacity(config.device.len()),
            by_ip: HashMap::new(),
            by_mac: HashMap::new(),
            by_network: Vec::new(),
            // Without the proxy there is nothing beyond DNS to act on.
            default_level: if config.proxy.enabled { config.proxy.default_level } else { Level::Dns },
            exclusions: suffix_set(
                config.proxy.exclude.iter().map(String::as_str).chain(
                    DEFAULT_EXCLUSIONS
                        .lines()
                        .filter(|l| config.proxy.default_exclusions && !l.is_empty() && !l.starts_with('#')),
                ),
            ),
            custom_rules: config.filter.rules.clone().into(),
            policies,
        };
        for (index, device) in config.device.iter().enumerate() {
            for text in &device.matches {
                if let Some(mac) = parse_mac(text) {
                    engine.by_mac.insert(mac, index);
                } else if let Ok(net) = text.parse::<Cidr>() {
                    if net == Cidr::host(net.address) {
                        engine.by_ip.insert(net.address, index);
                    } else {
                        engine.by_network.push((net, index));
                    }
                }
            }
            engine.devices.push(Device {
                id: device.id.clone(),
                name: if device.name.is_empty() { device.id.clone() } else { device.name.clone() },
                policy: engine.policies.iter().position(|p| p.name == device.policy).unwrap_or(0),
                level: device.level.map(|level| if config.proxy.enabled { level } else { Level::Dns }),
            });
        }
        engine.by_network.sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix));
        engine
    }

    /// Whether MAC addresses are worth looking up at all.
    pub fn needs_mac(&self) -> bool {
        !self.by_mac.is_empty()
    }

    /// Addresses are hints: an exact one wins, then the MAC, then a network.
    pub fn identify(&self, ip: IpAddr, mac: Option<[u8; 6]>) -> Client {
        let ip = canonical(ip);
        let device =
            self.by_ip.get(&ip).or_else(|| self.by_mac.get(&mac?)).copied().or_else(|| {
                self.by_network.iter().find(|(net, _)| net.contains(ip)).map(|(_, index)| *index)
            });
        let configured = device.map(|index| &self.devices[index]);
        Client {
            device,
            policy: configured.map_or(0, |d| d.policy),
            level: configured.and_then(|d| d.level).unwrap_or(self.default_level),
        }
    }

    /// The device with this id.
    pub fn client_of(&self, id: &str) -> Option<Client> {
        let index = self.devices.iter().position(|device| device.id == id)?;
        let Device { policy, level, .. } = self.devices[index];
        Some(Client { device: Some(index), policy, level: level.unwrap_or(self.default_level) })
    }

    pub fn device_id(&self, client: Client) -> Option<&str> {
        client.device.map(|index| self.devices[index].id.as_str())
    }

    pub fn device_name(&self, client: Client) -> Option<&str> {
        client.device.map(|index| self.devices[index].name.as_str())
    }

    pub fn policy_name(&self, client: Client) -> &str {
        &self.policies[client.policy].name
    }

    pub fn choices(&self, client: Client) -> Choices {
        self.policies[client.policy].choices
    }

    /// Lists whose URL rules apply to the client; `None` means all of them.
    pub fn url_lists(&self, client: Client) -> &Option<Vec<String>> {
        &self.policies[client.policy].url_lists
    }

    /// The different choices of lists among clients that the proxy inspects.
    /// All lists come first, then the choices in the order of the devices.
    pub fn inspected_url_lists(&self) -> Vec<&Option<Vec<String>>> {
        let devices = self.devices.iter().map(|d| (d.policy, d.level.unwrap_or(self.default_level)));
        let inspected =
            devices.chain([(0, self.default_level)]).filter(|(_, level)| *level == Level::Inspect);
        let policies = inspected.map(|(policy, _)| &self.policies[policy]).filter(|p| p.blocking);
        let mut choices: Vec<_> = Vec::new();
        for policy in policies {
            if !choices.contains(&&policy.url_lists) {
                choices.push(&policy.url_lists);
            }
        }
        choices.sort_by_key(|lists| lists.is_some());
        choices
    }

    /// Combines a compiled set with this configuration's custom rules.
    pub fn domain_rules(&self, compiled: Arc<DomainSet>) -> DomainRules {
        let mut custom = Compiler::new(0, vec![CUSTOM_LIST.into()]);
        for line in self.custom_rules.iter() {
            parse_line(line, |rule| {
                // A bare name typed by a person means the whole domain.
                let written = line.split('#').next().unwrap_or_default().trim();
                let typed_name = rule.scope == Scope::Exact && written == rule.domain;
                custom
                    .add_rule(0, Rule { scope: if typed_name { Scope::Suffix } else { rule.scope }, ..rule });
            });
        }
        let masks = self
            .policies
            .iter()
            .map(|p| compiled.mask(|id| p.lists.as_ref().is_none_or(|lists| lists.iter().any(|l| l == id))))
            .collect();
        DomainRules { compiled, custom: custom.build().unwrap_or_default(), masks }
    }

    /// The most specific source decides: policy domains and services,
    /// then custom rules, then lists. `name` must be lowercase, without a trailing dot.
    pub fn decide(&self, rules: &DomainRules, client: Client, name: &[u8]) -> Verdict {
        let policy = &self.policies[client.policy];
        if !policy.blocking {
            return Verdict::Default;
        }
        let own = Source::Policy(client.policy);
        if let Some(mut hit) = policy.allow.lookup(name, 1) {
            hit.allow = true;
            return Verdict::Allowed(own, hit);
        }
        if let Some(hit) = policy.block.lookup(name, 1) {
            return Verdict::Blocked(own, hit);
        }
        if let Some((set, hit)) = policy.services.lookup(name) {
            return Verdict::Blocked(Source::Services { policy: client.policy, set }, hit);
        }
        if let Some(hit) = rules.custom.lookup(name, 1) {
            return Verdict::from_hit(Source::Custom, hit);
        }
        match rules.compiled.lookup(name, rules.mask(client)) {
            Some(hit) => Verdict::from_hit(Source::Lists, hit),
            None => Verdict::Default,
        }
    }

    /// The same for the address of a server, which only custom rules and lists
    /// can have.
    pub fn decide_address(&self, rules: &DomainRules, client: Client, address: IpAddr) -> Verdict {
        if !self.policies[client.policy].blocking {
            return Verdict::Default;
        }
        if let Some(hit) = rules.custom.lookup_address(address, 1) {
            return Verdict::from_hit(Source::Custom, hit);
        }
        match rules.compiled.lookup_address(address, rules.mask(client)) {
            Some(hit) => Verdict::from_hit(Source::Lists, hit),
            None => Verdict::Default,
        }
    }

    pub fn reason(&self, rules: &DomainRules, verdict: Verdict, name: &str) -> Option<Reason> {
        let (source, hit) = match verdict {
            Verdict::Default => return None,
            Verdict::Rebinding(address) => {
                let rule = address.to_canonical().to_string();
                return Some(Reason { lists: vec![REBIND_PROTECTION.into()], rule });
            }
            Verdict::DevicePaused => {
                let rule = "blocking is paused for this device".into();
                return Some(Reason { lists: vec![DEVICE_PAUSE.into()], rule });
            }
            Verdict::SafeSearch { name, .. } => {
                return Some(Reason { lists: vec![SAFE_SEARCH.into()], rule: name.into() });
            }
            Verdict::Allowed(source, hit) | Verdict::Blocked(source, hit) => (source, hit),
        };
        let policy_id = |index: usize| {
            let name = self.policies.get(index).map_or("", |p| p.name.as_str());
            format!("policy:{name}")
        };
        let (set, lists) = match source {
            // Policies have plain names, whose rules any set can describe.
            Source::Policy(index) => (&rules.custom, vec![policy_id(index)]),
            Source::Services { policy, set } => {
                let (services, rule) = self.policies.get(policy)?.services.describe(set, &hit, name);
                let lists = std::iter::once(policy_id(policy)).chain(services).collect();
                return Some(Reason { lists, rule });
            }
            Source::Custom => (&rules.custom, vec![CUSTOM_LIST.into()]),
            Source::Lists => (&*rules.compiled, rules.compiled.lists_of(&hit)),
        };
        Some(Reason { lists, rule: set.rule(&hit, name) })
    }

    /// Decides a proxied connection. `failed_before` means that this client
    /// refused our certificate for this host.
    pub fn connection(&self, client: Client, verdict: Verdict, host: &[u8], failed_before: bool) -> Action {
        if client.level == Level::Dns {
            return Action::Passthrough;
        }
        if verdict.is_blocked() {
            return Action::Block;
        }
        // A policy that blocks nothing has no use for reading traffic either.
        let policy = &self.policies[client.policy];
        let is_filtered = policy.blocking;
        let is_excluded =
            failed_before && !policy.blocks_refused || self.exclusions.lookup(host, 1).is_some();
        if client.level == Level::Inspect && is_filtered && !is_excluded {
            return Action::Inspect;
        }
        Action::Passthrough
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ampulex_protocol::config::{DeviceConfig, PolicyConfig};

    fn device(id: &str, matches: &str, policy: &str, level: Option<Level>) -> DeviceConfig {
        DeviceConfig {
            id: id.into(),
            name: String::new(),
            matches: vec![matches.into()],
            policy: policy.into(),
            level,
        }
    }

    fn config() -> Config {
        let mut config = Config::default();
        config.proxy.enabled = true;
        config.proxy.exclude = vec!["private.example".into()];
        config.filter.rules = vec!["@@||fine.ads.com^".into(), "typed.com".into(), "-typed.".into()];
        config.filter.rules.push("noted.com  # why".into());
        config.policy = vec![
            PolicyConfig {
                name: "kids".into(),
                lists: Some(vec!["social".into()]),
                block: vec!["games.com".into()],
                ..Default::default()
            },
            PolicyConfig { name: "off".into(), blocking: false, ..Default::default() },
            PolicyConfig { name: "work".into(), allow: vec!["ads.com".into()], ..Default::default() },
        ];
        config.device = vec![
            device("tablet", "aa:bb:cc:dd:ee:ff", "kids", None),
            device("lab", "10.0.0.0/8", "off", None),
            device("laptop", "10.0.0.5", "work", Some(Level::Inspect)),
            device("tv", "10.0.0.6", "default", Some(Level::Dns)),
        ];
        config
    }

    fn rules(engine: &PolicyEngine) -> DomainRules {
        let mut compiler = Compiler::new(9, vec!["ads".into(), "social".into()]);
        compiler.add_list(0, false, &b"||ads.com^\n"[..]).unwrap();
        compiler.add_list(1, false, &b"||social.com^\n"[..]).unwrap();
        engine.domain_rules(Arc::new(compiler.build().unwrap()))
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn identification_prefers_exact_address_then_mac_then_network() {
        let engine = PolicyEngine::new(&config());
        let id = |address: &str, mac| engine.device_id(engine.identify(ip(address), mac));
        let tablet = parse_mac("aa:bb:cc:dd:ee:ff");
        assert_eq!(id("10.0.0.5", tablet), Some("laptop"));
        assert_eq!(id("::ffff:10.0.0.5", None), Some("laptop"));
        assert_eq!(id("10.0.0.9", tablet), Some("tablet"));
        assert_eq!(id("fd00::77", tablet), Some("tablet"));
        assert_eq!(id("10.0.0.9", None), Some("lab"));
        assert_eq!(id("192.168.0.2", None), None);
    }

    #[test]
    fn policies_choose_lists_and_override_them() {
        let engine = PolicyEngine::new(&config());
        let rules = rules(&engine);
        let decide = |address: &str, mac, name: &str| {
            let verdict = engine.decide(&rules, engine.identify(ip(address), mac), name.as_bytes());
            (
                verdict.is_blocked(),
                engine.reason(&rules, verdict, name).map(|r| format!("{} {}", r.lists.join(","), r.rule)),
            )
        };
        let tablet = parse_mac("aa:bb:cc:dd:ee:ff");
        let text = |t: &str| Some(t.to_owned());
        assert_eq!(decide("192.168.0.2", None, "x.ads.com"), (true, text("ads ||ads.com^")));
        assert_eq!(decide("192.168.0.2", None, "fine.ads.com"), (false, text("custom @@||fine.ads.com^")));
        assert_eq!(decide("192.168.0.2", None, "www.typed.com"), (true, text("custom ||typed.com^")));
        assert_eq!(decide("192.168.0.2", None, "x-typed.org"), (true, text("custom -typed.")));
        assert_eq!(decide("192.168.0.2", None, "www.noted.com"), (true, text("custom ||noted.com^")));
        assert_eq!(decide("192.168.0.2", tablet, "ads.com"), (false, None));
        assert_eq!(decide("192.168.0.2", tablet, "social.com"), (true, text("social ||social.com^")));
        assert_eq!(decide("192.168.0.2", tablet, "a.games.com"), (true, text("policy:kids ||games.com^")));
        assert_eq!(decide("10.0.0.5", None, "ads.com"), (false, text("policy:work @@||ads.com^")));
        assert_eq!(decide("10.0.0.9", None, "ads.com"), (false, None));
    }

    #[test]
    fn a_policy_has_the_settings_of_the_network_unless_it_has_its_own() {
        let mut config = config();
        config.dns.block_ipv6 = true;
        config.dns.block.mode = BlockMode::Nodata;
        config.log.queries = LogMode::Blocked;
        let network = Choices {
            block_ipv6: true,
            block_mode: BlockMode::Nodata,
            block_private_relay: true,
            log_queries: LogMode::Blocked,
            safe_search: false,
            youtube: None,
        };
        let choices = |config: &Config, address: &str| {
            let engine = PolicyEngine::new(config);
            engine.choices(engine.identify(ip(address), None))
        };
        assert_eq!(choices(&config, "10.0.0.5"), network);
        assert_eq!(choices(&config, "192.168.0.2"), network, "without a policy named default");
        let work = &mut config.policy[2];
        (work.block_ipv6, work.block_private_relay) = (Some(false), Some(false));
        (work.block_mode, work.log_queries) = (Some(BlockMode::Nxdomain), Some(LogMode::All));
        (work.safe_search, work.youtube) = (true, Some(YoutubeMode::Moderate));
        let own = Choices {
            block_ipv6: false,
            block_mode: BlockMode::Nxdomain,
            block_private_relay: false,
            log_queries: LogMode::All,
            safe_search: true,
            youtube: Some(YoutubeMode::Moderate),
        };
        assert_eq!(choices(&config, "10.0.0.5"), own);
        assert_eq!(choices(&config, "192.168.0.2"), network);
        config.policy[2].name = DEFAULT_POLICY.into();
        assert_eq!(choices(&config, "192.168.0.2"), own, "the default policy");
    }

    #[test]
    fn safe_search_and_youtube_are_separate_choices() {
        let safe_names = |safe_search, youtube| {
            let policy = PolicyConfig { safe_search, youtube, ..Default::default() };
            let choices = Choices::new(&Config::default(), Some(&policy));
            ["www.google.com", "www.youtube.com", "example.com"].map(|host| choices.safe_name(host))
        };
        let (google, strict) = (Some("forcesafesearch.google.com"), Some("restrict.youtube.com"));
        assert_eq!(safe_names(false, None), [None; 3]);
        assert_eq!(safe_names(true, None), [google, None, None]);
        assert_eq!(safe_names(false, Some(YoutubeMode::Strict)), [None, strict, None]);
        assert_eq!(safe_names(true, Some(YoutubeMode::Strict)), [google, strict, None]);
    }

    #[test]
    fn safe_search_is_a_reason_and_keeps_what_the_rules_say() {
        let engine = PolicyEngine::new(&config());
        let rules = rules(&engine);
        let laptop = engine.identify(ip("10.0.0.5"), None);
        let allowed = engine.decide(&rules, laptop, b"ads.com");
        for (verdict, is_undecided) in
            [(Verdict::Default, true), (allowed, false), (Verdict::DevicePaused, false)]
        {
            assert_eq!(verdict.is_undecided(), is_undecided, "{verdict:?}");
            let safe = verdict.with_safe_search("strict.bing.com");
            assert_eq!((safe.is_undecided(), safe.is_blocked()), (is_undecided, false), "{safe:?}");
            let reason = engine.reason(&rules, safe, "www.bing.com").unwrap();
            assert_eq!((reason.lists, &*reason.rule), (vec![SAFE_SEARCH.to_owned()], "strict.bing.com"));
        }
        let blocked = engine.decide(&rules, laptop, b"social.com");
        assert!(blocked.is_blocked() && !blocked.is_undecided(), "{blocked:?}");
    }

    #[test]
    fn services_are_blocked_like_the_domains_of_the_policy() {
        let mut config = config();
        config.filter.rules.push("@@||youtube.com^".into());
        config.policy[0].services = vec!["youtube".into(), "gone".into()];
        config.policy[0].allow = vec!["music.youtube.com".into()];
        // The network, apart from the devices with a policy of their own.
        config.policy.push(PolicyConfig {
            name: DEFAULT_POLICY.into(),
            services: vec!["tiktok".into()],
            ..Default::default()
        });
        config.device.push(device("phone", "fd00::7", "kids", Some(Level::Connection)));
        config.device.push(device("console", "10.0.0.7", "kids", Some(Level::Inspect)));
        let engine = PolicyEngine::new(&config);
        let rules = rules(&engine);
        let tablet = parse_mac("aa:bb:cc:dd:ee:ff");
        let reason = |address: &str, mac, name: &str| {
            let verdict = engine.decide(&rules, engine.identify(ip(address), mac), name.as_bytes());
            let reason = engine.reason(&rules, verdict, name);
            (verdict.is_blocked(), reason.map(|r| format!("{} {}", r.lists.join(","), r.rule)))
        };
        let text = |t: &str| Some(t.to_owned());
        let youtube = (true, text("policy:kids,service:YouTube ||youtube.com^"));
        for (address, mac) in [("192.168.0.2", tablet), ("fd00::7", None), ("10.0.0.7", None)] {
            assert_eq!(reason(address, mac, "www.youtube.com"), youtube, "{address}");
            let allowed = (false, text("policy:kids @@||music.youtube.com^"));
            assert_eq!(reason(address, mac, "music.youtube.com"), allowed, "{address}");
            assert_eq!(reason(address, mac, "www.tiktok.com"), (false, None), "{address}");
        }
        let tiktok = (true, text("policy:default,service:TikTok ||tiktok.com^"));
        for address in ["192.168.0.2", "fd00::8"] {
            assert_eq!(reason(address, None, "www.tiktok.com"), tiktok, "{address}");
            let allowed = (false, text("custom @@||youtube.com^"));
            assert_eq!(reason(address, None, "www.youtube.com"), allowed, "{address}");
        }
        assert_eq!(reason("10.0.0.9", None, "www.tiktok.com"), (false, None), "a policy without blocking");
        // The proxy does the same at each level that it acts on.
        for address in ["fd00::7", "10.0.0.7"] {
            let client = engine.identify(ip(address), None);
            let verdict = engine.decide(&rules, client, b"www.youtube.com");
            assert_eq!(engine.connection(client, verdict, b"www.youtube.com", false), Action::Block);
        }
    }

    /// Every query has one on its way.
    #[test]
    fn a_verdict_stays_small() {
        assert_eq!(size_of::<Source>(), 2 * size_of::<usize>());
    }

    #[test]
    fn a_policy_with_an_empty_choice_uses_no_list() {
        let mut config = config();
        config.policy[0].lists = Some(Vec::new());
        let engine = PolicyEngine::new(&config);
        let rules = rules(&engine);
        let tablet = engine.identify(ip("192.168.0.2"), parse_mac("aa:bb:cc:dd:ee:ff"));
        for (name, expected) in [("ads.com", false), ("social.com", false), ("a.games.com", true)] {
            assert_eq!(engine.decide(&rules, tablet, name.as_bytes()).is_blocked(), expected, "{name}");
        }
    }

    #[test]
    fn inspected_devices_choose_the_lists_of_their_url_rules() {
        let mut config = config();
        let list = |id: &str| ampulex_protocol::config::ListConfig {
            id: id.into(),
            name: String::new(),
            url: String::new(),
            enabled: true,
            kind: ListKind::Block,
        };
        config.filter.list = vec![list("ads"), list("social"), list("off"), list("exceptions")];
        config.filter.list[2].enabled = false;
        config.filter.list[3].kind = ListKind::Allow;
        let choice = |ids: &[&str]| Some(ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>());
        let choices = |config: &Config| -> Vec<_> {
            PolicyEngine::new(config).inspected_url_lists().into_iter().cloned().collect()
        };
        assert_eq!(choices(&config), [None], "only the laptop is inspected, and it has all lists");

        config.device[0].level = Some(Level::Inspect);
        assert_eq!(choices(&config), [None, choice(&["social"])]);
        let engine = PolicyEngine::new(&config);
        let tablet = engine.identify(ip("fd00::77"), parse_mac("aa:bb:cc:dd:ee:ff"));
        assert_eq!(engine.url_lists(tablet), &choice(&["social"]));
        assert_eq!(engine.url_lists(engine.identify(ip("10.0.0.5"), None)), &None);

        // Lists without URL rules for the proxy make no difference.
        for (lists, expected) in [
            (["social", "ads"], vec![None]),
            (["social", "off"], vec![None, choice(&["social"])]),
            (["off", "exceptions"], vec![None, choice(&[])]),
        ] {
            config.policy[0].lists = Some(lists.map(str::to_owned).to_vec());
            assert_eq!(choices(&config), expected, "choices with {lists:?}");
        }
        config.policy[0].blocking = false;
        assert_eq!(choices(&config), [None], "nothing is inspected without blocking");
        config.proxy.enabled = false;
        assert_eq!(choices(&config), [], "nothing is inspected without the proxy");
    }

    #[test]
    fn connection_actions_follow_level_exclusions_and_failures() {
        let engine = PolicyEngine::new(&config());
        let rules = rules(&engine);
        let action = |address: &str, host: &str, failed| {
            let client = engine.identify(ip(address), None);
            engine.connection(client, engine.decide(&rules, client, host.as_bytes()), host.as_bytes(), failed)
        };
        assert_eq!(action("10.0.0.5", "news.com", false), Action::Inspect);
        assert_eq!(action("10.0.0.5", "news.com", true), Action::Passthrough);
        assert_eq!(action("10.0.0.5", "a.private.example", false), Action::Passthrough);
        assert_eq!(action("10.0.0.5", "www.paypal.com", false), Action::Passthrough);
        assert_eq!(action("10.0.0.5", "social.com", false), Action::Block);
        assert_eq!(action("10.0.0.6", "social.com", false), Action::Passthrough);
        assert_eq!(action("192.168.0.2", "news.com", false), Action::Passthrough);
        assert_eq!(action("192.168.0.2", "ads.com", false), Action::Block);
    }

    #[test]
    fn a_policy_can_go_on_inspecting_after_a_refusal() {
        let mut config = config();
        config.policy[2].refused_certificate = RefusedCertificate::Block;
        config.device[2].matches.push("fd00::5".into());
        let engine = PolicyEngine::new(&config);
        let laptop = engine.client_of("laptop").unwrap();
        assert_eq!(engine.client_of("nobody"), None);
        for address in ["10.0.0.5", "fd00::5"] {
            assert_eq!(engine.identify(ip(address), None), laptop, "{address}");
        }
        let action = |host: &str| engine.connection(laptop, Verdict::Default, host.as_bytes(), true);
        assert_eq!(action("news.com"), Action::Inspect);
        assert_eq!(action("a.private.example"), Action::Passthrough, "excluded for another reason");
        config.policy[2].blocking = false;
        let engine = PolicyEngine::new(&config);
        let action = engine.connection(laptop, Verdict::Default, b"news.com", true);
        assert_eq!(action, Action::Passthrough, "a policy that blocks nothing");
    }

    #[test]
    fn levels_collapse_to_dns_while_the_proxy_is_off() {
        let mut config = config();
        config.proxy.enabled = false;
        let engine = PolicyEngine::new(&config);
        assert_eq!(engine.identify(ip("10.0.0.5"), None).level, Level::Dns);
        assert_eq!(engine.identify(ip("192.168.0.2"), None).level, Level::Dns);
    }
}
