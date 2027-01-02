//! What all connections of the proxy share.

use crate::{
    in_use::AuthorityInUse,
    ipc::{Report, Settings},
    link::Link,
    origin::CertificateRequest,
    rules::Engines,
    saved::SavedRules,
    sessions::OriginSessions,
};
use ampulex_platform::{
    activity::Activity,
    shares::{Share, Shares},
};
use ampulex_protocol::{api::CaStatus, config::OverLimit, net::canonical};
use arc_swap::ArcSwap;
use aws_lc_rs::hmac;
use rustls::{ClientConfig, RootCertStore, client::Resumption};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::watch;

/// Connections above the limit still pass, unfiltered, up to this many times it.
const HARD_LIMIT_FACTOR: u32 = 4;
/// Connections every client may have, whatever the limit for all is.
const MIN_PER_CLIENT: u32 = 16;
/// Hosts to which new connections can skip the certificates. Each needs up to
/// about 10 KB.
const ORIGIN_SESSIONS: usize = 128;
/// Phones keep push connections silent for almost half an hour.
const IDLE: Duration = Duration::from_secs(30 * 60);

#[derive(Default)]
pub struct Totals {
    pub inspected: AtomicU64,
    pub passed: AtomicU64,
    pub blocked: AtomicU64,
}

pub struct Shared {
    pub settings: ArcSwap<Settings>,
    pub link: Arc<Link>,
    pub engines: ArcSwap<Engines>,
    pub saved_rules: SavedRules,
    pub authority: AuthorityInUse,
    /// Trusts only public authorities, never our own.
    pub origin_tls: Arc<ClientConfig>,
    /// The sessions that `origin_tls` resumes.
    pub origin_sessions: Arc<OriginSessions>,
    /// Makes the paths of our own requests inside inspected pages.
    pub path_key: hmac::Key,
    pub totals: Totals,
    pub connections: AtomicU32,
    per_client: Arc<Shares<IpAddr>>,
    pub policy_changes: watch::Sender<PolicyChanges>,
    pub failures: ArcSwap<Vec<String>>,
    pub page_addresses: crate::enroll::PageAddresses,
}

pub fn origin_sessions() -> Arc<OriginSessions> {
    Arc::new(OriginSessions::new(ORIGIN_SESSIONS))
}

pub fn origin_tls(roots: RootCertStore, sessions: Arc<OriginSessions>) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|_| unreachable!("aws-lc-rs supports the default TLS versions"))
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = Resumption::store(sessions);
    config.client_auth_cert_resolver = Arc::new(CertificateRequest);
    Arc::new(config)
}

pub fn public_roots() -> RootCertStore {
    RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}

/// 128 unpredictable bits as text.
pub fn random_token() -> String {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).expect("the system random generator must work; nonces depend on it");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A policy with a schedule, and how many changes there were before it decided.
pub struct DecidedBy {
    pub policy: String,
    pub after: u64,
}

/// When schedules last replaced policies, or brought them back.
#[derive(Default)]
pub struct PolicyChanges {
    count: u64,
    /// The number of the last change of each policy. The core names only those of
    /// the configuration.
    last: HashMap<String, u64>,
}

impl PolicyChanges {
    fn add(&mut self, policies: Vec<String>) {
        self.count += 1;
        self.last.extend(policies.into_iter().map(|policy| (policy, self.count)));
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    /// Whether the policy was replaced since the decision.
    pub fn affect(&self, decided: &DecidedBy) -> bool {
        self.last.get(&decided.policy).is_some_and(|change| *change > decided.after)
    }
}

/// A counted connection.
pub struct Slot {
    shared: Arc<Shared>,
    _share: Share<IpAddr>,
    /// Over the limit: connect, but do not spend resources on filtering.
    pub unfiltered: bool,
    /// What the first decision for the connection depends on, if that can change.
    pub decided: OnceLock<DecidedBy>,
}

impl Slot {
    /// Returns when another policy takes the place of the one that decided about
    /// the connection.
    async fn policy_changed(&self) {
        let mut changes = self.shared.policy_changes.subscribe();
        while !self.decided.get().is_some_and(|own| changes.borrow_and_update().affect(own)) {
            // `self` keeps the sender, so this never fails.
            let _ = changes.changed().await;
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.shared.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Keeps a connection counted, and knows when it was last in use. Everything
/// that outlives the first handler, such as a tunnel, holds a copy.
#[derive(Clone)]
pub struct Held {
    pub slot: Arc<Slot>,
    pub activity: Arc<Activity>,
}

impl Held {
    /// Runs `work` until it ends, the client's connection is idle too long or a
    /// schedule gives the client another policy.
    pub async fn run(self, work: impl Future<Output = ()> + Unpin) {
        let Self { slot, activity } = self;
        // Boxed, or each future around this one would have room for it as well.
        let mut policy_changed = Box::pin(async move { slot.policy_changed().await });
        tokio::select! {
            _ = activity.until_idle(IDLE, work) => {}
            () = &mut policy_changed => {}
        }
    }
}

impl Shared {
    /// What the connections of a new proxy share. `roots` are the authorities
    /// for origin servers.
    pub fn new(
        settings: Settings,
        link: Arc<Link>,
        authority: AuthorityInUse,
        saved_rules: SavedRules,
        roots: RootCertStore,
    ) -> Arc<Self> {
        let sessions = origin_sessions();
        Arc::new(Self {
            settings: ArcSwap::from_pointee(settings),
            link,
            engines: Default::default(),
            authority,
            saved_rules,
            origin_tls: origin_tls(roots, sessions.clone()),
            origin_sessions: sessions,
            path_key: hmac::Key::new(hmac::HMAC_SHA256, random_token().as_bytes()),
            totals: Totals::default(),
            connections: Default::default(),
            per_client: Default::default(),
            policy_changes: Default::default(),
            failures: Default::default(),
            page_addresses: Default::default(),
        })
    }

    /// `None` means that the connection has to be refused.
    pub fn take_slot(self: &Arc<Self>, client: IpAddr) -> Option<Slot> {
        let settings = self.settings.load();
        let share = self.per_client.take(canonical(client));
        let of_client = share.count;
        let mut slot =
            Slot { shared: self.clone(), _share: share, unfiltered: false, decided: OnceLock::new() };
        let before = self.connections.fetch_add(1, Ordering::Relaxed);
        // One device must not use up what the others need.
        if of_client > (settings.max_connections / 2).max(MIN_PER_CLIENT) {
            return None;
        }
        if before < settings.max_connections {
            return Some(slot);
        }
        slot.unfiltered = true;
        let within = before < settings.max_connections.saturating_mul(HARD_LIMIT_FACTOR);
        (settings.over_limit == OverLimit::Passthrough && within).then_some(slot)
    }

    pub fn end_connections(&self, policies: Vec<String>) {
        self.policy_changes.send_modify(|changes| changes.add(policies));
    }

    /// Path of our own requests in pages of `host`. It differs for each client
    /// and host, because the page can read it: one path for all sites would
    /// let them recognize the same person.
    pub fn page_path(&self, client: IpAddr, host: &str) -> String {
        let tag = hmac::sign(&self.path_key, format!("{client} {host}").as_bytes());
        let hex = tag.as_ref()[..16].iter().fold(String::new(), |text, byte| text + &format!("{byte:02x}"));
        format!("/.well-known/{hex}")
    }

    pub fn allows(&self, client: IpAddr) -> bool {
        let settings = self.settings.load();
        let client = canonical(client);
        settings.allow.iter().any(|network| network.contains(client, settings.on_link.iter().copied()))
    }

    pub fn report(&self) -> Report {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let authority = self.authority.load();
        let engines = self.engines.load();
        Report {
            pid: std::process::id(),
            connections: self.connections.load(Ordering::Relaxed),
            inspected: get(&self.totals.inspected),
            passed: get(&self.totals.passed),
            blocked: get(&self.totals.blocked),
            // Sets have most rules in common, so a sum would say little.
            rules: engines.iter().map(|e| e.rules).max().unwrap_or(0),
            scriptlets: engines.iter().map(|e| e.scriptlets as u32).max().unwrap_or(0),
            ca: Some(CaStatus {
                fingerprint: authority.fingerprint(),
                expires: authority.root_expires().max(0) as u64,
                root_offline: authority.root_is_offline(),
                joined: authority.is_joined(),
            }),
            needs_certifying: authority.needs_certifying(),
            ca_pem: authority.root_pem(),
            failures: self.failures.load().iter().cloned().chain(self.authority.problem()).collect(),
        }
    }
}
