//! Names that the network knows for devices, only for people to read. Every
//! device can claim any name, so nothing may be decided by one.

use ampulex_dns::wire::Name;
use ampulex_platform::lock;
use ampulex_policy::normalize_host;
use ampulex_protocol::config::is_host_name;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

/// As many as the journal has clients.
const MAX_NAMES: usize = 1024;
/// Enough for the longest first part of a name, and short enough to show.
const MAX_LENGTH: usize = 63;
/// Lookups at once. A router is a small machine.
const AT_ONCE: usize = 4;
/// How long after the last look lookups still begin. The panel looks again
/// every 5 or 15 seconds.
const LOOK: Duration = Duration::from_secs(20);
/// The least time until an address is asked about again. dnsmasq gives its own
/// names a TTL of 0, and the panel would ask for them at every look.
const MIN_TTL: u32 = 60;
/// How long an expired name is still shown while it is asked for again.
const GRACE: Duration = Duration::from_secs(20);

struct Known {
    name: Option<Box<str>>,
    expires: Instant,
}

#[derive(Default)]
struct State {
    known: HashMap<IpAddr, Known>,
    /// Addresses to ask about, the next one last.
    waiting: Vec<IpAddr>,
    /// Each has a task.
    asking: HashSet<IpAddr>,
    looked: Option<Instant>,
    /// Counts the times everything was forgotten.
    generation: u64,
}

impl State {
    /// Takes the next address, unless nobody looks any more.
    fn next(&mut self) -> Option<(IpAddr, u64)> {
        if self.looked.is_none_or(|looked| looked.elapsed() >= LOOK) {
            self.waiting.clear();
        }
        let address = self.waiting.pop()?;
        self.asking.insert(address);
        Some((address, self.generation))
    }
}

#[derive(Default)]
pub struct Names(Mutex<State>);

impl Names {
    /// The names known now for `addresses`, the most important first. Missing
    /// and expired ones are asked for in the background, for the next look.
    /// `look_up` returns what it found and its TTL.
    pub fn look<F>(
        self: &Arc<Self>,
        addresses: &[IpAddr],
        look_up: impl Fn(IpAddr) -> F + Clone + Send + 'static,
    ) -> HashMap<IpAddr, Box<str>>
    where
        F: Future<Output = (Option<Name>, u32)> + Send + 'static,
    {
        let now = Instant::now();
        let addresses = &addresses[..addresses.len().min(MAX_NAMES)];
        let wanted: HashSet<_> = addresses.iter().collect();
        let mut state = lock(&self.0);
        state.looked = Some(now);
        state.known.retain(|address, _| wanted.contains(address));
        let is_due = |address: &&IpAddr| {
            !state.asking.contains(address)
                && state.known.get(address).is_none_or(|known| known.expires <= now)
        };
        state.waiting = addresses.iter().rev().filter(is_due).copied().collect();
        while state.asking.len() < AT_ONCE
            && let Some(first) = state.next()
        {
            tokio::spawn(self.clone().ask(first, look_up.clone()));
        }
        let shown = state.known.iter().filter(|(_, known)| now < known.expires + GRACE);
        shown.filter_map(|(address, known)| Some((*address, known.name.clone()?))).collect()
    }

    /// Asks about one address after the other.
    async fn ask<F: Future<Output = (Option<Name>, u32)>>(
        self: Arc<Self>,
        first: (IpAddr, u64),
        look_up: impl Fn(IpAddr) -> F,
    ) {
        let mut next = Some(first);
        while let Some((address, generation)) = next {
            let (name, ttl) = look_up(address).await;
            let expires = Instant::now() + Duration::from_secs(ttl.max(MIN_TTL).into());
            let name = name.filter(is_usable).map(|name| name.as_str().into());
            let mut state = lock(&self.0);
            state.asking.remove(&address);
            // An answer from before a change of the routes may be wrong now.
            if state.generation == generation
                && (state.known.len() < MAX_NAMES || state.known.contains_key(&address))
            {
                state.known.insert(address, Known { name, expires });
            }
            next = state.next();
        }
    }

    /// Forgets everything, as other routes may lead to other names.
    pub fn forget(&self) {
        let mut state = lock(&self.0);
        state.known.clear();
        state.waiting.clear();
        state.generation += 1;
    }
}

/// Whether a name from the network may be shown: the name of a host, which
/// cannot pass for an address.
fn is_usable(name: &Name) -> bool {
    let name = name.as_str();
    let last = name.rsplit('.').next().unwrap_or_default();
    name.len() <= MAX_LENGTH && is_host_name(name) && !last.bytes().all(|byte| byte.is_ascii_digit())
}

/// What the network calls a device, or else what the device says, which is
/// asked only then.
pub async fn find(
    network: impl Future<Output = (Option<Name>, u32)>,
    device: impl Future<Output = Option<(Name, u32)>>,
) -> (Option<Name>, u32) {
    let (name, ttl) = network.await;
    match name.filter(is_usable) {
        Some(name) => (Some(name), ttl),
        None => device.await.map_or((None, ttl), |(name, ttl)| (Some(name), ttl)),
    }
}

/// Leaves out the local domain, `tv` for `tv.lan`, unless another name here
/// would then look the same.
pub fn shorten(names: &mut HashMap<IpAddr, Box<str>>, local_names: &[String]) {
    let domains: Vec<_> = local_names.iter().map(|name| normalize_host(name)).collect();
    let short = |name: &str| -> Box<str> {
        match name.split_once('.') {
            Some((first, domain)) if domains.iter().any(|local| local == domain) => first.into(),
            _ => name.into(),
        }
    };
    let mut meanings: HashMap<Box<str>, HashSet<Box<str>>> = HashMap::new();
    for name in names.values() {
        meanings.entry(short(name)).or_default().insert(name.clone());
    }
    for name in names.values_mut() {
        let short = short(name);
        if meanings.get(&short).is_some_and(|full| full.len() == 1) {
            *name = short;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    /// A router that gives every address the name `device`.
    #[derive(Default)]
    struct FakeRouter {
        ttl: u32,
        delay: Duration,
        asked: AtomicU32,
        running: AtomicUsize,
        most_at_once: AtomicUsize,
    }

    impl FakeRouter {
        async fn look_up(self: Arc<Self>, _: IpAddr) -> (Option<Name>, u32) {
            self.asked.fetch_add(1, Ordering::Relaxed);
            let running = self.running.fetch_add(1, Ordering::Relaxed) + 1;
            self.most_at_once.fetch_max(running, Ordering::Relaxed);
            tokio::time::sleep(self.delay).await;
            self.running.fetch_sub(1, Ordering::Relaxed);
            (Some("device".parse().unwrap()), self.ttl)
        }

        fn asked(&self) -> u32 {
            self.asked.load(Ordering::Relaxed)
        }
    }

    fn addresses(count: usize) -> Vec<IpAddr> {
        (0..count).map(|n| IpAddr::from([10, 0, (n >> 8) as u8, n as u8])).collect()
    }

    fn look(names: &Arc<Names>, router: &Arc<FakeRouter>, addresses: &[IpAddr]) -> usize {
        let router = router.clone();
        names.look(addresses, move |address| router.clone().look_up(address)).len()
    }

    async fn pass(seconds: u64) {
        tokio::time::sleep(Duration::from_secs(seconds)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_look_never_waits_and_a_name_lasts_for_its_ttl() {
        let router =
            Arc::new(FakeRouter { ttl: 100, delay: Duration::from_secs(1), ..FakeRouter::default() });
        let names = Arc::new(Names::default());
        let one = addresses(1);
        assert_eq!(look(&names, &router, &one), 0, "names before the router answered");
        assert_eq!(look(&names, &router, &one), 0);
        pass(2).await;
        assert_eq!((look(&names, &router, &one), router.asked()), (1, 1), "names and lookups");
        pass(97).await;
        assert_eq!((look(&names, &router, &one), router.asked()), (1, 1), "before the TTL ran out");
        pass(3).await;
        assert_eq!(look(&names, &router, &one), 1, "the old name while the router is asked again");
        pass(2).await;
        assert_eq!((look(&names, &router, &one), router.asked()), (1, 2), "after the TTL ran out");
        pass(3600).await;
        assert_eq!(look(&names, &router, &one), 0, "names that expired long ago");
    }

    #[tokio::test(start_paused = true)]
    async fn a_ttl_of_zero_does_not_ask_at_every_look() {
        let (router, names) = (Arc::new(FakeRouter::default()), Arc::new(Names::default()));
        for _ in 0..11 {
            look(&names, &router, &addresses(1));
            pass(5).await;
        }
        assert_eq!(router.asked(), 1, "lookups in 55 seconds");
        pass(6).await;
        look(&names, &router, &addresses(1));
        pass(1).await;
        assert_eq!(router.asked(), 2, "lookups after a minute");
    }

    #[tokio::test(start_paused = true)]
    async fn asks_a_few_at_a_time_and_stops_when_nobody_looks() {
        let router = Arc::new(FakeRouter { delay: Duration::from_secs(5), ..FakeRouter::default() });
        let names = Arc::new(Names::default());
        look(&names, &router, &addresses(100));
        pass(3600).await;
        assert_eq!(router.most_at_once.load(Ordering::Relaxed), AT_ONCE);
        assert_eq!(router.asked(), 16, "expected: 4 at once every 5 seconds, for 20 seconds");
    }

    #[tokio::test(start_paused = true)]
    async fn the_number_of_names_is_limited() {
        let (router, names) = (Arc::new(FakeRouter::default()), Arc::new(Names::default()));
        let many = addresses(MAX_NAMES + 1);
        look(&names, &router, &many);
        pass(1).await;
        assert_eq!(look(&names, &router, &many), MAX_NAMES);
        assert_eq!(router.asked() as usize, MAX_NAMES);
        // Other clients took the place of these.
        assert_eq!(look(&names, &router, &many[..1]), 1);
        assert_eq!(lock(&names.0).known.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn answers_for_clients_that_left_stay_within_the_limit() {
        let router = Arc::new(FakeRouter { delay: Duration::from_millis(10), ..FakeRouter::default() });
        let names = Arc::new(Names::default());
        let (gone, here) = ([IpAddr::from([1; 16]), IpAddr::from([2; 16])], addresses(MAX_NAMES));
        look(&names, &router, &gone);
        look(&names, &router, &here);
        pass(10).await;
        assert_eq!(lock(&names.0).known.len(), MAX_NAMES);
        look(&names, &router, &here);
        pass(1).await;
        assert_eq!(look(&names, &router, &here), MAX_NAMES, "names after the others were dropped");
    }

    #[tokio::test(start_paused = true)]
    async fn answers_from_before_a_change_are_forgotten() {
        let router = Arc::new(FakeRouter { delay: Duration::from_secs(1), ..FakeRouter::default() });
        let names = Arc::new(Names::default());
        look(&names, &router, &addresses(1));
        names.forget();
        pass(2).await;
        assert_eq!(look(&names, &router, &addresses(1)), 0, "a name from the old route");
        pass(2).await;
        assert_eq!(look(&names, &router, &addresses(1)), 1);
        names.forget();
        assert_eq!(look(&names, &router, &addresses(1)), 0, "a name from before the change");
    }

    #[tokio::test]
    async fn a_device_is_asked_only_if_the_network_has_no_name() {
        let name = |text: &str| text.parse::<Name>().unwrap();
        let unasked = async { panic!("expected: no question to the device") };
        assert_eq!(find(async { (Some(name("tv.lan")), 5) }, unasked).await, (Some(name("tv.lan")), 5));
        for unusable in [None, Some(name("my tv"))] {
            let found = find(async { (unusable, 5) }, async { Some((name("tv.local"), 10)) }).await;
            assert_eq!(found, (Some(name("tv.local")), 10), "after {unusable:?}");
        }
        assert_eq!(find(async { (None, 5) }, async { None }).await, (None, 5));
    }

    #[test]
    fn only_short_host_names_are_shown() {
        let longest = "a".repeat(MAX_LENGTH);
        for name in ["tv", "living-room.lan", "my_phone", &longest] {
            assert!(is_usable(&name.parse().unwrap()), "refused: {name:?} | expected: accepted");
        }
        let too_long = format!("{}.lan", "a".repeat(MAX_LENGTH - 3));
        for name in ["", "192.168.1.1", "<b>tv</b>", "my tv", "télé", &too_long] {
            assert!(!is_usable(&name.parse().unwrap()), "accepted: {name:?} | expected: refused");
        }
    }

    #[test]
    fn the_local_domain_is_left_out_only_if_the_name_stays_clear() {
        let shortened = |full: &[&str]| {
            let mut names = addresses(full.len()).into_iter().zip(full.iter().map(|&n| n.into())).collect();
            shorten(&mut names, &["lan".into(), "Home.arpa.".into(), "local".into()]);
            let mut names: Vec<_> = names.into_iter().collect();
            names.sort();
            names.into_iter().map(|(_, name)| name.into()).collect::<Vec<String>>()
        };
        assert_eq!(
            shortened(&["tv.lan", "nas.home.arpa", "tv.guest.lan", "mail.example.com"]),
            ["tv", "nas", "tv.guest.lan", "mail.example.com"]
        );
        // The same device by IPv4 and IPv6, and then two with one first part.
        assert_eq!(shortened(&["tv.lan", "tv.lan"]), ["tv", "tv"]);
        assert_eq!(shortened(&["tv.lan", "tv.local", "nas.lan"]), ["tv.lan", "tv.local", "nas"]);
        assert_eq!(shortened(&["tv", "tv.lan"]), ["tv", "tv.lan"]);
    }
}
