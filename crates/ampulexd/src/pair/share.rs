//! Which of the two instances holds which of the shared addresses. Both come to
//! the same answer from what each says of itself.

use ampulex_protocol::api::PairHello;
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

/// After this long without a word, the other instance takes the addresses.
pub const SILENCE: Duration = Duration::from_secs(3);
/// How often to decide, and to tell the supervisor and the other instance.
pub const INTERVAL: Duration = Duration::from_secs(1);
/// An instance that cannot take an address for this long leaves it to the other
/// one. The other may need a moment to release it.
const GRACE: Duration = Duration::from_secs(6);
/// When it tries again, if that takes the address from nobody.
const RETRY: Duration = Duration::from_secs(60);

/// What an instance says of itself about one address.
#[derive(Clone, Copy, Debug)]
pub struct Side {
    /// Whether it could hold the address.
    pub able: bool,
    /// Whether it does, or tries to.
    pub holds: bool,
}

/// Without a `peer`, there is no other instance or it does not answer.
fn should_hold(own: Side, peer: Option<Side>, is_preferred: bool) -> bool {
    let Some(peer) = peer else { return true };
    let leads = match (own.able, peer.able) {
        (true, true) => is_preferred,
        // One of them goes on trying.
        (false, false) => is_preferred || !peer.holds,
        (is_able, _) => is_able,
    };
    // Nobody takes it before the other one has released it.
    leads && (own.holds || !peer.holds)
}

/// The other instance, as far as it answers.
pub struct Peer<'a> {
    pub hello: &'a PairHello,
    /// Whether this instance has the addresses while both could.
    pub is_preferred: bool,
}

impl Peer<'_> {
    fn side(&self, address: IpAddr) -> Side {
        let has = |list: &[String]| list.iter().any(|text| text.parse() == Ok(address));
        Side { able: has(&self.hello.can_hold), holds: has(&self.hello.holds) }
    }
}

/// What to ask of the supervisor.
#[derive(Debug, PartialEq)]
pub struct Wanted {
    pub addresses: Vec<IpAddr>,
    /// Whether devices have to hear again where the addresses are.
    pub announce: bool,
    /// Whether this machine has one at which DNS does not listen yet.
    pub needs_listener: bool,
}

struct Shared {
    address: IpAddr,
    holds: bool,
    /// Whether the other instance was there without the address. Otherwise,
    /// devices may have asked it until now.
    had_idle_peer: bool,
    had_peer: bool,
    /// Whether devices get answers from this machine at the address.
    is_confirmed: bool,
    /// Why this instance could not take it the last time that it tried, and since
    /// when. Kept while the other one has it: another try would take it away from
    /// that one.
    problem: Option<(String, Instant)>,
}

impl Shared {
    fn new(address: IpAddr) -> Self {
        Self {
            address,
            holds: false,
            had_idle_peer: false,
            had_peer: false,
            is_confirmed: false,
            problem: None,
        }
    }

    fn lasting_problem(&self, now: Instant) -> Option<&str> {
        let (problem, since) = self.problem.as_ref()?;
        (now.duration_since(*since) >= GRACE).then_some(problem)
    }

    fn side(&self, is_ready: bool, now: Instant) -> Side {
        Side { able: is_ready && self.lasting_problem(now).is_none(), holds: self.holds }
    }

    /// Takes the `answer` to the last request, if there is one, and decides.
    /// Returns whether devices have to hear again where the address is.
    fn step(
        &mut self,
        answer: Option<Result<(), String>>,
        is_ready: bool,
        peer: Option<Side>,
        is_preferred: bool,
        now: Instant,
    ) -> bool {
        match answer.filter(|_| self.holds) {
            Some(Ok(())) => (self.problem, self.is_confirmed) = (None, true),
            Some(Err(problem)) => {
                let since = self.problem.as_ref().map_or(now, |(_, since)| *since);
                (self.problem, self.is_confirmed) = (Some((problem, since)), false);
            }
            None => {}
        }
        // The reason may be over: another machine had the address, or the other
        // instance did while the two could not reach each other. The preferred one
        // does not try while the other can have it: that one would have to release
        // it first, or could not get it in time.
        let is_back = peer.is_some() && !self.had_peer;
        self.had_peer = peer.is_some();
        let is_free = !self.holds && !(is_preferred && peer.is_some_and(|peer| peer.able));
        let is_due = |(_, since): &(String, Instant)| now.duration_since(*since) >= RETRY;
        if is_back || is_free && self.problem.as_ref().is_some_and(is_due) {
            self.problem = None;
        }
        let held = self.holds;
        self.holds = is_ready && should_hold(self.side(is_ready, now), peer, is_preferred);
        self.is_confirmed &= self.holds;
        if held && !self.holds && self.lasting_problem(now).is_none() {
            // One refusal would count as a lasting one without another try.
            self.problem = None;
        }
        let has_idle_peer = peer.is_some_and(|peer| !peer.holds);
        let announce = held && self.holds && has_idle_peer && !self.had_idle_peer;
        self.had_idle_peer = has_idle_peer;
        announce
    }
}

#[derive(Default)]
pub struct Sharing {
    addresses: Vec<Shared>,
    /// When DNS last listened here. It stops for a moment when addresses change.
    last_ready: Option<Instant>,
    /// Why this instance has no way to hold addresses.
    impossible: Option<String>,
}

impl Sharing {
    fn was_ready(&self, now: Instant) -> bool {
        self.last_ready.is_some_and(|last| now.duration_since(last) < SILENCE)
    }

    /// Which of the addresses it could hold, and which ones it holds or tries to.
    pub fn says(&self, now: Instant) -> [Vec<String>; 2] {
        let is_ready = self.was_ready(now);
        let those = |has: fn(Side) -> bool| {
            let those = self.addresses.iter().filter(|shared| has(shared.side(is_ready, now)));
            those.map(|shared| shared.address.to_string()).collect()
        };
        [those(|side| side.able), those(|side| side.holds)]
    }

    /// Whether it has addresses or asks for them.
    pub fn is_active(&self) -> bool {
        self.addresses.iter().any(|shared| shared.holds)
    }

    pub fn confirmed(&self) -> Vec<String> {
        let confirmed = self.addresses.iter().filter(|shared| shared.is_confirmed);
        confirmed.map(|shared| shared.address.to_string()).collect()
    }

    /// Why this instance cannot hold addresses, each reason once.
    pub fn problem(&self, now: Instant) -> Option<String> {
        let mut problems: Vec<_> = self.impossible.as_deref().into_iter().collect();
        for problem in self.addresses.iter().filter_map(|shared| shared.lasting_problem(now)) {
            if !problems.contains(&problem) {
                problems.push(problem);
            }
        }
        (!problems.is_empty()).then(|| problems.join("; "))
    }

    /// Takes the supervisor's `answer` to the last request, if it has one: what it
    /// could not take, and why. Returns what to ask for now, if anything.
    /// `listening` is where DNS listens.
    pub fn step(
        &mut self,
        addresses: &[IpAddr],
        answer: Option<&[(IpAddr, String)]>,
        listening: &[IpAddr],
        peer: Option<&Peer>,
        now: Instant,
    ) -> Option<Wanted> {
        let was_active = self.is_active();
        self.impossible = None;
        self.addresses.retain(|shared| addresses.contains(&shared.address));
        for &address in addresses {
            if !self.addresses.iter().any(|shared| shared.address == address) {
                self.addresses.push(Shared::new(address));
            }
        }
        if !listening.is_empty() {
            self.last_ready = Some(now);
        }
        let is_ready = self.was_ready(now);
        let is_preferred = peer.is_none_or(|peer| peer.is_preferred);
        let (mut announce, mut needs_listener) = (false, false);
        for shared in &mut self.addresses {
            let address = shared.address;
            let answer = answer.map(|failed| {
                if let Some((_, reason)) = failed.iter().find(|(failed, _)| *failed == address) {
                    return Err(reason.clone());
                }
                let is_answering = answers_at(address, listening);
                // Once: the port may be taken for good.
                needs_listener |= shared.holds && shared.problem.is_none() && !is_answering;
                is_answering
                    .then_some(())
                    .ok_or_else(|| format!("DNS cannot listen at {address} | expected: a free port there"))
            });
            announce |= shared.step(answer, is_ready, peer.map(|peer| peer.side(address)), is_preferred, now);
        }
        let held = self.addresses.iter().filter(|shared| shared.holds).map(|shared| shared.address);
        let wanted = Wanted { addresses: held.collect(), announce, needs_listener };
        (was_active || !wanted.addresses.is_empty()).then_some(wanted)
    }

    /// For an instance that has no way to hold addresses.
    pub fn is_impossible(&mut self, reason: String) {
        *self = Self { impossible: Some(reason), ..Self::default() };
    }
}

/// Whether one of the listeners gets what is sent to `address`.
fn answers_at(address: IpAddr, listening: &[IpAddr]) -> bool {
    let is_for = |listener: &IpAddr| {
        *listener == address || listener.is_unspecified() && listener.is_ipv4() == address.is_ipv4()
    };
    listening.iter().any(is_for)
}

/// The addresses at which a service listens.
pub fn listeners_of(service: &str, listeners: &[(String, SocketAddr)]) -> Vec<IpAddr> {
    listeners.iter().filter(|(name, _)| name == service).map(|(_, address)| address.ip()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: &str = "10.0.0.53";
    const V6: &str = "fd00::53";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn side(able: bool, holds: bool) -> Side {
        Side { able, holds }
    }

    #[test]
    fn exactly_one_of_two_instances_ends_up_with_the_address() {
        for bits in 0..16 {
            let bit = |n: i32| bits >> n & 1 == 1;
            let (able, mut holds) = ([bit(0), bit(1)], [bit(2), bit(3)]);
            for _ in 0..4 {
                // Each one decides with what the other said before.
                let says = [side(able[0], holds[0]), side(able[1], holds[1])];
                holds =
                    [should_hold(says[0], Some(says[1]), true), should_hold(says[1], Some(says[0]), false)];
            }
            let case = format!("able: {able:?}, at the start: {:?}, at the end: {holds:?}", [bit(2), bit(3)]);
            assert_ne!(holds[0], holds[1], "{case}");
            if able[0] || able[1] {
                assert_eq!(
                    holds[0], able[0],
                    "{case} | expected: the preferred one, unless only the other can"
                );
            }
        }
    }

    #[test]
    fn nobody_takes_what_the_other_one_still_has() {
        let (idle, holder) = (side(true, false), side(true, true));
        assert!(!should_hold(idle, Some(holder), true), "the other one still has it");
        assert!(!should_hold(holder, Some(idle), false), "the preferred one is back");
        assert!(should_hold(holder, Some(holder), true), "both have it after a broken connection");
        assert!(should_hold(side(false, false), None, false), "nobody else is there");
    }

    struct Instance(Shared, Instant);

    impl Instance {
        fn new() -> Self {
            Self(Shared::new(ip(V4)), Instant::now())
        }
        /// Whether it wants the address after this.
        fn step(&mut self, answer: Option<Result<(), &str>>, peer: Option<Side>) -> bool {
            self.1 += INTERVAL;
            self.0.step(answer.map(|answer| answer.map_err(ToOwned::to_owned)), true, peer, true, self.1);
            self.0.holds
        }
        fn is_able(&self) -> bool {
            self.0.side(true, self.1).able
        }
    }

    #[test]
    fn one_that_cannot_take_it_leaves_it_to_the_other_until_that_is_gone() {
        let mut instance = Instance::new();
        let idle = Some(side(true, false));
        assert!(instance.step(None, idle));
        for second in 0..6 {
            assert!(instance.step(Some(Err("in use")), idle), "after {second} s");
            assert_eq!(instance.0.lasting_problem(instance.1), None, "after {second} s");
        }
        assert!(!instance.step(Some(Err("in use")), idle));
        assert!(!instance.step(Some(Ok(())), Some(side(true, true))));
        assert!(!instance.is_able(), "the answer to the release is no success");
        assert_eq!(instance.0.lasting_problem(instance.1), Some("in use"));
        // The other one fails.
        assert!(instance.step(None, None));
        assert!(instance.step(Some(Ok(())), None));
        assert!(instance.is_able() && instance.0.is_confirmed);
    }

    /// Two instances, of which the second decides after the first in each second.
    struct Two<'a> {
        /// Whether the supervisor of one can take an address in that second.
        works: &'a dyn Fn(usize, IpAddr, u64) -> bool,
        /// Whether DNS listens there.
        is_ready: &'a dyn Fn(usize, u64) -> bool,
        /// Whether it can also listen at the shared addresses.
        can_listen: &'a dyn Fn(usize, u64) -> bool,
        /// The second in which each one starts.
        start: [u64; 2],
        /// Whether each one hears what the other one says now, or a second ago.
        hears_at_once: [bool; 2],
        reach: &'a dyn Fn(u64) -> bool,
    }

    impl Two<'_> {
        /// Which addresses each one has, for each second.
        fn run(&self, seconds: u64, addresses: &[&str]) -> Vec<[Vec<String>; 2]> {
            let addresses: Vec<_> = addresses.iter().map(|address| ip(address)).collect();
            let start = Instant::now();
            let mut both = [Sharing::default(), Sharing::default()];
            let mut answers: [Option<Vec<(IpAddr, String)>>; 2] = [None, None];
            // What the machines have, whether or not DNS answers there.
            let mut has: [Vec<IpAddr>; 2] = Default::default();
            let mut history = Vec::new();
            for second in 0..seconds {
                let now = start + INTERVAL * second as u32;
                let hello = |sharing: &Sharing| {
                    let [can_hold, holds] = sharing.says(now);
                    PairHello { can_hold, holds, ..PairHello::default() }
                };
                let before = [hello(&both[0]), hello(&both[1])];
                for n in 0..2 {
                    if second < self.start[n] {
                        continue;
                    }
                    let other = if self.hears_at_once[n] { &hello(&both[1 - n]) } else { &before[1 - n] };
                    let peer = Peer { hello: other, is_preferred: n == 0 };
                    let peer = ((self.reach)(second) && second >= self.start[1 - n]).then_some(&peer);
                    let listening = match ((self.is_ready)(n, second), (self.can_listen)(n, second)) {
                        (false, _) => &[][..],
                        (true, false) => &[ip("10.0.0.1")],
                        (true, true) => &[ip("0.0.0.0"), ip("::")],
                    };
                    let answer = answers[n].take();
                    let wanted = both[n].step(&addresses, answer.as_deref(), listening, peer, now);
                    answers[n] = wanted.map(|wanted| {
                        let fails = |address: &IpAddr| {
                            !(self.works)(n, *address, second) || has[1 - n].contains(address)
                        };
                        let (failed, taken): (Vec<_>, Vec<_>) = wanted.addresses.into_iter().partition(fails);
                        has[n] = taken;
                        failed.into_iter().map(|address| (address, "in use".to_owned())).collect()
                    });
                }
                history.push([both[0].confirmed(), both[1].confirmed()]);
            }
            history
        }
    }

    const ALWAYS: Two = Two {
        works: &|_, _, _| true,
        is_ready: &|_, _| true,
        can_listen: &|_, _| true,
        start: [0, 0],
        hears_at_once: [false, false],
        reach: &|_| true,
    };

    /// Seconds from `from` on in which not exactly the instance `holder` had `address`.
    fn wrong(history: &[[Vec<String>; 2]], from: usize, address: &str, holder: usize) -> Vec<usize> {
        let has = |second: &usize, n: usize| history[*second][n].iter().any(|held| held == address);
        (from..history.len()).filter(|second| !has(second, holder) || has(second, 1 - holder)).collect()
    }

    const NEVER: [usize; 0] = [];

    #[test]
    fn a_problem_that_is_over_does_not_keep_the_address_from_both() {
        // For two minutes, another machine has it.
        let history = Two { works: &|_, _, second| second >= 120, ..ALWAYS }.run(300, &[V4]);
        assert_eq!(history[119], [Vec::<String>::new(), Vec::new()]);
        let last = &history[299];
        assert_eq!(last[0].len() + last[1].len(), 1, "{last:?}");
        // The preferred one never can, and the other one only later.
        let history = Two { works: &|n, _, second| n == 1 && second >= 30, ..ALWAYS }.run(300, &[V4]);
        assert_eq!(wrong(&history, 120, V4, 1), NEVER, "expected: the second one, without a pause");
        // The other way around.
        let history = Two { works: &|n, _, second| n == 0 && second >= 30, ..ALWAYS }.run(300, &[V4]);
        assert_eq!(wrong(&history, 120, V4, 0), NEVER, "expected: the first one, without a pause");
        // The two cannot reach each other for a while, and the first one fails later.
        let works = |n, _, second| n == 1 || second < 100;
        let reach = |second| !(20..40).contains(&second);
        let history = Two { works: &works, reach: &reach, ..ALWAYS }.run(200, &[V4]);
        assert_eq!(wrong(&history[..100], 50, V4, 0), NEVER, "expected: only the preferred one");
        assert_eq!(wrong(&history, 115, V4, 1), NEVER, "expected: the other one");
    }

    /// Such as one of IPv6 in a network that only has IPv4.
    #[test]
    fn an_address_that_nobody_can_take_does_not_cost_the_others() {
        let only_v4 = |_, address: IpAddr, _| address.is_ipv4();
        let history = Two { works: &only_v4, ..ALWAYS }.run(300, &[V4, V6]);
        assert_eq!(wrong(&history, 5, V4, 0), NEVER, "both can take the other one");
        let history = Two { works: &only_v4, is_ready: &|n, _| n == 1, ..ALWAYS }.run(300, &[V4, V6]);
        assert_eq!(wrong(&history, 5, V4, 1), NEVER, "the preferred one cannot hold anything");
        let history =
            Two { works: &|n, address, _| n == 1 || address.is_ipv4(), ..ALWAYS }.run(300, &[V4, V6]);
        assert_eq!(wrong(&history, 20, V4, 0), NEVER);
        assert_eq!(wrong(&history, 20, V6, 1), NEVER, "each one has what it can take");
    }

    #[test]
    fn one_without_dns_holds_nothing_after_a_moment() {
        // A change of the listeners takes a second, and a failure goes on.
        let is_ready = |n, second| n == 1 || second != 20 && second < 50;
        let history = Two { is_ready: &is_ready, ..ALWAYS }.run(100, &[V4]);
        assert_eq!(wrong(&history[..50], 5, V4, 0), [20], "expected: it does not move for one second");
        assert!(history[..50].iter().all(|[_, other]| other.is_empty()));
        assert_eq!(wrong(&history, 60, V4, 1), NEVER);
    }

    /// Another program has the port at every new address of the preferred one.
    #[test]
    fn two_that_start_in_any_order_leave_the_address_to_the_one_that_can_listen() {
        for (first, second) in (0..30).flat_map(|n| [(0, n), (n, 0)]) {
            for hears_at_once in [[false, false], [false, true], [true, false], [true, true]] {
                let start = [first, second];
                let two = Two { can_listen: &|n, _| n == 1, start, hears_at_once, ..ALWAYS };
                let wrong = wrong(&two.run(400, &[V4]), 150, V4, 1);
                assert_eq!(wrong, NEVER, "start: {start:?}, hears at once: {hears_at_once:?}");
            }
        }
    }

    #[test]
    fn a_single_refusal_is_forgotten_once_the_other_one_leads() {
        let (mut shared, now) = (Shared::new(ip(V4)), Instant::now());
        shared.step(None, true, Some(side(false, false)), false, now);
        assert!(shared.holds, "the other one cannot");
        shared.step(Some(Err("in use".into())), true, Some(side(true, true)), false, now);
        assert!(!shared.holds);
        assert!(shared.side(true, now + GRACE).able, "{:?}", shared.problem);
    }

    #[test]
    fn a_new_address_asks_once_for_a_listener() {
        let (mut sharing, now) = (Sharing::default(), Instant::now());
        let mut asks = |listening: &str| {
            let wanted = sharing.step(&[ip(V4)], Some(&[]), &[ip(listening)], None, now);
            wanted.unwrap().needs_listener
        };
        assert!(!asks("10.0.0.1"), "it does not have the address yet");
        assert!(asks("10.0.0.1"));
        assert!(!asks("10.0.0.1"), "expected: once");
        assert!(!asks(V4));
        assert!(asks("10.0.0.1"), "the listener ended");
    }

    #[test]
    fn an_address_without_a_listener_goes_to_the_other_one() {
        let (mut sharing, mut now) = (Sharing::default(), Instant::now());
        let other = PairHello { can_hold: vec![V4.into()], ..PairHello::default() };
        let peer = Peer { hello: &other, is_preferred: true };
        let mut step = |sharing: &mut Sharing, listening: &[&str]| {
            now += INTERVAL;
            let listening: Vec<_> = listening.iter().map(|address| ip(address)).collect();
            let wanted = sharing.step(&[ip(V4)], Some(&[]), &listening, Some(&peer), now);
            (wanted.map(|wanted| wanted.addresses.len()), sharing.problem(now))
        };
        assert_eq!(step(&mut sharing, &["10.0.0.1"]).0, Some(1));
        // The listener needs a moment after the address.
        assert_eq!(step(&mut sharing, &["10.0.0.1"]), (Some(1), None));
        assert!(sharing.confirmed().is_empty());
        step(&mut sharing, &["10.0.0.1", V4]);
        assert_eq!(sharing.confirmed(), [V4]);
        for _ in 0..6 {
            assert_eq!(step(&mut sharing, &["10.0.0.1", "::"]), (Some(1), None));
        }
        let (wanted, problem) = step(&mut sharing, &["10.0.0.1", "::"]);
        assert_eq!(wanted, Some(0), "it asks to release it");
        assert!(problem.unwrap().contains("DNS cannot listen at 10.0.0.53"));
        assert_eq!(step(&mut sharing, &["10.0.0.1"]).0, None, "once");
    }

    /// Its settings are older, for example.
    #[test]
    fn an_address_that_the_other_one_does_not_know_is_held_here() {
        let other = PairHello { can_hold: vec![V6.into()], ..PairHello::default() };
        let peer = Peer { hello: &other, is_preferred: false };
        let (any, now) = ([ip("0.0.0.0"), ip("::")], Instant::now());
        let wanted = Sharing::default().step(&[ip(V4), ip(V6)], None, &any, Some(&peer), now);
        assert_eq!(wanted, Some(Wanted { addresses: vec![ip(V4)], announce: false, needs_listener: false }));
    }

    #[test]
    fn a_change_of_the_addresses_forgets_the_old_ones() {
        let (mut sharing, now) = (Sharing::default(), Instant::now());
        let any = [ip("0.0.0.0")];
        let failed = [(ip(V4), "in use".to_owned())];
        sharing.step(&[ip(V4)], None, &any, None, now);
        sharing.step(&[ip(V4)], Some(&failed), &any, None, now);
        assert_eq!(sharing.problem(now + GRACE).as_deref(), Some("in use"));
        let nothing = Wanted { addresses: Vec::new(), announce: false, needs_listener: false };
        assert_eq!(sharing.step(&[], None, &any, None, now + GRACE), Some(nothing));
        assert_eq!(sharing.problem(now + GRACE), None);
        assert_eq!(sharing.step(&[], None, &any, None, now + GRACE), None);
    }

    #[test]
    fn devices_hear_again_where_the_address_is_once_the_other_one_has_released_it() {
        let (mut shared, now) = (Shared::new(ip(V4)), Instant::now());
        let mut announces = |peer: Option<Side>| {
            let announce = shared.step(Some(Ok(())), true, peer, true, now);
            assert!(shared.holds, "the preferred one holds it");
            announce
        };
        let (idle, holder) = (Some(side(true, false)), Some(side(true, true)));
        assert!(!announces(idle), "taking it announces it anyway");
        assert!(!announces(idle));
        // The way between the two breaks, and both have it.
        assert!(!announces(None));
        assert!(!announces(holder), "the other one still answers");
        assert!(announces(idle));
        assert!(!announces(idle), "expected: once");
    }

    #[test]
    fn one_that_cannot_share_says_so() {
        let (mut sharing, now) = (Sharing::default(), Instant::now());
        sharing.step(&[ip(V4)], None, &[ip("0.0.0.0")], None, now);
        assert_eq!(sharing.says(now), [[V4], [V4]]);
        sharing.is_impossible("not as root".into());
        assert_eq!(sharing.says(now), [Vec::<String>::new(), Vec::new()]);
        assert_eq!(sharing.problem(now).as_deref(), Some("not as root"));
    }
}
