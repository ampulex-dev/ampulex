//! Which of the two instances holds the shared addresses. Both come to the same
//! answer from what each says of itself.

use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

/// After this long without a word, the other instance takes the addresses.
pub const SILENCE: Duration = Duration::from_secs(3);
/// How often to decide, and to tell the supervisor and the other instance.
pub const INTERVAL: Duration = Duration::from_secs(1);
/// An instance that cannot take the addresses for this long leaves them to the
/// other one. The other may need a moment to release them.
const GRACE: Duration = Duration::from_secs(6);
/// When it tries again, if that takes the addresses from nobody.
const RETRY: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug)]
pub struct Side {
    /// Whether it could hold the addresses.
    pub able: bool,
    /// Whether it does, or tries to.
    pub holds: bool,
}

/// Without a `peer`, there is no other instance or it does not answer.
fn should_hold(own: Side, peer: Option<Side>, is_preferred: bool) -> bool {
    let Some(peer) = peer else { return true };
    let leads = if own.able == peer.able { is_preferred } else { own.able };
    // Nobody takes them before the other one has released them.
    leads && (own.holds || !peer.holds)
}

/// What to ask of the supervisor.
#[derive(Debug, PartialEq)]
pub struct Wanted {
    pub addresses: Vec<IpAddr>,
    /// Whether devices have to hear again where the addresses are.
    pub announce: bool,
}

#[derive(Default)]
pub struct Sharing {
    addresses: Vec<IpAddr>,
    holds: bool,
    /// Whether the other instance was there without the addresses. Otherwise,
    /// devices may have asked it until now.
    had_idle_peer: bool,
    had_peer: bool,
    /// Whether the supervisor has said that this machine has the addresses.
    is_confirmed: bool,
    /// Why this instance could not take them the last time that it tried, and
    /// since when. Kept while the other one has them: another try would take
    /// them away from it.
    problem: Option<(String, Instant)>,
}

impl Sharing {
    pub fn side(&self, is_ready: bool, now: Instant) -> Side {
        let is_failing = |(_, since): &(String, Instant)| now.duration_since(*since) >= GRACE;
        Side { able: is_ready && !self.problem.as_ref().is_some_and(is_failing), holds: self.holds }
    }

    /// Whether it has the addresses or asks for them.
    pub fn is_active(&self) -> bool {
        self.holds
    }

    pub fn is_confirmed(&self) -> bool {
        self.holds && self.is_confirmed
    }

    pub fn problem(&self) -> Option<&str> {
        self.problem.as_ref().map(|(problem, _)| problem.as_str())
    }

    /// Takes the supervisor's `answer` to the last request, if it has one.
    /// Returns what to ask for now, if anything.
    pub fn step(
        &mut self,
        addresses: Vec<IpAddr>,
        answer: Option<Result<(), String>>,
        is_ready: bool,
        peer: Option<Side>,
        is_preferred: bool,
        now: Instant,
    ) -> Option<Wanted> {
        if self.addresses != addresses {
            (self.addresses, self.problem, self.is_confirmed) = (addresses, None, false);
        } else if self.holds {
            match answer {
                Some(Ok(())) => (self.problem, self.is_confirmed) = (None, true),
                Some(Err(problem)) => {
                    self.is_confirmed = false;
                    let since = self.problem.as_ref().map_or(now, |(_, since)| *since);
                    self.problem = Some((problem, since));
                }
                None => {}
            }
        }
        // The reason may be over: another machine had the address, or the other
        // instance did while the two could not reach each other. The preferred one
        // does not try while the other has them, as that one would have to release
        // them first.
        let is_back = peer.is_some() && !self.had_peer;
        self.had_peer = peer.is_some();
        let is_free = !self.holds && (!is_preferred || !peer.is_some_and(|peer| peer.holds));
        let is_due = |(_, since): &(String, Instant)| now.duration_since(*since) >= RETRY;
        if is_back || is_free && self.problem.as_ref().is_some_and(is_due) {
            self.problem = None;
        }
        let own = self.side(is_ready, now);
        let held = self.holds;
        self.holds = !self.addresses.is_empty() && should_hold(own, peer, is_preferred);
        let has_idle_peer = peer.is_some_and(|peer| !peer.holds);
        let announce = held && has_idle_peer && !self.had_idle_peer;
        self.had_idle_peer = has_idle_peer;
        match (self.holds, held) {
            (true, _) => Some(Wanted { addresses: self.addresses.clone(), announce }),
            (false, true) => Some(Wanted { addresses: Vec::new(), announce: false }),
            (false, false) => None,
        }
    }

    /// For an instance that has no way to hold addresses.
    pub fn is_impossible(&mut self, reason: String, now: Instant) {
        *self = Self { problem: Some((reason, now)), ..Self::default() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str = "10.0.0.53";

    fn side(able: bool, holds: bool) -> Side {
        Side { able, holds }
    }

    #[test]
    fn exactly_one_of_two_instances_ends_up_with_the_addresses() {
        for bits in 0..16 {
            let bit = |n: i32| bits >> n & 1 == 1;
            let (able, mut holds) = ([bit(0), bit(1)], [bit(2), bit(3)]);
            for _ in 0..4 {
                // Each one decides with what the other said before.
                let says = [side(able[0], holds[0]), side(able[1], holds[1])];
                holds =
                    [should_hold(says[0], Some(says[1]), true), should_hold(says[1], Some(says[0]), false)];
            }
            // The preferred one, unless only the other can.
            let expected = [able[0] || !able[1], able[1] && !able[0]];
            assert_eq!(holds, expected, "able: {able:?}, at the start: {:?}", [bit(2), bit(3)]);
        }
    }

    #[test]
    fn nobody_takes_what_the_other_one_still_has() {
        let (idle, holder) = (side(true, false), side(true, true));
        assert!(!should_hold(idle, Some(holder), true), "the other one still has them");
        assert!(!should_hold(holder, Some(idle), false), "the preferred one is back");
        assert!(should_hold(holder, Some(holder), true), "both have them after a broken connection");
        assert!(should_hold(side(false, false), None, false), "nobody else is there");
    }

    struct Instance(Sharing, Instant);

    impl Instance {
        fn step(&mut self, answer: Option<Result<(), &str>>, peer: Option<Side>) -> Option<usize> {
            self.1 += INTERVAL;
            let answer = answer.map(|answer| answer.map_err(ToOwned::to_owned));
            let asked = self.0.step(vec![ADDRESS.parse().unwrap()], answer, true, peer, true, self.1);
            asked.map(|wanted| wanted.addresses.len())
        }
        fn is_able(&self) -> bool {
            self.0.side(true, self.1).able
        }
    }

    #[test]
    fn one_that_cannot_take_them_leaves_them_to_the_other_until_that_is_gone() {
        let mut instance = Instance(Sharing::default(), Instant::now());
        let idle = Some(side(true, false));
        assert_eq!(instance.step(None, idle), Some(1));
        for second in 0..6 {
            assert_eq!(instance.step(Some(Err("in use")), idle), Some(1), "after {second} s");
        }
        assert_eq!(instance.step(Some(Err("in use")), idle), Some(0), "it asks to release them once");
        assert_eq!(instance.step(Some(Ok(())), Some(side(true, true))), None);
        assert!(!instance.is_able(), "the answer to the release is no success");
        assert_eq!(instance.0.problem(), Some("in use"));
        // The other one fails.
        assert_eq!(instance.step(None, None), Some(1));
        assert_eq!(instance.step(Some(Ok(())), None), Some(1));
        assert!(instance.is_able());
        assert_eq!(instance.0.problem(), None);
    }

    /// Runs two instances, each of which hears what the other one said a second
    /// ago. `works` says whether the supervisor of one can take the addresses.
    fn run_two(
        seconds: u64,
        works: impl Fn(usize, u64) -> bool,
        reach: impl Fn(u64) -> bool,
    ) -> Vec<[bool; 2]> {
        let start = Instant::now();
        let mut both = [Sharing::default(), Sharing::default()];
        let mut answers = [None, None];
        let mut history = Vec::new();
        for second in 0..seconds {
            let now = start + INTERVAL * second as u32;
            let says = [both[0].side(true, now), both[1].side(true, now)];
            let held = [both[0].is_confirmed(), both[1].is_confirmed()];
            for (n, sharing) in both.iter_mut().enumerate() {
                let peer = reach(second).then_some(says[1 - n]);
                let addresses = vec![ADDRESS.parse().unwrap()];
                let wanted = sharing.step(addresses, answers[n].take(), true, peer, n == 0, now);
                let can = works(n, second) && !held[1 - n];
                answers[n] = wanted.map(|_| if can { Ok(()) } else { Err("in use".to_owned()) });
            }
            history.push([both[0].is_confirmed(), both[1].is_confirmed()]);
        }
        history
    }

    #[test]
    fn a_problem_that_is_over_does_not_keep_the_addresses_from_both() {
        // For two minutes, another machine has them.
        let history = run_two(300, |_, second| second >= 120, |_| true);
        assert_eq!(history[119], [false, false]);
        assert_eq!(history[299].iter().filter(|holds| **holds).count(), 1, "{:?}", &history[280..]);
        // The preferred one never can, and the other one only later.
        let history = run_two(300, |n, second| n == 1 && second >= 30, |_| true);
        assert_eq!(history[120..], vec![[false, true]; 180], "expected: the second one, without a pause");
        // The two cannot reach each other for a while, and the first one fails later.
        let history = run_two(200, |n, second| n == 1 || second < 100, |second| !(20..40).contains(&second));
        assert_eq!(history[50..100], vec![[true, false]; 50], "expected: only the preferred one");
        assert_eq!(history[115..], vec![[false, true]; 85], "expected: the other one");
    }

    #[test]
    fn a_change_of_the_addresses_forgets_the_problem_of_the_old_ones() {
        let mut instance = Instance(Sharing::default(), Instant::now());
        instance.step(None, None);
        instance.step(Some(Err("in use")), None);
        assert_eq!(instance.0.problem(), Some("in use"));
        let asked = instance.0.step(Vec::new(), None, true, None, true, instance.1);
        let nothing = Wanted { addresses: Vec::new(), announce: false };
        assert_eq!((asked, instance.0.problem()), (Some(nothing), None));
        assert_eq!(instance.0.step(Vec::new(), None, true, None, true, instance.1), None);
    }

    #[test]
    fn devices_hear_again_where_the_addresses_are_once_the_other_one_has_released_them() {
        let (mut sharing, now) = (Sharing::default(), Instant::now());
        let mut announces = |peer: Option<Side>| {
            let wanted = sharing.step(vec![ADDRESS.parse().unwrap()], Some(Ok(())), true, peer, true, now);
            wanted.expect("the preferred one holds them").announce
        };
        let (idle, holder) = (Some(side(true, false)), Some(side(true, true)));
        assert!(!announces(idle), "taking them announces them anyway");
        assert!(!announces(idle));
        // The way between the two breaks, and both have them.
        assert!(!announces(None));
        assert!(!announces(holder), "the other one still answers");
        assert!(announces(idle));
        assert!(!announces(idle), "expected: once");
    }

    #[test]
    fn one_that_is_not_ready_says_so() {
        let sharing = Sharing::default();
        assert!(!sharing.side(false, Instant::now()).able);
        assert!(sharing.side(true, Instant::now()).able);
    }
}
