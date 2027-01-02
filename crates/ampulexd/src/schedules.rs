//! Which windows in the schedules of policies are open at a time, and for how
//! long. The clock is read by whoever asks.

use ampulex_policy::{Phase, PolicyEngine};
use ampulex_protocol::{
    Config,
    config::{PolicyConfig, ScheduleConfig, time_of_day},
    time_zone::{TimeZone, earliest_now},
};

const DAY: i64 = 86_400;
/// How often the clock is compared with the schedules, in seconds. Someone can
/// set it at any time.
pub const LOOK_AGAIN: u64 = 60;

/// One entry of a schedule, in seconds of the local day.
struct Window {
    /// From Monday.
    days: [bool; 7],
    from: i64,
    to: i64,
}

impl Window {
    /// Expects an entry that passed validation.
    fn new(entry: &ScheduleConfig) -> Self {
        let mut days = [false; 7];
        for day in &entry.days {
            days[*day as usize] = true;
        }
        let seconds = |text: &str| time_of_day(text).map_or(0, |minutes| i64::from(minutes) * 60);
        Self { days, from: seconds(&entry.from), to: seconds(&entry.to) }
    }

    /// Whether it is open at this local time, in seconds since 1970.
    fn is_open(&self, local: i64) -> bool {
        let (day, second) = (local.div_euclid(DAY), local.rem_euclid(DAY));
        // 1970 began on a Thursday.
        let begins_on = |day: i64| self.days[(day + 3).rem_euclid(7) as usize];
        if self.from < self.to {
            begins_on(day) && (self.from..self.to).contains(&second)
        } else {
            begins_on(day) && second >= self.from || begins_on(day - 1) && second < self.to
        }
    }
}

/// The first window that is open.
fn open_at(windows: &[Window], zone: &TimeZone, now: i64) -> Option<usize> {
    let local = now + zone.offset_at(now);
    windows.iter().position(|window| window.is_open(local))
}

/// The first second after `now` at which another window is open, or none.
fn next_change(windows: &[Window], zone: &TimeZone, now: i64) -> Option<i64> {
    let open = open_at(windows, zone, now);
    let mut at = now;
    // All that can happen does so within a week, and a change of the clock can
    // leave out one time of it.
    while at < now + 8 * DAY {
        let offset = zone.offset_at(at);
        let second = (at + offset).rem_euclid(DAY);
        // From one edge of a window to the next. At the same time of day, that is
        // the one of tomorrow.
        let edges = windows.iter().flat_map(|window| [window.from, window.to]);
        let wait = edges.map(|edge| (edge - second - 1).rem_euclid(DAY) + 1).min()?;
        let mut next = at + wait;
        if zone.offset_at(next) != offset {
            // The clock is changed before that, at the first second that has the
            // other offset.
            while next - at > 1 {
                let middle = at + (next - at) / 2;
                if zone.offset_at(middle) == offset { at = middle } else { next = middle }
            }
        }
        at = next;
        if open_at(windows, zone, at) != open {
            return Some(at);
        }
    }
    None
}

/// Whether there is a schedule and the clock cannot be right, as on a router
/// without a battery until it gets the time.
pub fn is_waiting(config: &Config, now: u64) -> bool {
    (now as i64) < earliest_now() && config.policy.iter().any(|policy| !policy.schedule.is_empty())
}

fn phase(policy: &PolicyConfig, zone: &TimeZone, now: i64) -> Phase {
    if now < earliest_now() {
        // Nobody knows when the clock will be set.
        return Phase { window: None, until: now as u64 + LOOK_AGAIN };
    }
    let windows: Vec<_> = policy.schedule.iter().map(Window::new).collect();
    let until = next_change(&windows, zone, now).map_or(u64::MAX, |change| change as u64);
    Phase { window: open_at(&windows, zone, now), until }
}

/// Tells the policies which windows are open at Unix time `now`.
pub fn apply(config: &Config, engine: &PolicyEngine, now: u64) {
    let Ok(zone) = config.server.time_zone.parse() else { return };
    for policy in config.policy.iter().filter(|policy| !policy.schedule.is_empty()) {
        engine.set_phase(&policy.name, phase(policy, &zone, now as i64));
    }
}

/// Each policy with a schedule, and the name of the one that counts in its place.
pub type InEffect = Vec<(String, String)>;

pub fn in_effect(engine: &PolicyEngine) -> InEffect {
    engine.phases().map(|(policy, in_effect, _)| (policy.to_owned(), in_effect.to_owned())).collect()
}

/// The policies for which another one counts now than before.
pub fn changed(before: &InEffect, now: &InEffect) -> Vec<String> {
    let mut changed = Vec::new();
    for (one, other) in [(before, now), (now, before)] {
        for (policy, in_effect) in one {
            // One without a schedule counts itself.
            let counterpart = other.iter().find(|(name, _)| name == policy).map_or(policy, |(_, name)| name);
            if in_effect != counterpart && !changed.contains(policy) {
                changed.push(policy.clone());
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use ampulex_protocol::config::Weekday::{self, *};

    fn window(days: &[Weekday], from: &str, to: &str) -> Window {
        Window::new(&ScheduleConfig {
            days: days.to_vec(),
            from: from.into(),
            to: to.into(),
            policy: "night".into(),
        })
    }

    const EVERY_DAY: [Weekday; 7] = [Mon, Tue, Wed, Thu, Fri, Sat, Sun];
    /// 2027-03-01T00:00:00Z, a Monday.
    const MONDAY: i64 = 1_803_859_200;
    const HOUR: i64 = 3600;

    fn zone(text: &str) -> TimeZone {
        text.parse().unwrap()
    }

    /// The changes in the `days` after `start`, in hours from it, each with what
    /// is open from then on.
    fn changes(windows: &[Window], zone: &TimeZone, start: i64, days: i64) -> Vec<(f64, Option<usize>)> {
        let mut found = vec![(0.0, open_at(windows, zone, start))];
        let mut at = start;
        while let Some(next) = next_change(windows, zone, at).filter(|next| *next < start + days * DAY) {
            assert!(next > at, "a change at {next} after {at}");
            assert_eq!(open_at(windows, zone, next - 1), open_at(windows, zone, at), "before {next}");
            at = next;
            found.push(((at - start) as f64 / HOUR as f64, open_at(windows, zone, at)));
        }
        found
    }

    #[test]
    fn windows_open_on_their_days_and_end_on_the_next() {
        let utc = zone("UTC");
        let school_nights = [window(&[Sun, Mon], "21:00", "07:00")];
        // Monday morning still belongs to Sunday; Tuesday evening has none.
        let expected =
            [(0.0, Some(0)), (7.0, None), (21.0, Some(0)), (31.0, None), (6.0 * 24.0 + 21.0, Some(0))];
        assert_eq!(changes(&school_nights, &utc, MONDAY, 7), expected);
        let homework = [window(&[Tue], "14:30", "16:00")];
        let expected = [(0.0, None), (38.5, Some(0)), (40.0, None)];
        assert_eq!(changes(&homework, &utc, MONDAY, 7), expected);
        // The local day counts: 21:00 in São Paulo is midnight in Greenwich.
        let expected = [(0.0, Some(0)), (10.0, None), (24.0, Some(0)), (34.0, None)];
        assert_eq!(changes(&school_nights, &zone("America/Sao_Paulo"), MONDAY, 3), expected);
    }

    #[test]
    fn the_first_window_wins_where_two_overlap() {
        let windows = [window(&[Mon], "10:00", "12:00"), window(&EVERY_DAY, "08:00", "14:00")];
        let expected = [
            (0.0, None),
            (8.0, Some(1)),
            (10.0, Some(0)),
            (12.0, Some(1)),
            (14.0, None),
            (32.0, Some(1)),
            (38.0, None),
        ];
        assert_eq!(changes(&windows, &zone("UTC"), MONDAY, 2), expected);
    }

    #[test]
    fn a_window_can_have_a_whole_day_or_all_of_them() {
        let utc = zone("UTC");
        let weekend = [window(&[Sat, Sun], "00:00", "00:00")];
        assert_eq!(changes(&weekend, &utc, MONDAY, 7), [(0.0, None), (5.0 * 24.0, Some(0))]);
        assert_eq!(next_change(&weekend, &utc, MONDAY + 5 * DAY), Some(MONDAY + 7 * DAY));
        let always = [window(&EVERY_DAY, "08:00", "08:00")];
        assert_eq!(open_at(&always, &utc, MONDAY), Some(0));
        assert_eq!(next_change(&always, &utc, MONDAY), None);
        assert_eq!(next_change(&[], &utc, MONDAY), None);
    }

    /// The night before Sunday 2027-03-28 lacks the hour from 02:00 in Paris, and the
    /// one before Sunday 2027-10-31 has it twice.
    #[test]
    fn windows_follow_the_local_clock_when_it_is_changed() {
        let paris = zone("Europe/Paris");
        let (spring, autumn) = (MONDAY + 26 * DAY, MONDAY + 243 * DAY);
        for (from, to, start, expected) in [
            // 21:00 is 20:00 in Greenwich in winter and 19:00 in summer.
            ("21:00", "07:00", spring, vec![(0.0, Some(0)), (6.0, None), (20.0, Some(0)), (29.0, None)]),
            ("21:00", "07:00", autumn, vec![(0.0, Some(0)), (5.0, None), (19.0, Some(0)), (30.0, None)]),
            // Edges in the hour that is missing count when it would have been.
            (
                "02:30",
                "04:00",
                spring,
                vec![(0.0, None), (1.5, Some(0)), (3.0, None), (25.0, Some(0)), (26.0, None)],
            ),
            ("22:00", "02:30", spring, vec![(0.0, Some(0)), (1.5, None), (21.0, Some(0)), (25.0, None)]),
            ("02:10", "02:50", spring, vec![(0.0, None), (7.0 / 6.0, Some(0)), (11.0 / 6.0, None)]),
            // The hour that comes twice is open twice.
            (
                "02:30",
                "03:30",
                autumn,
                vec![
                    (0.0, None),
                    (0.5, Some(0)),
                    (1.5, None),
                    (24.5, Some(0)),
                    (25.0, None),
                    (25.5, Some(0)),
                    (26.5, None),
                ],
            ),
        ] {
            let found = changes(&[window(&EVERY_DAY, from, to)], &paris, start, 2);
            let found: Vec<_> = found.into_iter().filter(|(hours, _)| *hours < 32.0).collect();
            assert_eq!(found, expected, "{from} to {to}");
        }
    }

    fn scheduled() -> Config {
        let mut config = Config::default();
        config.server.time_zone = "UTC".into();
        let entry = ScheduleConfig {
            days: EVERY_DAY.to_vec(),
            from: "21:00".into(),
            to: "07:00".into(),
            policy: "night".into(),
        };
        config.policy = vec![
            PolicyConfig { name: "kids".into(), schedule: vec![entry], ..Default::default() },
            PolicyConfig { name: "night".into(), ..Default::default() },
        ];
        config
    }

    #[test]
    fn schedules_wait_for_a_clock_that_can_be_right() {
        let config = scheduled();
        let engine = PolicyEngine::new(&config);
        let after = |now: u64| {
            apply(&config, &engine, now);
            engine.phases().map(|(_, in_effect, until)| (in_effect.to_owned(), until)).next().unwrap()
        };
        let earliest = earliest_now() as u64;
        let morning = earliest - earliest % DAY as u64 + DAY as u64;
        // At 00:00, when the window would be open.
        assert_eq!(after(0), ("kids".into(), 60), "in 1970");
        assert_eq!(after(earliest - 1), ("kids".into(), earliest + 59));
        assert_eq!(after(morning), ("night".into(), morning + 7 * 3600));
        assert!(is_waiting(&config, earliest - 1) && !is_waiting(&config, earliest));
        assert!(!is_waiting(&Config::default(), 0), "nothing waits without a schedule");
    }

    #[test]
    fn policies_that_changed_are_told_from_those_that_did_not() {
        let config = scheduled();
        let engine = PolicyEngine::new(&config);
        let day = in_effect(&engine);
        engine.set_phase("kids", Phase { window: Some(0), until: 1 });
        let night = in_effect(&engine);
        assert_eq!(changed(&day, &night), ["kids"]);
        assert_eq!(changed(&night, &day), ["kids"]);
        assert_eq!(changed(&night, &night), [""; 0]);
        // A schedule that was added or removed.
        assert_eq!(changed(&InEffect::new(), &night), ["kids"]);
        assert_eq!(changed(&night, &InEffect::new()), ["kids"]);
        assert_eq!(changed(&InEffect::new(), &day), [""; 0]);
    }
}
