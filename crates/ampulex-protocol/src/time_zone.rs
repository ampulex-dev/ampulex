//! Local time by the rules of POSIX, such as `CET-1CEST,M3.5.0,M10.5.0/3`, and
//! the names of time zones. Nothing here reads a clock.

use std::str::FromStr;

/// For each name, the rule that counts from now on. `bun run time-zones` in `ui`
/// updates it. Names of one area share it: `Europe/Paris,Rome`.
static TABLE: &str = include_str!("time_zones.txt");

const DAY: i64 = 86_400;
/// How far from its day a clock change can be, in hours.
const MAX_CHANGE_HOURS: i32 = 167;

/// Days from 1970-01-01 to this day of the Gregorian calendar.
fn days_to(year: i64, month: i64, day: i64) -> i64 {
    // Years that begin in March have the leap day at their end.
    let (year, month) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let leap_days = year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400);
    365 * year + leap_days + (153 * month + 2) / 5 + day - 1 - 719_468
}

fn year_of(days: i64) -> i64 {
    // At most one off, as no year is longer than 366 days or shorter than 365.
    let guess = 1970 + days.div_euclid(146_097) * 400 + days.rem_euclid(146_097) / 366;
    (guess..).find(|year| days < days_to(year + 1, 1, 1)).unwrap_or(guess)
}

/// The day of the week, from Sunday as 0.
fn weekday(days: i64) -> i64 {
    (days + 4).rem_euclid(7)
}

/// The day before which the clock of this machine cannot be right, in Unix time:
/// the one on which the table was released.
pub fn earliest_now() -> i64 {
    let date = TABLE.lines().find_map(|line| line.strip_prefix("# Released: ")).unwrap_or_default();
    let mut parts = date.splitn(3, '-').map_while(|part| part.parse().ok());
    match (parts.next(), parts.next(), parts.next()) {
        (Some(year), Some(month), Some(day)) => days_to(year, month, day) * DAY,
        _ => 0,
    }
}

/// The rule of a zone with this name.
fn rule_of(name: &str) -> Option<&'static str> {
    let mut rule = "";
    TABLE.lines().filter(|line| !line.starts_with('#')).find_map(|line| {
        if let Some(next) = line.strip_prefix('=') {
            rule = next;
            return None;
        }
        let is_here = match (line.split_once('/'), name.split_once('/')) {
            (Some((area, places)), Some((own, place))) => {
                area == own && places.split(',').any(|other| other == place)
            }
            _ => line == name,
        };
        is_here.then_some(rule)
    })
}

/// A day of each year.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum YearDay {
    /// `M3.5.0`: a day of the week, in this week of the month; 5 is the last one.
    Week { month: i64, week: i64, weekday: i64 },
    /// `J60`: from 1, and never the 29th of February.
    WithoutLeapDay(i64),
    /// `59`: from 0, with the 29th of February.
    WithLeapDay(i64),
}

impl YearDay {
    /// In days from 1970-01-01.
    fn in_year(self, year: i64) -> i64 {
        let start = days_to(year, 1, 1);
        match self {
            Self::Week { month, week, weekday: wanted } => {
                let first = days_to(year, month, 1);
                let end = if month == 12 { days_to(year + 1, 1, 1) } else { days_to(year, month + 1, 1) };
                let day = first + (wanted - weekday(first)).rem_euclid(7) + 7 * (week - 1);
                if day < end { day } else { day - 7 }
            }
            Self::WithoutLeapDay(day) => {
                let is_leap = days_to(year + 1, 1, 1) - start == 366;
                start + day - 1 + i64::from(is_leap && day >= 60)
            }
            Self::WithLeapDay(day) => start + day,
        }
    }
}

/// When the clock is changed: a day and the local time before the change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Change {
    day: YearDay,
    seconds: i64,
}

impl Change {
    fn in_year(self, year: i64) -> i64 {
        self.day.in_year(year) * DAY + self.seconds
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Daylight {
    offset: i64,
    start: Change,
    end: Change,
}

/// What the clocks of a place show. Offsets are in seconds east of Greenwich.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeZone {
    standard: i64,
    daylight: Option<Daylight>,
}

impl TimeZone {
    /// The seconds to add to Unix time `now` for the local time.
    pub fn offset_at(&self, now: i64) -> i64 {
        let Some(Daylight { offset, start, end }) = self.daylight else { return self.standard };
        let year = year_of((now + self.standard).div_euclid(DAY));
        let (start, end) = (start.in_year(year) - self.standard, end.in_year(year) - offset);
        // South of the equator, summer ends before it starts.
        let is_daylight =
            if start < end { (start..end).contains(&now) } else { !(end..start).contains(&now) };
        if is_daylight { offset } else { self.standard }
    }

    fn parse_rule(text: &str) -> Option<Self> {
        let mut rest = Rest(text);
        rest.abbreviation()?;
        // POSIX counts to the west.
        let standard = -rest.time(24)?;
        if rest.0.is_empty() {
            return Some(Self { standard, daylight: None });
        }
        rest.abbreviation()?;
        let offset = if rest.0.starts_with(',') { standard + 3600 } else { -rest.time(24)? };
        let (start, end) = (rest.change()?, rest.change()?);
        rest.0.is_empty().then_some(Self { standard, daylight: Some(Daylight { offset, start, end }) })
    }
}

impl FromStr for TimeZone {
    type Err = String;

    /// Reads a name or a rule.
    fn from_str(text: &str) -> Result<Self, String> {
        Self::parse_rule(rule_of(text).unwrap_or(text)).ok_or_else(|| {
            format!(
                "invalid time zone: {text:?} | expected: a name such as Europe/Paris, \
                 or a rule such as CET-1CEST,M3.5.0,M10.5.0/3"
            )
        })
    }
}

/// What is left to read of a rule.
struct Rest<'a>(&'a str);

impl<'a> Rest<'a> {
    fn take(&mut self, symbol: char) -> Option<()> {
        self.0 = self.0.strip_prefix(symbol)?;
        Some(())
    }

    fn take_while(&mut self, is_part: impl Fn(u8) -> bool) -> &'a str {
        let length = self.0.bytes().position(|byte| !is_part(byte)).unwrap_or(self.0.len());
        let (part, rest) = self.0.split_at(length);
        self.0 = rest;
        part
    }

    /// `CET` or `<-03>`. Nothing shows it, so only its end matters.
    fn abbreviation(&mut self) -> Option<()> {
        let is_quoted = self.take('<').is_some();
        let text = self.take_while(|b| {
            b.is_ascii_alphabetic() || is_quoted && (b.is_ascii_digit() || b"+-".contains(&b))
        });
        if is_quoted {
            self.take('>')?;
        }
        (text.len() >= 3).then_some(())
    }

    fn number(&mut self, smallest: i64, largest: i64) -> Option<i64> {
        let digits = self.take_while(|b| b.is_ascii_digit());
        digits.parse().ok().filter(|number| (smallest..=largest).contains(number))
    }

    /// `-3:30` or `+26:00:00`, in seconds.
    fn time(&mut self, largest_hour: i32) -> Option<i64> {
        let is_negative = self.take('-').is_some();
        if !is_negative {
            let _ = self.take('+');
        }
        let mut seconds = self.number(0, largest_hour.into())? * 3600;
        for unit in [60, 1] {
            if self.take(':').is_none() {
                break;
            }
            seconds += self.number(0, 59)? * unit;
        }
        Some(if is_negative { -seconds } else { seconds })
    }

    /// `,M10.5.0/3`
    fn change(&mut self) -> Option<Change> {
        self.take(',')?;
        let day = if self.take('M').is_some() {
            let month = self.number(1, 12)?;
            self.take('.')?;
            let week = self.number(1, 5)?;
            self.take('.')?;
            YearDay::Week { month, week, weekday: self.number(0, 6)? }
        } else if self.take('J').is_some() {
            YearDay::WithoutLeapDay(self.number(1, 365)?)
        } else {
            YearDay::WithLeapDay(self.number(0, 365)?)
        };
        let seconds = if self.take('/').is_some() { self.time(MAX_CHANGE_HOURS)? } else { 2 * 3600 };
        Some(Change { day, seconds })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(text: &str) -> TimeZone {
        text.parse().unwrap_or_else(|error| panic!("{error}"))
    }

    fn utc(year: i64, month: i64, day: i64, hour: i64, minute: i64) -> i64 {
        days_to(year, month, day) * DAY + hour * 3600 + minute * 60
    }

    #[test]
    fn the_calendar_has_leap_years() {
        assert_eq!((days_to(1970, 1, 1), days_to(2000, 3, 1), days_to(2027, 1, 2)), (0, 11_017, 20_820));
        for year in [1969, 1970, 1972, 1999, 2000, 2024, 2027, 2100, 2400] {
            let (first, last) = (days_to(year, 1, 1), days_to(year, 12, 31));
            assert_eq!((year_of(first), year_of(last)), (year, year), "first and last day of {year}");
        }
        assert_eq!((weekday(0), weekday(days_to(2027, 1, 3))), (4, 0), "a Thursday and a Sunday");
    }

    #[test]
    fn each_name_has_a_rule_that_can_be_read() {
        let (mut names, mut rules) = (0, 0);
        for line in TABLE.lines().filter(|line| !line.starts_with('#')) {
            if let Some(rule) = line.strip_prefix('=') {
                assert!(TimeZone::parse_rule(rule).is_some(), "{rule:?}");
                rules += 1;
                continue;
            }
            let (area, places) = line.split_once('/').map_or(("", line), |(area, places)| (area, places));
            for place in places.split(',') {
                let name = if area.is_empty() { place.to_owned() } else { format!("{area}/{place}") };
                assert!(rule_of(&name).is_some(), "{name:?} is not found");
                names += 1;
            }
        }
        assert!(names > 400 && rules > 50, "{names} names, {rules} rules | expected: all of the table");
    }

    /// Wrong clocks are compared with it.
    #[test]
    fn the_table_says_when_it_was_released() {
        let released = earliest_now();
        assert!(
            released >= utc(2026, 10, 28, 0, 0),
            "released at {released} | expected: a date of the table"
        );
    }

    #[test]
    fn names_and_rules_give_the_local_time() {
        let (winter, summer) = (utc(2027, 1, 15, 12, 0), utc(2027, 7, 15, 12, 0));
        for (text, in_winter, in_summer) in [
            ("UTC", 0, 0),
            ("Europe/Paris", 60, 120),
            ("CET-1CEST,M3.5.0,M10.5.0/3", 60, 120),
            ("America/Sao_Paulo", -180, -180),
            ("<-03>3", -180, -180),
            ("America/Argentina/Buenos_Aires", -180, -180),
            ("America/St_Johns", -210, -150),
            ("Asia/Kolkata", 330, 330),
            // South of the equator.
            ("Pacific/Auckland", 780, 720),
            // Its winter time is the one that differs.
            ("Europe/Dublin", 0, 60),
            ("<+0330>-3:30<+0430>,J79/24,J263/24", 210, 270),
            ("XXX-1:30:30YYY-2,0/0,J365/25", 120, 120),
        ] {
            let offsets = [winter, summer].map(|now| zone(text).offset_at(now));
            assert_eq!(offsets, [in_winter * 60, in_summer * 60], "{text}");
        }
    }

    #[test]
    fn the_clock_changes_to_the_second() {
        let (hour, day) = (3600, DAY);
        for (text, change, before, after) in [
            // The last Sundays of March and October, at 01:00 UTC.
            ("Europe/Paris", utc(2027, 3, 28, 1, 0), hour, 2 * hour),
            ("Europe/Paris", utc(2027, 10, 31, 1, 0), 2 * hour, hour),
            // The second Sunday of March, 02:00 in New York.
            ("America/New_York", utc(2028, 3, 12, 7, 0), -5 * hour, -4 * hour),
            // 24:00 of a Saturday.
            ("America/Santiago", utc(2027, 9, 5, 4, 0), -4 * hour, -3 * hour),
            // The day before the last Sunday of March.
            ("America/Nuuk", utc(2027, 3, 28, 1, 0), -2 * hour, -hour),
            // Day 60 is the first of March in every year, and day 59 is not.
            ("XXX0YYY,J60/0,J300", utc(2027, 3, 1, 0, 0), 0, hour),
            ("XXX0YYY,J60/0,J300", utc(2028, 3, 1, 0, 0), 0, hour),
            ("XXX0YYY,59/0,300", utc(2028, 2, 29, 0, 0), 0, hour),
        ] {
            let offsets =
                [change - day, change - 1, change, change + day].map(|now| zone(text).offset_at(now));
            assert_eq!(offsets, [before, before, after, after], "{text}");
        }
    }

    #[test]
    fn mistakes_are_refused() {
        for text in [
            "",
            "Europe/Pari",
            "europe/paris",
            "Europe/",
            "Europe/Paris,Rome",
            "#",
            "=GMT0",
            "GMT",
            "CET",
            "CET-1CEST",
            "CET-25",
            "CE-1",
            "<-03",
            "<-03>",
            "-3",
            "UTC+3 ",
            "CET-1CEST,M3.5.0",
            "CET-1CEST,M13.5.0,M10.5.0",
            "CET-1CEST,M3.6.0,M10.5.0",
            "CET-1CEST,M3.5.7,M10.5.0",
            "CET-1CEST,J0,J365",
            "CET-1CEST,J1,366",
            "CET-1CEST,M3.5.0/168,M10.5.0",
            "CET-1CEST,M3.5.0,M10.5.0/3,",
            "CET-99999999999999999999",
            "ÇET-1",
        ] {
            let is_name = rule_of(text).is_some();
            let result = text.parse::<TimeZone>();
            assert_eq!(result.is_ok(), is_name, "{text:?}: {result:?}");
            if let Err(error) = result {
                assert!(error.contains(&format!("{text:?}")), "{error}");
            }
        }
    }
}
