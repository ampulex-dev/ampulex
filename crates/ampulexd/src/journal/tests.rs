use super::*;
use ampulex_dns::wire;
use ampulex_protocol::{
    ByteSize,
    api::{Count, Reason},
    config::LogMode,
};
use disk::WRITE_BUFFER;
use std::sync::atomic::AtomicBool;
use std::{cmp::Reverse, collections::HashMap, fs};

pub(super) struct TestJournal {
    pub(super) journal: Arc<Journal>,
    pub(super) directory: PathBuf,
    pub(super) config: Config,
}

impl TestJournal {
    pub(super) fn new(name: &str, change: impl FnOnce(&mut Config)) -> Self {
        let directory = std::env::temp_dir().join(format!("ampulex-journal-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        let mut config = Config::default();
        change(&mut config);
        Self { journal: Journal::new(directory.clone(), &config), directory, config }
    }

    pub(super) fn add(&self, domain: &str, outcome: Outcome) {
        self.add_sample(&Sample { domain: domain.into(), outcome, ..Sample::default() });
    }

    fn add_sample(&self, sample: &Sample) {
        self.journal.store(sample.entry());
        // As `write_disk_log` would do.
        if self.journal.disk.waiting() >= WRITE_BUFFER {
            self.journal.flush();
        }
    }

    /// The domains in the files, oldest first, as another process would find them.
    pub(super) fn on_disk(&self) -> Vec<String> {
        let filter = QueryFilter { limit: usize::MAX, ..Default::default() };
        let mut entries = Vec::new();
        DiskLog::open(self.directory.clone(), 0, Age::default()).search(
            &Wanted::new(&filter),
            u64::MAX,
            &mut entries,
        );
        entries.into_iter().rev().map(|entry| entry.domain).collect()
    }

    pub(super) fn all(&self, filter: QueryFilter) -> Vec<String> {
        self.pages(QueryFilter { limit: 7, ..filter }).into_iter().map(|entry| entry.domain).collect()
    }

    /// The entries of all pages, newest first.
    fn pages(&self, mut filter: QueryFilter) -> Vec<QueryEntry> {
        let mut found = Vec::new();
        loop {
            let page = self.journal.queries(&filter);
            assert!(
                page.entries.len() <= filter.limit,
                "{} entries on a page: {filter:?}",
                page.entries.len()
            );
            found.extend(page.entries);
            match page.next {
                Some(next) => filter.before = Some(next),
                None => return found,
            }
        }
    }
}

impl Drop for TestJournal {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

/// Numbers that look random but are the same in every run.
pub(super) struct Dice(pub(super) u64);

impl Dice {
    pub(super) fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }

    pub(super) fn pick<T: Clone>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len() as u64) as usize].clone()
    }
}

/// An entry as the resolver or the proxy would report it.
#[derive(Clone, Debug)]
pub(super) struct Sample {
    pub client: IpAddr,
    pub device: Option<String>,
    pub domain: String,
    pub kind: Kind,
    pub outcome: Outcome,
    pub code: u8,
    pub duration_us: u32,
    pub upstream: Option<String>,
    pub reason: Option<Reason>,
    pub url: Option<String>,
}

impl Default for Sample {
    fn default() -> Self {
        Self {
            client: IpAddr::from([10, 0, 0, 1]),
            device: None,
            domain: String::new(),
            kind: Kind::Dns(1),
            outcome: Outcome::Cached,
            code: 0,
            duration_us: 1,
            upstream: None,
            reason: None,
            url: None,
        }
    }
}

impl Sample {
    pub(super) fn entry(&self) -> Entry<'_> {
        Entry {
            client: self.client,
            device: self.device.as_deref(),
            domain: &self.domain,
            kind: self.kind,
            outcome: self.outcome,
            code: self.code,
            duration_us: self.duration_us,
            upstream: self.upstream.as_deref(),
            reason: self.reason.as_ref(),
            url: self.url.as_deref(),
        }
    }

    /// Any entry. Texts are one of `distinct`, and now and then odd or long.
    pub(super) fn random(dice: &mut Dice, distinct: u64) -> Self {
        let number = |dice: &mut Dice| dice.below(distinct);
        let domain = match dice.below(40) {
            0 => String::new(),
            1 => "x".repeat(dice.pick(&[1, 190, 191, 192, 253])),
            2 => dice.pick(&["bücher.example", "\"q\".example", r"od\d.example", "\n"]).to_owned(),
            _ => format!("host{}.site{}.example", number(dice), dice.below(20)),
        };
        let rule = match dice.below(8) {
            0 => String::new(),
            1 => dice.pick(&["^", "|", "||^", "||*.^", "||other.example", "/banner/*$script"]).to_owned(),
            2 => format!("||{}.other.example^", number(dice)),
            other => {
                let start = domain.find('.').filter(|_| other > 4).map_or(0, |dot| dot + 1);
                format!("{}{}^", dice.pick(&["||", "|", "||*."]), &domain[start..])
            }
        };
        let lists = (0..dice.below(4)).map(|_| format!("list-{}", dice.below(distinct.min(9)))).collect();
        let has = |dice: &mut Dice, one_in| dice.below(one_in) == 0;
        #[cfg(feature = "proxy")]
        let kinds =
            [Kind::Dns(1), Kind::Dns(u16::MAX), Kind::Proxy(ProxyKind::Tls), Kind::Proxy(ProxyKind::Http)];
        #[cfg(not(feature = "proxy"))]
        let kinds = [Kind::Dns(1), Kind::Dns(u16::MAX)];
        Self {
            client: match dice.below(2) {
                0 => IpAddr::from([10, 0, 0, dice.below(5) as u8]),
                _ => IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, dice.below(5) as u16]),
            },
            device: has(dice, 2).then(|| format!("Gerät {}", number(dice) % 300)),
            domain,
            kind: dice.pick(&kinds),
            outcome: dice.pick(&[Outcome::Cached, Outcome::Blocked, Outcome::Forwarded, Outcome::Inspected]),
            code: dice.below(17) as u8,
            duration_us: dice.pick(&[0, 127, 128, 20_000, u32::MAX]),
            upstream: has(dice, 2).then(|| format!("https://{}.example/dns-query", dice.below(3))),
            reason: has(dice, 3).then_some(Reason { lists, rule }),
            url: has(dice, 30).then(|| "ü".repeat(dice.pick(&[0, 95, 96, 2_000]))),
        }
    }
}

pub(super) fn entry(id: u64, domain: &str) -> QueryEntry {
    Sample { domain: domain.into(), ..Sample::default() }.entry().to_api(id)
}

/// The filter as the log must apply it, spelled out to check the fast way.
pub(super) fn matches(
    filter: &QueryFilter,
    domain: &str,
    client: &str,
    device: Option<&str>,
    outcome: Outcome,
) -> bool {
    filter.outcome.is_none_or(|wanted| wanted == outcome)
        && (filter.search.is_empty() || domain.contains(&filter.search))
        && (filter.client.is_empty() || client == filter.client || device == Some(&filter.client))
}

/// Compares without printing thousands of entries.
#[track_caller]
fn assert_same<T: PartialEq + std::fmt::Debug>(received: &[T], expected: &[T], when: &str) {
    let same = received.iter().zip(expected).take_while(|(a, b)| a == b).count();
    assert!(
        received == expected,
        "{when}: {} entries, the first {same} are right, then {:?} | expected: {} entries, then {:?}",
        received.len(),
        received.get(same),
        expected.len(),
        expected.get(same)
    );
}

#[test]
fn memory_limit_drops_the_oldest() {
    let test = TestJournal::new("memory", |c| c.limits.log_memory = ByteSize::kib(64));
    for n in 0..20_000 {
        test.add(&format!("host{n}.example"), Outcome::Forwarded);
        assert!(test.journal.memory_used() <= 64 << 10);
    }
    let found = test.all(QueryFilter::default());
    assert_eq!(found[0], "host19999.example");
    assert!((2_000..20_000).contains(&found.len()), "{}", found.len());
    assert!(!test.directory.exists(), "the memory log must not touch the disk");
}

/// The log compared with a list of everything that was reported.
#[test]
fn searches_pages_and_statistics_equal_those_of_a_simple_list() {
    let mut dice = Dice(0x51_3913);
    for (round, log_disk) in [0, 0, 0, 4 << 20, 64 << 20].into_iter().enumerate() {
        let mut test = TestJournal::new(&format!("model-{round}"), |c| {
            c.limits.log_memory = ByteSize::kib(64);
            c.limits.log_disk = ByteSize(log_disk);
        });
        let mut live = test.journal.subscribe();
        let mut reported: Vec<QueryEntry> = Vec::new();
        for step in 0..24 {
            let distinct = dice.pick(&[3, 50, 100_000]);
            for _ in 0..dice.pick(&[1, 40, 200, 1_500]) {
                test.add_sample(&Sample::random(&mut dice, distinct));
                reported.push(QueryEntry::clone(&live.try_recv().unwrap()));
            }
            match step % 8 {
                3 => {
                    test.config.limits.log_memory = ByteSize::kib(dice.pick(&[64, 100, 300]));
                    test.journal.configure(&test.config);
                }
                7 if dice.below(2) == 0 => {
                    test.journal.clear().unwrap();
                    reported.clear();
                }
                _ => {}
            }
            let when = format!("round {round}, step {step}");
            lock(&test.journal.recent).check(&when);
            let limit = dice.pick(&[1, 100, 500]).max(reported.len() / 50);
            let received = test.pages(QueryFilter { limit, ..Default::default() });
            // Old entries leave, but none in between.
            let kept = &reported[reported.len().saturating_sub(received.len())..];
            assert_same(&received, &kept.iter().rev().cloned().collect::<Vec<_>>(), &when);
            assert!(!received.is_empty() || reported.is_empty(), "{when}: the log is empty");
            if log_disk == 64 << 20 {
                assert_eq!(kept.len(), reported.len(), "{when}: entries in memory and on disk");
            }

            for _ in 0..12 {
                let before = kept.get(dice.below(kept.len().max(1) as u64) as usize).map(|entry| entry.id);
                let filter = QueryFilter {
                    limit: dice.pick(&[1, 7, 100, 500]).max(kept.len() / 50),
                    before: before.filter(|_| dice.below(2) == 0).map(|id| id + dice.below(2)),
                    search: dice.pick(&["", "7.site", "host1", "ü", "\"q", r"\d", "\n", "list-", "x"]).into(),
                    client: dice
                        .pick(&["", "", "10.0.0.3", "2001:db8::1", "2001:DB8::1", "Gerät 2", "no"])
                        .into(),
                    outcome: dice.pick(&[None, Some(Outcome::Blocked), Some(Outcome::Failed)]),
                };
                let is_found = |e: &&QueryEntry| {
                    filter.before.is_none_or(|before| e.id < before)
                        && matches(&filter, &e.domain, &e.client, e.device.as_deref(), e.outcome)
                };
                let expected: Vec<_> = kept.iter().rev().filter(is_found).cloned().collect();
                assert_same(&test.pages(filter.clone()), &expected, &format!("{when}, {filter:?}"));
            }

            if log_disk == 0 {
                let minute = unix_seconds() / 60;
                let received = tops(test.journal.stats_at(minute, 1440, || {}));
                assert_eq!(received, count_everything(kept, minute, 1440), "{when}");
            }
        }
    }
}

#[test]
fn memory_used_stays_exact_and_below_the_limit() {
    let mut test = TestJournal::new("exact", |c| c.limits.log_memory = ByteSize::kib(64));
    let mut dice = Dice(0x5eed);
    let mut most = 0;
    // Few different texts, many, and long ones.
    for phase in 0..12 {
        for n in 0..1_500 {
            let mut sample = Sample::random(&mut dice, if phase % 3 == 0 { 5 } else { 100_000 });
            if phase % 3 == 2 {
                sample.url = Some("u".repeat(dice.below(4_000) as usize));
            }
            test.add_sample(&sample);
            lock(&test.journal.recent).check(&format!("phase {phase}, entry {n}"));
            most = most.max(test.journal.memory_used());
        }
        match phase % 4 {
            1 => test.journal.clear().unwrap(),
            2 | 3 => {
                test.config.limits.log_memory = ByteSize::kib(if phase % 4 == 2 { 200 } else { 64 });
                test.journal.configure(&test.config);
            }
            _ => {}
        }
        lock(&test.journal.recent).check(&format!("after phase {phase}"));
    }
    assert!(most > 190 << 10, "{most} bytes used at most | expected: close to the limit of 200 KiB");
    test.journal.clear().unwrap();
    assert_eq!(test.journal.memory_used(), 0, "bytes used by an empty log");
}

#[test]
fn an_entry_larger_than_the_limit_leaves_nothing_behind() {
    let test = TestJournal::new("large", |c| c.limits.log_memory = ByteSize::kib(64));
    let large = "x".repeat(70_000);
    let reason = Reason { lists: vec![large.clone()], rule: "||example^".into() };
    for sample in [
        Sample { url: Some(large.clone()), ..Default::default() },
        Sample { device: Some(large), ..Default::default() },
        Sample { reason: Some(reason), ..Default::default() },
    ] {
        test.add("before.example", Outcome::Cached);
        test.add_sample(&sample);
        assert_eq!(test.journal.memory_used(), 0, "bytes used after an entry that does not fit");
        test.add("after.example", Outcome::Cached);
        lock(&test.journal.recent).check("after an entry that does not fit");
        assert_eq!(test.all(QueryFilter::default()), ["after.example"]);
    }
}

#[test]
fn entries_stay_small() {
    let test = TestJournal::new("small", |c| c.limits.log_memory = ByteSize::mib(1));
    for n in 0..60_000 {
        // A browser asks for A, AAAA and HTTPS.
        test.add_sample(&Sample {
            client: IpAddr::from([10, 0, 0, (n / 3 % 20) as u8]),
            domain: format!("host{}.site{}.example", n / 3 % 7, n / 3),
            kind: Kind::Dns([1, 28, 65][n % 3]),
            duration_us: 20_000,
            ..Default::default()
        });
    }
    let (used, count) =
        (test.journal.memory_used(), test.pages(QueryFilter { limit: 500, ..Default::default() }).len());
    assert!(used / count < 20, "an entry takes {} bytes | expected: less than 20", used / count);
}

/// The minute at which the logs of these tests end.
const NOW: u64 = 29_000_003;

/// A log with a sample at each age, in microseconds before the end of the minute `NOW`.
fn log_of(name: &str, samples: impl IntoIterator<Item = (u64, Sample)>) -> (TestJournal, Vec<QueryEntry>) {
    let test = TestJournal::new(name, |c| c.limits.log_memory = ByteSize::mib(4));
    let mut recent = lock(&test.journal.recent);
    let mut entries = Vec::new();
    for (age, sample) in samples {
        let id = ((NOW + 1) * 60_000_000 - age).max(recent.last_id + 1);
        recent.last_id = id;
        recent.push(id, &sample.entry());
        entries.push(sample.entry().to_api(id));
    }
    drop(recent);
    (test, entries)
}

fn visit(domain: impl Into<String>) -> (u64, Sample) {
    (1, Sample { domain: domain.into(), ..Default::default() })
}

/// Blocked names, other names, lists and clients, counted by text in one go.
fn count_everything(entries: &[QueryEntry], now: u64, minutes: u64) -> [Vec<Count>; 4] {
    let minutes = minutes.clamp(1, 1440);
    let step = minutes.div_ceil(60);
    let since = ((now / step + 1) - minutes / step) * step * 60_000_000;
    let mut names = [HashMap::new(), HashMap::new(), HashMap::new()];
    let mut clients = HashMap::<(bool, &str), u32>::new();
    for entry in entries.iter().filter(|e| e.id >= since) {
        let device = entry.device.as_deref();
        *clients.entry((device.is_some(), device.unwrap_or(&entry.client))).or_default() += 1;
        let is_blocked = entry.outcome == Outcome::Blocked;
        *names[usize::from(!is_blocked)].entry(&*entry.domain).or_default() += 1;
        for list in entry.reason.iter().filter(|_| is_blocked).flat_map(|reason| &reason.lists) {
            *names[2].entry(&**list).or_default() += 1;
        }
    }
    let top = |counts: &mut dyn Iterator<Item = (&str, u32)>| {
        let mut counts: Vec<_> = counts.map(|(name, count)| Count { name: name.into(), count }).collect();
        counts.sort_by(|a, b| (Reverse(a.count), &a.name).cmp(&(Reverse(b.count), &b.name)));
        counts.truncate(10);
        counts
    };
    let [blocked, domains, lists] = names.map(|counts| top(&mut counts.into_iter()));
    let clients = clients.into_iter().map(|((_, name), count)| (name, count));
    [blocked, domains, lists, top(&mut { clients })]
}

fn tops(stats: Stats) -> [Vec<Count>; 4] {
    [stats.top_blocked, stats.top_domains, stats.top_lists, stats.top_clients]
}

fn counts(expected: &[(&str, u32)]) -> Vec<Count> {
    expected.iter().map(|(name, count)| Count { name: (*name).into(), count: *count }).collect()
}

#[test]
fn stats_equal_a_simple_count() {
    let mut dice = Dice(0xc0_1217);
    for round in 0..40 {
        let size = dice.pick(&[0, 1, 700, 5_000]);
        // From few names with high counts to almost only names seen once.
        let distinct = dice.pick(&[1, 9, 11, 300, 100_000]);
        let mut ages: Vec<u64> = (0..size).map(|_| 1 + dice.below(1500 * 60_000_000)).collect();
        ages.sort_unstable_by_key(|age| Reverse(*age));
        let samples: Vec<_> =
            ages.into_iter().map(|age| (age, Sample::random(&mut dice, distinct))).collect();
        let (test, entries) = log_of(&format!("count-{round}"), samples);
        for minutes in [0, 1, 7, 60, 61, 100, 1440, 9_999] {
            let expected = count_everything(&entries, NOW, minutes);
            let received = tops(test.journal.stats_at(NOW, minutes as u32, || {}));
            assert_eq!(received, expected, "{minutes} minutes, {size} entries of {distinct} names");
        }
    }
}

#[test]
fn stats_count_a_device_once_whatever_its_addresses() {
    let visit = |client: &str, device: Option<&str>| {
        let device = device.map(str::to_owned);
        (1, Sample { client: client.parse().unwrap(), device, ..Default::default() })
    };
    let (test, _) = log_of(
        "addresses",
        [
            visit("10.0.0.7", Some("phone")),
            visit("2001:db8::7", Some("phone")),
            visit("10.0.0.7", Some("phone")),
            visit("10.0.0.8", None),
        ],
    );
    let stats = test.journal.stats_at(NOW, 60, || {});
    assert_eq!(stats.top_clients, counts(&[("phone", 3), ("10.0.0.8", 1)]));
}

#[test]
fn stats_begin_exactly_at_the_first_bucket() {
    let minute = 60_000_000;
    let at = |age, name: &str| (age, visit(name).1);
    let (test, _) = log_of(
        "boundary",
        [
            at(60 * minute + 1, "before.example"),
            at(60 * minute, "first.example"),
            at(minute + 1, "second to last.example"),
            at(minute, "last.example"),
        ],
    );
    let names = |minutes| {
        let stats = test.journal.stats_at(NOW, minutes, || {});
        stats.top_domains.into_iter().map(|c| c.name).collect::<Vec<_>>()
    };
    assert_eq!(names(1), ["last.example"]);
    assert_eq!(names(60), ["first.example", "last.example", "second to last.example"]);
    assert_eq!(names(1440).len(), 4, "entries of the last day");
}

/// More blocks than readers get for one lock.
fn log_of_many_blocks(name: &str) -> (TestJournal, usize) {
    let (test, entries) =
        log_of(name, (0..80_000).map(|n| visit(format!("{n:06}.{}.example", "x".repeat(20)))));
    (test, entries.len())
}

#[test]
fn readers_lock_the_log_only_to_take_blocks() {
    let (test, _) = log_of_many_blocks("steps");
    let filter = QueryFilter { search: "nowhere".into(), limit: 100, ..Default::default() };
    for reader in ["statistics", "search"] {
        let mut pauses = 0;
        let pause = || {
            pauses += 1;
            assert!(
                test.journal.recent.try_lock().is_ok(),
                "{reader}: the log is locked during pause {pauses}"
            );
        };
        if reader == "search" {
            let page = test.journal.queries_with(&filter, Wanted::new(&filter), pause);
            assert!(page.entries.is_empty() && page.next.is_none());
        } else {
            test.journal.stats_at(NOW, 60, pause);
        }
        assert!((2..=5).contains(&pauses), "{reader}: the log was locked {pauses} times | expected: 2 to 5");
    }
    test.journal.visit_blocks(
        || {},
        |_| {
            assert!(test.journal.recent.try_lock().is_ok(), "the log is locked while a block is read");
            true
        },
    );
}

#[test]
fn stats_end_when_the_log_is_cleared_or_replaced_meanwhile() {
    for refill in [0, 80_000] {
        let (test, count) = log_of_many_blocks(&format!("cleared-{refill}"));
        let mut pauses = 0;
        let stats = test.journal.stats_at(NOW, 60, || {
            pauses += 1;
            if pauses == 2 {
                test.journal.clear().unwrap();
                for _ in 0..refill {
                    test.add("later.example", Outcome::Cached);
                }
            }
        });
        assert_eq!(pauses, 2, "times that the log was locked");
        // What was read before still counts, with its names.
        let read = stats.top_clients[0].count as usize;
        assert!((1_000..count).contains(&read), "{read} entries counted | expected: a part of {count}");
        assert_eq!(stats.top_domains.len(), 10);
        assert!(stats.top_domains.iter().all(|c| c.count == 1), "{:?}", stats.top_domains);
    }
}

#[test]
fn entries_that_leave_the_memory_during_a_search_come_from_the_disk() {
    // The numbers of blocks that leave: none, a part of those not read yet, more
    // than those, and all.
    for leaving in [0, 3, 100, 100_000] {
        let test = TestJournal::new(&format!("search-leaving-{leaving}"), |c| {
            c.limits.log_memory = ByteSize::mib(4);
            c.limits.log_disk = ByteSize::mib(64);
        });
        let name = |n| format!("{n}.{}.example", "x".repeat(30));
        let count = 50_000;
        for n in 0..count {
            test.add(&name(n), Outcome::Forwarded);
        }
        let filter = QueryFilter { limit: 2 * count, ..Default::default() };
        let mut pauses = 0;
        let page = test.journal.queries_with(&filter, Wanted::new(&filter), || {
            pauses += 1;
            if pauses == 2 {
                for _ in 0..leaving {
                    lock(&test.journal.recent).drop_oldest();
                }
                test.add("later.example", Outcome::Forwarded);
            }
        });
        assert!(pauses >= 2, "the search was over before anything left");
        let received: Vec<_> = page.entries.into_iter().map(|entry| entry.domain).collect();
        let expected: Vec<_> = (0..count).rev().map(name).collect();
        assert_same(&received, &expected, &format!("{leaving} blocks left the memory"));
    }
}

#[test]
fn stats_order_any_number_of_ties_by_name() {
    // The first names are neither the oldest nor the newest.
    let names = (0..5_000).map(|n| format!("{:04}.example", (n * 7 + 2_500) % 5_000));
    let twice = ["zz.example", "zz.example", "yy.example", "yy.example"].map(str::to_owned);
    let (test, _) = log_of("ties", names.chain(twice).map(visit));
    let expected = [
        ("yy.example", 2),
        ("zz.example", 2),
        ("0000.example", 1),
        ("0001.example", 1),
        ("0002.example", 1),
        ("0003.example", 1),
        ("0004.example", 1),
        ("0005.example", 1),
        ("0006.example", 1),
        ("0007.example", 1),
    ];
    assert_eq!(test.journal.stats_at(NOW, 60, || {}).top_domains, counts(&expected));
}

#[test]
fn stats_cover_the_requested_time() {
    let blocked = |age| (age, Sample { outcome: Outcome::Blocked, ..visit("ads.example").1 });
    let minute = 60_000_000;
    let (test, _) = log_of("stats", [blocked(90 * minute), blocked(2), blocked(1), visit("site.example")]);
    for (minutes, buckets, in_range) in [(1, 1, 3), (60, 60, 3), (1440, 60, 4), (99_999, 60, 4)] {
        let stats = test.journal.stats_at(NOW, minutes, || {});
        assert_eq!(stats.buckets.len(), buckets, "buckets for {minutes} minutes");
        assert_eq!(stats.top_blocked, counts(&[("ads.example", in_range - 1)]), "{minutes} minutes");
        assert_eq!(stats.top_clients, counts(&[("10.0.0.1", in_range)]), "{minutes} minutes");
    }
}

/// Adds an entry as if it had come some hours ago.
fn add_old(test: &TestJournal, hours: u64) {
    let id = unix_micros() - hours * 3_600_000_000;
    let sample = Sample { domain: format!("{hours}h.example"), ..Sample::default() };
    lock(&test.journal.recent).push(id, &sample.entry());
    test.journal.disk.write(id, &sample.entry());
    test.journal.flush();
}

#[test]
fn old_entries_are_hidden_at_once_and_deleted_soon() {
    let mut test = TestJournal::new("age", |c| c.limits.log_disk = ByteSize::mib(1));
    let names = |hours: &[u64]| hours.iter().map(|hours| format!("{hours}h.example")).collect::<Vec<_>>();
    // Without the setting, all go to one block and one file.
    add_old(&test, 100);
    add_old(&test, 30);
    test.journal.expire();
    assert_eq!(test.all(QueryFilter::default()), names(&[30, 100]), "without a limit of time");

    test.config.log.keep_days = 2;
    test.journal.configure(&test.config);
    assert_eq!(test.all(QueryFilter::default()), names(&[30]), "right after the change");
    // The old file ends here, and a new one has at most 6 of the 48 hours.
    for hours in [20, 15, 13, 1] {
        add_old(&test, hours);
    }
    test.journal.expire();
    assert_eq!(test.all(QueryFilter::default()), names(&[1, 13, 15, 20, 30]));
    assert_eq!(test.on_disk(), names(&[100, 30, 20, 15, 13, 1]), "a file with a newer entry stays");
    let files = || fs::read_dir(&test.directory).unwrap().count();
    assert_eq!(files(), 4, "files from 100, 20, 13 and 1 hours ago");

    test.config.log.keep_days = 1;
    test.journal.configure(&test.config);
    test.journal.expire();
    assert_eq!(test.on_disk(), names(&[20, 15, 13, 1]));
    let in_memory = {
        let mut blocks = Vec::new();
        lock(&test.journal.recent).read(u64::MAX, &mut blocks);
        blocks.iter().map(|block| block.entries().count()).sum::<usize>()
    };
    assert_eq!(in_memory, 4, "entries in memory");
    lock(&test.journal.recent).check("after expiry");
}

/// The last file has no successor that shows its age, and the log may be off.
#[test]
fn the_last_file_expires_too_and_new_entries_get_another_one() {
    let mut test = TestJournal::new("age-last", |c| c.limits.log_disk = ByteSize::mib(1));
    add_old(&test, 50);
    test.config.limits.log_disk = ByteSize(0);
    test.config.log.keep_days = 2;
    test.journal.configure(&test.config);
    test.journal.expire();
    assert_eq!(test.on_disk(), [""; 0]);
    assert_eq!(fs::read_dir(&test.directory).unwrap().count(), 0, "files");
    assert_eq!(test.journal.disk_used(), 0, "bytes on disk");
    test.config.limits.log_disk = ByteSize::mib(1);
    test.journal.configure(&test.config);
    test.add("new.example", Outcome::Cached);
    test.journal.flush();
    assert_eq!(test.on_disk(), ["new.example"]);
}

/// Whoever cannot read a file does not know that all of it is old.
#[test]
fn a_file_that_cannot_be_read_does_not_expire() {
    let directory = std::env::temp_dir().join(format!("ampulex-journal-unreadable-{}", std::process::id()));
    let path = |id: u64| directory.join(format!("queries-{id:016}.blocks"));
    // Reading a directory fails for every user on every system.
    fs::create_dir_all(path(1)).unwrap();
    fs::write(path(2), "damaged").unwrap();
    fs::write(path(3), "deleted by somebody else").unwrap();
    let disk = DiskLog::open(directory.clone(), 1 << 20, Age::default());
    fs::remove_file(path(3)).unwrap();
    assert_eq!(disk.expired(100), [2, 3], "without an entry, the name of a file tells its age");
    assert_eq!(disk.expired(2), [0; 0]);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn names_left_out_of_the_log_still_count() {
    let mut test = TestJournal::new("exclude", |c| {
        c.log.exclude = ["Bank.example.", "localhost", "192.0.2.1", "2001:DB8:0::1"].map(String::from).into();
        c.filter.rules = vec!["||bank.example^".into(), "||ads.example^".into()];
        c.limits.log_disk = ByteSize::mib(1);
    });
    let policy = ampulex_policy::PolicyEngine::new(&test.config);
    let filter = ampulex_dns::Filter { rules: policy.domain_rules(Arc::default()), policy, enabled: true };
    let mut live = test.journal.subscribe();
    let client = IpAddr::from([10, 0, 0, 7]);
    let query = |journal: &Journal, name: &str, matched: &str| {
        let (parsed, matched): (wire::Name, wire::Name) = (name.parse().unwrap(), matched.parse().unwrap());
        journal.query(&Event {
            client,
            who: filter.policy.identify(client, None),
            name: &parsed,
            qtype: 1,
            outcome: Outcome::Blocked,
            code: 0,
            duration: std::time::Duration::ZERO,
            upstream: None,
            verdict: filter.decide(filter.policy.identify(client, None), matched.as_bytes()),
            matched: &matched,
            filter: &filter,
        });
    };
    let report = |journal: &Journal, name: &str| {
        query(journal, name, name);
        #[cfg(feature = "proxy")]
        journal.proxy(ProxyEntry {
            client,
            device: None,
            mode: LogMode::All,
            host: name.into(),
            kind: ProxyKind::Tls,
            outcome: Outcome::Passed,
            duration_us: 1,
            reason: None,
            url: None,
        });
    };
    let names = ["bank.example", "www.bank.example", "localhost", "mybank.example", "example"];
    for name in names {
        report(&test.journal, name);
    }
    let kinds = if cfg!(feature = "proxy") { 2 } else { 1 };
    let mut expected = [["example"; 2], ["mybank.example"; 2]].map(|names| names[..kinds].to_vec()).concat();
    assert_eq!(test.all(QueryFilter::default()), expected);
    test.journal.flush();
    expected.reverse();
    assert_eq!(test.on_disk(), expected);
    let shown: Vec<_> =
        std::iter::from_fn(|| live.try_recv().ok()).map(|entry| entry.domain.clone()).collect();
    assert_eq!(shown, expected, "in open panels");
    let counters = test.journal.counters();
    assert_eq!((counters.queries, counters.blocked), (5, 5), "all queries count");
    assert_eq!(test.journal.seen()[0].1.queries, 5, "for the device, too");

    test.config.log.exclude.clear();
    test.journal.configure(&test.config);
    report(&test.journal, "bank.example");
    assert_eq!(test.all(QueryFilter::default())[0], "bank.example", "after the name was removed");

    test.config.log.exclude = vec!["bank.example".into()];
    test.journal.configure(&test.config);
    for (alias, rule) in [("x.bank.example", None), ("x.ads.example", Some("||ads.example^"))] {
        query(&test.journal, "shop.example", alias);
        let entry = test.journal.queries(&QueryFilter { limit: 1, ..Default::default() }).entries.remove(0);
        assert_eq!(
            (&*entry.domain, entry.reason.as_ref().map(|r| &*r.rule)),
            ("shop.example", rule),
            "{alias}"
        );
    }
    #[cfg(feature = "proxy")]
    for address in ["192.0.2.1", "2001:db8::1"] {
        test.config.log.exclude = vec![address.into()];
        test.journal.configure(&test.config);
        let settings = lock(&test.journal.settings);
        assert!(!settings.wants(LogMode::All, Outcome::Passed, address), "{address} gets an entry");
        assert!(settings.wants(LogMode::All, Outcome::Passed, "2.0.2.1"));
    }
}

#[test]
fn entries_come_back_as_they_were_reported() {
    let test = TestJournal::new("fields", |c| {
        c.filter.rules = vec!["||ads.example^".into()];
        c.device = vec![ampulex_protocol::config::DeviceConfig {
            id: "phone".into(),
            name: "Ana's phone".into(),
            matches: vec!["10.0.0.7".into()],
            policy: "default".into(),
            level: None,
        }];
    });
    let policy = ampulex_policy::PolicyEngine::new(&test.config);
    let filter = ampulex_dns::Filter { rules: policy.domain_rules(Arc::default()), policy, enabled: true };
    let mut live = test.journal.subscribe();
    let query = |client: &str, labels: &[&str], outcome, upstream| {
        let mut wire: Vec<u8> = Vec::new();
        for label in labels {
            wire.push(label.len() as u8);
            wire.extend(label.as_bytes());
        }
        wire.push(0);
        let (name, _) = wire::Name::read(&wire, 0).unwrap();
        let client = client.parse().unwrap();
        let who = filter.policy.identify(client, None);
        test.journal.query(&Event {
            client,
            who,
            name: &name,
            qtype: 28,
            outcome,
            code: 3,
            duration: std::time::Duration::from_micros(250),
            upstream,
            verdict: filter.decide(who, name.as_bytes()),
            matched: &name,
            filter: &filter,
        });
    };
    query("10.0.0.7", &["cdn", "ads", "example"], Outcome::Blocked, None);
    query("2001:db8::9", &["site", "example"], Outcome::Forwarded, Some("udp://192.0.2.1"));
    let common =
        QueryEntry { kind: "AAAA".into(), code: "NXDOMAIN".into(), duration_us: 250, ..entry(0, "") };
    #[cfg_attr(not(feature = "proxy"), expect(unused_mut, reason = "the proxy adds two entries"))]
    let mut expected = vec![
        QueryEntry {
            client: "10.0.0.7".into(),
            device: Some("Ana's phone".into()),
            domain: "cdn.ads.example".into(),
            outcome: Outcome::Blocked,
            reason: Some(Reason { lists: vec!["custom".into()], rule: "||ads.example^".into() }),
            ..common.clone()
        },
        QueryEntry {
            client: "2001:db8::9".into(),
            domain: "site.example".into(),
            outcome: Outcome::Forwarded,
            upstream: Some("udp://192.0.2.1".into()),
            ..common.clone()
        },
    ];
    #[cfg(feature = "proxy")]
    for (kind, name, reason, url) in [
        (ProxyKind::Tls, "TLS", None, None),
        (
            ProxyKind::Http,
            "HTTP",
            Some(Reason { lists: vec!["proxy.url_rules".into()], rule: "/banner".into() }),
            Some("https://site.example/banner".to_owned()),
        ),
    ] {
        test.journal.proxy(ProxyEntry {
            client: "10.0.0.7".parse().unwrap(),
            device: Some("phone".into()),
            mode: LogMode::All,
            host: "site.example".into(),
            kind,
            outcome: Outcome::Passed,
            duration_us: 250,
            reason: reason.clone(),
            url: url.clone(),
        });
        expected.push(QueryEntry {
            client: "10.0.0.7".into(),
            device: Some("phone".into()),
            domain: "site.example".into(),
            kind: name.into(),
            outcome: Outcome::Passed,
            code: String::new(),
            reason,
            url,
            ..common.clone()
        });
    }
    let mut logged = test.journal.queries(&QueryFilter { limit: 10, ..Default::default() }).entries;
    logged.reverse();
    assert_eq!(logged.len(), expected.len(), "entries in the log");
    for (entry, expected) in logged.into_iter().zip(expected) {
        // Only the journal knows the time.
        let expected = QueryEntry { id: entry.id, time: entry.id / 1000, ..expected };
        assert_eq!(entry, expected);
        assert_eq!(*live.try_recv().unwrap(), expected, "the same entry for open panels");
    }
}

#[test]
fn buckets_ignore_minutes_of_the_day_before() {
    let test = TestJournal::new("buckets", |_| {});
    let day = BUCKETS as u64;
    let mut recent = lock(&test.journal.recent);
    for (minute, queries) in [(NOW - 1, 5), (NOW, 7), (NOW - 2 - day, 100)] {
        recent.minutes[(minute % day) as usize] = Minute { minute, queries, blocked: 2, cached: 1 };
    }
    drop(recent);
    let start = NOW - 3;
    let expected = [
        Bucket { start: start * 60, queries: 0, blocked: 0, cached: 0 },
        Bucket { start: (start + 2) * 60, queries: 12, blocked: 4, cached: 2 },
    ];
    assert_eq!(test.journal.buckets(start, NOW, 2), expected);
}

#[test]
fn anonymized_networks() {
    assert_eq!(network_of("192.168.1.77".parse().unwrap()).to_string(), "192.168.1.0");
    assert_eq!(network_of("2001:db8:1:2::9".parse().unwrap()).to_string(), "2001:db8:1::");
}

#[test]
fn a_search_that_nobody_waits_for_ends() {
    let (test, count) = log_of_many_blocks("abandoned");
    let cancelled = AtomicBool::new(false);
    let filter = QueryFilter { limit: 2 * count, ..Default::default() };
    let mut pauses = 0;
    let wanted = Wanted::new(&filter).unless(&cancelled);
    let page = test.journal.queries_with(&filter, wanted, || {
        pauses += 1;
        cancelled.store(pauses == 2, Ordering::Relaxed);
    });
    assert_eq!(pauses, 2, "times that the log was locked");
    let read = page.entries.len();
    assert!((1..count / 2).contains(&read), "{read} entries read of {count} | expected: the first step");
}

#[test]
fn an_abandoned_search_reads_no_file() {
    let test = TestJournal::new("abandoned-disk", |c| c.limits.log_disk = ByteSize::mib(1));
    test.add("1.example", Outcome::Cached);
    test.journal.flush();
    lock(&test.journal.recent).clear();
    let filter = QueryFilter { limit: 10, ..Default::default() };
    for (is_cancelled, expected) in [(false, 1), (true, 0)] {
        let cancelled = AtomicBool::new(is_cancelled);
        let found = test.journal.queries_unless(&filter, &cancelled).entries.len();
        assert_eq!(found, expected, "entries from disk, cancelled: {is_cancelled}");
    }
}

/// Writes entries at these ages, in microseconds before the end of the minute
/// `NOW`, to the disk log, one file write for each, as a quiet network does.
fn write_before_restart(test: &TestJournal, samples: impl IntoIterator<Item = (u64, Sample)>) {
    for (age, sample) in samples {
        test.journal.disk.write((NOW + 1) * 60_000_000 - age, &sample.entry());
        test.journal.flush();
    }
}

fn restarted(test: &TestJournal) -> Arc<Journal> {
    Journal::new(test.directory.clone(), &test.config)
}

fn domains_in_memory(journal: &Journal) -> Vec<String> {
    let mut domains = Vec::new();
    let filter = QueryFilter { limit: usize::MAX, ..Default::default() };
    let wanted = Wanted::new(&filter);
    journal.visit_blocks(
        || {},
        |block| {
            block.search(&wanted, u64::MAX, &mut domains);
            true
        },
    );
    domains.into_iter().map(|entry| entry.domain).collect()
}

const RESTORED_AT: u64 = NOW * 60_000_000 + 59_999_999;

#[test]
fn a_restart_keeps_the_log_in_memory_and_the_last_day() {
    let test = TestJournal::new("restore", |c| c.limits.log_disk = ByteSize::mib(1));
    let mut dice = Dice(0x7e57);
    let minute = 60_000_000;
    let samples: Vec<_> =
        (0..300).rev().map(|n| (n * 7 * minute + 1, Sample::random(&mut dice, 20))).collect();
    write_before_restart(&test, samples.clone());

    let journal = restarted(&test);
    assert_eq!(domains_in_memory(&journal), [""; 0], "entries before they are restored");
    journal.restore_at(RESTORED_AT);
    let expected: Vec<_> = samples.iter().rev().map(|(_, sample)| sample.domain.clone()).collect();
    assert_same(&domains_in_memory(&journal), &expected, "entries in memory");
    let filter = QueryFilter { limit: 1000, ..Default::default() };
    assert_same(&journal.queries(&filter).entries, &test.journal.queries(&filter).entries, "all fields");
    lock(&journal.recent).check("after a restart");

    let stats = journal.stats_at(NOW, 1440, || {});
    let counted = |f: fn(&Bucket) -> u32| stats.buckets.iter().map(f).sum::<u32>() as usize;
    // The oldest entries are before the first bucket.
    let since = ((NOW / 24 + 1) - 60) * 24 * minute;
    let day = samples
        .iter()
        .filter(|(age, sample)| (NOW + 1) * minute - age >= since && matches!(sample.kind, Kind::Dns(_)));
    let day: Vec<_> = day.map(|(_, sample)| sample.outcome).collect();
    let blocked = day.iter().filter(|outcome| **outcome == Outcome::Blocked).count();
    assert!(blocked > 0, "a test without blocked queries tells little");
    assert_eq!((counted(|b| b.queries), counted(|b| b.blocked)), (day.len(), blocked), "the last day");
}

#[test]
fn a_small_log_in_memory_gets_the_newest_entries_and_the_whole_day() {
    let mut test = TestJournal::new("restore-small", |c| c.limits.log_disk = ByteSize::mib(8));
    let name = |n: u64| format!("{n:05}.{}.example", "x".repeat(40));
    for n in 0..4_000 {
        let id = NOW * 60_000_000 + n;
        test.journal.disk.write(id, &Sample { domain: name(n), ..Default::default() }.entry());
        if n % 7 == 0 {
            test.journal.flush();
        }
    }
    test.journal.flush();
    test.config.limits.log_memory = ByteSize::kib(64);
    let journal = restarted(&test);
    journal.restore_at(RESTORED_AT);
    lock(&journal.recent).check("after a restart");
    let found = domains_in_memory(&journal);
    assert!((500..4_000).contains(&found.len()), "{} entries in memory", found.len());
    let expected: Vec<_> = (0..4_000).rev().take(found.len()).map(name).collect();
    assert_same(&found, &expected, "the newest entries, without a gap");
    let stats = journal.stats_at(NOW, 60, || {});
    assert_eq!(stats.buckets.iter().map(|b| b.queries).sum::<u32>(), 4_000, "queries of the last hour");
}

#[test]
fn entries_from_before_a_restart_go_behind_new_ones() {
    let test = TestJournal::new("restore-live", |c| c.limits.log_disk = ByteSize::mib(1));
    write_before_restart(&test, [visit("old.example")]);
    let journal = restarted(&test);
    journal.store(visit("new.example").1.entry());
    journal.restore_at(RESTORED_AT);
    assert_eq!(domains_in_memory(&journal), ["new.example", "old.example"]);
    lock(&journal.recent).check("after a restart");
}

#[test]
fn what_left_the_log_does_not_come_back_with_a_restart() {
    let test = TestJournal::new("restore-cleared", |c| c.limits.log_disk = ByteSize::mib(1));
    write_before_restart(&test, [visit("old.example")]);
    let journal = restarted(&test);
    // As if the user cleared the log while the files were read.
    lock(&journal.recent).clear();
    journal.restore_at(RESTORED_AT);
    assert_eq!(domains_in_memory(&journal), [""; 0]);
}

#[test]
fn a_clock_behind_at_the_start_loses_no_counts() {
    let test = TestJournal::new("restore-early", |c| c.limits.log_disk = ByteSize::mib(1));
    write_before_restart(&test, [visit("old.example")]);
    let journal = restarted(&test);
    journal.restore_at(RESTORED_AT - 3 * 3600 * 1_000_000);
    // The clock is right again.
    let queries: u32 = journal.stats_at(NOW, 60, || {}).buckets.iter().map(|b| b.queries).sum();
    assert_eq!(queries, 1, "queries of the last hour: {queries} | expected: 1");
}

#[test]
fn clearing_forgets_the_ids_of_a_clock_that_was_ahead() {
    let test = TestJournal::new("clear-ahead", |_| {});
    let ahead = unix_micros() + 3_600_000_000;
    lock(&test.journal.recent).last_id = ahead;
    test.journal.clear().unwrap();
    test.journal.store(visit("new.example").1.entry());
    let id = lock(&test.journal.recent).last_id;
    assert!(id <= unix_micros(), "id of an entry after clearing: {id} | expected: the time, not {ahead}");
}

/// Older entries are not all the log has then, so no count would be right.
#[test]
fn a_log_of_blocked_queries_restores_no_counts() {
    let test = TestJournal::new("restore-blocked", |c| {
        c.limits.log_disk = ByteSize::mib(1);
        c.log.queries = LogMode::Blocked;
    });
    let sample = Sample { outcome: Outcome::Blocked, ..visit("ads.example").1 };
    write_before_restart(&test, [(1, sample)]);
    let journal = restarted(&test);
    journal.restore_at(RESTORED_AT);
    assert_eq!(domains_in_memory(&journal), ["ads.example"]);
    assert!(journal.stats_at(NOW, 60, || {}).buckets.iter().all(|bucket| bucket.queries == 0));
}

/// The network logs everything, one policy only what was blocked, one nothing.
fn policies_that_log_less(config: &mut Config) {
    use ampulex_protocol::config::{DeviceConfig, PolicyConfig};
    for (name, mode, addresses) in [
        ("kids", LogMode::Blocked, ["10.0.0.7", "fd00::7"]),
        ("guests", LogMode::Off, ["10.0.0.8", "fd00::8"]),
    ] {
        config.policy.push(PolicyConfig { name: name.into(), log_queries: Some(mode), ..Default::default() });
        config.device.push(DeviceConfig {
            id: name.into(),
            matches: addresses.map(String::from).into(),
            policy: name.into(),
            ..Default::default()
        });
    }
}

#[test]
fn a_policy_decides_what_the_log_gets_of_its_devices() {
    let test = TestJournal::new("policy-log", |c| {
        policies_that_log_less(c);
        c.log.exclude = vec!["bank.example".into()];
    });
    let policy = ampulex_policy::PolicyEngine::new(&test.config);
    let filter = ampulex_dns::Filter { rules: policy.domain_rules(Arc::default()), policy, enabled: true };
    let names = ["blocked.example", "other.example", "bank.example"];
    for (last, expected) in
        [(9, &["other.example", "blocked.example"][..]), (8, &[]), (7, &["blocked.example"])]
    {
        for client in [format!("10.0.0.{last}"), format!("fd00::{last}")] {
            let client: IpAddr = client.parse().unwrap();
            test.journal.clear().unwrap();
            for name in names {
                let outcome = if name == "other.example" { Outcome::Forwarded } else { Outcome::Blocked };
                let name: wire::Name = name.parse().unwrap();
                test.journal.query(&Event {
                    client,
                    who: filter.policy.identify(client, None),
                    name: &name,
                    qtype: 1,
                    outcome,
                    code: 0,
                    duration: std::time::Duration::ZERO,
                    upstream: None,
                    verdict: ampulex_policy::Verdict::Default,
                    matched: &name,
                    filter: &filter,
                });
            }
            assert_eq!(test.all(QueryFilter::default()), expected, "entries of {client}");
        }
    }
    let counters = test.journal.counters();
    assert_eq!((counters.queries, counters.blocked), (18, 12), "all queries count");
}

#[test]
fn each_answer_is_counted_once_with_its_time() {
    let test = TestJournal::new("totals", |_| {});
    let policy = ampulex_policy::PolicyEngine::new(&test.config);
    let filter = ampulex_dns::Filter { rules: policy.domain_rules(Arc::default()), policy, enabled: true };
    let name: wire::Name = "example.com".parse().unwrap();
    let answer = |outcome, micros| {
        let client = IpAddr::from([10, 0, 0, 7]);
        test.journal.query(&Event {
            client,
            who: filter.policy.identify(client, None),
            name: &name,
            qtype: 1,
            outcome,
            code: 0,
            duration: Duration::from_micros(micros),
            upstream: None,
            verdict: ampulex_policy::Verdict::Default,
            matched: &name,
            filter: &filter,
        });
    };
    // A step includes its longest time.
    for micros in [0, 100, 101, 2_500_000, 2_500_001] {
        answer(Outcome::Forwarded, micros);
    }
    for outcome in [Outcome::Blocked, Outcome::Cached, Outcome::Stale, Outcome::Local, Outcome::Failed] {
        answer(outcome, 7);
    }
    answer(Outcome::Refused, 7);
    test.journal.refused();

    let totals = test.journal.dns_totals();
    let mut steps = [0; DURATION_STEPS.len() + 1];
    (steps[0], steps[1], steps[11], steps[12]) = (2, 1, 1, 1);
    assert_eq!(totals.forwarded, Durations { steps, sum_us: 5_000_202 });
    let counts = [totals.blocked, totals.cached, totals.local, totals.failed].map(|d| d.count());
    assert_eq!((counts, totals.refused), ([1, 2, 1, 1], 2), "blocked, cached, local, failed and refused");
    let expected = Counters {
        queries: 11,
        blocked: 1,
        cached: 2,
        forwarded: 5,
        failed: 1,
        refused: 2,
        upstream_us: 1_000_040,
    };
    assert_eq!(test.journal.counters(), expected, "in the status");
}

#[test]
fn counts_come_back_only_if_every_device_is_in_the_log() {
    let mut config = Config::default();
    assert!(logs_everything(&config));
    policies_that_log_less(&mut config);
    assert!(!logs_everything(&config), "two policies log less");
    config.device.clear();
    assert!(logs_everything(&config), "no device uses those policies");
    let window = ampulex_protocol::config::ScheduleConfig {
        days: vec![ampulex_protocol::config::Weekday::Mon],
        from: "21:00".into(),
        to: "07:00".into(),
        policy: "guests".into(),
    };
    config.policy.push(ampulex_protocol::config::PolicyConfig {
        name: "work".into(),
        schedule: vec![window],
        ..Default::default()
    });
    assert!(logs_everything(&config), "no device uses the policy with the schedule");
    config.device.push(ampulex_protocol::config::DeviceConfig {
        id: "laptop".into(),
        policy: "work".into(),
        ..Default::default()
    });
    assert!(!logs_everything(&config), "on Mondays, a device logs nothing");
    config.device.clear();
    config.log.queries = LogMode::Off;
    assert!(!logs_everything(&config), "the network logs nothing");
    config.policy[0].name = DEFAULT_POLICY.into();
    config.policy[0].log_queries = Some(LogMode::All);
    assert!(logs_everything(&config), "every device uses the default policy, which logs all");
}
