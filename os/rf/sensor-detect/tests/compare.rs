// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Three sensors of one site, each through the node's table, its own path and its own
//! reception watch, and a `Compare` over the three.
//!
//! The records are written here, by hand, from a stand-in link: a 1 ms packet every
//! 4 ms on one of twelve channels, sent by a sensor that hears it as lists of sixteen
//! bursts. There is no receiver, no unit and no link; the clocks' errors and bounds are
//! made up. So this shows what the comparison says of a stated scene, and nothing about
//! a site.

use sensor_detect::compare::{Compare, Compared, Config as CompareConfig, Other};
use sensor_detect::reception::{Config as Times, Range, Watch};
use sensor_detect::{Config, Event, Path};
use sensor_ingest::{encode, Body, BurstList, Detail, Header, Heartbeat, Ingest, Limits, ListedBurst, Observation, Record, TimeSource, UnitTime, Verdict, MAX_RECORD};

const KEYS: [u32; 3] = [0x005E_0A01, 0x005E_0A02, 0x005E_0A03];
const MS: u64 = 1_000;
const SECOND: u64 = 1_000_000;
const EPOCH: u64 = 1_800_000_000_000_000;
/// The band every sensor receives unless a test says otherwise, Hz.
const SUB_GHZ: (u64, u64) = (863_000_000, 876_000_000);
const ISM_2G4: (u64, u64) = (2_400_000_000, 2_483_500_000);
const BAND: Range = Range { centre_khz: 869_500, width_khz: 13_000, gain: 1, unit: sensor_detect::Unit::CentiDbfs, low_cdb: -10_900, high_cdb: -9_900 };
const TIMES: Times = Times { hold_us: 300 * MS, clear_us: 300 * MS, max_gap_us: 150 * MS, min_covered_pm: 500 };
const COMPARE: CompareConfig = CompareConfig { interval_tolerance_us: 100, settle_us: SECOND, drift_ppm: 100 };

/// One sensor unit's records, written by hand.
#[derive(Clone, Copy)]
struct Sender {
    slot: usize,
    boot: u32,
    seq: u64,
    /// The scene's time when this boot's clock read zero.
    started: u64,
    /// How far its estimate of common time is off, and the bound it states.
    off_us: i64,
    bound_us: u32,
    synced: bool,
}

impl Sender {
    fn new(slot: usize, started: u64) -> Self {
        Sender { slot, boot: 1, seq: 0, started, off_us: 0, bound_us: 2_000, synced: true }
    }

    /// A record whose time is the scene's `at_us`.
    fn record(&mut self, at_us: u64, body: Body<'_>) -> Vec<u8> {
        let mono_us = at_us - self.started;
        let time = if self.synced {
            UnitTime { mono_us, wall_us: Some((EPOCH + at_us).saturating_add_signed(self.off_us)), uncertainty_us: Some(self.bound_us), source: TimeSource::Sntp }
        } else {
            UnitTime { mono_us, wall_us: None, uncertainty_us: None, source: TimeSource::None }
        };
        let header = Header { minor: 0, key_ref: KEYS[self.slot], boot: self.boot, seq: self.seq, time };
        self.seq += 1;
        let mut buf = [0u8; MAX_RECORD];
        let n = encode(&Record { header, body }, &mut buf).expect("the record fits the layout");
        buf[..n].to_vec()
    }

    fn heartbeat(&mut self, at_us: u64, dropped: u32, buffered: u16) -> Vec<u8> {
        self.record(at_us, Body::Heartbeat(Heartbeat { dropped, buffered }))
    }

    /// Bursts of 1 ms, `(scene time, kHz)`, in the order they began.
    fn list(&mut self, bursts: &[(u64, u32)]) -> Vec<u8> {
        let wide: Vec<(u64, u32, u16)> = bursts.iter().map(|&(t, khz)| (t, khz, 200)).collect();
        self.list_wide(&wide)
    }

    /// The same with each burst's width, kHz.
    fn list_wide(&mut self, bursts: &[(u64, u32, u16)]) -> Vec<u8> {
        let t0 = bursts[0].0;
        let listed: Vec<ListedBurst> =
            bursts.iter().map(|&(t, khz, width_khz)| ListedBurst { offset_us: (t - t0) as u32, duration_us: 1_000, centre_khz: khz, width_khz, value_cdb: -6_200 }).collect();
        let (low, high) = (bursts.iter().map(|b| b.1).min().unwrap() - 100, bursts.iter().map(|b| b.1).max().unwrap() + 100);
        let mut packed = [0u8; 28 * 16];
        self.record(
            t0,
            Body::Observation(Observation {
                gain: 1,
                uncertainty_cdb: 150,
                centre_khz: low + (high - low) / 2,
                width_khz: high - low,
                window_us: (bursts.last().unwrap().0 - t0) as u32 + 1_000,
                value_cdb: -6_200,
                unit: sensor_ingest::Unit::CentiDbm,
                detail: Detail::Bursts(BurstList::pack(&listed, &mut packed).unwrap()),
            }),
        )
    }

    /// One burst of 1 ms in a record of its own.
    fn burst_wide(&mut self, at_us: u64, khz: u32, width_khz: u32) -> Vec<u8> {
        self.record(
            at_us,
            Body::Observation(Observation {
                gain: 1,
                uncertainty_cdb: 150,
                centre_khz: khz,
                width_khz,
                window_us: 1_000,
                value_cdb: -6_200,
                unit: sensor_ingest::Unit::CentiDbm,
                detail: Detail::Burst { offset_us: 0, duration_us: 1_000 },
            }),
        )
    }

    /// The floor of the whole band over the 100 ms from `at_us`.
    fn floor(&mut self, at_us: u64, floor_cdb: i16) -> Vec<u8> {
        self.record(
            at_us,
            Body::Observation(Observation {
                gain: BAND.gain,
                uncertainty_cdb: 150,
                centre_khz: BAND.centre_khz,
                width_khz: BAND.width_khz,
                window_us: 100_000,
                value_cdb: floor_cdb,
                unit: sensor_ingest::Unit::CentiDbfs,
                detail: Detail::Floor { covered_pm: 1_000 },
            }),
        )
    }
}

/// What a sensor does at one moment of the scene.
#[derive(Clone, Copy, PartialEq)]
enum Hears {
    /// The link's packets, every this many microseconds.
    Link(u64),
    Nothing,
    /// The unit is off: no record of any kind.
    Off,
}

struct Scene<'a> {
    seconds: u64,
    bands: [(u64, u64); 3],
    senders: [Sender; 3],
    hears: &'a dyn Fn(usize, u64) -> Hears,
    /// A record written at this moment by this sensor does not arrive.
    lost: &'a dyn Fn(usize, u64) -> bool,
    /// The floor this sensor reads at this moment, if it reports one; quiet is -104 dBFS.
    floor: &'a dyn Fn(usize, u64) -> Option<i16>,
    /// What this sensor's heartbeat at this moment says: (dropped so far, held back).
    heartbeat: &'a dyn Fn(usize, u64) -> (u32, u16),
    /// The unit restarts at this moment.
    restart: &'a dyn Fn(usize, u64) -> bool,
}

fn scene<'a>() -> Scene<'a> {
    Scene {
        seconds: 6,
        bands: [SUB_GHZ; 3],
        // the three units were switched on at different moments, before the scene's
        // zero, so their windows do not line up
        senders: [Sender::new(0, 0), Sender::new(1, 137 * MS), Sender::new(2, 611 * MS)],
        hears: &|_, _| Hears::Nothing,
        lost: &|_, _| false,
        floor: &|_, _| None,
        heartbeat: &|_, _| (0, 0),
        restart: &|_, _| false,
    }
}

struct Seen<const W: usize> {
    /// Every firing, with the sensor it is from, in the order the node had them.
    fired: Vec<(usize, sensor_detect::Fired)>,
    compared: Vec<Compared<3>>,
    /// The moment of the caller's clock each was reported at.
    reported_at: Vec<u64>,
    stats: sensor_detect::compare::Stats,
}

fn run<const W: usize>(s: Scene<'_>) -> Seen<W> {
    let limits = Limits { max_record: 320, rate_per_s: 200, burst: 100, heartbeat_limit_us: 3 * SECOND, max_time_uncertainty_us: 1_000_000 };
    let mut node = Ingest::<3>::new(limits).unwrap();
    let mut paths: Vec<Path<256>> = Vec::new();
    let mut watches: Vec<Watch<2>> = Vec::new();
    for (slot, key) in KEYS.iter().enumerate() {
        assert!(node.enroll(slot, *key, None, 0));
        paths.push(Path::new(Config::new(*key, 64, 100)).unwrap());
        watches.push(Watch::new(TIMES, &[BAND]).unwrap());
    }
    let mut compare = Compare::<3, W>::new(COMPARE, s.bands).unwrap();
    let mut senders = s.senders;
    let mut seen = Seen { fired: Vec::new(), compared: Vec::new(), reported_at: Vec::new(), stats: Default::default() };
    let mut waiting: [Vec<(u64, u32)>; 3] = [Vec::new(), Vec::new(), Vec::new()];

    // the scene's zero is one second after the units' clocks were set
    let zero = SECOND;
    for step in 0..s.seconds * SECOND / MS {
        let now = zero + step * MS;
        let t = step * MS;
        let mut out: Vec<(usize, Vec<u8>)> = Vec::new();
        for slot in 0..3 {
            if (s.restart)(slot, t) {
                senders[slot] = Sender { boot: senders[slot].boot + 1, seq: 0, started: now, ..senders[slot] };
                waiting[slot].clear();
            }
            let hears = (s.hears)(slot, t);
            if hears == Hears::Off {
                continue;
            }
            if let Hears::Link(every) = hears {
                if t.is_multiple_of(every) {
                    // every sensor that hears the packet hears it on the same channel
                    let khz = 868_250 + (t / every * 7 % 12) as u32 * 500;
                    waiting[slot].push((now, khz));
                }
            }
            let flush = waiting[slot].len() == 16 || (hears == Hears::Nothing && !waiting[slot].is_empty());
            if flush {
                out.push((slot, senders[slot].list(&waiting[slot])));
                waiting[slot].clear();
            }
            if t.is_multiple_of(100 * MS) {
                if let Some(floor_cdb) = (s.floor)(slot, t) {
                    out.push((slot, senders[slot].floor(now, floor_cdb)));
                }
            }
            if t.is_multiple_of(250 * MS) {
                let (dropped, buffered) = (s.heartbeat)(slot, t);
                out.push((slot, senders[slot].heartbeat(now, dropped, buffered)));
            }
        }
        for (slot, bytes) in out {
            if (s.lost)(slot, t) {
                continue;
            }
            let Verdict::Accepted(a) = node.on_record(slot, &bytes, now) else { panic!("a record written here was refused") };
            compare.on_record(slot, &a);
            let mut events = Vec::new();
            paths[slot].on_accepted(&a, |e| events.push(e));
            for e in events {
                if let Event::Detection(f) = e {
                    seen.fired.push((slot, f));
                }
                if let Event::Floor(f) = e {
                    watches[slot].on_floor(&f, |c| compare.on_reception(slot, &c));
                }
                compare.on_event(slot, &e, |c| {
                    seen.compared.push(c);
                    seen.reported_at.push(now);
                });
            }
        }
        compare.tick(EPOCH + now, |c| {
            seen.compared.push(c);
            seen.reported_at.push(now);
        });
    }
    let end = zero + s.seconds * SECOND;
    for (slot, path) in paths.iter_mut().enumerate() {
        let mut events = Vec::new();
        path.finish(|e| events.push(e));
        for e in events {
            if let Event::Detection(f) = e {
                seen.fired.push((slot, f));
            }
            compare.on_event(slot, &e, |c| {
                seen.compared.push(c);
                seen.reported_at.push(end);
            });
        }
    }
    compare.finish(|c| {
        seen.compared.push(c);
        seen.reported_at.push(end);
    });
    seen.stats = compare.stats();
    seen
}

/// One letter for what another sensor has.
fn letter(o: &Other) -> char {
    match o {
        Other::Itself => '.',
        Other::Heard(m) if m.surely => 'H',
        Other::Heard(_) => 'h',
        Other::NothingMatching => 'n',
        Other::ReceptionDegraded => 'D',
        Other::RecordsMissing => 'M',
        Other::NotReceiving => 'R',
        Other::NotCovered => 'C',
        Other::NoCommonTime => 'T',
        Other::NotKept => 'K',
    }
}

/// Every firing of `sensor`, in order, as the three letters of what each sensor has.
fn rows<const W: usize>(seen: &Seen<W>, sensor: usize) -> Vec<String> {
    seen.compared.iter().filter(|c| c.sensor == sensor).map(|c| c.others.iter().map(letter).collect()).collect()
}

/// The link is on air from 1 s to 4 s of the scene, and sensors 0 and 1 hear it.
fn two_hear(slot: usize, t: u64) -> Hears {
    if slot < 2 && (SECOND..4 * SECOND).contains(&t) {
        Hears::Link(4_000)
    } else {
        Hears::Nothing
    }
}

#[test]
fn two_sensors_hear_a_link_and_a_third_listens_and_does_not() {
    let seen: Seen<16> = run(Scene { hears: &two_hear, ..scene() });
    // Eight windows of sensor 0 and nine of sensor 1, whose grid lies 137 ms off: each
    // fired, the other fired the same rule with the same packet interval in a window
    // that surely shared time, and sensor 2 was there for all of it and had nothing.
    assert_eq!(rows(&seen, 0), [".Hn"; 8]);
    assert_eq!(rows(&seen, 1), ["H.n"; 9]);
    assert!(rows(&seen, 2).is_empty());
    for c in &seen.compared {
        assert_eq!((c.heard_by(), c.listened_and_did_not()), (2, 1));
        assert_eq!((c.rule.name, c.interval_us, c.low_hz, c.high_hz), ("unknown-frequency-hopper", 4_000, 868_250_000, 873_750_000));
        assert!(!c.gaps.any());
    }
    // (the bound: the record's own, one frame, and 2 µs for the drift between the
    // window's start and the record that timed it)
    // sensor 0's second window began 1.4 s into the scene; what sensor 1 had for it is
    // the window of its own grid that began 137 ms earlier
    let c = seen.compared.iter().find(|c| c.sensor == 0 && c.window.seq == 1).unwrap();
    assert_eq!((c.window.start_us, c.stamp.wall_us, c.stamp.uncertainty_us), (2_400_000, Some(EPOCH + 2_400_000), 2_000 + 64 + 2));
    let Other::Heard(m) = c.others[1] else { panic!() };
    assert_eq!((m.boot, m.window.start_us, m.interval_us, m.surely, m.gaps.any()), (1, 2_400_000, 4_000, true, false));
    assert_eq!(m.window.start_us + 137 * MS, c.window.start_us + 137 * MS, "both at 2.4 s of their own clocks, which were started 137 ms apart");

    // Nothing is said of a firing before the other sensors' records have had the settle
    // time to arrive: a second after the latest moment its window can have ended.
    for (c, at) in seen.compared.iter().zip(&seen.reported_at) {
        let started = [0, 137 * MS, 611 * MS][c.sensor];
        let ended = started + c.window.start_us + c.window.length_us as u64;
        assert!((ended + SECOND..ended + SECOND + 10 * MS).contains(at), "window ended {ended}, reported {at}");
    }
    assert_eq!(seen.stats, sensor_detect::compare::Stats { windows: 17, firings: 17, compared: 17, ..Default::default() });
}

#[test]
fn a_clock_that_is_not_set_cannot_be_compared_and_a_wide_bound_makes_a_match_less_sure() {
    // sensor 1's clock was never set: nothing of it can be laid beside anything
    let mut s = Scene { hears: &two_hear, ..scene() };
    s.senders[1].synced = false;
    let seen: Seen<16> = run(s);
    assert_eq!((rows(&seen, 0).concat(), rows(&seen, 1).concat()), (".Tn".repeat(8), "T.T".repeat(9)));

    let with = |off_us: i64, bound_us: u32| {
        let mut s = Scene { hears: &two_hear, ..scene() };
        (s.senders[1].off_us, s.senders[1].bound_us) = (off_us, bound_us);
        let seen: Seen<16> = run(s);
        (rows(&seen, 0).concat(), rows(&seen, 1).concat())
    };
    // 150 ms off and saying "within 200 ms": every firing is still matched, and at the
    // ends of the link a match is only one that may have shared time
    assert_eq!(with(150_000, 200_000), (".Hn".repeat(8), "H.n".repeat(8) + "h.n"));
    assert_eq!(with(-150_000, 200_000), (".Hn".repeat(8), "h.n".to_string() + &"H.n".repeat(8)));
    // 390 ms off and saying "within 400 ms": a window is 400 ms long, so no two windows
    // surely shared time any more
    assert_eq!(with(390_000, 400_000), (".hn".repeat(8), "h.n".repeat(9)));
}

#[test]
fn a_clock_further_off_than_it_says_gives_a_wrong_answer() {
    // The limit this rests on. Sensor 1 is 2 s off and says "within 2 ms". Its firings
    // are laid 2 s late: sensor 0's first windows find it not there yet or with nothing,
    // and its last windows are matched, surely, with firings that were made 2 s earlier.
    let mut s = Scene { hears: &two_hear, ..scene() };
    (s.senders[1].off_us, s.senders[1].bound_us) = (2_000_000, 2_000);
    let seen: Seen<16> = run(s);
    assert_eq!(rows(&seen, 0), [".Rn", ".Rn", ".Mn", ".nn", ".Hn", ".Hn", ".Hn", ".Hn"]);
    // nothing here can tell: the bound is the unit's own statement
}

#[test]
fn every_reason_a_sensors_silence_says_nothing_is_told_apart() {
    // What sensor 2 has for each of sensor 0's eight windows, 1.0 s to 4.2 s of the scene.
    let third = |s: Scene<'_>| -> String {
        let seen: Seen<16> = run(s);
        assert_eq!(seen.stats.compared_early, 0);
        seen.compared.iter().filter(|c| c.sensor == 0).map(|c| letter(&c.others[2])).collect()
    };
    // it does not receive the band
    assert_eq!(third(Scene { hears: &two_hear, bands: [SUB_GHZ, SUB_GHZ, ISM_2G4], ..scene() }), "CCCCCCCC");
    // nothing ever came from it
    assert_eq!(third(Scene { hears: &|slot, t| if slot == 2 { Hears::Off } else { two_hear(slot, t) }, ..scene() }), "RRRRRRRR");
    // it was off from 1.5 s and started again at 3.0 s: the windows at the edges of that
    // stretch have records on one side only, and it is taken as there again only from a
    // window that began after its new boot's first record for sure
    assert_eq!(
        third(Scene {
            hears: &|slot, t| if slot == 2 && (1_500 * MS..3_000 * MS).contains(&t) { Hears::Off } else { two_hear(slot, t) },
            restart: &|slot, t| slot == 2 && t == 3_000 * MS,
            ..scene()
        }),
        "MRRRMMnn"
    );
    // its noise floor was 14 dB up from 0.5 s to 2.5 s
    assert_eq!(
        third(Scene { hears: &two_hear, floor: &|slot, t| (slot == 2).then_some(if (500 * MS..2_500 * MS).contains(&t) { -9_000 } else { -10_400 }), ..scene() }),
        "DDDDnnnn"
    );
    // one heartbeat of its was lost, the one written at 2.0 s: what else it sent between
    // 1.75 s and 2.25 s nobody knows
    assert_eq!(third(Scene { hears: &two_hear, lost: &|slot, t| slot == 2 && t == 2_000 * MS, ..scene() }), "nMMMnnnn");
    // from 2.5 s its heartbeat says it has dropped seven observations
    assert_eq!(third(Scene { hears: &two_hear, heartbeat: &|slot, t| if slot == 2 && t >= 2_500 * MS { (7, 0) } else { (0, 0) }, ..scene() }), "nMMMnnnn");
    // From 1 s to 3 s its heartbeats say it holds five observations back. What it has
    // for a stretch is whole once it says, after the stretch, that it holds nothing.
    assert_eq!(third(Scene { hears: &two_hear, heartbeat: &|slot, t| if slot == 2 && (SECOND..3 * SECOND).contains(&t) { (0, 5) } else { (0, 0) }, ..scene() }), "MMnnnnnn");
}

#[test]
fn another_link_at_the_same_time_is_not_a_match() {
    // sensor 1 hears a link with a packet every 5 ms where sensor 0 hears one every 4 ms
    let seen: Seen<16> = run(Scene {
        hears: &|slot, t| match (slot, two_hear(slot, t)) {
            (1, Hears::Link(_)) => Hears::Link(5_000),
            (_, heard) => heard,
        },
        ..scene()
    });
    assert_eq!(rows(&seen, 0), [".nn"; 8]);
    assert!(rows(&seen, 1).iter().all(|r| r == "n.n"));
    assert!(seen.compared.iter().filter(|c| c.sensor == 1).all(|c| c.interval_us == 5_000));
    // "nothing matching" is not "nothing": sensor 1 was hearing something else
}

#[test]
fn what_is_no_longer_held_is_said_to_be_so() {
    // With two windows kept for each sensor a firing has to be compared when its window
    // makes room, before the settle time; the other sensor's window is still held then.
    let seen: Seen<2> = run(Scene { hears: &two_hear, ..scene() });
    assert_eq!((rows(&seen, 0).concat(), rows(&seen, 1).concat()), (".Hn".repeat(8), "H.n".repeat(9)));
    assert_eq!((seen.stats.compared, seen.stats.compared_early), (17, 11));

    // With one window kept, and the two sensors hearing different links, what the other
    // sensor said of a stretch is gone by the time it is asked for. That is said, and
    // not taken for "it listened and had nothing matching", which is what sixteen
    // windows kept give for the same scene.
    let other_link = |slot: usize, t: u64| match (slot, two_hear(slot, t)) {
        (1, Hears::Link(_)) => Hears::Link(5_000),
        (_, heard) => heard,
    };
    let seen: Seen<1> = run(Scene { hears: &other_link, ..scene() });
    assert_eq!(rows(&seen, 0), [".Kn"; 8]);
    // (sensor 1's first window is asked for before sensor 0 has let anything go, and its
    // last after the link, beside a window of sensor 0 that is still held)
    assert_eq!(rows(&seen, 1).join(" "), "n.n K.n K.n K.n K.n K.n K.n K.n n.n");
    let kept: Seen<16> = run(Scene { hears: &other_link, ..scene() });
    assert_eq!((rows(&kept, 0), rows(&kept, 1)), (vec![".nn".to_string(); 8], vec!["n.n".to_string(); 9]));
}

#[test]
fn a_setup_that_cannot_work_is_refused_and_a_sensor_not_of_the_site_is_counted() {
    assert!(Compare::<3, 16>::new(COMPARE, [SUB_GHZ; 3]).is_some());
    assert!(Compare::<1, 16>::new(COMPARE, [SUB_GHZ; 1]).is_none(), "one sensor has nothing to be compared with");
    assert!(Compare::<2, 0>::new(COMPARE, [SUB_GHZ; 2]).is_none(), "no window kept");
    assert!(Compare::<2, 4>::new(COMPARE, [SUB_GHZ, (2, 1)]).is_none(), "a band with its ends the wrong way round");
    assert!(Compare::<2, 4>::new(CompareConfig { drift_ppm: 1_000_000, ..COMPARE }, [SUB_GHZ; 2]).is_none());
    assert!(Compare::<2, 4>::new(COMPARE, [SUB_GHZ, (5, 5)]).is_some());

    let mut compare = Compare::<2, 4>::new(COMPARE, [SUB_GHZ; 2]).unwrap();
    let mut sender = Sender::new(0, 0);
    let bytes = sender.heartbeat(SECOND, 0, 0);
    let mut node = Ingest::<1>::new(Limits { max_record: 320, rate_per_s: 10, burst: 10, heartbeat_limit_us: SECOND, max_time_uncertainty_us: 50_000 }).unwrap();
    assert!(node.enroll(0, KEYS[0], None, 0));
    let Verdict::Accepted(a) = node.on_record(0, &bytes, SECOND) else { panic!() };
    compare.on_record(2, &a);
    compare.on_event(2, &Event::Dropped(sensor_detect::Dropped { boot: 1, from_us: 0, until_us: 1, observations: 1, stamp: unset() }), |_| panic!());
    assert_eq!(compare.stats().other_sensor, 2);
    // a report of dropped observations from a unit whose clock was not set cannot be placed
    compare.on_event(1, &Event::Dropped(sensor_detect::Dropped { boot: 1, from_us: 0, until_us: 1, observations: 1, stamp: unset() }), |_| panic!());
    assert_eq!(compare.stats().unplaced, 1);
    // a record whose number is below one already seen is not used
    compare.on_record(0, &a);
    compare.on_record(0, &a);
    assert_eq!(compare.stats().late_records, 1);
}

fn unset() -> sensor_detect::Stamp {
    sensor_detect::Stamp { mono_us: 1, wall_us: None, uncertainty_us: sensor_detect::UNBOUNDED, source: sensor_detect::Source::None }
}

/// The firings of a scene handed to the stage after this one, each placed in common time
/// with its sensor's bound. A firing of a unit whose clock is not set cannot be placed
/// and is left out; the count of those is returned.
fn hypotheses<const W: usize>(seen: &Seen<W>, as_one_receiver: bool) -> (Vec<rf_correlate::Hypothesis>, usize) {
    use rf_correlate::{Correlator, Placed};
    let mut correlator = Correlator::<8>::new(rf_correlate::Config::default()).unwrap();
    let (mut out, mut unplaced) = (Vec::new(), 0);
    for (slot, f) in &seen.fired {
        let Some(wall) = f.stamp.wall_us.filter(|_| f.stamp.uncertainty_us != sensor_detect::UNBOUNDED) else {
            unplaced += 1;
            continue;
        };
        // The stamp is the time of the group's first burst. The window began that much
        // earlier on the unit's clock; over less than one window of 400 ms an oscillator
        // 100 ppm off mismeasures at most 40 µs.
        let into_window = f.stamp.mono_us - f.detection.window.start_us;
        let placed = Placed { receiver: if as_one_receiver { 0 } else { *slot as u8 }, at_us: wall - into_window, bound_us: f.stamp.uncertainty_us + 40 };
        correlator.detection_placed(&f.detection, placed, |h| out.push(h));
    }
    (out, unplaced)
}

#[test]
fn the_stage_after_this_one_follows_each_sensors_firings_apart_and_says_who_else_heard() {
    use rf_correlate::Candidate;
    let seen: Seen<16> = run(Scene { hears: &two_hear, ..scene() });
    assert_eq!(seen.fired.len(), 17);
    let (got, unplaced) = hypotheses(&seen, false);
    // One hypothesis for each sensor's run of firings: the same rule, window after
    // window. The first to be formed did not yet know of the other sensor's. Then, once
    // the two have surely been on air together for two seconds, a third: that they are
    // one transmitter, which joins nothing.
    let said: Vec<_> = got.iter().map(|h| (h.candidate, h.emitter.receiver, h.receivers, h.concurrent, h.confidence_pct)).collect();
    assert_eq!(
        (said, unplaced),
        (vec![(Candidate::ContinuingEmitter, 1, 1, 1, 30), (Candidate::ContinuingEmitter, 0, 2, 1, 30), (Candidate::EmitterAtTwoReceivers, 0, 2, 1, 10)], 0)
    );
    // at half of that hypothesis's most, since the rule that fired names no protocol;
    // the two sensors' first windows lie 263 ms apart, which is together
    let both = got[2];
    assert_eq!((both.emitter.source, both.elsewhere.map(|s| s.receiver), both.emitter.first_seen_us.abs_diff(both.elsewhere.unwrap().first_seen_us)), (rf_evidence::Source::UnknownHopper, Some(1), 263_000));
    // each rests on times in common time, with its sensor's bound
    let e = got[1].emitter;
    assert_eq!((e.first_seen_us, e.first_bound_us, e.sightings), (EPOCH + 2_000_000, 2_000 + 64 + 40, 3));
    assert!(got.iter().all(|h| !h.may_open_alert() && !h.establishes_identity()));

    // Handed over as one receiver's, the two sensors' windows are taken for one run of
    // windows, and where two fall on one number, for two transmitters at once.
    let (got, _) = hypotheses(&seen, true);
    assert_eq!(got.iter().map(|h| (h.receivers, h.concurrent, h.confidence_pct)).collect::<Vec<_>>(), [(1, 2, 15)], "half the confidence, for a reason that is not there");

    // A sensor whose clock is not set cannot be placed: its nine firings are left out,
    // and the other sensor's hypothesis counts one receiver.
    let mut s = Scene { hears: &two_hear, ..scene() };
    s.senders[1].synced = false;
    let seen: Seen<16> = run(s);
    let (got, unplaced) = hypotheses(&seen, false);
    assert_eq!((got.iter().map(|h| (h.emitter.receiver, h.receivers)).collect::<Vec<_>>(), unplaced), (vec![(0, 1)], 9));
}

#[test]
fn a_burst_the_unit_reports_as_far_wider_than_the_links_others_is_set_aside() {
    // One sensor, two windows of the stand-in link in lists of sixteen. In each list the
    // unit reports two bursts as 20 MHz wide: packets it measured together with a wide
    // transmission.
    // `width_outlier`: the factor, or `None` for the one a new path has. `singly`: each
    // burst in a record of its own, and not sixteen to a list.
    let summaries = |width_outlier: Option<u8>, singly: bool| {
        let mut node = Ingest::<1>::new(Limits { max_record: 512, rate_per_s: 1_000, burst: 1_000, heartbeat_limit_us: 3 * SECOND, max_time_uncertainty_us: 1_000_000 }).unwrap();
        assert!(node.enroll(0, KEYS[0], None, 0));
        let cfg = Config::new(KEYS[0], 64, 100);
        let mut path = Path::<256>::new(Config { width_outlier: width_outlier.unwrap_or(cfg.width_outlier), ..cfg }).unwrap();
        let mut sender = Sender::new(0, 0);
        let mut out = Vec::new();
        for record in 0..13u64 {
            let bursts: Vec<(u64, u32, u16)> = (0..16u64)
                .map(|n| {
                    let packet = record * 16 + n;
                    (SECOND + packet * 4_000, 868_250 + (packet * 7 % 12) as u32 * 500, if n % 8 == 5 { 20_000 } else { 200 })
                })
                .collect();
            let now = SECOND + record * 64_000;
            let records: Vec<Vec<u8>> =
                if singly { bursts.iter().map(|&(t, khz, width)| sender.burst_wide(t, khz, width as u32)).collect() } else { vec![sender.list_wide(&bursts)] };
            for bytes in &records {
                let Verdict::Accepted(a) = node.on_record(0, bytes, now) else { panic!("refused") };
                path.on_accepted(&a, |e| out.push(e));
            }
        }
        path.finish(|e| out.push(e));
        out.iter().filter_map(|e| if let Event::Window(w) = e { Some((w.bursts, w.groups, w.detections, w.set_aside)) } else { None }).collect::<Vec<_>>()
    };
    // (bursts, groups, firings, bursts set aside), a window to a line: one in eight of
    // each window's bursts, by the widths the unit put in its records. The stand-in link
    // is on no plan, so it fires as an unknown hopper either way; what the rule for a
    // plan gains is measured in spectrum-ingest's tests.
    assert_eq!(summaries(None, false), [(50, 1, 1, 6), (100, 1, 1, 13), (58, 1, 1, 7)]);
    assert_eq!(summaries(Some(0), false), [(50, 1, 1, 0), (100, 1, 1, 0), (58, 1, 1, 0)]);
    // each burst in a record of its own carries its width as well
    assert_eq!(summaries(None, true), summaries(None, false));
    assert_eq!(summaries(Some(4), true), summaries(None, false));
}
