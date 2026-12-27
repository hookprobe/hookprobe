// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bursts that wait in the buffer go out together, as one record with a list, and the
//! node reads back each burst as it was handed over. A unit that keeps up sends what it
//! sent before, byte for byte.

use sensor_ingest::{decode, Body, Detail, Ingest, Limits, Observation, Reason, TimeSource, UnitTime, Verdict, MAX_RECORD};
use sensor_unit::{Config, ConfigError, Firmware, Kind, Observed, Poll, Unit};

const KEY: u32 = 0x005E_0A01;
const MEASUREMENT: [u8; 32] = [0x3C; 32];
const FIRMWARE: Firmware = Firmware { version: 0x0001_0000, version_counter: 3, measurement: MEASUREMENT };
const SECOND: u64 = 1_000_000;
const CONFIG: Config =
    Config { key_ref: KEY, max_record: 320, rate_per_s: 50, burst: 20, heartbeat_period_us: SECOND, health_period_us: 10 * SECOND, bursts_per_record: 8 };
const NODE: Limits = Limits { max_record: 320, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3 * SECOND, max_time_uncertainty_us: 50_000 };

fn at(mono_us: u64) -> UnitTime {
    UnitTime { mono_us, wall_us: Some(1_800_000_000_000_000 + mono_us), uncertainty_us: Some(4_000), source: TimeSource::Sntp }
}

/// The `n`th packet of a made-up link: one every 4 ms, 1 ms long, found 300 µs into the
/// stretch its record is over, on one of twelve channels.
fn packet(n: u64) -> (UnitTime, Observation<'static>) {
    let observation = Observation {
        gain: 1,
        uncertainty_cdb: 150,
        centre_khz: 868_250 + (n % 12) as u32 * 500,
        width_khz: 200,
        window_us: 2_000,
        value_cdb: -6_000 - (n % 7) as i16 * 100,
        unit: sensor_ingest::Unit::CentiDbm,
        detail: Detail::Burst { offset_us: 300, duration_us: 1_000 },
    };
    (at(100_000 + n * 4_000), observation)
}

/// What the node is told of one burst: when it began on the unit's clock, how long it
/// lasted, where, how wide and how strong.
type Told = (u64, u32, u32, u32, i16);

fn told_of(n: u64) -> Told {
    let (time, o) = packet(n);
    (time.mono_us + 300, 1_000, o.centre_khz, o.width_khz, o.value_cdb)
}

/// A unit with the link up whose boot report and first heartbeat have gone.
fn started<const N: usize>(cfg: Config) -> Unit<N> {
    let mut unit = Unit::new(cfg, FIRMWARE, 1, Reason::PowerOn, 0).unwrap();
    unit.link_up();
    let mut buf = [0u8; MAX_RECORD];
    assert!(matches!(unit.poll(at(1_000), &mut buf), Poll::Record { kind: Kind::Boot, .. }));
    assert!(matches!(unit.poll(at(1_000), &mut buf), Poll::Record { kind: Kind::Heartbeat, .. }));
    unit
}

/// Every observation record the unit has to send at `now`, as bytes.
fn drain<const N: usize>(unit: &mut Unit<N>, now: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; MAX_RECORD];
    while let Poll::Record { len, kind, .. } = unit.poll(at(now), &mut buf) {
        if kind == Kind::Observation {
            out.push(buf[..len].to_vec());
        }
    }
    out
}

/// The bursts a record tells of, and whether it is a list.
fn read(bytes: &[u8]) -> (Vec<Told>, bool) {
    let record = decode(bytes).expect("the unit wrote what the node reads");
    let t0 = record.header.time.mono_us;
    let Body::Observation(o) = record.body else { panic!("not an observation") };
    match o.detail {
        Detail::Burst { offset_us, duration_us } => (vec![(t0 + offset_us as u64, duration_us, o.centre_khz, o.width_khz, o.value_cdb)], false),
        Detail::Bursts(list) => {
            // the list's own fields are of its bursts together
            let last_end = list.iter().map(|b| b.offset_us + b.duration_us).max().unwrap();
            assert_eq!(o.window_us, last_end, "the stretch ends with the last burst");
            assert_eq!(o.value_cdb, list.iter().map(|b| b.value_cdb).max().unwrap(), "the strongest burst's power");
            let low = list.iter().map(|b| b.centre_khz - b.width_khz as u32 / 2).min().unwrap();
            let high = list.iter().map(|b| b.centre_khz + (b.width_khz as u32).div_ceil(2)).max().unwrap();
            assert_eq!((o.centre_khz, o.width_khz), (low + (high - low) / 2, high - low), "the band its bursts lie in");
            (list.iter().map(|b| (t0 + b.offset_us as u64, b.duration_us, b.centre_khz, b.width_khz as u32, b.value_cdb)).collect(), true)
        }
        _ => panic!("not a burst"),
    }
}

#[test]
fn bursts_that_wait_go_out_together_and_read_back_as_they_were_handed_over() {
    let mut unit = started::<64>(CONFIG);
    for n in 0..20 {
        let (time, o) = packet(n);
        assert_eq!(unit.observe(time, &o), Observed::Held);
    }
    let records = drain(&mut unit, 200_000);
    // three records for twenty bursts: lists of eight, eight and four
    let read_back: Vec<(Vec<Told>, bool)> = records.iter().map(|r| read(r)).collect();
    assert_eq!(read_back.iter().map(|(b, list)| (b.len(), *list)).collect::<Vec<_>>(), [(8, true), (8, true), (4, true)]);
    assert_eq!(records.iter().map(Vec::len).collect::<Vec<_>>(), [64 + 8 * 16, 64 + 8 * 16, 64 + 4 * 16]);
    let all: Vec<Told> = read_back.into_iter().flat_map(|(b, _)| b).collect();
    assert_eq!(all, (0..20).map(told_of).collect::<Vec<_>>());
    // each record carries the time of its first burst's record, clock and bound with it
    let first = decode(&records[1]).unwrap().header;
    assert_eq!((first.seq, first.time), (3, packet(8).0));
    let s = unit.stats();
    assert_eq!((s.observed, s.observations_sent, s.lists_sent, s.records_sent, s.dropped, unit.buffered()), (20, 20, 3, 5, 0, 0));

    // and the node's table takes every one of them
    let mut node: Ingest<1> = Ingest::new(NODE).unwrap();
    assert!(node.enroll(0, KEY, Some(MEASUREMENT), 0));
    for (i, r) in records.iter().enumerate() {
        assert!(matches!(node.on_record(0, r, 300_000 + i as u64), Verdict::Accepted(_)), "record {i}");
    }
}

#[test]
fn a_unit_that_keeps_up_sends_each_burst_as_it_did_before() {
    let mut alone = started::<64>(Config { bursts_per_record: 1, ..CONFIG });
    let mut listing = started::<64>(CONFIG);
    for n in 0..12 {
        let (time, o) = packet(n);
        for unit in [&mut alone, &mut listing] {
            unit.observe(time, &o);
        }
        // sent as soon as it is made: one burst waits, and one burst is no list
        let (a, b) = (drain(&mut alone, time.mono_us + 500), drain(&mut listing, time.mono_us + 500));
        assert_eq!(a, b, "burst {n}");
        assert_eq!((read(&b[0]).0, read(&b[0]).1), (vec![told_of(n)], false));
    }
    assert_eq!((listing.stats().lists_sent, listing.stats().records_sent), (0, alone.stats().records_sent));
}

#[test]
fn a_unit_that_is_behind_catches_up_without_sending_more_records() {
    // four records at once, then one a second: the boot report and the heartbeat take two
    let slow = Config { rate_per_s: 1, burst: 4, bursts_per_record: 15, ..CONFIG };
    let mut alone = started::<64>(Config { bursts_per_record: 1, ..slow });
    let mut listing = started::<64>(slow);
    for n in 0..30 {
        let (time, o) = packet(n);
        alone.observe(time, &o);
        listing.observe(time, &o);
    }
    let (a, b) = (drain(&mut alone, 300_000), drain(&mut listing, 300_000));
    assert_eq!((a.len(), b.len()), (2, 2), "the rate is in records, and it is the same");
    assert_eq!((alone.buffered(), listing.buffered()), (28, 0));
    let sent: Vec<Told> = b.iter().flat_map(|r| read(r).0).collect();
    assert_eq!(sent, (0..30).map(told_of).collect::<Vec<_>>());
}

#[test]
fn only_bursts_that_are_alike_and_follow_each_other_share_a_record() {
    let aggregate = |o: Observation<'static>| Observation { detail: Detail::Aggregate { peak_cdb: -5_000, occupancy_pm: 40 }, ..o };
    // (what is handed over, in order) -> how many bursts each record sent tells of
    let sizes = |hand: &dyn Fn(&mut Unit<64>)| {
        let mut unit = started::<64>(CONFIG);
        hand(&mut unit);
        drain(&mut unit, 90 * 60 * SECOND)
            .iter()
            .map(|r| match decode(r).unwrap().body {
                Body::Observation(Observation { detail: Detail::Bursts(list), .. }) => {
                    assert!(list.len() >= 2, "one burst is sent as a burst, never as a list of one");
                    list.len()
                }
                Body::Observation(Observation { detail: Detail::Burst { .. }, .. }) => 1,
                _ => 0,
            })
            .collect::<Vec<_>>()
    };
    let with = |n: u64, change: &dyn Fn(UnitTime, Observation<'static>) -> (UnitTime, Observation<'static>)| {
        let (time, o) = packet(n);
        change(time, o)
    };
    let hand = |unit: &mut Unit<64>, n: u64, change: &dyn Fn(UnitTime, Observation<'static>) -> (UnitTime, Observation<'static>)| {
        let (time, o) = with(n, change);
        assert_eq!(unit.observe(time, &o), Observed::Held);
    };
    let same = |t: UnitTime, o: Observation<'static>| (t, o);

    // five alike
    assert_eq!(sizes(&|u| (0..5).for_each(|n| hand(u, n, &same))), [5]);
    // another kind of observation between them is sent in its place
    assert_eq!(sizes(&|u| (0..5).for_each(|n| hand(u, n, &|t, o| if n == 2 { (t, aggregate(o)) } else { (t, o) }))), [2, 0, 2]);
    // another gain state, another unit of power, another measurement uncertainty
    assert_eq!(sizes(&|u| (0..5).for_each(|n| hand(u, n, &|t, o| (t, Observation { gain: (n >= 3) as u8, ..o })))), [3, 2]);
    assert_eq!(sizes(&|u| (0..5).for_each(|n| hand(u, n, &|t, o| (t, Observation { unit: if n >= 2 { sensor_ingest::Unit::CentiDbfs } else { o.unit }, ..o })))), [2, 3]);
    assert_eq!(sizes(&|u| (0..5).for_each(|n| hand(u, n, &|t, o| (t, Observation { uncertainty_cdb: 150 + (n == 4) as u16, ..o })))), [4, 1]);
    // a clock that lost its source between two bursts: the record's time speaks for all its bursts
    let unset = |t: UnitTime| UnitTime { wall_us: None, uncertainty_us: None, source: TimeSource::None, ..t };
    assert_eq!(sizes(&|u| (0..5).for_each(|n| hand(u, n, &|t, o| (if n >= 3 { unset(t) } else { t }, o)))), [3, 2]);
    assert_eq!(sizes(&|u| (0..5).for_each(|n| hand(u, n, &|t, o| (UnitTime { source: if n >= 1 { TimeSource::Gnss } else { t.source }, ..t }, o)))), [1, 4]);
    // or kept its source and no longer states a bound
    assert_eq!(sizes(&|u| (0..5).for_each(|n| hand(u, n, &|t, o| (UnitTime { uncertainty_us: if n >= 2 { None } else { t.uncertainty_us }, ..t }, o)))), [2, 3]);
    // a burst wider than a list can state
    assert_eq!(sizes(&|u| (0..5).for_each(|n| hand(u, n, &|t, o| (t, Observation { width_khz: if n == 1 { 70_000 } else { 200 }, ..o })))), [1, 1, 3]);
    // a burst that began before the one handed over before it
    assert_eq!(sizes(&|u| (0..5).for_each(|n| hand(u, n, &|t, o| (if n == 3 { at(t.mono_us - 9_000) } else { t }, o)))), [3, 2]);
    // a burst more than the 71 minutes a list's stretch can state after the first
    assert_eq!(sizes(&|u| (0..5).for_each(|n| hand(u, n, &|t, o| (if n >= 2 { at(t.mono_us + 72 * 60 * SECOND) } else { t }, o)))), [2, 3]);
    // two that began at the same moment are in order
    assert_eq!(sizes(&|u| (0..4).for_each(|n| hand(u, n, &|_, o| (at(100_000), o)))), [4]);
}

#[test]
fn a_list_never_makes_a_record_the_limit_does_not_allow() {
    let new = |max_record: u16, bursts_per_record: u8| Unit::<8>::new(Config { max_record, bursts_per_record, ..CONFIG }, FIRMWARE, 1, Reason::PowerOn, 0).err();
    assert_eq!(new(320, 0), Some(ConfigError::BurstList));
    assert_eq!((new(320, 16), new(320, 17)), (None, Some(ConfigError::BurstList)), "320 bytes hold a list of sixteen");
    assert_eq!((new(512, 28), new(512, 29)), (None, Some(ConfigError::BurstList)), "the longest record holds twenty-eight");
    assert_eq!((new(88, 1), new(88, 2)), (None, Some(ConfigError::BurstList)), "the shortest record a unit may be set to holds one burst");
    assert_eq!(new(96, 2), None);

    // at the limit, the longest list is exactly the limit
    let mut unit = started::<64>(Config { bursts_per_record: 16, ..CONFIG });
    (0..40).for_each(|n| {
        let (time, o) = packet(n);
        unit.observe(time, &o);
    });
    let lengths: Vec<usize> = drain(&mut unit, 400_000).iter().map(Vec::len).collect();
    assert_eq!(lengths, [320, 320, 64 + 8 * 16]);

    // The unit makes the lists: one handed to it is not held.
    let mut unit = started::<64>(CONFIG);
    let mut packed = [0u8; 32];
    let pair = [
        sensor_ingest::ListedBurst { offset_us: 0, duration_us: 1_000, centre_khz: 868_250, width_khz: 200, value_cdb: -6_000 },
        sensor_ingest::ListedBurst { offset_us: 4_000, duration_us: 1_000, centre_khz: 868_750, width_khz: 200, value_cdb: -6_000 },
    ];
    let handed = Observation { window_us: 5_000, detail: Detail::Bursts(sensor_ingest::BurstList::pack(&pair, &mut packed).unwrap()), ..packet(0).1 };
    assert_eq!((unit.observe(at(100_000), &handed), unit.buffered(), unit.stats().refused), (Observed::Refused, 0, 1));

    // a buffer handed over that is too short for the list takes the oldest burst alone
    let mut unit = started::<64>(CONFIG);
    (0..3).for_each(|n| {
        let (time, o) = packet(n);
        unit.observe(time, &o);
    });
    let mut short = [0u8; 90];
    let Poll::Record { len, kind: Kind::Observation, .. } = unit.poll(at(200_000), &mut short) else { panic!("nothing sent") };
    assert_eq!((len, read(&short[..len])), (72, (vec![told_of(0)], false)));
    assert_eq!(unit.buffered(), 2);
}

#[test]
fn a_reading_of_the_noise_floor_goes_out_as_it_was_handed_over_and_alone() {
    let floor = |covered_pm: u16| Observation {
        gain: 1,
        uncertainty_cdb: 150,
        centre_khz: 871_150,
        width_khz: 6_400,
        window_us: 100_000,
        value_cdb: -10_400,
        unit: sensor_ingest::Unit::CentiDbfs,
        detail: Detail::Floor { covered_pm },
    };
    let mut unit: Unit<16> = started(CONFIG);
    let mut node = Ingest::<1>::new(NODE).unwrap();
    assert!(node.enroll(0, KEY, Some(MEASUREMENT), 0));

    // three bursts, a reading of the floor, two bursts
    for n in 0..3 {
        let (time, o) = packet(n);
        assert_eq!(unit.observe(time, &o), Observed::Held);
    }
    assert_eq!(unit.observe(at(100_000), &floor(750)), Observed::Held);
    for n in 3..5 {
        let (time, o) = packet(n);
        assert_eq!(unit.observe(time, &o), Observed::Held);
    }
    let sent = drain(&mut unit, 200_000);
    // a list, the reading, a list: the reading is in no list and ends the one before it
    assert_eq!(sent.len(), 3);
    assert_eq!((read(&sent[0]).0.len(), read(&sent[2]).0.len()), (3, 2));
    let record = decode(&sent[1]).unwrap();
    assert_eq!(sent[1].len(), 44 + 20 + 4);
    assert_eq!(record.header.time, at(100_000), "its time is the start of the stretch it is over");
    assert_eq!(record.body, Body::Observation(floor(750)));
    for bytes in &sent {
        assert!(matches!(node.on_record(0, bytes, 200_000), Verdict::Accepted(_)));
    }
    assert_eq!(unit.stats().lists_sent, 2);

    // a reading the layout does not hold is refused when it is handed over, not when it is sent
    for covered_pm in [0, 1_001] {
        assert_eq!(unit.observe(at(300_000), &floor(covered_pm)), Observed::Refused, "{covered_pm}");
    }
    assert!(drain(&mut unit, 400_000).is_empty());
}

#[test]
fn a_span_that_stays_on_air_goes_out_as_it_was_handed_over_and_alone() {
    let span = |on_air_pm: Option<u16>, starts: u16, period_us: Option<u32>| Observation {
        gain: 1,
        uncertainty_cdb: 200,
        centre_khz: 5_801_000,
        width_khz: 6_000,
        window_us: 400_000,
        value_cdb: -6_150,
        unit: sensor_ingest::Unit::CentiDbfs,
        detail: Detail::Span { above_floor_cdb: 1_500, on_air_pm, clipped: true, starts, period_us },
    };
    let mut unit: Unit<16> = started(CONFIG);
    let mut node = Ingest::<1>::new(NODE).unwrap();
    assert!(node.enroll(0, KEY, Some(MEASUREMENT), 0));

    // two bursts, a span with a period, a span that was not measured, two bursts
    for n in 0..2 {
        let (time, o) = packet(n);
        assert_eq!(unit.observe(time, &o), Observed::Held);
    }
    let (with_period, unmeasured) = (span(Some(250), 125, Some(3_200)), span(None, 0, None));
    assert_eq!(unit.observe(at(100_000), &with_period), Observed::Held);
    assert_eq!(unit.observe(at(100_000), &unmeasured), Observed::Held);
    for n in 2..4 {
        let (time, o) = packet(n);
        assert_eq!(unit.observe(time, &o), Observed::Held);
    }
    let sent = drain(&mut unit, 600_000);
    // a list, the two spans each in a record of its own, a list
    assert_eq!(sent.len(), 4);
    assert_eq!((read(&sent[0]).0.len(), read(&sent[3]).0.len()), (2, 2));
    for (bytes, handed) in sent[1..3].iter().zip([with_period, unmeasured]) {
        let record = decode(bytes).unwrap();
        assert_eq!(bytes.len(), 44 + 20 + 12);
        assert_eq!(record.header.time, at(100_000), "its time is the start of the window it was measured over");
        assert_eq!(record.body, Body::Observation(handed));
    }
    for bytes in &sent {
        assert!(matches!(node.on_record(0, bytes, 600_000), Verdict::Accepted(_)));
    }

    // a span the layout does not hold is refused when it is handed over, not when it is sent
    for bad in [span(Some(1_001), 0, None), span(Some(500), 1, Some(3_200)), span(Some(500), 9, Some(400_000)), span(None, 3, None)] {
        assert_eq!(unit.observe(at(700_000), &bad), Observed::Refused, "{bad:?}");
    }
    assert!(drain(&mut unit, 800_000).is_empty());
}
