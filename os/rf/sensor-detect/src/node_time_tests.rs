// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Two units of a node that does not know the date (ADR 0101 D6): the node answers their
//! heartbeats with its own monotonic clock, and that is enough to put what they heard in
//! order. Three oscillators, each as wrong as it may be, and a node that starts again.
use crate::{Config, Event, Path, Scale, Source, Stamp};
use evidence_time as et;
use sensor_command::{Issuer, Order, MAX_COMMAND};
use sensor_ingest::{Detail, Ingest, Limits, Observation, Reason, TimeSource, UnitTime, Verdict, MAX_RECORD};
use sensor_unit::{Action, Firmware, Poll, Tables, Unit};

const SECOND: u64 = 1_000_000;
/// What the image of a unit states for its own oscillator, and what the node's may do.
const UNIT_PPM: u32 = 100;
const NODE_PPM: u32 = 50;
const KEYS: [u32; 2] = [0x71, 0x72];

/// What an oscillator has counted after `true_us`.
fn counted(true_us: u64, ppm: i64) -> u64 {
    (true_us as i128 * (1_000_000 + ppm as i128) / 1_000_000) as u64
}

struct Device {
    unit: Unit<16>,
    clock: et::Clock,
    ppm: i64,
    path: Path<32>,
    orders: Issuer,
}

/// How a run went.
#[derive(Default, Debug)]
struct Run {
    dated: u32,
    undated: u32,
    outside: u32,
    in_order: u32,
    wrong_order: u32,
    same: u32,
    dates_outside: u32,
}

fn stated(c: &et::Clock, mono_us: u64) -> UnitTime {
    let s = c.stamp(mono_us, 0);
    let bound = u32::try_from(s.uncertainty_us).ok();
    let source = if s.source == et::Source::Node { TimeSource::Node } else { TimeSource::None };
    UnitTime { mono_us, wall_us: s.wall_us, uncertainty_us: bound, source }
}

fn seen() -> Observation<'static> {
    let detail = Detail::Aggregate { peak_cdb: -5_000, occupancy_pm: 100 };
    Observation { gain: 0, uncertainty_cdb: 200, centre_khz: 868_300, width_khz: 200, window_us: 10_000, value_cdb: -7_000, unit: sensor_ingest::Unit::CentiDbfs, detail }
}

/// `drift_ppm` is what both ends are told. The node starts again at `restart_at` of true
/// seconds, and the links are down for the five seconds before.
fn run(drift_ppm: u32, seconds: u64, answers_until: u64, restart_at: Option<u64>) -> Run {
    let tables = Tables { band_plans: 1, gain_modes: 1, max_round_trip_us: 50_000, drift_ppm };
    let limits = Limits { max_record: 320, rate_per_s: 100, burst: 100, heartbeat_limit_us: 3 * SECOND, max_time_uncertainty_us: 50_000 };
    let mut node = Ingest::<2>::new(limits).unwrap();
    let mut units = [(KEYS[0], UNIT_PPM as i64), (KEYS[1], -(UNIT_PPM as i64))].map(|(key, ppm)| {
        let cfg = sensor_unit::Config { key_ref: key, max_record: 320, rate_per_s: 50, burst: 50, heartbeat_period_us: SECOND, health_period_us: 60 * SECOND, bursts_per_record: 1 };
        let firmware = Firmware { version: 1, version_counter: 1, measurement: [7; 32] };
        Device {
            unit: Unit::new(cfg, firmware, 1, Reason::PowerOn, 0).unwrap(),
            clock: et::Clock::new(et::Config { drift_ppm, max_resync_step_us: et::UNBOUNDED, limit_us: 50_000 }).unwrap(),
            ppm,
            path: Path::new(Config::new(key, 100, drift_ppm)).unwrap().on_node_time(),
            orders: Issuer::new(key),
        }
    });
    for (slot, d) in units.iter_mut().enumerate() {
        assert!(node.enroll(slot, KEYS[slot], None, 0));
        d.unit.link_up();
    }
    // the node learns the date from a satellite receiver only at the end
    let node_cfg = et::Config { drift_ppm: NODE_PPM, max_resync_step_us: et::UNBOUNDED, limit_us: SECOND };
    let mut node_clock = et::Clock::new(node_cfg).unwrap();
    const DATE: u64 = 1_798_200_000_000_000;

    let (mut got, mut out) = (Run::default(), [0u8; MAX_RECORD]);
    let mut node_started = 0u64;
    // what each unit saw at each round, as the node has it: the stamp, and the start of the
    // node it arrived in
    let mut seen_at: Vec<[Option<(Stamp, u64)>; 2]> = Vec::new();
    let steps = seconds * 4;
    for step in 0..steps {
        let now = step * 250_000;
        let second = now / SECOND;
        if restart_at == Some(second) && now % SECOND == 0 {
            node_started = now;
            units.iter_mut().for_each(|d| {
                d.unit.link_up();
                d.clock.forget_node_time();
            });
        }
        let down = restart_at.is_some_and(|r| (r - 5..r).contains(&second));
        if down {
            units.iter_mut().for_each(|d| d.unit.link_down());
        }
        seen_at.push([None; 2]);
        for (slot, d) in units.iter_mut().enumerate() {
            // both hear the same thing at the same true moment
            let mono = counted(now, d.ppm);
            d.unit.observe(stated(&d.clock, mono), &seen());
            // the way there and back, never the same twice and never even
            let (there, back) = (1_000 + (step * 7_919 + slot as u64 * 31) % 9_000, 500 + (step * 104_729) % 11_000);
            while let Poll::Record { len, .. } = d.unit.poll(stated(&d.clock, mono), &mut out) {
                let arrives = now + there;
                let node_us = counted(arrives - node_started, NODE_PPM as i64);
                let Verdict::Accepted(a) = node.on_record(slot, &out[..len], counted(arrives, NODE_PPM as i64)) else { panic!("refused") };
                let header = a.record.header;
                let heartbeat = matches!(a.record.body, sensor_ingest::Body::Heartbeat(_));
                d.path.on_accepted(&a, |e| {
                    let Event::Band(b) = e else { return };
                    // which round it was, from the unit's own clock
                    let round = (0..=step).rev().find(|r| counted(r * 250_000, d.ppm) == b.stamp.mono_us).expect("a round");
                    seen_at[round as usize][slot] = Some((b.stamp, node_started));
                });
                if heartbeat && second < answers_until {
                    let mut wire = [0u8; MAX_COMMAND];
                    let order = Order::Time { echo_seq: header.seq, wall_us: node_us, uncertainty_us: 0, source: TimeSource::Node };
                    let n = sensor_command::encode(&d.orders.command(1, order).unwrap(), &mut wire).expect("an order");
                    let at = counted(arrives + back, d.ppm);
                    if let Ok(Action::SetTime(f)) = d.unit.on_command(&tables, &wire[..n], at) {
                        assert_eq!(f.source, TimeSource::Node);
                        let _ = d.clock.offer(f.mono_us, et::Reading { wall_us: f.wall_us, uncertainty_us: f.uncertainty_us.into(), source: et::Source::Node, authenticated: true });
                    }
                }
            }
        }
    }
    let end = counted(seconds * SECOND - node_started, NODE_PPM as i64);
    node_clock.offer(end, et::Reading { wall_us: DATE + seconds * SECOND, uncertainty_us: 1_000, source: et::Source::Gnss, authenticated: true }).unwrap();

    let holds = |s: &Stamp, t: u64| s.interval().is_some_and(|i| i.earliest_us <= t && t <= i.latest_us);
    for (round, pair) in seen_at.iter().enumerate() {
        let now = round as u64 * 250_000;
        for (s, started) in pair.iter().flatten() {
            if s.wall_us.is_none() {
                got.undated += 1;
                continue;
            }
            assert_eq!(s.source.scale(), Some(Scale::Node));
            got.dated += 1;
            // rounding of two integer clocks is a microsecond each
            let truth = now.checked_sub(*started).map(|t| counted(t, NODE_PPM as i64));
            got.outside += !truth.is_some_and(|t| holds(s, t) || holds(s, t + 1)) as u32;
            if *started != node_started {
                continue; // the node dates what belongs to its present start
            }
            let date = node_clock.date(s);
            assert_eq!(date.source, Source::Gnss);
            got.dates_outside += !(holds(&date, DATE + now) || holds(&date, DATE + now + 1)) as u32;
        }
        let [Some((a, a_start)), Some((b, b_start))] = pair else { continue };
        if a_start != b_start {
            continue;
        }
        match et::relate(a, b) {
            et::Relation::Overlapping(_) => got.same += 1,
            et::Relation::Unknown => {}
            _ => got.wrong_order += 1,
        }
        // the one a second later, heard by the other unit
        if let Some([_, Some((later, _))]) = seen_at.get(round + 4).filter(|p| p[1].is_some_and(|l| l.1 == *a_start)) {
            match et::relate(a, later) {
                et::Relation::Before => got.in_order += 1,
                et::Relation::After => got.wrong_order += 1,
                _ => {}
            }
        }
    }
    got
}

#[test]
fn a_node_without_a_date_puts_its_units_in_order() {
    let r = run(UNIT_PPM + NODE_PPM, 120, u64::MAX, None);
    assert_eq!((r.outside, r.dates_outside, r.wrong_order), (0, 0, 0), "{r:?}");
    assert!(r.undated <= 4, "only what was heard before the first answer: {r:?}");
    assert!(r.same >= 470 && r.in_order >= 470, "{r:?}");
}

#[test]
fn the_bound_has_to_hold_the_drift_of_both_oscillators() {
    // ten minutes with no answer after the first ten seconds
    let both = run(UNIT_PPM + NODE_PPM, 610, 10, None);
    assert_eq!((both.outside, both.wrong_order, both.dates_outside), (0, 0, 0), "{both:?}");
    // told the unit's own figure alone, the stamps are wrong, and say nothing of it
    let alone = run(UNIT_PPM, 610, 10, None);
    assert!(alone.outside > 500, "{alone:?}");
}

#[test]
fn a_node_that_starts_again_is_never_read_on_its_old_clock() {
    let r = run(UNIT_PPM + NODE_PPM, 120, u64::MAX, Some(60));
    // each stamp is held against the clock of the start it arrived in
    assert_eq!((r.outside, r.dates_outside), (0, 0), "{r:?}");
    // held over the five seconds the link was down: kept, and without a time
    assert!((2 * 16..=2 * 20 + 8).contains(&r.undated), "{r:?}");
    assert_eq!(r.wrong_order, 0, "{r:?}");
    assert!(r.same > 400, "{r:?}");
}

#[test]
fn the_two_clocks_are_never_mixed() {
    let time = |source| UnitTime { mono_us: 5, wall_us: Some(9 * SECOND), uncertainty_us: Some(10), source };
    for (scale, other) in [(TimeSource::Node, TimeSource::Sntp), (TimeSource::Owner, TimeSource::Node)] {
        let on = if scale == TimeSource::Node { Scale::Node } else { Scale::Common };
        assert!(crate::known_of(time(scale), on).is_some());
        assert!(crate::known_of(time(other), on).is_none());
        assert!(crate::known_of(time(TimeSource::None), on).is_none());
    }
}
