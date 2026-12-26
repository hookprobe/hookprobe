// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The path alone, on records built by hand. The transmitters are stand-ins: a hopper on
//! no known plan, with made-up channels. `tests/chain.rs` runs it behind a simulated unit.

use super::*;
use rf_evidence::{GeoE7, Stage};
use sensor_ingest::{Heartbeat, OpSet, Record, TimeSource};

const KEY: u32 = 0x005E_0A01;
const WALL: u64 = 1_800_000_000_000_000;
const WINDOW: u64 = 400_000;

fn cfg() -> Config {
    Config::new(KEY, 64, 100)
}

fn path<const M: usize>() -> Path<M> {
    Path::new(cfg()).unwrap()
}

/// A clock set from the network, 4 ms sure.
fn set(mono_us: u64) -> UnitTime {
    UnitTime { mono_us, wall_us: Some(WALL + mono_us), uncertainty_us: Some(4_000), source: TimeSource::Sntp }
}

fn unset(mono_us: u64) -> UnitTime {
    UnitTime { mono_us, wall_us: None, uncertainty_us: None, source: TimeSource::None }
}

fn taken<'a>(boot: u32, time: UnitTime, body: Body<'a>) -> Accepted<'a> {
    Accepted { record: Record { header: Header { minor: 0, key_ref: KEY, boot, seq: 0, time }, body }, new_boot: false, raised: OpSet::EMPTY }
}

fn observation(detail: Detail<'_>, centre_khz: u32) -> Observation<'_> {
    Observation { gain: 1, uncertainty_cdb: 150, centre_khz, width_khz: 500, window_us: 1_000, value_cdb: -6_200, unit: Unit::CentiDbm, detail }
}

/// A burst record: the record's time is the burst's start.
fn burst(boot: u32, time: UnitTime, freq_khz: u32) -> Accepted<'static> {
    taken(boot, time, Body::Observation(observation(Detail::Burst { offset_us: 0, duration_us: 1_000 }, freq_khz)))
}

fn heartbeat(boot: u32, mono_us: u64, buffered: u16) -> Accepted<'static> {
    taken(boot, set(mono_us), Body::Heartbeat(Heartbeat { dropped: 0, buffered }))
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

/// A hopper on no known plan: a packet every 4 ms from `t0`, on one of twelve channels
/// 500 kHz apart from 868 MHz. Returns (time, kHz).
fn hopper(seed: u64, packets: u64, t0: u64) -> Vec<(u64, u32)> {
    let mut rng = Rng(seed);
    (0..packets).map(|p| (t0 + p * 4_000, 868_000 + rng.below(12) as u32 * 500)).collect()
}

fn feed<const M: usize>(p: &mut Path<M>, boot: u32, bursts: &[(u64, u32)], time: impl Fn(u64) -> UnitTime) -> Vec<Event> {
    let mut out = Vec::new();
    for &(t, khz) in bursts {
        p.on_accepted(&burst(boot, time(t), khz), |e| out.push(e));
    }
    out
}

fn fired(events: &[Event]) -> Vec<Fired> {
    events.iter().filter_map(|e| if let Event::Detection(f) = e { Some(*f) } else { None }).collect()
}

fn summaries(events: &[Event]) -> Vec<WindowSummary> {
    events.iter().filter_map(|e| if let Event::Window(w) = e { Some(*w) } else { None }).collect()
}

#[test]
fn a_setup_that_cannot_work_is_refused() {
    assert!(Path::<256>::new(cfg()).is_some());
    assert!(Path::<0>::new(cfg()).is_none(), "a window of no bursts");
    assert!(Path::<257>::new(cfg()).is_none(), "more than the sorter examines");
    assert!(Path::<64>::new(Config { window_us: 0, ..cfg() }).is_none());
    assert!(Path::<64>::new(Config { drift_ppm: 100_001, ..cfg() }).is_none());
    assert!(Path::<64>::new(Config { drift_ppm: 100_000, ..cfg() }).is_some());
}

#[test]
fn a_hopper_fires_in_every_window_and_the_windows_lie_on_the_grid() {
    let mut p = path::<256>();
    // 1.3 s of packets from 1.000123 s: the grid cuts it at 1.2, 1.6 and 2.0 s
    let mut events = feed(&mut p, 5, &hopper(1, 325, 1_000_123), set);
    assert_eq!(summaries(&events).len(), 3, "the fourth window is still open");
    assert_eq!(p.pending(), 75);
    // a heartbeat with nothing held back, a window past the end, ends it
    p.on_accepted(&heartbeat(5, 2_800_000, 0), |e| events.push(e));
    assert_eq!(p.pending(), 0);

    let (dets, wins) = (fired(&events), summaries(&events));
    assert_eq!((dets.len(), wins.len()), (4, 4));
    let starts = [800_000, 1_200_000, 1_600_000, 2_000_000];
    let counts = [50, 100, 100, 75];
    for (k, (d, w)) in dets.iter().zip(&wins).enumerate() {
        let window = WindowRef { seq: k as u32, start_us: starts[k], length_us: WINDOW as u32 };
        assert_eq!((d.detection.window, w.window, d.boot, w.boot), (window, window, 5, 5));
        assert_eq!((w.bursts, w.groups, w.unassigned, w.detections), (counts[k], 1, 0, 1));
        let ev = d.detection.evidence;
        assert_eq!((ev.source, ev.stage), (rf_evidence::Source::UnknownHopper, Stage::Detection));
        let e = ev.emitter.unwrap();
        assert_eq!((e.rule.name, e.interval_us), ("unknown-frequency-hopper", 4_000));
        assert!(!ev.raises_threat_alert_alone() && !ev.establishes_identity());
        // the first burst of the group, on the unit's clock and in common time
        let first = if k == 0 { 1_000_123 } else { 1_000_123 + (starts[k] - 1_000_123).div_ceil(4_000) * 4_000 };
        assert_eq!((ev.provenance.sensor_id, ev.provenance.rx_time_us, d.stamp.mono_us), (KEY, first, first));
        assert_eq!(d.stamp.wall_us, Some(WALL + first));
    }
    assert!(matches!(events[0], Event::Detection(_)) && matches!(events[1], Event::Window(_)), "a detection comes before its window");
    assert_eq!(p.stats(), Stats { bursts: 325, windows: 4, detections: 4, ..Stats::default() });
}

#[test]
fn one_list_of_bursts_gives_the_answer_the_shared_step_gives() {
    let list = hopper(7, 100, 2_000_000);
    let mut p = path::<256>();
    let mut events = feed(&mut p, 1, &list, set);
    p.finish(|e| events.push(e));
    let ours = fired(&events);

    let bursts: Vec<Burst> = list.iter().map(|&(t, khz)| Burst { t_us: t, freq_hz: khz as u64 * 1_000 }).collect();
    let c = cfg();
    let rules = Rules { sorter: &c.sorter, elrs: &c.elrs, hopper: &c.hopper };
    let window = ours[0].detection.window;
    let mut direct = Vec::new();
    let prov = |t| Provenance { sensor_id: KEY, rx_time_us: t, time_uncertainty_us: 4_000 + 64 };
    classify_window(&bursts, window, &rules, prov, |d| direct.push(d));

    assert_eq!((ours.len(), direct.len()), (1, 1));
    assert_eq!(ours[0].detection, direct[0], "the same window, group, rule and account");
    // finish ends the window just after its last burst
    assert_eq!(window, WindowRef { seq: 0, start_us: 2_000_000, length_us: 99 * 4_000 + 1 });
}

#[test]
fn bursts_that_swap_places_inside_a_window_change_nothing() {
    let list = hopper(3, 100, 4_000_000);
    let mut swapped = list.clone();
    for pair in swapped.chunks_mut(2) {
        pair.swap(0, 1);
    }
    let run = |bursts: &[(u64, u32)]| {
        let mut p = path::<256>();
        let mut events = feed(&mut p, 1, bursts, set);
        p.finish(|e| events.push(e));
        (events, p.stats())
    };
    let (in_order, a) = run(&list);
    let (out_of_order, b) = run(&swapped);
    assert_eq!(in_order, out_of_order);
    assert_eq!((a, a.late), (b, 0));
    assert_eq!(fired(&in_order).len(), 1);
}

#[test]
fn a_burst_for_a_window_already_ended_is_late_and_not_used() {
    let mut p = path::<256>();
    let mut events = feed(&mut p, 1, &hopper(2, 100, 400_000), set); // one whole window
    assert!(events.is_empty());
    p.on_accepted(&burst(1, set(800_000), 870_000), |e| events.push(e)); // the next window: the first ends
    assert_eq!(summaries(&events).len(), 1);

    // one that the link held back arrives now
    p.on_accepted(&burst(1, set(799_000), 869_500), |e| events.push(e));
    assert_eq!((p.stats().late, p.stats().bursts, p.pending()), (1, 101, 1));
    // and one for a window that never opened, earlier than the one that did
    p.on_accepted(&burst(1, set(2_000_000), 869_500), |e| events.push(e));
    p.on_accepted(&burst(1, set(1_500_000), 869_500), |e| events.push(e));
    assert_eq!((p.stats().late, p.stats().bursts), (2, 102));
    // windows never go back
    let wins = summaries(&events);
    assert!(wins.windows(2).all(|w| w[1].window.start_us >= w[0].window.start_us + w[0].window.length_us as u64));
}

#[test]
fn a_heartbeat_ends_a_window_only_past_the_linger_and_with_nothing_held_back() {
    let mut p = path::<256>();
    let mut events = feed(&mut p, 1, &hopper(4, 60, 400_000), set); // window 400..800 ms
    let mut hb = |p: &mut Path<256>, mono, buffered| {
        p.on_accepted(&heartbeat(1, mono, buffered), |e| events.push(e));
        p.pending()
    };
    assert_eq!(hb(&mut p, 700_000, 0), 60, "inside the window");
    assert_eq!(hb(&mut p, 1_199_999, 0), 60, "past the end, not past the linger");
    assert_eq!(hb(&mut p, 5_000_000, 3), 60, "the unit still holds records: older bursts may follow");
    assert_eq!(hb(&mut p, 1_200_000, 0), 0);
    let wins = summaries(&events);
    assert_eq!(wins.len(), 1);
    assert_eq!((wins[0].window.start_us, wins[0].window.length_us, wins[0].bursts), (400_000, 400_000, 60));
    // with no window open a heartbeat does nothing
    p.on_accepted(&heartbeat(1, 9_000_000, 0), |_| panic!("nothing to report"));
}

#[test]
fn a_restart_ends_the_window_and_the_new_boots_clock_starts_its_own() {
    let mut p = path::<256>();
    let mut events = feed(&mut p, 8, &hopper(5, 80, 60_000_000), set);
    assert!(events.is_empty());
    // the unit restarts: its monotonic clock is back near zero
    events.extend(feed(&mut p, 9, &hopper(6, 80, 12_000), set));
    p.finish(|e| events.push(e));

    let wins = summaries(&events);
    assert_eq!(wins.len(), 2);
    assert_eq!((wins[0].boot, wins[0].window.start_us, wins[0].bursts), (8, 60_000_000, 80));
    assert_eq!((wins[1].boot, wins[1].window.start_us, wins[1].bursts), (9, 0, 80));
    assert_eq!((wins[0].window.seq, wins[1].window.seq), (0, 1), "windows are counted across boots");
    assert_eq!(fired(&events).iter().map(|f| f.boot).collect::<Vec<_>>(), [8, 9]);
    assert_eq!((p.stats().restarts, p.stats().late), (1, 0), "an earlier time on a new boot is not late");
}

#[test]
fn a_full_list_ends_its_window_early_and_the_rest_of_the_stretch_gets_its_own() {
    let mut p = path::<16>();
    let mut events = feed(&mut p, 1, &hopper(9, 100, 400_000), set); // 100 bursts in one stretch of the grid
    p.finish(|e| events.push(e));
    let wins = summaries(&events);
    assert_eq!(wins.len(), 7, "six of sixteen and one of four");
    for (k, w) in wins.iter().enumerate() {
        assert_eq!(w.window.seq, k as u32);
        assert_eq!(w.bursts, if k < 6 { 16 } else { 4 });
        assert!(w.window.start_us >= 400_000 && w.window.start_us + w.window.length_us as u64 <= 800_000);
    }
    assert!(wins.windows(2).all(|w| w[1].window.start_us == w[0].window.start_us + w[0].window.length_us as u64), "no gap and no overlap");
    assert_eq!((p.stats().bursts, p.stats().late), (100, 0));
}

#[test]
fn a_windows_time_comes_from_its_best_known_record_and_the_bound_grows_with_the_distance() {
    let mut p = path::<256>();
    let list = hopper(11, 100, 1_200_000);
    // every record 4 ms sure, but the one at 1.3 s was written just after the clock was set: 500 µs
    let time = |t: u64| if t == 1_300_000 { UnitTime { uncertainty_us: Some(500), wall_us: Some(WALL + t + 900), ..set(t) } } else { set(t) };
    let mut events = feed(&mut p, 1, &list, time);
    p.finish(|e| events.push(e));
    let (d, w) = (fired(&events)[0], summaries(&events)[0]);

    // the group's first burst is 100 ms before that record: 100 ppm of 100 ms is 10 µs
    // and a little, rounded up to 11; one frame of 64 µs is how exactly a burst is timed
    assert_eq!(d.stamp, Stamp { mono_us: 1_200_000, wall_us: Some(WALL + 1_200_000 + 900), uncertainty_us: 500 + 11 + 64, source: Source::Sntp });
    assert_eq!(d.detection.evidence.provenance.time_uncertainty_us, 575);
    assert_eq!(w.stamp, d.stamp, "the window starts at its first burst here");

    // the next window has no such record: its own 4 ms
    let mut events = feed(&mut p, 1, &hopper(12, 100, 1_600_000), set);
    p.finish(|e| events.push(e));
    assert_eq!(fired(&events)[0].stamp, Stamp { mono_us: 1_600_000, wall_us: Some(WALL + 1_600_000), uncertainty_us: 4_000 + 64, source: Source::Sntp });
}

#[test]
fn a_window_whose_unit_had_no_clock_gives_a_time_with_no_estimate_and_no_bound() {
    let mut p = path::<256>();
    let mut events = feed(&mut p, 1, &hopper(13, 100, 400_000), unset);
    p.finish(|e| events.push(e));
    let d = fired(&events)[0];
    assert_eq!(d.stamp, Stamp { mono_us: 400_000, wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None });
    assert_eq!(d.stamp.interval(), None);
    assert_eq!(d.detection.evidence.provenance.time_uncertainty_us, u32::MAX, "all ones is no bound");
    // the rule still fired: what it found does not rest on the common time
    assert_eq!(d.detection.evidence.emitter.unwrap().interval_us, 4_000);

    // one record with a clock is enough for the window
    let time = |t: u64| if t == 800_000 + 40 * 4_000 { set(t) } else { unset(t) };
    let mut events = feed(&mut p, 1, &hopper(14, 100, 800_000), time);
    p.finish(|e| events.push(e));
    let s = fired(&events)[0].stamp;
    assert_eq!((s.wall_us, s.uncertainty_us), (Some(WALL + 800_000), 4_000 + 17 + 64), "160 ms away: 16 µs and a little");
}

/// A Message Pack: Basic ID, Location, System, Operator ID.
fn remote_id_pack() -> Vec<u8> {
    let header = |t: u8| (t << 4) | 2;
    let mut basic = [0u8; 25];
    basic[0] = header(0);
    basic[1] = (1 << 4) | 2;
    basic[2..8].copy_from_slice(b"SN1234");
    let mut loc = [0u8; 25];
    loc[0] = header(1);
    loc[5..9].copy_from_slice(&471_234_567i32.to_le_bytes());
    loc[9..13].copy_from_slice(&287_654_321i32.to_le_bytes());
    let mut sys = [0u8; 25];
    sys[0] = header(4);
    sys[2..6].copy_from_slice(&471_000_000i32.to_le_bytes());
    sys[6..10].copy_from_slice(&287_000_000i32.to_le_bytes());
    let mut op = [0u8; 25];
    op[0] = header(5);
    op[2..10].copy_from_slice(b"OPERATOR");
    let mut pack = vec![header(0xF), 25, 4];
    for m in [basic, loc, sys, op] {
        pack.extend_from_slice(&m);
    }
    pack
}

/// A DroneID version 2 payload with made-up values: positions in units of 1e-7 radian.
fn dji_payload() -> [u8; 91] {
    let mut b = [0u8; 91];
    (b[0], b[1], b[2]) = (88, 16, 2);
    b[7..23].copy_from_slice(b"1581F5FABC123456");
    let raw = |micro_deg: i64| ((micro_deg * 174_532_925 / 1_000_000_000) as i32).to_le_bytes();
    b[23..27].copy_from_slice(&raw(28_000_000)); // longitude
    b[27..31].copy_from_slice(&raw(47_000_000)); // latitude
    b[51..55].copy_from_slice(&raw(45_500_000)); // operator
    b[55..59].copy_from_slice(&raw(25_500_000));
    b[59..63].copy_from_slice(&raw(45_600_000)); // take-off point
    b[63..67].copy_from_slice(&raw(25_600_000));
    b[68] = 19;
    b
}

fn message<const M: usize>(p: &mut Path<M>, protocol: u8, bytes: &[u8]) -> Option<Broadcast> {
    let mut out = None;
    let body = Body::Observation(observation(Detail::Message { protocol, bytes }, 2_437_000));
    p.on_accepted(&taken(3, set(7_000_000), body), |e| match e {
        Event::Broadcast(b) => out = Some(b),
        other => panic!("{other:?}"),
    });
    out
}

#[test]
fn a_broadcast_is_decoded_and_what_it_says_of_a_person_is_left_out_unless_the_site_keeps_it() {
    let mut p = path::<16>();
    let b = message(&mut p, PROTOCOL_REMOTE_ID, &remote_id_pack()).unwrap();
    assert_eq!((b.boot, b.centre_khz), (3, 2_437_000));
    assert_eq!((b.evidence.source, b.evidence.stage), (rf_evidence::Source::RemoteId, Stage::Observation));
    assert_eq!(b.evidence.drone_position, Some(GeoE7 { lat_e7: 471_234_567, lon_e7: 287_654_321 }));
    assert!(!b.evidence.contains_personal_data(), "no identifier, no operator position");
    assert_eq!(b.stamp, Stamp { mono_us: 7_000_000, wall_us: Some(WALL + 7_000_000), uncertainty_us: 4_064, source: Source::Sntp });
    assert_eq!(b.evidence.provenance, Provenance { sensor_id: KEY, rx_time_us: 7_000_000, time_uncertainty_us: 4_064 });
    assert!(!b.evidence.integrity_verified && !b.evidence.raises_threat_alert_alone());

    let mut keeping = Path::<16>::new(Config { keep_identifying: true, ..cfg() }).unwrap();
    let b = message(&mut keeping, PROTOCOL_REMOTE_ID, &remote_id_pack()).unwrap();
    assert_eq!(b.evidence.aircraft_id.unwrap().as_bytes(), b"SN1234");
    assert_eq!(b.evidence.operator_id.unwrap().as_bytes(), b"OPERATOR");
    assert_eq!(b.evidence.operator_position, Some(GeoE7 { lat_e7: 471_000_000, lon_e7: 287_000_000 }));

    // a DroneID payload under this crate's own protocol value
    let b = message(&mut p, PROTOCOL_DJI_DRONEID, &dji_payload()).unwrap();
    assert_eq!(b.evidence.source, rf_evidence::Source::DjiDroneId);
    let at = b.evidence.drone_position.unwrap();
    assert!((at.lat_e7 - 470_000_000).abs() < 100 && (at.lon_e7 - 280_000_000).abs() < 100, "{at:?}");
    assert!(!b.evidence.contains_personal_data(), "no serial, no operator, no take-off point");
    let b = message(&mut keeping, PROTOCOL_DJI_DRONEID, &dji_payload()).unwrap();
    assert_eq!(b.evidence.aircraft_id.unwrap().as_bytes(), b"1581F5FABC123456");
    assert!(b.evidence.operator_position.is_some() && b.evidence.home_position.is_some());

    assert_eq!((p.stats().broadcasts, p.stats().undecoded, p.stats().unknown_protocol), (2, 0, 0));
}

#[test]
fn a_broadcast_that_cannot_be_read_is_counted_and_reported_as_nothing() {
    let mut p = path::<16>();
    assert_eq!(message(&mut p, PROTOCOL_REMOTE_ID, &[0x60; 25]), None, "no such message type");
    assert_eq!(message(&mut p, PROTOCOL_REMOTE_ID, &[0x02]), None, "one byte");
    let mut off_the_globe = dji_payload();
    off_the_globe[27..31].copy_from_slice(&i32::MAX.to_le_bytes());
    assert_eq!(message(&mut p, PROTOCOL_DJI_DRONEID, &off_the_globe), None);
    assert_eq!(message(&mut p, PROTOCOL_DJI_DRONEID, &dji_payload()[..40]), None, "cut short");
    assert_eq!(message(&mut p, 0, &remote_id_pack()), None);
    assert_eq!(message(&mut p, 9, &remote_id_pack()), None);
    assert_eq!((p.stats().undecoded, p.stats().unknown_protocol, p.stats().broadcasts), (4, 2, 0));
    // a pack read as the other protocol is not a frame of it
    assert_eq!(message(&mut p, PROTOCOL_DJI_DRONEID, &remote_id_pack()), None);
    assert_eq!(p.stats().undecoded, 5);
}

#[test]
fn a_message_that_holds_only_an_identifier_is_still_a_broadcast_heard() {
    let mut basic = [0u8; 25];
    (basic[0], basic[1]) = (0x02, (1 << 4) | 2);
    basic[2..8].copy_from_slice(b"SN1234");
    let mut p = path::<16>();
    let b = message(&mut p, PROTOCOL_REMOTE_ID, &basic).unwrap();
    // where and when, and that it was Remote ID; nothing of what it claimed
    assert_eq!(b.evidence, b.evidence.minimised());
    assert_eq!((b.evidence.source, b.evidence.drone_position, b.evidence.aircraft_id), (rf_evidence::Source::RemoteId, None, None));
    assert_eq!((b.centre_khz, b.stamp.wall_us), (2_437_000, Some(WALL + 7_000_000)));
    assert_eq!(p.stats().broadcasts, 1);
}

#[test]
fn a_band_aggregate_is_passed_on_with_its_time_and_a_broadcast_does_not_disturb_a_window() {
    let mut p = path::<256>();
    let mut events = feed(&mut p, 3, &hopper(15, 50, 6_800_000), set);
    let aggregate = Observation {
        gain: 2,
        uncertainty_cdb: 120,
        centre_khz: 868_300,
        width_khz: 600,
        window_us: 100_000,
        value_cdb: -9_150,
        unit: Unit::CentiDbfs,
        detail: Detail::Aggregate { peak_cdb: -4_020, occupancy_pm: 312 },
    };
    p.on_accepted(&taken(3, unset(6_900_000), Body::Observation(aggregate)), |e| events.push(e));
    assert!(message(&mut p, PROTOCOL_REMOTE_ID, &remote_id_pack()).is_some());
    assert_eq!(
        events,
        [Event::Band(Band {
            boot: 3,
            centre_khz: 868_300,
            width_khz: 600,
            window_us: 100_000,
            mean_cdb: -9_150,
            peak_cdb: -4_020,
            occupancy_pm: 312,
            unit: Unit::CentiDbfs,
            gain: 2,
            uncertainty_cdb: 120,
            stamp: Stamp { mono_us: 6_900_000, wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None },
        })]
    );
    assert_eq!((p.pending(), p.stats().aggregates, p.stats().broadcasts), (50, 1, 1));
    p.finish(|e| events.push(e));
    assert_eq!(fired(&events).len(), 1);
}

#[test]
fn a_record_of_another_sensor_is_counted_and_changes_nothing() {
    let mut p = path::<256>();
    let mut events = feed(&mut p, 1, &hopper(16, 30, 400_000), set);
    let mut other = burst(1, set(900_000), 868_000);
    other.record.header.key_ref = KEY + 1;
    p.on_accepted(&other, |e| events.push(e));
    let mut other_boot = heartbeat(77, 9_000_000, 0);
    other_boot.record.header.key_ref = KEY + 1;
    p.on_accepted(&other_boot, |e| events.push(e));
    assert!(events.is_empty());
    assert_eq!((p.pending(), p.stats().other_sensor, p.stats().restarts), (30, 2, 0));
}

#[test]
fn whatever_arrives_every_burst_is_in_one_window_or_late_and_windows_never_overlap() {
    let mut rng = Rng(0x5EED_0005);
    let mut p = path::<64>();
    let (mut boot, mut clock) = (1u32, 0u64);
    let (mut offered, mut in_windows, mut detections) = (0u64, 0u64, 0u64);
    let mut last: Option<(u32, u64)> = None; // boot, end of its last window
    let mut seq = 0u32;
    for _ in 0..200_000 {
        let mut out = Vec::new();
        match rng.below(100) {
            0 => {
                boot += 1;
                clock = rng.below(50_000);
            }
            1..=4 => p.on_accepted(&heartbeat(boot, clock + rng.below(1_000_000), rng.below(3) as u16), |e| out.push(e)),
            5 => p.finish(|e| out.push(e)),
            _ => {
                // a packet every 4 ms, now and then a pause
                clock += if rng.below(40) == 0 { rng.below(900_000) } else { 4_000 };
                // most in order, some held back by up to half a second
                let t = if rng.below(10) == 0 { clock.saturating_sub(rng.below(500_000)) } else { clock };
                // the record's time is the start of a stretch the burst lies in
                let offset = rng.below(3_000).min(t);
                let time = if rng.below(4) == 0 { unset(t - offset) } else { set(t - offset) };
                let mut record = burst(boot, time, 868_000 + rng.below(12) as u32 * 500);
                if let Body::Observation(o) = &mut record.record.body {
                    o.detail = Detail::Burst { offset_us: offset as u32, duration_us: 1_000 };
                }
                offered += 1;
                p.on_accepted(&record, |e| out.push(e));
            }
        }
        for e in out {
            match e {
                Event::Window(w) => {
                    assert_eq!(w.window.seq, seq);
                    seq += 1;
                    assert!(w.bursts >= 1 && w.bursts <= 64 && w.window.length_us as u64 <= WINDOW);
                    assert_eq!(w.window.start_us / WINDOW, (w.window.start_us + w.window.length_us as u64 - 1) / WINDOW, "inside one stretch of the grid");
                    if let Some((b, end)) = last {
                        assert!(w.boot > b || (w.boot == b && w.window.start_us >= end), "{w:?} after a window that ended at {end} in boot {b}");
                    }
                    last = Some((w.boot, w.window.start_us + w.window.length_us as u64));
                    in_windows += w.bursts as u64;
                    assert!(w.stamp.wall_us.is_some() == (w.stamp.uncertainty_us != UNBOUNDED));
                }
                Event::Detection(f) => {
                    detections += 1;
                    let w = f.detection.window;
                    assert!((w.start_us..w.start_us + w.length_us as u64).contains(&f.stamp.mono_us), "{f:?}");
                    assert_eq!(f.detection.evidence.provenance.rx_time_us, f.stamp.mono_us);
                }
                other => panic!("{other:?}"),
            }
        }
    }
    let s = p.stats();
    assert_eq!(s.bursts + s.late, offered);
    assert_eq!(in_windows + p.pending() as u64, s.bursts);
    assert_eq!((s.windows, s.detections), (seq as u64, detections));
    println!("{offered} bursts offered: {} in {} windows, {} late, {} restarts, {} firings", s.bursts, s.windows, s.late, s.restarts, s.detections);
    // the run is fixed by its seed: these are what it holds
    assert_eq!((offered, s.bursts, s.windows, s.late, s.restarts, s.detections), (187_939, 160_807, 8_827, 27_132, 1_925, 4_747));
}
