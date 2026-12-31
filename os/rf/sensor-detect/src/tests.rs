// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The path alone, on records built by hand. The transmitters are stand-ins: a hopper on
//! no known plan, with made-up channels. `tests/chain.rs` runs it behind a simulated unit.

use super::*;
use rf_evidence::{GeoE7, Stage};
use sensor_ingest::{Heartbeat, OpSet, Record, TimeSource};

const KEY: u32 = 0x005E_0A01;
const WALL: u64 = 1_800_000_000_000_000;
pub(crate) const WINDOW: u64 = 400_000;

fn cfg() -> Config {
    Config::new(KEY, 64, 100)
}

pub(crate) fn path<const M: usize>() -> Path<M> {
    Path::new(cfg()).unwrap()
}

/// A clock set from the network, 4 ms sure.
pub(crate) fn set(mono_us: u64) -> UnitTime {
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
pub(crate) fn hopper(seed: u64, packets: u64, t0: u64) -> Vec<(u64, u32)> {
    let mut rng = Rng(seed);
    (0..packets).map(|p| (t0 + p * 4_000, 868_000 + rng.below(12) as u32 * 500)).collect()
}

pub(crate) fn feed<const M: usize>(p: &mut Path<M>, boot: u32, bursts: &[(u64, u32)], time: impl Fn(u64) -> UnitTime) -> Vec<Event> {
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
    let rules = Rules { sorter: &c.sorter, elrs: &c.elrs, hopper: &c.hopper, width_outlier: c.width_outlier };
    let window = ours[0].detection.window;
    let mut direct = Vec::new();
    let prov = |t| Provenance { sensor_id: KEY, rx_time_us: t, time_uncertainty_us: 4_000 + 64 };
    spectrum_ingest::classify_window(&bursts, window, &rules, prov, |d| direct.push(d));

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
pub(crate) fn remote_id_pack() -> Vec<u8> {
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
    dji_summed(b)
}

fn dji_summed(mut b: [u8; 91]) -> [u8; 91] {
    let sum = dji_droneid_decoder::checksum(&b[..89]);
    b[89..91].copy_from_slice(&sum.to_le_bytes());
    b
}

pub(crate) fn message<const M: usize>(p: &mut Path<M>, protocol: u8, bytes: &[u8]) -> Option<Broadcast> {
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
    assert_eq!(message(&mut p, PROTOCOL_DJI_DRONEID, &dji_summed(off_the_globe)), None);
    let mut changed = dji_payload();
    changed[40] ^= 1;
    assert_eq!(message(&mut p, PROTOCOL_DJI_DRONEID, &changed), None, "a bit is not the one that was sent");
    assert_eq!(message(&mut p, PROTOCOL_DJI_DRONEID, &dji_payload()[..40]), None, "cut short");
    assert_eq!(message(&mut p, 0, &remote_id_pack()), None);
    assert_eq!(message(&mut p, 9, &remote_id_pack()), None);
    assert_eq!((p.stats().undecoded, p.stats().unknown_protocol, p.stats().broadcasts), (5, 2, 0));
    // a pack read as the other protocol is not a frame of it
    assert_eq!(message(&mut p, PROTOCOL_DJI_DRONEID, &remote_id_pack()), None);
    assert_eq!(p.stats().undecoded, 6);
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

// ---- what did not arrive

/// The same record under another number.
fn number<'a>(seq: u64, mut a: Accepted<'a>) -> Accepted<'a> {
    a.record.header.seq = seq;
    a
}

fn beat(boot: u32, seq: u64, mono_us: u64, dropped: u32, buffered: u16) -> Accepted<'static> {
    number(seq, taken(boot, set(mono_us), Body::Heartbeat(Heartbeat { dropped, buffered })))
}

fn drops(events: &[Event]) -> Vec<Dropped> {
    events.iter().filter_map(|e| if let Event::Dropped(d) = e { Some(*d) } else { None }).collect()
}

#[test]
fn a_record_number_passed_over_is_set_against_the_windows_either_side() {
    // 198 packets over two windows; three numbers are passed over inside the first
    // window, and two between the last burst of the first and the first of the second
    let link = hopper(3, 198, 8_000);
    let mut p = path::<256>();
    let mut out = Vec::new();
    for (i, &(t, khz)) in link.iter().enumerate() {
        let seq = i as u64 + if i >= 50 { 3 } else { 0 } + if t >= WINDOW { 2 } else { 0 };
        p.on_accepted(&number(seq, burst(1, set(t), khz)), |e| out.push(e));
    }
    p.finish(|e| out.push(e));
    let wins = summaries(&out);
    assert_eq!(wins.iter().map(|w| (w.bursts, w.gaps)).collect::<Vec<_>>(), [
        (98, Gaps { records_missing: 5, unit_dropped: false }),
        (100, Gaps { records_missing: 2, unit_dropped: false }),
    ]);
    // every firing says what its window says, and the rule's own account is what it
    // would be with nothing missing: the count stands beside it
    let fires = fired(&out);
    assert_eq!(fires.len(), 2);
    assert!(fires.iter().zip(&wins).all(|(f, w)| f.gaps == w.gaps && f.gaps.any() && f.detection.group.interval_us == 4_000));
    assert_eq!((p.stats().missing, p.stats().short_windows), (5, 2));

    // with every number there, nothing is said to be missing
    let mut p = path::<256>();
    let mut out = Vec::new();
    for (i, &(t, khz)) in link.iter().enumerate() {
        p.on_accepted(&number(i as u64, burst(1, set(t), khz)), |e| out.push(e));
    }
    p.finish(|e| out.push(e));
    assert!(summaries(&out).iter().all(|w| !w.gaps.any()) && fired(&out).iter().all(|f| !f.gaps.any()));
    assert_eq!((p.stats().missing, p.stats().short_windows), (0, 0));
}

#[test]
fn a_late_record_takes_its_number_back() {
    let link = hopper(4, 120, 8_000);
    let mut p = path::<256>();
    let mut out = Vec::new();
    // numbers 10, 11 and 12 are passed over
    for (i, &(t, khz)) in link.iter().enumerate().take(40) {
        let seq = i as u64 + if i >= 10 { 3 } else { 0 };
        p.on_accepted(&number(seq, burst(1, set(t), khz)), |e| out.push(e));
    }
    assert_eq!(p.stats().missing, 3);
    // 11 arrives late, a heartbeat: it was no burst, and it is no longer missing
    p.on_accepted(&beat(1, 11, 100_000, 0, 5), |e| out.push(e));
    assert_eq!(p.stats().missing, 2);
    p.finish(|e| out.push(e));
    assert_eq!(summaries(&out)[0].gaps.records_missing, 2);

    // 12 arrives after its window ended: the window's account stands, the count goes down
    p.on_accepted(&beat(1, 12, 100_000, 0, 5), |e| out.push(e));
    assert_eq!((p.stats().missing, summaries(&out).len()), (1, 1));
    // Number 10 is still missing, and was the ended window's: it is not set against the
    // next one. (Numbers 43 to 99 were never given to this path, so that one misses 57.)
    for (i, &(t, khz)) in link.iter().enumerate().skip(100) {
        p.on_accepted(&number(i as u64, burst(1, set(t), khz)), |e| out.push(e));
    }
    p.finish(|e| out.push(e));
    assert_eq!(summaries(&out)[1].gaps.records_missing, 57);
    assert_eq!(p.stats().missing, 1 + 57);
}

#[test]
fn the_count_of_missing_records_starts_at_the_first_record_seen_and_at_zero_in_a_new_boot() {
    let mut p = path::<256>();
    let mut out = Vec::new();
    // the path is set up while the unit is at record 1,000: nothing before it is missing
    p.on_accepted(&number(1_000, burst(1, set(10_000), 868_000)), |e| out.push(e));
    assert_eq!(p.stats().missing, 0);
    p.on_accepted(&number(1_002, burst(1, set(12_000), 869_000)), |e| out.push(e));
    assert_eq!(p.stats().missing, 1);
    p.on_accepted(&number(990, burst(1, set(11_000), 868_500)), |e| out.push(e));
    assert_eq!(p.stats().missing, 1, "a record from before the count began fills nothing");
    // two more are passed over, found on a heartbeat: no burst follows it in this boot
    p.on_accepted(&beat(1, 1_005, 20_000, 0, 3), |e| out.push(e));
    assert_eq!(p.stats().missing, 3);

    // the unit restarts, and the first record of the new boot to arrive is its fifth
    p.on_accepted(&number(4, burst(2, set(5_000), 868_000)), |e| out.push(e));
    assert_eq!(p.stats().missing, 3 + 4);
    p.finish(|e| out.push(e));
    let wins = summaries(&out);
    assert_eq!(wins.iter().map(|w| (w.boot, w.gaps.records_missing)).collect::<Vec<_>>(), [(1, 3), (2, 4)], "what the old boot missed is not the new boot's");
}

#[test]
fn a_heartbeat_that_counts_dropped_observations_names_the_stretch_they_were_made_in() {
    let mut p = path::<256>();
    let mut out = Vec::new();
    let mut seq = 0u64;
    let mut send = |p: &mut Path<256>, out: &mut Vec<Event>, a: Accepted<'static>| {
        p.on_accepted(&number(seq, a), |e| out.push(e));
        seq += 1;
    };
    // the unit is behind: at 1.0 s it is sending what it observed at 0.7 s
    send(&mut p, &mut out, burst(1, set(700_000), 868_000));
    send(&mut p, &mut out, heartbeat(1, 1_000_000, 40));
    assert!(drops(&out).is_empty(), "a count of zero is nothing to report");
    send(&mut p, &mut out, burst(1, set(1_650_000), 868_500));
    // at 2.0 s its count is 7: what it dropped since 1.0 s it had observed after 0.7 s
    send(&mut p, &mut out, taken(1, set(2_000_000), Body::Heartbeat(Heartbeat { dropped: 7, buffered: 64 })));
    let first = drops(&out)[0];
    assert_eq!((first.boot, first.from_us, first.until_us, first.observations), (1, 700_000, 2_000_000, 7));
    assert_eq!((first.stamp.wall_us, first.stamp.uncertainty_us), (Some(WALL + 2_000_000), 4_000 + 64));

    // the same count again is nothing new
    send(&mut p, &mut out, taken(1, set(3_000_000), Body::Heartbeat(Heartbeat { dropped: 7, buffered: 10 })));
    assert_eq!(drops(&out).len(), 1);
    send(&mut p, &mut out, burst(1, set(3_400_000), 869_000));
    // three more by 4.0 s: observed after 1.65 s, the newest sent before the heartbeat at 3.0 s
    send(&mut p, &mut out, taken(1, set(4_000_000), Body::Heartbeat(Heartbeat { dropped: 10, buffered: 64 })));
    let second = drops(&out)[1];
    assert_eq!((second.from_us, second.until_us, second.observations), (1_650_000, 4_000_000, 3));
    assert_eq!(p.stats().unit_dropped, 10);

    // which windows a report may have cost
    let window = |start_us: u64| WindowRef { seq: 0, start_us, length_us: WINDOW as u32 };
    assert!(!first.covers(1, &window(0)) && first.covers(1, &window(400_000)) && first.covers(1, &window(2_000_000)));
    assert!(!first.covers(1, &window(2_400_000)) && !first.covers(2, &window(800_000)), "after the stretch, and another boot's clock");

    // The link swaps two records: an observation made at 4.9 s arrives before the
    // heartbeat of 4.5 s that was sent before it. It was not sent before that heartbeat,
    // so it does not narrow the stretch of what was dropped after it.
    p.on_accepted(&number(8, burst(1, set(4_900_000), 869_500)), |e| out.push(e));
    p.on_accepted(&beat(1, 7, 4_500_000, 10, 64), |e| out.push(e));
    p.on_accepted(&beat(1, 9, 5_500_000, 12, 64), |e| out.push(e));
    let third = drops(&out)[2];
    assert_eq!((third.from_us, third.until_us, third.observations), (3_400_000, 5_500_000, 2));

    // an older heartbeat that arrives late says less than is known, and changes nothing
    p.on_accepted(&beat(1, 1, 1_000_000, 0, 40), |e| out.push(e));
    assert_eq!((drops(&out).len(), p.stats().unit_dropped), (3, 12));
}

#[test]
fn the_first_heartbeat_of_a_boot_counts_from_zero_and_from_the_boots_start() {
    let mut p = path::<256>();
    let mut out = Vec::new();
    p.on_accepted(&beat(1, 0, 900_000, 4, 64), |e| out.push(e));
    p.on_accepted(&beat(1, 1, 1_900_000, 9, 64), |e| out.push(e));
    // the unit restarts: its count is its own, and lower
    p.on_accepted(&beat(2, 0, 300_000, 2, 64), |e| out.push(e));
    let got: Vec<_> = drops(&out).iter().map(|d| (d.boot, d.from_us, d.until_us, d.observations)).collect();
    assert_eq!(got, [(1, 0, 900_000, 4), (1, 0, 1_900_000, 5), (2, 0, 300_000, 2)], "no observation was sent, so nothing narrows the stretch");
    assert_eq!(p.stats().unit_dropped, 11);
}

#[test]
fn a_window_that_ends_after_the_units_report_says_so_itself() {
    let link = hopper(5, 398, 1_208_000);
    let mut p = path::<256>();
    let mut out = Vec::new();
    let mut seq = 0u64;
    // the unit is a second behind: while the node is still taking the bursts of 1.2 s,
    // a heartbeat made at 2.0 s says five observations were dropped
    for &(t, khz) in &link[..50] {
        p.on_accepted(&number(seq, burst(1, set(t), khz)), |e| out.push(e));
        seq += 1;
    }
    p.on_accepted(&beat(1, seq, 2_000_000, 5, 64), |e| out.push(e));
    seq += 1;
    for &(t, khz) in &link[50..] {
        p.on_accepted(&number(seq, burst(1, set(t), khz)), |e| out.push(e));
        seq += 1;
    }
    p.finish(|e| out.push(e));
    let report = drops(&out)[0];
    assert_eq!((report.from_us, report.until_us), (0, 2_000_000));
    let wins = summaries(&out);
    // windows from 1.2 s to 2.8 s; those that begin by 2.0 s overlap the stretch
    assert_eq!(
        wins.iter().map(|w| (w.window.start_us, w.gaps.unit_dropped)).collect::<Vec<_>>(),
        [(1_200_000, true), (1_600_000, true), (2_000_000, true), (2_400_000, false)]
    );
    assert!(wins.iter().all(|w| w.gaps.unit_dropped == report.covers(1, &w.window) && w.gaps.records_missing == 0));
    assert!(fired(&out).iter().zip(&wins).all(|(f, w)| f.gaps == w.gaps));
    assert_eq!(p.stats().short_windows, 3);

    // a window that had ended before the report came does not say so: the report does
    let mut p = path::<256>();
    let mut out = Vec::new();
    for (i, &(t, khz)) in link.iter().enumerate() {
        p.on_accepted(&number(i as u64, burst(1, set(t), khz)), |e| out.push(e));
    }
    p.on_accepted(&beat(1, 398, 3_300_000, 5, 0), |e| out.push(e));
    let report = drops(&out)[0];
    let wins = summaries(&out);
    assert!(wins.iter().all(|w| report.covers(1, &w.window)));
    // (the heartbeat also ended the last window, which therefore knew)
    assert_eq!(wins.iter().map(|w| w.gaps.any()).collect::<Vec<_>>(), [false, false, false, true]);
}

// ---- bursts that come as a list

/// One record with `bursts` as a list: its time is the first burst's start, and each
/// burst states its start from there.
fn list<'a>(boot: u32, time: UnitTime, bursts: &[(u64, u32)], packed: &'a mut [u8]) -> Accepted<'a> {
    use sensor_ingest::{BurstList, ListedBurst};
    let t0 = bursts[0].0;
    let listed: Vec<ListedBurst> = bursts
        .iter()
        .map(|&(t, khz)| ListedBurst { offset_us: (t - t0) as u32, duration_us: 1_000, centre_khz: khz, width_khz: 500, value_cdb: -6_200 })
        .collect();
    let stretch = (bursts.last().unwrap().0 - t0) as u32 + 1_000;
    let whole = Observation { window_us: stretch, ..observation(Detail::Bursts(BurstList::pack(&listed, packed).unwrap()), 870_750) };
    taken(boot, time, Body::Observation(whole))
}

/// The bursts in records of `per_record`, numbered from zero.
fn feed_lists<const M: usize>(p: &mut Path<M>, bursts: &[(u64, u32)], per_record: usize) -> Vec<Event> {
    let mut out = Vec::new();
    for (seq, chunk) in bursts.chunks(per_record).enumerate() {
        let mut packed = [0u8; sensor_ingest::MAX_LISTED_BURSTS * sensor_ingest::LISTED_BURST_LEN];
        p.on_accepted(&number(seq as u64, list(1, set(chunk[0].0), chunk, &mut packed)), |e| out.push(e));
    }
    p.finish(|e| out.push(e));
    out
}

#[test]
fn bursts_in_lists_say_what_the_same_bursts_say_one_record_each() {
    // 500 packets: five windows and the first two packets of a sixth
    let link = hopper(9, 500, 8_000);
    let mut alone = path::<256>();
    let mut singles = Vec::new();
    for (i, &(t, khz)) in link.iter().enumerate() {
        alone.on_accepted(&number(i as u64, burst(1, set(t), khz)), |e| singles.push(e));
    }
    alone.finish(|e| singles.push(e));
    assert_eq!((fired(&singles).len(), summaries(&singles).len()), (5, 6));

    for per_record in [2usize, 7, 16, 28] {
        let mut p = path::<256>();
        let lists = feed_lists(&mut p, &link, per_record);
        // what the rules say, of which window, and when
        let said = |events: &[Event]| fired(events).iter().map(|f| (f.detection.window, f.detection.group, f.detection.evidence.emitter, f.stamp.mono_us, f.stamp.wall_us, f.gaps)).collect::<Vec<_>>();
        assert_eq!(said(&lists), said(&singles), "{per_record} to a record");
        let counted = |events: &[Event]| summaries(events).iter().map(|w| (w.window, w.bursts, w.groups, w.unassigned, w.detections, w.gaps)).collect::<Vec<_>>();
        assert_eq!(counted(&lists), counted(&singles), "{per_record} to a record");
        // A window's time comes from a record: with lists that record may have begun
        // before the window did, and the bound grows by what the clock may have drifted
        // since. 28 packets are 108 ms, at 100 parts in a million 11 µs.
        for (a, b) in fired(&lists).iter().zip(fired(&singles)) {
            let wider = a.stamp.uncertainty_us - b.stamp.uncertainty_us;
            assert!(wider <= (per_record as u64 - 1) * 4_000 / 10_000 + 1, "{per_record} to a record: {wider} µs wider");
            assert_eq!(a.detection.evidence.provenance.time_uncertainty_us as u64, a.stamp.uncertainty_us);
        }
        let (s, t) = (p.stats(), alone.stats());
        assert_eq!(s.lists, link.len().div_ceil(per_record) as u64);
        assert_eq!(Stats { lists: 0, ..s }, t, "nothing else is counted differently");
    }
}

#[test]
fn a_list_is_not_held_to_one_window_and_fills_as_many_as_its_bursts_reach() {
    // 28 bursts 40 ms apart in one record: 1.08 s, over three stretches of the grid
    let spread: Vec<(u64, u32)> = (0..28u64).map(|n| (390_000 + n * 40_000, 868_000 + (n % 5) as u32 * 500)).collect();
    let mut p = path::<256>();
    let out = feed_lists(&mut p, &spread, 28);
    assert_eq!(summaries(&out).iter().map(|w| (w.window.start_us, w.bursts)).collect::<Vec<_>>(), [(0, 1), (400_000, 10), (800_000, 10), (1_200_000, 7)]);
    assert_eq!((p.stats().lists, p.stats().bursts, p.stats().late, p.stats().windows), (1, 28, 0, 4));

    // with room for four bursts a window, the one record ends seven windows
    let mut p = path::<4>();
    let mut out = Vec::new();
    let mut packed = [0u8; sensor_ingest::MAX_LISTED_BURSTS * sensor_ingest::LISTED_BURST_LEN];
    let close: Vec<(u64, u32)> = (0..28u64).map(|n| (10_000 + n * 1_000, 868_000)).collect();
    p.on_accepted(&list(1, set(10_000), &close, &mut packed), |e| out.push(e));
    assert_eq!((summaries(&out).len(), p.pending(), p.stats().bursts), (7, 0, 28));

    // a list whose first bursts are for a window already ended: those are late, the rest are used
    let mut p = path::<256>();
    let mut out = Vec::new();
    p.on_accepted(&number(0, burst(1, set(500_000), 868_000)), |e| out.push(e));
    p.on_accepted(&number(1, burst(1, set(900_000), 868_000)), |e| out.push(e));
    let mut packed = [0u8; sensor_ingest::MAX_LISTED_BURSTS * sensor_ingest::LISTED_BURST_LEN];
    let straggling = [(700_000, 868_500), (790_000, 869_000), (910_000, 869_500), (1_300_000, 870_000)];
    p.on_accepted(&number(2, list(1, set(700_000), &straggling, &mut packed)), |e| out.push(e));
    p.finish(|e| out.push(e));
    assert_eq!(summaries(&out).iter().map(|w| (w.window.start_us, w.bursts)).collect::<Vec<_>>(), [(400_000, 1), (800_000, 2), (1_200_000, 1)]);
    assert_eq!((p.stats().late, p.stats().bursts), (2, 4));
}

#[test]
fn a_record_missing_before_a_list_is_set_against_the_window_of_the_lists_first_burst() {
    // records 0 and 1 are single bursts in the first window; number 2 never arrives;
    // number 3 is a list that begins in the first window and ends in the third
    let mut p = path::<256>();
    let mut out = Vec::new();
    p.on_accepted(&number(0, burst(1, set(100_000), 868_000)), |e| out.push(e));
    p.on_accepted(&number(1, burst(1, set(200_000), 868_500)), |e| out.push(e));
    let mut packed = [0u8; sensor_ingest::MAX_LISTED_BURSTS * sensor_ingest::LISTED_BURST_LEN];
    let long = [(300_000, 869_000), (500_000, 869_500), (900_000, 870_000)];
    p.on_accepted(&number(3, list(1, set(300_000), &long, &mut packed)), |e| out.push(e));
    p.finish(|e| out.push(e));
    // The unit sends its oldest first: what record 2 held was made before the list's
    // first burst, so it is the first window that may be short. The later windows got
    // every burst the list had for them.
    assert_eq!(summaries(&out).iter().map(|w| (w.bursts, w.gaps.records_missing)).collect::<Vec<_>>(), [(3, 1), (1, 0), (1, 0)]);
    assert_eq!((p.stats().missing, p.stats().short_windows), (1, 1));

    // a list that is itself missing is one record missing, however many bursts it held
    let link = hopper(4, 96, 8_000);
    let mut p = path::<256>();
    let mut out = Vec::new();
    for (seq, chunk) in link.chunks(16).enumerate().filter(|(seq, _)| *seq != 2) {
        let mut packed = [0u8; sensor_ingest::MAX_LISTED_BURSTS * sensor_ingest::LISTED_BURST_LEN];
        p.on_accepted(&number(seq as u64, list(1, set(chunk[0].0), chunk, &mut packed)), |e| out.push(e));
    }
    p.finish(|e| out.push(e));
    assert_eq!(summaries(&out).iter().map(|w| (w.bursts, w.gaps.records_missing)).collect::<Vec<_>>(), [(80, 1)]);
}


// ---- since when what is known of the unit is whole

/// A span 6 MHz wide, on air for the whole of the window of 400 ms that began at
/// `mono_us`, as record `seq`.
fn span(boot: u32, seq: u64, time: UnitTime, centre_khz: u32) -> Accepted<'static> {
    let detail = Detail::Span { above_floor_cdb: 2_000, on_air_pm: Some(1_000), clipped: false, starts: 0, period_us: None };
    let o = Observation { gain: 1, uncertainty_cdb: 150, centre_khz, width_khz: 6_000, window_us: WINDOW as u32, value_cdb: -6_200, unit: Unit::CentiDbm, detail };
    number(seq, taken(boot, time, Body::Observation(o)))
}

/// What the path said of a span that stays on air: (boot, window it fired on, first
/// seen, whole since), on the unit's clock.
fn stays(events: &[Event]) -> Vec<(u32, u64, u64, u64)> {
    events.iter().filter_map(|e| if let Event::Steady(s) = e { Some((s.boot, s.stamp.mono_us, s.first_seen.mono_us, s.whole_since.mono_us)) } else { None }).collect()
}

const CARRIER: u32 = 5_800_000;

fn send(p: &mut Path<64>, a: Accepted<'_>) -> Vec<Event> {
    let mut events = Vec::new();
    p.on_accepted(&a, |e| events.push(e));
    events
}

/// The carrier's record of the window that began at `k` windows, under the next number.
fn carrier_window(p: &mut Path<64>, boot: u32, seq: &mut u64, k: u64) -> Vec<Event> {
    *seq += 1;
    send(p, span(boot, *seq, set(k * WINDOW), CARRIER))
}

#[test]
fn what_is_known_of_a_unit_is_whole_only_since_the_last_thing_that_went_missing() {
    let mut p = path::<64>();
    // The first record this path sees is the unit's 40th, made at 0.1 s: what the unit
    // measured before it is not known here.
    send(&mut p, beat(1, 40, 100_000, 0, 0));
    let stays_at = |p: &mut Path<64>, seq: &mut u64, k: u64| stays(&carrier_window(p, 1, seq, k));
    // a carrier in the windows from 0.4 s on, a record each
    let mut seq = 40;
    assert_eq!(stays_at(&mut p, &mut seq, 1), []);
    assert_eq!(stays_at(&mut p, &mut seq, 2), []);
    // the third window in a row: first seen at 0.4 s, and whole since the first record
    let events = carrier_window(&mut p, 1, &mut seq, 3);
    assert_eq!(stays(&events), [(1, 3 * WINDOW, WINDOW, 100_000)]);
    // both carried from this record's time, 0.8 s and 1.1 s back: the bound grows by what an
    // oscillator 100 ppm slow can have mismeasured of that, rounded up
    let Some(Event::Steady(s)) = events.last() else { panic!() };
    assert_eq!((s.stamp.wall_us, s.stamp.uncertainty_us), (Some(WALL + 3 * WINDOW), 4_000 + 64));
    assert_eq!((s.first_seen.wall_us, s.first_seen.uncertainty_us, s.first_seen.source), (Some(WALL + WINDOW), 4_000 + 81 + 64, Source::Sntp));
    assert_eq!((s.whole_since.wall_us, s.whole_since.uncertainty_us), (Some(WALL + 100_000), 4_000 + 111 + 64));
    assert_eq!(s.detection.found.first_seen_us, WINDOW, "the detection keeps the unit's own clock");

    // The record of the window at 1.6 s never comes: the next one passes its number over.
    // The node counts from one again, and nothing before 2.0 s is whole.
    seq += 1;
    for k in [5, 6] {
        assert_eq!(stays_at(&mut p, &mut seq, k), []);
    }
    assert_eq!(stays_at(&mut p, &mut seq, 7), [(1, 7 * WINDOW, 5 * WINDOW, 5 * WINDOW)]);
    assert_eq!(p.stats().missing, 1);

    // A heartbeat made at 3.1 s says the unit dropped three observations. Which, it
    // does not say: the span goes on being followed, and nothing before 3.1 s is whole.
    seq += 1;
    send(&mut p, beat(1, seq, 3_100_000, 3, 0));
    assert_eq!(stays_at(&mut p, &mut seq, 8), [(1, 8 * WINDOW, 5 * WINDOW, 3_100_000)]);
    // a heartbeat that states the same count again changes nothing
    seq += 1;
    send(&mut p, beat(1, seq, 3_500_000, 3, 0));
    assert_eq!(stays_at(&mut p, &mut seq, 9), [(1, 9 * WINDOW, 5 * WINDOW, 3_100_000)]);

    // Eight more spans in one window: the path follows eight in all, so the last of
    // them is passed on unfollowed. Had it been there before, nobody followed it.
    for n in 0..8u32 {
        seq += 1;
        send(&mut p, span(1, seq, set(10 * WINDOW), 5_820_000 + n * 20_000));
    }
    assert_eq!(p.stats().unfollowed_spans, 1);
    assert_eq!(stays_at(&mut p, &mut seq, 10), [(1, 10 * WINDOW, 5 * WINDOW, 10 * WINDOW)]);

    assert_eq!(stays_at(&mut p, &mut seq, 11), [(1, 11 * WINDOW, 5 * WINDOW, 10 * WINDOW)]);
    // A span for a window before one already taken is counted and not followed: what
    // is known is whole only since the newest window that had been taken, at 4.4 s.
    seq += 1;
    send(&mut p, span(1, seq, set(4 * WINDOW), 5_700_000));
    assert_eq!(p.stats().late_spans, 1);
    assert_eq!(stays_at(&mut p, &mut seq, 12), [(1, 12 * WINDOW, 5 * WINDOW, 11 * WINDOW)]);

    // A heartbeat made at 5.5 s counts two more dropped. The record of the window at
    // 5.2 s comes after it, a number passed over before it: that record was made
    // earlier than the heartbeat, and what is known does not become whole any sooner.
    seq += 1;
    send(&mut p, beat(1, seq, 5_500_000, 5, 0));
    seq += 1;
    assert_eq!(stays_at(&mut p, &mut seq, 13), [(1, 13 * WINDOW, 5 * WINDOW, 5_500_000)]);

    // The unit restarts. Its new boot's first record was made at 2 ms of a new clock;
    // the carrier is in its first whole window, and was not seen to come on air.
    send(&mut p, beat(2, 0, 2_000, 0, 0));
    let mut seq2 = 0;
    let mut fired = Vec::new();
    for k in 1..=3u64 {
        seq2 += 1;
        fired.extend(stays(&send(&mut p, span(2, seq2, set(k * WINDOW), CARRIER))));
    }
    assert_eq!(fired, [(2, 3 * WINDOW, WINDOW, 2_000)]);

    // A unit whose clock was never set: the same figures on its own clock, and no
    // estimate of common time for any of the three.
    let mut p = path::<64>();
    let mut events = Vec::new();
    for k in 0..3u64 {
        p.on_accepted(&span(1, k, unset(k * WINDOW), CARRIER), |e| events.push(e));
    }
    let Some(Event::Steady(s)) = events.last() else { panic!("the rule fires whatever the clock") };
    assert_eq!((s.first_seen.mono_us, s.whole_since.mono_us), (0, 0));
    for stamp in [s.stamp, s.first_seen, s.whole_since] {
        assert_eq!((stamp.wall_us, stamp.uncertainty_us, stamp.source), (None, UNBOUNDED, Source::None));
    }
}

#[test]
fn a_late_record_that_was_the_last_one_missing_leaves_nothing_missing() {
    let missing = |late: bool| {
        let mut p = path::<256>();
        let mut out = Vec::new();
        for (i, &(t, khz)) in hopper(4, 40, 8_000).iter().enumerate() {
            p.on_accepted(&number(i as u64, burst(1, set(t), khz)), |e| out.push(e));
        }
        // number 40 is passed over after the last burst, and comes after 41
        p.on_accepted(&beat(1, 41, 200_000, 0, 5), |e| out.push(e));
        if late {
            p.on_accepted(&beat(1, 40, 190_000, 0, 5), |e| out.push(e));
        }
        p.finish(|e| out.push(e));
        summaries(&out)[0].gaps.records_missing
    };
    assert_eq!((missing(false), missing(true)), (1, 0));
}

#[test]
fn a_stretch_and_a_window_share_a_moment_only_where_both_have_one() {
    // the stretch has its last microsecond, the window does not have its end
    assert!(overlaps(10, 20, 20, 30) && !overlaps(10, 20, 21, 30));
    assert!(overlaps(29, 40, 20, 30) && !overlaps(30, 40, 20, 30));
    // a window of no length is its first microsecond
    assert!(overlaps(10, 20, 20, 20) && overlaps(20, 30, 20, 20) && !overlaps(21, 30, 20, 20));
}
