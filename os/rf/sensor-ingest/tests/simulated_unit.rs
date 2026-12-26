// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The table against a simulated sensor unit (backlog I-1, first validation level).
//!
//! `Unit` stands in for a sensor: it numbers its records as the telemetry contract says
//! and writes them with this crate's own `encode`. **No unit firmware exists**, so this
//! shows the table against the layout, not against a device. The limits are made up:
//! the contract leaves them to bench measurement.

use sensor_ingest::*;

const LIMITS: Limits = Limits { max_record: 320, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3_000_000, max_time_uncertainty_us: 50_000 };
const KEY_A: u32 = 0xA11C_E001;
const KEY_B: u32 = 0xB0B0_0002;
const ENROLLED: [u8; 32] = [0x3C; 32];
const SECOND: u64 = 1_000_000;

struct Unit {
    key: u32,
    boot: u32,
    seq: u64,
    mono_us: u64,
    time: (Option<u64>, Option<u32>, TimeSource),
    measurement: [u8; 32],
}

impl Unit {
    fn new(key: u32) -> Unit {
        Unit { key, boot: 1, seq: 0, mono_us: 0, time: (Some(1_800_000_000_000_000), Some(4_000), TimeSource::Sntp), measurement: ENROLLED }
    }

    /// The next record, numbered and timed by the unit.
    fn send(&mut self, body: Body<'_>) -> Vec<u8> {
        let header = Header {
            minor: 0,
            key_ref: self.key,
            boot: self.boot,
            seq: self.seq,
            time: UnitTime { mono_us: self.mono_us, wall_us: self.time.0.map(|w| w + self.mono_us), uncertainty_us: self.time.1, source: self.time.2 },
        };
        self.seq += 1;
        self.mono_us += 10_000;
        let mut buf = [0u8; MAX_RECORD];
        let n = encode(&Record { header, body }, &mut buf).expect("the record fits the layout");
        buf[..n].to_vec()
    }

    fn boot_report(&mut self, reason: Reason) -> Vec<u8> {
        let m = self.measurement;
        self.send(Body::Boot(BootReport { firmware_version: 0x0001_0000, version_counter: 3, measurement: m, reason }))
    }
    fn heartbeat(&mut self, dropped: u32) -> Vec<u8> {
        self.send(Body::Heartbeat(Heartbeat { dropped, buffered: 0 }))
    }
    fn health(&mut self, conditions: OpSet) -> Vec<u8> {
        self.send(Body::Health(Health { conditions, temperature_dc: 412, band_plan: 2, gain_mode: 1 }))
    }
    fn aggregate(&mut self) -> Vec<u8> {
        self.send(Body::Observation(band(Detail::Aggregate { peak_cdb: -7_000, occupancy_pm: 12 })))
    }
    fn restart(&mut self, reason: Reason) -> Vec<u8> {
        self.boot += 1;
        self.seq = 0;
        self.mono_us = 0;
        self.boot_report(reason)
    }
}

fn band(detail: Detail<'_>) -> Observation<'_> {
    Observation { gain: 1, uncertainty_cdb: 200, centre_khz: 868_300, width_khz: 600, window_us: 1_000_000, value_cdb: -10_400, unit: Unit2::CentiDbfs, detail }
}
use sensor_ingest::Unit as Unit2;

fn table() -> Ingest<2> {
    let mut t = Ingest::new(LIMITS).unwrap();
    assert!(t.enroll(0, KEY_A, Some(ENROLLED), 0));
    assert!(t.enroll(1, KEY_B, Some(ENROLLED), 0));
    t
}

fn taken<'a>(v: Verdict<'a>) -> Accepted<'a> {
    match v {
        Verdict::Accepted(a) => a,
        Verdict::Refused(why) => panic!("refused: {why:?}"),
    }
}

/// What a taken record did, without the record: for a record that does not outlive the call.
struct Took {
    new_boot: bool,
    raised: OpSet,
}

fn took(v: Verdict<'_>) -> Took {
    let a = taken(v);
    Took { new_boot: a.new_boot, raised: a.raised }
}

fn refused(v: Verdict<'_>) -> Refusal {
    match v {
        Verdict::Refused(why) => why,
        Verdict::Accepted(a) => panic!("taken: {:?}", a.record.header),
    }
}

#[test]
fn an_ordinary_hour_is_taken_whole_and_shows_no_condition() {
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    let first = took(t.on_record(0, &unit.boot_report(Reason::PowerOn), 0));
    assert!(first.new_boot);
    assert_eq!(first.raised, OpSet::EMPTY, "the first boot heard is not a restart");
    let mut sent = 1u64;
    for s in 0..3_600u64 {
        let now = s * SECOND;
        // each second: a heartbeat, four band aggregates, a burst and a broadcast message
        let mut records = vec![unit.heartbeat(0)];
        records.extend((0..4).map(|_| unit.aggregate()));
        records.push(unit.send(Body::Observation(band(Detail::Burst { offset_us: 1_000, duration_us: 4_000 }))));
        records.push(unit.send(Body::Observation(band(Detail::Message { protocol: 1, bytes: &[0x12; 25] }))));
        if s % 10 == 0 {
            records.push(unit.health(OpSet::EMPTY));
        }
        for (i, r) in records.iter().enumerate() {
            let a = taken(t.on_record(0, r, now + i as u64 * 100_000));
            assert_eq!(a.raised, OpSet::EMPTY);
            assert_eq!(Ok(a.record), decode(r), "what is handed on is what the record holds");
        }
        sent += records.len() as u64;
        t.tick(now, |slot| assert_eq!(slot, 1, "only the sensor that never spoke is silent"));
    }
    let stats = t.stats(0);
    assert_eq!(sent, 25_561);
    assert_eq!(stats, Stats { accepted: sent, ..Stats::default() });
    assert_eq!(t.conditions(0), OpSet::EMPTY);
    assert_eq!(t.take_events(0), OpSet::EMPTY);
    assert_eq!((t.boot(0), t.restart_reason(0)), (Some(1), Some(Reason::PowerOn)));
    assert_eq!(t.conditions(1), OpSet::of(Op::Silent));
}

#[test]
fn a_recording_played_again_is_refused_whole_and_changes_nothing() {
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    let mut recording = vec![unit.boot_report(Reason::PowerOn)];
    recording.extend((0..150).map(|_| unit.aggregate()));
    for (i, r) in recording.iter().enumerate() {
        taken(t.on_record(0, r, i as u64 * 100_000));
    }
    let (stats, conditions, boot) = (t.stats(0), t.conditions(0), t.boot(0));

    let mut duplicate = 0;
    for (i, r) in recording.iter().enumerate() {
        match refused(t.on_record(0, r, 20 * SECOND + i as u64 * 100_000)) {
            Refusal::Duplicate => duplicate += 1,
            Refusal::TooOld => {}
            other => panic!("{other:?}"),
        }
    }
    // The last 64 are remembered one by one; older ones are refused for their age.
    assert_eq!(duplicate, REPLAY_WINDOW);
    assert_eq!(t.stats(0), Stats { replayed: recording.len() as u64, ..stats });
    assert_eq!((t.conditions(0), t.boot(0)), (conditions, boot));
    // 151 refusals show once.
    assert_eq!(t.take_events(0), OpSet::of(Op::TelemetryRefused));
    assert_eq!(t.take_events(0), OpSet::EMPTY);
    // And the unit's next record is still taken.
    taken(t.on_record(0, &unit.aggregate(), 60 * SECOND));
}

#[test]
fn records_out_of_order_are_taken_inside_the_window_and_refused_beyond_it() {
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    let records: Vec<_> = (0..=100).map(|_| unit.aggregate()).collect();
    let (far, near) = (20usize, 90usize);
    for (i, r) in records.iter().enumerate() {
        if i != far && i != near {
            taken(t.on_record(0, r, i as u64 * 100_000));
        }
    }
    assert_eq!(t.stats(0).missing, 2);
    // Ten behind the highest: taken, once.
    taken(t.on_record(0, &records[near], 11 * SECOND));
    assert_eq!(refused(t.on_record(0, &records[near], 11 * SECOND)), Refusal::Duplicate);
    // Eighty behind: refused, though it was never seen. The schema's OP-02 says so:
    // "a replayed or out-of-order record was refused".
    assert_eq!(refused(t.on_record(0, &records[far], 11 * SECOND)), Refusal::TooOld);
    assert_eq!(t.stats(0).missing, 1);
    assert_eq!(t.stats(0).accepted, 100);

    // The edge: exactly 63 behind is taken, 64 behind is not.
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    let records: Vec<_> = (0..=64).map(|_| unit.aggregate()).collect();
    taken(t.on_record(0, &records[64], 0));
    taken(t.on_record(0, &records[1], 0));
    assert_eq!(refused(t.on_record(0, &records[0], 0)), Refusal::TooOld);
}

#[test]
fn after_a_restart_the_earlier_boot_is_refused_and_the_restart_shows_once() {
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    let earlier: Vec<_> = [unit.boot_report(Reason::PowerOn), unit.aggregate(), unit.aggregate()].into();
    for r in &earlier {
        taken(t.on_record(0, r, 0));
    }
    let a = took(t.on_record(0, &unit.restart(Reason::Watchdog), SECOND));
    assert!(a.new_boot);
    assert_eq!(a.raised, OpSet::of(Op::Restarted));
    assert_eq!((t.boot(0), t.restart_reason(0), t.stats(0).restarts), (Some(2), Some(Reason::Watchdog), 1));
    assert_eq!(t.take_events(0), OpSet::of(Op::Restarted));

    // Sequence numbers start again: the new boot's number 1 is not the old boot's.
    taken(t.on_record(0, &unit.aggregate(), SECOND));
    for r in &earlier {
        assert_eq!(refused(t.on_record(0, r, 2 * SECOND)), Refusal::OldBoot { boot: 1 });
    }
    assert_eq!(t.take_events(0), OpSet::of(Op::TelemetryRefused));

    // A restart whose boot report was lost still shows, with no reason until one comes.
    unit.boot += 1;
    unit.seq = 5;
    let a = took(t.on_record(0, &unit.aggregate(), 3 * SECOND));
    assert!(a.new_boot && a.raised.contains(Op::Restarted));
    assert_eq!((t.boot(0), t.restart_reason(0)), (Some(3), None));
}

#[test]
fn a_record_that_names_another_sensor_is_refused_where_it_arrived() {
    let (mut t, mut a, mut b) = (table(), Unit::new(KEY_A), Unit::new(KEY_B));
    taken(t.on_record(0, &a.boot_report(Reason::PowerOn), 0));
    let from_b = b.boot_report(Reason::PowerOn);
    let before = (t.stats(0), t.boot(0));
    assert_eq!(refused(t.on_record(0, &from_b, 0)), Refusal::WrongSensor { named: KEY_B });
    assert_eq!((Stats { wrong_sensor: 0, ..t.stats(0) }, t.boot(0)), before);
    assert_eq!(t.take_events(0), OpSet::of(Op::TelemetryRefused));
    // It was not used up: through its own sensor's channel it is taken.
    taken(t.on_record(1, &from_b, 0));
    assert_eq!(t.take_events(1), OpSet::EMPTY);
}

#[test]
fn a_flood_is_held_to_the_rate_and_costs_another_sensor_nothing() {
    let (mut t, mut loud, mut quiet) = (table(), Unit::new(KEY_A), Unit::new(KEY_B));
    let mut quiet_sent = 0;
    // Ten seconds: one sensor sends 2,000 records a second, the other five.
    for ms in 0..10_000u64 {
        let now = ms * 1_000;
        for _ in 0..2 {
            let _ = t.on_record(0, &loud.aggregate(), now);
        }
        if ms % 200 == 0 {
            taken(t.on_record(1, &quiet.aggregate(), now));
            quiet_sent += 1;
        }
    }
    let s = t.stats(0);
    // What passes is the burst and the rate over the ten seconds, and no more.
    let allowed = LIMITS.burst as u64 + 10 * LIMITS.rate_per_s as u64;
    assert_eq!(s.accepted + s.over_rate, 20_000);
    println!("flood: {} taken, {} refused; the other sensor's {quiet_sent} all taken", s.accepted, s.over_rate);
    assert!(s.accepted <= allowed, "{} taken, {allowed} allowed", s.accepted);
    assert_eq!((s.accepted, s.over_rate), (519, 19_481), "the figures in the README: the burst, and the rate over 9.999 s");
    assert_eq!(t.take_events(0), OpSet::of(Op::RecordsDropped), "19,481 refusals show once");
    assert_eq!(t.stats(1), Stats { accepted: quiet_sent, ..Stats::default() });
    assert_eq!(t.take_events(1), OpSet::EMPTY);

    // After a quiet second the loud sensor is taken again.
    taken(t.on_record(0, &loud.aggregate(), 11 * SECOND));
}

#[test]
fn a_record_over_the_size_limit_is_refused_unread_and_spends_no_rate() {
    let small = Limits { max_record: 200, ..LIMITS };
    let (mut t, mut unit) = (Ingest::<1>::new(small).unwrap(), Unit::new(KEY_A));
    t.enroll(0, KEY_A, None, 0);
    let big = unit.send(Body::Observation(band(Detail::Message { protocol: 1, bytes: &[9; MAX_MESSAGE] })));
    assert!(big.len() > small.max_record as usize && decode(&big).is_ok(), "readable, and over this table's limit");
    for _ in 0..1_000 {
        assert_eq!(refused(t.on_record(0, &big, 0)), Refusal::TooLarge { len: big.len() });
    }
    assert_eq!(t.stats(0), Stats { over_size: 1_000, ..Stats::default() });
    assert_eq!(t.take_events(0), OpSet::of(Op::RecordsDropped));
    // The whole burst is still there for records of a size that is taken.
    for _ in 0..LIMITS.burst {
        taken(t.on_record(0, &unit.aggregate(), 0));
    }
    assert_eq!(refused(t.on_record(0, &unit.aggregate(), 0)), Refusal::OverRate);
}

#[test]
fn a_sensor_that_stops_is_silent_past_the_limit_and_heard_again_on_its_next_record() {
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    t.withdraw(1);
    taken(t.on_record(0, &unit.heartbeat(0), 10 * SECOND));
    let mut newly = Vec::new();
    t.tick(13 * SECOND, |slot| newly.push(slot));
    assert!(newly.is_empty() && t.conditions(0).is_empty(), "exactly at the limit is not past it");
    t.tick(13 * SECOND + 1, |slot| newly.push(slot));
    t.tick(20 * SECOND, |slot| newly.push(slot));
    assert_eq!(newly, [0], "said once");
    assert_eq!(t.conditions(0), OpSet::of(Op::Silent));

    // Records that are refused do not end the silence.
    let mut other = Unit::new(KEY_B);
    refused(t.on_record(0, &other.heartbeat(0), 21 * SECOND));
    assert!(t.conditions(0).contains(Op::Silent));
    taken(t.on_record(0, &unit.heartbeat(0), 22 * SECOND));
    assert_eq!(t.conditions(0), OpSet::EMPTY);

    // A sensor enrolled and never heard is silent from its enrolment.
    let mut t: Ingest<1> = Ingest::new(LIMITS).unwrap();
    t.enroll(0, KEY_A, None, 100 * SECOND);
    t.tick(103 * SECOND, |_| panic!("not yet"));
    t.tick(104 * SECOND, |slot| newly.push(slot));
    assert_eq!(newly, [0, 0]);
}

#[test]
fn what_a_health_record_states_stands_until_the_next_one() {
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    let hot = OpSet::of(Op::Temperature).with(Op::Tamper);
    let a = took(t.on_record(0, &unit.health(hot), 0));
    assert_eq!((a.raised, t.conditions(0)), (hot, hot));
    // Other records leave it standing, and saying it again raises nothing new.
    taken(t.on_record(0, &unit.aggregate(), 0));
    assert_eq!(taken(t.on_record(0, &unit.health(hot), 0)).raised, OpSet::EMPTY);
    assert_eq!(t.conditions(0), hot);
    // It stands over a restart: only the unit's own word ends it.
    taken(t.on_record(0, &unit.restart(Reason::Fault), SECOND));
    assert_eq!(t.conditions(0), hot);
    let all = HEALTH_CONDITIONS.iter().fold(OpSet::EMPTY, |set, op| set.with(*op));
    assert_eq!(taken(t.on_record(0, &unit.health(all), SECOND)).raised.len(), 5);
    taken(t.on_record(0, &unit.health(OpSet::EMPTY), SECOND));
    assert_eq!(t.conditions(0), OpSet::EMPTY);
    assert_eq!(t.take_events(0), OpSet::of(Op::Restarted), "a health condition is a state, not a happening");
}

#[test]
fn a_boot_report_with_another_measurement_shows_until_one_matches() {
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    taken(t.on_record(0, &unit.boot_report(Reason::PowerOn), 0));
    assert_eq!(t.conditions(0), OpSet::EMPTY);
    unit.measurement[31] ^= 1;
    let a = took(t.on_record(0, &unit.restart(Reason::Update), SECOND));
    assert!(a.raised.contains(Op::MeasurementDiffers) && a.raised.contains(Op::Restarted));
    // The record is still taken: what the unit is running is the rule path's to weigh.
    taken(t.on_record(0, &unit.aggregate(), SECOND));
    assert_eq!(t.conditions(0), OpSet::of(Op::MeasurementDiffers));
    unit.measurement = ENROLLED;
    taken(t.on_record(0, &unit.restart(Reason::Update), 2 * SECOND));
    assert_eq!(t.conditions(0), OpSet::EMPTY);

    // With no measurement recorded at enrolment there is nothing to differ from.
    let mut t: Ingest<1> = Ingest::new(LIMITS).unwrap();
    t.enroll(0, KEY_A, None, 0);
    unit.measurement = [0x77; 32];
    taken(t.on_record(0, &unit.restart(Reason::PowerOn), 0));
    assert_eq!(t.conditions(0), OpSet::EMPTY);
}

#[test]
fn what_the_unit_says_it_dropped_is_counted_once() {
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    let raised: Vec<bool> =
        [0, 5, 5, 9, 2].into_iter().map(|d| taken(t.on_record(0, &unit.heartbeat(d), 0)).raised.contains(Op::RecordsDropped)).collect();
    assert_eq!(raised, [false, true, false, true, false]);
    assert_eq!(t.stats(0).unit_dropped, 9);
    // The count starts again with a boot, and the sum goes on.
    taken(t.on_record(0, &unit.restart(Reason::Watchdog), SECOND));
    taken(t.on_record(0, &unit.heartbeat(4), SECOND));
    assert_eq!(t.stats(0).unit_dropped, 13);
}

#[test]
fn a_unit_clock_that_is_unset_or_too_uncertain_shows_and_clears() {
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    taken(t.on_record(0, &unit.heartbeat(0), 0));
    assert_eq!(t.conditions(0), OpSet::EMPTY);
    for time in [
        (None, None, TimeSource::None),                // never set
        (Some(5), None, TimeSource::Rtc),              // set, with no bound
        (Some(5), Some(50_001), TimeSource::Sntp),     // one microsecond above the limit
    ] {
        unit.time = time;
        let a = took(t.on_record(0, &unit.heartbeat(0), 0));
        assert!(a.raised.contains(Op::ClockUnsynchronised), "{time:?}");
        unit.time = (Some(5), Some(50_000), TimeSource::Gnss);
        taken(t.on_record(0, &unit.heartbeat(0), 0));
        assert_eq!(t.conditions(0), OpSet::EMPTY, "at the limit is within it");
    }
}

#[test]
fn a_slot_with_no_sensor_takes_nothing() {
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    taken(t.on_record(0, &unit.heartbeat(0), 0));
    t.withdraw(0);
    assert!(!t.enrolled(0));
    assert_eq!(refused(t.on_record(0, &unit.heartbeat(0), 0)), Refusal::NotEnrolled);
    assert_eq!(refused(t.on_record(9, &unit.heartbeat(0), 0)), Refusal::NotEnrolled);
    t.on_auth_failure(0);
    assert_eq!(t.stray(), 3);
    assert_eq!((t.stats(0), t.conditions(0), t.take_events(0), t.boot(0)), (Stats::default(), OpSet::EMPTY, OpSet::EMPTY, None));
    assert!(!t.enroll(2, KEY_A, None, 0), "no such slot");
    // Enrolled again, it starts from nothing: an earlier boot counter is not remembered.
    t.enroll(0, KEY_A, None, 0);
    assert!(taken(t.on_record(0, &unit.heartbeat(0), 0)).new_boot);
}

#[test]
fn a_datagram_the_channel_could_not_open_is_counted_and_shows_once() {
    let mut t = table();
    for _ in 0..500 {
        t.on_auth_failure(1);
    }
    assert_eq!(t.stats(1), Stats { auth_failures: 500, ..Stats::default() });
    assert_eq!(t.take_events(1), OpSet::of(Op::TelemetryRefused));
    assert_eq!(t.take_events(1), OpSet::EMPTY);
    assert_eq!(t.stats(0), Stats::default());
}

#[test]
fn a_unit_that_once_states_a_far_boot_counter_is_refused_until_it_is_enrolled_again() {
    // A limit of the boot counter rule, not a defence: the counter only goes up, so one
    // record with a counter far ahead (a faulty or dishonest unit; the channel rules out
    // anyone else) makes every real boot after it an "older boot".
    let (mut t, mut unit) = (table(), Unit::new(KEY_A));
    taken(t.on_record(0, &unit.boot_report(Reason::PowerOn), 0));
    let real = unit.boot;
    unit.boot = u32::MAX;
    taken(t.on_record(0, &unit.aggregate(), 0));
    unit.boot = real;
    assert_eq!(refused(t.on_record(0, &unit.restart(Reason::PowerOn), SECOND)), Refusal::OldBoot { boot: real + 1 });
    assert_eq!(refused(t.on_record(0, &unit.aggregate(), SECOND)), Refusal::OldBoot { boot: real + 1 });
    // It shows as OP-02, and past the heartbeat limit as silence.
    assert_eq!(t.take_events(0), OpSet::of(Op::Restarted).with(Op::TelemetryRefused));
    t.tick(10 * SECOND, |_| {});
    assert!(t.conditions(0).contains(Op::Silent));
    // Enrolling the sensor again is the way back.
    t.enroll(0, KEY_A, Some(ENROLLED), 10 * SECOND);
    taken(t.on_record(0, &unit.aggregate(), 10 * SECOND));
}

/// The usual constants of a 64-bit linear congruential generator, as `rf-fuzz` uses.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % below
    }
}

#[test]
fn damaged_and_repeated_records_never_change_the_table_unless_taken_and_none_is_taken_twice() {
    let mut rng = Lcg(0x1D_5E_50_12);
    let mut t: Ingest<2> = Ingest::new(Limits { rate_per_s: 10_000, burst: 10_000, ..LIMITS }).unwrap();
    t.enroll(0, KEY_A, Some(ENROLLED), 0);
    let mut unit = Unit::new(KEY_A);
    let mut taken_ids = std::collections::HashSet::new();
    let (mut accepted, mut by_class) = (0u64, [0u64; 5]);
    let mut kept: Vec<Vec<u8>> = Vec::new();
    for i in 0..60_000u64 {
        let now = i * 1_000;
        let mut bytes = match rng.next(8) {
            0 => unit.heartbeat(0),
            1 => unit.health(OpSet::of(Op::Overload)),
            2 => unit.restart(Reason::Commanded),
            3 if !kept.is_empty() => kept[rng.next(kept.len() as u64) as usize].clone(),
            _ => unit.aggregate(),
        };
        if kept.len() < 64 {
            kept.push(bytes.clone());
        } else {
            let at = rng.next(64) as usize;
            kept[at] = bytes.clone();
        }
        match rng.next(6) {
            0 => {
                // Any byte but the boot counter: a far boot counter that is taken shuts the
                // unit's real boots out, which the test below shows on its own.
                let at = rng.next(bytes.len() as u64) as usize;
                if !(8..12).contains(&at) {
                    bytes[at] ^= 1 << rng.next(8);
                }
            }
            1 => bytes.truncate(rng.next(bytes.len() as u64 + 1) as usize),
            2 => bytes.push(rng.next(256) as u8),
            _ => {}
        }
        let before = (t.stats(0).accepted, t.boot(0), t.conditions(0), t.restart_reason(0));
        match t.on_record(0, &bytes, now) {
            Verdict::Accepted(a) => {
                accepted += 1;
                let h = a.record.header;
                assert_eq!(h.key_ref, KEY_A);
                assert_eq!(decode(&bytes), Ok(a.record));
                assert!(taken_ids.insert((h.boot, h.seq)), "boot {} number {} taken twice", h.boot, h.seq);
                assert!(t.boot(0) >= before.1);
            }
            Verdict::Refused(why) => {
                by_class[why.class() as usize] += 1;
                assert_eq!((t.stats(0).accepted, t.boot(0), t.conditions(0), t.restart_reason(0)), before, "{why:?}");
            }
        }
    }
    let s = t.stats(0);
    assert_eq!(s.accepted, accepted);
    assert_eq!(s.accepted + s.over_size + s.over_rate + s.malformed + s.wrong_sensor + s.replayed, 60_000);
    // The run reached every kind of refusal it can make, and took most of what was sent.
    assert_eq!(accepted, 30_046, "the figure in the README");
    assert!(by_class[Class::Malformed as usize] > 1_000 && by_class[Class::Replay as usize] > 1_000, "{by_class:?}");
    assert!(by_class[Class::Identity as usize] > 0, "{by_class:?}");
    println!("taken {accepted}; refused by class (not enrolled, quota, malformed, identity, replay) {by_class:?}");
}
