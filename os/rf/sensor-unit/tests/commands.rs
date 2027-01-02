// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The node's commands to the unit: what the unit takes and refuses, and what the node
//! then reads back in the unit's records. The time command is run against a made-up
//! oscillator and a made-up link, and every time the unit then states is checked against
//! the true time of the simulation.
//!
//! Both ends are this workspace's own code. No unit exists and no oscillator or link was
//! measured: the drift, the delays and the limits are made up.

use evidence_time::{Clock, Reading, Source, State, UNBOUNDED};
use sensor_command::{encode, Command, Header, Issuer, Order, Refusal as Unreadable, MAX_COMMAND, MAX_DATAGRAM, MEASUREMENT_LEN, MINOR};
use sensor_ingest::{Body, Detail, Health, Ingest, Limits, Observation, Op, OpSet, Reason, TimeSource, UnitTime, Verdict, MAX_RECORD};
use sensor_unit::{Action, CommandRefusal, Config, Firmware, Kind, Poll, Tables, TimeFix, Unit};

const KEY: u32 = 0x005E_0A01;
const MEASUREMENT: [u8; 32] = [0x3C; 32];
const FIRMWARE: Firmware = Firmware { version: 0x0001_0000, version_counter: 3, measurement: MEASUREMENT };
const CONFIG: Config = Config { key_ref: KEY, max_record: 320, rate_per_s: 50, burst: 20, heartbeat_period_us: SECOND, health_period_us: 10 * SECOND, bursts_per_record: 1 };
const NODE: Limits = Limits { max_record: 320, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3 * SECOND, max_time_uncertainty_us: 50_000 };
/// Four band plans and three gain modes in the image; an answer within 50 ms; an
/// oscillator stated as good to 100 parts per million.
const TABLES: Tables = Tables { band_plans: 4, gain_modes: 3, max_round_trip_us: 50_000, drift_ppm: 100 };
const SECOND: u64 = 1_000_000;
const MS: u64 = 1_000;
/// A moment late in 2026, microseconds since the Unix epoch.
const NOON: u64 = 1_798_200_000_000_000;
const BOOT: u32 = 6;

const NO_TIME: fn(u64) -> UnitTime = |mono_us| UnitTime { mono_us, wall_us: None, uncertainty_us: None, source: TimeSource::None };

fn unit(boot: u32, reason: Reason) -> Unit<64> {
    let mut u = Unit::new(CONFIG, FIRMWARE, boot, reason, 0).unwrap();
    u.link_up();
    u
}

fn bytes_of(command: Command) -> Vec<u8> {
    let mut out = [0u8; MAX_COMMAND];
    let len = encode(&command, &mut out).expect("a command the unit reads");
    out[..len].to_vec()
}

fn to(boot: u32, seq: u64, order: Order) -> Vec<u8> {
    bytes_of(Command { header: Header { minor: MINOR, key_ref: KEY, boot, seq }, order })
}

/// Everything the unit has to send at `mono_us`, with the time `time` gives it.
fn drain(u: &mut Unit<64>, time: UnitTime) -> Vec<(Kind, u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut buf = [0u8; MAX_RECORD];
    while let Poll::Record { len, kind, seq } = u.poll(time, &mut buf) {
        out.push((kind, seq, buf[..len].to_vec()));
    }
    out
}

// ---------------------------------------------------------------------------------
// What is taken and what is refused
// ---------------------------------------------------------------------------------

#[test]
fn a_command_is_checked_in_order_and_a_refused_one_changes_nothing() {
    let mut u = unit(BOOT, Reason::PowerOn);
    let plan = to(BOOT, 0, Order::BandPlan { index: 1 });

    u.link_down();
    assert_eq!(u.on_command(&TABLES, &plan, 0), Err(CommandRefusal::NotLinked), "nothing unsolicited");
    u.link_up();

    assert_eq!(u.on_command(&TABLES, &plan[..10], 0), Err(CommandRefusal::Unreadable(Unreadable::Truncated)));
    assert_eq!(u.on_command(&TABLES, &[0u8; MAX_DATAGRAM + 1], 0), Err(CommandRefusal::Unreadable(Unreadable::TooLarge { len: MAX_DATAGRAM + 1 })));
    let other = bytes_of(Command { header: Header { minor: MINOR, key_ref: KEY + 1, boot: BOOT, seq: 0 }, order: Order::SelfTest });
    assert_eq!(u.on_command(&TABLES, &other, 0), Err(CommandRefusal::WrongSensor { named: KEY + 1 }));
    for boot in [BOOT - 1, BOOT + 1] {
        assert_eq!(u.on_command(&TABLES, &to(boot, 0, Order::SelfTest), 0), Err(CommandRefusal::WrongBoot { boot }));
    }
    assert_eq!(
        u.on_command(&TABLES, &to(BOOT, 0, Order::BandPlan { index: 4 }), 0),
        Err(CommandRefusal::OutOfTable { value: 4, entries: 4 })
    );
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 0, Order::GainMode { mode: 200 }), 0), Err(CommandRefusal::OutOfTable { value: 200, entries: 3 }));
    assert_eq!((u.last_command(), u.stats().commands_refused, u.stats().commands_taken), (None, 8, 0));

    // None of that used the number up.
    assert_eq!(u.on_command(&TABLES, &plan, 0), Ok(Action::SelectBandPlan(1)));
    assert_eq!(u.on_command(&TABLES, &plan, 0), Err(CommandRefusal::NotNewer { seq: 0 }), "the same datagram again");
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 5, Order::GainMode { mode: 2 }), 0), Ok(Action::SelectGainMode(2)));
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 3, Order::SelfTest), 0), Err(CommandRefusal::NotNewer { seq: 3 }), "one that arrives late");
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 6, Order::SelfTest), 0), Ok(Action::SelfTest));
    assert_eq!((u.last_command(), u.stats().commands_refused, u.stats().commands_taken), (Some(6), 10, 3));
    // A channel that goes and comes back does not make an old number new.
    u.link_down();
    u.link_up();
    assert_eq!(u.on_command(&TABLES, &plan, 0), Err(CommandRefusal::NotNewer { seq: 0 }));
}

#[test]
fn a_command_with_the_highest_number_uses_up_the_numbers_of_that_boot() {
    // Only the unit's own node can do this, through the channel. It is the price of
    // refusing a replay with one stored number: after it the unit takes no command
    // until it starts again, and it still sends.
    let mut u = unit(BOOT, Reason::PowerOn);
    assert_eq!(u.on_command(&TABLES, &to(BOOT, u64::MAX, Order::SelfTest), 0), Ok(Action::SelfTest));
    for seq in [0, 1, u64::MAX] {
        assert_eq!(u.on_command(&TABLES, &to(BOOT, seq, Order::Restart), 0), Err(CommandRefusal::NotNewer { seq }));
    }
    assert!(!drain(&mut u, NO_TIME(0)).is_empty());
    // The next boot starts clean.
    let mut next = unit(BOOT + 1, Reason::Watchdog);
    assert_eq!(next.on_command(&TABLES, &to(BOOT + 1, 0, Order::SelfTest), 0), Ok(Action::SelfTest));
}

#[test]
fn an_image_with_no_table_takes_no_selection() {
    let mut u = unit(BOOT, Reason::PowerOn);
    let none = Tables { band_plans: 0, gain_modes: 0, ..TABLES };
    assert_eq!(u.on_command(&none, &to(BOOT, 0, Order::BandPlan { index: 0 }), 0), Err(CommandRefusal::OutOfTable { value: 0, entries: 0 }));
    assert_eq!(u.on_command(&none, &to(BOOT, 0, Order::GainMode { mode: 0 }), 0), Err(CommandRefusal::OutOfTable { value: 0, entries: 0 }));
}

#[test]
fn an_offer_below_the_running_version_is_refused_and_one_at_or_above_is_handed_on() {
    let mut u = unit(BOOT, Reason::PowerOn);
    let offer = |version_counter| Order::OfferUpdate { version_counter, length: 900_000, measurement: [0x77; MEASUREMENT_LEN] };
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 0, offer(2)), 0), Err(CommandRefusal::OlderImage { offered: 2, running: 3 }));
    assert_eq!(
        u.on_command(&TABLES, &to(BOOT, 0, offer(3)), 0),
        Ok(Action::ConsiderUpdate { version_counter: 3, length: 900_000, measurement: [0x77; MEASUREMENT_LEN] })
    );
    assert!(matches!(u.on_command(&TABLES, &to(BOOT, 1, offer(4)), 0), Ok(Action::ConsiderUpdate { version_counter: 4, .. })));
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
fn whatever_arrives_the_numbers_taken_only_rise_and_every_action_is_inside_the_tables() {
    let mut rng = Lcg(0xC0_44_A4_D5);
    let mut u = unit(BOOT, Reason::PowerOn);
    let (mut last, mut taken, mut refused, mut now) = (None::<u64>, 0u32, 0u32, 0u64);
    let mut buf = [0u8; MAX_RECORD];
    let mut heartbeat = None;
    for _ in 0..300_000 {
        now += rng.next(40) * MS;
        if let Poll::Record { kind: Kind::Heartbeat, seq, .. } = u.poll(NO_TIME(now), &mut buf) {
            heartbeat = Some(seq);
        }
        let order = match rng.next(6) {
            0 => Order::BandPlan { index: rng.next(8) as u8 },
            1 => Order::GainMode { mode: rng.next(6) as u8 },
            2 => Order::SelfTest,
            3 => Order::OfferUpdate { version_counter: rng.next(6) as u32, length: 1 + rng.next(1 << 20) as u32, measurement: [rng.next(256) as u8; 32] },
            4 => Order::Restart,
            _ => Order::Time {
                echo_seq: if rng.next(4) == 0 { rng.next(1_000) } else { heartbeat.unwrap_or(0) },
                wall_us: NOON + now,
                uncertainty_us: rng.next(40_000) as u32,
                source: TimeSource::Sntp,
            },
        };
        let seq = last.map_or(0, |l: u64| l.saturating_sub(3)) + rng.next(6);
        let header = Header { minor: MINOR, key_ref: if rng.next(20) == 0 { KEY ^ 1 } else { KEY }, boot: if rng.next(20) == 0 { BOOT + 1 } else { BOOT }, seq };
        let mut bytes = bytes_of(Command { header, order });
        if rng.next(5) == 0 {
            // A damaged datagram. The channel would not hand one over; the reader holds
            // anyway. The number is left alone: one bit high in it would use up every
            // number of the boot, which is the next test's subject and would end this one.
            let at = rng.next(bytes.len() as u64 - 8) as usize;
            bytes[if at < 12 { at } else { at + 8 }] ^= 1 << rng.next(8);
        }
        match u.on_command(&TABLES, &bytes, now) {
            Ok(action) => {
                taken += 1;
                let number = u.last_command().expect("a command was taken");
                assert!(last.is_none_or(|l| number > l), "{number} after {last:?}");
                last = Some(number);
                match action {
                    Action::SelectBandPlan(i) => assert!(i < TABLES.band_plans),
                    Action::SelectGainMode(m) => assert!(m < TABLES.gain_modes),
                    Action::ConsiderUpdate { version_counter, .. } => assert!(version_counter >= FIRMWARE.version_counter),
                    Action::SetTime(fix) => {
                        assert!(fix.round_trip_us <= TABLES.max_round_trip_us && fix.mono_us == now);
                        assert!(fix.uncertainty_us as u64 >= fix.round_trip_us.div_ceil(2) as u64);
                    }
                    Action::SelfTest | Action::Restart => {}
                }
            }
            Err(_) => {
                refused += 1;
                assert_eq!(u.last_command(), last, "a refused command changed the number");
            }
        }
    }
    assert_eq!((u.stats().commands_taken, u.stats().commands_refused), (taken, refused));
    assert!(taken > 20_000 && refused > 20_000, "the run reached both: {taken} taken, {refused} refused");
}

// ---------------------------------------------------------------------------------
// Against the node's table
// ---------------------------------------------------------------------------------

/// A unit, its node, and the "firmware" between the unit core and its hardware: it
/// applies what the core says it may.
struct Rig {
    unit: Unit<64>,
    boot: u32,
    health: Health,
    node: Ingest<1>,
    issuer: Issuer,
    /// The band plan and gain mode of the last health record the node took.
    stated: Option<(u8, u8)>,
    raised: OpSet,
}

impl Rig {
    fn new() -> Self {
        let health = Health { conditions: OpSet::EMPTY, temperature_dc: 412, band_plan: 0, gain_mode: 0 };
        let mut unit = unit(BOOT, Reason::PowerOn);
        unit.set_health(health);
        let mut node = Ingest::new(NODE).unwrap();
        assert!(node.enroll(0, KEY, Some(MEASUREMENT), 0));
        Rig { unit, boot: BOOT, health, node, issuer: Issuer::new(KEY), stated: None, raised: OpSet::EMPTY }
    }

    fn carry(&mut self, now: u64) {
        let time = UnitTime { mono_us: now, wall_us: Some(NOON + now), uncertainty_us: Some(4_000), source: TimeSource::Sntp };
        for (_, _, bytes) in drain(&mut self.unit, time) {
            match self.node.on_record(0, &bytes, now) {
                Verdict::Accepted(a) => {
                    self.raised = self.raised.union(a.raised);
                    if let Body::Health(h) = a.record.body {
                        self.stated = Some((h.band_plan, h.gain_mode));
                    }
                }
                Verdict::Refused(why) => panic!("refused: {why:?}"),
            }
        }
    }

    /// The node asks; the unit core answers; the firmware does what it may.
    fn ask(&mut self, order: Order, now: u64) -> Result<Action, CommandRefusal> {
        let boot = self.node.boot(0).expect("the node has heard the unit");
        let command = self.issuer.command(boot, order).unwrap();
        let answer = self.unit.on_command(&TABLES, &bytes_of(command), now);
        match answer {
            Ok(Action::SelectBandPlan(index)) => self.health.band_plan = index,
            Ok(Action::SelectGainMode(mode)) => self.health.gain_mode = mode,
            Ok(Action::Restart) => {
                self.boot += 1;
                self.health = Health { band_plan: 0, gain_mode: 0, ..self.health }; // as the image has it
                self.unit = unit(self.boot, Reason::Commanded);
            }
            _ => {}
        }
        self.unit.set_health(self.health);
        answer
    }

    fn differs(&self) -> bool {
        let (band_plan, gain_mode) = self.stated.expect("a health record was taken");
        self.issuer.wanted().differs(band_plan, gain_mode)
    }
}

#[test]
fn the_node_reads_back_in_the_health_what_it_asked_for() {
    let mut r = Rig::new();
    r.carry(0);
    assert_eq!(r.stated, Some((0, 0)));
    assert!(!r.differs(), "nothing asked yet");

    assert_eq!(r.ask(Order::BandPlan { index: 2 }, 100 * MS), Ok(Action::SelectBandPlan(2)));
    assert!(r.differs(), "asked, and the health the node holds is from before");
    r.carry(100 * MS);
    assert_eq!(r.stated, Some((2, 0)), "a change of health goes at once");
    assert!(!r.differs());

    assert_eq!(r.ask(Order::GainMode { mode: 1 }, 200 * MS), Ok(Action::SelectGainMode(1)));
    r.carry(200 * MS);
    assert_eq!(r.stated, Some((2, 1)));
    assert!(!r.differs());

    // A plan the image does not hold: the unit keeps what it has, and the node can see
    // that what it asked for is not what the unit states.
    assert_eq!(r.ask(Order::BandPlan { index: 9 }, 300 * MS), Err(CommandRefusal::OutOfTable { value: 9, entries: 4 }));
    r.carry(11 * SECOND);
    assert_eq!(r.stated, Some((2, 1)));
    assert!(r.differs());
    assert!(r.raised.is_empty());
}

#[test]
fn a_commanded_restart_shows_at_the_node_with_its_reason_and_old_commands_are_dead() {
    let mut r = Rig::new();
    r.carry(0);
    assert_eq!(r.ask(Order::BandPlan { index: 3 }, 10 * MS), Ok(Action::SelectBandPlan(3)));
    let earlier = bytes_of(Command { header: Header { minor: MINOR, key_ref: KEY, boot: BOOT, seq: 7 }, order: Order::GainMode { mode: 2 } });
    r.carry(10 * MS);

    assert_eq!(r.ask(Order::Restart, SECOND), Ok(Action::Restart));
    // A command for the boot that is over, never seen by the unit: refused by the new boot.
    assert_eq!(r.unit.on_command(&TABLES, &earlier, SECOND), Err(CommandRefusal::WrongBoot { boot: BOOT }));
    r.carry(SECOND);
    assert_eq!((r.node.boot(0), r.node.restart_reason(0)), (Some(BOOT + 1), Some(Reason::Commanded)));
    assert!(r.raised.contains(Op::Restarted));

    // The unit came up as its image has it, so the node sees its request no longer holds
    // and asks again. The numbers start again with the boot.
    assert_eq!(r.stated, Some((0, 0)));
    assert!(r.differs());
    assert_eq!(r.ask(Order::BandPlan { index: 3 }, 2 * SECOND), Ok(Action::SelectBandPlan(3)));
    assert_eq!(r.unit.last_command(), Some(0));
    r.carry(2 * SECOND);
    assert!(!r.differs());
}

// ---------------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------------

/// A unit that has sent one heartbeat at monotonic time `left`, and that heartbeat's number.
fn after_a_heartbeat(left: u64) -> (Unit<64>, u64) {
    let mut u = unit(BOOT, Reason::PowerOn);
    let sent = drain(&mut u, NO_TIME(left));
    let heartbeat = sent.iter().find(|s| s.0 == Kind::Heartbeat).expect("a heartbeat on a new channel").1;
    (u, heartbeat)
}

fn time(echo_seq: u64, wall_us: u64, uncertainty_us: u32) -> Order {
    Order::Time { echo_seq, wall_us, uncertainty_us, source: TimeSource::Sntp }
}

#[test]
fn the_bound_of_the_nodes_time_holds_wherever_in_the_round_trip_the_delay_was() {
    // The unit's clock and true time run alike here; the heartbeat leaves at true NOON.
    const U: u32 = 20_000;
    for (up, down) in [(0u64, 0u64), (0, 8_000), (8_000, 0), (4_000, 4_000), (1, 0), (0, 1), (2_999, 12_346), (25_000, 25_000)] {
        for node_error in [-(U as i64), 0, U as i64] {
            let (mut u, heartbeat) = after_a_heartbeat(SECOND);
            // The node reads its clock when the heartbeat arrives.
            let node_says = (NOON + up).wrapping_add_signed(node_error);
            let arrives = SECOND + up + down;
            let Ok(Action::SetTime(fix)) = u.on_command(&TABLES, &to(BOOT, 0, time(heartbeat, node_says, U)), arrives) else {
                panic!("not taken: {up} up, {down} down");
            };
            let truth = NOON + up + down;
            let rt = up + down;
            assert_eq!(fix, TimeFix {
                mono_us: arrives,
                wall_us: node_says + rt / 2,
                // The node's bound, half the round trip rounded up, and 100 ppm of it rounded up.
                uncertainty_us: U + (rt - rt / 2) as u32 + (rt * 100).div_ceil(999_900) as u32,
                source: TimeSource::Sntp,
                round_trip_us: rt as u32,
            });
            assert!(truth.abs_diff(fix.wall_us) <= fix.uncertainty_us as u64, "{up} up, {down} down, node off by {node_error}: {fix:?}");
        }
    }
}

#[test]
fn a_time_that_answers_no_heartbeat_or_comes_too_late_is_refused() {
    let (mut u, heartbeat) = after_a_heartbeat(SECOND);
    let now = SECOND + 2 * MS;
    // The boot report was number 0 and the heartbeat is not; a number never sent.
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 0, time(0, NOON, 1)), now), Err(CommandRefusal::NoSuchHeartbeat { echo_seq: 0 }));
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 0, time(99, NOON, 1)), now), Err(CommandRefusal::NoSuchHeartbeat { echo_seq: 99 }));
    // Later than the image allows.
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 0, time(heartbeat, NOON, 1)), SECOND + 50_001), Err(CommandRefusal::TooSlow { round_trip_us: 50_001 }));
    // A bound that the record layout could not state.
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 0, time(heartbeat, NOON, u32::MAX - 1_000)), now), Err(CommandRefusal::NoBound));
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 0, time(heartbeat, u64::MAX, 1)), now), Err(CommandRefusal::NoBound));
    let no_drift_figure = Tables { drift_ppm: 1_000_000, ..TABLES };
    assert_eq!(u.on_command(&no_drift_figure, &to(BOOT, 0, time(heartbeat, NOON, 1)), now), Err(CommandRefusal::NoBound));

    // Taken once, and then that heartbeat is answered.
    assert!(matches!(u.on_command(&TABLES, &to(BOOT, 0, time(heartbeat, NOON, 1)), now), Ok(Action::SetTime(_))));
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 1, time(heartbeat, NOON, 1)), now), Err(CommandRefusal::NoSuchHeartbeat { echo_seq: heartbeat }));

    // An answer to the heartbeat before the last one.
    let second = drain(&mut u, NO_TIME(2 * SECOND)).iter().find(|s| s.0 == Kind::Heartbeat).unwrap().1;
    let third = drain(&mut u, NO_TIME(3 * SECOND)).iter().find(|s| s.0 == Kind::Heartbeat).unwrap().1;
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 1, time(second, NOON, 1)), 3 * SECOND + MS), Err(CommandRefusal::NoSuchHeartbeat { echo_seq: second }));
    // A heartbeat sent on a channel that is gone is not answered on the next one.
    u.link_down();
    u.link_up();
    assert_eq!(u.on_command(&TABLES, &to(BOOT, 1, time(third, NOON, 1)), 3 * SECOND + MS), Err(CommandRefusal::NoSuchHeartbeat { echo_seq: third }));
}

fn source_of(source: Source) -> TimeSource {
    match source {
        Source::None => TimeSource::None,
        Source::Rtc => TimeSource::Rtc,
        Source::Sntp => TimeSource::Sntp,
        Source::Ptp => TimeSource::Ptp,
        Source::Gnss => TimeSource::Gnss,
        Source::Owner => TimeSource::Owner,
        Source::Node => TimeSource::Node,
    }
}

fn reading_of(fix: &TimeFix) -> Reading {
    let source = match fix.source {
        TimeSource::None => Source::None,
        TimeSource::Rtc => Source::Rtc,
        TimeSource::Sntp => Source::Sntp,
        TimeSource::Ptp => Source::Ptp,
        TimeSource::Gnss => Source::Gnss,
        TimeSource::Owner => Source::Owner,
        TimeSource::Node => Source::Node,
    };
    // It came through the unit's channel to its own node.
    Reading { wall_us: fix.wall_us, uncertainty_us: fix.uncertainty_us as u64, source, authenticated: true }
}

/// What the unit's clock says at `mono_us`, as a record states it.
fn stated(clock: &Clock, mono_us: u64) -> UnitTime {
    let stamp = clock.stamp(mono_us, 0);
    let bound = (stamp.uncertainty_us != UNBOUNDED).then(|| u32::try_from(stamp.uncertainty_us).ok()).flatten().filter(|b| *b != u32::MAX);
    UnitTime { mono_us, wall_us: stamp.wall_us, uncertainty_us: bound, source: source_of(stamp.source) }
}

fn aggregate(n: u64) -> Observation<'static> {
    Observation {
        gain: 1,
        uncertainty_cdb: 200,
        centre_khz: 868_300,
        width_khz: 600,
        window_us: 100_000,
        value_cdb: -9_000,
        unit: sensor_ingest::Unit::CentiDbfs,
        detail: Detail::Aggregate { peak_cdb: -7_000, occupancy_pm: (n % 1_001) as u16 },
    }
}

/// What ten minutes of the simulation gave.
#[derive(Debug, PartialEq, Eq)]
struct Run {
    /// Records the node took that state a time with a bound.
    timed: u64,
    /// Records the node took that state no bound: sent before the first answer.
    untimed: u64,
    answers_sent: u64,
    answers_lost: u64,
    fixes_taken: u64,
    /// Answers the unit's clock did not need: no better than what it had.
    fixes_not_better: u64,
    widest_bound_us: u32,
    /// The largest error of a stated time, as a share of its bound, in thousandths.
    worst_error_pm: u64,
    /// When the node stopped showing the clock as unsynchronised, true microseconds.
    synchronised_at_us: Option<u64>,
}

/// Ten minutes. The unit's oscillator runs `skew_ppm` fast (negative: slow); the node's
/// clock is off by `node_error_us`, inside the 20 ms it states; each datagram takes up
/// to `max_delay_us` either way; one answer in `lose_one_in` is lost.
fn ten_minutes(skew_ppm: i64, node_error_us: i64, max_delay_us: u64, lose_one_in: u64) -> Run {
    const NODE_BOUND: u32 = 20_000;
    let mut rng = Lcg(0x71_4E_00 ^ skew_ppm as u64 ^ max_delay_us);
    let mut u = unit(BOOT, Reason::PowerOn);
    let mut node = Ingest::<1>::new(NODE).unwrap();
    assert!(node.enroll(0, KEY, Some(MEASUREMENT), 0));
    let mut issuer = Issuer::new(KEY);
    let mut clock = Clock::new(evidence_time::Config { drift_ppm: TABLES.drift_ppm, max_resync_step_us: SECOND, limit_us: 50_000 }).unwrap();
    // Datagrams on the link: (true arrival time, towards the node?, true time made, bytes).
    let mut link: Vec<(u64, bool, u64, Vec<u8>)> = Vec::new();
    let mut run = Run {
        timed: 0,
        untimed: 0,
        answers_sent: 0,
        answers_lost: 0,
        fixes_taken: 0,
        fixes_not_better: 0,
        widest_bound_us: 0,
        worst_error_pm: 0,
        synchronised_at_us: None,
    };
    // The true time each observation was made, by the monotonic time it carries.
    let mut made: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
    let mono = |elapsed: u64| (elapsed as i128 + elapsed as i128 * skew_ppm as i128 / 1_000_000) as u64;

    for ms in 0..600_000u64 {
        let elapsed = ms * MS;
        let (truth, now) = (NOON + elapsed, mono(elapsed));
        if ms % 250 == 0 {
            u.observe(stated(&clock, now), &aggregate(ms));
            made.insert(now, truth);
        }
        for (kind, _, bytes) in drain(&mut u, stated(&clock, now)) {
            let made_at = if kind == Kind::Observation { None } else { Some(truth) };
            link.push((truth + rng.next(max_delay_us + 1), true, made_at.unwrap_or(0), bytes));
        }
        let mut i = 0;
        while i < link.len() {
            if link[i].0 > truth {
                i += 1;
                continue;
            }
            let (_, to_node, made_at, bytes) = link.swap_remove(i);
            if !to_node {
                match u.on_command(&TABLES, &bytes, now) {
                    Ok(Action::SetTime(fix)) => {
                        assert!(truth.abs_diff(fix.wall_us) <= fix.uncertainty_us as u64, "a fix outside its bound at {ms} ms: {fix:?}");
                        match clock.offer(fix.mono_us, reading_of(&fix)) {
                            Ok(taken) => {
                                assert!(!taken.disagreed, "the clock and a true answer cannot disagree");
                                run.fixes_taken += 1;
                            }
                            Err(evidence_time::Refusal::NotBetter) => run.fixes_not_better += 1,
                            Err(why) => panic!("the clock refused a fix: {why:?}"),
                        }
                    }
                    // An answer that overtook an earlier one's heartbeat, or was overtaken.
                    Err(CommandRefusal::NoSuchHeartbeat { .. } | CommandRefusal::NotNewer { .. }) => {}
                    other => panic!("{other:?}"),
                }
                continue;
            }
            let Verdict::Accepted(a) = node.on_record(0, &bytes, elapsed) else { panic!("the node refused a record at {ms} ms") };
            let t = a.record.header.time;
            let truth_made = if made_at == 0 { made[&t.mono_us] } else { made_at };
            match (t.wall_us, t.uncertainty_us) {
                (Some(wall), Some(bound)) => {
                    let error = truth_made.abs_diff(wall);
                    assert!(error <= bound as u64, "a record at {ms} ms states {wall} within {bound}; it was {truth_made}");
                    run.timed += 1;
                    run.widest_bound_us = run.widest_bound_us.max(bound);
                    run.worst_error_pm = run.worst_error_pm.max(error * 1_000 / bound as u64);
                }
                _ => run.untimed += 1,
            }
            if matches!(a.record.body, Body::Heartbeat(_)) {
                // The node answers every heartbeat with its own time, as it reads it now.
                let says = truth.wrapping_add_signed(node_error_us);
                let answer = issuer.command(a.record.header.boot, time(a.record.header.seq, says, NODE_BOUND)).unwrap();
                run.answers_sent += 1;
                if rng.next(lose_one_in) == 0 {
                    run.answers_lost += 1;
                } else {
                    link.push((truth + rng.next(max_delay_us + 1), false, 0, bytes_of(answer)));
                }
            }
            let unsynchronised = node.conditions(0).contains(Op::ClockUnsynchronised);
            if !unsynchronised && run.synchronised_at_us.is_none() {
                run.synchronised_at_us = Some(elapsed);
            }
            if run.synchronised_at_us.is_some() {
                assert!(!unsynchronised, "the node shows the clock unsynchronised again at {ms} ms");
            }
        }
    }
    assert_eq!(clock.state(), State::Synchronised);
    assert_eq!(run.answers_sent - run.answers_lost, run.fixes_taken + run.fixes_not_better + u.stats().commands_refused as u64);
    run
}

#[test]
fn ten_minutes_of_answers_keep_every_stated_time_true_within_its_bound() {
    // The assertions that matter are inside: every fix and every record time the node
    // took was within the bound it stated. These are the figures of the runs, pinned
    // because the README states them.
    let run = |timed, untimed, answers_lost, fixes_taken, fixes_not_better, widest_bound_us, worst_error_pm, synchronised_at_us| Run {
        timed,
        untimed,
        answers_sent: 600,
        answers_lost,
        fixes_taken,
        fixes_not_better,
        widest_bound_us,
        worst_error_pm,
        synchronised_at_us: Some(synchronised_at_us),
    };
    for ((skew_ppm, node_error_us, max_delay_us, lose_one_in), expected) in [
        ((0, 0, 0, u64::MAX), run(2_998, 3, 0, 600, 0, 20_101, 0, 250_000)),
        ((80, 15_000, 6_000, 10), run(2_998, 3, 68, 98, 434, 24_101, 739, 254_000)),
        ((-80, -15_000, 6_000, 10), run(2_998, 3, 52, 101, 447, 24_601, 745, 252_000)),
        ((100, -20_000, 20_000, 3), run(2_993, 8, 216, 37, 347, 37_603, 957, 1_259_000)),
        ((-100, 20_000, 20_000, 3), run(2_993, 8, 216, 36, 348, 30_303, 957, 1_256_000)),
    ] {
        let got = ten_minutes(skew_ppm, node_error_us, max_delay_us, lose_one_in);
        println!("oscillator {skew_ppm:+} ppm, node off by {node_error_us:+} us, delay up to {max_delay_us} us, one answer in {lose_one_in} lost: {got:?}");
        assert!(got.widest_bound_us <= NODE.max_time_uncertainty_us, "{got:?}");
        assert_eq!(got, expected);
    }
}

#[test]
fn an_oscillator_worse_than_the_image_states_breaks_the_bound() {
    // The bound rests on the drift figure. With an oscillator ten times worse than
    // stated and answers that stop coming, a stated time leaves its bound: this shows
    // the assertion in the run above can fail, and what the figure is for.
    let mut u = unit(BOOT, Reason::PowerOn);
    let mut clock = Clock::new(evidence_time::Config { drift_ppm: TABLES.drift_ppm, max_resync_step_us: SECOND, limit_us: 50_000 }).unwrap();
    let heartbeat = drain(&mut u, NO_TIME(0)).iter().find(|s| s.0 == Kind::Heartbeat).unwrap().1;
    let Ok(Action::SetTime(fix)) = u.on_command(&TABLES, &to(BOOT, 0, time(heartbeat, NOON, 0)), 0) else { panic!() };
    clock.offer(fix.mono_us, reading_of(&fix)).unwrap();
    // An hour of true time; the oscillator ran 1,000 ppm fast, the image says 100.
    let elapsed = 3_600 * SECOND;
    let now = elapsed + elapsed / 1_000;
    let t = stated(&clock, now);
    let (wall, bound) = (t.wall_us.unwrap(), t.uncertainty_us.unwrap());
    let error = (NOON + elapsed).abs_diff(wall);
    assert_eq!((error, bound), (3_600_000, 360_397));
    assert!(error > bound as u64);
}
