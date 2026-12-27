// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The unit's telemetry core, alone and then end to end against the node's table
//! (`sensor-ingest`), over a link that is clean, down for a while, or lossy.
//!
//! Both ends are this workspace's own code and share one layout, so this shows that the
//! two agree with each other and with the telemetry contract's rules. It does not show
//! either against a device: there is none. The limits are made up.

use sensor_ingest::{
    decode, Body, Detail, Health, Ingest, Limits, Observation, Op, OpSet, Reason, Refusal, TimeSource, UnitTime, UpdateState, UpdateStatus,
    Verdict, MAX_MESSAGE, MAX_RECORD,
};
use sensor_unit::{Config, ConfigError, Firmware, Kind, Observed, Poll, Stats, Unit};

const KEY: u32 = 0x005E_0A01;
const MEASUREMENT: [u8; 32] = [0x3C; 32];
const FIRMWARE: Firmware = Firmware { version: 0x0001_0000, version_counter: 3, measurement: MEASUREMENT };
const CONFIG: Config = Config { key_ref: KEY, max_record: 320, rate_per_s: 50, burst: 20, heartbeat_period_us: SECOND, health_period_us: 10 * SECOND, bursts_per_record: 1 };
const NODE: Limits = Limits { max_record: 320, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3 * SECOND, max_time_uncertainty_us: 50_000 };
const SECOND: u64 = 1_000_000;
const MS: u64 = 1_000;

fn at(mono_us: u64) -> UnitTime {
    UnitTime { mono_us, wall_us: Some(1_800_000_000_000_000 + mono_us), uncertainty_us: Some(4_000), source: TimeSource::Sntp }
}

/// A band aggregate that says which one it is: the `n`th, in its value.
fn nth(n: u64) -> Observation<'static> {
    Observation {
        gain: 1,
        uncertainty_cdb: 200,
        centre_khz: 868_300,
        width_khz: 600,
        window_us: 100_000,
        value_cdb: (n % 20_000) as i16 - 10_000,
        unit: sensor_ingest::Unit::CentiDbfs,
        detail: Detail::Aggregate { peak_cdb: -7_000, occupancy_pm: (n % 1_001) as u16 },
    }
}

const HEALTHY: Health = Health { conditions: OpSet::EMPTY, temperature_dc: 412, band_plan: 2, gain_mode: 1 };

fn unit<const N: usize>(boot: u32) -> Unit<N> {
    Unit::new(CONFIG, FIRMWARE, boot, Reason::PowerOn, 0).unwrap()
}

fn node() -> Ingest<1> {
    let mut t = Ingest::new(NODE).unwrap();
    assert!(t.enroll(0, KEY, Some(MEASUREMENT), 0));
    t
}

/// Everything the unit has to send at `now`, as (kind, number, bytes).
fn drain<const N: usize>(u: &mut Unit<N>, now: u64) -> Vec<(Kind, u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut buf = [0u8; MAX_RECORD];
    while let Poll::Record { len, kind, seq } = u.poll(at(now), &mut buf) {
        out.push((kind, seq, buf[..len].to_vec()));
    }
    out
}

fn kinds(sent: &[(Kind, u64, Vec<u8>)]) -> Vec<Kind> {
    sent.iter().map(|s| s.0).collect()
}

// ---------------------------------------------------------------------------------
// The unit alone
// ---------------------------------------------------------------------------------

#[test]
fn a_configuration_that_cannot_work_is_refused() {
    let new = |cfg| Unit::<4>::new(cfg, FIRMWARE, 1, Reason::PowerOn, 0).err();
    assert_eq!(new(CONFIG), None);
    assert_eq!(new(Config { max_record: 87, ..CONFIG }), Some(ConfigError::RecordSize), "a boot report would not fit");
    assert_eq!(new(Config { max_record: 513, ..CONFIG }), Some(ConfigError::RecordSize));
    assert_eq!(new(Config { rate_per_s: 0, ..CONFIG }), Some(ConfigError::Rate));
    assert_eq!(new(Config { burst: 0, ..CONFIG }), Some(ConfigError::Burst));
    assert_eq!(new(Config { heartbeat_period_us: 0, ..CONFIG }), Some(ConfigError::Heartbeat));
    assert_eq!(new(Config { health_period_us: 0, ..CONFIG }), Some(ConfigError::Health));
    assert_eq!(Unit::<0>::new(CONFIG, FIRMWARE, 1, Reason::PowerOn, 0).err(), Some(ConfigError::Buffer));
}

#[test]
fn the_boot_report_goes_first_on_every_channel_then_health_and_a_heartbeat() {
    let mut u: Unit<8> = unit(1);
    u.set_health(HEALTHY);
    u.observe(at(0), &nth(0));
    assert!(drain(&mut u, 0).is_empty(), "no channel, nothing sent");

    u.link_up();
    assert_eq!(kinds(&drain(&mut u, 0)), [Kind::Boot, Kind::Health, Kind::Heartbeat, Kind::Observation]);
    assert!(drain(&mut u, 500 * MS).is_empty(), "nothing is due");

    u.link_down();
    u.observe(at(600 * MS), &nth(1));
    assert!(drain(&mut u, 5 * SECOND).is_empty());
    // A new channel: the node may be a table that has forgotten this boot.
    u.link_up();
    assert_eq!(kinds(&drain(&mut u, 5 * SECOND)), [Kind::Boot, Kind::Health, Kind::Heartbeat, Kind::Observation]);
}

#[test]
fn records_are_numbered_as_they_leave_and_each_is_one_the_node_reads() {
    let mut u: Unit<64> = unit(9);
    let message = [0x5A; MAX_MESSAGE];
    let given: Vec<Observation<'_>> = (0..40u64)
        .map(|n| match n % 3 {
            0 => nth(n),
            1 => Observation { detail: Detail::Burst { offset_us: n as u32, duration_us: 1 + n as u32 }, ..nth(n) },
            _ => Observation { detail: Detail::Message { protocol: 1, bytes: &message[..1 + (n as usize * 6) % MAX_MESSAGE] }, ..nth(n) },
        })
        .collect();
    for (n, o) in given.iter().enumerate() {
        assert_eq!(u.observe(at(n as u64 * 100), o), Observed::Held);
    }
    u.link_up();
    // The burst is twenty records, so it takes a while: poll once a millisecond.
    let mut sent = Vec::new();
    for ms in 0..2_000 {
        sent.extend(drain(&mut u, ms * MS));
    }
    let numbers: Vec<u64> = sent.iter().map(|s| s.1).collect();
    assert_eq!(numbers, (0..sent.len() as u64).collect::<Vec<_>>(), "no number skipped or used twice");
    let mut back = Vec::new();
    for (kind, seq, bytes) in &sent {
        let record = decode(bytes).expect("the node reads what the unit writes");
        assert_eq!((record.header.key_ref, record.header.boot, record.header.seq, record.header.minor), (KEY, 9, *seq, 0));
        assert!(bytes.len() <= CONFIG.max_record as usize);
        if let Body::Observation(o) = record.body {
            assert_eq!(*kind, Kind::Observation);
            back.push((record.header.time, o));
        }
    }
    // First in, first out, each with the time it was made and not the time it left.
    assert_eq!(back.len(), 40);
    for (n, (time, o)) in back.iter().enumerate() {
        assert_eq!((*time, *o), (at(n as u64 * 100), given[n]));
    }
    assert_eq!(u.stats(), Stats { observed: 40, observations_sent: 40, records_sent: sent.len() as u64, ..Stats::default() });
}

#[test]
fn a_full_buffer_drops_its_oldest_and_the_heartbeat_says_how_many() {
    let mut u: Unit<8> = unit(1);
    let did: Vec<_> = (0..20).map(|n| u.observe(at(n), &nth(n))).collect();
    assert_eq!(did, [vec![Observed::Held; 8], vec![Observed::HeldDroppingOldest; 12]].concat());
    assert_eq!((u.buffered(), u.stats().dropped, u.stats().observed), (8, 12, 20));

    u.link_up();
    let sent = drain(&mut u, 0);
    assert_eq!(kinds(&sent)[..2], [Kind::Boot, Kind::Heartbeat]);
    let Body::Heartbeat(beat) = decode(&sent[1].2).unwrap().body else { panic!() };
    assert_eq!((beat.dropped, beat.buffered), (12, 8));
    // What is left is the newest eight, oldest first.
    let left: Vec<_> = sent[2..].iter().map(|s| decode(&s.2).unwrap().header.time.mono_us).collect();
    assert_eq!(left, (12..20).collect::<Vec<_>>());
}

#[test]
fn what_the_layout_cannot_state_or_the_limit_cannot_carry_is_not_held() {
    let mut u: Unit<8> = Unit::new(Config { max_record: 200, ..CONFIG }, FIRMWARE, 1, Reason::PowerOn, 0).unwrap();
    let message = [1u8; MAX_MESSAGE];
    let long = |len: usize| Observation { detail: Detail::Message { protocol: 1, bytes: &message[..len] }, ..nth(0) };
    assert_eq!(u.observe(at(0), &Observation { width_khz: 0, ..nth(0) }), Observed::Refused);
    assert_eq!(u.observe(at(0), &Observation { detail: Detail::Aggregate { peak_cdb: 0, occupancy_pm: 1_001 }, ..nth(0) }), Observed::Refused);
    assert_eq!(u.observe(at(0), &long(0)), Observed::Refused, "an empty message");
    // 44 bytes of header, 20 common, one for the protocol: 135 bytes of message is the most 200 carries.
    assert_eq!(u.observe(at(0), &long(136)), Observed::Refused);
    assert_eq!(u.observe(at(0), &long(135)), Observed::Held);
    // A time with no source is one the layout cannot state.
    let unstated = UnitTime { mono_us: 0, wall_us: Some(5), uncertainty_us: None, source: TimeSource::None };
    assert_eq!(u.observe(unstated, &nth(0)), Observed::Refused);
    assert_eq!(u.stats(), Stats { observed: 1, refused: 5, ..Stats::default() });
    assert_eq!(u.buffered(), 1);
}

#[test]
fn the_unit_keeps_to_its_own_rate() {
    let mut u: Unit<1024> = unit(1);
    for n in 0..1_000 {
        u.observe(at(0), &nth(n));
    }
    u.link_up();
    let at_once = drain(&mut u, 0).len();
    assert_eq!(at_once, CONFIG.burst as usize);
    let mut sent = at_once as u64;
    for ms in 1..=10_000 {
        sent += drain(&mut u, ms * MS).len() as u64;
    }
    assert_eq!(sent, CONFIG.burst as u64 + 10 * CONFIG.rate_per_s as u64, "the burst, and the rate over ten seconds");
    // The heartbeat is not starved by the backlog: ten seconds, a heartbeat each second.
    assert_eq!(sent - u.stats().observations_sent, 1 + 11, "a boot report and eleven heartbeats");
}

#[test]
fn heartbeats_and_health_keep_their_periods_and_a_change_of_health_goes_at_once() {
    let mut u: Unit<4> = unit(1);
    u.set_health(HEALTHY);
    u.link_up();
    let mut sent = Vec::new();
    for ms in 0..60_000 {
        if ms == 34_500 {
            u.set_health(HEALTHY); // the same health again: nothing to say
        }
        if ms == 42_250 {
            u.set_health(Health { conditions: OpSet::of(Op::Temperature), ..HEALTHY });
        }
        sent.extend(drain(&mut u, ms * MS).into_iter().map(|s| (ms, s.0)));
    }
    let when = |k: Kind| sent.iter().filter(|s| s.1 == k).map(|s| s.0).collect::<Vec<_>>();
    assert_eq!(when(Kind::Boot), [0]);
    assert_eq!(when(Kind::Heartbeat), (0..60).map(|s| s * 1_000).collect::<Vec<_>>());
    // Every ten seconds, then at once when it changed, then every ten seconds from there.
    assert_eq!(when(Kind::Health), [0, 10_000, 20_000, 30_000, 40_000, 42_250, 52_250]);
}

#[test]
fn an_update_status_goes_before_health_and_only_the_latest_is_sent() {
    let mut u: Unit<4> = unit(1);
    u.link_up();
    drain(&mut u, 0);
    u.set_health(HEALTHY);
    u.set_update(UpdateStatus { state: UpdateState::Verifying, slot: 1, version_counter: 4 });
    u.set_update(UpdateStatus { state: UpdateState::Trial, slot: 1, version_counter: 4 });
    let sent = drain(&mut u, 100 * MS);
    assert_eq!(kinds(&sent), [Kind::Update, Kind::Health]);
    let Body::Update(status) = decode(&sent[0].2).unwrap().body else { panic!() };
    assert_eq!(status.state, UpdateState::Trial);
}

#[test]
fn a_record_that_cannot_be_written_changes_nothing() {
    let mut u: Unit<4> = unit(1);
    u.observe(at(0), &nth(0));
    u.link_up();
    let mut short = [0u8; 40];
    assert_eq!(u.poll(at(0), &mut short), Poll::Unwritable);
    let unstated = UnitTime { mono_us: 0, wall_us: Some(5), uncertainty_us: None, source: TimeSource::None };
    let mut buf = [0u8; MAX_RECORD];
    assert_eq!(u.poll(unstated, &mut buf), Poll::Unwritable);
    assert_eq!((u.next_seq(), u.stats().records_sent, u.buffered()), (0, 0, 1));
    assert!(matches!(u.poll(at(0), &mut buf), Poll::Record { kind: Kind::Boot, seq: 0, .. }));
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
fn whatever_is_done_to_it_every_observation_is_sent_dropped_or_still_held() {
    let mut rng = Lcg(0x5E_0A_01);
    let mut u: Unit<16> = unit(3);
    let message = [0x33u8; MAX_MESSAGE];
    let (mut now, mut expect_seq, mut buf) = (0u64, 0u64, [0u8; MAX_RECORD]);
    let (mut made_at, mut next_out) = (Vec::new(), 0usize);
    for _ in 0..200_000 {
        now += rng.next(30) * MS;
        match rng.next(12) {
            0 => u.link_down(),
            1 | 2 => u.link_up(),
            3 => u.set_health(Health { temperature_dc: rng.next(900) as i16, ..HEALTHY }),
            4..=7 => {
                let o = match rng.next(3) {
                    0 => nth(now),
                    1 => Observation { detail: Detail::Burst { offset_us: 5, duration_us: 1 + rng.next(1_000) as u32 }, ..nth(now) },
                    _ => Observation { detail: Detail::Message { protocol: 1, bytes: &message[..1 + rng.next(250) as usize] }, ..nth(now) },
                };
                match u.observe(at(now), &o) {
                    Observed::Held => made_at.push(now),
                    Observed::HeldDroppingOldest => {
                        made_at.push(now);
                        next_out += 1; // the oldest not yet sent is the one that went
                    }
                    Observed::Refused => panic!("an observation the layout holds was refused"),
                }
            }
            _ => {
                if let Poll::Record { len, kind, seq } = u.poll(at(now), &mut buf) {
                    assert!(u.linked());
                    assert_eq!(seq, expect_seq);
                    expect_seq += 1;
                    let record = decode(&buf[..len]).expect("readable");
                    assert_eq!((record.header.seq, record.header.boot, record.header.key_ref), (seq, 3, KEY));
                    if kind == Kind::Observation {
                        assert_eq!(record.header.time, at(made_at[next_out]), "out of the order they were made in");
                        next_out += 1;
                    }
                }
            }
        }
        let s = u.stats();
        assert!(u.buffered() <= 16);
        assert_eq!(s.observed, s.observations_sent + s.dropped as u64 + u.buffered() as u64);
        assert_eq!(s.records_sent, expect_seq);
    }
    let s = u.stats();
    assert!(s.dropped > 1_000 && s.observations_sent > 5_000, "the run reached both: {s:?}");
}

// ---------------------------------------------------------------------------------
// The unit and the node
// ---------------------------------------------------------------------------------

/// A unit, a node and what happened between them. One clock for both unless a test
/// says otherwise.
struct Bench<const N: usize> {
    unit: Unit<N>,
    node: Ingest<1>,
    made: u64,
    /// Observations the node took, by the time they were made.
    taken: Vec<u64>,
    refused: Vec<Refusal>,
    raised: OpSet,
    lost_on_link: u64,
}

impl<const N: usize> Bench<N> {
    fn new() -> Self {
        Bench { unit: unit(1), node: node(), made: 0, taken: Vec::new(), refused: Vec::new(), raised: OpSet::EMPTY, lost_on_link: 0 }
    }

    fn observe(&mut self, now: u64) {
        self.unit.observe(at(now), &nth(self.made));
        self.made += 1;
    }

    /// Sends what the unit has at `unit_now`; `lose` says which datagrams the link eats.
    fn carry(&mut self, unit_now: u64, node_now: u64, mut lose: impl FnMut(u64) -> bool) {
        for (_, seq, bytes) in drain(&mut self.unit, unit_now) {
            if lose(seq) {
                self.lost_on_link += 1;
                continue;
            }
            match self.node.on_record(0, &bytes, node_now) {
                Verdict::Accepted(a) => {
                    self.raised = self.raised.union(a.raised);
                    if matches!(a.record.body, Body::Observation(_)) {
                        self.taken.push(a.record.header.time.mono_us);
                    }
                }
                Verdict::Refused(why) => self.refused.push(why),
            }
        }
    }
}

#[test]
fn an_hour_through_a_clean_link_is_taken_whole_by_the_node() {
    let mut b: Bench<64> = Bench::new();
    b.unit.set_health(HEALTHY);
    b.unit.link_up();
    for ms in 0..3_600_000u64 {
        let now = ms * MS;
        if ms % 125 == 0 {
            b.observe(now); // eight a second
        }
        b.carry(now, now, |_| false);
        if ms % 1_000 == 0 {
            b.node.tick(now, |_| panic!("silent at {ms} ms"));
        }
    }
    assert_eq!((b.made, b.taken.len()), (28_800, 28_800));
    assert!(b.refused.is_empty() && b.raised.is_empty());
    let (u, n) = (b.unit.stats(), b.node.stats(0));
    assert_eq!(u, Stats { observed: 28_800, observations_sent: 28_800, records_sent: 28_800 + 1 + 3_600 + 360, ..Stats::default() });
    assert_eq!(n, sensor_ingest::Stats { accepted: u.records_sent, ..Default::default() });
    assert_eq!((b.node.conditions(0), b.node.take_events(0)), (OpSet::EMPTY, OpSet::EMPTY));
    assert_eq!(b.node.restart_reason(0), Some(Reason::PowerOn));
}

#[test]
fn through_an_outage_the_unit_keeps_its_newest_and_the_node_is_told_what_was_lost() {
    let mut b: Bench<64> = Bench::new();
    b.unit.link_up();
    let (down, up) = (20_000u64, 50_000u64);
    let (mut silent_at, mut heard_again_at) = (None, None);
    for ms in 0..80_000u64 {
        let now = ms * MS;
        if ms == down {
            b.unit.link_down();
        }
        if ms == up {
            b.unit.link_up();
        }
        if ms % 100 == 0 {
            b.observe(now); // ten a second, link or no link
        }
        b.carry(now, now, |_| false);
        b.node.tick(now, |_| silent_at = Some(ms));
        if silent_at.is_some() && heard_again_at.is_none() && !b.node.conditions(0).contains(Op::Silent) {
            heard_again_at = Some(ms);
        }
    }
    // The node: silent once three seconds have passed since the last record it took (an
    // observation, 100 ms before the link went), and heard again when the link is back.
    assert_eq!((silent_at, heard_again_at), (Some(22_901), Some(50_000)));
    // Thirty seconds at ten a second, and the one made as the link came back: 301
    // observations into a buffer of 64 before anything could leave.
    let (u, n) = (b.unit.stats(), b.node.stats(0));
    assert_eq!(u.dropped, 237);
    assert_eq!(n.unit_dropped, 237, "the node's count of what the unit dropped is the unit's");
    assert_eq!(b.node.take_events(0), OpSet::of(Op::RecordsDropped), "drops, and no restart: the boot report came again for the same boot");
    assert_eq!((n.restarts, n.missing, b.refused.len()), (0, 0, 0));
    // Nothing is unaccounted for.
    assert_eq!(b.made, b.taken.len() as u64 + u.dropped as u64 + b.unit.buffered() as u64);
    assert_eq!(b.made, 800);
    // What was kept through the outage is the newest 64: the last 6.3 seconds of it.
    let first_after = b.taken.iter().copied().find(|t| *t >= down * MS).unwrap();
    assert_eq!(first_after, (up - 6_300) * MS);
    assert!(b.taken.windows(2).all(|w| w[0] < w[1]), "in the order they were made");
}

#[test]
fn what_the_link_loses_shows_at_the_node_as_gaps_and_not_as_drops() {
    let mut b: Bench<64> = Bench::new();
    b.unit.link_up();
    for ms in 0..60_000u64 {
        let now = ms * MS;
        if ms % 100 == 0 {
            b.observe(now);
        }
        b.carry(now, now, |seq| seq % 7 == 3);
    }
    let (u, n) = (b.unit.stats(), b.node.stats(0));
    assert_eq!(u.dropped, 0);
    assert_eq!(n.unit_dropped, 0);
    assert_eq!(n.accepted + b.lost_on_link, u.records_sent);
    // The last record sent may be a lost one the node has no later record to notice by.
    assert!(b.lost_on_link - n.missing <= 1, "{} lost, {} missing", b.lost_on_link, n.missing);
    assert_eq!((u.records_sent, b.lost_on_link, n.missing), (661, 94, 94), "the figures in the README");
    assert!(b.refused.is_empty());
    println!("lossy link: {} sent, {} lost on the link, {} missing at the node", u.records_sent, b.lost_on_link, n.missing);
}

#[test]
fn a_unit_that_starts_again_is_a_new_boot_to_the_node() {
    let mut b: Bench<16> = Bench::new();
    b.unit.link_up();
    for ms in 0..5_000u64 {
        if ms % 250 == 0 {
            b.observe(ms * MS);
        }
        b.carry(ms * MS, ms * MS, |_| false);
    }
    let before = b.node.stats(0).accepted;
    // The watchdog fires. What was in the buffer is gone; the counter in the unit's storage went up.
    b.unit = Unit::new(CONFIG, FIRMWARE, 2, Reason::Watchdog, 0).unwrap();
    b.raised = OpSet::EMPTY;
    b.unit.link_up();
    b.observe(0);
    b.carry(0, 6 * SECOND, |_| false);
    assert_eq!(b.raised, OpSet::of(Op::Restarted));
    assert_eq!((b.node.boot(0), b.node.restart_reason(0), b.node.stats(0).restarts), (Some(2), Some(Reason::Watchdog), 1));
    assert_eq!(b.node.stats(0).accepted, before + 3, "numbers start again at zero and are taken");
    assert!(b.refused.is_empty());
}

/// A run with more to send than the rate carries, the unit's clock fast by `fast_ppm`:
/// how many of the unit's records the node refused for its rate.
fn refused_for_rate(unit_rate: u16, fast_ppm: u64) -> (u64, u64) {
    let mut b: Bench<256> = Bench::new();
    b.unit = Unit::new(Config { rate_per_s: unit_rate, ..CONFIG }, FIRMWARE, 1, Reason::PowerOn, 0).unwrap();
    b.unit.link_up();
    for ms in 0..600_000u64 {
        let node_now = ms * MS;
        let unit_now = node_now + node_now * fast_ppm / 1_000_000;
        if ms % 10 == 0 {
            b.observe(unit_now); // a hundred a second: always more than the rate carries
        }
        b.carry(unit_now, node_now, |_| false);
    }
    assert!(b.refused.iter().all(|why| *why == Refusal::OverRate));
    (b.unit.stats().records_sent, b.refused.len() as u64)
}

#[test]
fn a_unit_clock_that_runs_fast_overruns_the_nodes_rate_unless_the_unit_is_set_below_it() {
    // The same limits on both sides and the same clock: nothing is refused.
    let (sent, refused) = refused_for_rate(50, 0);
    println!("same clock, same limits: {sent} sent, {refused} refused by the node for its rate");
    assert_eq!((sent, refused), (30_019, 0));
    // The same limits, and a unit whose clock runs one percent fast: it sends one
    // percent more than the node's clock allows, and the node refuses the excess.
    let (sent, refused) = refused_for_rate(50, 10_000);
    println!("unit clock 1 % fast, same limits: {sent} sent, {refused} refused by the node for its rate");
    assert_eq!((sent, refused), PIN_FAST);
    // With the unit set ten percent under the node's rate, the same clock costs nothing.
    let (sent, refused) = refused_for_rate(45, 10_000);
    println!("unit clock 1 % fast, unit ten percent under: {sent} sent, {refused} refused by the node for its rate");
    assert_eq!((sent, refused), (27_289, 0));
}

/// Measured, then pinned.
const PIN_FAST: (u64, u64) = (30_319, 300);
