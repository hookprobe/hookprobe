// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bench `evtime` (backlog T-1, never shipped, QEMU only): `os/rf/evidence-time` in the kernel, against a skewed clock.
//!
//! ADR draft `evidence-time` is **not ratified**. So this is a self-test and nothing else: the kernel's own time service, its
//! evidence records and their format are untouched, and nothing outside this file sees a stamp made here. **Every figure
//! is made up**, the drift bound first of all: nobody has measured the oscillator of a board.
//!
//! Three things the host model leaves to its caller are done here:
//! - **Authenticated** is checked, not said: a setting carries an HMAC over a number that was asked for once. An old
//!   setting with a good HMAC is as harmful as a forged one (`old_answer`), so the number counts as much as the key.
//! - The **way of the answer** is part of its uncertainty: the source read its clock at some moment between the question
//!   and the answer, and nothing says when.
//! - A **counter is read in whole microseconds**, so each reading of it is up to 1 us early (`READ_US`). The
//!   model rounds its bound up, which hides this nearly always, and not always (`one_reading`).
//!
//! Not decided here: whether the estimator belongs in the kernel or at EL0 (open item 2 of the draft), and whether
//! any time source heqk has today counts as authenticated.

use boot_abi::kdf::hmac_sha256;
use evidence_time::{relate, Clock, Condition, Config, Reading, Refusal, Relation, Source, Stamp, State, UNBOUNDED};

const SECOND: u64 = 1_000_000;
/// Common time at the start of each run, microseconds since the Unix epoch: a made-up moment.
const EPOCH: u64 = 1_798_200_000_000_000;
/// The made-up drift bound, parts per million, and the other two figures a configuration has to state.
const PPM: i64 = 50;
const CFG: Config = Config { drift_ppm: PPM as u32, max_resync_step_us: 3_600 * SECOND, limit_us: 100_000 };
/// A counter read in whole microseconds says up to this much too little.
const READ_US: u32 = 1;
/// Test key. It is in this source file, so it protects nothing.
const KEY: [u8; 32] = *b"evtime self-test key, not secret";

/// What a time source sends: its time, how far off it may be, and the number it was asked with.
#[derive(Clone, Copy)]
struct Setting {
    nonce: u64,
    wall_us: u64,
    within_us: u64,
    tag: [u8; 32],
}

fn tag(key: &[u8; 32], nonce: u64, wall_us: u64, within_us: u64) -> [u8; 32] {
    let mut m = [0u8; 24];
    m[..8].copy_from_slice(&nonce.to_le_bytes());
    m[8..16].copy_from_slice(&wall_us.to_le_bytes());
    m[16..].copy_from_slice(&within_us.to_le_bytes());
    hmac_sha256(key, &m)
}

impl Setting {
    fn signed(key: &[u8; 32], nonce: u64, wall_us: u64, within_us: u64) -> Setting {
        Setting { nonce, wall_us, within_us, tag: tag(key, nonce, wall_us, within_us) }
    }
}

/// A question that is out: its number, and the counter when it was asked.
struct Asked {
    nonce: u64,
    mono_us: u64,
}

/// The clock of one sensor, and the question it has open.
struct Sensor {
    clock: Clock,
    asked: Option<Asked>,
    next_nonce: u64,
}

impl Sensor {
    fn new(cfg: Config) -> Option<Sensor> {
        Some(Sensor { clock: Clock::new(cfg).ok()?, asked: None, next_nonce: 1 })
    }

    fn ask(&mut self, mono_us: u64) -> u64 {
        let nonce = self.next_nonce;
        self.next_nonce += 1;
        self.asked = Some(Asked { nonce, mono_us });
        nonce
    }

    /// An answer came. It is authenticated only if the key made it AND it answers the open question; the right answer
    /// closes the question, a wrong one does not, or anybody could shut the right one out.
    fn answer(&mut self, mono_us: u64, s: &Setting) -> Result<evidence_time::Taken, Refusal> {
        let want = tag(&KEY, s.nonce, s.wall_us, s.within_us);
        let same = want.iter().zip(&s.tag).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0;
        let open = self.asked.as_ref().filter(|q| same && q.nonce == s.nonce).map(|q| q.mono_us);
        let authenticated = open.is_some();
        // the source read its clock between the question and now: take the middle, and half the way as uncertainty
        let way = open.map_or(0, |from| mono_us.saturating_sub(from)).saturating_add(READ_US as u64);
        let on_the_way = way.div_ceil(2).saturating_add(self.clock.config().drift_over(way)).saturating_add(READ_US as u64);
        let r = Reading { wall_us: s.wall_us.saturating_add(way / 2), uncertainty_us: s.within_us.saturating_add(on_the_way), source: Source::Sntp, authenticated };
        if authenticated {
            self.asked = None;
        }
        self.clock.offer(mono_us, r)
    }

    fn now(&self, mono_us: u64) -> Stamp {
        self.clock.stamp(mono_us, READ_US)
    }
}

/// The same numbers in every boot.
struct Lcg(u64);

impl Lcg {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
    fn between(&mut self, low: i64, high: i64) -> i64 {
        low + self.below((high - low + 1) as u64) as i64
    }
}

/// A counter that gains or loses `ppm` against true time, read in whole microseconds.
struct Oscillator {
    /// Millionths of a microsecond, so nothing is lost to rounding before it is read.
    fine: u128,
    ppm: i64,
}

impl Oscillator {
    fn new(started_us: u64, ppm: i64) -> Oscillator {
        Oscillator { fine: started_us as u128 * 1_000_000, ppm }
    }
    fn run(&mut self, true_us: u64) {
        self.fine += true_us as u128 * (1_000_000 + self.ppm) as u128;
    }
    fn read(&self) -> u64 {
        (self.fine / 1_000_000) as u64
    }
}

fn holds(s: &Stamp, true_wall: u64) -> bool {
    s.interval().is_some_and(|i| i.earliest_us <= true_wall && true_wall <= i.latest_us)
}

/// What was seen in `drifting`. All counts.
#[derive(Default)]
struct Seen {
    stamps: u32,
    outside: u32,
    /// Without a setting: the bound shrank, or was the same after `A_MICROSECOND` and more.
    narrower: u32,
    stood_still: u32,
    /// It was the same after less than that: the drift was under the 1 us the bound is counted in.
    too_short: u32,
    /// Settings taken, and those among them that left the bound wider than before.
    taken: u32,
    taken_wider: u32,
    /// Forged or old settings offered, and those that changed anything.
    bad: u32,
    bad_moved: u32,
    /// Pairs of events on the two sensors: told apart, and told apart the wrong way round.
    ordered: u32,
    wrong_order: u32,
    widest_us: u64,
}

const STEPS: u32 = 3_000;
/// After this long the made-up drift comes to 1 us, the smallest step of a bound.
const A_MICROSECOND: u64 = (1_000_000 / PPM) as u64;

/// Two sensors, each with an oscillator that wanders within `low..=high` ppm, set now and then by a source that is
/// right to within what it states. In between come forged and old settings.
fn drifting(cfg: Config, low: i64, high: i64) -> Option<Seen> {
    let mut rng = Lcg(0x7131);
    let mut n = Seen::default();
    let mut true_us = EPOCH;
    let mut osc = [Oscillator::new(7 * SECOND, 0), Oscillator::new(90 * SECOND, 0)];
    let mut sensor = [Sensor::new(cfg)?, Sensor::new(cfg)?];
    let mut old: [Option<Setting>; 2] = [None; 2];
    let mut before = [(0u64, UNBOUNDED); 2];
    let mut event: [Option<(Stamp, u64)>; 2] = [None; 2];

    for step in 0..STEPS {
        for o in &mut osc {
            o.ppm = rng.between(low, high);
        }
        let dt = 1_000 + rng.below(20 * SECOND);
        true_us += dt;
        osc.iter_mut().for_each(|o| o.run(dt));
        let i = (step % 2) as usize;

        // a forged setting (one bit of its time turned) and one that answered an earlier question
        let nonce = sensor[i].ask(osc[i].read());
        let mut forged = Setting::signed(&KEY, nonce, true_us, 1);
        forged.wall_us ^= 1 << rng.below(40);
        let synced = sensor[i].clock.state() == State::Synchronised;
        for bad in [Some(forged), old[i]].into_iter().flatten().filter(|_| synced) {
            let was = sensor[i].now(osc[i].read());
            let refused = sensor[i].answer(osc[i].read(), &bad) == Err(Refusal::NotAuthenticated);
            n.bad += 1;
            n.bad_moved += (!refused || sensor[i].now(osc[i].read()) != was) as u32;
        }

        // the real answer, in one step of six: asked now, read by the source somewhere on the way
        let mut set = false;
        if rng.below(6) == 0 {
            let (there, back) = (rng.below(20_000), rng.below(20_000));
            let within = 100 + rng.below(5_000);
            let at_source = (true_us + there) as i64 + rng.between(-(within as i64), within as i64);
            true_us += there + back;
            osc.iter_mut().for_each(|o| o.run(there + back));
            let s = Setting::signed(&KEY, nonce, at_source as u64, within);
            let was = sensor[i].now(osc[i].read()).uncertainty_us;
            if sensor[i].answer(osc[i].read(), &s).is_ok() {
                set = true;
                n.taken += 1;
                n.taken_wider += (sensor[i].now(osc[i].read()).uncertainty_us > was) as u32;
            }
            old[i] = Some(s);
        }

        for k in 0..2 {
            let s = sensor[k].now(osc[k].read());
            if s.uncertainty_us == UNBOUNDED {
                continue;
            }
            n.stamps += 1;
            n.outside += !holds(&s, true_us) as u32;
            n.widest_us = n.widest_us.max(s.uncertainty_us);
            let (then, was) = before[k];
            if !(set && k == i) && was != UNBOUNDED {
                let short = s.mono_us - then < A_MICROSECOND;
                n.narrower += (s.uncertainty_us < was) as u32;
                n.stood_still += (s.uncertainty_us == was && !short) as u32;
                n.too_short += (s.uncertainty_us == was && short) as u32;
            }
        }
        // an event on this sensor, against the last one on the other: near in time, so the bounds matter
        let gap = rng.below(200_000);
        true_us += gap;
        osc.iter_mut().for_each(|o| o.run(gap));
        event[i] = Some((sensor[i].now(osc[i].read()), true_us));
        let later = rng.below(200_000);
        true_us += later;
        osc.iter_mut().for_each(|o| o.run(later));
        event[1 - i] = Some((sensor[1 - i].now(osc[1 - i].read()), true_us));
        if let [Some((a, ta)), Some((b, tb))] = &event {
            match relate(a, b) {
                Relation::Before => (n.ordered, n.wrong_order) = (n.ordered + 1, n.wrong_order + (ta >= tb) as u32),
                Relation::After => (n.ordered, n.wrong_order) = (n.ordered + 1, n.wrong_order + (ta <= tb) as u32),
                _ => {}
            }
        }
        // the stamps of these events are later than the ones above
        for k in 0..2 {
            before[k] = (osc[k].read(), sensor[k].now(osc[k].read()).uncertainty_us);
        }
    }
    Some(n)
}

/// A day without a setting: the bound is over the limit and says so, it holds, and one good setting narrows it. Returns
/// the bound after the day, in microseconds.
fn a_day_alone() -> Option<(bool, u64)> {
    let mut s = Sensor::new(CFG)?;
    let mut o = Oscillator::new(3 * SECOND, -PPM);
    // never set: no estimate; then a setting nobody signed: an estimate, and no bound
    let never = s.now(o.read()) == Stamp { mono_us: o.read(), wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None };
    let unsigned = Setting { nonce: 0, wall_us: EPOCH, within_us: 10, tag: [0; 32] };
    let provisional = s.answer(o.read(), &unsigned).is_ok_and(|t| t.provisional)
        && s.now(o.read()).uncertainty_us == UNBOUNDED
        && s.clock.condition(o.read()) == Some(Condition::Unsynchronised);
    let q = s.ask(o.read());
    let set = s.answer(o.read(), &Setting::signed(&KEY, q, EPOCH, 1_000)).is_ok() && s.clock.condition(o.read()).is_none();
    let day = 86_400 * SECOND;
    o.run(day);
    let after = s.now(o.read());
    let wide = after.uncertainty_us;
    let alone = holds(&after, EPOCH + day)
        && wide >= day / 1_000_000 * PPM as u64
        && matches!(s.clock.condition(o.read()), Some(Condition::AboveLimit { .. }));
    let q = s.ask(o.read());
    let again = s.answer(o.read(), &Setting::signed(&KEY, q, EPOCH + day, 1_000)).is_ok();
    let narrow = s.now(o.read());
    Some((never && provisional && set && alone && again && narrow.uncertainty_us < 2_000 && holds(&narrow, EPOCH + day), wide))
}

/// Why the number counts: an answer held back for 30 ms is signed, and states 1 ms. Taken as authenticated it would give a
/// bound that does not hold the true time; here it is refused, and the bound still holds.
fn old_answer() -> Option<bool> {
    let mut s = Sensor::new(CFG)?;
    let mut o = Oscillator::new(SECOND, 0);
    let q = s.ask(o.read());
    s.answer(o.read(), &Setting::signed(&KEY, q, EPOCH, 1_000)).ok()?;
    let apart = 1_000 * SECOND;
    o.run(apart);
    let q = s.ask(o.read());
    let held_back = Setting::signed(&KEY, q, EPOCH + apart, 1_000);
    s.asked = None; // the question was given up
    o.run(30_000);
    let truth = EPOCH + apart + 30_000;
    let mut believing = s.clock.clone();
    let taken = believing.offer(o.read(), Reading { wall_us: held_back.wall_us, uncertainty_us: held_back.within_us, source: Source::Sntp, authenticated: true }).is_ok();
    let lied = taken && !holds(&believing.stamp(o.read(), READ_US), truth);
    let refused = s.answer(o.read(), &held_back) == Err(Refusal::NotAuthenticated) && holds(&s.now(o.read()), truth);
    Some(lied && refused)
}

/// The shortest case where the microsecond a counter reading loses decides: 50 ppm slow for 20 001 us, the clock is 2 us
/// off and the drift alone gives 1.
fn one_reading() -> Option<bool> {
    const T: u64 = 20_001;
    let mut s = Sensor::new(CFG)?;
    let mut o = Oscillator::new(0, -PPM);
    let mut exact = s.clock.clone();
    exact.offer(0, Reading { wall_us: EPOCH, uncertainty_us: 0, source: Source::Sntp, authenticated: true }).ok()?;
    let q = s.ask(0);
    s.answer(0, &Setting::signed(&KEY, q, EPOCH, 0)).ok()?;
    o.run(T);
    Some(!holds(&exact.stamp(o.read(), 0), EPOCH + T) && holds(&s.now(o.read()), EPOCH + T))
}

/// The same with the counter of this machine as true time, and a clock that is made to run slow against it. Returns
/// (held all along and grew, a clock told a drift a hundred times too small was found outside).
fn live() -> Option<(bool, bool)> {
    const SKEW: i64 = 1_000;
    const RUN_US: u64 = 20_000;
    let us = |t: u64| (t as u128 * 1_000_000 / crate::clock::freq().max(1) as u128) as u64;
    let mut honest = Sensor::new(Config { drift_ppm: SKEW as u32, ..CFG })?;
    let mut wrong = Sensor::new(Config { drift_ppm: (SKEW / 100) as u32, ..CFG })?;
    let t0 = us(crate::clock::ticks());
    for s in [&mut honest, &mut wrong] {
        let q = s.ask(0);
        s.answer(0, &Setting::signed(&KEY, q, EPOCH, 1)).ok()?;
    }
    let first = honest.now(0).uncertainty_us;
    let (mut held, mut last, mut outside) = (true, first, false);
    loop {
        let passed = us(crate::clock::ticks()) - t0;
        let mut o = Oscillator::new(0, -SKEW);
        o.run(passed);
        let s = honest.now(o.read());
        held &= holds(&s, EPOCH + passed) && s.uncertainty_us >= last;
        last = s.uncertainty_us;
        outside |= !holds(&wrong.now(o.read()), EPOCH + passed);
        if passed >= RUN_US {
            return Some((held && last > first, outside));
        }
    }
}

/// `[P-evtime]`
pub fn selftest() -> bool {
    let n = drifting(CFG, -PPM, PPM).unwrap_or_default();
    // the same world, and a clock that is told a tenth of the drift: the checks above do not pass by being too wide to fail
    let told = drifting(Config { drift_ppm: PPM as u32 / 10, ..CFG }, PPM * 3 / 5, PPM).unwrap_or_default();
    let (day, wide) = a_day_alone().unwrap_or_default();
    let old = old_answer().unwrap_or(false);
    let read = one_reading().unwrap_or(false);
    let (held, outside) = live().unwrap_or_default();

    let bound = n.stamps > STEPS && n.outside == 0;
    let widens = bound && n.narrower + n.stood_still == 0 && n.too_short < STEPS / 100;
    let narrows = n.taken > STEPS / 20 && n.taken_wider == 0 && n.bad > STEPS && n.bad_moved == 0;
    let order = n.ordered > STEPS / 2 && n.wrong_order == 0;
    let control = told.outside > STEPS / 10;
    let pass = bound && widens && narrows && order && control && day && old && read && held && outside;
    arch_aarch64::_print(format_args!(
        " [P-evtime] {} — bench T-1 (ADR draft evidence-time, not ratified; drift figures MADE UP, kernel time and records untouched): true time inside the bound in {} of {} stamps of two clocks wandering within {} ppm={} | without a setting never narrower, and wider after every 20 ms and more={} (widest {} us, {} steps too short to count) | {} signed answers narrowed it, {} forged or old ones changed nothing={} | {} pairs of events put in order, {} the wrong way round={} | told a tenth of the drift, {} stamps miss the true time={} | unsigned gives no bound, a day alone gives {} us and says so, one setting narrows it={} | an old signed answer would have lied and is refused={} | the microsecond a counter reading loses is counted={} | on this machine's counter, skewed: held and grew={}, told too little it fails={}\n",
        if pass { "PASS" } else { "FAIL" },
        n.stamps - n.outside, n.stamps, PPM, bound, widens, n.widest_us, n.too_short,
        n.taken, n.bad, narrows, n.ordered, n.wrong_order, order, told.outside, control, wide, day, old, read, held, outside
    ));
    pass
}
