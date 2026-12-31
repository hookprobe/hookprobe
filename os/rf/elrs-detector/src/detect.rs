// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Burst-list ExpressLRS detector.
//!
//! Input is a time-ordered list of observed RF bursts (arrival time + centre
//! frequency), as an SDR/FPGA front end would produce. The detector asks two
//! questions, the second stricter than the first:
//!
//! 1. **Grid + interval** — do the bursts sit on an ExpressLRS channel plan and arrive
//!    on one of its packet intervals?
//! 2. **Hop cadence** — does the channel stay constant for exactly `hop_interval`
//!    packet slots and then change, as an ExpressLRS link does?
//!
//! It does not look at the order in which channels are visited, and it does not
//! reproduce any link's hop sequence.
//!
//! Integer arithmetic only; no heap; no floats.

use crate::domains::{Domain, DOMAINS};
use crate::rates::RATES;

/// Proposed rule name and version for records this detector produces. The signed rule
/// set, not this crate, assigns the identifier a device uses.
pub const RULE_NAME: &str = "expresslrs-fhss";
/// See [`RULE_NAME`]. Bump it whenever a threshold or a table changes. Version 2
/// removed the hop-sequence check and with it the highest confidence step.
pub const RULE_VERSION: u16 = 2;
/// The highest confidence (0 to 100) this rule may assign.
///
/// Known false positives: any emitter on the same channel plan and packet timing,
/// including firmware derived from ExpressLRS. ExpressLRS is also used on ground and
/// water models and for telemetry, so a detection means "an ExpressLRS link", not "an
/// aircraft".
pub const MAX_CONFIDENCE: u8 = 60;
const _: () = assert!(MAX_CONFIDENCE <= 100 && Confidence::Medium.pct() <= MAX_CONFIDENCE);

/// At most this many bursts are examined per call (the first ones).
pub const MAX_BURSTS: usize = 256;
/// Analysis stops once the capture spans this many packet slots.
const MAX_SLOTS: u64 = 1024;

/// One observed burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Burst {
    /// Arrival time, microseconds, on the sensor's clock.
    pub t_us: u64,
    /// Estimated centre frequency, Hz.
    pub freq_hz: u64,
}

/// Detector tolerances.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// How far a burst may sit from a channel centre and still count as on-grid.
    pub freq_tol_hz: u32,
    /// Timing tolerance per packet slot (capped at a quarter of the interval).
    pub time_tol_us: u32,
    /// Minimum on-grid bursts before any decision is made.
    pub min_bursts: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config { freq_tol_hz: 100_000, time_tol_us: 150, min_bursts: 12 }
    }
}

/// How much of the ExpressLRS behaviour was confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// On a channel plan and on a packet interval, hopping, but cadence not confirmed.
    Low,
    /// Also changes channel on the hop cadence of an ExpressLRS air rate.
    Medium,
}

impl Confidence {
    /// The step on the 0-to-100 scale, never above [`MAX_CONFIDENCE`].
    pub const fn pct(self) -> u8 {
        match self {
            Confidence::Low => 30,
            Confidence::Medium => MAX_CONFIDENCE,
        }
    }
}

/// A detection. This is a statement about a **signal**, never about a person, an
/// identity or an intent; it must enter the evidence graph as a *Detection* only.
#[derive(Debug, Clone, Copy)]
pub struct Detection {
    pub domain: &'static Domain,
    /// More than one channel plan fits these bursts.
    pub domain_ambiguous: bool,
    pub interval_us: u32,
    /// Confirmed hop interval in packet slots, or 0 if cadence was not confirmed.
    pub hop_interval: u8,
    /// Bitmask over [`RATES`]: air rates consistent with the interval and cadence.
    pub rate_candidates: u16,
    pub bursts_used: u16,
    pub distinct_channels: u8,
    /// Percentage of burst gaps that were exactly one packet interval.
    pub interval_unit_pct: u8,
    /// Percentage of same-hop bursts that stayed on their hop's channel.
    pub cadence_pct: u8,
    pub confidence: Confidence,
}

/// Run the detector over `bursts` (which must be sorted by `t_us`).
pub fn detect(bursts: &[Burst], cfg: &Config) -> Option<Detection> {
    let mut best: Option<Detection> = None;
    let mut fits = 0u32;
    for domain in DOMAINS.iter() {
        if let Some(det) = analyze(domain, bursts, cfg) {
            fits += 1;
            let better = match &best {
                None => true,
                Some(b) => rank(&det) > rank(b),
            };
            if better {
                best = Some(det);
            }
        }
    }
    best.map(|mut d| {
        d.domain_ambiguous = fits > 1;
        d
    })
}

/// Ordering between candidate domains: confidence, then the most specific (smallest)
/// channel plan.
fn rank(d: &Detection) -> (Confidence, u8) {
    (d.confidence, u8::MAX - d.domain.channels)
}

fn analyze(domain: &'static Domain, bursts: &[Burst], cfg: &Config) -> Option<Detection> {
    // 1. Channel plan: keep the bursts that sit on this domain's grid.
    let mut t = [0u64; MAX_BURSTS];
    let mut ch = [0u8; MAX_BURSTS];
    let mut n = 0usize;
    let mut considered = 0usize;
    let mut seen: u128 = 0;
    for b in bursts.iter().take(MAX_BURSTS) {
        considered += 1;
        if let Some(c) = domain.channel_of(b.freq_hz, cfg.freq_tol_hz) {
            t[n] = b.t_us;
            ch[n] = c;
            n += 1;
            seen |= 1u128 << c;
        }
    }
    if n < cfg.min_bursts || n * 10 < considered * 9 {
        return None;
    }
    // A link that never leaves one or two channels is not frequency hopping.
    let distinct = seen.count_ones() as u8;
    if distinct < 3 {
        return None;
    }

    // 2. Packet interval: the air-rate interval that explains the gaps best.
    let mut chosen: Option<(u32, u32)> = None;
    for (i, rate) in RATES.iter().enumerate() {
        if rate.band != domain.band {
            continue;
        }
        if RATES[..i].iter().any(|p| p.band == rate.band && p.interval_us == rate.interval_us) {
            continue; // interval already scored
        }
        if let Some(pct) = interval_fit(&t[..n], rate.interval_us, cfg.time_tol_us) {
            if chosen.is_none_or(|(_, best_pct)| pct > best_pct) {
                chosen = Some((rate.interval_us, pct));
            }
        }
    }
    let (interval_us, unit_pct) = chosen?;
    let iv = interval_us as u64;

    // Slot number of each burst, tracked gap by gap so clock drift does not build up.
    let mut slot = [0u16; MAX_BURSTS];
    let mut used = 1usize;
    for i in 1..n {
        let d = t[i].saturating_sub(t[i - 1]);
        let s = slot[i - 1] as u64 + (d + iv / 2) / iv;
        if s >= MAX_SLOTS {
            break;
        }
        slot[i] = s as u16;
        used = i + 1;
    }
    let n = used;

    // 3. Hop cadence: the largest hop interval this air rate allows that the bursts obey.
    let mut hop = 0u8;
    let mut cadence_pct = 0u8;
    for h in (1..=16u8).rev() {
        if !RATES.iter().any(|r| r.band == domain.band && r.interval_us == interval_us && r.hop_interval == h) {
            continue;
        }
        let mut best_phase: Option<(u8, u32, u32)> = None;
        for p in 0..h {
            let (agree, pairs) = cadence(&slot[..n], &ch[..n], h, p);
            if pairs >= 4 && agree * 100 >= pairs * 85 {
                let better = match best_phase {
                    None => true,
                    Some((_, a, pr)) => agree as u64 * pr as u64 > a as u64 * pairs as u64,
                };
                if better {
                    best_phase = Some((p, agree, pairs));
                }
            }
        }
        if let Some((_, agree, pairs)) = best_phase {
            hop = h;
            cadence_pct = (agree * 100 / pairs) as u8;
            break;
        }
    }

    let mut rate_candidates = 0u16;
    for (i, r) in RATES.iter().enumerate() {
        if r.band == domain.band && r.interval_us == interval_us && (hop == 0 || r.hop_interval == hop) {
            rate_candidates |= 1 << i;
        }
    }

    let confidence = if hop > 0 { Confidence::Medium } else { Confidence::Low };

    Some(Detection {
        domain,
        domain_ambiguous: false,
        interval_us,
        hop_interval: hop,
        rate_candidates,
        bursts_used: n as u16,
        distinct_channels: distinct,
        interval_unit_pct: unit_pct as u8,
        cadence_pct,
        confidence,
    })
}

/// Score how well `interval` explains the gaps between bursts. Returns the percentage
/// of gaps that are exactly one interval, or `None` if the interval does not fit.
fn interval_fit(t: &[u64], interval: u32, time_tol: u32) -> Option<u32> {
    let iv = interval as u64;
    let tol = core::cmp::min(time_tol as u64, iv / 4);
    let (mut counted, mut consistent, mut unit) = (0u32, 0u32, 0u32);
    for w in t.windows(2) {
        let d = w[1].saturating_sub(w[0]);
        if d <= tol {
            continue; // same slot (or unsorted input): no information
        }
        counted += 1;
        let k = (d + iv / 2) / iv;
        if k >= 1 && d.abs_diff(k * iv) <= tol {
            consistent += 1;
            if k == 1 {
                unit += 1;
            }
        }
    }
    if counted < 4 || consistent * 100 < counted * 80 || unit * 100 < counted * 30 {
        return None;
    }
    Some(unit * 100 / counted)
}

/// For hop interval `h` and phase `p`: of the bursts that share a hop with an earlier
/// burst, how many are on that hop's channel. Returns `(agree, pairs)`.
fn cadence(slot: &[u16], ch: &[u8], h: u8, p: u8) -> (u32, u32) {
    let mut cur_block = u32::MAX;
    let mut cur_ch = 0u8;
    let (mut agree, mut pairs) = (0u32, 0u32);
    for i in 0..slot.len() {
        let b = (slot[i] as u32 + p as u32) / h as u32;
        if b == cur_block {
            pairs += 1;
            if ch[i] == cur_ch {
                agree += 1;
            }
        } else {
            cur_block = b;
            cur_ch = ch[i];
        }
    }
    (agree, pairs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain(name: &str) -> &'static Domain {
        DOMAINS.iter().find(|d| d.name == name).unwrap()
    }

    /// `n` bursts, one every `interval` microseconds, burst `i` on channel `at(i)`.
    fn every(interval: u64, n: usize, domain: &Domain, at: impl Fn(usize) -> u8) -> Vec<Burst> {
        (0..n).map(|i| Burst { t_us: 1_000 + i as u64 * interval, freq_hz: domain.channel_hz(at(i)) }).collect()
    }

    fn found(bursts: &[Burst]) -> Option<Detection> {
        detect(bursts, &Config::default())
    }

    /// Arrival times with these gaps between them.
    fn times(gaps: &[u64]) -> Vec<u64> {
        let mut t = vec![1_000];
        for gap in gaps {
            t.push(t[t.len() - 1] + gap);
        }
        t
    }

    // ---- the packet interval ----

    #[test]
    fn four_gaps_in_five_must_fit_and_three_in_ten_be_the_interval_itself() {
        let fit = |gaps: &[u64]| interval_fit(&times(gaps), 1_000, 100);
        assert_eq!(fit(&[1_000; 3]), None, "three gaps are too few");
        assert_eq!(fit(&[1_000; 4]), Some(100));
        assert_eq!(fit(&[1_000, 1_000, 1_000, 1_000, 1_500]), Some(80));
        assert_eq!(fit(&[1_000, 1_000, 1_000, 1_500]), None);
        let mut gaps = vec![2_000; 7];
        gaps.extend([1_000; 3]);
        assert_eq!(fit(&gaps), Some(30));
        gaps.push(2_000);
        assert_eq!(fit(&gaps), None);
    }

    #[test]
    fn a_gap_fits_up_to_the_tolerance_which_is_never_over_a_quarter_of_the_interval() {
        // three gaps of 1,000 and one other: all fit, or three in four do, which is too few
        let fits = |gap: u64, tol: u32| interval_fit(&times(&[1_000, 1_000, 1_000, gap]), 1_000, tol).is_some();
        assert_eq!((fits(1_100, 100), fits(1_101, 100)), (true, false));
        assert_eq!((fits(900, 100), fits(899, 100)), (true, false));
        assert_eq!((fits(3_250, 5_000), fits(3_251, 5_000)), (true, false));
        // a gap within the tolerance of nothing is a second burst in one slot: not counted
        assert_eq!(interval_fit(&times(&[1_000, 100, 1_000, 1_000, 1_000]), 1_000, 100), Some(100));
        assert_eq!(interval_fit(&times(&[1_000, 101, 1_000, 1_000]), 1_000, 100), None);
    }

    #[test]
    fn the_interval_that_most_gaps_are_is_taken_and_the_first_in_the_table_of_two_alike() {
        let plan = domain("ISM2G4");
        let cfg = Config { time_tol_us: 1_000, ..Config::default() };
        let interval = |gaps: [u64; 2]| {
            let gaps: Vec<u64> = (0..24).map(|i| gaps[i % 2]).collect();
            let bursts: Vec<Burst> = times(&gaps).iter().enumerate().map(|(i, &t_us)| Burst { t_us, freq_hz: plan.channel_hz(i as u8 % 5) }).collect();
            detect(&bursts, &cfg).map(|d| (d.interval_us, d.interval_unit_pct))
        };
        // 2,400 is within a quarter of 2,000 and of 3,003; 3,600 is one gap of 3,003 and two of 2,000
        assert_eq!(interval([2_400, 2_400]), Some((2_000, 100)));
        assert_eq!(interval([2_400, 3_600]), Some((3_003, 100)));
    }

    #[test]
    fn an_interval_that_both_bands_have_is_found_in_both() {
        for (plan, interval, hop) in [("ISM2G4", 10_000, 4), ("ISM2G4", 20_000, 2), ("EU868", 10_000, 4), ("EU868", 20_000, 4)] {
            let d = found(&every(interval, 96, domain(plan), |i| (i / hop % 12) as u8)).unwrap();
            assert_eq!((d.domain.name, d.interval_us as u64, d.hop_interval as usize), (plan, interval, hop));
        }
    }

    // ---- the channel plan ----

    #[test]
    fn the_least_number_of_bursts_and_of_channels_is_enough() {
        let plan = domain("ISM2G4");
        assert_eq!(found(&every(4_000, 12, plan, |i| (i / 4) as u8)).map(|d| (d.bursts_used, d.distinct_channels)), Some((12, 3)));
        assert!(found(&every(4_000, 11, plan, |i| (i / 4) as u8)).is_none());
        assert!(found(&every(4_000, 24, plan, |i| (i / 4 % 2) as u8)).is_none(), "two channels");
    }

    #[test]
    fn nine_bursts_in_ten_must_be_on_the_plan() {
        let plan = domain("ISM2G4");
        let with_off = |off: &[usize]| {
            let mut bursts = every(4_000, 20, plan, |i| (i / 4) as u8);
            for &i in off {
                bursts[i].freq_hz += 400_000; // between two channels
            }
            found(&bursts).map(|d| d.bursts_used)
        };
        assert_eq!(with_off(&[6, 13]), Some(18));
        assert_eq!(with_off(&[6, 9, 13]), None);
    }

    #[test]
    fn of_two_plans_that_fit_the_smaller_is_named_and_the_other_is_not_hidden() {
        // every channel of IN866 is one of EU868 too
        let small = domain("IN866");
        let d = found(&every(20_000, 48, small, |i| (i / 4 % 4) as u8)).unwrap();
        assert_eq!((d.domain.name, d.domain_ambiguous), ("IN866", true));
        // a channel outside the smaller plan leaves one
        let large = domain("EU868");
        let d = found(&every(20_000, 48, large, |i| (i / 4 % 12) as u8)).unwrap();
        assert_eq!((d.domain.name, d.domain_ambiguous), ("EU868", false));
        // of two plans of one size, the first in the table
        let wide = Config { freq_tol_hz: 330_000, ..Config::default() };
        let d = detect(&every(20_000, 48, domain("AU433"), |i| (i / 4 % 3) as u8), &wide).unwrap();
        assert_eq!((d.domain.name, d.domain_ambiguous), ("AU433", true));
    }

    #[test]
    fn a_burst_above_the_last_channel_is_on_the_last_channel_or_on_none() {
        let plan = domain("ISM2G4");
        assert_eq!(plan.channel_of(plan.stop_hz + 1_600_000, 2_000_000), Some(plan.channels - 1));
        assert_eq!(plan.channel_of(plan.stop_hz + 2_000_001, 2_000_000), None);
    }

    #[test]
    fn the_first_and_the_last_channel_reach_as_far_out_as_the_tolerance() {
        for plan in DOMAINS.iter() {
            let last = plan.channels - 1;
            for tol in [0, 1, 50_000] {
                let (low, high) = (plan.start_hz - tol as u64, plan.stop_hz + tol as u64);
                assert_eq!((plan.channel_of(low, tol), plan.channel_of(high, tol)), (Some(0), Some(last)), "{} {tol}", plan.name);
                assert_eq!((plan.channel_of(low - 1, tol), plan.channel_of(high + 1, tol)), (None, None), "{} {tol}", plan.name);
            }
        }
    }

    // ---- the hop cadence ----

    #[test]
    fn a_hop_is_counted_from_its_phase_and_its_first_burst_names_the_channel() {
        let (slot, ch) = ([0, 1, 2, 3, 4, 5], [1, 1, 1, 2, 5, 5]);
        assert_eq!(cadence(&slot, &ch, 4, 0), (3, 4)); // 1 1 1 2 | 5 5
        assert_eq!(cadence(&slot, &ch, 4, 1), (2, 4)); // 1 1 1 | 2 5 5
        assert_eq!(cadence(&slot, &ch, 2, 0), (2, 3)); // 1 1 | 1 2 | 5 5
    }

    #[test]
    fn seventeen_bursts_in_twenty_must_stay_with_their_hop() {
        // six hops of four slots and three slots of a seventh: twenty bursts follow another
        // of their hop. The last burst of some hops is on another channel.
        let plan = domain("ISM2G4");
        let with_strays = |strays: usize| {
            let d = found(&every(4_000, 27, plan, |i| if i % 4 == 3 && i / 4 < strays { 60 } else { (i / 4 * 5) as u8 })).unwrap();
            (d.hop_interval, d.cadence_pct, d.confidence)
        };
        assert_eq!(with_strays(0), (4, 100, Confidence::Medium));
        assert_eq!(with_strays(3), (4, 85, Confidence::Medium));
        assert_eq!(with_strays(4), (0, 0, Confidence::Low));
    }

    #[test]
    fn only_a_cadence_of_a_rate_with_this_interval_counts() {
        let plan = domain("ISM2G4");
        let hop_of = |slots: usize| {
            let d = found(&every(4_000, 96, plan, |i| (i / slots * 7 % 80) as u8)).unwrap();
            (d.hop_interval, d.rate_candidates.count_ones())
        };
        // the one rate at 4,000 us hops every four slots
        assert_eq!(hop_of(4), (4, 1));
        assert_eq!(hop_of(8), (4, 1), "one that stays longer obeys it, and eight is no rate's");
        assert_eq!(hop_of(2), (0, 1), "two is the cadence of other intervals");
    }

    #[test]
    fn of_the_phases_that_pass_the_best_gives_the_figure() {
        // The channel stays for 32 slots and changes at slot 3, 35, 67, ...: a hop counted
        // from slot 0 loses 1 burst in 24 at a change, one from the right place none.
        let plan = domain("ISM2G4");
        let d = found(&every(4_000, 160, plan, |i| ((i + 29) / 32 * 9) as u8)).unwrap();
        assert_eq!((d.hop_interval, d.cadence_pct), (4, 100));
    }
}
