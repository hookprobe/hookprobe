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
