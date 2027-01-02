// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # hop-detector
//!
//! Receive-only detector for a **frequency-hopping emitter of unknown protocol** — the
//! Layer-3 answer for links whose protocol is closed or only partly known. It uses no
//! protocol knowledge at all: from a list of observed bursts (time and centre frequency)
//! it decides whether one emitter is hopping between several frequencies on a regular
//! timebase, and reports the band it occupies, how many frequencies it used, its packet
//! interval and, when the frequencies sit on a regular grid, the grid spacing.
//!
//! [`classify`] tries the ExpressLRS detector first, so a link that protocol knowledge
//! explains is reported as that, and only what is left is reported as an unknown
//! hopper.
//!
//! ## What a result means
//!
//! "Something here is hopping in frequency on a steady clock." Nothing more: not which
//! product, not a drone, not a person, not an intent. It detects presence; it does not
//! demodulate or decode anything.
//!
//! ## Known false positives (declared, as an authorised rule must)
//!
//! - **Bluetooth.** Classic Bluetooth and Bluetooth LE connections are frequency
//!   hoppers in the 2.4 GHz band and will match. The reported interval and grid spacing
//!   are there so a rule can tell them apart; this crate does not.
//! - Any other legitimate hopper: cordless phones, telemetry radios, some industrial
//!   links, radio-control equipment of every kind.
//! - **Noise with a clock.** A switching supply or a motor lifts the whole band at a steady
//!   interval, and whatever stands out in each rise is a burst somewhere else. On a
//!   published recording of 863 to 870 MHz in use this was nearly every firing (the README
//!   of `capture-replay`). `burst-extract` can pass such frames over, or hold each bin against
//!   what is beside it.
//! - **Several emitters at once.** The analysis assumes the burst list is one emitter.
//!   The `burst-sorter` crate splits a mixed list into per-emitter groups first.
//!   A front end that hands over a mix (for example three Wi-Fi networks on three
//!   channels) is usually rejected by the timing test, but it is not guaranteed.
//!
//! ## Limits
//!
//! - Frequencies closer together than twice the frequency tolerance merge into one, so
//!   a narrow-channel hopper looks like it uses fewer frequencies than it does.
//! - The interval is the smallest regular gap seen; with lost bursts it can be a
//!   multiple of the true one. The same holds for the grid spacing.
//! - An emitter that waits for a free channel has no steady clock and is missed.
//! - Thresholds are heuristics. Tried on twelve published recordings of drones alone on
//!   air (see the README) and on two sets of a band in use; no detection or false-alarm rate is
//!   claimed.
//!
//! `no_std`, no heap, integer arithmetic only.

pub use elrs_detector::Burst;

/// At most this many bursts are examined per call (the first ones).
pub const MAX_BURSTS: usize = 256;

/// Proposed rule name and version for records this detector produces. The signed rule
/// set, not this crate, assigns the identifier a device uses.
pub const RULE_NAME: &str = "unknown-frequency-hopper";
/// See [`RULE_NAME`].
pub const RULE_VERSION: u16 = 1;
/// The highest confidence (0 to 100) this rule may assign. Deliberately low: it has no
/// protocol knowledge and several everyday false positives.
pub const MAX_CONFIDENCE: u8 = 40;
const _: () = assert!(MAX_CONFIDENCE <= 100 && Confidence::Low.pct() <= MAX_CONFIDENCE);

/// Detector tolerances.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Bursts within twice this of each other count as the same frequency.
    pub freq_tol_hz: u32,
    /// Timing tolerance per gap (capped at a quarter of the interval).
    pub time_tol_us: u32,
    /// Minimum bursts before any decision is made.
    pub min_bursts: usize,
    /// Minimum distinct frequencies.
    pub min_channels: u16,
}

impl Default for Config {
    fn default() -> Self {
        Config { freq_tol_hz: 100_000, time_tol_us: 150, min_bursts: 12, min_channels: 4 }
    }
}

/// How much was confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// Hops between several frequencies on a steady packet interval.
    Low,
    /// Also: at least 8 frequencies, at least 24 bursts, and the frequencies sit on a
    /// regular grid.
    Medium,
}

impl Confidence {
    /// The step on the 0-to-100 scale, never above [`MAX_CONFIDENCE`].
    pub const fn pct(self) -> u8 {
        match self {
            Confidence::Low => 20,
            Confidence::Medium => MAX_CONFIDENCE,
        }
    }
}

/// A frequency-hopping emitter of unknown protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hopper {
    /// Lowest frequency used, Hz.
    pub low_hz: u64,
    /// Highest frequency used, Hz.
    pub high_hz: u64,
    pub distinct_channels: u16,
    /// Consecutive bursts that were on different frequencies.
    pub channel_changes: u16,
    pub bursts_used: u16,
    /// Smallest regular gap between bursts, microseconds.
    pub interval_us: u32,
    /// Percentage of gaps that are a whole number of intervals.
    pub interval_fit_pct: u8,
    /// Grid spacing in Hz, if the frequencies sit on a regular grid.
    pub spacing_hz: Option<u32>,
    pub confidence: Confidence,
}

/// What a burst list turned out to be.
#[derive(Debug, Clone, Copy)]
pub enum Classification {
    /// Explained by the ExpressLRS detector.
    ExpressLrs(elrs_detector::Detection),
    /// A hopper that no protocol-specific detector explained.
    UnknownHopper(Hopper),
}

/// Classify `bursts` (sorted by time): ExpressLRS if that detector accepts them,
/// otherwise an unknown hopper if they hop on a steady clock, otherwise nothing.
pub fn classify(bursts: &[Burst], elrs_cfg: &elrs_detector::Config, cfg: &Config) -> Option<Classification> {
    if let Some(det) = elrs_detector::detect(bursts, elrs_cfg) {
        return Some(Classification::ExpressLrs(det));
    }
    detect_hopper(bursts, cfg).map(Classification::UnknownHopper)
}

/// Decide whether `bursts` (sorted by time) are one emitter hopping in frequency on a
/// steady packet interval. Uses no protocol knowledge.
pub fn detect_hopper(bursts: &[Burst], cfg: &Config) -> Option<Hopper> {
    let n = core::cmp::min(bursts.len(), MAX_BURSTS);
    if n < cfg.min_bursts || n < 5 {
        return None;
    }
    let bursts = &bursts[..n];

    // 1. Distinct frequencies: sort a copy, then group values that lie close together.
    let mut sorted = [0u64; MAX_BURSTS];
    for (i, b) in bursts.iter().enumerate() {
        let mut j = i;
        while j > 0 && sorted[j - 1] > b.freq_hz {
            sorted[j] = sorted[j - 1];
            j -= 1;
        }
        sorted[j] = b.freq_hz;
    }
    let width = 2 * cfg.freq_tol_hz as u64;
    let mut centre = [0u64; MAX_BURSTS];
    let mut m = 0usize;
    let mut i = 0usize;
    while i < n {
        let start = sorted[i];
        let (mut sum, mut count) = (0u128, 0u128);
        while i < n && sorted[i] - start <= width {
            sum += sorted[i] as u128;
            count += 1;
            i += 1;
        }
        centre[m] = (sum / count) as u64;
        m += 1;
    }
    if m < cfg.min_channels as usize || m < 2 {
        return None;
    }
    let centre = &centre[..m];

    // 2. Hopping: how often consecutive bursts are on different frequencies.
    let mut changes = 0u16;
    let mut prev = nearest(centre, bursts[0].freq_hz);
    for b in &bursts[1..] {
        let c = nearest(centre, b.freq_hz);
        if c != prev {
            changes += 1;
        }
        prev = c;
    }
    if (changes as usize) < m - 1 {
        return None; // fewer changes than it takes to visit every frequency once
    }

    // 3. Timing: a steady packet interval.
    let (interval_us, fit_pct) = interval(bursts, cfg.time_tol_us)?;

    // 4. Grid: are the frequencies whole multiples of one spacing apart?
    let spacing_hz = grid_spacing(centre, cfg.freq_tol_hz);

    let confidence = if m >= 8 && n >= 24 && spacing_hz.is_some() { Confidence::Medium } else { Confidence::Low };
    Some(Hopper {
        low_hz: centre[0],
        high_hz: centre[m - 1],
        distinct_channels: m as u16,
        channel_changes: changes,
        bursts_used: n as u16,
        interval_us,
        interval_fit_pct: fit_pct,
        spacing_hz,
        confidence,
    })
}

/// Index of the centre nearest to `f` (`centre` is sorted and non-empty).
fn nearest(centre: &[u64], f: u64) -> usize {
    let mut best = 0usize;
    for (i, &c) in centre.iter().enumerate() {
        if c.abs_diff(f) < centre[best].abs_diff(f) {
            best = i;
        }
    }
    best
}

/// The smallest regular gap between bursts, and the percentage of gaps that are a whole
/// number of it. `None` if the timing is not regular.
fn interval(bursts: &[Burst], time_tol: u32) -> Option<(u32, u8)> {
    // Gaps too short to be separate packets carry no timing information.
    const MIN_GAP_US: u64 = 50;
    let mut min_gap = u64::MAX;
    for w in bursts.windows(2) {
        let d = w[1].t_us.saturating_sub(w[0].t_us);
        if d > MIN_GAP_US && d < min_gap {
            min_gap = d;
        }
    }
    if min_gap == u64::MAX || min_gap > u32::MAX as u64 {
        return None;
    }
    // The base interval: the mean of the gaps that are about as short as the shortest.
    let (mut sum, mut count) = (0u64, 0u64);
    for w in bursts.windows(2) {
        let d = w[1].t_us.saturating_sub(w[0].t_us);
        if d > MIN_GAP_US && d <= min_gap + min_gap / 4 {
            sum += d;
            count += 1;
        }
    }
    let base = sum / count; // count >= 1: the shortest gap itself qualifies
    let tol = core::cmp::min(time_tol as u64, base / 4);

    let (mut counted, mut fit, mut unit) = (0u32, 0u32, 0u32);
    for w in bursts.windows(2) {
        let d = w[1].t_us.saturating_sub(w[0].t_us);
        if d <= MIN_GAP_US {
            continue;
        }
        counted += 1;
        let k = (d + base / 2) / base;
        // The base is an estimate, so its error grows with the multiple — but the
        // allowance never exceeds a quarter of the interval, or every gap would "fit".
        let allowed = core::cmp::min(tol + k * base / 64, base / 4);
        if k >= 1 && d.abs_diff(k * base) <= allowed {
            fit += 1;
            if k == 1 {
                unit += 1;
            }
        }
    }
    // Regular timing means: most gaps are whole multiples of the interval, and the
    // interval itself is a common gap, not a lone short one.
    if counted < 4 || fit * 100 < counted * 80 || unit * 100 < counted * 25 {
        return None;
    }
    Some((base as u32, (fit * 100 / counted) as u8))
}

/// The grid spacing, if every neighbouring pair of frequencies is a whole number of the
/// smallest spacing apart.
fn grid_spacing(centre: &[u64], freq_tol: u32) -> Option<u32> {
    let mut step = u64::MAX;
    for w in centre.windows(2) {
        step = core::cmp::min(step, w[1] - w[0]);
    }
    if step == 0 || step > u32::MAX as u64 {
        return None;
    }
    for w in centre.windows(2) {
        let d = w[1] - w[0];
        let k = (d + step / 2) / step;
        if k == 0 || d.abs_diff(k * step) > freq_tol as u64 + k * step / 64 {
            return None;
        }
    }
    Some(step as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elrs_detector::{sim, DOMAINS, RATES};

    /// A small deterministic generator for test inputs.
    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % n
        }
    }

    /// One emitter: `channels` frequencies `spacing` apart from `start`, a new random
    /// channel every `dwell` packets, a packet every `interval` µs, every `drop`-th lost.
    fn hopper(start: u64, spacing: u64, channels: u64, interval: u64, dwell: u64, packets: u64, drop: u64) -> Vec<Burst> {
        let mut rng = Rng(7);
        let mut ch = 0;
        let mut out = Vec::new();
        for p in 0..packets {
            if p % dwell == 0 {
                ch = rng.below(channels);
            }
            if drop != 0 && p % drop == drop - 1 {
                continue;
            }
            out.push(Burst { t_us: 1_000_000 + p * interval, freq_hz: start + ch * spacing });
        }
        out
    }

    #[test]
    fn an_off_plan_hopper_is_detected_with_its_interval_and_grid() {
        // 100 channels 260 kHz apart in the 868 band: fits no ExpressLRS plan
        let b = hopper(860_165_000, 260_000, 100, 6_667, 1, 120, 0);
        let h = detect_hopper(&b, &Config::default()).unwrap();
        assert_eq!(h.confidence, Confidence::Medium);
        assert_eq!(h.interval_us, 6_667);
        assert_eq!(h.interval_fit_pct, 100);
        let spacing = h.spacing_hz.unwrap();
        assert!(spacing.is_multiple_of(260_000), "a multiple of the true spacing, got {spacing}");
        assert!(h.low_hz >= 860_165_000 && h.high_hz <= 860_165_000 + 99 * 260_000);
        assert!(h.distinct_channels >= 40 && h.channel_changes > 100);
        assert_eq!(h.bursts_used, 120);
    }

    #[test]
    fn classify_reports_an_unknown_hopper_when_expresslrs_does_not_fit() {
        let b = hopper(860_165_000, 260_000, 100, 6_667, 1, 120, 0);
        match classify(&b, &elrs_detector::Config::default(), &Config::default()) {
            Some(Classification::UnknownHopper(h)) => assert_eq!(h.interval_us, 6_667),
            other => panic!("expected an unknown hopper, got {other:?}"),
        }
    }

    #[test]
    fn classify_prefers_expresslrs_when_it_explains_the_bursts() {
        let dom = DOMAINS.iter().find(|d| d.name == "ISM2G4").unwrap();
        let rate = RATES.iter().find(|r| r.name == "LORA_2G4_250HZ").unwrap();
        let b: Vec<Burst> = (0..200u64)
            .map(|n| Burst {
                t_us: 1_000_000 + n * rate.interval_us as u64,
                freq_hz: dom.channel_hz(sim::hop_channel(0xABCD, n / rate.hop_interval as u64, dom.channels)),
            })
            .collect();
        match classify(&b, &elrs_detector::Config::default(), &Config::default()) {
            Some(Classification::ExpressLrs(d)) => assert_eq!(d.domain.name, "ISM2G4"),
            other => panic!("expected ExpressLRS, got {other:?}"),
        }
        // the generic detector alone also sees it: it is a hopper
        assert!(detect_hopper(&b, &Config::default()).is_some());
    }

    #[test]
    fn dwelling_on_a_channel_and_lost_bursts_are_tolerated() {
        let b = hopper(2_406_000_000, 1_000_000, 70, 4_000, 4, 240, 7);
        let h = detect_hopper(&b, &Config::default()).unwrap();
        assert_eq!(h.interval_us, 4_000);
        assert!(h.interval_fit_pct >= 95);
        assert_eq!(h.confidence, Confidence::Medium);
    }

    #[test]
    fn few_channels_or_few_bursts_stay_low() {
        let b = hopper(433_000_000, 500_000, 5, 20_000, 1, 60, 0);
        let h = detect_hopper(&b, &Config::default()).unwrap();
        assert_eq!(h.confidence, Confidence::Low);
        assert!(h.distinct_channels <= 5);

        let b = hopper(860_165_000, 260_000, 100, 6_667, 1, 16, 0);
        assert_eq!(detect_hopper(&b, &Config::default()).unwrap().confidence, Confidence::Low);
    }

    #[test]
    fn a_fixed_frequency_emitter_is_not_a_hopper() {
        let b: Vec<Burst> = (0..100u64).map(|n| Burst { t_us: n * 5_000, freq_hz: 2_437_000_000 }).collect();
        assert!(detect_hopper(&b, &Config::default()).is_none());
    }

    #[test]
    fn several_fixed_emitters_with_irregular_timing_are_rejected() {
        // three Wi-Fi-like emitters on fixed channels, plus a fourth, bursting at random
        let mut rng = Rng(99);
        let chans = [2_412_000_000u64, 2_437_000_000, 2_462_000_000, 2_472_000_000];
        let mut t = 0u64;
        let b: Vec<Burst> = (0..150)
            .map(|_| {
                t += 300 + rng.below(40_000);
                Burst { t_us: t, freq_hz: chans[rng.below(4) as usize] }
            })
            .collect();
        assert!(detect_hopper(&b, &Config::default()).is_none());
    }

    #[test]
    fn random_frequencies_at_random_times_are_rejected() {
        let mut rng = Rng(5);
        let mut t = 0u64;
        let b: Vec<Burst> = (0..150)
            .map(|_| {
                t += 200 + rng.below(30_000);
                Burst { t_us: t, freq_hz: 2_400_000_000 + rng.below(80_000_000) }
            })
            .collect();
        assert!(detect_hopper(&b, &Config::default()).is_none());
    }

    #[test]
    fn irregular_inputs_are_rejected_across_many_seeds() {
        // not a false-alarm rate: 200 synthetic trials of two shapes, nothing more
        let chans = [2_412_000_000u64, 2_437_000_000, 2_462_000_000, 2_472_000_000];
        let mut accepted = 0;
        for seed in 0..100u64 {
            let mut rng = Rng(seed * 2 + 1);
            let mut t = 0u64;
            let fixed: Vec<Burst> = (0..150)
                .map(|_| {
                    t += 300 + rng.below(40_000);
                    Burst { t_us: t, freq_hz: chans[rng.below(4) as usize] }
                })
                .collect();
            let mut t = 0u64;
            let noise: Vec<Burst> = (0..150)
                .map(|_| {
                    t += 200 + rng.below(30_000);
                    Burst { t_us: t, freq_hz: 2_400_000_000 + rng.below(80_000_000) }
                })
                .collect();
            accepted += detect_hopper(&fixed, &Config::default()).is_some() as u32;
            accepted += detect_hopper(&noise, &Config::default()).is_some() as u32;
        }
        assert_eq!(accepted, 0);
    }

    #[test]
    fn too_few_bursts_or_too_few_frequencies_yield_nothing() {
        let b = hopper(860_165_000, 260_000, 100, 6_667, 1, 8, 0);
        assert!(detect_hopper(&b, &Config::default()).is_none());
        let b = hopper(860_165_000, 260_000, 3, 6_667, 1, 100, 0);
        assert!(detect_hopper(&b, &Config::default()).is_none());
        assert!(detect_hopper(&[], &Config::default()).is_none());
    }

    #[test]
    fn a_bluetooth_like_hopper_matches_which_is_the_declared_false_positive() {
        // 79 channels 1 MHz apart, a packet every 625 µs slot or a multiple of it
        let mut rng = Rng(3);
        let mut t = 0u64;
        let b: Vec<Burst> = (0..200)
            .map(|_| {
                t += 625 * (1 + rng.below(3));
                Burst { t_us: t, freq_hz: 2_402_000_000 + rng.below(79) * 1_000_000 }
            })
            .collect();
        let h = detect_hopper(&b, &Config::default()).expect("a hopper is a hopper");
        assert_eq!(h.interval_us, 625);
        assert_eq!(h.spacing_hz, Some(1_000_000));
    }

    // ---- the limits, each at its last value and one past it ----

    /// Bursts on one frequency with these gaps between them, microseconds.
    fn with_gaps(gaps: &[u64]) -> Vec<Burst> {
        let mut t_us = 1_000;
        let mut bursts = vec![Burst { t_us, freq_hz: 0 }];
        for gap in gaps {
            t_us += gap;
            bursts.push(Burst { t_us, freq_hz: 0 });
        }
        bursts
    }

    /// Bursts 1 ms apart that go round these frequencies.
    fn round(freqs: &[u64], n: usize) -> Vec<Burst> {
        (0..n).map(|i| Burst { t_us: i as u64 * 1_000, freq_hz: freqs[i % freqs.len()] }).collect()
    }

    #[test]
    fn the_confidence_of_each_step() {
        assert_eq!((Confidence::Low.pct(), Confidence::Medium.pct()), (20, MAX_CONFIDENCE));
    }

    #[test]
    fn the_least_number_of_bursts_and_of_channels_is_enough() {
        let cfg = |min_bursts, min_channels| Config { min_bursts, min_channels, ..Config::default() };
        let four = [868_000_000, 868_500_000, 869_000_000, 869_500_000];
        let found = |freqs: &[u64], n, cfg: &Config| detect_hopper(&round(freqs, n), cfg).map(|h| (h.distinct_channels, h.bursts_used));
        assert_eq!(found(&four, 12, &Config::default()), Some((4, 12)));
        assert_eq!(found(&four, 11, &Config::default()), None);
        assert_eq!(found(&four[..3], 12, &Config::default()), None);
        // whatever is asked for, five bursts and two channels are the least there can be
        assert_eq!(found(&four[..2], 5, &cfg(5, 2)), Some((2, 5)));
        assert_eq!(found(&four[..2], 4, &cfg(1, 1)), None);
        assert_eq!(found(&four[..1], 12, &cfg(1, 1)), None);
        // more bursts than are looked at: the first of them are, up to the last place
        assert_eq!(found(&four, MAX_BURSTS + 5, &Config::default()), Some((4, MAX_BURSTS as u16)));
    }

    #[test]
    fn two_bursts_are_on_one_channel_up_to_twice_the_tolerance_apart() {
        let cfg = Config { freq_tol_hz: 100, min_channels: 2, ..Config::default() };
        let channels = |apart: u64| {
            let (a, b) = (868_000_000, 869_000_000);
            detect_hopper(&round(&[a, b, a + apart, b + apart], 12), &cfg).map(|h| h.distinct_channels)
        };
        assert_eq!((channels(200), channels(201)), (Some(2), Some(4)));
        // a burst half way between two channels is counted to the lower
        assert_eq!((nearest(&[100, 200], 150), nearest(&[100, 200], 151)), (0, 1));
    }

    #[test]
    fn gaps_of_fifty_microseconds_or_less_carry_no_timing() {
        assert_eq!(interval(&with_gaps(&[1_000, 10, 1_000, 50, 1_000, 1_000]), 150), Some((1_000, 100)));
        assert_eq!(interval(&with_gaps(&[60, 50, 60, 60, 60]), 150), Some((60, 100)));
        assert_eq!(interval(&with_gaps(&[51; 4]), 150), Some((51, 100)));
        assert_eq!(interval(&with_gaps(&[50; 4]), 150), None);
        // and an interval the result cannot hold is none
        let longest = u32::MAX as u64;
        assert_eq!(interval(&with_gaps(&[longest; 4]), 150), Some((u32::MAX, 100)));
        assert_eq!(interval(&with_gaps(&[longest + 1; 4]), 150), None);
    }

    #[test]
    fn the_interval_is_the_mean_of_the_gaps_up_to_a_quarter_above_the_shortest() {
        assert_eq!(interval(&with_gaps(&[1_000, 1_250, 1_000, 1_250]), 150), Some((1_125, 100)));
        // 1,251 is not one of them, and is no multiple of 1,000 either
        assert_eq!(interval(&with_gaps(&[1_000, 1_251, 1_000, 1_251]), 150), None);
    }

    #[test]
    fn a_gap_fits_a_multiple_up_to_the_allowance_and_not_beyond() {
        // three gaps of 1,000 and one other: all fit, or three in four do, which is too few
        let fits = |gap: u64, tol: u32| interval(&with_gaps(&[1_000, 1_000, 1_000, gap]), tol);
        let whole = Some((1_000, 100));
        assert_eq!(fits(1_900, 150), whole, "the nearest multiple is the one above");
        // 100 of tolerance and a 64th of 2,000
        assert_eq!((fits(2_131, 100), fits(2_132, 100)), (whole, None));
        assert_eq!((fits(1_869, 100), fits(1_868, 100)), (whole, None));
        // never more than a quarter of the interval, however many are missing
        assert_eq!((fits(40_250, 100), fits(40_251, 100)), (whole, None));
        assert_eq!((fits(2_250, 5_000), fits(2_251, 5_000)), (whole, None));
    }

    #[test]
    fn four_gaps_in_five_must_fit_and_one_in_four_be_the_interval_itself() {
        let at = |gaps: &[u64]| interval(&with_gaps(gaps), 100);
        assert_eq!(at(&[1_000; 3]), None, "three gaps are too few");
        assert_eq!(at(&[1_000; 4]), Some((1_000, 100)));
        assert_eq!(at(&[1_000, 1_000, 1_000, 1_000, 1_500]), Some((1_000, 80)));
        assert_eq!(at(&[1_000, 1_000, 1_000, 1_500]), None);
        assert_eq!(at(&[1_000, 2_000, 2_000, 2_000]), Some((1_000, 100)));
        assert_eq!(at(&[1_000, 2_000, 2_000, 2_000, 1_000, 2_000, 2_000, 2_000]), Some((1_000, 100)));
        assert_eq!(at(&[1_000, 2_000, 2_000, 2_000, 2_000]), None, "a lone short gap is not the interval");
    }

    #[test]
    fn the_channels_lie_on_a_grid_up_to_the_allowance_and_not_beyond() {
        let half = 500_000;
        assert_eq!(grid_spacing(&[0, half, 1_490_000], 100_000), Some(500_000), "the nearest multiple is the one above");
        // 1,000 of tolerance and a 64th of two spacings
        assert_eq!(grid_spacing(&[0, half, half + 1_016_625], 1_000), Some(500_000));
        assert_eq!(grid_spacing(&[0, half, half + 1_016_626], 1_000), None);
        // it is the distances that count, not where the band lies
        assert_eq!(grid_spacing(&[1_000_000, 1_500_000, 2_007_812], 0), Some(500_000));
        assert_eq!(grid_spacing(&[1_000_000, 1_500_000, 2_007_813], 0), None);
        // no spacing, and one the result cannot hold
        assert_eq!((grid_spacing(&[5], 0), grid_spacing(&[5, 5], 0)), (None, None));
        assert_eq!(grid_spacing(&[0, u32::MAX as u64], 0), Some(u32::MAX));
        assert_eq!(grid_spacing(&[0, u32::MAX as u64 + 1], 0), None);
    }
}
