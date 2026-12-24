// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # burst-sorter
//!
//! A receiver hears every emitter in range at once, but the Layer-3 detectors each
//! assume the burst list they are given is **one** emitter. This crate sits between the
//! two: it splits a mixed burst list into groups that each look like one emitter, and
//! leaves out what belongs to none.
//!
//! Two cues, no protocol knowledge:
//!
//! 1. **Band.** Bursts further apart in frequency than a link can hop are different
//!    emitters. The list is first cut wherever the frequencies leave a wide gap.
//! 2. **Packet timing.** Inside a band, the bursts of one emitter fall on a regular time
//!    lattice (one packet per interval, some missing). The sorter finds the lattice that
//!    explains the most bursts, takes those bursts out as a group, and repeats.
//!
//! Bursts that fit no lattice — a Wi-Fi network sending whenever it has traffic, noise —
//! stay unassigned.
//!
//! ## Limits
//!
//! - A lattice accepts any burst that lands on it, so a stray burst joins a group with a
//!   chance of at least twice the tolerance divided by the interval: with the default
//!   tolerance, one in five on a 1 ms lattice, one in twenty on a 4 ms one. Groups are
//!   mostly, not purely, one emitter.
//! - Traffic dense enough to put a burst in most tolerance windows forms lattices of its
//!   own. With the defaults that starts at around one stray burst per millisecond.
//! - An emitter is found only if two of its consecutive bursts are within six bursts of
//!   each other in the list — that is, the rest of the band is not much more than five
//!   times busier than it is.
//! - Two emitters with the same interval and nearly the same phase cannot be told apart
//!   by timing.
//! - An emitter needs enough bursts in the window to form a group (12 by default).
//! - At most [`MAX_BURSTS`] bursts are examined, and at most [`MAX_GROUPS`] groups found.
//! - Thresholds are heuristics. **Tested only on synthetic mixes**; no real capture.
//!
//! `no_std`, no heap, integer arithmetic only.

pub use elrs_detector::Burst;
use hop_detector::Classification;

/// At most this many bursts are examined per call (the first ones).
pub const MAX_BURSTS: usize = 256;
/// At most this many groups are extracted.
pub const MAX_GROUPS: usize = 8;
/// `group_of` value of a burst that belongs to no group.
pub const UNASSIGNED: u8 = 0xFF;

/// How many anchors are tried per round, and how many later bursts each is paired with.
const ANCHORS: usize = 24;
const PAIRS: usize = 6;
/// A lattice is abandoned after this many empty slots in a row.
const MAX_MISSES: u64 = 64;

/// Sorter tolerances.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// A frequency gap wider than this separates two bands.
    pub band_gap_hz: u64,
    /// How far a burst may be from where the lattice predicts it (a little more after
    /// missed slots; never more than a quarter of the interval).
    pub time_tol_us: u32,
    /// Shortest packet interval considered.
    pub min_interval_us: u32,
    /// Longest packet interval considered.
    pub max_interval_us: u32,
    /// Minimum bursts for a group.
    pub min_bursts: u16,
    /// Minimum share of a lattice's slots that must hold a burst, percent.
    pub min_fill_pct: u8,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            band_gap_hz: 150_000_000,
            time_tol_us: 100,
            min_interval_us: 250,
            max_interval_us: 100_000,
            min_bursts: 12,
            min_fill_pct: 60,
        }
    }
}

/// One extracted group: bursts that share a band and a packet-timing lattice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group {
    pub bursts: u16,
    /// The lattice's packet interval, microseconds.
    pub interval_us: u32,
    /// Share of the lattice's slots that held a burst, percent.
    pub fill_pct: u8,
    /// Lowest and highest frequency among the group's bursts, Hz.
    pub low_hz: u64,
    pub high_hz: u64,
}

const NO_GROUP: Group = Group { bursts: 0, interval_us: 0, fill_pct: 0, low_hz: 0, high_hz: 0 };

/// The result of sorting one burst list.
#[derive(Debug, Clone)]
pub struct Sorted {
    /// For each examined burst, the index of its group, or [`UNASSIGNED`].
    group_of: [u8; MAX_BURSTS],
    groups: [Group; MAX_GROUPS],
    count: u8,
    examined: u16,
}

impl Sorted {
    /// The groups found, most bursts first within each band.
    pub fn groups(&self) -> &[Group] {
        &self.groups[..self.count as usize]
    }

    /// The group of burst `i` of the input, if it was examined and assigned.
    pub fn group_of(&self, i: usize) -> Option<u8> {
        match self.group_of.get(i) {
            Some(&g) if i < self.examined as usize && g != UNASSIGNED => Some(g),
            _ => None,
        }
    }

    /// Bursts examined (the input length, capped at [`MAX_BURSTS`]).
    pub fn examined(&self) -> usize {
        self.examined as usize
    }

    /// Bursts that belong to no group.
    pub fn unassigned(&self) -> usize {
        self.group_of[..self.examined as usize].iter().filter(|&&g| g == UNASSIGNED).count()
    }

    /// Copy the bursts of group `g`, in time order, into `out`; returns how many were
    /// written. `bursts` must be the slice that was sorted.
    pub fn copy_group(&self, bursts: &[Burst], g: u8, out: &mut [Burst]) -> usize {
        let mut n = 0;
        for (i, b) in bursts.iter().enumerate().take(self.examined as usize) {
            if self.group_of[i] == g && n < out.len() {
                out[n] = *b;
                n += 1;
            }
        }
        n
    }
}

/// Split `bursts` (sorted by time) into per-emitter groups.
pub fn sort(bursts: &[Burst], cfg: &Config) -> Sorted {
    let n = core::cmp::min(bursts.len(), MAX_BURSTS);
    let bursts = &bursts[..n];
    let mut out = Sorted { group_of: [UNASSIGNED; MAX_BURSTS], groups: [NO_GROUP; MAX_GROUPS], count: 0, examined: n as u16 };
    if n == 0 {
        return out;
    }

    // 1. Bands: sort the frequencies, cut wherever neighbours are further apart than the gap.
    let mut freq = [0u64; MAX_BURSTS];
    for (i, b) in bursts.iter().enumerate() {
        let mut j = i;
        while j > 0 && freq[j - 1] > b.freq_hz {
            freq[j] = freq[j - 1];
            j -= 1;
        }
        freq[j] = b.freq_hz;
    }
    let mut band_start = freq[0];
    let mut i = 0usize;
    while i < n {
        // the band runs from band_start to the last frequency before a wide gap
        let mut band_end = band_start;
        while i < n && freq[i] - band_end <= cfg.band_gap_hz {
            band_end = freq[i];
            i += 1;
        }
        extract(bursts, band_start, band_end, cfg, &mut out);
        if i < n {
            band_start = freq[i];
        }
    }
    out
}

/// Pull timing groups out of the bursts whose frequency lies in `lo..=hi`.
fn extract(bursts: &[Burst], lo: u64, hi: u64, cfg: &Config, out: &mut Sorted) {
    let in_band = |b: &Burst| b.freq_hz >= lo && b.freq_hz <= hi;
    while (out.count as usize) < MAX_GROUPS {
        // Find the lattice (anchor burst and interval) that explains the most free bursts.
        let mut best: Option<(usize, u64, Walk)> = None; // anchor, pair gap, what it found
        let mut anchors = 0usize;
        for a in 0..bursts.len() {
            if out.group_of[a] != UNASSIGNED || !in_band(&bursts[a]) {
                continue;
            }
            anchors += 1;
            if anchors > ANCHORS {
                break;
            }
            let mut pairs = 0usize;
            for b in a + 1..bursts.len() {
                if out.group_of[b] != UNASSIGNED || !in_band(&bursts[b]) {
                    continue;
                }
                pairs += 1;
                if pairs > PAIRS {
                    break;
                }
                let d = bursts[b].t_us.saturating_sub(bursts[a].t_us);
                if d < cfg.min_interval_us as u64 || d > cfg.max_interval_us as u64 {
                    continue;
                }
                let w = walk(bursts, &out.group_of, lo, hi, a, d, cfg.time_tol_us, |_| {});
                if w.hits < cfg.min_bursts as u32 || (w.hits as u64) * 100 < w.slots * cfg.min_fill_pct as u64 {
                    continue;
                }
                // most bursts wins; on a tie the longer interval (fewer empty slots claimed)
                if best.is_none_or(|(_, bd, bw)| w.hits > bw.hits || (w.hits == bw.hits && d > bd)) {
                    best = Some((a, d, w));
                }
            }
        }
        let Some((anchor, d, w)) = best else { return };

        // Take the group out.
        let g = out.count;
        let mut members = [0u16; MAX_BURSTS];
        let mut m = 0usize;
        walk(bursts, &out.group_of, lo, hi, anchor, d, cfg.time_tol_us, |i| {
            members[m] = i as u16;
            m += 1;
        });
        let (mut low, mut high) = (u64::MAX, 0u64);
        for &i in &members[..m] {
            out.group_of[i as usize] = g;
            low = core::cmp::min(low, bursts[i as usize].freq_hz);
            high = core::cmp::max(high, bursts[i as usize].freq_hz);
        }
        out.groups[g as usize] = Group {
            bursts: w.hits as u16,
            interval_us: w.interval_us as u32,
            fill_pct: (w.hits as u64 * 100 / w.slots) as u8,
            low_hz: low,
            high_hz: high,
        };
        out.count += 1;
    }
}

/// What following one lattice found.
#[derive(Clone, Copy)]
struct Walk {
    /// Bursts on the lattice, the anchor included.
    hits: u32,
    /// Slots from the anchor to the last burst on it, both included.
    slots: u64,
    /// The interval measured over the whole lattice, microseconds.
    interval_us: u64,
}

/// Follow the lattice that starts at burst `anchor` with interval `d` through the free
/// in-band bursts, calling `on_hit` for every burst on it (the anchor first).
///
/// `d` comes from one pair of bursts, so it carries their timing error. Once the lattice
/// spans four intervals the walk uses the interval measured over the lattice so far
/// instead, so the error does not accumulate. The allowance does not grow with the
/// interval: a lattice that tolerates a fixed share of its interval accepts random
/// traffic.
#[allow(clippy::too_many_arguments)]
fn walk(
    bursts: &[Burst],
    group_of: &[u8; MAX_BURSTS],
    lo: u64,
    hi: u64,
    anchor: usize,
    d: u64,
    time_tol: u32,
    mut on_hit: impl FnMut(usize),
) -> Walk {
    let tol = time_tol as u64;
    let t0 = bursts[anchor].t_us;
    let mut last = t0;
    let mut elapsed = 0u64; // intervals from the anchor to `last`
    let mut hits = 1u32;
    on_hit(anchor);
    for (i, b) in bursts.iter().enumerate().skip(anchor + 1) {
        if group_of[i] != UNASSIGNED || b.freq_hz < lo || b.freq_hz > hi {
            continue;
        }
        let gap = b.t_us.saturating_sub(last);
        // the interval as a fraction: the pair's own gap at first, then the lattice's mean
        let (num, den) = if elapsed >= 4 { (last - t0, elapsed) } else { (d, 1) };
        let k = (gap * den + num / 2) / num;
        if k == 0 {
            continue; // before the next slot
        }
        if k > MAX_MISSES {
            break; // the emitter has gone quiet
        }
        // a little more after missed slots, never more than a quarter of the interval
        let allowed = core::cmp::min(tol + core::cmp::min(k, 8) * tol / 4, d / 4);
        if gap.abs_diff(k * num / den) <= allowed {
            hits += 1;
            elapsed += k;
            last = b.t_us;
            on_hit(i);
        }
    }
    let interval_us = (last - t0 + elapsed / 2).checked_div(elapsed).unwrap_or(d);
    Walk { hits, slots: elapsed + 1, interval_us }
}

/// Sort `bursts`, then run the Layer-3 detectors on each group. `sink` is called for
/// every group that a detector recognised. Returns how many were recognised.
///
/// `elrs_seed` is passed to the ExpressLRS detector for every group.
pub fn classify_all(
    bursts: &[Burst],
    elrs_seed: Option<u32>,
    cfg: &Config,
    elrs_cfg: &elrs_detector::Config,
    hop_cfg: &hop_detector::Config,
    mut sink: impl FnMut(&Group, &Classification),
) -> usize {
    let sorted = sort(bursts, cfg);
    let mut scratch = [Burst { t_us: 0, freq_hz: 0 }; MAX_BURSTS];
    let mut recognised = 0;
    for (g, group) in sorted.groups().iter().enumerate() {
        let n = sorted.copy_group(bursts, g as u8, &mut scratch);
        if let Some(found) = hop_detector::classify(&scratch[..n], elrs_seed, elrs_cfg, hop_cfg) {
            recognised += 1;
            sink(group, &found);
        }
    }
    recognised
}

#[cfg(test)]
mod tests {
    use super::*;
    use elrs_detector::{HopSequence, DOMAINS};

    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % n
        }
    }

    /// An ExpressLRS link: `domain`, FHSS `seed`, a packet every `interval` µs, a new
    /// channel every `hop` packets, starting at `t0`.
    fn elrs(domain: &str, seed: u32, interval: u64, hop: u64, packets: u64, t0: u64) -> Vec<Burst> {
        let dom = DOMAINS.iter().find(|d| d.name == domain).unwrap();
        let seq = HopSequence::build(seed, dom);
        (0..packets).map(|n| Burst { t_us: t0 + n * interval, freq_hz: dom.channel_hz(seq.channel_at((n / hop) as usize)) }).collect()
    }

    /// A hopper on no known plan.
    fn hopper(seed: u64, start: u64, spacing: u64, channels: u64, interval: u64, packets: u64, t0: u64) -> Vec<Burst> {
        let mut rng = Rng(seed);
        (0..packets).map(|p| Burst { t_us: t0 + p * interval, freq_hz: start + rng.below(channels) * spacing }).collect()
    }

    /// Fixed-channel emitters sending at irregular times (Wi-Fi-like traffic).
    fn traffic(seed: u64, chans: &[u64], count: usize, t0: u64, max_gap: u64) -> Vec<Burst> {
        let mut rng = Rng(seed);
        let mut t = t0;
        (0..count)
            .map(|_| {
                t += 400 + rng.below(max_gap);
                Burst { t_us: t, freq_hz: chans[rng.below(chans.len() as u64) as usize] }
            })
            .collect()
    }

    /// Mix emitters into one time-ordered list, remembering which emitter each burst is from.
    fn mix(parts: &[&[Burst]]) -> (Vec<Burst>, Vec<usize>) {
        let mut all: Vec<(Burst, usize)> = parts.iter().enumerate().flat_map(|(e, p)| p.iter().map(move |b| (*b, e))).collect();
        all.sort_by_key(|(b, _)| b.t_us);
        all.truncate(MAX_BURSTS);
        (all.iter().map(|(b, _)| *b).collect(), all.iter().map(|(_, e)| *e).collect())
    }

    /// For group `g`: (bursts in it, how many of them come from emitter `e`).
    fn purity(sorted: &Sorted, owner: &[usize], g: u8, e: usize) -> (usize, usize) {
        let idx: Vec<usize> = (0..owner.len()).filter(|&i| sorted.group_of(i) == Some(g)).collect();
        (idx.len(), idx.iter().filter(|&&i| owner[i] == e).count())
    }

    const WIFI: [u64; 3] = [2_412_000_000, 2_437_000_000, 2_462_000_000];

    #[test]
    fn a_single_emitter_is_one_group_holding_every_burst() {
        let link = elrs("ISM2G4", 0xABCD, 4_000, 4, 150, 1_000_000);
        let s = sort(&link, &Config::default());
        assert_eq!(s.groups().len(), 1);
        let g = s.groups()[0];
        assert_eq!((g.bursts, g.interval_us, g.fill_pct), (150, 4_000, 100));
        assert_eq!(s.unassigned(), 0);
        assert!(g.low_hz >= 2_400_400_000 && g.high_hz <= 2_479_400_000);
    }

    #[test]
    fn a_hopper_is_separated_from_irregular_traffic_in_the_same_band() {
        let link = elrs("ISM2G4", 0xABCD, 4_000, 4, 150, 1_000_000);
        let wifi = traffic(9, &WIFI, 90, 1_000_000, 12_000);
        let (all, owner) = mix(&[&link, &wifi]);
        let s = sort(&all, &Config::default());

        assert_eq!(s.groups().len(), 1, "the traffic forms no lattice");
        assert_eq!(s.groups()[0].interval_us, 4_000);
        let (size, from_link) = purity(&s, &owner, 0, 0);
        let link_total = owner.iter().filter(|&&e| e == 0).count();
        assert!(from_link * 100 >= link_total * 95, "{from_link} of {link_total} link bursts recovered");
        assert!(from_link * 100 >= size * 90, "{from_link} of {size} bursts in the group are the link's");

        // and the recovered group is recognised as what it is
        let mut found = Vec::new();
        let n = classify_all(&all, None, &Config::default(), &elrs_detector::Config::default(), &hop_detector::Config::default(), |g, c| {
            found.push((*g, matches!(c, Classification::ExpressLrs(_))))
        });
        assert_eq!(n, 1);
        assert!(found[0].1, "classified as ExpressLRS");
    }

    #[test]
    fn emitters_in_different_bands_are_split_by_band() {
        let sub = hopper(7, 860_165_000, 260_000, 100, 6_667, 100, 1_000_000);
        let link = elrs("ISM2G4", 0x1234, 4_000, 4, 150, 1_001_300);
        let (all, owner) = mix(&[&sub, &link]);
        let s = sort(&all, &Config::default());
        assert_eq!(s.groups().len(), 2);
        assert_eq!(s.unassigned(), 0);
        // bands are handled low to high, so the sub-GHz emitter is group 0
        assert_eq!((s.groups()[0].interval_us, s.groups()[1].interval_us), (6_667, 4_000));
        assert!(s.groups()[0].high_hz < 1_000_000_000 && s.groups()[1].low_hz > 2_000_000_000);
        for (g, e) in [(0u8, 0usize), (1, 1)] {
            let (size, own) = purity(&s, &owner, g, e);
            assert_eq!(size, own, "band splitting is exact");
        }

        let mut kinds = Vec::new();
        classify_all(&all, None, &Config::default(), &elrs_detector::Config::default(), &hop_detector::Config::default(), |_, c| {
            kinds.push(matches!(c, Classification::ExpressLrs(_)))
        });
        assert_eq!(kinds, [false, true], "an unknown hopper below 1 GHz, ExpressLRS at 2.4 GHz");
    }

    #[test]
    fn two_links_in_one_band_are_split_by_timing() {
        let a = elrs("ISM2G4", 0x1111, 4_000, 4, 120, 1_000_000);
        let b = elrs("ISM2G4", 0x2222, 6_666, 4, 72, 1_001_700);
        let (all, owner) = mix(&[&a, &b]);
        let s = sort(&all, &Config::default());
        assert_eq!(s.groups().len(), 2);
        let (ga, gb) = if s.groups()[0].interval_us == 4_000 { (0u8, 1u8) } else { (1, 0) };
        assert_eq!((s.groups()[ga as usize].interval_us, s.groups()[gb as usize].interval_us), (4_000, 6_666));
        let (size_a, own_a) = purity(&s, &owner, ga, 0);
        let (size_b, own_b) = purity(&s, &owner, gb, 1);
        assert!(own_a * 100 >= size_a * 90, "group A: {own_a} of {size_a}");
        assert!(own_b * 100 >= size_b * 90, "group B: {own_b} of {size_b}");
        assert!(own_a >= 100 && own_b >= 60, "most of each link recovered: {own_a}, {own_b}");

        let mut n_elrs = 0;
        classify_all(&all, None, &Config::default(), &elrs_detector::Config::default(), &hop_detector::Config::default(), |_, c| {
            n_elrs += matches!(c, Classification::ExpressLrs(_)) as u32
        });
        assert_eq!(n_elrs, 2);
    }

    #[test]
    fn irregular_traffic_alone_forms_no_group() {
        let mut groups = 0;
        for seed in 0..50u64 {
            let wifi = traffic(seed, &WIFI, 150, 0, 20_000);
            groups += sort(&wifi, &Config::default()).groups().len();
        }
        assert_eq!(groups, 0, "not a false-alarm rate: 50 synthetic trials");
    }

    #[test]
    fn empty_and_tiny_inputs_give_nothing() {
        assert_eq!(sort(&[], &Config::default()).groups().len(), 0);
        let few = elrs("ISM2G4", 1, 4_000, 4, 8, 0);
        let s = sort(&few, &Config::default());
        assert_eq!((s.groups().len(), s.unassigned(), s.examined()), (0, 8, 8));
        assert_eq!(s.group_of(0), None);
        assert_eq!(s.group_of(10_000), None);
    }

    #[test]
    fn timing_jitter_within_the_tolerance_does_not_break_a_group() {
        let mut rng = Rng(3);
        let link: Vec<Burst> = elrs("ISM2G4", 0xBEEF, 4_000, 4, 200, 10_000)
            .into_iter()
            .enumerate()
            .filter(|(i, _)| i % 7 != 3) // some lost as well
            .map(|(_, b)| Burst { t_us: b.t_us + rng.below(51) - 25, freq_hz: b.freq_hz })
            .collect();
        let s = sort(&link, &Config::default());
        assert_eq!(s.groups().len(), 1);
        let g = s.groups()[0];
        assert_eq!(g.bursts as usize, link.len(), "every burst is on the lattice");
        assert!((3_998..=4_002).contains(&g.interval_us), "interval measured over the lattice: {}", g.interval_us);
        assert_eq!(s.unassigned(), 0);
    }

    #[test]
    fn lost_bursts_do_not_break_a_group() {
        let link: Vec<Burst> = elrs("ISM2G4", 0xBEEF, 4_000, 4, 200, 0).into_iter().enumerate().filter(|(i, _)| i % 5 != 4).map(|(_, b)| b).collect();
        let s = sort(&link, &Config::default());
        assert_eq!(s.groups().len(), 1);
        let g = s.groups()[0];
        assert_eq!((g.bursts, g.interval_us), (160, 4_000));
        assert!((78..=82).contains(&g.fill_pct), "about four slots in five are filled: {}", g.fill_pct);
    }
}
