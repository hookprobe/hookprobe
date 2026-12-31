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
//! Three cues, no protocol knowledge:
//!
//! 1. **Band.** Bursts further apart in frequency than a link can hop are different
//!    emitters. The list is first cut wherever the frequencies leave a wide gap.
//! 2. **One frequency.** An emitter that does not hop and sends on a fixed frame is a
//!    regular train on one frequency. Such a train is taken out first, by timing among
//!    the bursts of that frequency alone, so that it cannot trade bursts with a hopper
//!    whose packets fall at the same moments. It is left in if it is part of something
//!    wider: a hopper that stayed on one channel for a while, or one that visits its
//!    channels in turn ([`Config::same_freq_hz`]). A train that sends while something
//!    else in the band does, on another frequency, is never part of that.
//! 3. **Packet timing.** Inside a band, the bursts of one emitter fall on a regular time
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
//!   by timing. A train on one frequency in step with a hopper is told from it by the
//!   hopper's bursts beside its own, on other frequencies at the same moments, when at
//!   least half of the train's bursts have one. With fewer (a hopper that loses more
//!   than half its packets, or a train of several times its interval that it only
//!   sometimes meets) the train can be taken for one of the hopper's channels and left
//!   in; the two then trade bursts as before.
//! - A train on one frequency is told from a hopper's channel by two counts, each with a
//!   threshold chosen by hand. Before the train's first burst and after its last: the
//!   same interval carried on through the band by half as many bursts again, in slots
//!   as full as a group's must be. While the train is on air: a whole fraction of its
//!   interval whose slots are four fifths as full as the train's own. So a hopper that
//!   stays on one channel for more than two thirds of the list is split, and a train
//!   of the hopper's own interval that falls exactly between the hopper's packets is
//!   taken for a second channel and left in.
//! - An emitter needs enough bursts in the window to form a group (12 by default).
//! - At most [`MAX_BURSTS`] bursts are examined, and at most [`MAX_GROUPS`] groups found.
//! - Thresholds are heuristics. **Tested on synthetic mixes**; the
//!   published recordings it has read hold one drone each and no mix.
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
    /// Bursts no further apart in frequency than this are on one frequency, and a
    /// regular train among them is taken out before the band is sorted by timing.
    /// 0: no train is; the band is sorted by timing alone.
    pub same_freq_hz: u32,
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
            same_freq_hz: 200_000,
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
    /// The groups found: band by band, and in each the trains on one frequency before
    /// the rest, most bursts first.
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
        let (first, mut band_end) = (i, band_start);
        while i < n && freq[i] - band_end <= cfg.band_gap_hz {
            band_end = freq[i];
            i += 1;
        }
        // 2. Trains on one frequency.
        let mut j = first;
        while cfg.same_freq_hz > 0 && j < i {
            let (lo, from) = (freq[j], j);
            while j < i && freq[j] - lo <= cfg.same_freq_hz as u64 {
                j += 1;
            }
            // (fewer bursts than a group needs cannot hold one: not looked at)
            if j - from >= cfg.min_bursts as usize {
                extract_trains(bursts, (lo, freq[j - 1]), (band_start, band_end), cfg, &mut out);
            }
        }
        // 3. What is left, by timing.
        extract(bursts, band_start, band_end, cfg, &mut out);
        if i < n {
            band_start = freq[i];
        }
    }
    out
}

/// Pull timing groups out of the bursts whose frequency lies in `lo..=hi`.
fn extract(bursts: &[Burst], lo: u64, hi: u64, cfg: &Config, out: &mut Sorted) {
    while (out.count as usize) < MAX_GROUPS {
        let Some((anchor, d, w)) = best_lattice(bursts, lo, hi, cfg, out) else { return };
        take(bursts, lo, hi, (anchor, d, w), cfg, out);
    }
}

/// Pull the regular trains out of the bursts on one frequency, `one.0..=one.1`, which
/// lies in the band `band.0..=band.1`. A train that is part of something wider is left
/// for the band's own pass, and so is everything after it on this frequency.
fn extract_trains(bursts: &[Burst], one: (u64, u64), band: (u64, u64), cfg: &Config, out: &mut Sorted) {
    while (out.count as usize) < MAX_GROUPS {
        let Some((anchor, d, w)) = best_lattice(bursts, one.0, one.1, cfg, out) else { return };
        if !sends_beside_another(bursts, one, band, (anchor, d), cfg, out) && part_of_something_wider(bursts, band, anchor, &w, cfg, out) {
            return;
        }
        take(bursts, one.0, one.1, (anchor, d, w), cfg, out);
    }
}

/// Whether at least half of the train's bursts have a free burst of the band beside them
/// in time, on another frequency. One emitter does not send on two frequencies at once:
/// what is in the band at those moments is a second emitter, and whatever it does to
/// the slots around the train, the train is not part of it.
fn sends_beside_another(bursts: &[Burst], one: (u64, u64), band: (u64, u64), (anchor, d): (usize, u64), cfg: &Config, out: &Sorted) -> bool {
    let tol = cfg.time_tol_us as u64;
    let other = |j: usize, t_us: u64| {
        let b = &bursts[j];
        out.group_of[j] == UNASSIGNED && b.freq_hz >= band.0 && b.freq_hz <= band.1 && (b.freq_hz < one.0 || b.freq_hz > one.1) && b.t_us.abs_diff(t_us) <= tol
    };
    let (mut train, mut beside) = (0u32, 0u32);
    walk(bursts, &out.group_of, one.0, one.1, anchor, d, cfg.time_tol_us, |i| {
        let t_us = bursts[i].t_us;
        // the list is in order of time: the bursts near in time are near in the list
        let before = (0..i).rev().take_while(|&j| t_us.saturating_sub(bursts[j].t_us) <= tol).any(|j| other(j, t_us));
        let after = || (i + 1..bursts.len()).take_while(|&j| bursts[j].t_us.saturating_sub(t_us) <= tol).any(|j| other(j, t_us));
        train += 1;
        beside += (before || after()) as u32;
    });
    beside * 2 >= train
}

/// Whether the train `own`, found on one frequency from burst `anchor`, is one channel
/// of a hopper: the free bursts of the whole band carry its lattice on before its first
/// burst and after its last, or fill the slots between its bursts.
///
/// Both are counted where a second emitter cannot make them up. A lattice followed
/// through a busy band collects the bursts that happen to fall on it: outside the
/// train's own time those must be a lattice in their own right, and between its bursts
/// only the time the train itself was on air is looked at.
fn part_of_something_wider(bursts: &[Burst], band: (u64, u64), anchor: usize, own: &Walk, cfg: &Config, out: &Sorted) -> bool {
    let (train, all) = (own.hits as u64, bursts.len() as u64);
    let ended_us = own.last_us.saturating_add(cfg.time_tol_us as u64);
    // `k` channels visited in turn hold about `k` times the train's bursts, so no more
    // turns are tried than the list has bursts for.
    for k in (1..).take_while(|k| train * k * 4 <= all * 5) {
        let d = own.interval_us / k;
        // (the band's own pass cannot use a finer lattice either, so this changes no
        // result: it bounds the work)
        if d < cfg.min_interval_us as u64 {
            break;
        }
        let (mut during, mut after) = (0u64, 0u64);
        let wide = walk(bursts, &out.group_of, band.0, band.1, anchor, d, cfg.time_tol_us, |i| {
            if bursts[i].t_us > ended_us {
                after += 1
            } else {
                during += 1
            }
        });
        if k == 1 {
            // The same interval, carried on before and after by half as many bursts
            // again, in slots as full as a group's must be: a hopper that was on this
            // channel for a while.
            let earlier = follow(bursts, &out.group_of, band.0, band.1, anchor, d, cfg.time_tol_us, true, |_| {});
            let around = (earlier.hits as u64 - 1) + after;
            let slots_around = (earlier.slots - 1) + wide.slots.saturating_sub(own.slots);
            if around * 2 >= train && around * 100 >= slots_around * cfg.min_fill_pct as u64 {
                return true;
            }
        } else {
            // A whole fraction of the interval, its slots four fifths as full as the
            // train's own while the train was on air: one that visits `k` channels in turn.
            let slots_during = (own.slots - 1) * k + 1;
            if during * own.slots * 5 >= train * slots_during * 4 {
                return true;
            }
        }
    }
    false
}

/// The lattice (anchor burst, the gap of the pair it was found from, what following it
/// found) that explains the most free bursts whose frequency lies in `lo..=hi`.
fn best_lattice(bursts: &[Burst], lo: u64, hi: u64, cfg: &Config, out: &Sorted) -> Option<(usize, u64, Walk)> {
    let in_band = |b: &Burst| b.freq_hz >= lo && b.freq_hz <= hi;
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
    best
}

/// Take the bursts on a lattice out as the next group.
fn take(bursts: &[Burst], lo: u64, hi: u64, (anchor, d, w): (usize, u64, Walk), cfg: &Config, out: &mut Sorted) {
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

/// What following one lattice found.
#[derive(Clone, Copy)]
struct Walk {
    /// Bursts on the lattice, the anchor included.
    hits: u32,
    /// Slots from the anchor to the last burst on it, both included.
    slots: u64,
    /// The interval measured over the whole lattice, microseconds.
    interval_us: u64,
    /// When the last burst on it began (walked back: the earliest).
    last_us: u64,
}

/// Follow the lattice that starts at burst `anchor` with interval `d` forward through the
/// free in-band bursts, calling `on_hit` for every burst on it (the anchor first).
#[allow(clippy::too_many_arguments)]
fn walk(bursts: &[Burst], group_of: &[u8; MAX_BURSTS], lo: u64, hi: u64, anchor: usize, d: u64, time_tol: u32, on_hit: impl FnMut(usize)) -> Walk {
    follow(bursts, group_of, lo, hi, anchor, d, time_tol, false, on_hit)
}

/// Follow a lattice from burst `anchor`: forward in time, or with `back` towards the
/// start of the list, where `last_us` is then the earliest burst on it.
///
/// `d` comes from one pair of bursts, so it carries their timing error. Once the lattice
/// spans four intervals the walk uses the interval measured over the lattice so far
/// instead, so the error does not accumulate. The allowance does not grow with the
/// interval: a lattice that tolerates a fixed share of its interval accepts random
/// traffic.
#[allow(clippy::too_many_arguments)]
fn follow(
    bursts: &[Burst],
    group_of: &[u8; MAX_BURSTS],
    lo: u64,
    hi: u64,
    anchor: usize,
    d: u64,
    time_tol: u32,
    back: bool,
    mut on_hit: impl FnMut(usize),
) -> Walk {
    let tol = time_tol as u64;
    let t0 = bursts[anchor].t_us;
    let mut last = t0;
    let mut elapsed = 0u64; // intervals from the anchor to `last`
    let mut hits = 1u32;
    on_hit(anchor);
    let steps = if back { anchor } else { bursts.len() - anchor - 1 };
    for step in 1..=steps {
        let i = if back { anchor - step } else { anchor + step };
        let b = &bursts[i];
        if group_of[i] != UNASSIGNED || b.freq_hz < lo || b.freq_hz > hi {
            continue;
        }
        let gap = if back { last.saturating_sub(b.t_us) } else { b.t_us.saturating_sub(last) };
        // the interval as a fraction: the pair's own gap at first, then the lattice's mean
        let (num, den) = if elapsed >= 4 { (last.abs_diff(t0), elapsed) } else { (d, 1) };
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
    let interval_us = (last.abs_diff(t0) + elapsed / 2).checked_div(elapsed).unwrap_or(d);
    Walk { hits, slots: elapsed + 1, interval_us, last_us: last }
}

/// Sort `bursts`, then run the Layer-3 detectors on each group. `sink` is called for
/// every group that a detector recognised. Returns how many were recognised.
pub fn classify_all(
    bursts: &[Burst],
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
        if let Some(found) = hop_detector::classify(&scratch[..n], elrs_cfg, hop_cfg) {
            recognised += 1;
            sink(group, &found);
        }
    }
    recognised
}

#[cfg(test)]
mod tests {
    use super::*;
    use elrs_detector::{sim, DOMAINS};

    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % n
        }
    }

    /// A link on an ExpressLRS channel plan: `domain`, test transmitter `seed`, a packet
    /// every `interval` µs, a new channel every `hop` packets, starting at `t0`.
    fn elrs(domain: &str, seed: u32, interval: u64, hop: u64, packets: u64, t0: u64) -> Vec<Burst> {
        let dom = DOMAINS.iter().find(|d| d.name == domain).unwrap();
        (0..packets).map(|n| Burst { t_us: t0 + n * interval, freq_hz: dom.channel_hz(sim::hop_channel(seed, n / hop, dom.channels)) }).collect()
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
        let n = classify_all(&all, &Config::default(), &elrs_detector::Config::default(), &hop_detector::Config::default(), |g, c| {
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
        classify_all(&all, &Config::default(), &elrs_detector::Config::default(), &hop_detector::Config::default(), |_, c| {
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
        classify_all(&all, &Config::default(), &elrs_detector::Config::default(), &hop_detector::Config::default(), |_, c| {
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

    // ---- trains on one frequency ----

    /// An emitter that does not hop: a burst on `freq_hz` every `interval` µs from `t0`.
    fn train(freq_hz: u64, interval: u64, count: u64, t0: u64) -> Vec<Burst> {
        (0..count).map(|n| Burst { t_us: t0 + n * interval, freq_hz }).collect()
    }

    /// The sorter as it was before trains on one frequency were taken out first.
    fn by_timing_alone() -> Config {
        Config { same_freq_hz: 0, ..Config::default() }
    }

    /// How many groups the detectors recognise as ExpressLRS, and as a hopper of unknown protocol.
    fn recognised(all: &[Burst], cfg: &Config) -> (u32, u32) {
        let (mut elrs, mut unknown) = (0, 0);
        classify_all(all, cfg, &elrs_detector::Config::default(), &hop_detector::Config::default(), |_, c| match c {
            Classification::ExpressLrs(_) => elrs += 1,
            Classification::UnknownHopper(_) => unknown += 1,
        });
        (elrs, unknown)
    }

    const FIXED: u64 = 2_490_000_000;

    #[test]
    fn a_train_on_one_frequency_does_not_trade_bursts_with_a_hopper_whose_packets_fall_at_the_same_moments() {
        // A link with a packet every 4 ms and an emitter on one frequency with a burst
        // every 2.5 ms: every 20 ms one of each begins at the same moment, and the
        // link's comes first in the list.
        let link = elrs("ISM2G4", 0xABCD, 4_000, 4, 100, 0);
        let fixed = train(FIXED, 2_500, 156, 0);
        let (all, owner) = mix(&[&link, &fixed]);
        assert_eq!(all.len(), 256);

        let s = sort(&all, &Config::default());
        assert_eq!(s.groups(), [Group { bursts: 156, interval_us: 2_500, fill_pct: 100, low_hz: FIXED, high_hz: FIXED }, Group { bursts: 100, interval_us: 4_000, fill_pct: 100, low_hz: s.groups()[1].low_hz, high_hz: s.groups()[1].high_hz }]);
        assert_eq!((purity(&s, &owner, 0, 1), purity(&s, &owner, 1, 0), s.unassigned()), ((156, 156), (100, 100), 0));
        assert!(s.groups()[1].high_hz < 2_480_000_000, "nothing of the train is in the link's group");
        assert_eq!(recognised(&all, &Config::default()), (1, 0), "the link is ExpressLRS, the train is no hopper");

        // By timing alone the two lattices each take whichever burst comes first at a
        // moment they share: twenty bursts change sides, and neither group is what it was.
        let s = sort(&all, &by_timing_alone());
        assert_eq!((purity(&s, &owner, 0, 1), purity(&s, &owner, 1, 0)), ((156, 136), (100, 80)));
        assert_eq!(recognised(&all, &by_timing_alone()), (0, 2), "two hoppers of unknown protocol, and no link");
    }

    #[test]
    fn a_slower_train_is_not_swept_into_a_lattice_of_half_the_link_s_interval() {
        // a burst every 10 ms on one frequency, beside the link's packet every 4 ms
        let link = elrs("ISM2G4", 0xABCD, 4_000, 4, 100, 0);
        let fixed = train(FIXED, 10_000, 40, 0);
        let (all, owner) = mix(&[&link, &fixed]);
        let s = sort(&all, &Config::default());
        assert_eq!(s.groups().iter().map(|g| (g.bursts, g.interval_us, g.fill_pct)).collect::<Vec<_>>(), [(40, 10_000, 100), (100, 4_000, 100)]);
        assert_eq!((purity(&s, &owner, 0, 1), purity(&s, &owner, 1, 0)), ((40, 40), (100, 100)));
        assert_eq!(recognised(&all, &Config::default()), (1, 0));
        // by timing alone: one lattice of 2 ms with both on it, three slots in five filled
        let s = sort(&all, &by_timing_alone());
        assert_eq!((s.groups()[0].bursts, s.groups()[0].interval_us, s.groups()[0].fill_pct), (118, 2_000, 60));
        assert_eq!(purity(&s, &owner, 0, 1).1, 20, "half the train is in it");
        assert_eq!(recognised(&all, &by_timing_alone()).0, 0);
    }

    #[test]
    fn a_hopper_s_channel_is_not_taken_for_a_train() {
        let one_group_of = |all: &[Burst]| {
            let s = sort(all, &Config::default());
            assert_eq!((s.groups().len(), s.groups()[0].bursts as usize, s.unassigned()), (1, all.len(), 0), "{:?}", s.groups());
            assert!(hop_detector::detect_hopper(all, &hop_detector::Config::default()).is_some());
            s.groups()[0].interval_us
        };
        // Channels visited in turn: each is a perfect train of its own, at `channels`
        // times the interval. Four, eight, and eleven, which no smaller number divides.
        for channels in [4u64, 8, 11] {
            let in_turn: Vec<Burst> = (0..250u64).map(|n| Burst { t_us: n * 1_000, freq_hz: 2_402_000_000 + (n % channels) * 2_000_000 }).collect();
            assert_eq!(one_group_of(&in_turn), 1_000, "{channels} channels");
        }
        // The same with two packets in nine lost: seven slots in nine are full, fewer
        // than four in five, and as full as each channel's own train.
        let lossy: Vec<Burst> = (0..250u64).filter(|n| n % 9 != 4 && n % 9 != 7).map(|n| Burst { t_us: n * 1_000, freq_hz: 2_402_000_000 + (n % 4) * 2_000_000 }).collect();
        assert_eq!(one_group_of(&lossy), 1_000);
        // A hopper that stays sixteen packets on a channel before it moves on: each
        // stay is a train of sixteen, and the band's lattice goes on where it ends.
        let mut rng = Rng(11);
        let mut channel = 0;
        let slow: Vec<Burst> = (0..192u64)
            .map(|n| {
                if n % 16 == 0 {
                    channel = (channel + 1 + rng.below(5)) % 6;
                }
                Burst { t_us: n * 2_000, freq_hz: 2_402_000_000 + channel * 2_000_000 }
            })
            .collect();
        assert_eq!(one_group_of(&slow), 2_000);
        // (by timing alone all of these are one group as well: nothing was lost for them)
        assert_eq!(sort(&slow, &by_timing_alone()).groups().len(), 1);
    }

    /// A link of 100 packets 4 ms apart and a train on one frequency, the train's burst
    /// first in the list where the two begin together: (the link's group: bursts, the
    /// train's among them), (the train's group likewise), (ExpressLRS, unknown hoppers).
    fn beside_the_link(fixed: &[Burst], cfg: &Config) -> ((usize, usize), (usize, usize), (u32, u32)) {
        let link = elrs("ISM2G4", 0xABCD, 4_000, 4, 100, 0);
        let (all, owner) = mix(&[fixed, &link]);
        let s = sort(&all, cfg);
        assert_eq!((s.groups().len(), s.unassigned()), (2, 0));
        // the link's group is the one that is not all on the train's frequency
        let (l, t) = if s.groups()[0].low_hz < FIXED { (0, 1) } else { (1, 0) };
        (purity(&s, &owner, l, 0), purity(&s, &owner, t, 0), recognised(&all, cfg))
    }

    #[test]
    fn a_short_train_is_not_made_part_of_a_link_by_the_bursts_that_happen_to_fall_on_its_lattice() {
        // 24 bursts 2.5 ms apart at the start of a list the link fills. Followed through
        // the band, the train's lattice goes on to the end of the list on the link's
        // bursts that fall on it, one slot in eight: more than half as many again, and
        // no lattice.
        let fixed = train(FIXED, 2_500, 24, 0);
        assert_eq!(beside_the_link(&fixed, &Config::default()), ((100, 0), (24, 24), (1, 0)));
        // by timing alone three bursts change sides, and the train is a hopper on four frequencies
        assert_eq!(beside_the_link(&fixed, &by_timing_alone()), ((100, 3), (24, 21), (1, 1)));

        // 20 bursts 10 ms apart, over the first half of the list. After them every
        // second slot of that lattice holds one of the link's: half full, and a group's
        // slots must be three fifths full. While the train is on air a lattice of 2 ms
        // holds the link in every second slot and the train in every tenth: three
        // fifths, and four fifths were needed.
        let fixed = train(FIXED, 10_000, 20, 0);
        assert_eq!(beside_the_link(&fixed, &Config::default()), ((100, 0), (20, 20), (1, 0)));
        assert_eq!(beside_the_link(&fixed, &by_timing_alone()), ((100, 10), (20, 10), (1, 1)));

        // The same two trains at the end of the list, where the link's bursts that fall
        // on their lattices come before them.
        for fixed in [train(FIXED, 2_500, 24, 340_000), train(FIXED, 10_000, 20, 200_000)] {
            let n = fixed.len();
            assert_eq!(beside_the_link(&fixed, &Config::default()), ((100, 0), (n, n), (1, 0)));
            assert_eq!(beside_the_link(&fixed, &by_timing_alone()).2, (1, 1));
        }
    }

    #[test]
    fn a_train_in_step_with_a_link_is_told_from_it_by_the_link_s_bursts_beside_its_own() {
        // A train of twice the link's interval, in step with it, over the first part of
        // the list: every slot after the train's last burst holds one of the link's, as
        // if the train were a channel the link had been on. But each of the train's
        // bursts has one of the link's beside it, and one emitter does not send on two
        // frequencies at once.
        let fixed = train(FIXED, 8_000, 20, 0);
        assert_eq!(beside_the_link(&fixed, &Config::default()), ((100, 0), (20, 20), (1, 0)));
        assert_eq!(beside_the_link(&fixed, &by_timing_alone()), ((100, 20), (20, 0), (0, 2)), "by timing alone every one of them changes sides, and the link loses its rule");
        // the same in step to within the tolerance, the train a little early or late
        for early in [0u64, 200] {
            let fixed = train(FIXED, 8_000, 20, 100_100 - early);
            assert_eq!(beside_the_link(&fixed, &Config::default()), ((100, 0), (20, 20), (1, 0)), "{early} µs early");
        }
        // of the link's own interval and in step: the whole list through, and over a part of it
        for fixed in [train(FIXED, 4_000, 100, 0), train(FIXED, 4_000, 30, 120_000)] {
            let n = fixed.len();
            assert_eq!(beside_the_link(&fixed, &Config::default()), ((100, 0), (n, n), (1, 0)));
        }

        // Half of the train's bursts must have one beside them. The first case again,
        // with the link's packet beside each of the train's first `lost` bursts lost.
        let beside_a_link_that_lost = |lost: u64| {
            let fixed = train(FIXED, 8_000, 20, 0);
            let link: Vec<Burst> = elrs("ISM2G4", 0xABCD, 4_000, 4, 100, 0).into_iter().enumerate().filter(|(n, _)| n % 2 == 1 || *n as u64 / 2 >= lost).map(|(_, b)| b).collect();
            let (all, _) = mix(&[&fixed, &link]);
            let s = sort(&all, &Config::default());
            let on_its_own = s.groups().iter().filter(|g| g.low_hz == FIXED && g.high_hz == FIXED).map(|g| g.bursts).collect::<Vec<_>>();
            (on_its_own, recognised(&all, &Config::default()))
        };
        assert_eq!(beside_a_link_that_lost(10), (vec![20], (1, 0)), "ten of twenty have one");
        // With nine of twenty it is not decided this way, and the slots after the train
        // are full of the link's: left in, where the link's lattice takes eleven of its
        // bursts into the slots the link lost.
        assert_eq!(beside_a_link_that_lost(11), (vec![], (0, 1)));

        // A train beside a hopper of twice its interval, which it meets at every second
        // burst, and beside one that lost a third of its packets as well: nothing carries
        // the train's lattice on, and it is taken out without this.
        let beside_a_slower = |lost: u64| {
            let slow: Vec<Burst> = (0..50u64).filter(|n| lost == 0 || n % lost != 1).map(|n| Burst { t_us: n * 8_000, freq_hz: 2_402_000_000 + (n * 7 % 12) * 2_000_000 }).collect();
            let fixed = train(FIXED, 4_000, 100, 0);
            let (all, owner) = mix(&[&fixed, &slow]);
            let s = sort(&all, &Config::default());
            (0..s.groups().len() as u8).map(|g| purity(&s, &owner, g, 0)).collect::<Vec<_>>()
        };
        assert_eq!(beside_a_slower(0), [(100, 100), (50, 0)]);
        assert_eq!(beside_a_slower(3), [(100, 100), (32, 0)]);
    }

    #[test]
    fn what_counts_as_a_burst_beside_a_train() {
        // A hopper's stay of twenty on one channel and ten packets after it on others:
        // one group of thirty, as long as nothing else sends while the stay does.
        let stay = || {
            let mut all = train(FIXED, 8_000, 20, 0);
            all.extend((0..10u64).map(|n| Burst { t_us: (20 + n) * 8_000, freq_hz: 2_402_000_000 + n * 3_000_000 }));
            all
        };
        let groups = |mut all: Vec<Burst>| {
            all.sort_by_key(|b| b.t_us);
            let s = sort(&all, &Config::default());
            s.groups().iter().map(|g| (g.bursts, g.low_hz == g.high_hz)).collect::<Vec<_>>()
        };
        assert_eq!(groups(stay()), [(30, false)]);

        // Not a second burst on the stay's own frequency, 50 µs after each of its bursts
        // (those twenty are a train of their own once the thirty are out).
        let mut all = stay();
        all.extend(train(FIXED, 8_000, 20, 50));
        assert_eq!(groups(all), [(30, false), (20, true)]);

        // Not bursts in another band, too few to be a group there.
        let mut all = stay();
        all.extend(train(868_300_000, 8_000, 11, 0));
        assert_eq!(groups(all), [(30, false)]);

        // Not the bursts of a train already taken out: one on a lower frequency, in step
        // with the stay and with what follows it, is a group of its own and the stay is
        // still the hopper's.
        let mut all = stay();
        all.extend(train(2_401_000_000, 8_000, 30, 0));
        assert_eq!(groups(all), [(30, true), (30, false)]);

        // One on another frequency at the same moments is, above the train's or below it.
        for step in [1_000_000i64, -1_000_000] {
            let mut all = stay();
            all.extend((0..20).map(|n| Burst { t_us: n as u64 * 8_000 + 30, freq_hz: (FIXED as i64 + step * (n + 1)) as u64 }));
            assert_eq!(groups(all), [(20, true), (30, false)], "{step}");
        }

        // And a burst beside may come a little before the train's or a little after it:
        // here two in three of the link's packets come 30 µs before the train's burst
        // and one in three 30 µs after it.
        let fixed: Vec<Burst> = (0..20u64).map(|n| Burst { t_us: 1_030 + n * 8_000 - if n % 3 == 0 { 60 } else { 0 }, freq_hz: FIXED }).collect();
        let link = elrs("ISM2G4", 0xABCD, 4_000, 4, 100, 1_000);
        let (all, owner) = mix(&[&fixed, &link]);
        let s = sort(&all, &Config::default());
        assert_eq!((purity(&s, &owner, 0, 0), purity(&s, &owner, 1, 0)), ((20, 20), (100, 0)));
        let s = sort(&all, &by_timing_alone());
        assert_eq!((purity(&s, &owner, 0, 0), purity(&s, &owner, 1, 0)), ((100, 7), (20, 13)), "by timing alone the seven that come first change sides");
    }

    #[test]
    fn what_a_train_cannot_be_told_from() {
        // A train of the link's own interval that falls exactly between its packets:
        // while the train is on air the two together are a lattice of half the interval
        // with every slot full. Left in, and the band's own pass makes one group of both.
        let fixed = train(FIXED, 4_000, 50, 2_000);
        let link = elrs("ISM2G4", 0xABCD, 4_000, 4, 100, 0);
        let (all, _) = mix(&[&link, &fixed]);
        for cfg in [Config::default(), by_timing_alone()] {
            let s = sort(&all, &cfg);
            assert_eq!(s.groups().iter().map(|g| (g.bursts, g.interval_us, g.fill_pct)).collect::<Vec<_>>(), [(150, 2_000, 75)]);
            assert_eq!(recognised(&all, &cfg), (0, 1));
        }
    }

    #[test]
    fn a_hopper_s_stay_on_one_channel_is_kept_wherever_in_the_list_it_falls() {
        // 120 packets over twelve channels, and a stay of sixteen on a channel of its
        // own: after them, before them, and between them.
        let hop = |n: u64| Burst { t_us: n * 2_000, freq_hz: 2_402_000_000 + (n * 7 % 12) * 2_000_000 };
        let stay = |from: u64| (from..from + 16).map(|n| Burst { t_us: n * 2_000, freq_hz: FIXED });
        for at in [0u64, 60, 120] {
            let all: Vec<Burst> = (0..at).map(hop).chain(stay(at)).chain((at + 16..136).map(hop)).collect();
            let s = sort(&all, &Config::default());
            assert_eq!(s.groups().iter().map(|g| (g.bursts, g.interval_us)).collect::<Vec<_>>(), [(136, 2_000)], "the stay from packet {at}");
            assert_eq!(recognised(&all, &Config::default()), (0, 1));
        }
        // Half as many again, counted on both sides together: a train of twenty with
        // five before it and five after, and then with four after.
        let around = |before: u64, after: u64| {
            let mut all: Vec<Burst> = (0..before).map(|n| Burst { t_us: n * 8_000, freq_hz: 2_402_000_000 + n * 3_000_000 }).collect();
            all.extend(train(FIXED, 8_000, 20, before * 8_000));
            all.extend((0..after).map(|n| Burst { t_us: (before + 20 + n) * 8_000, freq_hz: 2_440_000_000 + n * 3_000_000 }));
            let s = sort(&all, &Config::default());
            (s.groups().iter().map(|g| g.bursts).collect::<Vec<_>>(), s.unassigned())
        };
        assert_eq!(around(5, 5), (vec![30], 0));
        assert_eq!(around(5, 4), (vec![20], 9));
        assert_eq!(around(10, 0), (vec![30], 0));
        assert_eq!(around(9, 0), (vec![20], 9));
    }

    #[test]
    fn where_a_train_ends_and_a_hopper_s_channel_begins() {
        // Twenty bursts on one frequency, 8 ms apart, and after them `more` bursts on
        // other frequencies that go on in the same step.
        let continued = |more: u64| {
            let mut all = train(FIXED, 8_000, 20, 0);
            all.extend((0..more).map(|n| Burst { t_us: (20 + n) * 8_000, freq_hz: 2_402_000_000 + n * 3_000_000 }));
            let s = sort(&all, &Config::default());
            (s.groups().iter().map(|g| g.bursts).collect::<Vec<_>>(), s.unassigned())
        };
        // half as many again, and it is one emitter that was on a channel for a while
        assert_eq!(continued(10), (vec![30], 0));
        assert_eq!(continued(9), (vec![20], 9));

        // The same twenty, and after them twenty slots of which three in five are full,
        // as a group's must be; then the same with one burst fewer.
        let thinly = |without: Option<u64>| {
            let mut all = train(FIXED, 8_000, 20, 0);
            all.extend((0..20u64).filter(|n| [0, 2, 4].contains(&(n % 5)) && Some(*n) != without).map(|n| Burst { t_us: (20 + n) * 8_000, freq_hz: 2_402_000_000 + n * 3_000_000 }));
            let s = sort(&all, &Config::default());
            (s.groups().iter().map(|g| g.bursts).collect::<Vec<_>>(), s.unassigned())
        };
        assert_eq!(thinly(None), (vec![32], 0));
        assert_eq!(thinly(Some(10)), (vec![20], 11));

        // The same twenty, with `between` bursts on other frequencies halfway between
        // them, and enough else in the list, off every lattice, for two channels in turn
        // to be looked for at all.
        let in_turn = |between: u64, others: u64| {
            let mut all = train(FIXED, 8_000, 20, 0);
            all.extend((0..between).map(|n| Burst { t_us: n * 8_000 + 4_000, freq_hz: 2_402_000_000 + n * 3_000_000 }));
            all.extend((0..others).map(|n| Burst { t_us: n * 8_000 + 1_300 + n * 37, freq_hz: 2_440_000_000 + n * 3_000_000 }));
            all.sort_by_key(|b| b.t_us);
            let s = sort(&all, &Config::default());
            (s.groups().iter().map(|g| (g.bursts, g.interval_us)).collect::<Vec<_>>(), s.unassigned())
        };
        // four fifths of the slots between them filled: 32 of 40
        assert_eq!(in_turn(12, 8), (vec![(32, 4_000)], 8));
        assert_eq!(in_turn(11, 9), (vec![(20, 8_000)], 20));
        // with too little else in the list, two channels in turn are not looked for:
        // 32 bursts cannot be four fifths of two trains of twenty... and are, exactly
        assert_eq!(in_turn(12, 0), (vec![(32, 4_000)], 0));
        assert_eq!(in_turn(11, 0), (vec![(20, 8_000)], 11));
    }

    #[test]
    fn there_are_never_more_groups_than_there_is_room_for() {
        // ten trains on ten frequencies of one band, each with its own interval
        let trains: Vec<Vec<Burst>> = (0..10u64).map(|e| train(2_402_000_000 + e * 7_000_000, 3_100 + e * 730, 20, e * 170)).collect();
        let parts: Vec<&[Burst]> = trains.iter().map(|t| t.as_slice()).collect();
        let (all, _) = mix(&parts);
        assert_eq!(all.len(), 200);
        let s = sort(&all, &Config::default());
        assert_eq!(s.groups().len(), MAX_GROUPS);
        let grouped: usize = s.groups().iter().map(|g| g.bursts as usize).sum();
        assert_eq!((grouped, s.unassigned()), (160, 40));
        assert!(s.groups().iter().all(|g| g.low_hz == g.high_hz && g.bursts == 20), "{:?}", s.groups());
        assert_eq!(recognised(&all, &Config::default()), (0, 0), "a train on one frequency is no hopper");
    }

    #[test]
    fn any_list_is_sorted_without_a_fault_and_every_burst_is_accounted_for_once() {
        // 3,000 lists of up to 256 bursts: regular trains on a few frequencies with
        // bursts lost and jitter, strays, and times up to the end of the counter. Run
        // in debug mode this also checks the arithmetic for overflow.
        let mut rng = Rng(0x5EED);
        let (mut with_groups, mut trains) = (0, 0);
        for round in 0..3_000u64 {
            let late = if round % 7 == 0 { u64::MAX - 2_000_000 } else { rng.below(1_000_000) };
            let mut all: Vec<Burst> = Vec::new();
            for _ in 0..1 + rng.below(6) {
                let (freq, interval, phase) = (2_400_000_000 + rng.below(40) * 150_000, 300 + rng.below(12_000), rng.below(5_000));
                let hops = rng.below(3) == 0;
                for n in 0..rng.below(80) {
                    if rng.below(8) == 0 {
                        continue;
                    }
                    let freq_hz = if hops { freq + rng.below(20) * 1_000_000 } else { freq };
                    all.push(Burst { t_us: late.saturating_add(phase + n * interval + rng.below(60)), freq_hz });
                }
            }
            for _ in 0..rng.below(30) {
                all.push(Burst { t_us: late.saturating_add(rng.below(900_000)), freq_hz: rng.below(6_000_000_000) });
            }
            all.sort_by_key(|b| b.t_us);
            all.truncate(MAX_BURSTS);

            let s = sort(&all, &Config::default());
            assert!(s.groups().len() <= MAX_GROUPS);
            let mut held = [0usize; MAX_GROUPS];
            for i in 0..all.len() {
                if let Some(g) = s.group_of(i) {
                    held[g as usize] += 1;
                }
            }
            for (g, group) in s.groups().iter().enumerate() {
                assert_eq!(held[g], group.bursts as usize, "round {round}, group {g}");
                assert!(group.bursts >= 12 && group.fill_pct >= 60 && group.low_hz <= group.high_hz, "round {round}: {group:?}");
                trains += (group.low_hz == group.high_hz) as u32;
            }
            assert_eq!(held.iter().sum::<usize>() + s.unassigned(), all.len(), "round {round}");
            with_groups += !s.groups().is_empty() as u32;
        }
        assert!(with_groups > 2_000 && trains > 2_000, "the lists were worth sorting: {with_groups} with groups, {trains} trains");
    }

    #[test]
    fn the_least_of_a_group_is_enough_and_one_less_is_not() {
        let groups = |all: &[Burst]| sort(all, &Config::default()).groups().iter().map(|g| (g.bursts, g.interval_us, g.fill_pct)).collect::<Vec<_>>();
        // the number of bursts, and the shortest and the longest interval
        assert_eq!((groups(&train(FIXED, 2_500, 12, 0)), groups(&train(FIXED, 2_500, 11, 0))), (vec![(12, 2_500, 100)], vec![]));
        assert_eq!(groups(&train(FIXED, 250, 12, 0)), [(12, 250, 100)]);
        assert_eq!(groups(&train(FIXED, 100_000, 12, 0)), [(12, 100_000, 100)]);
        assert_eq!(groups(&train(FIXED, 100_001, 12, 0)), []);
        // three slots in five: twelve bursts in twenty slots, and in twenty-one. The gaps
        // of one, two and four slots leave no wider lattice with twelve on it.
        let in_slots = |slots: [u64; 12]| slots.map(|s| Burst { t_us: s * 4_000, freq_hz: FIXED });
        assert_eq!(groups(&in_slots([0, 1, 2, 3, 5, 7, 8, 10, 12, 13, 15, 19])), [(12, 4_000, 60)]);
        assert_eq!(groups(&in_slots([0, 1, 2, 3, 5, 7, 8, 10, 12, 13, 15, 20])), []);
    }

    #[test]
    fn a_lattice_goes_on_over_a_gap_and_allows_a_little_more_after_it() {
        let sizes = |all: &[Burst]| sort(all, &Config::default()).groups().iter().map(|g| g.bursts).collect::<Vec<_>>();
        // two halves of fifty, the second beginning so many slots after the first ends
        let halves = |slots: u64| [train(FIXED, 1_000, 50, 0), train(FIXED, 1_000, 50, (49 + slots) * 1_000)].concat();
        assert_eq!((sizes(&halves(64)), sizes(&halves(65))), (vec![100], vec![50, 50]));
        // 100 us, and a quarter of that again for each slot since the last burst
        let late = |slots: u64, by: u64| [train(FIXED, 4_000, 13, 0), train(FIXED, 4_000, 1, (12 + slots) * 4_000 + by)].concat();
        assert_eq!((sizes(&late(1, 125)), sizes(&late(1, 126))), (vec![14], vec![13]));
        assert_eq!((sizes(&late(3, 175)), sizes(&late(3, 176))), (vec![14], vec![13]));
        assert_eq!((sizes(&late(9, 300)), sizes(&late(9, 301))), (vec![14], vec![13]));
        // but never more than a quarter of the interval
        let short = |by: u64| [train(FIXED, 300, 13, 0), train(FIXED, 300, 1, 13 * 300 + by)].concat();
        assert_eq!((sizes(&short(75)), sizes(&short(76))), (vec![14], vec![13]));
    }

    #[test]
    fn a_group_is_copied_as_far_as_there_is_room() {
        let all = train(FIXED, 2_500, 40, 0);
        let s = sort(&all, &Config::default());
        assert_eq!(s.groups().len(), 1);
        let nothing = Burst { t_us: 0, freq_hz: 0 };
        for room in [0, 1, 39, 40, 41] {
            let mut out = vec![nothing; room];
            let n = s.copy_group(&all, 0, &mut out);
            assert_eq!((n, &out[..n]), (room.min(40), &all[..room.min(40)]));
        }
    }

    #[test]
    fn one_frequency_is_as_wide_as_the_set_up_says() {
        // the train's bursts are by turns on two frequencies `apart` hertz from each other
        let run = |apart: u64| {
            let link = elrs("ISM2G4", 0xABCD, 4_000, 4, 100, 0);
            let fixed: Vec<Burst> = (0..156u64).map(|n| Burst { t_us: n * 2_500, freq_hz: FIXED + (n % 2) * apart }).collect();
            let (all, owner) = mix(&[&link, &fixed]);
            let s = sort(&all, &Config::default());
            (purity(&s, &owner, 0, 1), recognised(&all, &Config::default()).0)
        };
        assert_eq!(run(200_000), ((156, 156), 1));
        // one hertz more and they are two frequencies visited in turn: left to the
        // band's own pass, where the link's bursts are traded as before
        assert_eq!(run(200_001), ((156, 136), 0));
    }
}
