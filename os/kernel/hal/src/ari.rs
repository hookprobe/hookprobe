// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0073 — Adaptive Radio Intelligence (ARI): the pure decision core.
//!
//! Radio-free and deterministic: every result is a function of (constraints, observations, history, profile, now).
//! The radio port (cyw43 today, `el0-wifi` after ADR 0065) measures and executes; this module only decides. It holds
//! no hardware assumption: inputs whose source is unverified on the firmware (busy time without `chanim_stats`, A2)
//! arrive as [`Quality::Modelled`] and widen the confidence interval instead of being trusted.
//!
//! Pieces (the ADR's plan, `heqk-ari-plan-2026-11-29.md` in the repository-root design docs):
//! - [`resolve_country`] — country authority (G50): signed config > operator-confirmed > image default. A GeoIP / MCC /
//!   timezone suggestion is reported, never applied.
//! - [`guard`] — the regulatory + capability guard (D4). Fail closed: no regdomain list = no candidate.
//! - [`Ari::evaluate`] — scoring with confidence bounds (D5) and anti-oscillation (D6): min improvement, persistence,
//!   dwell, rate limit, per-candidate cooldown, client-activity gate.
//! - [`Exec`] — apply → settle → verify readback → client recovery → commit, or roll back to last-known-good; a failed
//!   rollback escalates to the Wi-Fi self-heal ladder (D8).
//! - [`window_due`] — the scheduled window (D7 c): runs inside the window only, never late.

use super::{chanspec_is_dfs, occ5};

// ---------------------------------------------------------------------------------------------------------------
// chanspec helpers (d11ac: channel 0x00ff, sideband 0x0700, bandwidth 0x3800, band 0xc000)
// ---------------------------------------------------------------------------------------------------------------

/// Channel width of a d11ac chanspec, MHz (0 = unknown encoding).
pub fn chanspec_mhz(cs: u16) -> u16 {
    match cs & 0x3800 {
        0x1000 => 20,
        0x1800 => 40,
        0x2000 => 80,
        0x2800 => 160,
        _ => 0,
    }
}

/// A 5 GHz chanspec touching the 5600–5650 MHz weather channels (120 / 124 / 128: 10-minute CAC).
pub fn chanspec_is_weather(cs: u16) -> bool {
    if cs & 0xc000 != 0xc000 {
        return false;
    }
    let (o, n) = occ5(cs);
    o[..n].iter().any(|&c| (120..=128).contains(&c))
}

/// The firmware version from its `ver` banner (`cyw43::ver_result()`, e.g. `wl0: Aug 29 2023 01:47:08 version 7.45.265
/// (28bca26 CY) FWID 01-b677b91b`): the `a.b.c` after `version `. `None` when it does not parse — the caller then uses
/// the conservative capability set, never an assumed version.
pub fn fw_version(ver: &[u8]) -> Option<(u16, u16, u16)> {
    let key = b"version ";
    let at = ver.windows(key.len()).position(|w| w == key)? + key.len();
    let mut out = [0u16; 3];
    let mut i = at;
    for (k, o) in out.iter_mut().enumerate() {
        let start = i;
        let mut v: u32 = 0;
        while i < ver.len() && ver[i].is_ascii_digit() {
            v = v * 10 + (ver[i] - b'0') as u32;
            if v > u16::MAX as u32 {
                return None;
            }
            i += 1;
        }
        if i == start {
            return None;
        }
        *o = v as u16;
        if k < 2 {
            if i >= ver.len() || ver[i] != b'.' {
                return None;
            }
            i += 1;
        }
    }
    Some((out[0], out[1], out[2]))
}

/// The firmware's operating readback equals the request: at 80 MHz by BLOCK (same centre, any primary — the firmware
/// may report another primary of the same block, ADR 0034 D47); at 20 / 40 MHz exactly.
pub fn readback_matches(req: u16, rb: u16) -> bool {
    if chanspec_mhz(req) == 80 {
        rb & !0x0700 == req & !0x0700
    } else {
        rb == req
    }
}

/// A CSA move clients survive on this radio (metal, Phase 1 check C, 2026-11-29, 7.45.265): the readback reached the
/// target in 506 ms every time, but only a PRIMARY change inside the same 40/80 MHz block (same band, width and
/// centre) kept the associated client (longest gap 0.71 s). A width or centre change dropped it for ~11 s — worse than
/// a controlled restart (5.5 s). A DFS target needs a CAC, so it is never a CSA target either.
pub fn csa_safe(from: u16, to: u16) -> bool {
    let w = chanspec_mhz(from);
    from != to
        && (w == 40 || w == 80)
        && from & 0xf8ff == to & 0xf8ff // band + bandwidth + centre equal; only the sideband (primary) differs
        && !chanspec_is_dfs(to)
}

// ---------------------------------------------------------------------------------------------------------------
// country authority (G50)
// ---------------------------------------------------------------------------------------------------------------

/// Where the country in force came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CountrySource {
    /// Operator-signed configuration.
    Signed,
    /// A suggestion the operator confirmed in Mission Control.
    Confirmed,
    /// Nothing authoritative: the image default (today `RO`).
    ImageDefault,
}

/// The country decision. `suggestion` is set only when a suggestion differs from the country in force — it is shown
/// to the operator and never applied by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CountryDecision {
    pub cc: [u8; 2],
    pub source: CountrySource,
    pub suggestion: Option<[u8; 2]>,
}

/// An ISO 3166-1 alpha-2 code usable as an authority: two ASCII capitals, not a world / unset placeholder.
pub fn country_valid(cc: [u8; 2]) -> bool {
    cc.iter().all(|c| c.is_ascii_uppercase()) && cc != *b"XX" && cc != *b"XZ"
}

/// Country authority, highest first: signed config → operator-confirmed suggestion → image default. `suggestion`
/// (offline GeoIP of the WAN exit, cellular MCC, timezone) NEVER changes the result.
pub fn resolve_country(
    signed: Option<[u8; 2]>,
    confirmed: Option<[u8; 2]>,
    image_default: [u8; 2],
    suggestion: Option<[u8; 2]>,
) -> CountryDecision {
    let (cc, source) = match (signed.filter(|c| country_valid(*c)), confirmed.filter(|c| country_valid(*c))) {
        (Some(c), _) => (c, CountrySource::Signed),
        (None, Some(c)) => (c, CountrySource::Confirmed),
        (None, None) => (image_default, CountrySource::ImageDefault),
    };
    let suggestion = suggestion.filter(|s| country_valid(*s) && *s != cc);
    CountryDecision { cc, source, suggestion }
}

// ---------------------------------------------------------------------------------------------------------------
// regulatory + capability guard (D4)
// ---------------------------------------------------------------------------------------------------------------

/// What the guard knows. Built from firmware readbacks (the capability registry), never from the `cap` string.
#[derive(Clone, Copy, Debug)]
pub struct Constraints<'a> {
    /// The firmware's `chanspecs` list for the CONFIRMED country. Empty = no list = nothing may be chosen.
    pub allowed: &'a [u16],
    /// The widest width the registry verified on this firmware (A3 / A5); 20 until proven.
    pub max_mhz: u16,
    /// Operator intent: DFS channels permitted.
    pub allow_dfs: bool,
    /// radar=1 read back from the firmware this AP start (PR #1625).
    pub radar_on: bool,
    /// Operator intent: weather channels (10-minute CAC) permitted.
    pub allow_weather: bool,
    /// The owner chose the current channel in the settings: only the law moves the access point away from it.
    pub fixed: bool,
}

/// Why a chanspec is not permitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    NoRegdomainList,
    NotInRegdomain,
    WidthNotVerified,
    DfsNotAllowed,
    RadarNotConfirmed,
    Weather,
    /// G63: no operating-channel readback this boot — no verify is possible, so ARI does not move.
    NoOperatingReadback,
}

/// The guard every candidate — and every proposal, including an AI planner's or an operator pin — passes first.
pub fn guard(cs: u16, k: &Constraints) -> Result<(), Reject> {
    if k.allowed.is_empty() {
        return Err(Reject::NoRegdomainList);
    }
    if !k.allowed.contains(&cs) {
        return Err(Reject::NotInRegdomain);
    }
    let w = chanspec_mhz(cs);
    if w == 0 || w > k.max_mhz {
        return Err(Reject::WidthNotVerified);
    }
    if chanspec_is_weather(cs) && !k.allow_weather {
        return Err(Reject::Weather);
    }
    if chanspec_is_dfs(cs) {
        if !k.allow_dfs {
            return Err(Reject::DfsNotAllowed);
        }
        if !k.radar_on {
            return Err(Reject::RadarNotConfirmed);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// observations, profile, history
// ---------------------------------------------------------------------------------------------------------------

/// Where an input came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quality {
    /// Read from the radio (busy time, per-station counters) — only for sources a metal check verified.
    Measured,
    /// Estimated (the neighbour-RSSI airtime model).
    Modelled,
}

/// One candidate (or the current configuration) as observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cand {
    pub cs: u16,
    /// Verified peak PHY for this width on this radio, Mbps.
    pub phy_mbps: u32,
    /// Airtime available to us, percent (100 − busy).
    pub free_pct: u8,
    pub quality: Quality,
    /// Observations behind `free_pct`.
    pub samples: u16,
    /// G62 tie-break: neighbours heard on this candidate's channels but weaker than [`crate::ACS_STRONG_DBM`] (they
    /// do not enter `free_pct`, yet a quieter channel is the better pick between equal scores).
    pub weak: u8,
}

/// Tunables (ADR 0073 D10). Profiles are starting points; every field can be overridden by intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    /// The candidate's LOWER bound must beat the current UPPER bound by this much, percent.
    pub min_improvement_pct: u32,
    /// Consecutive evaluations the same candidate must win (opportunistic trigger).
    pub persistence: u8,
    /// ... spanning at least this long, s.
    pub persist_span_s: u64,
    /// Hold a configuration at least this long, s (waived on degradation, by the operator, or when forced).
    pub min_dwell_s: u64,
    /// Client-visible changes allowed in any 24 h.
    pub max_changes_per_day: u8,
    /// A candidate that rolled back is excluded this long, s.
    pub cooldown_s: u64,
    /// "Idle" = at most this many active clients.
    pub idle_max_clients: u16,
    /// Clients that must re-associate after a move, percent of those before.
    pub min_recover_pct: u8,
    /// Recovery budget after the AP serves again, s.
    pub recover_budget_s: u64,
    /// A DFS candidate's lower bound is divided by (100 + this) / 100 before ranking and the improvement test: a DFS
    /// move costs a ~60 s CAC with the AP silent, then a full re-association (metal M8, 2026-11-29: recover 100 s).
    pub dfs_extra_pct: u32,
}

const H: u64 = 3600;
const DAY: u64 = 86_400;

impl Profile {
    pub const RESIDENTIAL: Profile = Profile {
        min_improvement_pct: 25, persistence: 3, persist_span_s: 1800, min_dwell_s: DAY, max_changes_per_day: 1,
        cooldown_s: 3 * DAY, idle_max_clients: 1, min_recover_pct: 80, recover_budget_s: 120, dfs_extra_pct: 50,
    };
    pub const ENTERPRISE: Profile = Profile {
        min_improvement_pct: 35, persistence: 3, persist_span_s: 1800, min_dwell_s: 3 * DAY, max_changes_per_day: 1,
        cooldown_s: 3 * DAY, idle_max_clients: 0, min_recover_pct: 80, recover_budget_s: 120, dfs_extra_pct: 50,
    };
    pub const MOBILE: Profile = Profile {
        min_improvement_pct: 20, persistence: 3, persist_span_s: 900, min_dwell_s: H, max_changes_per_day: 2,
        cooldown_s: DAY, idle_max_clients: 1, min_recover_pct: 80, recover_budget_s: 120, dfs_extra_pct: 50,
    };
    pub const POP: Profile = Profile {
        min_improvement_pct: 40, persistence: 3, persist_span_s: 1800, min_dwell_s: 7 * DAY, max_changes_per_day: 1,
        cooldown_s: 7 * DAY, idle_max_clients: 0, min_recover_pct: 90, recover_budget_s: 120, dfs_extra_pct: 100,
    };
}

/// DFS non-occupancy period after radar (ETSI EN 301 893 / FCC: 30 min).
pub const DFS_NOP_S: u64 = 1800;
/// History halves every 30 days.
pub const HISTORY_HALF_LIFE_S: u64 = 30 * DAY;

const HIST_N: usize = 16;
const COOL_N: usize = 8;
const CHG_N: usize = 8;

#[derive(Clone, Copy, Debug, Default)]
struct Hist {
    cs: u16,
    held: u16,
    failed: u16,
}

/// Why ARI went for a trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    /// Continuous observation: updates persistence, never acts.
    Observe,
    /// The current channel degraded; idle; CSA only.
    Opportunistic,
    /// The scheduled window (deeper assessment; waives persistence).
    Scheduled,
    /// The confirmed country changed (the AP is already down).
    Regulatory,
    /// "Calibrate now" from the owner (waives persistence and dwell; not the rate limit or cooldowns).
    Operator,
}

/// How a change is executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// Channel Switch Announcement — only when a metal check verified the firmware (A4) and the target needs no CAC.
    Csa,
    /// Controlled AP restart (clients re-associate).
    Restart,
}

/// Why nothing changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepWhy {
    Observing,
    NoCandidate,
    BelowMinImprovement,
    NotDegraded,
    NotPersistent,
    MinDwell,
    ClientsActive,
    RateLimited,
    NeedsCsa,
    /// The owner chose this channel.
    OwnerChannel,
}

/// The decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Keep(KeepWhy),
    /// `forced` = the current configuration is no longer permitted (regulatory): improvement / dwell / persistence /
    /// rate / clients do not apply.
    Change { to: u16, method: Method, forced: bool },
    /// The current configuration is not permitted and nothing is: the AP must not transmit.
    Halt(Reject),
}

/// The evaluation, with the numbers behind it (the evidence record, D9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub decision: Decision,
    pub cur_lo: u64,
    pub cur_hi: u64,
    pub best_cs: u16,
    pub best_lo: u64,
    pub best_hi: u64,
}

/// One evaluation's inputs.
#[derive(Clone, Copy, Debug)]
pub struct Eval<'a> {
    pub now_s: u64,
    pub trigger: Trigger,
    pub current: Cand,
    pub cands: &'a [Cand],
    pub k: Constraints<'a>,
    pub active_clients: u16,
    /// The current channel is degraded (busy or retry rate over the profile threshold, sustained).
    pub degraded: bool,
    /// What a metal check verified about CSA on this firmware and client population (A4).
    pub csa: CsaScope,
}

/// How far a channel switch announcement keeps the associated clients, as a metal check proved (A4). Built from
/// evidence, never from the `cap` string; unknown = [`CsaScope::None`].
///
/// CM5 / CYW43455 7.45.265 with a Pi 4 (brcmfmac + wpa_supplicant) station, 2026-11-29: [`CsaScope::SameBlock`]. The
/// firmware completes every CSA in 506 ms (5 beacons, readback exact). The client stayed associated for a primary
/// change inside the same block (36/80 -> 40/80, longest gap 0.71 s); it dropped and re-associated in about 11 s for
/// a width or centre change (-> 44/20, -> 36/80), slower than a controlled restart (5.5 s).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsaScope {
    /// Not verified: every move is a controlled restart.
    None,
    /// Clients survive only a [`csa_safe`] move: a primary change inside the current 40/80 MHz block.
    SameBlock,
    /// Clients survive a CSA to another block or width (verified with the clients this AP serves). Never into DFS.
    CrossBlock,
}

/// The method for a move from `from` to `to` under the verified CSA scope: a CSA only where clients provably follow
/// it, never into a DFS channel (it needs a CAC); everything else is a controlled restart.
pub fn move_method(scope: CsaScope, from: u16, to: u16) -> Method {
    let csa = match scope {
        CsaScope::None => false,
        CsaScope::SameBlock => csa_safe(from, to),
        CsaScope::CrossBlock => from != to && !chanspec_is_dfs(to),
    };
    if csa { Method::Csa } else { Method::Restart }
}

/// Confidence half-width, percent: measured inputs with enough samples are trusted most.
pub fn margin_pct(q: Quality, samples: u16) -> u64 {
    match (q, samples >= 3) {
        (Quality::Measured, true) => 10,
        (Quality::Measured, false) | (Quality::Modelled, true) => 25,
        (Quality::Modelled, false) => 35,
    }
}

/// G62 tie-break order between candidates of equal rank: (weak neighbours, weather, DFS), smaller first.
fn tie_key(c: &Cand) -> (u8, bool, bool) {
    (c.weak, chanspec_is_weather(c.cs), chanspec_is_dfs(c.cs))
}

/// The number of the channel the beacons are on: the 20 MHz primary of any width.
pub fn chanspec_channel(cs: u16) -> u8 {
    let mut c = cs;
    while let Some(n) = chanspec_narrower(c) {
        c = n;
    }
    c as u8
}

/// G61: the next narrower chanspec on the same 20 MHz primary (5 GHz only): 80 -> the 40 MHz half holding the
/// primary, 40 -> the primary at 20. `None` at 20 MHz, on 2.4 GHz, or for an encoding this does not know.
pub fn chanspec_narrower(cs: u16) -> Option<u16> {
    if cs & 0xc000 != 0xc000 {
        return None;
    }
    let c = cs & 0xff;
    let sb = (cs >> 8) & 0x7;
    match cs & 0x3800 {
        0x2000 if sb <= 3 && c >= 6 => {
            let primary = c - 6 + 4 * sb;
            let c40 = if sb <= 1 { c - 4 } else { c + 4 };
            let sb40 = if primary < c40 { 0 } else { 1 };
            Some(0xc000 | 0x1800 | (sb40 << 8) | c40)
        }
        0x1800 if sb <= 1 && c >= 2 => Some(0xc000 | 0x1000 | (c - 2 + 4 * sb)),
        _ => None,
    }
}

/// ARI state: what is held, since when, the persistence streak, history, cooldowns and recent changes.
#[derive(Clone, Copy, Debug)]
pub struct Ari {
    pub profile: Profile,
    pub current: u16,
    pub held_since_s: u64,
    streak_cs: u16,
    streak_n: u8,
    streak_first_s: u64,
    hist: [Hist; HIST_N],
    hist_decayed_s: u64,
    cool: [(u16, u64); COOL_N],
    /// Client-visible changes, stored as the second each one stops counting (its time + 24 h; 0 = empty slot): an
    /// expiry is representable for a change made before this boot (G59 restore), a past time on a boot clock is not.
    changes: [u64; CHG_N],
    /// The current configuration is the boot ACS choice, not an ARI change: no dwell period applies to it.
    boot_choice: bool,
    /// G59 fail-safe until the state is restored from DATED history: no client-visible change before this second
    /// (0 = none). Set at boot by [`hold`](Self::hold), cleared by [`release_hold`](Self::release_hold).
    hold_until_s: u64,
    /// G59 fail-safe: no DFS candidate before this second (an unknown radar may still be inside its non-occupancy).
    dfs_hold_until_s: u64,
}

impl Ari {
    pub fn new(profile: Profile, current: u16, now_s: u64) -> Ari {
        Ari {
            profile,
            current,
            held_since_s: now_s,
            streak_cs: 0,
            streak_n: 0,
            streak_first_s: 0,
            hist: [Hist::default(); HIST_N],
            hist_decayed_s: now_s,
            cool: [(0, 0); COOL_N],
            changes: [0; CHG_N],
            boot_choice: false,
            hold_until_s: 0,
            dfs_hold_until_s: 0,
        }
    }

    /// ARI taking over the AP's boot ACS choice: the dwell protects against ARI's own churn, so it starts only with
    /// ARI's first change (a monotonic boot clock would otherwise hold the first window for `min_dwell_s` of uptime).
    pub fn from_boot(profile: Profile, current: u16, now_s: u64) -> Ari {
        let mut a = Ari::new(profile, current, now_s);
        a.boot_choice = true;
        a
    }

    /// Stability prior, percent: (held + 1) / (held + failed + 1). Unknown = 100.
    pub fn stability_pct(&self, cs: u16) -> u64 {
        match self.hist.iter().find(|h| h.cs == cs && cs != 0) {
            Some(h) => (h.held as u64 + 1) * 100 / (h.held as u64 + h.failed as u64 + 1),
            None => 100,
        }
    }

    fn hist_mut(&mut self, cs: u16) -> &mut Hist {
        let i = match self.hist.iter().position(|h| h.cs == cs) {
            Some(i) => i,
            None => {
                // Free slot, else evict the entry with the least evidence.
                let i = self.hist.iter().position(|h| h.cs == 0).unwrap_or_else(|| {
                    let mut m = 0;
                    for (j, h) in self.hist.iter().enumerate() {
                        if h.held + h.failed < self.hist[m].held + self.hist[m].failed {
                            m = j;
                        }
                    }
                    m
                });
                self.hist[i] = Hist { cs, held: 0, failed: 0 };
                i
            }
        };
        &mut self.hist[i]
    }

    fn decay(&mut self, now_s: u64) {
        while now_s.saturating_sub(self.hist_decayed_s) >= HISTORY_HALF_LIFE_S {
            for h in self.hist.iter_mut() {
                h.held /= 2;
                h.failed /= 2;
            }
            self.hist_decayed_s += HISTORY_HALF_LIFE_S;
        }
    }

    /// `cs` is cooling down (rolled back, or radar non-occupancy).
    pub fn cooling(&self, cs: u16, now_s: u64) -> bool {
        self.cool.iter().any(|&(c, until)| c == cs && cs != 0 && now_s < until)
    }

    fn cool_for(&mut self, cs: u16, until: u64) {
        let i = self.cool.iter().position(|&(c, _)| c == cs).unwrap_or_else(|| {
            let mut m = 0;
            for (j, &(_, u)) in self.cool.iter().enumerate() {
                if u < self.cool[m].1 {
                    m = j;
                }
            }
            m
        });
        let until = until.max(if self.cool[i].0 == cs { self.cool[i].1 } else { 0 });
        self.cool[i] = (cs, until);
    }

    fn note_change(&mut self, now_s: u64) {
        self.change_until(now_s + DAY);
    }

    /// Book a change that stops counting at `until` (into the slot that expires first: the oldest change).
    fn change_until(&mut self, until: u64) {
        let mut m = 0;
        for (j, &t) in self.changes.iter().enumerate() {
            if t < self.changes[m] {
                m = j;
            }
        }
        self.changes[m] = until;
    }

    /// Client-visible changes in the last 24 h.
    pub fn changes_last_day(&self, now_s: u64) -> u8 {
        self.changes.iter().filter(|&&until| until > now_s).count() as u8
    }

    /// The (lower, upper) confidence bounds ARI scores `c` with (D5): what the decision and the evidence report.
    pub fn bounds(&self, c: &Cand) -> (u64, u64) {
        self.score(c)
    }

    fn score(&self, c: &Cand) -> (u64, u64) {
        let s = c.phy_mbps as u64 * c.free_pct.min(100) as u64 * self.stability_pct(c.cs) / 100;
        let m = margin_pct(c.quality, c.samples);
        (s * (100 - m) / 100, s * (100 + m) / 100)
    }

    /// The best permitted candidate by its LOWER bound (pessimistic), excluding the current block and cooling candidates;
    /// a DFS candidate ranks on its lower bound discounted by the profile's DFS margin, and only when `allow_dfs`.
    /// (candidate, lo, hi, rank)
    fn pick_best(&self, e: &Eval, allow_dfs: bool) -> Option<(Cand, u64, u64, u64)> {
        let mut best: Option<(Cand, u64, u64, u64)> = None;
        for c in e.cands {
            let dfs = chanspec_is_dfs(c.cs);
            if (dfs && !allow_dfs) || readback_matches(e.current.cs, c.cs) || guard(c.cs, &e.k).is_err() || self.cooling(c.cs, e.now_s) {
                continue;
            }
            let (lo, hi) = self.score(c);
            let rank = if dfs { lo * 100 / (100 + self.profile.dfs_extra_pct as u64) } else { lo };
            // G62: equal ranks (congestion only modelled: every quiet candidate scores the same) go to fewer weak
            // neighbours, then a non-weather channel, then a non-DFS one; the list order decides only after that
            let better = |b: &Cand, br: u64| rank > br || (rank == br && tie_key(c) < tie_key(b));
            if best.is_none_or(|(b, _, _, br)| better(&b, br)) {
                best = Some((*c, lo, hi, rank));
            }
        }
        best
    }

    /// One evaluation (D5 + D6 + D7). Never touches the radio.
    pub fn evaluate(&mut self, e: &Eval) -> Verdict {
        self.decay(e.now_s);
        let p = self.profile;
        let (cur_lo, cur_hi) = self.score(&e.current);
        // Best permitted candidate by LOWER bound (pessimistic), excluding the current block and cooling candidates.
        // A DFS target silences the AP for its CAC (~60 s, metal M8 2026-11-29): only in a quiet window — the scheduled
        // trigger with no active client. Opportunistic / operator moves stay off DFS; a forced (regulatory) move may use
        // DFS only when nothing else is legal.
        // G59: while the fail-safe holds, no DFS at all (a radar before the reboot may still be in its non-occupancy).
        let dfs_ok = e.now_s >= self.dfs_hold_until_s;
        let quiet = e.trigger == Trigger::Scheduled && e.active_clients == 0 && dfs_ok;
        let mut best = self.pick_best(e, quiet);
        if best.is_none() && guard(e.current.cs, &e.k).is_err() {
            best = self.pick_best(e, dfs_ok);
        }
        let (best_cs, best_lo, best_hi) = best.map_or((0, 0, 0), |(c, lo, hi, _)| (c.cs, lo, hi));
        let v = |decision| Verdict { decision, cur_lo, cur_hi, best_cs, best_lo, best_hi };

        // Forced: the current configuration is no longer permitted.
        if let Err(why) = guard(e.current.cs, &e.k) {
            return match best {
                Some((c, _, _, _)) => v(Decision::Change { to: c.cs, method: Method::Restart, forced: true }),
                None => v(Decision::Halt(why)),
            };
        }
        // The owner chose this channel. The record still names the best one, so the page can show it.
        if e.k.fixed {
            self.streak_n = 0;
            return v(Decision::Keep(KeepWhy::OwnerChannel));
        }
        // A window with an active client does nothing — and says so, whatever the candidates looked like (with DFS
        // excluded for an active client, the record would otherwise read "below_min_improvement").
        if e.trigger == Trigger::Scheduled && e.active_clients > p.idle_max_clients {
            self.streak_n = 0;
            return v(Decision::Keep(KeepWhy::ClientsActive));
        }
        let Some((c, _, _, lo)) = best else {
            self.streak_n = 0;
            return v(Decision::Keep(KeepWhy::NoCandidate));
        };
        if lo * 100 < cur_hi * (100 + p.min_improvement_pct as u64) {
            self.streak_n = 0;
            return v(Decision::Keep(KeepWhy::BelowMinImprovement));
        }
        if self.streak_n > 0 && self.streak_cs == c.cs {
            self.streak_n = self.streak_n.saturating_add(1);
        } else {
            self.streak_cs = c.cs;
            self.streak_n = 1;
            self.streak_first_s = e.now_s;
        }
        let keep = |w| v(Decision::Keep(w));
        match e.trigger {
            Trigger::Observe => return keep(KeepWhy::Observing),
            Trigger::Opportunistic => {
                if !e.degraded {
                    return keep(KeepWhy::NotDegraded);
                }
                if self.streak_n < p.persistence || e.now_s - self.streak_first_s < p.persist_span_s {
                    return keep(KeepWhy::NotPersistent);
                }
            }
            Trigger::Scheduled | Trigger::Regulatory | Trigger::Operator => {}
        }
        if e.trigger != Trigger::Operator && e.active_clients > p.idle_max_clients {
            return keep(KeepWhy::ClientsActive);
        }
        let dwell_waived = e.trigger == Trigger::Operator || (e.trigger == Trigger::Opportunistic && e.degraded);
        if !dwell_waived && !self.boot_choice && e.now_s.saturating_sub(self.held_since_s) < p.min_dwell_s {
            return keep(KeepWhy::MinDwell);
        }
        // G59: the fail-safe counts as a spent day (a forced regulatory move, above, is still allowed)
        if self.changes_last_day(e.now_s) >= p.max_changes_per_day || e.now_s < self.hold_until_s {
            return keep(KeepWhy::RateLimited);
        }
        // CSA only where clients provably follow it (A4, CsaScope); otherwise a controlled restart.
        let method = move_method(e.csa, e.current.cs, c.cs);
        if e.trigger == Trigger::Opportunistic && method != Method::Csa {
            return keep(KeepWhy::NeedsCsa);
        }
        v(Decision::Change { to: c.cs, method, forced: false })
    }

    /// The change to `cs` verified and committed.
    pub fn committed(&mut self, cs: u16, now_s: u64) {
        self.note_change(now_s);
        self.current = cs;
        self.held_since_s = now_s;
        self.boot_choice = false;
        self.streak_n = 0;
        let h = self.hist_mut(cs);
        h.held = h.held.saturating_add(1);
    }

    /// The change to `cs` failed and was rolled back (still a client-visible event).
    pub fn rolled_back(&mut self, cs: u16, now_s: u64) {
        self.note_change(now_s);
        self.streak_n = 0;
        let h = self.hist_mut(cs);
        h.failed = h.failed.saturating_add(1);
        self.cool_for(cs, now_s + self.profile.cooldown_s);
    }

    /// G61: the width step-down for a move to `target`: the narrower chanspecs on the same primary, widest first, that
    /// the constraints permit and that are not cooling (0 = no step). A DFS step is left out (it would need a CAC the
    /// step's settle time does not allow); `[0, 0]` for a 20 MHz target.
    pub fn ladder(&self, target: u16, k: &Constraints, now_s: u64) -> [u16; 2] {
        let mut out = [0u16; 2];
        let (mut n, mut cs) = (0, target);
        while let Some(next) = chanspec_narrower(cs) {
            if n < out.len() && !chanspec_is_dfs(next) && guard(next, k).is_ok() && !self.cooling(next, now_s) {
                out[n] = next;
                n += 1;
            }
            cs = next;
        }
        out
    }

    /// G61: the radio refused `cs` (its readback failed) and the move stepped down to a narrower width. The width is
    /// cooled and its history penalised like a rollback, but no client-visible change is booked: the move goes on.
    pub fn refused(&mut self, cs: u16, now_s: u64) {
        let h = self.hist_mut(cs);
        h.failed = h.failed.saturating_add(1);
        self.cool_for(cs, now_s + self.profile.cooldown_s);
    }

    /// Radar on `dfs_cs`; the AP fell back to `to` (hal::DfsWatch). `dfs_cs` is barred for the non-occupancy period.
    pub fn radar(&mut self, dfs_cs: u16, to: u16, now_s: u64) {
        let h = self.hist_mut(dfs_cs);
        h.failed = h.failed.saturating_add(1);
        self.cool_for(dfs_cs, now_s + DFS_NOP_S);
        self.current = to;
        self.held_since_s = now_s;
        self.boot_choice = false;
        self.streak_n = 0;
    }

    // --- G59: the anti-oscillation state across a reboot -------------------------------------------------------------

    /// The fail-safe from `now_s` until the state is restored from DATED history (no synced clock, or no AriLog):
    /// no client-visible change for 24 h and no DFS candidate for the non-occupancy period. A forced regulatory move
    /// still happens (the current configuration is no longer legal).
    pub fn hold(&mut self, now_s: u64) {
        self.hold_until_s = now_s + DAY;
        self.dfs_hold_until_s = now_s + DFS_NOP_S;
    }

    /// The dated history replaced the fail-safe.
    pub fn release_hold(&mut self) {
        self.hold_until_s = 0;
        self.dfs_hold_until_s = 0;
    }

    /// The fail-safe in force at `now_s`: (no change, no DFS).
    pub fn held(&self, now_s: u64) -> (bool, bool) {
        (now_s < self.hold_until_s, now_s < self.dfs_hold_until_s)
    }

    /// Replay one DATED record, `age_s` old, into the live state, booked exactly as the live path booked it:
    /// committed -> a change; rolled back / escalated -> a change + its target cooling for `cooldown_s`; radar -> the
    /// DFS channel barred for the non-occupancy period (no change); yielded / keep / halt -> nothing. A radar record of
    /// its own (trigger `Regulatory`, the AP forced OFF `from`) bars `from`; a move whose target got radar bars `to`.
    pub fn restore_event(&mut self, r: &CalRecord, age_s: u64, now_s: u64) {
        let Decision::Change { to, .. } = r.verdict.decision else {
            return;
        };
        match r.outcome {
            Outcome::Committed { .. } => self.restore_change(age_s, now_s),
            Outcome::RolledBack(Fail::Radar) => {
                let hit = if r.trigger == Trigger::Regulatory { r.from } else { to };
                if crate::chanspec_is_dfs(hit) && age_s < DFS_NOP_S {
                    self.cool_for(hit, now_s + (DFS_NOP_S - age_s));
                }
            }
            Outcome::RolledBack(_) | Outcome::Escalated(_) => {
                self.restore_change(age_s, now_s);
                if age_s < self.profile.cooldown_s {
                    self.cool_for(to, now_s + (self.profile.cooldown_s - age_s));
                }
            }
            // G61: the width was refused and the move went on narrower (its own record follows): cool, no change
            Outcome::SteppedDown(_) => {
                if age_s < self.profile.cooldown_s {
                    self.cool_for(to, now_s + (self.profile.cooldown_s - age_s));
                }
            }
            Outcome::None | Outcome::Yielded(_) => {}
        }
    }

    fn restore_change(&mut self, age_s: u64, now_s: u64) {
        if age_s < DAY {
            self.change_until(now_s + (DAY - age_s));
        }
    }
}

/// Where a channel readback came from (G63). Only `Operating` (our BSS's own chanspec, `WLC_GET_BSS_INFO`) proves the
/// channel in use; `Configured` (the `chanspec` iovar) is what was last SET — on metal (ARI M9, 2026-12-02) it read
/// the target while the BSS beaconed elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadSrc {
    Operating,
    Configured,
}

/// G63 (review item 1): what a verify may use — the OPERATING chanspec only. A configured fallback is NO proof (it is
/// the value just set: the target while settling, the last-known-good while rolling back), so it becomes None and the
/// verify treats it as a missing readback: Settle / Recover -> Rollback(Readback), RollingBack -> wait, then Escalate.
pub fn verify_readback(r: Option<(u16, ReadSrc)>) -> Option<u16> {
    match r {
        Some((cs, ReadSrc::Operating)) => Some(cs),
        _ => None,
    }
}

/// Fixed part of brcmf_bss_info_le up to and including ie_length (@120): a reply must cover it.
pub const BSS_INFO_FIXED: usize = 124;
/// brcmf_bss_info_le.version (BRCMF_BSS_INFO_VERSION = 109): any other layout is refused.
pub const BSS_INFO_VERSION: u32 = 109;

/// G63: our BSS's operating chanspec from a `WLC_GET_BSS_INFO` reply buffer (u32 buffer length, then
/// brcmf_bss_info_le; chanspec @72, the offset the escan parse reads on metal). The control path copies only what the
/// firmware sent into a ZEROED buffer, so a short or absent reply leaves zeros: refused unless the buffer covers the
/// fixed struct, the struct's own length covers it too and fits the buffer, and the chanspec has a bandwidth field.
pub fn bss_info_chanspec(reply: &[u8]) -> Option<u16> {
    let bi = reply.get(4..)?;
    if bi.len() < BSS_INFO_FIXED {
        return None;
    }
    if u32::from_le_bytes([bi[0], bi[1], bi[2], bi[3]]) != BSS_INFO_VERSION {
        return None;
    }
    let len = u32::from_le_bytes([bi[4], bi[5], bi[6], bi[7]]) as usize;
    let cs = u16::from_le_bytes([bi[72], bi[73]]);
    if len < BSS_INFO_FIXED || len > bi.len() || cs & 0x3800 == 0 {
        return None;
    }
    Some(cs)
}

/// A record time at or above this is wall-clock UTC (2020-01-01); below it, boot-relative seconds (written before
/// SNTP synced) — an age cannot be computed, so a G59 restore skips it.
pub const WALL_CLOCK_MIN_S: u64 = 1_577_836_800;

// ---------------------------------------------------------------------------------------------------------------
// execution: apply → settle → verify → recover → commit | rollback (D8)
// ---------------------------------------------------------------------------------------------------------------

/// Why a change failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    ChanspecStorm,
    Readback,
    NotServing,
    ClientsNotRecovered,
    /// The Wi-Fi self-heal ladder acted during the move (classifier not Healthy, or the firmware halt counter moved).
    SelfHeal,
    /// Radar (or a failed CAC) on the DFS target: the DFS watch already moved the AP to its non-DFS fallback.
    Radar,
    /// Something else moved the AP mid-move (a bench wifi-diag move, a heal restart): no rollback on top of it.
    External,
}

/// What the radio port does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecAct {
    Wait,
    /// Keep the target; call [`Ari::committed`].
    Commit,
    /// Re-apply the last-known-good now; keep stepping.
    Rollback(Fail),
    /// Last-known-good is serving again; call [`Ari::rolled_back`].
    RolledBack(Fail),
    /// The rollback itself failed: hand over to the Wi-Fi self-heal ladder (bounce → reload → reboot-once → degrade).
    Escalate(Fail),
    /// Self-heal acted mid-move: stop, record the failure, NO rollback on top of a heal (the ladder owns the radio).
    Yield(Fail),
    /// G61: the target's readback failed and a narrower width is left: apply this chanspec now (a restart) and keep
    /// stepping; call [`Ari::refused`] for the width that failed.
    StepDown(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Settle,
    Recover,
    RollingBack(Fail),
    Done,
}

/// One change in flight.
#[derive(Clone, Copy, Debug)]
pub struct Exec {
    pub lkg: u16,
    pub target: u16,
    pub method: Method,
    phase: Phase,
    start_s: u64,
    settle_s: u64,
    stations_before: u16,
    min_recover_pct: u8,
    recover_budget_s: u64,
    /// G61: narrower widths still to try on a readback failure, widest first (0 = none).
    steps: [u16; 2],
}

/// Settle time after an apply before the readback counts, s.
pub const SETTLE_S: u64 = 10;

impl Exec {
    /// `cac_s` = the CAC the target needs (0 for non-DFS; DfsWatch::CAC_MAX_S for DFS).
    pub fn new(lkg: u16, target: u16, method: Method, now_s: u64, stations_before: u16, cac_s: u64, p: &Profile) -> Exec {
        Exec {
            lkg,
            target,
            method,
            phase: Phase::Settle,
            start_s: now_s,
            settle_s: SETTLE_S + cac_s,
            stations_before,
            min_recover_pct: p.min_recover_pct,
            recover_budget_s: p.recover_budget_s,
            steps: [0; 2],
        }
    }

    /// G61: arm the width step-down with [`Ari::ladder`]'s result.
    pub fn with_ladder(mut self, steps: [u16; 2]) -> Exec {
        self.steps = steps;
        self
    }

    /// A readback failure: the next width of the ladder if one is left, else the rollback to last-known-good.
    fn readback_failed(&mut self, now_s: u64) -> ExecAct {
        if let Some(i) = self.steps.iter().position(|&c| c != 0) {
            let next = self.steps[i];
            self.steps[i] = 0;
            self.target = next;
            self.method = Method::Restart;
            self.phase = Phase::Settle;
            self.start_s = now_s;
            self.settle_s = SETTLE_S;
            return ExecAct::StepDown(next);
        }
        self.rollback(Fail::Readback, now_s)
    }

    fn rollback(&mut self, f: Fail, now_s: u64) -> ExecAct {
        self.phase = Phase::RollingBack(f);
        self.start_s = now_s;
        self.settle_s = SETTLE_S;
        ExecAct::Rollback(f)
    }

    /// Feed once per second with the radio's readback (`current_chanspec()`), serve-ready (`ap.serve_ready() &&
    /// !wifi_off`), the chanspec-fail storm flag, the station count (`stas.len()`) and `heal` = the Wi-Fi self-heal
    /// acted since the move began (wifiheal class not Healthy, or the firmware halt counter advanced).
    pub fn step(&mut self, now_s: u64, readback: Option<u16>, serving: bool, storm: bool, stations: u16, heal: bool) -> ExecAct {
        let t = now_s.saturating_sub(self.start_s);
        if heal && self.phase != Phase::Done {
            self.phase = Phase::Done;
            return ExecAct::Yield(Fail::SelfHeal);
        }
        match self.phase {
            Phase::Done => ExecAct::Wait,
            Phase::Settle => {
                if storm {
                    return self.rollback(Fail::ChanspecStorm, now_s);
                }
                if t < self.settle_s {
                    return ExecAct::Wait;
                }
                // G63 re-review: a missing readback (one failed bss_info read) is not a mismatch: wait within the budget;
                // roll back at once only on an operating MISMATCH, or when the readback stays missing past the budget
                match readback {
                    Some(rb) if !readback_matches(self.target, rb) => return self.readback_failed(now_s),
                    // the AP down is a fact without any readback: NotServing at the old timing (review)
                    None if !serving => return self.rollback(Fail::NotServing, now_s),
                    None if t < self.settle_s + self.recover_budget_s => return ExecAct::Wait,
                    None => return self.readback_failed(now_s),
                    Some(_) => {}
                }
                if !serving {
                    return self.rollback(Fail::NotServing, now_s);
                }
                self.phase = Phase::Recover;
                self.start_s = now_s;
                self.step(now_s, readback, serving, storm, stations, false)
            }
            Phase::Recover => {
                if storm {
                    return self.rollback(Fail::ChanspecStorm, now_s);
                }
                match readback {
                    Some(rb) if !readback_matches(self.target, rb) => return self.readback_failed(now_s),
                    None if t < self.recover_budget_s => return ExecAct::Wait, // G63 re-review: missing, not wrong
                    None => return self.readback_failed(now_s),
                    Some(_) => {}
                }
                let need = (self.stations_before as u64 * self.min_recover_pct as u64).div_ceil(100);
                if stations as u64 >= need {
                    self.phase = Phase::Done;
                    return ExecAct::Commit;
                }
                if t >= self.recover_budget_s {
                    return self.rollback(Fail::ClientsNotRecovered, now_s);
                }
                ExecAct::Wait
            }
            Phase::RollingBack(f) => {
                if readback.is_some_and(|rb| readback_matches(self.lkg, rb)) && serving && !storm {
                    self.phase = Phase::Done;
                    return ExecAct::RolledBack(f);
                }
                if t < self.settle_s {
                    return ExecAct::Wait;
                }
                self.phase = Phase::Done;
                ExecAct::Escalate(f)
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// candidates, modelled airtime and the off-channel scan plan (Phase 1 verdicts A2 / A3 / A5 / A7)
// ---------------------------------------------------------------------------------------------------------------

/// `bw_cap` bits (wlioctl `WLC_BW_CAP_*`): 20 / 40 / 80 MHz. Metal: 5 GHz = 0x7, 2.4 GHz = 0x1 (check E).
pub const BW_CAP_20: u8 = 0x1;
pub const BW_CAP_40: u8 = 0x2;
pub const BW_CAP_80: u8 = 0x4;

fn bw_bit(cs: u16) -> u8 {
    match chanspec_mhz(cs) {
        20 => BW_CAP_20,
        40 => BW_CAP_40,
        80 => BW_CAP_80,
        _ => 0,
    }
}

/// The candidate set, from the firmware's `chanspecs` list for the confirmed country, filtered by the per-band
/// `bw_cap` the radio reported (never by a capability string). One entry per 40/80 MHz block (the first primary the
/// list names; [`readback_matches`] treats the block as one channel). Returns how many were written to `out`.
///
/// WIDEST FIRST (metal 2026-11-29, heqk session): the firmware lists 2.4 GHz, then 5 GHz 20, 40, 80 MHz — walking it
/// in that order filled a 32-entry buffer with 20 MHz entries, so no 40/80 MHz block was ever a candidate. 80 MHz
/// blocks come first, then 40, then 20, so a short `out` drops narrow channels, never the wide ones.
pub fn enumerate_candidates(allowed: &[u16], bw_cap_5g: u8, bw_cap_2g: u8, out: &mut [u16]) -> usize {
    let mut n = 0;
    for want in [80u16, 40, 20] {
        for &cs in allowed {
            if n == out.len() {
                return n;
            }
            let w = chanspec_mhz(cs);
            if w != want {
                continue;
            }
            let cap = if cs & 0xc000 == 0xc000 { bw_cap_5g } else { bw_cap_2g };
            if cap & bw_bit(cs) == 0 {
                continue;
            }
            let dup = out[..n].iter().any(|&o| o == cs || ((w == 40 || w == 80) && o & 0xf8ff == cs & 0xf8ff));
            if !dup {
                out[n] = cs;
                n += 1;
            }
        }
    }
    n
}

/// The Romanian (`RO` rev 0) `chanspecs` list exactly as the CM5's CYW43455 7.45.265 returned it in the Phase 1 audit
/// (check E, 66 entries, firmware order): 2.4 GHz 1–13, 5 GHz 20 MHz 36–64 / 100–140, 40 MHz pairs, 80 MHz blocks.
pub fn ro_chanspecs_7_45_265(out: &mut [u16; 66]) {
    let mut n = 0;
    let mut push = |cs: u16| {
        out[n] = cs;
        n += 1;
    };
    for ch in 1..=13u16 {
        push(ch | 0x1000);
    }
    for ch in [36u16, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140] {
        push(ch | 0x1000 | 0xc000);
    }
    for centre in [38u16, 46, 54, 62, 102, 110, 118, 126, 134] {
        push(centre | 0x1800 | 0xc000);
        push(centre | 0x0100 | 0x1800 | 0xc000);
    }
    for centre in [42u16, 58, 106, 122] {
        for sb in 0..4u16 {
            push(centre | (sb << 8) | 0x2000 | 0xc000);
        }
    }
}

/// Peak 1x1 PHY rate for a width on this radio (CYW43455, Wi-Fi 5 1x1, short GI): VHT80 433, VHT40 200, VHT20 87;
/// 2.4 GHz HT20 72 — the figures boot ACS uses.
pub fn phy_mbps(cs: u16) -> u32 {
    match (cs & 0xc000 == 0xc000, chanspec_mhz(cs)) {
        (true, 80) => 433,
        (true, 40) => 200,
        (true, 20) => 87,
        (false, 20) => 72,
        _ => 0,
    }
}

/// Strong (≥ [`super::ACS_STRONG_DBM`]) neighbours overlapping `cs`: 5 GHz by occupied 20 MHz sub-channels, 2.4 GHz
/// by channel distance (±4, ±6 for a 40 MHz neighbour) — the same model as `acs_choose_dfs`.
/// G62: the neighbours overlapping `cs` that are heard (above [`WEAK_FLOOR_DBM`]) but weaker than the strong threshold.
pub fn weak_overlap(cs: u16, neigh: &[(u16, i16)]) -> u32 {
    let five = cs & 0xc000 == 0xc000;
    neigh
        .iter()
        .filter(|&&(ncs, rssi)| {
            (WEAK_FLOOR_DBM..super::ACS_STRONG_DBM).contains(&rssi)
                && if five {
                    ncs & 0xc000 == 0xc000 && {
                        let (a, an) = occ5(cs);
                        let (b, bn) = occ5(ncs);
                        a[..an].iter().any(|x| b[..bn].contains(x))
                    }
                } else {
                    ncs & 0xc000 != 0xc000 && ((ncs & 0xff) as i16 - (cs & 0xff) as i16).abs() <= 4
                }
        })
        .count() as u32
}

/// G62: below this a neighbour is noise for the tie-break.
pub const WEAK_FLOOR_DBM: i16 = -95;

pub fn strong_overlap(cs: u16, neigh: &[(u16, i16)]) -> u32 {
    let five = cs & 0xc000 == 0xc000;
    neigh
        .iter()
        .filter(|&&(ncs, rssi)| {
            rssi >= super::ACS_STRONG_DBM
                && if five {
                    ncs & 0xc000 == 0xc000 && {
                        let (a, an) = occ5(cs);
                        let (b, bn) = occ5(ncs);
                        a[..an].iter().any(|x| b[..bn].contains(x))
                    }
                } else {
                    ncs & 0xc000 != 0xc000 && {
                        let reach = if ncs & 0x3800 == 0x1800 { 6 } else { 4 };
                        ((ncs & 0xff) as i16 - (cs & 0xff) as i16).abs() <= reach
                    }
                }
        })
        .count() as u32
}

/// A candidate from a scan, MODELLED (Phase 1 check B: `chanim_stats` is unsupported on 7.45.265, so measured busy
/// time does not exist): available airtime = 100 / (1 + strong overlapping networks). `scans` = how many scans saw
/// this candidate's channels (feeds the confidence margin).
pub fn modelled_cand(cs: u16, neigh: &[(u16, i16)], scans: u16) -> Cand {
    Cand {
        cs,
        phy_mbps: phy_mbps(cs),
        free_pct: (100 / (1 + strong_overlap(cs, neigh))) as u8,
        quality: Quality::Modelled,
        samples: scans,
        weak: weak_overlap(cs, neigh).min(u8::MAX as u32) as u8,
    }
}

/// Max passive dwells per assessment: each costs ~114 ms off-channel at a 110 ms dwell, the client saw ≤ 0.6 s
/// (Phase 1 check G). Eight = under a second off-channel per window.
pub const SCAN_BUDGET: usize = 8;

/// The off-channel passive-scan plan for the ranked candidates: the 20 MHz chanspecs each candidate occupies, ONLY if
/// that 20 MHz chanspec is itself in the firmware's list (check G: a chanspec outside the list was accepted but never
/// completed and held the AP loop 4 s), never the current channel's sub-channels, de-duplicated, at most
/// `min(out.len(), SCAN_BUDGET)`. The caller reads the results asynchronously — never blocking the AP loop.
pub fn scan_plan(allowed: &[u16], current: u16, ranked: &[u16], out: &mut [u16]) -> usize {
    let cap = out.len().min(SCAN_BUDGET);
    let mut n = 0;
    let five_sub = |cs: u16| -> ([u8; 4], usize) {
        if cs & 0xc000 == 0xc000 { occ5(cs) } else { ([(cs & 0xff) as u8, 0, 0, 0], 1) }
    };
    let (cur, cn) = five_sub(current);
    let cur_band = current & 0xc000;
    for &cs in ranked {
        let (subs, sn) = five_sub(cs);
        for &ch in &subs[..sn] {
            if n == cap {
                return n;
            }
            let c20 = ch as u16 | 0x1000 | (cs & 0xc000);
            let on_current = cs & 0xc000 == cur_band && cur[..cn].contains(&ch);
            if on_current || !allowed.contains(&c20) || out[..n].contains(&c20) {
                continue;
            }
            out[n] = c20;
            n += 1;
        }
    }
    n
}

// ---------------------------------------------------------------------------------------------------------------
// calibration evidence (D9, G56): a bounded log the AP loop fills and Mission Control reads
// ---------------------------------------------------------------------------------------------------------------

/// How an executed change ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Still executing (or a Keep / Halt, which executes nothing).
    None,
    /// Verified and kept; `recover_s` = seconds from apply to client recovery.
    Committed { recover_s: u32 },
    RolledBack(Fail),
    Escalated(Fail),
    Yielded(Fail),
    /// G61: the target's readback failed and the move went on at a narrower width (a follow-on record holds that
    /// step). Code 5 in AriLog: firmware older than G61 skips such a record as unknown.
    SteppedDown(Fail),
}

/// One calibration record. Carries no station address or other client identifier (D9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalRecord {
    pub at_s: u64,
    pub trigger: Trigger,
    pub from: u16,
    pub verdict: Verdict,
    /// Quality of the weakest input behind the decision (modelled while A2 is false on this firmware).
    pub quality: Quality,
    pub candidates: u8,
    pub active_clients: u16,
    pub outcome: Outcome,
}

/// Bytes of one packed [`CalRecord`] (the `AriLog` persistence format; 10 fit in a 480-byte append).
pub const CAL_REC_BYTES: usize = 44;

const KEEP_CODES: [KeepWhy; 10] = [
    KeepWhy::Observing, KeepWhy::NoCandidate, KeepWhy::BelowMinImprovement, KeepWhy::NotDegraded, KeepWhy::NotPersistent,
    KeepWhy::MinDwell, KeepWhy::ClientsActive, KeepWhy::RateLimited, KeepWhy::NeedsCsa,
    KeepWhy::OwnerChannel, // appended: earlier codes keep their numbers in AriLog
];
const REJECT_CODES: [Reject; 7] = [
    Reject::NoRegdomainList, Reject::NotInRegdomain, Reject::WidthNotVerified, Reject::DfsNotAllowed, Reject::RadarNotConfirmed,
    Reject::Weather, Reject::NoOperatingReadback, // appended: earlier codes keep their numbers in AriLog
];
const FAIL_CODES: [Fail; 7] =
    [Fail::ChanspecStorm, Fail::Readback, Fail::NotServing, Fail::ClientsNotRecovered, Fail::SelfHeal, Fail::Radar, Fail::External];
const TRIGGER_CODES: [Trigger; 5] = [Trigger::Observe, Trigger::Opportunistic, Trigger::Scheduled, Trigger::Regulatory, Trigger::Operator];

fn code_of<T: PartialEq + Copy>(table: &[T], v: T) -> u8 {
    table.iter().position(|&x| x == v).unwrap_or(0) as u8
}

impl CalRecord {
    /// Fixed 44-byte little-endian packing for the `AriLog` region (scores saturate at u32; enums as table codes).
    pub fn encode(&self, out: &mut [u8; CAL_REC_BYTES]) {
        let sat = |v: u64| v.min(u32::MAX as u64) as u32;
        let v = &self.verdict;
        let (dtag, reason, to, method, forced) = match v.decision {
            Decision::Keep(k) => (0u8, code_of(&KEEP_CODES, k), 0u16, 0u8, 0u8),
            Decision::Change { to, method, forced } => (1, 0, to, (method == Method::Restart) as u8, forced as u8),
            Decision::Halt(r) => (2, code_of(&REJECT_CODES, r), 0, 0, 0),
        };
        let (otag, oval) = match self.outcome {
            Outcome::None => (0u8, 0u32),
            Outcome::Committed { recover_s } => (1, recover_s),
            Outcome::RolledBack(f) => (2, code_of(&FAIL_CODES, f) as u32),
            Outcome::Escalated(f) => (3, code_of(&FAIL_CODES, f) as u32),
            Outcome::Yielded(f) => (4, code_of(&FAIL_CODES, f) as u32),
            Outcome::SteppedDown(f) => (5, code_of(&FAIL_CODES, f) as u32),
        };
        let mut i = 0;
        let mut put = |b: &[u8]| {
            out[i..i + b.len()].copy_from_slice(b);
            i += b.len();
        };
        put(&self.at_s.to_le_bytes());
        put(&[code_of(&TRIGGER_CODES, self.trigger)]);
        put(&self.from.to_le_bytes());
        put(&[dtag, reason]);
        put(&to.to_le_bytes());
        put(&[method, forced]);
        put(&sat(v.cur_lo).to_le_bytes());
        put(&sat(v.cur_hi).to_le_bytes());
        put(&v.best_cs.to_le_bytes());
        put(&sat(v.best_lo).to_le_bytes());
        put(&sat(v.best_hi).to_le_bytes());
        put(&[(self.quality == Quality::Modelled) as u8, self.candidates]);
        put(&self.active_clients.to_le_bytes());
        put(&[otag]);
        put(&oval.to_le_bytes());
    }

    /// The inverse of [`encode`](Self::encode); `None` for any unknown code (a corrupt or newer record is skipped).
    pub fn decode(b: &[u8; CAL_REC_BYTES]) -> Option<CalRecord> {
        let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as u64;
        let at_s = u64::from_le_bytes(b[0..8].try_into().ok()?);
        let trigger = *TRIGGER_CODES.get(b[8] as usize)?;
        let from = u16_at(9);
        let decision = match b[11] {
            0 => Decision::Keep(*KEEP_CODES.get(b[12] as usize)?),
            1 => Decision::Change {
                to: u16_at(13),
                method: if b[15] == 1 { Method::Restart } else if b[15] == 0 { Method::Csa } else { return None },
                forced: match b[16] { 0 => false, 1 => true, _ => return None },
            },
            2 => Decision::Halt(*REJECT_CODES.get(b[12] as usize)?),
            _ => return None,
        };
        let verdict = Verdict { decision, cur_lo: u32_at(17), cur_hi: u32_at(21), best_cs: u16_at(25), best_lo: u32_at(27), best_hi: u32_at(31) };
        let quality = match b[35] { 0 => Quality::Measured, 1 => Quality::Modelled, _ => return None };
        let fail = |v: u64| FAIL_CODES.get(v as usize).copied();
        let oval = u32_at(40);
        let outcome = match b[39] {
            0 => Outcome::None,
            1 => Outcome::Committed { recover_s: oval as u32 },
            2 => Outcome::RolledBack(fail(oval)?),
            3 => Outcome::Escalated(fail(oval)?),
            4 => Outcome::Yielded(fail(oval)?),
            5 => Outcome::SteppedDown(fail(oval)?),
            _ => return None,
        };
        Some(CalRecord { at_s, trigger, from, verdict, quality, candidates: b[36], active_clients: u16_at(37), outcome })
    }
}

/// Per-month counters (the long tail beyond the record ring).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MonthSummary {
    /// `year * 12 + (month - 1)`; 0 = unused.
    pub month: u32,
    pub observations: u32,
    pub evaluations: u32,
    pub changes: u16,
    pub committed: u16,
    pub rolled_back: u16,
    pub escalated: u16,
    pub yielded: u16,
    pub halts: u16,
}

/// Records kept in full.
pub const CAL_RECORDS: usize = 64;
/// Months of summaries kept.
pub const CAL_MONTHS: usize = 12;

/// Civil date from days since 1970-01-01 (H. Hinnant's algorithm): (year, month 1..=12).
pub fn year_month(days: u64) -> (u32, u32) {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y as u32, m as u32)
}

/// The bounded calibration log: the last [`CAL_RECORDS`] non-observation evaluations in full + [`CAL_MONTHS`] monthly
/// summaries. Continuous observation (1 Hz) is only counted, never recorded, so the ring holds decisions, not noise.
#[derive(Clone, Copy, Debug)]
pub struct CalLog {
    recs: [Option<CalRecord>; CAL_RECORDS],
    next: usize,
    months: [MonthSummary; CAL_MONTHS],
    /// Records ever written (survives the ring's wrap; lets a reader page by sequence).
    pub seq: u64,
}

impl Default for CalLog {
    fn default() -> Self {
        CalLog { recs: [None; CAL_RECORDS], next: 0, months: [MonthSummary::default(); CAL_MONTHS], seq: 0 }
    }
}

impl CalLog {
    pub fn new() -> CalLog {
        CalLog::default()
    }

    fn month_mut(&mut self, at_s: u64) -> &mut MonthSummary {
        let (y, m) = year_month(at_s / DAY);
        let key = y * 12 + (m - 1);
        let i = match self.months.iter().position(|s| s.month == key) {
            Some(i) => i,
            None => {
                let mut o = 0;
                for (j, s) in self.months.iter().enumerate() {
                    if s.month < self.months[o].month {
                        o = j;
                    }
                }
                self.months[o] = MonthSummary { month: key, ..MonthSummary::default() };
                o
            }
        };
        &mut self.months[i]
    }

    /// Record one evaluation.
    pub fn record(&mut self, r: CalRecord) {
        let s = self.month_mut(r.at_s);
        if r.trigger == Trigger::Observe {
            s.observations = s.observations.saturating_add(1);
            return;
        }
        s.evaluations = s.evaluations.saturating_add(1);
        match r.verdict.decision {
            Decision::Change { .. } => s.changes = s.changes.saturating_add(1),
            Decision::Halt(_) => s.halts = s.halts.saturating_add(1),
            Decision::Keep(_) => {}
        }
        self.recs[self.next] = Some(r);
        self.next = (self.next + 1) % CAL_RECORDS;
        self.seq += 1;
    }

    /// Replay a persisted record (the `AriLog` region at boot): recorded as it was, its outcome counted too.
    pub fn restore(&mut self, r: CalRecord) {
        let o = r.outcome;
        self.record(CalRecord { outcome: Outcome::None, ..r });
        if o != Outcome::None {
            self.outcome(r.at_s, o);
        }
    }

    /// Attach the outcome of the most recent Change still without one (the Exec result).
    pub fn outcome(&mut self, at_s: u64, o: Outcome) -> bool {
        self.outcome_rec(at_s, o).is_some()
    }

    /// [`outcome`](Self::outcome), returning the record it updated (what a persistence layer must store — never an
    /// older record that happens to carry an equal outcome).
    pub fn outcome_rec(&mut self, at_s: u64, o: Outcome) -> Option<CalRecord> {
        let mut i = self.next;
        for _ in 0..CAL_RECORDS {
            i = (i + CAL_RECORDS - 1) % CAL_RECORDS;
            if let Some(r) = self.recs[i].as_mut() {
                if matches!(r.verdict.decision, Decision::Change { .. }) && r.outcome == Outcome::None {
                    r.outcome = o;
                    let s = self.month_mut(at_s);
                    match o {
                        Outcome::Committed { .. } => s.committed = s.committed.saturating_add(1),
                        Outcome::RolledBack(_) => s.rolled_back = s.rolled_back.saturating_add(1),
                        Outcome::Escalated(_) => s.escalated = s.escalated.saturating_add(1),
                        Outcome::Yielded(_) => s.yielded = s.yielded.saturating_add(1),
                        Outcome::SteppedDown(_) | Outcome::None => {}
                    }
                    return self.recs[i];
                }
            }
        }
        None
    }

    /// Records, newest first.
    pub fn newest(&self) -> impl Iterator<Item = &CalRecord> {
        (1..=CAL_RECORDS).filter_map(move |k| self.recs[(self.next + CAL_RECORDS - k) % CAL_RECORDS].as_ref())
    }

    /// Monthly summaries in use, newest first.
    pub fn months(&self) -> impl Iterator<Item = &MonthSummary> {
        let mut idx = [0usize; CAL_MONTHS];
        for (i, v) in idx.iter_mut().enumerate() {
            *v = i;
        }
        // newest first (selection by key; CAL_MONTHS is small)
        for a in 0..CAL_MONTHS {
            for b in a + 1..CAL_MONTHS {
                if self.months[idx[b]].month > self.months[idx[a]].month {
                    idx.swap(a, b);
                }
            }
        }
        idx.into_iter().map(move |i| &self.months[i]).filter(|s| s.month != 0)
    }

    /// The `/api/wifi/calibration` body: `{"seq":N,"records":[…newest first, at most `max`…],"months":[…]}`.
    pub fn write_json<W: core::fmt::Write>(&self, w: &mut W, max: usize) -> core::fmt::Result {
        write!(w, "{{\"seq\":{},\"records\":[", self.seq)?;
        for (n, r) in self.newest().take(max).enumerate() {
            if n > 0 {
                w.write_char(',')?;
            }
            write_record(w, r)?;
        }
        w.write_str("],\"months\":[")?;
        for (n, s) in self.months().enumerate() {
            if n > 0 {
                w.write_char(',')?;
            }
            write!(w, "{{\"month\":\"{:04}-{:02}\",\"observations\":{},\"evaluations\":{},\"changes\":{},\"committed\":{},\"rolled_back\":{},\"escalated\":{},\"yielded\":{},\"halts\":{}}}",
                s.month / 12, s.month % 12 + 1, s.observations, s.evaluations, s.changes, s.committed, s.rolled_back, s.escalated, s.yielded, s.halts)?;
        }
        w.write_str("]}")
    }
}

pub fn trigger_name(t: Trigger) -> &'static str {
    match t {
        Trigger::Observe => "observe",
        Trigger::Opportunistic => "opportunistic",
        Trigger::Scheduled => "scheduled",
        Trigger::Regulatory => "regulatory",
        Trigger::Operator => "operator",
    }
}

pub fn keep_name(k: KeepWhy) -> &'static str {
    match k {
        KeepWhy::Observing => "observing",
        KeepWhy::NoCandidate => "no_candidate",
        KeepWhy::BelowMinImprovement => "below_min_improvement",
        KeepWhy::NotDegraded => "not_degraded",
        KeepWhy::NotPersistent => "not_persistent",
        KeepWhy::MinDwell => "min_dwell",
        KeepWhy::ClientsActive => "clients_active",
        KeepWhy::RateLimited => "rate_limited",
        KeepWhy::NeedsCsa => "needs_csa",
        KeepWhy::OwnerChannel => "owner_channel",
    }
}

pub fn reject_name(r: Reject) -> &'static str {
    match r {
        Reject::NoRegdomainList => "no_regdomain_list",
        Reject::NotInRegdomain => "not_in_regdomain",
        Reject::WidthNotVerified => "width_not_verified",
        Reject::DfsNotAllowed => "dfs_not_allowed",
        Reject::RadarNotConfirmed => "radar_not_confirmed",
        Reject::Weather => "weather",
        Reject::NoOperatingReadback => "no_operating_readback",
    }
}

pub fn fail_name(f: Fail) -> &'static str {
    match f {
        Fail::ChanspecStorm => "chanspec_storm",
        Fail::Readback => "readback",
        Fail::NotServing => "not_serving",
        Fail::ClientsNotRecovered => "clients_not_recovered",
        Fail::SelfHeal => "self_heal",
        Fail::Radar => "radar",
        Fail::External => "external",
    }
}

fn write_record<W: core::fmt::Write>(w: &mut W, r: &CalRecord) -> core::fmt::Result {
    let v = &r.verdict;
    write!(w, "{{\"at\":{},\"trigger\":\"{}\",\"from\":{},\"quality\":\"{}\",\"candidates\":{},\"active_clients\":{},",
        r.at_s, trigger_name(r.trigger), r.from, if r.quality == Quality::Measured { "measured" } else { "modelled" },
        r.candidates, r.active_clients)?;
    write!(w, "\"current\":{{\"lo\":{},\"hi\":{}}},\"best\":{{\"chanspec\":{},\"lo\":{},\"hi\":{}}},", v.cur_lo, v.cur_hi, v.best_cs, v.best_lo, v.best_hi)?;
    match v.decision {
        Decision::Keep(k) => write!(w, "\"decision\":\"keep\",\"reason\":\"{}\"", keep_name(k))?,
        Decision::Change { to, method, forced } => write!(w, "\"decision\":\"change\",\"to\":{},\"method\":\"{}\",\"forced\":{}",
            to, if method == Method::Csa { "csa" } else { "restart" }, forced)?,
        Decision::Halt(rj) => write!(w, "\"decision\":\"halt\",\"reason\":\"{}\"", reject_name(rj))?,
    }
    match r.outcome {
        Outcome::None => w.write_str(",\"outcome\":null}"),
        Outcome::Committed { recover_s } => write!(w, ",\"outcome\":{{\"result\":\"committed\",\"recover_s\":{}}}}}", recover_s),
        Outcome::RolledBack(f) => write!(w, ",\"outcome\":{{\"result\":\"rolled_back\",\"why\":\"{}\"}}}}", fail_name(f)),
        Outcome::Escalated(f) => write!(w, ",\"outcome\":{{\"result\":\"escalated\",\"why\":\"{}\"}}}}", fail_name(f)),
        Outcome::Yielded(f) => write!(w, ",\"outcome\":{{\"result\":\"yielded\",\"why\":\"{}\"}}}}", fail_name(f)),
        Outcome::SteppedDown(f) => write!(w, ",\"outcome\":{{\"result\":\"stepped_down\",\"why\":\"{}\"}}}}", fail_name(f)),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// the scheduled window (D7 c)
// ---------------------------------------------------------------------------------------------------------------

/// A recurring calibration window in LOCAL time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// 1 = daily, 7 = weekly.
    pub period_days: u8,
    /// Weekly: day of week, 0 = Sunday.
    pub dow: u8,
    /// Window start, minutes after local midnight (180 = 03:00).
    pub start_min: u16,
    /// Window length, minutes.
    pub window_min: u16,
}

impl Schedule {
    /// Sunday 03:00–04:00 local.
    pub const WEEKLY_SUN_0300: Schedule = Schedule { period_days: 7, dow: 0, start_min: 180, window_min: 60 };
    /// Every day 03:00–04:00 local.
    pub const DAILY_0300: Schedule = Schedule { period_days: 1, dow: 0, start_min: 180, window_min: 60 };

    /// The default window from what the radio PROVED (operator decision 2026-11-29): daily when AP and monitor run
    /// concurrently on this radio (assessment costs the AP nothing), weekly when they cannot (every deep assessment
    /// takes the AP off-channel). `ap_monitor_concurrent` comes from the capability registry (a metal probe), never
    /// from the `cap` string; unknown = false. CYW43455 7.45.265 (CM5 metal, 2026-11-29): FALSE. `WLC_SET_MONITOR` = 1
    /// with the AP serving trapped the firmware (type 0x4; self-heal reloaded it), so that probe must never run on a
    /// serving AP in the field: record it per firmware from bench evidence.
    pub const fn for_radio(ap_monitor_concurrent: bool) -> Schedule {
        if ap_monitor_concurrent { Schedule::DAILY_0300 } else { Schedule::WEEKLY_SUN_0300 }
    }
}

/// The DFS default (operator decision 2026-11-29): follow the working firmware. An explicit operator setting wins;
/// otherwise DFS is permitted exactly when this firmware verified radar detection (radar=1 read back at AP start,
/// PR #1625). The guard still checks `radar_on` per AP start, so a firmware that stops confirming radar loses DFS.
pub const fn dfs_default(radar_verified: bool, operator: Option<bool>) -> bool {
    match operator {
        Some(v) => v,
        None => radar_verified,
    }
}

/// Run the scheduled calibration now? Only inside [start + jitter, start + window) local, at most once per window,
/// never late: a device that was off (or busy) through the window waits for the next one. `jitter_s` is drawn by the
/// caller (DRBG) per window and is clamped inside the window.
pub fn window_due(s: &Schedule, now_utc_s: u64, tz_offset_s: i32, jitter_s: u32, last_run_utc_s: u64) -> bool {
    let local = now_utc_s as i64 + tz_offset_s as i64;
    if local < 0 || s.window_min == 0 {
        return false;
    }
    let local = local as u64;
    let day = local / DAY;
    let dow = ((day + 4) % 7) as u8; // 1970-01-01 was a Thursday
    if s.period_days == 7 && dow != s.dow % 7 {
        return false;
    }
    let sod = local % DAY;
    let win = s.window_min as u64 * 60;
    let start = s.start_min as u64 * 60 + (jitter_s as u64).min(win.saturating_sub(60));
    let end = s.start_min as u64 * 60 + win;
    if sod < start || sod >= end {
        return false;
    }
    let start_utc = now_utc_s - (sod - start);
    last_run_utc_s < start_utc
}

// ---------------------------------------------------------------------------------------------------------------
// self-test (the plan's QEMU rows Q1–Q23; Q18 = the evidence store, G56)
// ---------------------------------------------------------------------------------------------------------------

/// UNII-1 80 MHz (primary 36), the bench's boot choice.
pub const CS_36_80: u16 = 42 | 0x2000 | 0xc000;
/// UNII-1 80 MHz, primary 40 (same block as [`CS_36_80`]).
pub const CS_40_80: u16 = 42 | 0x0100 | 0x2000 | 0xc000;
/// UNII-2A 80 MHz (DFS).
pub const CS_52_80: u16 = 58 | 0x2000 | 0xc000;
/// 20 MHz 44 / 48, 2.4 GHz ch 6, weather ch 120 / 20.
pub const CS_44_20: u16 = 44 | 0x1000 | 0xc000;
pub const CS_48_20: u16 = 48 | 0x1000 | 0xc000;
pub const CS_6_20: u16 = 6 | 0x1000;
pub const CS_120_20: u16 = 120 | 0x1000 | 0xc000;
/// 40 MHz on 36–40 (centre 38): primary 36 (lower) and primary 40 (upper) — metal 0xd826 / 0xd926.
pub const CS_36_40L: u16 = 38 | 0x1800 | 0xc000;
pub const CS_40_40U: u16 = 38 | 0x0100 | 0x1800 | 0xc000;

/// Bitmask of failing rows (bit n = Qn); 0 = PASS.
pub fn selftest() -> u32 {
    let mut fail = 0u32;
    let mut row = |n: u32, ok: bool| {
        if !ok {
            fail |= 1 << n;
        }
    };
    let allowed = [CS_36_80, CS_40_80, CS_52_80, CS_44_20, CS_48_20, CS_6_20, CS_120_20];
    let k = Constraints { allowed: &allowed, max_mhz: 80, allow_dfs: false, radar_on: false, allow_weather: false, fixed: false };
    let cand = |cs, free, q, n| Cand { cs, phy_mbps: if chanspec_mhz(cs) == 80 { 433 } else { 87 }, free_pct: free, quality: q, samples: n, weak: 0 };
    let m = Quality::Measured;
    let p = Profile::RESIDENTIAL;
    let t0 = 10 * DAY;

    // Q1: outside the regdomain list → rejected; no list at all → nothing permitted (fail closed).
    let empty = Constraints { allowed: &[], ..k };
    row(1, guard(149 | 0x1000 | 0xc000, &k) == Err(Reject::NotInRegdomain)
        && guard(CS_36_80, &empty) == Err(Reject::NoRegdomainList)
        && guard(CS_36_80, &Constraints { max_mhz: 40, ..k }) == Err(Reject::WidthNotVerified)
        && guard(CS_120_20, &k) == Err(Reject::Weather));
    // Q2: a GeoIP suggestion never changes the country; a signed country beats a confirmed one.
    let d = resolve_country(None, None, *b"RO", Some(*b"DE"));
    let d2 = resolve_country(Some(*b"GB"), Some(*b"DE"), *b"RO", Some(*b"GB"));
    row(2, d.cc == *b"RO" && d.source == CountrySource::ImageDefault && d.suggestion == Some(*b"DE")
        && d2.cc == *b"GB" && d2.source == CountrySource::Signed && d2.suggestion.is_none()
        && resolve_country(Some(*b"r0"), Some(*b"DE"), *b"RO", None).source == CountrySource::Confirmed);
    // Q3: DFS needs the opt-in AND radar=1.
    row(3, guard(CS_52_80, &k) == Err(Reject::DfsNotAllowed)
        && guard(CS_52_80, &Constraints { allow_dfs: true, ..k }) == Err(Reject::RadarNotConfirmed)
        && guard(CS_52_80, &Constraints { allow_dfs: true, radar_on: true, ..k }).is_ok()
        // the default follows the firmware; an operator setting wins either way
        && dfs_default(true, None) && !dfs_default(false, None) && !dfs_default(true, Some(false)) && dfs_default(false, Some(true)));

    let ev = |trigger, current, cands: &'static [Cand], now, clients, degraded| Eval {
        now_s: now, trigger, current, cands, k, active_clients: clients, degraded, csa: CsaScope::None,
    };
    // Q4: a 10 % better 20 MHz candidate does not clear min_improvement.
    {
        static C: [Cand; 1] = [Cand { cs: CS_44_20, phy_mbps: 87, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 0 }];
        let mut a = Ari::new(p, CS_36_80, 0);
        let r = a.evaluate(&ev(Trigger::Scheduled, cand(CS_36_80, 18, m, 10), &C, t0, 0, false));
        row(4, r.decision == Decision::Keep(KeepWhy::BelowMinImprovement));
    }
    // A clearly better candidate: DFS excluded here, so a 2.4 GHz/20 on clean air vs a crushed 36/80 (5 % free).
    static BETTER: [Cand; 2] = [
        Cand { cs: CS_6_20, phy_mbps: 72, free_pct: 95, quality: Quality::Measured, samples: 10, weak: 0 },
        Cand { cs: CS_40_80, phy_mbps: 433, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 0 },
    ];
    let crushed = cand(CS_36_80, 5, m, 10);
    // Q5: one winning evaluation is not persistence (opportunistic).
    {
        let mut a = Ari::new(p, CS_36_80, 0);
        let r = a.evaluate(&Eval { csa: CsaScope::CrossBlock, ..ev(Trigger::Opportunistic, crushed, &BETTER, t0, 0, true) });
        row(5, r.decision == Decision::Keep(KeepWhy::NotPersistent) && r.best_cs == CS_6_20);
    }
    // Q6: persistent but within min_dwell, not degraded (scheduled) → keep.
    {
        let mut a = Ari::new(p, CS_36_80, t0 - 3600);
        let r = a.evaluate(&ev(Trigger::Scheduled, crushed, &BETTER, t0, 0, false));
        let mut b = Ari::from_boot(p, CS_36_80, t0 - 3600); // the boot ACS choice: no dwell for ARI's first move
        let boot = b.evaluate(&ev(Trigger::Scheduled, crushed, &BETTER, t0, 0, false)).decision;
        b.committed(CS_6_20, t0);
        let after = b.evaluate(&ev(Trigger::Scheduled, cand(CS_6_20, 5, m, 10), &BETTER[1..], t0 + 3600, 0, false)).decision;
        row(6, r.decision == Decision::Keep(KeepWhy::MinDwell) && matches!(boot, Decision::Change { .. })
            && after == Decision::Keep(KeepWhy::MinDwell));
    }
    // Q7: dwell satisfied, idle, scheduled → change by restart (no CSA verified); same-block 40/80 is not a "move".
    let q7 = {
        let mut a = Ari::new(p, CS_36_80, 0);
        a.evaluate(&ev(Trigger::Scheduled, crushed, &BETTER, t0, 1, false))
    };
    row(7, q7.decision == Decision::Change { to: CS_6_20, method: Method::Restart, forced: false });
    // Q7b (metal check C): opportunistic, persistent over 30 min, degraded. A cross-block move is never a CSA even when
    // CSA is verified (clients drop ~11 s) → NeedsCsa; a same-centre 40 MHz primary flip with CSA verified → CSA.
    {
        let mut a = Ari::new(p, CS_36_80, 0);
        let mut last = Decision::Keep(KeepWhy::NoCandidate);
        let mut cross = last;
        for i in 0..4u64 {
            let e = ev(Trigger::Opportunistic, crushed, &BETTER, t0 + i * 900, 0, true);
            let mut b = a;
            cross = b.evaluate(&Eval { csa: CsaScope::CrossBlock, ..e }).decision;
            last = a.evaluate(&Eval { csa: CsaScope::SameBlock, ..e }).decision;
        }
        static FLIP: [Cand; 1] = [Cand { cs: CS_40_40U, phy_mbps: 200, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 0 }];
        let cur40 = cand(CS_36_40L, 20, m, 10);
        let k40 = Constraints { allowed: &[CS_36_40L, CS_40_40U], ..k };
        let mut b = Ari::new(p, CS_36_40L, 0);
        let mut flip = Decision::Keep(KeepWhy::NoCandidate);
        for i in 0..4u64 {
            flip = b.evaluate(&Eval { k: k40, csa: CsaScope::SameBlock, ..ev(Trigger::Opportunistic, cur40, &FLIP, t0 + i * 900, 0, true) }).decision;
        }
        row(7, last == Decision::Keep(KeepWhy::NeedsCsa)
            && cross == Decision::Change { to: CS_6_20, method: Method::Csa, forced: false }
            && flip == Decision::Change { to: CS_40_40U, method: Method::Csa, forced: false });
    }
    // Q8: modelled inputs widen the bounds: a 40 % raw advantage that clears with measured data does not with modelled.
    {
        static MC: [Cand; 1] = [Cand { cs: CS_44_20, phy_mbps: 87, free_pct: 100, quality: Quality::Modelled, samples: 1, weak: 0 }];
        static MM: [Cand; 1] = [Cand { cs: CS_44_20, phy_mbps: 87, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 0 }];
        let cur = cand(CS_36_80, 10, m, 10); // 43 vs 87 Mbps raw: clears the bar measured (lo 78 > hi 48 × 1.25), not modelled (lo 57)
        let mut a = Ari::new(p, CS_36_80, 0);
        let mo = a.evaluate(&ev(Trigger::Scheduled, cur, &MC, t0, 0, false)).decision;
        let mut b = Ari::new(p, CS_36_80, 0);
        let me = b.evaluate(&ev(Trigger::Scheduled, cur, &MM, t0, 0, false)).decision;
        row(8, mo == Decision::Keep(KeepWhy::BelowMinImprovement) && matches!(me, Decision::Change { to: CS_44_20, .. }));
    }
    // Q9: two candidates alternating as best never build persistence; and never more than the daily rate.
    {
        static A1: [Cand; 2] = [
            Cand { cs: CS_44_20, phy_mbps: 87, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 0 },
            Cand { cs: CS_48_20, phy_mbps: 87, free_pct: 90, quality: Quality::Measured, samples: 10, weak: 0 },
        ];
        static A2: [Cand; 2] = [
            Cand { cs: CS_44_20, phy_mbps: 87, free_pct: 90, quality: Quality::Measured, samples: 10, weak: 0 },
            Cand { cs: CS_48_20, phy_mbps: 87, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 0 },
        ];
        let mut a = Ari::new(p, CS_36_80, 0);
        let cur = cand(CS_36_80, 5, m, 10);
        let mut changed = false;
        for i in 0..12u64 {
            let cs: &'static [Cand] = if i % 2 == 0 { &A1 } else { &A2 };
            let r = a.evaluate(&Eval { csa: CsaScope::CrossBlock, ..ev(Trigger::Opportunistic, cur, cs, t0 + i * 900, 0, true) });
            changed |= matches!(r.decision, Decision::Change { .. });
        }
        // Rate limit: after one committed change, a second within 24 h is refused.
        let mut b = Ari::new(p, CS_36_80, 0);
        b.committed(CS_6_20, t0);
        let r = b.evaluate(&Eval { now_s: t0 + 600, ..ev(Trigger::Operator, cand(CS_6_20, 5, m, 10), &BETTER, t0, 0, false) });
        row(9, !changed && r.decision == Decision::Keep(KeepWhy::RateLimited));
    }
    // Q10: a candidate rolled back is excluded until its cooldown ends.
    {
        let mut a = Ari::new(p, CS_36_80, 0);
        a.rolled_back(CS_6_20, t0);
        let during = a.evaluate(&ev(Trigger::Scheduled, crushed, &BETTER[..1], t0 + 2 * DAY, 0, false)).decision;
        let after = a.evaluate(&ev(Trigger::Scheduled, crushed, &BETTER[..1], t0 + 4 * DAY, 0, false)).decision;
        row(10, during == Decision::Keep(KeepWhy::NoCandidate) && matches!(after, Decision::Change { to: CS_6_20, .. })
            && a.stability_pct(CS_6_20) == 50);
    }
    // Q11: scheduled with active clients → skipped.
    {
        let mut a = Ari::new(p, CS_36_80, 0);
        row(11, a.evaluate(&ev(Trigger::Scheduled, crushed, &BETTER, t0, 3, false)).decision == Decision::Keep(KeepWhy::ClientsActive));
    }
    // Q12: the window runs inside Sunday 03:00–04:00 local only, once, never late.
    {
        let s = Schedule::WEEKLY_SUN_0300;
        let sun = 3 * DAY; // 1970-01-04 was a Sunday (UTC)
        let tz = 2 * 3600; // UTC+2
        let at = |h: u64, mi: u64| sun + h * 3600 + mi * 60 - tz as u64; // local h:mi → UTC
        row(12, window_due(&s, at(3, 5), tz, 0, 0) && !window_due(&s, at(3, 5), tz, 0, at(3, 1))
            && !window_due(&s, at(5, 0), tz, 0, 0) && !window_due(&s, at(2, 59), tz, 0, 0)
            && !window_due(&s, at(3, 5), tz, 20 * 60, 0) && window_due(&s, at(3, 25), tz, 20 * 60, 0)
            && !window_due(&s, at(3, 5) + DAY, tz, 0, 0)
            && window_due(&Schedule { period_days: 1, ..s }, at(3, 5) + DAY, tz, 0, at(3, 5))
            // the window follows the radio: weekly without AP+monitor concurrency, daily with it
            && Schedule::for_radio(false) == s && Schedule::for_radio(true).period_days == 1
            && window_due(&Schedule::for_radio(true), at(3, 5) + DAY, tz, 0, at(3, 5))
            && !window_due(&Schedule::for_radio(false), at(3, 5) + DAY, tz, 0, at(3, 5)));
    }
    // Q13: readback mismatch after settle → rollback → LKG serving → RolledBack.
    {
        let mut x = Exec::new(CS_36_80, CS_6_20, Method::Restart, 0, 4, 0, &p);
        let w = x.step(5, Some(CS_6_20), true, false, 0, false);
        let rb = x.step(10, Some(CS_44_20), true, false, 0, false);
        let back = x.step(15, Some(CS_40_80), true, false, 4, false); // the LKG block (primary 40) counts
        row(13, w == ExecAct::Wait && rb == ExecAct::Rollback(Fail::Readback) && back == ExecAct::RolledBack(Fail::Readback));
    }
    // Q14: < 80 % of stations back inside the budget → rollback; ≥ 80 % → commit.
    {
        let mut x = Exec::new(CS_36_80, CS_6_20, Method::Restart, 0, 5, 0, &p);
        let _ = x.step(10, Some(CS_6_20), true, false, 0, false);
        let late = x.step(10 + p.recover_budget_s, Some(CS_6_20), true, false, 3, false);
        let mut y = Exec::new(CS_36_80, CS_6_20, Method::Restart, 0, 5, 0, &p);
        let _ = y.step(10, Some(CS_6_20), true, false, 1, false);
        let ok = y.step(40, Some(CS_6_20), true, false, 4, false);
        let mut z = Exec::new(CS_36_80, CS_6_20, Method::Restart, 0, 0, 0, &p); // nobody was connected
        row(14, late == ExecAct::Rollback(Fail::ClientsNotRecovered) && ok == ExecAct::Commit
            && z.step(10, Some(CS_6_20), true, false, 0, false) == ExecAct::Commit);
    }
    // Q15: the rollback itself fails → escalate to the self-heal ladder; a storm rolls back at once.
    {
        let mut x = Exec::new(CS_36_80, CS_6_20, Method::Restart, 0, 2, 0, &p);
        let s = x.step(2, None, false, true, 0, false);
        let w = x.step(5, Some(CS_6_20), false, false, 0, false);
        let e = x.step(2 + SETTLE_S, Some(CS_6_20), false, false, 0, false);
        row(15, s == ExecAct::Rollback(Fail::ChanspecStorm) && w == ExecAct::Wait && e == ExecAct::Escalate(Fail::ChanspecStorm));
    }
    // Q16: radar fallback, scheduled run 10 min later → the DFS channel stays barred; a DFS target is never CSA.
    {
        static D: [Cand; 1] = [Cand { cs: CS_52_80, phy_mbps: 433, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 0 }];
        let kd = Constraints { allow_dfs: true, radar_on: true, ..k };
        let mut a = Ari::new(p, CS_52_80, 0);
        a.radar(CS_52_80, CS_36_80, t0);
        let e = |now, trigger, clients| Eval { now_s: now, trigger, current: crushed, cands: &D, k: kd, active_clients: clients, degraded: false, csa: CsaScope::CrossBlock };
        let barred = a.evaluate(&e(t0 + 600, Trigger::Scheduled, 0)).decision;
        let mut b = a;
        let operator = b.evaluate(&e(t0 + DFS_NOP_S + 1, Trigger::Operator, 0)).decision;
        let mut c = a;
        let busy = c.evaluate(&e(t0 + DFS_NOP_S + 1, Trigger::Scheduled, 1)).decision;
        // the radar fallback started a dwell period: the DFS return is the next quiet window a day later
        let later = a.evaluate(&e(t0 + DAY + 1, Trigger::Scheduled, 0)).decision;
        row(16, barred == Decision::Keep(KeepWhy::NoCandidate)
            && operator == Decision::Keep(KeepWhy::NoCandidate) // a "check now" never takes the AP into a CAC
            && busy == Decision::Keep(KeepWhy::NoCandidate) // nor a window with an active client
            && later == Decision::Change { to: CS_52_80, method: Method::Restart, forced: false });
    }
    // Q17: a proposal outside the guard (an AI planner's or a pin) is refused; an illegal current is forced off,
    // and with nothing legal the AP halts.
    {
        let only = [CS_44_20];
        let kk = Constraints { allowed: &only, ..k };
        let mut a = Ari::new(p, CS_36_80, 0);
        static C1: [Cand; 1] = [Cand { cs: CS_44_20, phy_mbps: 87, free_pct: 10, quality: Quality::Modelled, samples: 1, weak: 0 }];
        let forced = a.evaluate(&Eval { k: kk, ..ev(Trigger::Regulatory, cand(CS_36_80, 100, m, 10), &C1, t0, 5, false) }).decision;
        let halt = a.evaluate(&Eval { k: Constraints { allowed: &[CS_48_20], ..k }, ..ev(Trigger::Regulatory, cand(CS_36_80, 100, m, 10), &C1, t0, 5, false) }).decision;
        row(17, guard(CS_52_80, &k).is_err()
            && forced == Decision::Change { to: CS_44_20, method: Method::Restart, forced: true }
            && halt == Decision::Halt(Reject::NotInRegdomain));
        // A channel that the owner chose stays, with every trigger and a far better one beside it. The law still moves it.
        let held = [Trigger::Scheduled, Trigger::Operator, Trigger::Opportunistic].iter().all(|&t| {
            let free = Ari::new(p, CS_36_80, 0).evaluate(&ev(t, crushed, &BETTER, t0, 0, true)).best_cs;
            let r = Ari::new(p, CS_36_80, 0).evaluate(&Eval { k: Constraints { fixed: true, ..k }, ..ev(t, crushed, &BETTER, t0, 0, true) });
            r.decision == Decision::Keep(KeepWhy::OwnerChannel) && free != 0 && r.best_cs == free
        });
        let moved = Ari::new(p, CS_36_80, 0).evaluate(&Eval { k: Constraints { fixed: true, ..kk }, ..ev(Trigger::Regulatory, cand(CS_36_80, 100, m, 10), &C1, t0, 5, false) }).decision;
        row(17, held && moved == forced && chanspec_channel(CS_36_80) == 36 && chanspec_channel(CS_40_80) == 40 && chanspec_channel(CS_6_20) == 6);
    }
    // Q18 (D9 / G56): the evidence log is bounded, counts observations without recording them, attaches an outcome
    // only to the latest open change, keeps 12 months, and serialises to the /api/wifi/calibration JSON.
    {
        struct Buf {
            b: [u8; 768],
            n: usize,
        }
        impl core::fmt::Write for Buf {
            fn write_str(&mut self, t: &str) -> core::fmt::Result {
                let e = self.n + t.len();
                if e > self.b.len() {
                    return Err(core::fmt::Error);
                }
                self.b[self.n..e].copy_from_slice(t.as_bytes());
                self.n = e;
                Ok(())
            }
        }
        let jan = 19_358 * DAY; // 2023-01-01
        let keep = Verdict { decision: Decision::Keep(KeepWhy::MinDwell), cur_lo: 1, cur_hi: 2, best_cs: CS_44_20, best_lo: 3, best_hi: 4 };
        let rec = |at, trigger, verdict| CalRecord { at_s: at, trigger, from: CS_36_80, verdict, quality: Quality::Modelled, candidates: 5, active_clients: 0, outcome: Outcome::None };
        let mut log = CalLog::new();
        for i in 0..70u64 {
            log.record(rec(jan + i, Trigger::Scheduled, keep));
        }
        for i in 0..5u64 {
            log.record(rec(jan + 100 + i, Trigger::Observe, keep));
        }
        let bounded = log.newest().count() == CAL_RECORDS && log.seq == 70
            && log.months().next().is_some_and(|m| m.observations == 5 && m.evaluations == 70 && m.changes == 0);
        let chg = Verdict { decision: Decision::Change { to: CS_44_20, method: Method::Restart, forced: false }, ..keep };
        log.record(rec(jan + 200, Trigger::Operator, chg));
        log.record(rec(jan + 201, Trigger::Scheduled, keep));
        let attached = log.outcome(jan + 230, Outcome::Committed { recover_s: 6 })
            && !log.outcome(jan + 240, Outcome::RolledBack(Fail::Readback))
            && log.newest().nth(1).is_some_and(|r| r.outcome == Outcome::Committed { recover_s: 6 })
            && log.months().next().is_some_and(|m| m.changes == 1 && m.committed == 1 && m.rolled_back == 0);
        let mut b = Buf { b: [0; 768], n: 0 };
        let ok_json = log.write_json(&mut b, 2).is_ok();
        let j = core::str::from_utf8(&b.b[..b.n]).unwrap_or("");
        let has = |t: &str| j.contains(t);
        let json = ok_json && j.starts_with("{\"seq\":72,\"records\":[{\"at\":")
            && has("\"decision\":\"keep\",\"reason\":\"min_dwell\"")
            && has("\"decision\":\"change\",\"to\":53292,\"method\":\"restart\",\"forced\":false,\"outcome\":{\"result\":\"committed\",\"recover_s\":6}}")
            && has("\"quality\":\"modelled\"") && has("\"months\":[{\"month\":\"2023-01\"") && j.ends_with("]}");
        let mut many = CalLog::new();
        for mo in 0..13u64 {
            many.record(rec(jan + mo * 31 * DAY, Trigger::Scheduled, keep));
        }
        let months = many.months().count() == CAL_MONTHS
            && many.months().next().is_some_and(|m| m.month == 2024 * 12)
            && many.months().all(|m| m.month != 2023 * 12);
        let cal = year_month(0) == (1970, 1) && year_month(19_358) == (2023, 1) && year_month(19_782) == (2024, 2)
            && year_month(19_783) == (2024, 3);
        row(18, bounded && attached && json && months && cal);
    }
    // Q24 (heqk review): the firmware version parses from the real CM5 banner; anything else is None, never assumed.
    row(24, fw_version(b"wl0: Aug 29 2023 01:47:08 version 7.45.265 (28bca26 CY) FWID 01-b677b91b") == Some((7, 45, 265))
        && fw_version(b"version 7.45.314") == Some((7, 45, 314))
        && fw_version(b"wl0: version 7.45") .is_none() && fw_version(b"") .is_none()
        && fw_version(b"version 7.45.99999999").is_none() && fw_version(b"wl0: v 7.45.265").is_none());
    // Q25 (metal M8 2026-11-29): a DFS candidate must clear the profile's extra margin — with a clean 20 MHz non-DFS
    // channel and a raw-better DFS 80 MHz block, the non-DFS one wins; a DFS block far better than everything still wins.
    {
        static MIX: [Cand; 2] = [
            Cand { cs: CS_44_20, phy_mbps: 87, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 0 },
            Cand { cs: CS_52_80, phy_mbps: 433, free_pct: 30, quality: Quality::Measured, samples: 10, weak: 0 },
        ];
        let kd = Constraints { allow_dfs: true, radar_on: true, ..k };
        let mut a = Ari::new(p, CS_36_80, 0);
        let mix = a.evaluate(&Eval { k: kd, ..ev(Trigger::Scheduled, cand(CS_36_80, 10, m, 10), &MIX, t0, 0, false) });
        static FAR: [Cand; 2] = [
            Cand { cs: CS_44_20, phy_mbps: 87, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 0 },
            Cand { cs: CS_52_80, phy_mbps: 433, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 0 },
        ];
        let mut b = Ari::new(p, CS_36_80, 0);
        let far = b.evaluate(&Eval { k: kd, ..ev(Trigger::Scheduled, cand(CS_36_80, 10, m, 10), &FAR, t0, 0, false) });
        row(25, matches!(mix.decision, Decision::Change { to: CS_44_20, .. }) && mix.best_cs == CS_44_20
            && matches!(far.decision, Decision::Change { to: CS_52_80, .. }));
    }
    // Q26 (metal 2026-11-29, heqk session): on the real RO list the wide blocks are candidates even with a short buffer,
    // and from 44/20 on clean air the 36–48 / 80 MHz block wins (the M8 case that never considered it).
    {
        let mut ro = [0u16; 66];
        ro_chanspecs_7_45_265(&mut ro);
        let mut short = [0u16; 32];
        let ns = enumerate_candidates(&ro, BW_CAP_20 | BW_CAP_40 | BW_CAP_80, BW_CAP_20, &mut short);
        let mut full = [0u16; 64];
        let nf = enumerate_candidates(&ro, BW_CAP_20 | BW_CAP_40 | BW_CAP_80, BW_CAP_20, &mut full);
        let wide_first = short[..ns].contains(&CS_36_80) && short[..4].iter().all(|&c| chanspec_mhz(c) == 80)
            && short[4..13].iter().all(|&c| chanspec_mhz(c) == 40);
        let all = nf == 4 + 9 + 19 + 13 && full[..nf].contains(&CS_36_80) && full[..nf].contains(&CS_44_20);
        let mut cands = [Cand { cs: 0, phy_mbps: 0, free_pct: 0, quality: Quality::Modelled, samples: 0, weak: 0 }; 64];
        for i in 0..nf {
            cands[i] = modelled_cand(full[i], &[], 3);
        }
        let kro = Constraints { allowed: &ro, max_mhz: 80, allow_dfs: true, radar_on: true, allow_weather: false, fixed: false };
        let mut a = Ari::from_boot(p, CS_44_20, t0);
        let m8 = a.evaluate(&Eval { now_s: t0, trigger: Trigger::Operator, current: modelled_cand(CS_44_20, &[], 3), cands: &cands[..nf],
            k: kro, active_clients: 0, degraded: false, csa: CsaScope::SameBlock });
        row(26, ro.len() == 66 && wide_first && all
            && m8.decision == Decision::Change { to: CS_36_80, method: Method::Restart, forced: false });
    }
    // Q27 (G56 persistence, the AriLog region): every decision / outcome kind round-trips through the 44-byte packing,
    // a bad code is refused, and restore rebuilds the log and its month counts.
    {
        let v = |decision| Verdict { decision, cur_lo: 9287, cur_hi: 19290, best_cs: CS_36_80, best_lo: 28145, best_hi: 58455 };
        let base = CalRecord { at_s: 1_796_000_000, trigger: Trigger::Operator, from: CS_44_20,
            verdict: v(Decision::Change { to: CS_36_80, method: Method::Restart, forced: false }), quality: Quality::Modelled,
            candidates: 45, active_clients: 0, outcome: Outcome::Committed { recover_s: 12 } };
        let variants = [
            base,
            CalRecord { verdict: v(Decision::Change { to: CS_40_80, method: Method::Csa, forced: true }), outcome: Outcome::RolledBack(Fail::Radar), ..base },
            CalRecord { trigger: Trigger::Scheduled, verdict: v(Decision::Keep(KeepWhy::ClientsActive)), outcome: Outcome::None, active_clients: 2, ..base },
            CalRecord { trigger: Trigger::Regulatory, verdict: v(Decision::Halt(Reject::NotInRegdomain)), outcome: Outcome::None, quality: Quality::Measured, ..base },
            CalRecord { outcome: Outcome::Yielded(Fail::External), ..base },
            CalRecord { outcome: Outcome::Escalated(Fail::ChanspecStorm), ..base },
        ];
        let mut rt = true;
        for r in variants {
            let mut b = [0u8; CAL_REC_BYTES];
            r.encode(&mut b);
            rt &= CalRecord::decode(&b) == Some(r);
        }
        let mut bad = [0u8; CAL_REC_BYTES];
        base.encode(&mut bad);
        let mut t = bad;
        t[8] = 9; // unknown trigger
        let mut d = bad;
        d[11] = 7; // unknown decision
        let mut o = bad;
        o[39] = 2;
        o[40] = 99; // unknown fail code
        let refused = CalRecord::decode(&t).is_none() && CalRecord::decode(&d).is_none() && CalRecord::decode(&o).is_none();
        let mut log = CalLog::new();
        for r in variants {
            log.restore(r);
        }
        let restored = log.seq == 6 && log.newest().next() == Some(&variants[5])
            && log.months().next().is_some_and(|m| m.evaluations == 6 && m.changes == 4 && m.committed == 1 && m.rolled_back == 1
                && m.yielded == 1 && m.escalated == 1 && m.halts == 1);
        row(27, rt && refused && restored);
    }
    // Q19 (check C): CSA only for a same-block primary move, never across width / centre, never into DFS.
    row(19, csa_safe(CS_36_80, CS_40_80) && csa_safe(CS_36_40L, CS_40_40U)
        && !csa_safe(CS_40_80, CS_44_20) && !csa_safe(CS_44_20, CS_36_80) && !csa_safe(CS_44_20, CS_48_20)
        && !csa_safe(CS_36_80, CS_36_80) && !csa_safe(CS_36_80, CS_52_80)
        && move_method(CsaScope::None, CS_36_80, CS_40_80) == Method::Restart
        && move_method(CsaScope::SameBlock, CS_36_80, CS_40_80) == Method::Csa
        && move_method(CsaScope::SameBlock, CS_36_80, CS_44_20) == Method::Restart
        && move_method(CsaScope::CrossBlock, CS_36_80, CS_44_20) == Method::Csa
        && move_method(CsaScope::CrossBlock, CS_36_80, CS_52_80) == Method::Restart);
    // Q20 (checks D / E): candidates from the firmware list filtered by bw_cap, one per block; 2.4 GHz is 20 only.
    {
        let list = [CS_6_20, 6 | 0x1800, CS_36_80, CS_40_80, CS_36_40L, CS_40_40U, CS_44_20, CS_52_80];
        let mut out = [0u16; 16];
        let n = enumerate_candidates(&list, BW_CAP_20 | BW_CAP_40 | BW_CAP_80, BW_CAP_20, &mut out);
        let mut o2 = [0u16; 16];
        let n2 = enumerate_candidates(&list, BW_CAP_20, BW_CAP_20, &mut o2);
        // widest first (Q26): the 80 MHz blocks, then 40, then 20
        row(20, out[..n] == [CS_36_80, CS_52_80, CS_36_40L, CS_6_20, CS_44_20] && o2[..n2] == [CS_6_20, CS_44_20]);
    }
    // Q21 (check G): the scan plan only names 20 MHz chanspecs in the list, never the current block, within budget.
    {
        let list = [CS_36_80, CS_44_20, CS_48_20, 52 | 0x1000 | 0xc000, 56 | 0x1000 | 0xc000, CS_6_20];
        let mut out = [0u16; 16];
        let n = scan_plan(&list, CS_36_80, &[CS_52_80, CS_44_20, CS_6_20, 149 | 0x1000 | 0xc000], &mut out);
        let mut small = [0u16; 2];
        let n2 = scan_plan(&list, CS_44_20, &[CS_52_80, CS_48_20, CS_6_20], &mut small);
        row(21, out[..n] == [52 | 0x1000 | 0xc000, 56 | 0x1000 | 0xc000, CS_6_20] && n2 == 2
            && small == [52 | 0x1000 | 0xc000, 56 | 0x1000 | 0xc000]);
    }
    // Q22 (check B): modelled airtime agrees with boot ACS (433 / (1 + strong)), weak neighbours ignored.
    {
        let neigh = [(CS_36_80, -51i16), (CS_44_20, -60), (CS_52_80, -90), (CS_6_20, -40)];
        let c80 = modelled_cand(CS_36_80, &neigh, 1);
        let c52 = modelled_cand(CS_52_80, &neigh, 1);
        let c3 = modelled_cand(3 | 0x1000, &neigh, 1); // ch6 neighbour within ±4
        let c1 = modelled_cand(1 | 0x1000, &neigh, 1); // ch6 is 5 away: out of reach
        let acs = super::acs_choose_allowed(&neigh, &[]);
        row(22, c80.free_pct == 33 && c80.quality == Quality::Modelled && c52.free_pct == 100 && c3.free_pct == 50
            && c1.free_pct == 100 && phy_mbps(CS_36_40L) == 200
            && acs.chanspec == CS_36_80 && acs.est_mbps == 433 / (1 + strong_overlap(CS_36_80, &neigh)));
    }
    // Q23 (heqk session review): self-heal acting mid-move → Yield, no rollback on top of a heal, then inert.
    {
        let mut x = Exec::new(CS_36_80, CS_6_20, Method::Restart, 0, 3, 0, &p);
        let w = x.step(2, Some(CS_6_20), true, false, 0, false);
        let y = x.step(3, None, false, false, 0, true);
        let after = x.step(20, Some(CS_6_20), true, false, 3, false);
        let mut r = Exec::new(CS_36_80, CS_6_20, Method::Restart, 0, 3, 0, &p);
        let _ = r.step(10, Some(CS_44_20), true, false, 0, false); // → Rollback(Readback)
        let yr = r.step(12, None, false, false, 0, true); // heal during the rollback: yield too
        row(23, w == ExecAct::Wait && y == ExecAct::Yield(Fail::SelfHeal) && after == ExecAct::Wait
            && yr == ExecAct::Yield(Fail::SelfHeal));
    }
    // Q24 (G59): the anti-oscillation state survives a reboot. Before it (wall clock W): radar on 52/80 10 min ago, an
    // operator move to 40/80 rolled back 1 h ago. After it (boot clock b): (a) no clock yet -> the fail-safe: no DFS
    // in a quiet window, no operator change; (b) restored from the dated records -> 52/80 barred until its
    // non-occupancy ends, then allowed; (c) 40/80 cooling and the rolled-back move counting toward the day;
    // (d) an undated record or a yielded one books nothing.
    {
        static D: [Cand; 1] = [Cand { cs: CS_52_80, phy_mbps: 433, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 0 }];
        let kd = Constraints { allow_dfs: true, radar_on: true, ..k };
        let e = |now, trigger, cands: &'static [Cand]| Eval { now_s: now, trigger, current: crushed, cands, k: kd, active_clients: 0, degraded: false, csa: CsaScope::CrossBlock };
        let rec = |at_s, trigger, from, to, forced, outcome| CalRecord {
            at_s, trigger, from,
            verdict: Verdict { decision: Decision::Change { to, method: Method::Restart, forced }, cur_lo: 0, cur_hi: 0, best_cs: to, best_lo: 0, best_hi: 0 },
            quality: Quality::Modelled, candidates: 1, active_clients: 0, outcome,
        };
        let w = WALL_CLOCK_MIN_S + 300 * DAY;
        let radar = rec(w - 600, Trigger::Regulatory, CS_52_80, CS_36_80, true, Outcome::RolledBack(Fail::Radar));
        let rolled = rec(w - 3600, Trigger::Operator, CS_36_80, CS_40_80, false, Outcome::RolledBack(Fail::Readback));
        let b = 40; // seconds since boot when the clock synced
        // (a) the fail-safe before any restore
        let mut held = Ari::from_boot(p, CS_36_80, 5);
        held.hold(5);
        let safe = held.evaluate(&e(b, Trigger::Scheduled, &D)).decision == Decision::Keep(KeepWhy::NoCandidate)
            && held.evaluate(&e(b, Trigger::Operator, &BETTER)).decision == Decision::Keep(KeepWhy::RateLimited)
            && held.held(5 + DFS_NOP_S) == (true, false)
            && held.held(5 + DAY) == (false, false);
        // (b) radar only: barred for the rest of the non-occupancy, then a quiet window may take it
        let mut r1 = Ari::from_boot(p, CS_36_80, 5);
        r1.hold(5);
        r1.release_hold();
        r1.restore_event(&radar, 600, b);
        let nop_end = b + (DFS_NOP_S - 600);
        let nop = r1.cooling(CS_52_80, nop_end - 1) && !r1.cooling(CS_52_80, nop_end)
            && r1.evaluate(&e(b + 1, Trigger::Scheduled, &D)).decision == Decision::Keep(KeepWhy::NoCandidate)
            && r1.changes_last_day(b) == 0
            && r1.evaluate(&e(nop_end, Trigger::Scheduled, &D)).decision == Decision::Change { to: CS_52_80, method: Method::Restart, forced: false };
        // (c) + (d): the rollback cools its target and spends the day; undated / yielded records book nothing
        let mut r2 = Ari::from_boot(p, CS_36_80, 5);
        r2.restore_event(&rolled, 3600, b);
        r2.restore_event(&rec(3000, Trigger::Operator, CS_36_80, CS_44_20, false, Outcome::Committed { recover_s: 9 }), 0, b);
        r2.restore_event(&rec(w - 60, Trigger::Operator, CS_36_80, CS_6_20, false, Outcome::Yielded(Fail::SelfHeal)), 60, b);
        let cool_end = b + (p.cooldown_s - 3600);
        let day_end = b + (DAY - 3600);
        let rest = r2.cooling(CS_40_80, cool_end - 1) && !r2.cooling(CS_40_80, cool_end) && !r2.cooling(CS_6_20, b)
            && r2.changes_last_day(b) == 2 // the rollback (1 h old) + a commit just before the reboot (age 0)
            && r2.changes_last_day(day_end) == 1; // the rollback's day ended first
        // the driver never replays an undated record (WALL_CLOCK_MIN_S): restore it alone and nothing is booked
        let mut r3 = Ari::from_boot(p, CS_36_80, 5);
        r3.restore_event(&rolled, 3600, b);
        let one = r3.changes_last_day(b) == 1 && r3.changes_last_day(day_end) == 0
            && r3.evaluate(&e(b + 1, Trigger::Operator, &BETTER)).decision == Decision::Keep(KeepWhy::RateLimited)
            && rolled.at_s >= WALL_CLOCK_MIN_S && 3000 < WALL_CLOCK_MIN_S;
        row(24, safe && nop && rest && one);
    }
    // Q26 (G63 + reviews): verify reads the OPERATING channel only, and a MISSING readback is not a mismatch.
    // (a) settle with only the configured chanspec (no proof) -> Wait within settle + recover budget, then
    //     Rollback(Readback); (b) the real failure: rolling back with only the configured LKG -> NOT RolledBack, then
    //     Escalate; (c) an operating mismatch at settle -> Rollback at once, an operating LKG -> RolledBack;
    // (d) recover: one missing readback waits, the move still commits.
    {
        let op = |cs| Some((cs, ReadSrc::Operating));
        let cfg = |cs| Some((cs, ReadSrc::Configured));
        let budget = p.recover_budget_s;
        let mut x = Exec::new(CS_36_80, CS_6_20, Method::Restart, 0, 4, 0, &p);
        let w = x.step(5, verify_readback(cfg(CS_6_20)), true, false, 0, false);
        let miss = x.step(SETTLE_S, verify_readback(cfg(CS_6_20)), true, false, 0, false);
        let rb = x.step(SETTLE_S + budget, verify_readback(cfg(CS_6_20)), true, false, 0, false);
        let t_rb = SETTLE_S + budget;
        let held = x.step(t_rb + 1, verify_readback(cfg(CS_36_80)), true, false, 4, false);
        let esc = x.step(t_rb + SETTLE_S + 1, verify_readback(cfg(CS_36_80)), true, false, 4, false);
        let mut y = Exec::new(CS_36_80, CS_6_20, Method::Restart, 0, 4, 0, &p);
        let now_rb = y.step(SETTLE_S, verify_readback(op(CS_44_20)), true, false, 0, false);
        let back = y.step(SETTLE_S + 1, verify_readback(op(CS_36_80)), true, false, 4, false);
        let mut z = Exec::new(CS_36_80, CS_6_20, Method::Restart, 0, 4, 0, &p);
        let r1 = z.step(SETTLE_S, verify_readback(op(CS_6_20)), true, false, 0, false); // -> Recover, clients not back yet
        let r2 = z.step(SETTLE_S + 1, verify_readback(None), true, false, 0, false); // one failed read: wait
        let r3 = z.step(SETTLE_S + 2, verify_readback(op(CS_6_20)), true, false, 4, false);
        // (e) no readback AND the AP down at settle -> Rollback(NotServing) at once (not a ~130 s wait)
        let mut v = Exec::new(CS_36_80, CS_6_20, Method::Restart, 0, 4, 0, &p);
        let down = v.step(SETTLE_S, verify_readback(None), false, false, 0, false);
        row(26, down == ExecAct::Rollback(Fail::NotServing)
            && w == ExecAct::Wait && miss == ExecAct::Wait && rb == ExecAct::Rollback(Fail::Readback)
            && held == ExecAct::Wait && esc == ExecAct::Escalate(Fail::Readback)
            && now_rb == ExecAct::Rollback(Fail::Readback) && back == ExecAct::RolledBack(Fail::Readback)
            && r1 == ExecAct::Wait && r2 == ExecAct::Wait && r3 == ExecAct::Commit
            && verify_readback(cfg(CS_6_20)).is_none() && verify_readback(op(CS_6_20)) == Some(CS_6_20) && verify_readback(None).is_none());
    }
    // Q27 (G63): the WLC_GET_BSS_INFO parse refuses what is not a whole bss_info — a reply too short for the fixed
    // struct, a short firmware reply (zeros past what was copied), a struct length below / beyond the buffer, a
    // chanspec without a bandwidth field — and reads the chanspec @72 of a whole one.
    {
        let mut full = [0u8; 4 + 256];
        full[0..4].copy_from_slice(&256u32.to_le_bytes());
        full[4..4 + 4].copy_from_slice(&BSS_INFO_VERSION.to_le_bytes());
        full[4 + 4..4 + 8].copy_from_slice(&200u32.to_le_bytes());
        full[4 + 72..4 + 74].copy_from_slice(&CS_36_80.to_le_bytes());
        let mut short = [0u8; 4 + 256];
        short[..40].copy_from_slice(&full[..40]); // the firmware sent 40 bytes: struct length and chanspec never arrived
        let mut nobw = full;
        nobw[4 + 72..4 + 74].copy_from_slice(&(36u16 | 0xc000).to_le_bytes());
        let mut tiny_len = full;
        tiny_len[4 + 4..4 + 8].copy_from_slice(&100u32.to_le_bytes());
        let mut huge_len = full;
        huge_len[4 + 4..4 + 8].copy_from_slice(&4096u32.to_le_bytes());
        let mut other_ver = full;
        other_ver[4..4 + 4].copy_from_slice(&108u32.to_le_bytes());
        row(27, bss_info_chanspec(&full) == Some(CS_36_80)
            && bss_info_chanspec(&short).is_none()
            && bss_info_chanspec(&full[..4 + BSS_INFO_FIXED - 1]).is_none()
            && bss_info_chanspec(&full[..3]).is_none()
            && bss_info_chanspec(&nobw).is_none()
            && bss_info_chanspec(&tiny_len).is_none()
            && bss_info_chanspec(&huge_len).is_none()
            && bss_info_chanspec(&other_ver).is_none());
    }
    // Q25 (bench ari-reset, the pure part): a commit + a rollback spend the day, two entries cool (40/80 rolled back,
    // 52/80 radar), the fail-safe holds -> bench_reset reports (2, 2, true) and clears all three; a second improvement
    // then goes through. (Re-barring the radar is the driver's job: [P-aridrv] row 11.)
    {
        let mut a = Ari::from_boot(p, CS_36_80, t0);
        a.hold(t0);
        a.committed(CS_6_20, t0 + 10);
        a.rolled_back(CS_40_80, t0 + 20);
        a.radar(CS_52_80, CS_36_80, t0 + 30);
        let before = a.evaluate(&ev(Trigger::Operator, crushed, &BETTER, t0 + 40, 0, false)).decision == Decision::Keep(KeepWhy::RateLimited);
        let got = a.bench_reset(t0 + 40);
        let after = matches!(a.evaluate(&ev(Trigger::Operator, crushed, &BETTER, t0 + 41, 0, false)).decision, Decision::Change { .. });
        row(25, before && got == (2, 2, true) && after && a.changes_last_day(t0 + 41) == 0 && a.held(t0 + 41) == (false, false)); // a decision books nothing; a commit would
    }
    // Q28 (G61): the next narrower chanspec keeps the 20 MHz primary: 80 -> its 40 MHz half -> the primary at 20.
    {
        let (c36, c40, c44, c48) = (36 | 0x1000 | 0xc000, 40 | 0x1000 | 0xc000, 44 | 0x1000 | 0xc000, 48 | 0x1000 | 0xc000);
        let (p44_80, p48_80) = (42 | 0x0200 | 0x2000 | 0xc000, 42 | 0x0300 | 0x2000 | 0xc000);
        let (u40l, u40u) = (46 | 0x1800 | 0xc000, 46 | 0x0100 | 0x1800 | 0xc000);
        row(28, chanspec_narrower(CS_36_80) == Some(CS_36_40L) && chanspec_narrower(CS_40_80) == Some(CS_40_40U)
            && chanspec_narrower(p44_80) == Some(u40l) && chanspec_narrower(p48_80) == Some(u40u)
            && chanspec_narrower(CS_36_40L) == Some(c36) && chanspec_narrower(CS_40_40U) == Some(c40)
            && chanspec_narrower(u40l) == Some(c44) && chanspec_narrower(u40u) == Some(c48)
            && chanspec_narrower(CS_44_20).is_none() && chanspec_narrower(CS_6_20).is_none()
            && chanspec_narrower(CS_52_80).is_some_and(chanspec_is_dfs));
    }
    // Q29 (G61): the ladder holds only permitted, non-cooling widths; a refused 80 steps to 40 and commits there.
    {
        let c36 = 36 | 0x1000 | 0xc000;
        let al = [CS_36_80, CS_36_40L, c36, CS_44_20];
        let k2 = Constraints { allowed: &al, ..k };
        let mut a = Ari::new(p, CS_44_20, t0);
        let full = a.ladder(CS_36_80, &k2, t0);
        let no40 = a.ladder(CS_36_80, &Constraints { allowed: &[CS_36_80, c36], ..k }, t0);
        let dfs = a.ladder(CS_52_80, &Constraints { allow_dfs: true, radar_on: true, ..k }, t0);
        a.refused(CS_36_40L, t0);
        let cooled = a.ladder(CS_36_80, &k2, t0 + 1);
        let mut x = Exec::new(CS_44_20, CS_36_80, Method::Csa, 0, 1, 0, &p).with_ladder(full);
        let s1 = x.step(10, Some(CS_44_20), true, false, 0, false);
        let tgt = x.target;
        let w = x.step(15, Some(CS_36_40L), true, false, 0, false);
        let c = x.step(20, Some(CS_36_40L), true, false, 1, false);
        row(29, full == [CS_36_40L, c36] && no40 == [c36, 0] && dfs == [0, 0] && cooled == [c36, 0]
            && s1 == ExecAct::StepDown(CS_36_40L) && tgt == CS_36_40L && x.method == Method::Restart
            && w == ExecAct::Wait && c == ExecAct::Commit);
    }
    // Q30 (G61): every width refused -> two steps, then the rollback to last-known-good; `refused` cools without a
    // change; a stepped_down record restores as a cooldown only and survives the AriLog codec.
    {
        let c36 = 36 | 0x1000 | 0xc000;
        let mut x = Exec::new(CS_44_20, CS_36_80, Method::Restart, 0, 1, 0, &p).with_ladder([CS_36_40L, c36]);
        let a1 = x.step(10, Some(CS_44_20), true, false, 0, false);
        let a2 = x.step(20, Some(CS_44_20), true, false, 0, false);
        let a3 = x.step(30, Some(CS_44_20), true, false, 0, false);
        let a4 = x.step(31, Some(CS_44_20), true, false, 1, false);
        let steps = a1 == ExecAct::StepDown(CS_36_40L) && a2 == ExecAct::StepDown(c36)
            && a3 == ExecAct::Rollback(Fail::Readback) && a4 == ExecAct::RolledBack(Fail::Readback);
        let mut a = Ari::new(p, CS_44_20, t0);
        a.refused(CS_36_80, t0);
        let live = a.cooling(CS_36_80, t0 + 1) && a.changes_last_day(t0 + 1) == 0 && a.stability_pct(CS_36_80) < 100;
        let v = Verdict { decision: Decision::Change { to: CS_36_80, method: Method::Restart, forced: false }, cur_lo: 1, cur_hi: 2, best_cs: CS_36_80, best_lo: 3, best_hi: 4 };
        let r = CalRecord { at_s: t0, trigger: Trigger::Operator, from: CS_44_20, verdict: v, quality: Quality::Modelled, candidates: 3, active_clients: 0, outcome: Outcome::SteppedDown(Fail::Readback) };
        let mut b = [0u8; CAL_REC_BYTES];
        r.encode(&mut b);
        let mut r2 = Ari::new(p, CS_44_20, t0 + 60);
        r2.restore_event(&r, 60, t0 + 60);
        let restored = r2.cooling(CS_36_80, t0 + 61) && r2.changes_last_day(t0 + 61) == 0;
        row(30, steps && live && restored && CalRecord::decode(&b) == Some(r));
    }
    // Q31 (G62): equal ranks go to the candidate with fewer weak neighbours, then non-weather, then non-DFS.
    {
        static T: [Cand; 2] = [
            Cand { cs: CS_44_20, phy_mbps: 87, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 3 },
            Cand { cs: CS_48_20, phy_mbps: 87, free_pct: 100, quality: Quality::Measured, samples: 10, weak: 1 },
        ];
        let mut a = Ari::new(p, CS_36_80, 0);
        let r = a.evaluate(&ev(Trigger::Operator, cand(CS_36_80, 5, m, 10), &T, t0, 0, false));
        let w = |cs, weak| Cand { cs, phy_mbps: 87, free_pct: 100, quality: m, samples: 10, weak };
        let neigh = [(CS_44_20, -88i16), (CS_44_20, -60), (CS_48_20, -99)];
        row(31, r.best_cs == CS_48_20 && matches!(r.decision, Decision::Change { to: CS_48_20, .. })
            && tie_key(&w(CS_44_20, 0)) < tie_key(&w(CS_120_20, 0)) && tie_key(&w(CS_120_20, 0)) < tie_key(&w(CS_44_20, 1))
            && weak_overlap(CS_44_20, &neigh) == 1 && strong_overlap(CS_44_20, &neigh) == 1 && weak_overlap(CS_48_20, &neigh) == 0);
    }
    fail
}

// Bench-only (`wifi diag ari-reset`): kept below every shipping line so no shipping panic location moves.
impl Ari {
    /// BENCH (`wifi diag ari-reset`, `wifi-diag` builds only): clear the 24 h change count, the cooldown table and the
    /// fail-safe so the next metal row can run. The cooldown table also holds the DFS non-occupancy bars: the caller
    /// MUST re-bar every radar still in force (`aridrv` does, from the AriLog records). Returns what was in force at
    /// `now_s`: (changes in the last 24 h, cooldown entries, fail-safe).
    pub fn bench_reset(&mut self, now_s: u64) -> (u8, u8, bool) {
        let changes = self.changes_last_day(now_s);
        let cools = self.cool.iter().filter(|&&(c, u)| c != 0 && now_s < u).count() as u8;
        let held = now_s < self.hold_until_s || now_s < self.dfs_hold_until_s;
        self.changes = [0; CHG_N];
        self.cool = [(0, 0); COOL_N];
        self.release_hold();
        (changes, cools, held)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_passes() {
        assert_eq!(selftest(), 0, "failing rows (bit n = Qn): {:#b}", selftest());
    }

    #[test]
    fn readback_80_by_block() {
        assert!(readback_matches(CS_36_80, CS_40_80));
        assert!(!readback_matches(CS_44_20, CS_48_20));
        assert!(!readback_matches(CS_36_80, CS_52_80));
    }

    #[test]
    fn weather_and_width() {
        assert!(chanspec_is_weather(CS_120_20));
        assert!(!chanspec_is_weather(CS_52_80));
        assert_eq!(chanspec_mhz(CS_36_80), 80);
        assert_eq!(chanspec_mhz(CS_6_20), 20);
    }

    #[test]
    fn history_decays() {
        let mut a = Ari::new(Profile::RESIDENTIAL, CS_36_80, 0);
        for _ in 0..4 {
            a.rolled_back(CS_44_20, 0);
        }
        assert_eq!(a.stability_pct(CS_44_20), 20);
        a.decay(2 * HISTORY_HALF_LIFE_S);
        assert_eq!(a.stability_pct(CS_44_20), 50);
    }

    #[test]
    fn invalid_countries_ignored() {
        assert!(!country_valid(*b"00"));
        assert!(!country_valid(*b"XZ"));
        assert!(country_valid(*b"RO"));
        let d = resolve_country(Some(*b"00"), None, *b"RO", Some(*b"99"));
        assert_eq!((d.cc, d.source, d.suggestion), (*b"RO", CountrySource::ImageDefault, None));
    }
}
