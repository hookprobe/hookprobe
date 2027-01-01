// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0073 — the ARI driver: the orchestration between the pure decision core (`hal::ari`) and the CYW43455 radio
//! port, as a pure state machine. The AP loop feeds it one [`Obs`] per second and executes the one [`Act`] it returns
//! (`escan_start`, `ap_move!`, `cyw43::ap_csa`); it never touches the radio itself, so `[P-aridrv]` drives it end to end
//! under QEMU with a mock radio.
//!
//! Flow: the scheduled window (or an operator request) → idle gate (active clients: skip this window, never run
//! late) → a passive scan of LISTED 20 MHz chanspecs (`hal::ari::scan_plan`) → `Ari::evaluate` on modelled airtime
//! (A2: no `chanim_stats` on 7.45.265) → CSA (only a verified-scope move) or a controlled restart → `Exec` once a
//! second: commit, or roll back (`ap_move!(lkg)`), or yield to the Wi-Fi self-heal. Every evaluation and outcome goes
//! to the bounded [`CalLog`] (`/api/wifi/calibration`).
//!
//! Interim placement (ADR 0073 D2, agreed with the heqk session 2026-11-29): the AP loop at 1 Hz behind the `ari`
//! feature, until ADR 0065's control split moves it to `el0-wifi`.

use hal::ari::*;

/// What metal proved about the radio (ADR 0073 D3). Never read from the `cap` string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadioCaps {
    pub bw_cap_5g: u8,
    pub bw_cap_2g: u8,
    pub max_mhz: u16,
    pub csa: CsaScope,
    pub ap_monitor_concurrent: bool,
}

/// CYW43455 stock 7.45.265 on the CM5 — the Phase 1 audit (docs/design/metal-evidence/20261129-ari-capability-audit.md,
/// repository root): `bw_cap` 5 GHz 0x7 / 2.4 GHz 0x1; 40 and 80 MHz read back exact; CSA keeps clients only within a
/// block; monitor on a serving AP traps the firmware. The image stages this firmware (stage-wifi-firmware.sh); a
/// per-boot `ver` read selecting the set is open (plan §6).
pub const CAPS_7_45_265: RadioCaps = RadioCaps {
    bw_cap_5g: BW_CAP_20 | BW_CAP_40 | BW_CAP_80,
    bw_cap_2g: BW_CAP_20,
    max_mhz: 80,
    csa: CsaScope::SameBlock,
    ap_monitor_concurrent: false,
};

/// Firmware without a metal audit (or a `ver` banner that does not parse): controlled restarts only (no CSA), scans
/// allowed, the weekly window; DFS still follows the radar rule; widths are bounded by the live `chanspecs` list and every
/// move's readback.
pub const CAPS_UNKNOWN: RadioCaps = RadioCaps {
    bw_cap_5g: BW_CAP_20 | BW_CAP_40 | BW_CAP_80,
    bw_cap_2g: BW_CAP_20,
    max_mhz: 80,
    csa: CsaScope::None,
    ap_monitor_concurrent: false,
};

/// The capability set for the firmware this boot loaded (`cyw43::ver_result()` banner), keyed on its parsed version.
pub fn caps_for(ver: &[u8]) -> RadioCaps {
    match fw_version(ver) {
        Some((7, 45, 265)) => CAPS_7_45_265,
        _ => CAPS_UNKNOWN,
    }
}

/// ADR 0073 D3: the manifest radio-fact bits (`/api/capabilities`, set at the AP bring-up).
/// The firmware is one a metal audit covered (its `ver` banner parsed to an audited version).
pub const R_KNOWN: u32 = 1;
pub const R_BW40: u32 = 2;
pub const R_BW80: u32 = 4;
/// CSA keeps clients for a same-block primary move.
pub const R_CSA_SAME: u32 = 8;
/// CSA keeps clients across blocks / widths.
pub const R_CSA_CROSS: u32 = 16;
/// radar = 1 read back at this AP start: DFS channels usable (with the firmware's CAC).
pub const R_DFS_AP: u32 = 32;
/// AP and monitor run at once on this radio.
pub const R_MON_CONC: u32 = 64;
/// The firmware measures channel busy time (`chanim_stats`).
pub const R_AIRTIME: u32 = 128;
/// The adaptive radio (ARI, feature `ari`) runs.
pub const R_CALIB: u32 = 256;

/// The manifest radio facts a capability set proves.
pub fn cap_bits(c: &RadioCaps) -> u32 {
    let mut b = 0;
    if *c == CAPS_7_45_265 {
        b |= R_KNOWN;
    }
    if c.bw_cap_5g & BW_CAP_40 != 0 && c.max_mhz >= 40 {
        b |= R_BW40;
    }
    if c.bw_cap_5g & BW_CAP_80 != 0 && c.max_mhz >= 80 {
        b |= R_BW80;
    }
    match c.csa {
        CsaScope::SameBlock => b |= R_CSA_SAME,
        CsaScope::CrossBlock => b |= R_CSA_SAME | R_CSA_CROSS,
        CsaScope::None => {}
    }
    if c.ap_monitor_concurrent {
        b |= R_MON_CONC;
    }
    b
}

/// Executed changes waiting to be persisted (one AriLog append drains up to [`PERSIST_PER_APPEND`]).
pub const PERSIST_Q: usize = 4;
/// Records per AriLog append (10 × 44 B = 440 ≤ the region's 462-byte payload).
pub const PERSIST_PER_APPEND: usize = 10;

/// Passive dwell per scanned chanspec, ms (Phase 1 check G: 114 ms off-channel, client gap ≤ 0.6 s).
pub const DWELL_MS: u32 = 110;
/// A station that sent data within this many seconds is active (`sta_info` `idle`, decoded by `hal::stainfo`).
pub const ACTIVE_IDLE_S: u32 = 30;
/// Fallback when per-station counters are unavailable: Wi-Fi RX frames per second, averaged over [`ACT_WINDOW_S`],
/// above which the associated stations count as active.
pub const ACTIVE_FPS: u32 = 10;
pub const ACT_WINDOW_S: usize = 60;
const NEIGH_N: usize = 64;
/// Candidate buffer: the RO list dedups to 45 (4 × 80, 9 × 40, 19 × 20 at 5 GHz, 13 at 2.4); the US list a few more.
const CAND_N: usize = 64;

/// The scan as the radio port reports it.
#[derive(Clone, Copy, Debug)]
pub enum ScanObs<'a> {
    Idle,
    Running,
    /// Finished or timed out (abort sent): what was heard, (chanspec, RSSI dBm).
    Done(&'a [(u16, i16)]),
}

/// One second of observation.
#[derive(Clone, Copy, Debug)]
pub struct Obs<'a> {
    /// Monotonic seconds since boot.
    pub now_s: u64,
    /// Wall clock (UTC seconds) — `None` until SNTP synced: no scheduled window without a real clock.
    pub utc_s: Option<u64>,
    /// The firmware's `chanspecs` list for the country in force.
    pub allowed: &'a [u16],
    /// radar=1 read back at the last AP start.
    pub radar_on: bool,
    /// The OPERATING chanspec readback (our BSS's own); None = no proof (G63: never the configured value).
    pub current: Option<u16>,
    /// An operating readback has been possible this boot; without one ARI never moves (it would move blind, G63).
    pub operating_ever: bool,
    /// The chanspec the AP loop believes it is on (`chosen_cs`).
    pub chosen: u16,
    pub serving: bool,
    pub stations: u16,
    /// Cumulative Wi-Fi RX frames (the fallback activity proxy).
    pub rx_frames: u64,
    /// Active stations MEASURED from per-station counters (`cyw43::sta_link` idle ≤ [`ACTIVE_IDLE_S`]); `None` = not
    /// available, the RX-rate proxy decides.
    pub active_measured: Option<u16>,
    /// The Wi-Fi self-heal acted this second (classifier not Healthy, or the firmware halt counter moved).
    pub heal: bool,
    pub scan: ScanObs<'a>,
}

/// What the AP loop does now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    None,
    /// `cyw43::escan_start(&drv.scan_chans[..n], DWELL_MS, allowed, now_ms)`.
    Scan(usize),
    /// `ap_move!(cs, now, freq)` (a controlled restart; also the rollback). `dfs` = arm `hal::DfsWatch` after it.
    Move { cs: u16, dfs: bool },
    /// `cyw43::ap_csa(cs, 5)`.
    Csa(u16),
}

#[derive(Clone, Copy, Debug)]
enum Phase {
    Idle,
    Scanning { trigger: Trigger, started_s: u64 },
    Executing { exec: Exec, target: u16, started_s: u64 },
}

/// The driver. One per AP; lives in [`DRV`] so the device server can read the log.
#[derive(Clone, Copy, Debug)]
pub struct Driver {
    pub ari: Ari,
    pub caps: RadioCaps,
    pub sched: Schedule,
    /// Local-time offset for the window, seconds (0 = UTC until the G54 config key exists).
    pub tz_offset_s: i32,
    pub jitter_s: u32,
    /// Explicit operator DFS setting (None = follow the firmware, operator 2026-11-29).
    pub operator_dfs: Option<bool>,
    /// The channel the owner chose in the settings, 0 = Auto. While the access point is on it, it stays there.
    pub fixed_chan: u8,
    pub log: CalLog,
    pub scan_chans: [u16; SCAN_BUDGET],
    phase: Phase,
    last_window_utc: u64,
    operator_req: bool,
    /// `request_to`: the one chanspec an operator / bench request targets (no scan; still guarded and verified).
    target: Option<u16>,
    /// Bench fault injection (`bench_readback_fail`): until this second, a readback equal to the move's target is
    /// reported wrong, so the verify fails and the rollback path runs — the radio itself is untouched.
    fail_until_s: u64,
    fail_pending_s: u32,
    /// G61 bench: the injection falsifies only targets at least this wide, MHz (0 = every target).
    fail_min_mhz: u16,
    /// Bench: run the scheduled window at the next idle tick (identical gates to a due window).
    window_now: bool,
    /// Second after which an unserved window-now request is dropped (0 = not yet seen by a tick).
    window_now_until: u64,
    neigh: [(u16, i16); NEIGH_N],
    nn: usize,
    scans: u16,
    fps: [u32; ACT_WINDOW_S],
    /// The top candidates of the last evaluation (chanspec, lo, hi), for the bench console line.
    pub last_top: [(u16, u64, u64); 3],
    /// The 80 MHz block holding the current channel: (rank 1-based among the candidates by lo, chanspec, lo, hi).
    pub last_home: Option<(u8, u16, u64, u64)>,
    printed_seq: u64,
    pending_outcome: Option<Outcome>,
    /// Executed changes whose outcome is known, waiting for the AriLog region (G56 persistence).
    persist_q: [Option<CalRecord>; PERSIST_Q],
    fps_i: usize,
    last_rx: Option<u64>,
    /// Wall clock minus the boot clock, once SNTP synced (dates a radar record taken between ticks).
    utc_base: Option<u64>,
    /// G59: the AriLog history is available on this unit (an SRK): a synced clock restores the state from it.
    history_ok: bool,
    /// G59: the state was restored from the dated history (once per boot).
    restored: bool,
    /// G59: (dated records replayed, changes in the last 24 h, channels cooling) for the console, once.
    restore_note: Option<(u16, u8, u8)>,
    /// G63: the "no operating readback, no moves" halt has been said this boot.
    halt_noted: bool,
}

/// Scan budget for the deep assessment = the `hal::ari` budget.
pub use hal::ari::SCAN_BUDGET;

impl Driver {
    /// `boot_cs` = the boot ACS choice; it is not an ARI change, so it does not start a dwell period.
    pub fn new(boot_cs: u16, now_s: u64, caps: RadioCaps, profile: Profile, jitter_s: u32) -> Driver {
        // G59: from boot until the state is restored from dated history, the fail-safe holds (no change for 24 h, no
        // DFS for the non-occupancy period): a reboot must not reset the rate limit, a cooldown or a radar bar.
        let mut ari = Ari::from_boot(profile, boot_cs, now_s);
        ari.hold(now_s);
        Driver {
            ari,
            caps,
            sched: Schedule::for_radio(caps.ap_monitor_concurrent),
            tz_offset_s: 0,
            jitter_s,
            operator_dfs: None,
            fixed_chan: 0,
            log: CalLog::new(),
            scan_chans: [0; SCAN_BUDGET],
            phase: Phase::Idle,
            last_window_utc: 0,
            operator_req: false,
            target: None,
            fail_until_s: 0,
            fail_pending_s: 0,
            fail_min_mhz: 0,
            window_now: false,
            window_now_until: 0,
            neigh: [(0, 0); NEIGH_N],
            nn: 0,
            scans: 0,
            fps: [0; ACT_WINDOW_S],
            last_top: [(0, 0, 0); 3],
            last_home: None,
            printed_seq: 0,
            pending_outcome: None,
            persist_q: [None; PERSIST_Q],
            fps_i: 0,
            last_rx: None,
            utc_base: None,
            history_ok: false,
            restored: false,
            restore_note: None,
            halt_noted: false,
        }
    }

    /// G59: the AriLog history is available on this unit (call after its records were restored into `log`).
    pub fn set_history(&mut self, ok: bool) {
        self.history_ok = ok;
    }

    /// G59 console note, once: (dated records replayed, changes in the last 24 h, channels cooling).
    pub fn take_restore_note(&mut self) -> Option<(u16, u8, u8)> {
        self.restore_note.take()
    }

    /// G59: replay the DATED history into the anti-oscillation state, then drop the fail-safe. Undated records
    /// (written before SNTP synced, `at_s` < [`WALL_CLOCK_MIN_S`]) have no age and are skipped.
    fn restore_state(&mut self, utc: u64, now_s: u64) {
        self.restored = true;
        self.ari.release_hold();
        let mut n = 0u16;
        for r in self.log.newest() {
            if r.at_s < WALL_CLOCK_MIN_S {
                continue;
            }
            self.ari.restore_event(r, utc.saturating_sub(r.at_s), now_s);
            // G64: the kernel's NOP list too (every AP restart path reads it, not ARI's cooldowns); the radar's own record
            // names the DFS chanspec in `from`, a move rolled back by radar names it in `to`
            if r.outcome == Outcome::RolledBack(Fail::Radar) {
                if let Decision::Change { to, .. } = r.verdict.decision {
                    let _ = crate::dfsnop::restore(if r.trigger == Trigger::Regulatory { r.from } else { to }, now_s, utc.saturating_sub(r.at_s));
                }
            }
            if r.trigger == Trigger::Scheduled {
                self.last_window_utc = self.last_window_utc.max(r.at_s); // that window already ran
            }
            n = n.saturating_add(1);
        }
        let cooling = self.log.newest().filter_map(|r| match r.verdict.decision {
            Decision::Change { to, .. } => Some(if r.trigger == Trigger::Regulatory { r.from } else { to }),
            _ => None,
        });
        let mut seen = [0u16; 8];
        let mut k = 0usize;
        for cs in cooling {
            if k < seen.len() && !seen[..k].contains(&cs) && self.ari.cooling(cs, now_s) {
                seen[k] = cs;
                k += 1;
            }
        }
        self.restore_note = Some((n, self.ari.changes_last_day(now_s), k as u8));
    }

    /// Seed the neighbour table from the boot ACS scan.
    pub fn seed(&mut self, heard: &[(u16, i16)]) {
        for &h in heard {
            if self.nn == NEIGH_N {
                break;
            }
            self.neigh[self.nn] = h;
            self.nn += 1;
        }
        if !heard.is_empty() {
            self.scans = 1;
        }
    }

    /// "Calibrate now" (owner-authenticated, journaled by the caller).
    /// "Move to `cs`" (operator / bench): one candidate, no scan, the same guard, scoring, rate limit and verify /
    /// rollback as any move — refused (recorded) when not permitted, not clearly better, or DFS (operator moves never
    /// take the AP into a CAC).
    pub fn request_to(&mut self, cs: u16) {
        self.target = Some(cs);
        self.operator_req = true;
    }

    /// Bench fault injection (the pure part; the public entry is `bench_readback_fail`, `wifi-diag` only): for the
    /// next `secs` seconds a readback equal to the target of the move in flight is reported wrong.
    pub fn bench_fault_readback(&mut self, secs: u32, min_mhz: u16) {
        self.fail_pending_s = secs.min(600);
        self.fail_min_mhz = min_mhz;
    }

    /// Bench (the pure part; the public entry is `bench_scheduled_now`, `wifi-diag` only): the scheduled window runs at
    /// the next idle tick — the same idle gate, scan, scoring, DFS margin and CAC as a due window, recorded as
    /// `scheduled`. Metal row M10 (a DFS move with its CAC) cannot wait for Sunday 03:00.
    pub fn bench_window_now(&mut self) {
        self.window_now = true;
    }

    pub fn request(&mut self) {
        self.operator_req = true;
    }

    /// Radar on `dfs_cs`; the DFS watch moved the AP to `to`. A move ARI had in flight to that channel ends here (the
    /// watch already moved the AP: no rollback on top of it).
    pub fn radar(&mut self, dfs_cs: u16, to: u16, now_s: u64) {
        // defence in depth (metal 2026-11-29: a stale DFS watch reported "radar" on 36/80): radar only exists on DFS
        if !hal::chanspec_is_dfs(dfs_cs) {
            self.ari.current = to;
            return;
        }
        if let Phase::Executing { target, .. } = self.phase {
            if target == dfs_cs {
                self.outcome(now_s, Outcome::RolledBack(Fail::Radar));
                self.phase = Phase::Idle;
            }
        }
        self.ari.radar(dfs_cs, to, now_s);
        // G59: a radar record of its own, dated with the RADAR's time (not a decision's), persisted: a reboot inside
        // the non-occupancy period must still bar `dfs_cs` (trigger regulatory: the AP was forced off `dfs_cs`)
        let at = self.utc_base.map_or(now_s, |b| b + now_s);
        self.log.record(CalRecord {
            at_s: at,
            trigger: Trigger::Regulatory,
            from: dfs_cs,
            verdict: Verdict { decision: Decision::Change { to, method: Method::Restart, forced: true }, cur_lo: 0, cur_hi: 0, best_cs: to, best_lo: 0, best_hi: 0 },
            quality: Quality::Measured,
            candidates: 0,
            active_clients: 0,
            outcome: Outcome::None,
        });
        self.outcome(at, Outcome::RolledBack(Fail::Radar));
    }

    /// The AP was moved by the host outside ARI (the return to 5 GHz after a firmware radar switch): ARI's current
    /// channel follows it.
    pub fn followed(&mut self, cs: u16) {
        self.ari.current = cs;
    }

    pub fn busy(&self) -> bool {
        !matches!(self.phase, Phase::Idle)
    }

    fn active_clients(&self, o: &Obs) -> u16 {
        if let Some(n) = o.active_measured {
            return n;
        }
        let sum: u64 = self.fps.iter().map(|&v| v as u64).sum();
        if sum / ACT_WINDOW_S as u64 > ACTIVE_FPS as u64 { o.stations } else { 0 }
    }

    fn note_rx(&mut self, rx: u64) {
        if let Some(prev) = self.last_rx {
            self.fps[self.fps_i] = rx.saturating_sub(prev).min(u32::MAX as u64) as u32;
            self.fps_i = (self.fps_i + 1) % ACT_WINDOW_S;
        }
        self.last_rx = Some(rx);
    }

    fn constraints<'a>(&self, o: &Obs<'a>) -> Constraints<'a> {
        Constraints {
            allowed: o.allowed,
            max_mhz: self.caps.max_mhz,
            allow_dfs: dfs_default(o.radar_on, self.operator_dfs),
            radar_on: o.radar_on,
            allow_weather: false,
            fixed: self.fixed_chan != 0 && hal::ari::chanspec_channel(o.current.unwrap_or(o.chosen)) == self.fixed_chan,
        }
    }

    fn candidates(&self, o: &Obs, out: &mut [Cand; CAND_N], use_target: bool) -> usize {
        if let Some(t) = self.target.filter(|_| use_target) {
            if !o.allowed.contains(&t) {
                return 0;
            }
            out[0] = modelled_cand(t, &self.neigh[..self.nn], self.scans);
            return 1;
        }
        let mut cs = [0u16; CAND_N];
        let n = enumerate_candidates(o.allowed, self.caps.bw_cap_5g, self.caps.bw_cap_2g, &mut cs);
        for i in 0..n {
            out[i] = modelled_cand(cs[i], &self.neigh[..self.nn], self.scans);
        }
        n
    }

    /// Replace what is known about the scanned 20 MHz channels with what the scan heard.
    fn merge(&mut self, scanned: &[u16], heard: &[(u16, i16)]) {
        let covers = |ncs: u16| {
            let prim = (ncs & 0xff) as i16;
            let w = match ncs & 0x3800 { 0x1800 => 2, 0x2000 => 6, _ => 0 };
            scanned.iter().any(|&s| ((s & 0xff) as i16 - prim).abs() <= w && (s & 0xc000) == (ncs & 0xc000))
        };
        let mut k = 0;
        for i in 0..self.nn {
            if !covers(self.neigh[i].0) {
                self.neigh[k] = self.neigh[i];
                k += 1;
            }
        }
        self.nn = k;
        for &h in heard {
            if self.nn == NEIGH_N {
                break;
            }
            self.neigh[self.nn] = h;
            self.nn += 1;
        }
        self.scans = self.scans.saturating_add(1);
    }

    #[optimize(size)] fn evaluate(&mut self, o: &Obs, trigger: Trigger) -> Act {
        let mut cands = [Cand { cs: 0, phy_mbps: 0, free_pct: 0, quality: Quality::Modelled, samples: 0, weak: 0 }; CAND_N];
        // a request_to target narrows only an OPERATOR evaluation: a scheduled run (even one that started while the
        // request arrived) keeps its full candidate set and its own DFS rules (code review 2026-11-30)
        let n = self.candidates(o, &mut cands, trigger == Trigger::Operator);
        self.last_top = [(0, 0, 0); 3];
        self.last_home = None;
        let prim = {
            let (cc, sb) = (o.chosen & 0xff, (o.chosen >> 8) & 7);
            match o.chosen & 0x3800 { 0x2000 => cc + 4 * (sb & 3) - 6, 0x1800 => if sb & 1 == 1 { cc + 2 } else { cc - 2 }, _ => cc }
        };
        for c in &cands[..n] {
            let (lo, hi) = self.ari.bounds(c);
            let centre = c.cs & 0xff;
            if c.cs & 0x3800 == 0x2000 && c.cs & 0xc000 == o.chosen & 0xc000 && prim + 6 >= centre && prim <= centre + 6 {
                let rank = 1 + cands[..n].iter().filter(|x| self.ari.bounds(x).0 > lo).count();
                self.last_home = Some((rank.min(255) as u8, c.cs, lo, hi));
            }
            if let Some(i) = (0..3).find(|&i| lo > self.last_top[i].1) {
                for j in (i + 1..3).rev() {
                    self.last_top[j] = self.last_top[j - 1];
                }
                self.last_top[i] = (c.cs, lo, hi);
            }
        }
        let current = modelled_cand(o.chosen, &self.neigh[..self.nn], self.scans);
        let active = self.active_clients(o);
        let e = Eval {
            now_s: o.now_s,
            trigger,
            current,
            cands: &cands[..n],
            k: self.constraints(o),
            active_clients: active,
            degraded: false, // no measured busy time / retry signal wired yet (A2 false; sta_link next)
            csa: self.caps.csa,
        };
        let v = self.ari.evaluate(&e);
        self.log.record(CalRecord {
            at_s: o.utc_s.unwrap_or(o.now_s),
            trigger,
            from: o.chosen,
            verdict: v,
            quality: Quality::Modelled,
            candidates: n as u8,
            active_clients: active,
            outcome: Outcome::None,
        });
        match v.decision {
            Decision::Change { to, method, .. } => {
                let cac = if hal::chanspec_is_dfs(to) { hal::DfsWatch::CAC_MAX_S } else { 0 };
                // G61: a refused width steps down on the same primary before any rollback (non-DFS steps only)
                let ladder = self.ari.ladder(to, &self.constraints(o), o.now_s);
                let exec = Exec::new(o.chosen, to, method, o.now_s, o.stations, cac, &self.ari.profile).with_ladder(ladder);
                self.phase = Phase::Executing { exec, target: to, started_s: o.now_s };
                match method {
                    Method::Csa => Act::Csa(to),
                    Method::Restart => Act::Move { cs: to, dfs: hal::chanspec_is_dfs(to) },
                }
            }
            // Halt (the country forbids the current channel and anything else) is recorded; stopping the AP is the
            // regulatory apply path's job (G50), which restarts the AP on a confirmed country.
            Decision::Keep(_) | Decision::Halt(_) => {
                self.phase = Phase::Idle;
                Act::None
            }
        }
    }

    /// For the bench console: the newest evaluation record not yet printed, and an outcome logged since the last call.
    pub fn take_events(&mut self) -> (Option<CalRecord>, Option<Outcome>) {
        let rec = if self.log.seq != self.printed_seq {
            self.printed_seq = self.log.seq;
            self.log.newest().next().copied()
        } else {
            None
        };
        (rec, self.pending_outcome.take())
    }

    fn outcome(&mut self, at: u64, o: Outcome) {
        let updated = self.log.outcome_rec(at, o);
        self.pending_outcome = Some(o);
        // persist exactly the change record this outcome completed (one AriLog record per change, a few a week)
        if let Some(r) = updated {
            if let Some(slot) = self.persist_q.iter_mut().find(|s| s.is_none()) {
                *slot = Some(r);
            }
        }
    }

    /// Pack the queued records (oldest first, at most [`PERSIST_PER_APPEND`]) into `out` for `arilog::append`;
    /// returns the bytes used (0 = nothing to write). The queue is drained only of what was packed.
    pub fn take_persist(&mut self, out: &mut [u8]) -> usize {
        let mut n = 0;
        for slot in self.persist_q.iter_mut() {
            if n + CAL_REC_BYTES > out.len() || n / CAL_REC_BYTES == PERSIST_PER_APPEND {
                break;
            }
            if let Some(r) = slot.take() {
                let mut b = [0u8; CAL_REC_BYTES];
                r.encode(&mut b);
                out[n..n + CAL_REC_BYTES].copy_from_slice(&b);
                n += CAL_REC_BYTES;
            }
        }
        n
    }

    /// Replay one AriLog payload (records packed by [`take_persist`](Self::take_persist)); unreadable records skipped.
    pub fn restore_payload(&mut self, payload: &[u8]) -> usize {
        let mut n = 0;
        for c in payload.as_chunks::<CAL_REC_BYTES>().0 {
            if let Some(r) = CalRecord::decode(c) {
                self.log.restore(r);
                n += 1;
            }
        }
        // History, not news: the console prints a decision once, when it is made. Without this the last restored record
        // came out at boot as a fresh "[ARI] decision change …" line (metal M10-, 2026-12-09), with no move behind it.
        self.printed_seq = self.log.seq;
        n
    }

    /// One second.
    #[optimize(size)] pub fn tick(&mut self, o: &Obs) -> Act {
        self.note_rx(o.rx_frames);
        if let Some(u) = o.utc_s {
            self.utc_base = Some(u.saturating_sub(o.now_s));
            // G59: the first synced second restores the state (the fail-safe stays without an AriLog history)
            if !self.restored && self.history_ok {
                self.restore_state(u, o.now_s);
            }
        }
        // window-now: dropped if not served within 60 s of the first tick that saw it (a heal, a move in flight or no
        // clock must not leave it to fire hours later)
        if self.window_now {
            if self.window_now_until == 0 {
                self.window_now_until = o.now_s + 60;
            } else if o.now_s >= self.window_now_until {
                self.window_now = false;
                self.window_now_until = 0;
                // never a silent no-op on the bench (heqk session review)
                arch_aarch64::_print(format_args!(
                    "   [ARI] window-now dropped: {} within 60 s\n",
                    if o.utc_s.is_none() { "no synced wall clock" } else { "not served (busy / heal / scan)" }
                ));
            }
        }
        // bench fault injection: only the TARGET's readback is falsified (the rollback to last-known-good reads true)
        if self.fail_pending_s > 0 {
            self.fail_until_s = o.now_s + self.fail_pending_s as u64;
            self.fail_pending_s = 0;
        }
        let faulty;
        let o = match self.phase {
            Phase::Executing { target, .. }
                if o.now_s < self.fail_until_s
                    && hal::ari::chanspec_mhz(target) >= self.fail_min_mhz
                    && o.current.is_some_and(|c| readback_matches(target, c)) =>
            {
                faulty = Obs { current: Some(0xffff), ..*o };
                &faulty
            }
            _ => o,
        };
        // Never start or advance anything while a scan is on the air (heqk review): a restart would stop the BSS
        // mid-scan. The Scanning phase simply waits for the scan's end (done, or the port's deadline abort).
        if matches!(o.scan, ScanObs::Running) {
            return Act::None;
        }
        // Someone else moved the AP (a bench wifi-diag move, a heal restart): end any move in flight without a
        // rollback on top, and follow the AP's actual channel.
        if let Phase::Executing { exec, target, .. } = self.phase {
            // block compare (review): a followed operating channel in the target's 80 MHz block under another primary is
            // the target, not an external move — the verify / escalation then books the failed target's cooldown
            if !readback_matches(target, o.chosen) && !readback_matches(exec.lkg, o.chosen) {
                self.outcome(o.utc_s.unwrap_or(o.now_s), Outcome::Yielded(Fail::External));
                self.phase = Phase::Idle;
            }
        }
        if matches!(self.phase, Phase::Idle) && self.ari.current != o.chosen {
            self.ari.current = o.chosen;
        }
        match self.phase {
            Phase::Executing { mut exec, target, started_s } => {
                let a = exec.step(o.now_s, o.current, o.serving, false, o.stations, o.heal);
                self.phase = Phase::Executing { exec, target, started_s };
                let at = o.utc_s.unwrap_or(o.now_s);
                match a {
                    ExecAct::Wait => Act::None,
                    ExecAct::Commit => {
                        self.ari.committed(target, o.now_s);
                        self.outcome(at, Outcome::Committed { recover_s: o.now_s.saturating_sub(started_s) as u32 });
                        self.phase = Phase::Idle;
                        Act::None
                    }
                    ExecAct::Rollback(_) => Act::Move { cs: exec.lkg, dfs: hal::chanspec_is_dfs(exec.lkg) },
                    ExecAct::RolledBack(f) => {
                        self.ari.rolled_back(target, o.now_s);
                        self.outcome(at, Outcome::RolledBack(f));
                        self.phase = Phase::Idle;
                        Act::None
                    }
                    ExecAct::Escalate(f) => {
                        // the rollback did not verify on the operating channel: one more restart on the LKG (the bounce
                        // that retuned on metal, G63); the driver is idle after it, so this is bounded — a radio that
                        // still misbehaves is the Wi-Fi self-heal's (its own classifier), not another ARI move
                        self.ari.rolled_back(target, o.now_s);
                        self.outcome(at, Outcome::Escalated(f));
                        self.phase = Phase::Idle;
                        Act::Move { cs: exec.lkg, dfs: hal::chanspec_is_dfs(exec.lkg) }
                    }
                    ExecAct::Yield(f) => {
                        // the heal owns the radio; not the candidate's fault, so no history penalty
                        self.outcome(at, Outcome::Yielded(f));
                        self.phase = Phase::Idle;
                        Act::None
                    }
                    ExecAct::StepDown(next) => {
                        // G61: the radio refused `target`'s width; the same move goes on narrower (one client-visible
                        // event). The refused width is cooled; its record closes as stepped_down and a follow-on record
                        // holds the step, so a restore books exactly this (no change for the step, one for the end).
                        self.ari.refused(target, o.now_s);
                        let prev = self.log.newest().find(|r| matches!(r.verdict.decision, Decision::Change { .. }) && r.outcome == Outcome::None).copied();
                        self.outcome(at, Outcome::SteppedDown(Fail::Readback));
                        if let Some(p) = prev {
                            let decision = Decision::Change { to: next, method: Method::Restart, forced: false };
                            self.log.record(CalRecord { at_s: at, from: exec.lkg, verdict: hal::ari::Verdict { decision, ..p.verdict }, outcome: Outcome::None, ..p });
                        }
                        self.phase = Phase::Executing { exec, target: next, started_s };
                        Act::Move { cs: next, dfs: false }
                    }
                }
            }
            Phase::Scanning { trigger, .. } => match o.scan {
                ScanObs::Done(heard) => {
                    let n = self.scan_chans.iter().take_while(|&&c| c != 0).count();
                    let scanned = self.scan_chans;
                    self.merge(&scanned[..n], heard);
                    self.evaluate(o, trigger)
                }
                // refused, or idle without a result: decide on what is known (Running returned above)
                _ => self.evaluate(o, trigger),
            },
            Phase::Idle => {
                if o.heal {
                    return Act::None;
                }
                // G63: no operating-channel readback this boot -> no verify is possible -> no move. Checked BEFORE a trigger
                // is spent (a request / window stays pending and runs once a readback works) and before any off-channel
                // scan; one Halt record per boot says why (the console prints it as `decision HALT (no_operating_readback)`).
                if !o.operating_ever {
                    let pending = self.operator_req
                        || self.window_now
                        || o.utc_s.is_some_and(|u| window_due(&self.sched, u, self.tz_offset_s, self.jitter_s, self.last_window_utc));
                    if pending && !self.halt_noted {
                        self.halt_noted = true;
                        let v = Verdict { decision: Decision::Halt(Reject::NoOperatingReadback), cur_lo: 0, cur_hi: 0, best_cs: 0, best_lo: 0, best_hi: 0 };
                        self.log.record(CalRecord {
                            at_s: o.utc_s.unwrap_or(o.now_s),
                            trigger: if self.operator_req { Trigger::Operator } else { Trigger::Scheduled },
                            from: o.chosen,
                            verdict: v,
                            quality: Quality::Modelled,
                            candidates: 0,
                            active_clients: self.active_clients(o),
                            outcome: Outcome::None,
                        });
                    }
                    return Act::None;
                }
                let trigger = if self.operator_req {
                    self.operator_req = false;
                    Trigger::Operator
                } else if let Some(utc) = o.utc_s.filter(|_| self.window_now) {
                    // window-now runs only with a real clock (a scheduled record carries wall time), once
                    self.window_now = false;
                    self.window_now_until = 0;
                    self.last_window_utc = utc; // counts as this window's run
                    Trigger::Scheduled
                } else if let Some(utc) = o.utc_s.filter(|&u| window_due(&self.sched, u, self.tz_offset_s, self.jitter_s, self.last_window_utc)) {
                    self.last_window_utc = utc; // one run per window, whatever it decides
                    Trigger::Scheduled
                } else {
                    return Act::None;
                };
                // Idle gate BEFORE going off-channel: an active client skips this window (recorded, not run late).
                if trigger == Trigger::Scheduled && self.active_clients(o) > self.ari.profile.idle_max_clients {
                    return self.evaluate(o, trigger);
                }
                // a targeted request decides on what is known: no off-channel scan
                if self.target.is_some() {
                    let a = self.evaluate(o, trigger);
                    self.target = None;
                    return a;
                }
                let mut cands = [Cand { cs: 0, phy_mbps: 0, free_pct: 0, quality: Quality::Modelled, samples: 0, weak: 0 }; CAND_N];
                let n = self.candidates(o, &mut cands, false);
                let mut ranked = [0u16; CAND_N];
                let mut order = [0usize; CAND_N];
                for (i, v) in order.iter_mut().enumerate().take(n) {
                    *v = i;
                }
                let score = |c: &Cand| c.phy_mbps as u64 * c.free_pct as u64;
                // insertion sort, best first (≤ 32 entries; the generic sort_unstable_by cost ~6 KB of image, metal
                // 2026-11-29: the ari flavour was over HBoot's load window)
                for i in 1..n {
                    let mut j = i;
                    while j > 0 && score(&cands[order[j]]) > score(&cands[order[j - 1]]) {
                        order.swap(j, j - 1);
                        j -= 1;
                    }
                }
                for i in 0..n {
                    ranked[i] = cands[order[i]].cs;
                }
                self.scan_chans = [0; SCAN_BUDGET];
                let k = scan_plan(o.allowed, o.chosen, &ranked[..n], &mut self.scan_chans);
                if k == 0 {
                    return self.evaluate(o, trigger);
                }
                self.phase = Phase::Scanning { trigger, started_s: o.now_s };
                Act::Scan(k)
            }
        }
    }
}

/// ADR 0073 G50 / G54: the regulatory country and the calibration window's local time, from the operator-signed
/// WIFI.TXT (`country=`, `utc_offset=`) resolved at boot. `in_force` is what the radio runs; `applied` is false while
/// the configured country could not be put into the radio (reported as such, never as in force).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Regulatory {
    pub decision: CountryDecision,
    pub in_force: [u8; 2],
    pub utc_offset_min: Option<i16>,
}

impl Regulatory {
    pub fn applied(&self) -> bool {
        self.in_force == self.decision.cc
    }
}

/// The image's country (the NVRAM `ccode` + the boot `country` set).
pub const IMAGE_COUNTRY: [u8; 2] = *b"RO";

static mut REG: Regulatory = Regulatory {
    decision: CountryDecision { cc: IMAGE_COUNTRY, source: CountrySource::ImageDefault, suggestion: None },
    in_force: IMAGE_COUNTRY,
    utc_offset_min: None,
};

/// Boot: the signed config's country / offset (None = not set). Returns the decision; the caller applies a country that
/// differs from the one in force with the radio down, then calls [`set_in_force`].
pub fn set_regulatory(configured: Option<[u8; 2]>, utc_offset_min: Option<i16>) -> Regulatory {
    let decision = resolve_country(configured, None, IMAGE_COUNTRY, None);
    unsafe {
        let r = &mut *core::ptr::addr_of_mut!(REG);
        r.decision = decision;
        r.utc_offset_min = utc_offset_min;
        *r
    }
}

/// The country the radio confirmed (readback) after a change.
pub fn set_in_force(cc: [u8; 2]) {
    unsafe { (*core::ptr::addr_of_mut!(REG)).in_force = cc };
}

pub fn regulatory() -> Regulatory {
    unsafe { *core::ptr::addr_of!(REG) }
}

/// BENCH ONLY (`wifi-diag`, forbidden in the shipping flavour): `wifi diag ari-to <cs>` (op 7).
#[cfg(feature = "wifi-diag")]
pub fn bench_request_to(cs: u16) -> bool {
    drv().map(|d| d.request_to(cs)).is_some()
}

/// BENCH ONLY (`wifi-diag`, forbidden in the shipping flavour): `wifi diag ari-reset` (op 10) — the metal rows' reset
/// between rows on a G59 image (a reboot no longer clears the day). Clears the 24 h count, the rollback cooldowns and
/// the fail-safe; keeps every DFS non-occupancy bar and the AriLog history; refused while busy. Every use is on the
/// console. Outer None = the driver is not running; inner None = refused (busy).
#[cfg(feature = "wifi-diag")]
pub fn bench_ari_reset(now_s: u64) -> Option<Option<(u8, u8, bool, u8)>> {
    let d = drv()?;
    let got = d.bench_reset_state(now_s);
    let recs = d.log.newest().count();
    match got {
        Some((chg, cool, held, bars)) => arch_aarch64::_print(format_args!(
            "   [ARI] bench reset: cleared {} change(s) in the last 24 h, {} rollback cooldown(s), fail-safe {}; kept {} DFS non-occupancy bar(s) and the history ({} record(s))\n",
            chg, cool, if held { "on -> off" } else { "off" }, bars, recs)),
        None => arch_aarch64::_print(format_args!("   [ARI] bench reset: refused (a scan, move or CAC is in flight, or a dated radar bar cannot be aged before the wall clock syncs)\n")),
    }
    Some(got)
}

/// BENCH ONLY (`wifi-diag`, forbidden in the shipping flavour): `wifi diag ari-window` (op 9) — the scheduled window
/// now (metal row M10: a DFS move with its CAC, only possible on the scheduled trigger with no active client).
#[cfg(feature = "wifi-diag")]
pub fn bench_scheduled_now() -> bool {
    drv().map(|d| d.bench_window_now()).is_some()
}

/// BENCH ONLY (`wifi-diag`, forbidden in the shipping flavour): `wifi diag ari-fail <secs 1..600>` (op 8) — for the
/// next `secs` seconds the move in flight reads back wrong, so ARI rolls it back (metal rows M9 / M6).
#[cfg(feature = "wifi-diag")]
pub fn bench_readback_fail(secs: u32, min_mhz: u16) -> bool {
    drv().map(|d| d.bench_fault_readback(secs, min_mhz)).is_some()
}

/// The AP loop's driver (single-threaded: the AP loop writes, the device server reads the log between iterations).
/// Zero-initialised storage + a flag, so the ~5 KB driver lives in .bss: an `Option<Driver> = None` static was placed in
/// .data and cost 5,488 B of the flat image (HBoot's load window is tight, metal 2026-11-29).
static mut DRV_MEM: core::mem::MaybeUninit<Driver> = core::mem::MaybeUninit::zeroed();
static mut DRV_ON: bool = false;

/// Install the driver (the AP loop at its first tick; the self-tests).
pub fn install(d: Driver) {
    unsafe {
        (*core::ptr::addr_of_mut!(DRV_MEM)).write(d);
        *core::ptr::addr_of_mut!(DRV_ON) = true;
    }
}

/// Remove it (the self-tests leave none behind).
pub fn uninstall() {
    unsafe { *core::ptr::addr_of_mut!(DRV_ON) = false };
}

pub fn drv() -> Option<&'static mut Driver> {
    unsafe {
        if *core::ptr::addr_of!(DRV_ON) {
            Some((*core::ptr::addr_of_mut!(DRV_MEM)).assume_init_mut())
        } else {
            None
        }
    }
}

/// `[P-aridrv]` — the driver end to end against a mock radio (QEMU): window → scan → DFS move → CAC settle → commit;
/// a bad readback → rollback via `ap_move(lkg)` → cooldown; active clients skip the window; self-heal mid-move yields;
/// no wall clock → no window; an operator request runs at once.
pub fn selftest() -> bool {
    const DAY: u64 = 86_400;
    let cs36: u16 = 42 | 0x2000 | 0xc000;
    let cs52: u16 = 58 | 0x2000 | 0xc000;
    let list = [cs36, cs52, 36 | 0x1000 | 0xc000, 40 | 0x1000 | 0xc000, 44 | 0x1000 | 0xc000, 48 | 0x1000 | 0xc000,
        52 | 0x1000 | 0xc000, 56 | 0x1000 | 0xc000, 60 | 0x1000 | 0xc000, 64 | 0x1000 | 0xc000, 1 | 0x1000, 6 | 0x1000, 11 | 0x1000];
    // three strong 80 MHz neighbours on the UNII-1 block, and 2.4 GHz busy too
    let boot = [(cs36, -50i16), (cs36, -55), (cs36, -60), (1 | 0x1000, -40), (6 | 0x1000, -40), (11 | 0x1000, -40)];
    let sun_0305 = 3 * DAY + 3 * 3600 + 300; // 1970-01-04 (a Sunday) 03:05 UTC
    let base = |now_s, utc, cur, chosen, scan| Obs {
        now_s, utc_s: utc, allowed: &list, radar_on: true, current: cur, operating_ever: true, chosen, serving: true, stations: 2,
        rx_frames: 0, active_measured: None, heal: false, scan,
    };
    // One driver at a time, in the static (a Driver carries its 64-record log: keep it off the 16 KiB stacks).
    // Aliasing rule: every `fresh()` re-installs the one static, so a reference from an earlier `fresh()` is DEAD the
    // moment the next one is taken — no row may use a driver after a later `fresh()` (code review 2026-11-30).
    fn fresh(boot: u16) -> &'static mut Driver {
        install(Driver::new(boot, 1000, CAPS_7_45_265, Profile::RESIDENTIAL, 0));
        let d = drv().unwrap();
        d.ari.release_hold(); // rows (1)-(9) test the decisions, not the G59 boot fail-safe (row 10)
        d
    }
    // (1) window → scan → move to 52/80 (DFS, clean) → CAC settle → clients back → commit
    let d = fresh(cs36);
    d.seed(&boot);
    let no_clock = d.tick(&base(1001, None, Some(cs36), cs36, ScanObs::Idle)) == Act::None;
    let a1 = d.tick(&base(1002, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle));
    let planned = matches!(a1, Act::Scan(n) if n > 0) && d.scan_chans.iter().all(|&c| c == 0 || list.contains(&c))
        && !d.scan_chans.contains(&(36 | 0x1000 | 0xc000));
    let heard: [(u16, i16); 0] = [];
    let a2 = d.tick(&base(1003, Some(sun_0305 + 1), Some(cs36), cs36, ScanObs::Done(&heard)));
    let moved = a2 == Act::Move { cs: cs52, dfs: true };
    let mut t = 1004;
    let mut commit = false;
    while t < 1004 + 200 {
        let _ = d.tick(&base(t, Some(sun_0305 + t), Some(cs52), cs52, ScanObs::Idle));
        if !d.busy() {
            commit = true;
            break;
        }
        t += 1;
    }
    let settled_after_cac = t >= 1003 + 10 + hal::DfsWatch::CAC_MAX_S;
    let logged = d.log.newest().next().is_some_and(|r| matches!(r.outcome, Outcome::Committed { .. })
        && matches!(r.verdict.decision, Decision::Change { to, .. } if to == cs52));
    let again = d.tick(&base(t + 1, Some(sun_0305 + 600), Some(cs52), cs52, ScanObs::Idle)) == Act::None; // same window: once
    let ok1 = no_clock && planned && moved && commit && settled_after_cac && logged && again;

    // (2) bad readback after the move → rollback = Move(lkg) → LKG serving → rolled back, target cooling down
    let d = fresh(cs36);
    d.seed(&boot);
    let _ = d.tick(&base(1001, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle));
    let _ = d.tick(&base(1002, Some(sun_0305), Some(cs36), cs36, ScanObs::Done(&heard)));
    let mut rb = Act::None;
    for s in 1003..1200 {
        rb = d.tick(&base(s, Some(sun_0305), Some(44 | 0x1000 | 0xc000), cs52, ScanObs::Idle)); // the firmware landed elsewhere
        if rb != Act::None {
            break;
        }
    }
    let rolled = rb == Act::Move { cs: cs36, dfs: false };
    let mut back = false;
    for s in 1200..1300 {
        let _ = d.tick(&base(s, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle));
        if !d.busy() {
            back = true;
            break;
        }
    }
    let ok2 = rolled && back && d.ari.cooling(cs52, 1300)
        && d.log.newest().next().is_some_and(|r| matches!(r.outcome, Outcome::RolledBack(Fail::Readback)));

    // (3) active clients at the window → skipped without going off-channel, recorded, not run late.
    // measured per-station counters override the RX proxy: busy RX but every station idle -> the window runs;
    // a quiet radio but two stations that sent data seconds ago -> skipped
    let m = fresh(cs36);
    m.seed(&boot);
    let mut rx2 = 0u64;
    for s in 0..61u64 {
        rx2 += 500;
        let _ = m.tick(&Obs { rx_frames: rx2, ..base(900 + s, None, Some(cs36), cs36, ScanObs::Idle) });
    }
    let idle_runs = matches!(m.tick(&Obs { rx_frames: rx2 + 500, active_measured: Some(0), ..base(1001, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle) }), Act::Scan(_));
    let q = fresh(cs36);
    q.seed(&boot);
    let busy_skips = q.tick(&Obs { active_measured: Some(2), ..base(1001, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle) }) == Act::None
        && q.log.newest().next().is_some_and(|r| r.verdict.decision == Decision::Keep(KeepWhy::ClientsActive) && r.active_clients == 2);
    let d = fresh(cs36);
    d.seed(&boot);
    let mut rx = 0u64;
    for s in 0..61u64 {
        rx += 500;
        let _ = d.tick(&Obs { rx_frames: rx, ..base(900 + s, None, Some(cs36), cs36, ScanObs::Idle) });
    }
    rx += 500;
    let skip = d.tick(&Obs { rx_frames: rx, ..base(1001, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle) });
    let ok3 = idle_runs && busy_skips && skip == Act::None && !d.busy()
        && d.log.newest().next().is_some_and(|r| r.verdict.decision == Decision::Keep(KeepWhy::ClientsActive))
        && d.tick(&Obs { rx_frames: rx, ..base(1002, Some(sun_0305 + 60), Some(cs36), cs36, ScanObs::Idle) }) == Act::None;

    // (4) an operator request runs outside the window, never into DFS (a clean UNII-3 80 MHz block on a US list wins over
    // the cleaner-looking DFS 52/80); self-heal mid-move → yield, no rollback, no penalty
    let cs155: u16 = 155 | 0x2000 | 0xc000;
    let mut us = [0u16; 18];
    us[..13].copy_from_slice(&list);
    us[13..].copy_from_slice(&[cs155, 149 | 0x1000 | 0xc000, 153 | 0x1000 | 0xc000, 157 | 0x1000 | 0xc000, 161 | 0x1000 | 0xc000]);
    let d = fresh(cs36);
    d.seed(&boot);
    d.request();
    let op = d.tick(&Obs { allowed: &us, ..base(1001, None, Some(cs36), cs36, ScanObs::Idle) });
    let mv4 = d.tick(&Obs { allowed: &us, ..base(1002, None, Some(cs36), cs36, ScanObs::Done(&heard)) });
    let y = d.tick(&Obs { allowed: &us, heal: true, ..base(1003, None, None, cs155, ScanObs::Idle) });
    let ok4 = matches!(op, Act::Scan(_)) && mv4 == Act::Move { cs: cs155, dfs: false } && y == Act::None && !d.busy()
        && d.log.newest().next().is_some_and(|r| r.trigger == Trigger::Operator && r.outcome == Outcome::Yielded(Fail::SelfHeal))
        && !d.ari.cooling(cs155, 1004);

    // (5) radar during the CAC of an ARI move into DFS → the move ends (no rollback on top), 52/80 barred 30 min
    let d = fresh(cs36);
    d.seed(&boot);
    let _ = d.tick(&base(1001, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle));
    let mv = d.tick(&base(1002, Some(sun_0305), Some(cs36), cs36, ScanObs::Done(&heard)));
    let _ = d.tick(&base(1003, Some(sun_0305), None, cs52, ScanObs::Idle));
    d.radar(cs52, cs36, 1040);
    let after = d.tick(&base(1041, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle));
    let ok5 = mv == Act::Move { cs: cs52, dfs: true } && !d.busy() && after == Act::None && d.ari.cooling(cs52, 1041)
        && !d.ari.cooling(cs52, 1040 + 1801)
        && d.log.newest().next().is_some_and(|r| r.outcome == Outcome::RolledBack(Fail::Radar));

    // (6) heqk review: nothing moves while a scan is on the air (a due rollback waits for the scan's end), and a move
    // someone else made ends ARI's move without a rollback or a penalty
    let d = fresh(cs36);
    d.seed(&boot);
    let _ = d.tick(&base(1001, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle));
    let _ = d.tick(&base(1002, Some(sun_0305), Some(cs36), cs36, ScanObs::Done(&heard)));
    let wrong = 44 | 0x1000 | 0xc000;
    let held = (1003..1200).all(|s| d.tick(&base(s, Some(sun_0305), Some(wrong), cs52, ScanObs::Running)) == Act::None);
    let rb_after = d.tick(&base(1200, Some(sun_0305), Some(wrong), cs52, ScanObs::Idle)) == Act::Move { cs: cs36, dfs: false };
    let d = fresh(cs36);
    d.seed(&boot);
    let _ = d.tick(&base(1001, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle));
    let _ = d.tick(&base(1002, Some(sun_0305), Some(cs36), cs36, ScanObs::Done(&heard)));
    let ext = d.tick(&base(1003, Some(sun_0305), Some(6 | 0x1000), 6 | 0x1000, ScanObs::Idle));
    let left_free = !d.ari.cooling(cs36, 1004) && d.ari.stability_pct(cs36) == 100;
    d.radar(cs36, 6 | 0x1000, 1005); // a stale watch "radar" on a non-DFS channel: ignored (the AP stays where it is)
    let no_false_radar = !d.ari.cooling(cs36, 1006) && d.ari.stability_pct(cs36) == 100;
    let (ev_rec, ev_out) = d.take_events();
    let events = ev_rec.is_some_and(|r| matches!(r.verdict.decision, Decision::Change { .. })) && ev_out == Some(Outcome::Yielded(Fail::External))
        && d.take_events() == (None, None) && d.last_top[0].0 != 0;
    let ok6 = held && rb_after && ext == Act::None && !d.busy() && d.ari.current == 6 | 0x1000 && !d.ari.cooling(cs52, 1004)
        && left_free && no_false_radar && events
        && d.log.newest().next().is_some_and(|r| r.outcome == Outcome::Yielded(Fail::External))
        && caps_for(b"wl0: Aug 29 2023 01:47:08 version 7.45.265 (28bca26 CY) FWID 01-b677b91b") == CAPS_7_45_265
        && caps_for(b"wl0: version 7.45.314") == CAPS_UNKNOWN && caps_for(b"garbage") == CAPS_UNKNOWN;

    // (7) G56 persistence through the real AriLog ring (arilog::append_to / for_each_in on a memory device): a committed
    // and a rolled-back change are packed, written, read back and restored into a fresh driver's log
    let ok7 = {
        const N: usize = crate::arilog::SLOTS as usize + 2;
        struct Mem {
            s: [[u8; 512]; N],
        }
        impl hal::BlockDev for Mem {
            fn block_count(&self) -> u64 {
                N as u64
            }
            fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
                *buf = *self.s.get(lba as usize).ok_or(hal::BlockErr::OutOfRange)?;
                Ok(())
            }
            fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
                *self.s.get_mut(lba as usize).ok_or(hal::BlockErr::OutOfRange)? = *buf;
                Ok(())
            }
        }
        let d = fresh(cs36);
        d.seed(&boot);
        // a committed DFS move (as in (1)) and a rolled-back one (as in (2))
        let _ = d.tick(&base(1001, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle));
        let _ = d.tick(&base(1002, Some(sun_0305), Some(cs36), cs36, ScanObs::Done(&heard)));
        for t in 1003..1200 {
            let _ = d.tick(&base(t, Some(sun_0305 + t), Some(cs52), cs52, ScanObs::Idle));
            if !d.busy() {
                break;
            }
        }
        let mut pay = [0u8; crate::arilog::PAYLOAD_MAX];
        let n1 = d.take_persist(&mut pay);
        let nothing_left = d.take_persist(&mut [0u8; crate::arilog::PAYLOAD_MAX]) == 0;
        let m = &mut Mem { s: [[0u8; 512]; N] };
        let key = crate::arilog::key_from_srk(&[0x5a; 32]);
        let wrote = n1 == CAL_REC_BYTES && crate::arilog::append_to(m, 1, &key, &pay[..n1]);
        let mut restored = 0;
        let r = fresh(cs52);
        crate::arilog::for_each_in(m, 1, &key, &mut |_, p| restored += r.restore_payload(p));
        restored == 1 && nothing_left && wrote
            && r.log.newest().next().is_some_and(|x| matches!(x.outcome, Outcome::Committed { .. })
                && matches!(x.verdict.decision, Decision::Change { to, .. } if to == cs52))
            && r.log.months().next().is_some_and(|mo| mo.changes == 1 && mo.committed == 1)
            && r.take_events().0.is_none() // a restored record is not printed again as a new decision
    };

    // (8) bench hooks for metal M9 / M6: request_to + an injected readback fault. G61: every width refused (min 0) →
    // the 80 MHz move steps down the permitted ladder (here 20 MHz: this list has no 40, which the guard skips; one
    // restart per step), then rolls back to last-known-good, the target cooling; only 80 MHz refused (the M6 row,
    // `ari-fail <s> 80`) → it steps down and commits on the narrower width. A targeted
    // DFS request is refused.
    let cs44: u16 = 44 | 0x1000 | 0xc000;
    let n40 = hal::ari::chanspec_narrower(cs36).unwrap_or(0);
    let n20 = hal::ari::chanspec_narrower(n40).unwrap_or(0);
    // drive one requested move to its end; the mock radio reports the last chanspec it was told to use
    let run8 = |min_mhz: u16| {
        let d = fresh(cs44);
        d.seed(&boot);
        d.request_to(cs36);
        d.bench_fault_readback(120, min_mhz);
        let mut moves = [0u16; 4];
        let mut k = 0;
        let mut cur = cs44;
        for t in 1001..1600 {
            if let Act::Move { cs, .. } = d.tick(&base(t, None, Some(cur), cur, ScanObs::Idle)) {
                if k < moves.len() {
                    moves[k] = cs;
                }
                k += 1;
                cur = cs;
            }
            if t > 1001 && !d.busy() {
                break;
            }
        }
        (d, moves, k)
    };
    // the regulatory list here carries no 40 MHz chanspec: the ladder skips it (guard) and steps 80 -> 20 directly
    let skips40 = n40 != 0 && n20 != 0 && !list.contains(&n40) && list.contains(&n20);
    let (d, moves, k) = run8(0);
    let rolled8 = skips40 && k == 3 && moves[..3] == [cs36, n20, cs44]
        && d.ari.cooling(cs36, 1600)
        && d.log.newest().next().is_some_and(|r| r.outcome == Outcome::RolledBack(Fail::Readback));
    if !rolled8 {
        arch_aarch64::_print(format_args!("   [P-aridrv] row 8 diag (all widths refused): moves={:?} k={} skips40={} want [{:#x},{:#x},{:#x}] outcome={:?}\n",
            moves, k, skips40, cs36, n20, cs44, d.log.newest().next().map(|r| r.outcome)));
    }
    let (d, moves, k) = run8(80);
    let stepped8 = k == 2 && moves[..2] == [cs36, n20]
        && d.log.newest().next().is_some_and(|r| matches!(r.outcome, Outcome::Committed { .. })
            && matches!(r.verdict.decision, Decision::Change { to, .. } if to == n20))
        && d.log.newest().any(|r| r.outcome == Outcome::SteppedDown(Fail::Readback));
    if !stepped8 {
        arch_aarch64::_print(format_args!("   [P-aridrv] row 8 diag (80 refused): moves={:?} k={} outcome={:?}\n",
            moves, k, d.log.newest().next().map(|r| r.outcome)));
    }
    let rolled8 = rolled8 && stepped8;
    let d = fresh(cs36);
    d.seed(&boot);
    d.request_to(cs52);
    let dfs8 = d.tick(&base(1001, None, Some(cs36), cs36, ScanObs::Idle)) == Act::None && !d.busy()
        && d.log.newest().next().is_some_and(|r| r.trigger == Trigger::Operator && r.verdict.decision == Decision::Keep(KeepWhy::NoCandidate));
    let ok8 = rolled8 && dfs8;

    // (9) bench window-now (metal M10): with no active client it runs as a due window — scan, then the DFS move with
    // its CAC, recorded as scheduled; with active clients it is skipped and recorded (the same idle gate)
    let mon = sun_0305 + 86_400; // Monday 03:05 UTC: no window is due — only window-now can run
    let dfs9 = {
        let d = fresh(cs36);
        d.seed(&boot);
        d.bench_window_now();
        let w1 = d.tick(&base(1001, Some(mon), Some(cs36), cs36, ScanObs::Idle));
        let w2 = d.tick(&base(1002, Some(mon + 1), Some(cs36), cs36, ScanObs::Done(&heard)));
        matches!(w1, Act::Scan(_)) && w2 == Act::Move { cs: cs52, dfs: true }
            && d.log.newest().next().is_some_and(|r| r.trigger == Trigger::Scheduled && r.at_s == mon + 1)
    };
    let busy9 = {
        let q = fresh(cs36);
        q.seed(&boot);
        q.bench_window_now();
        // inside the REAL window: window-now runs once, counts as the window, and the window does not re-run it
        q.tick(&Obs { active_measured: Some(2), ..base(1001, Some(sun_0305), Some(cs36), cs36, ScanObs::Idle) }) == Act::None
            && q.log.newest().next().is_some_and(|r| r.trigger == Trigger::Scheduled && r.verdict.decision == Decision::Keep(KeepWhy::ClientsActive))
            && q.tick(&base(1002, Some(sun_0305 + 60), Some(cs36), cs36, ScanObs::Idle)) == Act::None
            && q.log.seq == 1
    };
    // (10) code review 2026-11-30: (a) an ari-to arriving during a scheduled scan does not narrow that run — it keeps
    // its full candidates (here the DFS 52/80), and the operator request runs after it with its own rules; (b) no
    // clock -> window-now waits, and is dropped 60 s later; (c) seed never overruns the neighbour table
    let hijack = {
        let d = fresh(cs36);
        d.seed(&boot);
        d.bench_window_now();
        let w1 = d.tick(&base(1001, Some(mon), Some(cs36), cs36, ScanObs::Idle));
        d.request_to(44 | 0x1000 | 0xc000);
        let w2 = d.tick(&base(1002, Some(mon + 1), Some(cs36), cs36, ScanObs::Done(&heard)));
        matches!(w1, Act::Scan(_)) && w2 == Act::Move { cs: cs52, dfs: true }
    };
    let noclock = {
        let d = fresh(cs36);
        d.seed(&boot);
        d.bench_window_now();
        let a = d.tick(&base(1001, None, Some(cs36), cs36, ScanObs::Idle)) == Act::None && d.log.seq == 0;
        let b = d.tick(&base(1070, None, Some(cs36), cs36, ScanObs::Idle)) == Act::None;
        let c = d.tick(&base(1071, Some(mon), Some(cs36), cs36, ScanObs::Idle)) == Act::None && d.log.seq == 0; // dropped
        a && b && c
    };
    let seeded = {
        let d = fresh(cs36);
        let many = [(cs36, -50i16); 40];
        d.seed(&many);
        d.seed(&many); // 80 > 64: capped, no panic
        d.nn == NEIGH_N
    };
    let ok9 = dfs9 && busy9 && hijack && noclock && seeded;

    // (10) G59: the anti-oscillation state across a reboot. (a) the production constructor (no fresh(): the fail-safe
    // holds) with no clock refuses an operator move (rate_limited); (b) after a "reboot" with dated history (radar on
    // 52/80 10 min earlier, a rollback to 44/20 1 h earlier, a window 2 days earlier) the first synced second restores:
    // 52/80 barred until its non-occupancy ends, 44/20 cooling, the day spent, that window counted, the fail-safe
    // released; (c) a live radar fallback writes its own record, dated with the radar's wall time, queued for AriLog.
    let w10 = WALL_CLOCK_MIN_S + 300 * DAY; // a Tuesday, 00:00 UTC: no window due
    let held10 = {
        // the move row (8) makes (44/20 -> 36/80, a real improvement): only the fail-safe can refuse it — a worse
        // target would stop at below_min_improvement before the rate limit is consulted
        install(Driver::new(cs44, 1000, CAPS_7_45_265, Profile::RESIDENTIAL, 0));
        let d = drv().unwrap();
        d.seed(&boot);
        d.request_to(cs36);
        let _ = d.tick(&base(1001, None, Some(cs44), cs44, ScanObs::Idle));
        d.ari.held(1001) == (true, true)
            && d.log.newest().next().is_some_and(|r| r.trigger == Trigger::Operator && r.verdict.decision == Decision::Keep(KeepWhy::RateLimited))
    };
    let restored10 = {
        install(Driver::new(cs36, 1000, CAPS_7_45_265, Profile::RESIDENTIAL, 0));
        let d = drv().unwrap();
        d.seed(&boot);
        let rec = |at_s, trigger, from, to, forced, outcome| CalRecord {
            at_s, trigger, from,
            verdict: Verdict { decision: Decision::Change { to, method: Method::Restart, forced }, cur_lo: 0, cur_hi: 0, best_cs: to, best_lo: 0, best_hi: 0 },
            quality: Quality::Modelled, candidates: 1, active_clients: 0, outcome,
        };
        d.log.restore(rec(w10 - 2 * DAY, Trigger::Scheduled, cs36, cs52, false, Outcome::Committed { recover_s: 90 }));
        d.log.restore(rec(w10 - 3600, Trigger::Operator, cs36, cs44, false, Outcome::RolledBack(Fail::Readback)));
        d.log.restore(rec(w10 - 600, Trigger::Regulatory, cs52, cs36, true, Outcome::RolledBack(Fail::Radar)));
        d.set_history(true);
        let before = d.ari.held(1001) == (true, true);
        let _ = d.tick(&base(1001, Some(w10), Some(cs36), cs36, ScanObs::Idle));
        before && d.ari.held(1001) == (false, false)
            && d.ari.cooling(cs52, 1001 + 1199) && !d.ari.cooling(cs52, 1001 + 1200)
            && d.ari.cooling(cs44, 1001) && d.ari.changes_last_day(1001) == 1
            && d.last_window_utc == w10 - 2 * DAY
            && d.take_restore_note() == Some((3, 1, 2))
    };
    let radar10 = {
        let d = fresh(cs52);
        d.seed(&boot);
        let _ = d.tick(&base(1001, Some(w10), Some(cs52), cs52, ScanObs::Idle));
        d.radar(cs52, cs36, 1005);
        let mut buf = [0u8; CAL_REC_BYTES * PERSIST_PER_APPEND];
        let n = d.take_persist(&mut buf);
        d.log.newest().next().is_some_and(|r| r.at_s == w10 + 4 && r.trigger == Trigger::Regulatory && r.from == cs52
            && r.verdict.decision == Decision::Change { to: cs36, method: Method::Restart, forced: true }
            && r.outcome == Outcome::RolledBack(Fail::Radar))
            && n == CAL_REC_BYTES
            && d.ari.cooling(cs52, 1005 + DFS_NOP_S - 1)
    };
    let ok10 = held10 && restored10 && radar10;

    // (12) G63 interim (operator 2026-12-02): with the DFS block set, the same window-now that row 9 takes to the DFS
    // 52/80 does NOT choose a DFS channel (no DFS move, no DFS change recorded).
    let nodfs12 = {
        let d = fresh(cs36);
        d.seed(&boot);
        d.operator_dfs = Some(false);
        d.bench_window_now();
        let w1 = d.tick(&base(1001, Some(mon), Some(cs36), cs36, ScanObs::Idle));
        let w2 = d.tick(&base(1002, Some(mon + 1), Some(cs36), cs36, ScanObs::Done(&heard)));
        matches!(w1, Act::Scan(_)) && !matches!(w2, Act::Move { dfs: true, .. })
            && d.log.newest().next().is_some_and(|r| r.trigger == Trigger::Scheduled
                && !matches!(r.verdict.decision, Decision::Change { to, .. } if hal::chanspec_is_dfs(to)))
    };

    // (15) the owner chose channel 44: the request that moves with Auto is refused; on another channel than the chosen one
    // (the radio refused it at the start) it works as with Auto
    let fixed15 = {
        let asked = |chosen: u8| {
            let d = fresh(cs44);
            d.seed(&boot);
            d.fixed_chan = chosen;
            d.request_to(cs36);
            let moved = matches!(d.tick(&base(1001, None, Some(cs44), cs44, ScanObs::Idle)), Act::Move { .. });
            let held = d.log.newest().next().is_some_and(|r| r.verdict.decision == Decision::Keep(KeepWhy::OwnerChannel));
            (moved, held)
        };
        asked(0) == (true, false) && asked(44) == (false, true) && asked(48) == (true, false)
    };

    // (11) bench ari-reset (metal rows on a G59 image), incl. a radar seen in RAM but never persisted to AriLog: a
    // change 11 s ago spends the day and a radar bars 52/80 -> an
    // operator move is refused rate_limited; the reset reports (1 change, 0 rollback cooldowns, fail-safe off, 1 bar
    // kept), writes no record, keeps 52/80 barred, and the same request then moves; while the move is in flight a
    // reset is refused.
    let reset11 = {
        let d = fresh(cs44);
        d.seed(&boot);
        d.ari.committed(cs44, 990);
        d.radar(cs52, cs44, 995);
        d.request_to(cs36);
        let refused = d.tick(&base(1001, None, Some(cs44), cs44, ScanObs::Idle)) == Act::None
            && d.log.newest().next().is_some_and(|r| r.verdict.decision == Decision::Keep(KeepWhy::RateLimited));
        let recs = d.log.newest().count();
        let got = d.bench_reset_state(1001);
        // the radar is in RAM only: this driver never wrote AriLog, and its record is still the one entry waiting in
        // the persist queue (nothing was written) — the re-bar reads the in-RAM log, so the bar holds regardless
        let mut buf = [0u8; CAL_REC_BYTES * PERSIST_PER_APPEND];
        let unpersisted = d.take_persist(&mut buf) == CAL_REC_BYTES;
        let kept = unpersisted && d.log.newest().count() == recs && d.ari.cooling(cs52, 1001) && !d.ari.cooling(cs52, 995 + DFS_NOP_S);
        d.request_to(cs36);
        let mv = d.tick(&base(1002, None, Some(cs44), cs44, ScanObs::Idle));
        let busy_refused = d.bench_reset_state(1002).is_none();
        refused && got == Some((1, 0, false, 1)) && kept && mv == Act::Move { cs: cs36, dfs: false } && busy_refused
    };

    // (13) G63 review: no operating-channel readback this boot -> an operator request does not move (ARI halts)
    let halt13 = {
        let d = fresh(cs44);
        d.seed(&boot);
        d.request_to(cs36);
        let none = d.tick(&Obs { operating_ever: false, ..base(1001, None, Some(cs44), cs44, ScanObs::Idle) }) == Act::None && !d.busy();
        let recorded = d.log.newest().next().is_some_and(|r| r.verdict.decision == Decision::Halt(Reject::NoOperatingReadback));
        let moves = d.tick(&base(1002, None, Some(cs44), cs44, ScanObs::Idle)) == Act::Move { cs: cs36, dfs: false };
        none && recorded && moves
    };

    // (14) review 2026-12-02: a DATED radar record (wall clock) with no wall clock yet (rebooted, SNTP not synced)
    // cannot be aged, so ari-reset is refused and the bar holds; once the clock is back the reset runs and keeps it
    let reset14 = {
        let d = fresh(cs44);
        d.seed(&boot);
        let wall = WALL_CLOCK_MIN_S + 10_000_000;
        d.utc_base = Some(wall - 990);
        d.radar(cs52, cs44, 995); // dated: at = wall + 5
        d.utc_base = None; // the clock is lost (as after a reboot, before SNTP)
        let refused = d.bench_reset_state(1001).is_none();
        d.utc_base = Some(wall - 990);
        let after = d.bench_reset_state(1001).is_some_and(|(_, _, _, bars)| bars == 1) && d.ari.cooling(cs52, 1001);
        refused && after
    };

    let ok = ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9 && ok10 && reset11 && nodfs12 && halt13 && reset14 && fixed15;
    uninstall(); // the AP loop installs the real one
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }
    // the failing sub-cases FIRST (a CI log truncates the long line, heqk session 2026-11-29)
    if !ok {
        let names = ["window/scan/DFS move/commit", "rollback", "active clients skip", "operator + self-heal yield",
            "radar during CAC", "scan guard/external move/caps", "AriLog persistence", "bench request_to + readback fault",
            "bench window-now", "G59 state across a reboot", "bench ari-reset", "G63 interim: no DFS", "G63 halt without an operating readback", "ari-reset refused before the wall clock with a dated radar", "a channel the owner chose stays"];
        let flags = [ok1, ok2, ok3, ok4, ok5, ok6, ok7, ok8, ok9, ok10, reset11, nodfs12, halt13, reset14, fixed15];
        kprint!(" [P-aridrv] FAILING:");
        for (n, f) in names.iter().zip(flags) {
            if !f {
                kprint!(" ({})", n);
            }
        }
        if !ok10 {
            kprint!(" [G59 fail-safe={} restore={} radar record={}]", held10, restored10, radar10);
        }
        kprint!("\n");
    }
    kprint!(" [P-aridrv] {} — ADR 0073 ARI driver vs a mock radio: no clock -> no window={} window -> passive scan of listed chanspecs only={} -> DFS move 52/80={} -> settle past the CAC -> commit={} logged={} once per window={} | bad readback -> ap_move(lkg) -> rolled back + cooldown={} | active clients -> window skipped, recorded, not run late={} | operator request (never DFS) + self-heal mid-move -> yield, no penalty={} | radar during the CAC -> move ends, no rollback, 30-min bar={} | no move while a scan is on the air + an external move ends ARI's without rollback + capabilities keyed on the parsed firmware version (else conservative)={}\n",
        if ok { "PASS" } else { "FAIL" }, no_clock, planned, moved, commit && settled_after_cac, logged, again, ok2, ok3, ok4, ok5, ok6);
    ok
}

// Bench-only (`wifi diag ari-reset`): kept below every shipping line so no shipping panic location moves.
impl Driver {
    /// Bench (the pure part; the public entry is `bench_ari_reset`, `wifi-diag` only): clear the anti-oscillation state
    /// (24 h count, rollback cooldowns, G59 fail-safe) so the next metal row can run, then RE-BAR every radar still
    /// inside its non-occupancy period from the AriLog records — a reset never lifts a NOP bar, never touches the
    /// history. None = refused: a scan, move, CAC or verify is in flight. Some((changes, cooldowns, fail-safe, bars)).
    /// The re-bar reads the IN-RAM log, so a radar not yet persisted (or whose AriLog write failed) is still re-barred.
    /// Edge (accepted for a bench op): a radar record evicted from the 64-record in-RAM log inside its 30 min
    /// non-occupancy period (more than 64 records in 30 min) would not be re-barred.
    pub fn bench_reset_state(&mut self, now_s: u64) -> Option<(u8, u8, bool, u8)> {
        // review 2026-12-02: a DATED radar record cannot be aged before the wall clock syncs, so the re-bar below
        // would skip it after bench_reset dropped the G59 hold: refuse instead of lifting a bar inside its NOP
        if self.busy() || (self.utc_base.is_none() && self.log.newest().any(|r| r.outcome == Outcome::RolledBack(Fail::Radar) && r.at_s >= WALL_CLOCK_MIN_S)) {
            return None;
        }
        let (chg, cools, held) = self.ari.bench_reset(now_s);
        let utc_now = self.utc_base.map(|b| b + now_s);
        for r in self.log.newest() {
            if r.outcome != Outcome::RolledBack(Fail::Radar) {
                continue;
            }
            // a dated record ages against the wall clock; an undated one is this boot's (boot clock) — a previous
            // boot's undated radar cannot be aged and is not in force here either (the G59 restore skips it)
            let age = if r.at_s >= WALL_CLOCK_MIN_S { utc_now.map(|u| u.saturating_sub(r.at_s)) } else { now_s.checked_sub(r.at_s) };
            if let Some(age) = age {
                self.ari.restore_event(r, age, now_s);
            }
        }
        // distinct channels re-barred (a radar during a move has two records: the move's and its own)
        let mut seen = [0u16; 8];
        let mut bars = 0usize;
        for r in self.log.newest().filter(|r| r.outcome == Outcome::RolledBack(Fail::Radar)) {
            let Decision::Change { to, .. } = r.verdict.decision else { continue };
            let cs = if r.trigger == Trigger::Regulatory { r.from } else { to };
            if bars < seen.len() && !seen[..bars].contains(&cs) && self.ari.cooling(cs, now_s) {
                seen[bars] = cs;
                bars += 1;
            }
        }
        let bars = bars as u8;
        Some((chg, cools.saturating_sub(bars), held, bars))
    }
}
