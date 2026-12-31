// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Audit A7 / release workstream 3 — Wi-Fi field self-heal (task #60).
//!
//! One pure state machine, fed once per AP-loop iteration with progress counters; the radio side is a [`Port`]
//! (cyw43 on metal, a mock in `[P-wifiheal]`). It CLASSIFIES before it acts — a timer alone never proves a crash:
//!
//! ```text
//! congestion   credit window exhausted, deliveries queued, but tx_max (credit returned = completions) advancing -> none
//! sleep        nothing to deliver to: no associated station, or the queued head's station is in power save / gone
//!              (firmware sta_info, read once the stall passes PROBE_MS)                                             -> none
//! crash        the firmware's mailbox FWHALT counter moved (an event, not a timer)  -> diagnostics, firmware reload
//! freeze       queued + window exhausted + tx_max frozen while an AWAKE station is associated:
//!              KICK_MS -> control-frame kick, every KICK_REPEAT_MS (the metal-proven 2026-11-05 mitigation)
//!              DEAD_CTL_MS with the station probe failed, and failed again when asked once more (the control path
//!              is dead) -> diagnostics, firmware reload (no bounce: a bounce needs the control path)
//!              STAGE_MS -> diagnostics, BSS bounce (ap_stop / ap_start on the same chanspec; firmware kept)
//!              STAGE_MS again within RECUR_MS of a bounce / reload -> diagnostics, firmware reload
//! reload       at most MAX_RELOADS per budget, the 2nd no sooner than RELOAD_BACKOFF_MS after the 1st (doubling);
//!              the budget refills after BUDGET_REFILL_MS without any recovery action
//! exhausted    -> RebootOnce (record kept: the next boot knows it rebooted); in the boot after that reboot, within
//!              POST_REBOOT_WINDOW_MS -> Degrade: Wi-Fi off (WL_ON low, SDIO gated), fault surfaced, NO more resets;
//!              wired LAN + WAN + Mission Control on the management VLAN keep running
//! ```
//!
//! Diagnostics are captured and written to the crash-record page BEFORE every bounce / reload / reboot / degrade
//! (`crashrec::write_heal`): firmware hash, PMKID-fix status, trap registers, mailbox halts, SDPCM tx_seq / tx_max /
//! flow-control mask, queue depth, frames read, firmware packet counters, stall time, stations, the attempt number.
//! No key, passphrase or station address is ever recorded. The REL-08 PMKID-cache work stays separate: a reload goes
//! through the same `firmware_upload`, so the `wifi-pmkid-fix` RAM correction is re-applied exactly as at boot.

use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

pub const KICK_MS: u64 = 100;
pub const KICK_REPEAT_MS: u64 = 500;
pub const PROBE_MS: u64 = 2_000;
pub const REPROBE_MS: u64 = 10_000;
/// A confirmed freeze this long (an awake station waiting) escalates one stage.
pub const STAGE_MS: u64 = 10_000;
/// A freeze this long whose station probe FAILED (the firmware answers no control request) is confirmed by one more
/// probe; if that fails too, the firmware reload comes now. Waiting for STAGE_MS and a BSS bounce gains nothing: the
/// bounce is control requests too, and on the CM5 (2026-12-26, 26.4 h under load) it cost a 9.75 s outage where the
/// reload itself took 827 ms. Not sooner than this: three of the four stalls measured on that image ended by
/// themselves within 4.7 s, and a reload makes every station join again.
pub const DEAD_CTL_MS: u64 = 5_000;
/// After a bounce / reload: stations re-join, nothing escalates.
pub const SETTLE_MS: u64 = 5_000;
/// A freeze within this long of the last bounce / reload escalates past the bounce.
pub const RECUR_MS: u64 = 120_000;
pub const MAX_RELOADS: u8 = 2;
pub const RELOAD_BACKOFF_MS: u64 = 60_000;
pub const BUDGET_REFILL_MS: u64 = 60 * 60_000;
pub const POST_REBOOT_WINDOW_MS: u64 = 30 * 60_000;

/// Persisted flags (crash-record page).
pub const F_REBOOTED: u32 = 1;
pub const F_DEGRADED: u32 = 2;

pub const WORDS: usize = arch_aarch64::crashrec::HEAL_WORDS;
// diagnostic word layout
pub const W_CLASS: usize = 0;
pub const W_ACTION: usize = 1;
pub const W_ATTEMPT: usize = 2;
pub const W_UPTIME_S: usize = 3;
pub const W_FW_HASH: usize = 4;
pub const W_PMKID_FIX: usize = 5; // 0 not built / other firmware, 1 applied, 2 write failed
pub const W_TRAP: usize = 6; // 4 words: type, epc, lr, pc
pub const W_HALTS: usize = 10;
pub const W_TX_SEQ: usize = 11;
pub const W_TX_MAX: usize = 12;
pub const W_FC_MASK: usize = 13;
pub const W_QUEUED: usize = 14;
pub const W_RX: usize = 15;
pub const W_PKTCNT: usize = 16; // 5 words: rx_good, rx_bad, tx_good, tx_bad, rx_ocast (0 when the firmware is down)
pub const W_STALL_MS: usize = 21;
pub const W_STATIONS: usize = 22;
pub const W_COUNTS: usize = 23; // kicks (16) | bounces (8) << 16 | reloads this boot (8) << 24

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Class {
    Healthy = 0,
    Congestion = 1,
    Sleep = 2,
    Crash = 3,
    Freeze = 4,
    /// ADR 0065 S4 (design §5 escalation): the EL0 bus server faulted `BUS_FAULTS_N` times within
    /// `BUS_FAULT_WINDOW_MS` — its own restart is not recovering the bus: reload the firmware (the crash ladder).
    BusFaults = 5,
}

/// Bus-server faults within this window that escalate to a firmware reload (design §5). It was 60 s until 2026-12-31:
/// on the CM5 the chip then reported errors on its own internal bus, faults came 15 to 300 s apart, uploads fell from
/// 109 to 3 Mbit/s, and the reload that repaired it came only after 15 minutes. Runs without that error had no fault at
/// all in more than 100 hours, so the longer window costs a healthy radio nothing.
pub const BUS_FAULTS_N: usize = 3;
pub const BUS_FAULT_WINDOW_MS: u64 = 300_000;
/// Faults this close to the previous one are the SAME episode (a restart that faulted again while recovering) — metal
/// C1: one stuck CMD53 cascaded into 4 faults within seconds and, counted singly, escalated straight to a reload.
pub const BUS_EPISODE_MS: u64 = 2_000;
/// R8 (code review 2026-11-18): an episode is capped — a bus that keeps faulting every < 2 s used to be one endless
/// episode and never escalated. Past this length or this many faults, the next fault opens a new episode.
pub const BUS_EPISODE_MAX_MS: u64 = 10_000;
pub const BUS_EPISODE_MAX_FAULTS: u32 = 10;

impl Class {
    pub fn name(self) -> &'static str {
        ["healthy", "congestion", "station-sleep", "firmware-crash", "tx-freeze", "bus-faults"][self as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Action {
    None = 0,
    Kick = 1,
    BssBounce = 2,
    FirmwareReload = 3,
    RebootOnce = 4,
    Degrade = 5,
}

/// The firmware's view of the queued head's station (`sta_info`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Probe {
    Awake,
    Asleep,
    Gone,
    /// The control request failed (the control path itself is suspect): treated as a freeze.
    Failed,
    /// No unicast station at the head (broadcast / multicast): decided by the station count alone.
    Unknown,
}

/// One loop tick's progress counters.
#[derive(Clone, Copy, Default)]
pub struct Sample {
    pub now_ms: u64,
    /// Deliveries waiting for TX credit (the loop's Wi-Fi queues).
    pub queued: u32,
    pub tx_seq: u8,
    /// Advances when the firmware returns credit (= TX completions).
    pub tx_max: u8,
    pub rx_frames: u64,
    /// Associated stations (the loop's station set).
    pub stations: u8,
    /// The mailbox FWHALT counter.
    pub fw_halts: u32,
    /// Faults of the EL0 bus server (`el0srv` restarts it after each; a burst escalates here).
    pub bus_faults: u64,
}

#[derive(Clone, Copy)]
pub struct Diag {
    pub w: [u32; WORDS],
}

/// The radio side.
pub trait Port {
    /// One control frame (the firmware resumes a station's TX queue when its wl layer runs an ioctl).
    fn kick(&mut self);
    fn probe(&mut self) -> Probe;
    /// Fill the firmware-side words (hash, PMKID fix, trap registers, packet counters, flow-control mask). For a
    /// crashed firmware no control request is sent.
    fn capture(&mut self, class: Class, d: &mut Diag);
    /// Persist the record (crash-record page) — called BEFORE the action it precedes.
    fn record(&mut self, flags: u32, d: &Diag);
    fn bounce(&mut self) -> bool;
    fn reload(&mut self) -> bool;
    /// Metal: never returns (EL2-gate reset with a kind-3 crash record).
    fn reboot(&mut self, d: &Diag);
    fn degrade(&mut self);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    Run,
    Rebooting,
    Degraded,
}

pub struct Heal {
    post_reboot: bool,
    st: St,
    halts_seen: u32,
    bus_seen: u64,
    /// When the last `BUS_FAULTS_N` bus-server faults were seen (ring).
    bus_marks: [u64; BUS_FAULTS_N],
    bus_n: usize,
    /// R8: when the current episode began, and its faults so far.
    bus_ep_start: u64,
    bus_ep_faults: u32,
    last_max: Option<u8>,
    stall_since: u64,
    last_kick: u64,
    ep_kicks: u32,
    probe: Option<(Probe, u64)>,
    /// This episode's second probe (DEAD_CTL_MS) has been asked.
    dead_asked: bool,
    settle_until: u64,
    pending: Option<Class>,
    last_bounce: Option<u64>,
    last_reload: Option<u64>,
    last_action: u64,
    reloads: u8,
    pub class: Class,
    pub kicks: u32,
    pub bounces: u32,
    pub reloads_boot: u32,
    pub reload_fails: u32,
    pub last: Option<Diag>,
    /// The record the previous boot left (flags, words), for the boot log / health.
    pub prev: Option<(u32, Diag)>,
}

impl Heal {
    /// `rec` = the previous boot's record (`crashrec::take_heal`); `early_self_heal` = the previous boot ended in an
    /// early self-heal reset (`!rtwdog::self_heal_allowed()`), which also counts as "already rebooted".
    pub fn from_boot(rec: Option<(u32, [u32; WORDS])>, early_self_heal: bool) -> Heal {
        let flags = rec.map_or(0, |r| r.0);
        Heal {
            post_reboot: flags & (F_REBOOTED | F_DEGRADED) != 0 || early_self_heal,
            st: St::Run,
            halts_seen: 0,
            bus_seen: 0,
            bus_marks: [0; BUS_FAULTS_N],
            bus_n: 0,
            bus_ep_start: 0,
            bus_ep_faults: 0,
            last_max: None,
            stall_since: 0,
            last_kick: 0,
            ep_kicks: 0,
            probe: None,
            dead_asked: false,
            settle_until: 0,
            pending: None,
            last_bounce: None,
            last_reload: None,
            last_action: 0,
            reloads: 0,
            class: Class::Healthy,
            kicks: 0,
            bounces: 0,
            reloads_boot: 0,
            reload_fails: 0,
            last: None,
            prev: rec.map(|(f, w)| (f, Diag { w })),
        }
    }

    /// The FWHALT counter when the AP loop starts (halts before it are the boot's business).
    pub fn baseline(&mut self, fw_halts: u32) {
        self.halts_seen = fw_halts;
        #[cfg(feature = "wifiheal-bench")]
        {
            self.halts_seen = fw_halts.wrapping_add(bench::halts()); // the bench offset is part of the counter
        }
    }

    pub fn degraded(&self) -> bool {
        self.st == St::Degraded
    }

    fn new_episode(&mut self, s: &Sample) {
        self.last_max = Some(s.tx_max);
        self.stall_since = 0;
        self.ep_kicks = 0;
        self.probe = None;
        self.dead_asked = false;
    }

    fn recent(at: Option<u64>, now: u64) -> bool {
        at.is_some_and(|t| now.saturating_sub(t) < RECUR_MS)
    }

    /// One tick. Never blocks except inside a bounce / reload the port runs (bounded, rare).
    pub fn step<P: Port>(&mut self, s: &Sample, p: &mut P) -> Action {
        // BENCH ONLY (feature `wifiheal-bench`, never shipped): the bench trigger shapes the classifier's INPUT (a
        // synthetic persistent TX freeze, or an injected FWHALT event); everything after it — the classification and
        // the port's real kick / bounce / firmware reload / reboot / degrade — is the production path.
        #[cfg(feature = "wifiheal-bench")]
        let shaped = bench::shape(*s);
        #[cfg(feature = "wifiheal-bench")]
        let s = &shaped;
        let a = self.step_inner(s, p);
        #[cfg(feature = "wifiheal-bench")]
        bench::after(a);
        publish(self);
        a
    }

    /// BENCH ONLY: one parseable console line per ladder step, printed BEFORE the port acts (after the diagnostics
    /// line for a bounce / reload / reboot / degrade), with the loop clock so a metal check can bound the timings.
    #[cfg(feature = "wifiheal-bench")]
    fn note(&self, a: Action, c: Class, s: &Sample) {
        if bench::quiet() {
            return;
        }
        let stall = if self.stall_since == 0 { 0 } else { s.now_ms.saturating_sub(self.stall_since) };
        arch_aarch64::_print(format_args!(
            " [WIFI-HEAL] step={} class={} t_ms={} stall_ms={} kicks={} bounces={} reloads={} post_reboot={} bench={}\n",
            ["none", "kick", "bounce", "reload", "reboot", "degraded"][a as usize], c.name(), s.now_ms, stall, self.kicks, self.bounces,
            self.reloads_boot, self.in_window(s.now_ms), bench::mode_name()));
    }

    fn step_inner<P: Port>(&mut self, s: &Sample, p: &mut P) -> Action {
        if self.st != St::Run {
            return Action::None;
        }
        let now = s.now_ms;
        // the reload budget refills after a long stretch without any recovery action
        if self.reloads > 0 && self.pending.is_none() && now.saturating_sub(self.last_action) >= BUDGET_REFILL_MS {
            self.reloads = 0;
        }
        // 1. firmware crash: the mailbox FWHALT counter moved
        if s.fw_halts != self.halts_seen {
            self.halts_seen = s.fw_halts;
            self.class = Class::Crash;
            self.pending = Some(Class::Crash);
        }
        // 1b. a burst of bus-server faults (each already restarted the server): the bus itself is not recovering
        if s.bus_faults != self.bus_seen {
            self.bus_seen = s.bus_faults;
            // one mark per EPISODE: a fault within BUS_EPISODE_MS of the last one belongs to the same episode
            let last = if self.bus_n > 0 { self.bus_marks[(self.bus_n - 1) % BUS_FAULTS_N] } else { 0 };
            self.bus_ep_faults = self.bus_ep_faults.saturating_add(1);
            let capped = now.saturating_sub(self.bus_ep_start) > BUS_EPISODE_MAX_MS || self.bus_ep_faults > BUS_EPISODE_MAX_FAULTS;
            if self.bus_n == 0 || now.saturating_sub(last) > BUS_EPISODE_MS || capped {
                self.bus_marks[self.bus_n % BUS_FAULTS_N] = now;
                self.bus_n += 1;
                self.bus_ep_start = now;
                self.bus_ep_faults = 1;
            } else {
                self.bus_marks[(self.bus_n - 1) % BUS_FAULTS_N] = now; // the episode continues
            }
            let oldest = self.bus_marks[self.bus_n % BUS_FAULTS_N];
            if self.bus_n >= BUS_FAULTS_N && now.saturating_sub(oldest) <= BUS_FAULT_WINDOW_MS && self.pending.is_none() {
                self.class = Class::BusFaults;
                self.pending = Some(Class::BusFaults);
                self.bus_n = 0;
            }
        }
        if let Some(c) = self.pending {
            return self.reload(c, s, p);
        }
        if now < self.settle_until {
            self.new_episode(s);
            return Action::None;
        }
        // 2. TX progress
        let w = s.tx_max.wrapping_sub(s.tx_seq);
        let exhausted = w <= 2 || w & 0x80 != 0;
        let moved = self.last_max.is_some_and(|m| m != s.tx_max);
        if s.queued == 0 || !exhausted || moved {
            self.class = if s.queued > 0 && exhausted { Class::Congestion } else { Class::Healthy };
            self.new_episode(s);
            return Action::None;
        }
        self.last_max = Some(s.tx_max);
        if self.stall_since == 0 {
            self.stall_since = now.max(1);
        }
        let d = now.saturating_sub(self.stall_since);
        // 3. nobody to deliver to
        if s.stations == 0 {
            self.class = Class::Sleep;
            return Action::None;
        }
        // BENCH ONLY: a synthetic freeze has no real queued head to ask the firmware about (decided by the station
        // count, as for a broadcast head)
        #[cfg(feature = "wifiheal-bench")]
        if (!bench::frozen() || bench::dead()) && d >= PROBE_MS && self.probe.is_none_or(|(_, at)| now.saturating_sub(at) >= REPROBE_MS) {
            self.probe = Some((if bench::dead() { Probe::Failed } else { p.probe() }, now));
        }
        #[cfg(not(feature = "wifiheal-bench"))]
        if d >= PROBE_MS && self.probe.is_none_or(|(_, at)| now.saturating_sub(at) >= REPROBE_MS) {
            self.probe = Some((p.probe(), now));
        }
        if matches!(self.probe, Some((Probe::Asleep | Probe::Gone, _))) {
            self.class = Class::Sleep;
            return Action::None;
        }
        // 4. a persistent TX freeze with an awake station
        self.class = Class::Freeze;
        if d >= DEAD_CTL_MS && matches!(self.probe, Some((Probe::Failed, _))) {
            if !self.dead_asked {
                self.dead_asked = true;
                self.probe = Some((p.probe(), now)); #[cfg(feature = "wifiheal-bench")] if bench::dead() { self.probe = Some((Probe::Failed, now)); }
            }
            if matches!(self.probe, Some((Probe::Failed, _))) {
                return self.reload(Class::Freeze, s, p);
            }
        }
        if d >= STAGE_MS {
            if Self::recent(self.last_bounce, now) || Self::recent(self.last_reload, now) {
                return self.reload(Class::Freeze, s, p);
            }
            self.capture(Class::Freeze, Action::BssBounce, s, p, self.window_flags(now));
            self.bounces += 1;
            self.last_bounce = Some(now);
            self.last_action = now;
            #[cfg(feature = "wifiheal-bench")]
            self.note(Action::BssBounce, Class::Freeze, s);
            // A bounce that does not bring the BSS back (the firmware's control path is dead as well) is not a recovery:
            // the stations are gone and the queue drains, so the classifier would see "no station" and stop there, with
            // the radio beaconing and nothing served (REL-06 run, 2026-12-24). The reload is owed at once.
            if !p.bounce() {
                self.pending = Some(Class::Freeze);
            }
            self.settle(now);
            return Action::BssBounce;
        }
        if d >= KICK_MS && (self.ep_kicks == 0 || now.saturating_sub(self.last_kick) >= KICK_REPEAT_MS) {
            #[cfg(feature = "wifiheal-bench")]
            self.note(Action::Kick, Class::Freeze, s);
            p.kick();
            self.ep_kicks += 1;
            self.kicks += 1;
            self.last_kick = now;
            return Action::Kick;
        }
        Action::None
    }

    fn settle(&mut self, now: u64) {
        self.settle_until = now + SETTLE_MS;
        self.last_max = None;
        self.stall_since = 0;
        self.ep_kicks = 0;
        self.probe = None;
        self.dead_asked = false;
    }

    fn in_window(&self, now: u64) -> bool {
        self.post_reboot && now < POST_REBOOT_WINDOW_MS
    }

    fn window_flags(&self, now: u64) -> u32 {
        if self.in_window(now) { F_REBOOTED } else { 0 }
    }

    fn reload<P: Port>(&mut self, c: Class, s: &Sample, p: &mut P) -> Action {
        let now = s.now_ms;
        if self.reloads >= MAX_RELOADS {
            return self.terminal(c, s, p);
        }
        if let Some(t) = self.last_reload {
            if self.reloads > 0 && now.saturating_sub(t) < RELOAD_BACKOFF_MS << (self.reloads - 1) {
                self.pending = Some(c); // owed, after the backoff
                return Action::None;
            }
        }
        self.pending = None;
        self.capture(c, Action::FirmwareReload, s, p, self.window_flags(now));
        self.reloads += 1;
        self.reloads_boot += 1;
        self.last_reload = Some(now);
        self.last_action = now;
        #[cfg(feature = "wifiheal-bench")]
        self.note(Action::FirmwareReload, c, s);
        if !p.reload() {
            self.reload_fails += 1;
            self.pending = Some(c); // retried after the backoff, or terminal once the budget is spent
        }
        self.settle(now);
        Action::FirmwareReload
    }

    fn terminal<P: Port>(&mut self, c: Class, s: &Sample, p: &mut P) -> Action {
        self.pending = None;
        if self.in_window(s.now_ms) {
            self.capture(c, Action::Degrade, s, p, F_REBOOTED | F_DEGRADED);
            self.st = St::Degraded;
            #[cfg(feature = "wifiheal-bench")]
            self.note(Action::Degrade, c, s);
            p.degrade();
            return Action::Degrade;
        }
        self.capture(c, Action::RebootOnce, s, p, F_REBOOTED);
        self.st = St::Rebooting;
        #[cfg(feature = "wifiheal-bench")]
        self.note(Action::RebootOnce, c, s);
        let d = self.last.unwrap_or(Diag { w: [0; WORDS] });
        p.reboot(&d);
        Action::RebootOnce
    }

    /// Diagnostics FIRST: the loop's counters, then the firmware side, then the persisted record.
    fn capture<P: Port>(&mut self, c: Class, a: Action, s: &Sample, p: &mut P, flags: u32) {
        let mut d = Diag { w: [0; WORDS] };
        d.w[W_CLASS] = c as u32;
        d.w[W_ACTION] = a as u32;
        d.w[W_ATTEMPT] = self.reloads as u32 + 1;
        d.w[W_UPTIME_S] = (s.now_ms / 1000) as u32;
        d.w[W_HALTS] = s.fw_halts;
        d.w[W_TX_SEQ] = s.tx_seq as u32;
        d.w[W_TX_MAX] = s.tx_max as u32;
        d.w[W_QUEUED] = s.queued;
        d.w[W_RX] = s.rx_frames as u32;
        d.w[W_STALL_MS] = if self.stall_since == 0 { 0 } else { s.now_ms.saturating_sub(self.stall_since) as u32 };
        d.w[W_STATIONS] = s.stations as u32;
        d.w[W_COUNTS] = self.kicks.min(0xffff) | (self.bounces.min(0xff) << 16) | (self.reloads_boot.min(0xff) << 24);
        p.capture(c, &mut d);
        p.record(flags, &d);
        self.last = Some(d);
    }
}

pub fn class_name(c: u32) -> &'static str {
    ["healthy", "congestion", "station-sleep", "firmware-crash", "tx-freeze"].get(c as usize).copied().unwrap_or("?")
}

/// One console line for a diagnostic record (`flags` = the persisted flags, 0 when printing a live capture).
pub fn print_diag(tag: &str, flags: u32, d: &Diag) {
    let w = &d.w;
    arch_aarch64::_print(format_args!(
        "{}: flags={} class={} action={} attempt={} uptime={}s fw_hash={:#010x} pmkid_fix={} trap type={:#x} epc={:#010x} lr={:#010x} pc={:#010x} halts={} tx_seq={} tx_max={} fc_mask={:#04x} queued={} rx_frames={} pktcnts={:?} stall={}ms stations={} kicks={} bounces={} reloads={}\n",
        tag, flags, class_name(w[W_CLASS]), w[W_ACTION], w[W_ATTEMPT], w[W_UPTIME_S], w[W_FW_HASH], w[W_PMKID_FIX], w[W_TRAP], w[W_TRAP + 1], w[W_TRAP + 2], w[W_TRAP + 3],
        w[W_HALTS], w[W_TX_SEQ], w[W_TX_MAX], w[W_FC_MASK], w[W_QUEUED], w[W_RX], &w[W_PKTCNT..W_PKTCNT + 5], w[W_STALL_MS], w[W_STATIONS],
        w[W_COUNTS] & 0xffff, (w[W_COUNTS] >> 16) & 0xff, w[W_COUNTS] >> 24));
}

static mut BOOT_REC: Option<(u32, [u32; WORDS])> = None;

/// Early at boot (next to the crash record): take the Wi-Fi recovery record the previous boot left, once.
#[cfg(feature = "cm5")]
pub fn take_at_boot() {
    let r = arch_aarch64::crashrec::take_heal();
    if let Some((f, w)) = r {
        print_diag(" [WIFI-HEAL] previous boot's recovery record", f, &Diag { w });
    }
    unsafe { *core::ptr::addr_of_mut!(BOOT_REC) = r };
}

pub fn boot_record() -> Option<(u32, [u32; WORDS])> {
    unsafe { *core::ptr::addr_of!(BOOT_REC) }
}

// --- the published status (/api/health "wifi_heal", the heartbeat) ---
static ST: AtomicU32 = AtomicU32::new(0); // 0 ok, 1 recovering, 2 degraded, 3 rebooting
static CLASS: AtomicU32 = AtomicU32::new(0);
static COUNTS: AtomicU32 = AtomicU32::new(0); // W_COUNTS layout
static FLAGS: AtomicU32 = AtomicU32::new(0); // bit0 post-reboot boot, bit1 previous boot left a record

fn publish(h: &Heal) {
    let st = match h.st {
        St::Degraded => 2,
        St::Rebooting => 3,
        St::Run if h.pending.is_some() || matches!(h.class, Class::Crash | Class::Freeze | Class::BusFaults) => 1,
        St::Run => 0,
    };
    ST.store(st, Relaxed);
    CLASS.store(h.class as u32, Relaxed);
    COUNTS.store(h.kicks.min(0xffff) | (h.bounces.min(0xff) << 16) | (h.reloads_boot.min(0xff) << 24), Relaxed);
    FLAGS.store(h.post_reboot as u32 | (h.prev.is_some() as u32) << 1, Relaxed);
}

/// Why Wi-Fi is off since power-on (boot degraded): the serve loop runs without the radio. `/api/health` "wifi_boot".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BootFault {
    /// The chip did not identify as a CYW43455 on the SDIO bus.
    NoChip = 1,
    /// The chip is there but its firmware did not start (F2 never ready).
    FirmwareNotStarted = 2,
    /// The firmware started but the control path did not answer.
    NoControl = 3,
    /// The radio is up but the AP could not be started twice.
    ApStartFailed = 4,
    /// The chip's vendor files (firmware / NVRAM / CLM) are missing from the boot partition or were refused
    /// (ADR 0067 L0.1, `fwfiles` builds; which one and why is `/api/health` "wifi_files").
    VendorFiles = 5,
    /// There is no Wi-Fi password: no signed WIFI.TXT and no device key to derive the setup password from. The access
    /// point never runs open and never with a shared password, so it stays off.
    NoCredential = 6,
}

impl BootFault {
    pub fn name(self) -> &'static str {
        match self {
            BootFault::NoChip => "no-chip",
            BootFault::FirmwareNotStarted => "firmware-not-started",
            BootFault::NoControl => "no-control",
            BootFault::ApStartFailed => "ap-start-failed",
            BootFault::VendorFiles => "vendor-files",
            BootFault::NoCredential => "no-credential",
        }
    }
    pub fn text(self) -> &'static str {
        match self {
            BootFault::NoChip => "the Wi-Fi chip did not answer at power-on",
            BootFault::FirmwareNotStarted => "the Wi-Fi firmware did not start",
            BootFault::NoControl => "the Wi-Fi firmware started but does not answer control requests",
            BootFault::ApStartFailed => "the access point could not be started",
            BootFault::VendorFiles => "the Wi-Fi chip's vendor files are missing or were refused",
            BootFault::NoCredential => "no Wi-Fi password is set and this device has no key of its own to make one",
        }
    }
}

static BOOT_FAULT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

pub fn set_boot_fault(f: BootFault) {
    BOOT_FAULT.store(f as u8, core::sync::atomic::Ordering::Relaxed);
}

/// "ok", or the name of the fault that left Wi-Fi off since power-on.
pub fn boot_fault_name() -> &'static str {
    match BOOT_FAULT.load(core::sync::atomic::Ordering::Relaxed) {
        1 => BootFault::NoChip.name(),
        2 => BootFault::FirmwareNotStarted.name(),
        3 => BootFault::NoControl.name(),
        4 => BootFault::ApStartFailed.name(),
        5 => BootFault::VendorFiles.name(),
        6 => BootFault::NoCredential.name(),
        _ => "ok",
    }
}

/// (state name, last class name, kicks, bounces, reloads this boot, post-reboot boot)
pub fn status() -> (&'static str, &'static str, u32, u32, u32, bool) {
    let c = COUNTS.load(Relaxed);
    let class = match CLASS.load(Relaxed) {
        1 => Class::Congestion,
        2 => Class::Sleep,
        3 => Class::Crash,
        4 => Class::Freeze,
        5 => Class::BusFaults,
        _ => Class::Healthy,
    };
    (
        ["ok", "recovering", "degraded: Wi-Fi off after a failed recovery (wired LAN, WAN and management keep running)", "rebooting"][ST.load(Relaxed).min(3) as usize],
        class.name(),
        c & 0xffff,
        (c >> 16) & 0xff,
        c >> 24,
        FLAGS.load(Relaxed) & 1 != 0,
    )
}

/// BENCH ONLY (cargo feature `wifiheal-bench`; forbidden in the shipping flavour by tools/ci/shipping_guard.py): the
/// metal trigger for the self-heal ladder. It changes the classifier's INPUT only — never the actions:
///   freeze       a synthetic persistent TX freeze: the credit window held exhausted (tx_max == tx_seq, latched), a
///                delivery queued and an awake station waiting — until `clear`. The real ladder runs: kick -> BSS
///                bounce -> firmware reload -> 2nd reload after the backoff -> the ONE reboot (or Degrade in the boot
///                after that reboot).
///   freeze-once  the same, cleared automatically by the first firmware reload (proves reload -> BSS serve-ready ->
///                stations re-join without walking on to the reboot).
///   fwhalt       one FWHALT event added to the mailbox counter the classifier reads: the firmware-crash branch.
///   busfaults    three faults of the bus server at the distances seen on the CM5 on 2026-12-31 (now, +85 s, +100 s): the
///                third one is the firmware reload.
///   clear        stop the synthetic freeze (an injected FWHALT count stays: the counter only grows).
/// Driven over the web console (`POST /api/hsh`, `wifi heal-test …`, an owner-signed HQMGMT1 envelope per change).
#[cfg(feature = "wifiheal-bench")]
pub mod bench {
    use super::{Action, Sample};
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};

    pub const OP_FREEZE: u64 = 1;
    pub const OP_FREEZE_ONCE: u64 = 2;
    pub const OP_FWHALT: u64 = 3;
    pub const OP_CLEAR: u64 = 4; pub const OP_PANIC: u64 = 5; pub const OP_FREEZE_DEAD: u64 = 6; pub const OP_BUSFAULTS: u64 = 7; // freeze-dead: freeze-once with every station probe failing (a dead control path, #2970); then // panic: one deliberate kernel panic a second later (F-07's restart ladder)

    /// 0 off, 1 freeze (until clear), 2 freeze-once (cleared by the first firmware reload)
    static MODE: AtomicU32 = AtomicU32::new(0);
    /// injected FWHALT events (monotonic: added to the mailbox counter)
    static HALTS: AtomicU32 = AtomicU32::new(0);
    /// 0 = no freeze engaged, else 0x100 | the tx_seq the freeze holds
    static LATCH: AtomicU32 = AtomicU32::new(0);
    /// changes requested / changes announced on the console by the loop
    static GEN: AtomicU32 = AtomicU32::new(0);
    static SHOWN: AtomicU32 = AtomicU32::new(0);
    static QUIET: AtomicBool = AtomicBool::new(false); pub static PANIC: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0); // 0 off, 1 asked, else the time (ms)

    /// When each bus-server fault of `busfaults` comes, after its first tick.
    pub const BUS_AT_MS: [u64; 3] = [0, 85_000, 100_000];
    /// 0 off, 1 asked, else the time of the first fault; and the faults of the runs before (the counter only grows)
    static BUS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    static BUS_DONE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

    /// The injected bus-server faults up to `now`.
    pub fn bus_faults(now: u64) -> u64 {
        let t = match BUS.load(Relaxed) {
            0 => return BUS_DONE.load(Relaxed),
            1 => {
                BUS.store(now.max(2), Relaxed);
                now
            }
            t => t,
        };
        let n = BUS_AT_MS.iter().filter(|&&d| now.saturating_sub(t) >= d).count();
        if n == BUS_AT_MS.len() {
            BUS.store(0, Relaxed);
            return BUS_DONE.fetch_add(n as u64, Relaxed) + n as u64;
        }
        BUS_DONE.load(Relaxed) + n as u64
    }

    /// The command word for an op (the hsh command and hq-upload.py use the same codes as the envelope `arg`).
    pub fn op_code(w: &[u8]) -> Option<u64> {
        Some(match w {
            b"freeze" => OP_FREEZE,
            b"freeze-once" => OP_FREEZE_ONCE,
            b"fwhalt" => OP_FWHALT,
            b"clear" => OP_CLEAR, b"panic" => OP_PANIC, b"freeze-dead" => OP_FREEZE_DEAD, b"busfaults" => OP_BUSFAULTS,
            _ => return None,
        })
    }

    pub fn set(op: u64) -> bool {
        match op {
            OP_FREEZE => MODE.store(1, Relaxed),
            OP_FREEZE_ONCE => MODE.store(2, Relaxed), OP_FREEZE_DEAD => MODE.store(3, Relaxed),
            OP_FWHALT => {
                HALTS.fetch_add(1, Relaxed);
            }
            OP_CLEAR => MODE.store(0, Relaxed), OP_PANIC => PANIC.store(1, Relaxed), OP_BUSFAULTS => BUS.store(1, Relaxed),
            _ => return false,
        }
        GEN.fetch_add(1, Relaxed);
        true
    }

    pub fn dead() -> bool { MODE.load(Relaxed) == 3 } pub fn panic_due(now: u64) -> bool { match PANIC.load(Relaxed) { 0 => false, 1 => { PANIC.store(now.max(2), Relaxed); false } t => now >= t + 1000 } } /* a second after the first tick that saw it: the reply leaves first */ pub fn frozen() -> bool {
        MODE.load(Relaxed) != 0
    }
    pub fn halts() -> u32 {
        HALTS.load(Relaxed)
    }
    pub fn mode_name() -> &'static str {
        ["off", "freeze", "freeze-once", "freeze-dead"][MODE.load(Relaxed).min(3) as usize]
    }
    pub fn quiet() -> bool {
        QUIET.load(Relaxed)
    }

    /// The classifier input with the injection applied.
    pub fn shape(mut s: Sample) -> Sample {
        s.bus_faults += bus_faults(s.now_ms); s.fw_halts = s.fw_halts.wrapping_add(HALTS.load(Relaxed)); if panic_due(s.now_ms) { panic!("wifi heal-test panic: deliberate panic asked for by the owner (bench build)") }
        if MODE.load(Relaxed) == 0 {
            LATCH.store(0, Relaxed);
        } else {
            let l = LATCH.load(Relaxed);
            let seq = if l == 0 {
                LATCH.store(0x100 | s.tx_seq as u32, Relaxed);
                s.tx_seq
            } else {
                l as u8
            };
            s.tx_seq = seq;
            s.tx_max = seq; // credit window 0, completions frozen
            s.queued = s.queued.max(1);
            s.stations = s.stations.max(1);
        }
        let g = GEN.load(Relaxed);
        if g != SHOWN.load(Relaxed) {
            SHOWN.store(g, Relaxed);
            if !quiet() {
                arch_aarch64::_print(format_args!(" [WIFI-HEAL] bench injection applied: mode={} injected_fwhalts={} t_ms={}\n",
                    mode_name(), HALTS.load(Relaxed), s.now_ms));
            }
        }
        s
    }

    /// After a step: `freeze-once` ends with the first firmware reload.
    pub fn after(a: Action) {
        if a == Action::FirmwareReload && MODE.load(Relaxed) >= 2 {
            MODE.store(0, Relaxed);
            GEN.fetch_add(1, Relaxed);
            SHOWN.store(GEN.load(Relaxed), Relaxed);
            if !quiet() {
                arch_aarch64::_print(format_args!(" [WIFI-HEAL] bench freeze-once cleared by the firmware reload\n"));
            }
        }
    }

    /// [P-wifiheal] only: silence the console lines and restore the state afterwards.
    pub fn selftest_enter() -> (u32, u32, u32, u32) {
        QUIET.store(true, Relaxed);
        (MODE.load(Relaxed), HALTS.load(Relaxed), LATCH.load(Relaxed), GEN.load(Relaxed))
    }
    pub fn selftest_leave(saved: (u32, u32, u32, u32)) {
        MODE.store(saved.0, Relaxed);
        HALTS.store(saved.1, Relaxed);
        LATCH.store(saved.2, Relaxed);
        GEN.store(saved.3, Relaxed);
        SHOWN.store(saved.3, Relaxed);
        QUIET.store(false, Relaxed);
        BUS.store(0, Relaxed);
        BUS_DONE.store(0, Relaxed);
    }
}

/// Associated stations (the loop's view: ASSOC_IND adds, DEAUTH / DISASSOC removes). As many as `max_clients` allows:
/// with a shorter list a station past its end is not known as one, and a wired frame with its address is served as it.
pub struct StaSet {
    m: [[u8; 6]; StaSet::MAX],
    n: usize,
}

impl StaSet {
    pub const MAX: usize = 64;
    pub const fn new() -> StaSet {
        StaSet { m: [[0; 6]; StaSet::MAX], n: 0 }
    }
    pub fn add(&mut self, mac: &[u8; 6]) {
        if !self.m[..self.n].contains(mac) && self.n < self.m.len() {
            self.m[self.n] = *mac;
            self.n += 1;
        }
    }
    pub fn remove(&mut self, mac: &[u8; 6]) {
        if let Some(i) = self.m[..self.n].iter().position(|x| x == mac) {
            self.m[i] = self.m[self.n - 1];
            self.n -= 1;
        }
    }
    pub fn clear(&mut self) {
        self.n = 0;
    }
    pub fn len(&self) -> u8 {
        self.n as u8
    }
    /// The associated stations' addresses (ADR 0073: ARI reads each one's link counters).
    pub fn macs(&self) -> &[[u8; 6]] {
        &self.m[..self.n]
    }
}

// ---------------------------------------------------------------- [P-wifiheal]

struct Mock {
    log: [u8; 160],
    at: [u64; 160],
    n: usize,
    probe: Probe,
    reload_ok: bool,
    bounce_ok: bool,
    flags: [u32; 16],
    nrec: usize,
    recorded_class: u32,
}

impl Mock {
    fn new(probe: Probe) -> Mock {
        Mock { log: [0; 160], at: [0; 160], n: 0, probe, reload_ok: true, bounce_ok: true, flags: [0; 16], nrec: 0, recorded_class: 99 }
    }
    fn push(&mut self, c: u8) {
        if self.n < self.log.len() {
            self.log[self.n] = c;
            self.at[self.n] = NOW.load(Relaxed) as u64;
            self.n += 1;
        }
    }
    fn calls(&self) -> &[u8] {
        &self.log[..self.n]
    }
    fn count(&self, c: u8) -> usize {
        self.calls().iter().filter(|&&x| x == c).count()
    }
    fn first(&self, c: u8) -> Option<usize> {
        self.calls().iter().position(|&x| x == c)
    }
    /// Every heavy action is preceded by capture ('c') then record ('r').
    fn diag_first(&self) -> bool {
        self.calls().iter().enumerate().all(|(i, &x)| !b"bLRD".contains(&x) || (i >= 2 && self.log[i - 2] == b'c' && self.log[i - 1] == b'r'))
    }
    /// The times (ms) of the calls `c`.
    fn times(&self, c: u8, out: &mut [u64]) -> usize {
        let mut k = 0;
        for i in 0..self.n {
            if self.log[i] == c && k < out.len() {
                out[k] = self.at[i];
                k += 1;
            }
        }
        k
    }
}

static NOW: AtomicU32 = AtomicU32::new(0);

impl Port for Mock {
    fn kick(&mut self) {
        self.push(b'k');
    }
    fn probe(&mut self) -> Probe {
        self.push(b'p');
        self.probe
    }
    fn capture(&mut self, class: Class, d: &mut Diag) {
        self.push(b'c');
        d.w[W_FW_HASH] = 0xfeed_f00d;
        self.recorded_class = class as u32;
    }
    fn record(&mut self, flags: u32, d: &Diag) {
        self.push(b'r');
        if self.nrec < self.flags.len() {
            self.flags[self.nrec] = flags;
            self.nrec += 1;
        }
        let _ = d;
    }
    fn bounce(&mut self) -> bool {
        self.push(b'b');
        self.bounce_ok
    }
    fn reload(&mut self) -> bool {
        self.push(b'L');
        self.reload_ok
    }
    fn reboot(&mut self, _d: &Diag) {
        self.push(b'R');
    }
    fn degrade(&mut self) {
        self.push(b'D');
    }
}

/// Run `h` from `t0` to `t1` ms in 50-ms ticks; `f` shapes each sample.
fn run(h: &mut Heal, m: &mut Mock, t0: u64, t1: u64, f: &mut dyn FnMut(u64, &mut Sample)) {
    let mut t = t0;
    while t <= t1 {
        let mut s = Sample { now_ms: t, queued: 8, tx_seq: 40, tx_max: 40, rx_frames: 100, stations: 1, fw_halts: 0, bus_faults: 0 };
        f(t, &mut s);
        NOW.store(t as u32, Relaxed);
        let _ = h.step(&s, m);
        t += 50;
    }
}

fn near(t: u64, want: u64) -> bool {
    t >= want && t <= want + 100
}

pub fn selftest() -> bool {
    let heap0 = crate::heap::used();
    // 1. congestion: window exhausted, deliveries queued, but completions (tx_max) advance every tick -> nothing
    let mut h = Heal::from_boot(None, false);
    let mut m = Mock::new(Probe::Awake);
    run(&mut h, &mut m, 1_000, 200_000, &mut |t, s| {
        s.tx_max = (t / 50) as u8;
        s.tx_seq = s.tx_max.wrapping_sub(1);
    });
    let congestion = m.n == 0 && h.class == Class::Congestion;
    // 2. no station associated: a frozen window is not a fault -> nothing, not even a kick
    let mut h = Heal::from_boot(None, false);
    let mut m = Mock::new(Probe::Awake);
    run(&mut h, &mut m, 1_000, 200_000, &mut |_, s| s.stations = 0);
    let nosta = m.n == 0 && h.class == Class::Sleep;
    // 3. the queued head's station is in power save (or gone): kicks until the probe says so, then NO recovery
    let mut sleep = true;
    for pr in [Probe::Asleep, Probe::Gone] {
        let mut h = Heal::from_boot(None, false);
        let mut m = Mock::new(pr);
        run(&mut h, &mut m, 1_000, 200_000, &mut |_, _| {});
        sleep &= h.class == Class::Sleep && m.count(b'b') + m.count(b'L') + m.count(b'R') + m.count(b'D') + m.count(b'c') == 0
            && m.count(b'k') == 4 && m.count(b'p') >= 2;
    }
    // 4. a persistent freeze with an awake station: kick (100 ms, every 500 ms) -> bounce at 10 s -> reload at
    //    10 + 5 (settle) + 10 = 25 s -> reload #2 only after the 60-s backoff (85 s) -> budget spent -> RebootOnce
    //    (at 85 + 5 + 10 = 100 s); nothing after it
    let mut h = Heal::from_boot(None, false);
    let mut m = Mock::new(Probe::Awake);
    run(&mut h, &mut m, 1_000, 400_000, &mut |_, _| {});
    let mut kt = [0u64; 4];
    let nk = m.times(b'k', &mut kt);
    let mut bt = [0u64; 4];
    let mut lt = [0u64; 4];
    let mut rt = [0u64; 4];
    let (nb, nl, nr) = (m.times(b'b', &mut bt), m.times(b'L', &mut lt), m.times(b'R', &mut rt));
    let ladder = nk >= 4 && near(kt[0], 1_100) && near(kt[1], 1_600) && nb == 1 && near(bt[0], 11_000) && nl == 2
        && near(lt[0], 26_000) && near(lt[1], 86_000) && nr == 1 && near(rt[0], 101_000) && m.count(b'D') == 0
        && m.first(b'b') < m.first(b'L') && m.first(b'L') < m.first(b'R');
    let diag = m.diag_first() && m.nrec == 4 && m.flags[..3] == [0, 0, 0] && m.flags[3] == F_REBOOTED
        && h.last.is_some_and(|d| d.w[W_CLASS] == Class::Freeze as u32 && d.w[W_ACTION] == Action::RebootOnce as u32
            && d.w[W_ATTEMPT] == 3 && d.w[W_QUEUED] == 8 && d.w[W_TX_SEQ] == 40 && d.w[W_FW_HASH] == 0xfeed_f00d
            && d.w[W_STATIONS] == 1 && d.w[W_COUNTS] >> 24 == 2);
    let once = h.step(&Sample { now_ms: 500_000, queued: 8, tx_seq: 40, tx_max: 40, rx_frames: 0, stations: 1, fw_halts: 9, bus_faults: 0 }, &mut m) == Action::None
        && m.count(b'R') == 1;
    // 4b. the bounce does NOT bring the BSS back, the stations are gone and the queue is empty afterwards (what the
    //     classifier alone reads as "no station"): the firmware reload follows on the next tick, once, and it is enough
    let mut hb = Heal::from_boot(None, false);
    let mut mb = Mock::new(Probe::Awake);
    mb.bounce_ok = false;
    run(&mut hb, &mut mb, 1_000, 200_000, &mut |t, s| {
        if t > 11_000 {
            s.stations = 0;
            s.queued = 0;
        }
    });
    let mut blt = [0u64; 4];
    let failed_bounce = mb.count(b'b') == 1 && mb.times(b'L', &mut blt) == 1 && blt[0] > 11_000 && blt[0] < 12_000 && mb.count(b'R') + mb.count(b'D') == 0
        && mb.first(b'b') < mb.first(b'L') && mb.recorded_class == Class::Freeze as u32;
    // 5. the boot after that reboot: the same failure within the window -> Degrade, Wi-Fi off, NO reset, ever
    let rec = Some((F_REBOOTED, h.last.map_or([0; WORDS], |d| d.w)));
    let mut h2 = Heal::from_boot(rec, false);
    let mut m2 = Mock::new(Probe::Awake);
    run(&mut h2, &mut m2, 1_000, 30 * 60_000 + 60_000, &mut |_, _| {});
    let mut m2h = Mock::new(Probe::Awake); // a firmware halt while degraded: still nothing
    let _ = h2.step(&Sample { now_ms: 40 * 60_000, queued: 8, tx_seq: 40, tx_max: 40, rx_frames: 0, stations: 1, fw_halts: 7, bus_faults: 0 }, &mut m2h);
    let degrade = h2.degraded() && m2.count(b'D') == 1 && m2.count(b'R') == 0 && m2h.n == 0 && m2.diag_first()
        && m2.flags[m2.nrec - 1] == F_REBOOTED | F_DEGRADED && h2.prev.is_some_and(|(f, d)| f == F_REBOOTED && d.w[W_ACTION] == 4);
    // ...an early self-heal reset by the previous boot counts as "already rebooted" too
    let mut h3 = Heal::from_boot(None, true);
    let mut m3 = Mock::new(Probe::Failed); // the control path itself failing is a freeze, not a sleep
    run(&mut h3, &mut m3, 1_000, 200_000, &mut |_, _| {});
    let early = h3.degraded() && m3.count(b'R') == 0 && m3.count(b'D') == 1;
    // ...and after the window a new incident is a new incident (one reboot again, never a loop: the next boot degrades)
    let mut h4 = Heal::from_boot(Some((F_REBOOTED, [0; WORDS])), false);
    let mut m4 = Mock::new(Probe::Awake);
    run(&mut h4, &mut m4, 31 * 60_000, 31 * 60_000 + 200_000, &mut |_, _| {});
    let later = m4.count(b'R') == 1 && m4.count(b'D') == 0;
    // 6. firmware crash (mailbox FWHALT, no queue needed): diagnostics then reload at once; a failed reload is retried
    //    after the 60-s backoff; a halt once the budget is spent -> RebootOnce
    let mut h5 = Heal::from_boot(None, false);
    let mut m5 = Mock::new(Probe::Awake);
    m5.reload_ok = false;
    run(&mut h5, &mut m5, 1_000, 1_000, &mut |_, s| {
        s.queued = 0;
        s.fw_halts = 1;
    });
    let crash1 = m5.calls() == b"crL" && m5.recorded_class == Class::Crash as u32 && h5.class == Class::Crash;
    m5.reload_ok = true;
    run(&mut h5, &mut m5, 1_050, 200_000, &mut |t, s| {
        s.queued = 0;
        s.fw_halts = if t >= 100_000 { 2 } else { 1 };
    });
    let (mut lt5, mut rt5) = ([0u64; 4], [0u64; 2]);
    let (nl5, nr5) = (m5.times(b'L', &mut lt5), m5.times(b'R', &mut rt5));
    let crash2 = nl5 == 2 && near(lt5[1], 61_000) && nr5 == 1 && near(rt5[0], 100_000) && h5.reload_fails == 1 && m5.diag_first();
    // 7. the reload budget refills after an hour without any recovery action
    let mut h6 = Heal::from_boot(None, false);
    let mut m6 = Mock::new(Probe::Awake);
    for (t, n) in [(1_000u64, 1u32), (70_000, 2), (70_000 + 3_700_000, 3)] {
        run(&mut h6, &mut m6, t, t, &mut |_, s| {
            s.queued = 0;
            s.fw_halts = n;
        });
    }
    let refill = m6.count(b'L') == 3 && m6.count(b'R') == 0;
    // 7b. ADR 0065 S4 escalation: 3 bus-server faults within 5 min -> one firmware reload (class bus-faults); the same 3
    //     faults 200 s apart -> nothing (each restart of the bus server recovered on its own)
    let mut h7 = Heal::from_boot(None, false);
    let mut m7 = Mock::new(Probe::Awake);
    run(&mut h7, &mut m7, 1_000, 30_000, &mut |t, s| {
        s.queued = 0;
        s.bus_faults = if t >= 20_000 { 3 } else if t >= 10_000 { 2 } else if t >= 2_000 { 1 } else { 0 };
    });
    let bus_burst = m7.count(b'L') == 1 && m7.recorded_class == Class::BusFaults as u32;
    let mut h8 = Heal::from_boot(None, false);
    let mut m8 = Mock::new(Probe::Awake);
    run(&mut h8, &mut m8, 1_000, 460_000, &mut |t, s| {
        s.queued = 0;
        s.bus_faults = if t >= 402_000 { 3 } else if t >= 202_000 { 2 } else if t >= 2_000 { 1 } else { 0 };
    });
    // the first three faults of the CM5 on 2026-12-31, at their distances (85 s and 15 s): the third one reloads
    let mut h8m = Heal::from_boot(None, false);
    let mut m8m = Mock::new(Probe::Awake);
    run(&mut h8m, &mut m8m, 1_000, 101_000, &mut |t, s| {
        s.queued = 0;
        s.bus_faults = if t >= 87_000 { 2 } else if t >= 2_000 { 1 } else { 0 };
    });
    let bus_wait = m8m.count(b'L') == 0;
    run(&mut h8m, &mut m8m, 101_100, 110_000, &mut |t, s| {
        s.queued = 0;
        s.bus_faults = if t >= 102_000 { 3 } else { 2 };
    });
    let bus_seen_on_metal = bus_wait && m8m.count(b'L') == 1 && m8m.recorded_class == Class::BusFaults as u32;
    let bus_spread = m8.count(b'L') == 0 && m8.count(b'R') == 0 && bus_seen_on_metal;
    // a cascade (4 faults within 1.5 s, one stuck CMD53) is ONE episode: no reload
    let mut h9 = Heal::from_boot(None, false);
    let mut m9 = Mock::new(Probe::Awake);
    run(&mut h9, &mut m9, 1_000, 30_000, &mut |t, s| {
        s.queued = 0;
        s.bus_faults = if t >= 2_500 { 4 } else if t >= 2_000 { 3 } else if t >= 1_500 { 2 } else if t >= 1_200 { 1 } else { 0 };
    });
    let bus_cascade = m9.count(b'L') == 0;
    // R8: a bus faulting steadily every 1 s (each restart "recovering" in between) escalates — it used to be one endless
    // episode that never reloaded
    let mut h10 = Heal::from_boot(None, false);
    let mut m10 = Mock::new(Probe::Awake);
    run(&mut h10, &mut m10, 1_000, 60_000, &mut |t, s| {
        s.queued = 0;
        s.bus_faults = if t >= 2_000 { (t - 1_000) / 1_000 } else { 0 };
    });
    let bus_steady = m10.count(b'L') >= 1 && m10.recorded_class == Class::BusFaults as u32;
    // 8. the record format: written, taken once, a flipped word never reads back
    let record = arch_aarch64::crashrec::heal_selftest();
    // 9. the station set; the published status; no heap use by any of it
    let mut ss = StaSet::new();
    ss.add(&[2, 0, 0, 0, 0, 1]);
    ss.add(&[2, 0, 0, 0, 0, 1]);
    ss.add(&[2, 0, 0, 0, 0, 2]);
    ss.remove(&[2, 0, 0, 0, 0, 1]);
    let mut sta = ss.len() == 1;
    // full: the last of `max_clients` (1..64) stations is known, one more is not added
    for k in 0..=StaSet::MAX as u8 {
        ss.add(&[2, 0, 0, 0, 1, k]);
    }
    sta &= ss.len() == 64 && ss.macs().contains(&[2, 0, 0, 0, 1, 62]) && !ss.macs().contains(&[2, 0, 0, 0, 1, 63]);
    publish(&h2);
    let st = status().0.starts_with("degraded") && status().5;
    publish(&Heal::from_boot(None, false));
    let heap = crate::heap::used() == heap0;
    // 9. the control path is dead (the station probe fails at 2 s and again at 5 s): the reload comes at 5 s with no
    //    bounce before it; a second probe that answers leaves the ladder as it was (bounce at 10 s)
    let mut hd = Heal::from_boot(None, false);
    let mut md = Mock::new(Probe::Failed);
    run(&mut hd, &mut md, 1_000, 9_000, &mut |_, _| {});
    let mut tl = [0u64; 2];
    let dead_reload = md.times(b'L', &mut tl) == 1 && near(tl[0], 1_000 + DEAD_CTL_MS) && md.count(b'b') == 0 && md.count(b'p') == 2 && md.diag_first();
    let mut ha = Heal::from_boot(None, false);
    let mut ma = Mock::new(Probe::Failed);
    run(&mut ha, &mut ma, 1_000, 5_900, &mut |_, _| {});
    ma.probe = Probe::Awake;
    run(&mut ha, &mut ma, 5_950, 12_000, &mut |_, _| {});
    let mut tb = [0u64; 2];
    let dead_answered = ma.count(b'L') == 0 && ma.times(b'b', &mut tb) == 1 && near(tb[0], 1_000 + STAGE_MS);
    let dead = dead_reload && dead_answered;
    arch_aarch64::_print(format_args!("   [P-wifiheal] dead control path: reload at {} ms with no bounce={} | second probe answers -> no early reload, bounce at {} ms={}\n", DEAD_CTL_MS, dead_reload, STAGE_MS, dead_answered));
    let pass = congestion && nosta && sleep && ladder && failed_bounce && diag && once && degrade && early && later && crash1 && crash2 && refill && bus_burst && bus_spread && bus_cascade && bus_steady && record && sta && st && heap && dead;
    // BENCH ONLY: the metal trigger reaches the real ladder ([P-wifiheal-bench], its own line)
    #[cfg(feature = "wifiheal-bench")]
    let pass = pass && bench_selftest();
    arch_aarch64::_print(format_args!(
        " [P-wifiheal] {} — audit A7 Wi-Fi self-heal: congestion (completions advancing) no action={} no station no action={} power-save / gone station: kicks then no recovery={} freeze ladder kick 100ms/500ms -> bounce 10s -> reload 25s -> reload 85s (60s backoff) -> RebootOnce 100s={} a bounce that leaves the BSS down -> reload at once={} diagnostics captured + recorded before every bounce / reload / reboot={} at most one reboot={} post-reboot recurrence -> Degrade, no reset, halts ignored={} early self-heal counts as rebooted={} new incident after the window={} firmware halt -> reload at once, backoff, failed reload retried, then reboot={}/{} budget refill after 1 h={} 3 bus-server faults in 60 s -> one reload={} the same 3 spread over 80 s -> none={} a 4-fault cascade in 1.5 s = one episode, no reload={} steady faults every 1 s escalate (R8)={} record taken once, torn = none={} stations={} status={} heap growth 0={}\n",
        if pass { "PASS" } else { "FAIL" }, congestion, nosta, sleep, ladder, failed_bounce, diag, once, degrade, early, later, crash1, crash2, refill, bus_burst, bus_spread, bus_cascade, bus_steady, record, sta, st, heap
    ));
    pass
}

/// [P-wifiheal-bench] (feature `wifiheal-bench` only): the bench trigger shapes the classifier input and the UNCHANGED
/// ladder acts on it — healthy traffic + `freeze-once` -> kick 100 ms -> bounce 10 s -> reload 25 s, then cleared (no
/// probe of a synthetic head); `fwhalt` -> diagnostics + reload at once; `freeze` cleared before 10 s -> kicks only;
/// a persistent `freeze` -> reload #2 after the 60-s backoff -> the ONE reboot, and in the boot after it -> Degrade;
/// unknown ops refused; the bench state is restored afterwards.
#[cfg(feature = "wifiheal-bench")]
fn bench_selftest() -> bool {
    use bench::*;
    let saved = selftest_enter();
    let heap0 = crate::heap::used();
    // healthy traffic: completions advance every tick, nothing queued
    let mut healthy = |t: u64, s: &mut Sample| {
        s.queued = 0;
        s.tx_max = (t / 50) as u8;
        s.tx_seq = s.tx_max.wrapping_sub(5);
    };
    // a. no injection: nothing (an Asleep probe would stop a ladder; the synthetic freeze never asks it)
    let mut h = Heal::from_boot(None, false);
    let mut m = Mock::new(Probe::Asleep);
    run(&mut h, &mut m, 1_000, 30_000, &mut healthy);
    let idle = m.n == 0 && h.class == Class::Healthy;
    // b. freeze-once at 30.05 s: engages (latched window) at 30.1 s -> kick at 30.2 s -> bounce at 40.1 s -> reload at
    //    55.1 s (settle 5 s + 10 s) -> cleared by that reload: nothing more, ever
    let once_set = set(OP_FREEZE_ONCE) && frozen();
    run(&mut h, &mut m, 30_050, 200_000, &mut healthy);
    let (mut kt, mut bt, mut lt) = ([0u64; 2], [0u64; 2], [0u64; 2]);
    let (_, nb, nl) = (m.times(b'k', &mut kt), m.times(b'b', &mut bt), m.times(b'L', &mut lt));
    let ladder = once_set && near(kt[0], 30_200) && nb == 1 && near(bt[0], 40_100) && nl == 1 && near(lt[0], 55_100)
        && m.count(b'R') + m.count(b'D') + m.count(b'p') == 0 && m.diag_first() && !frozen() && h.class == Class::Healthy;
    // c. fwhalt: one injected FWHALT event -> diagnostics (firmware-crash) then the reload, at once
    let mut h2 = Heal::from_boot(None, false);
    h2.baseline(0);
    let mut m2 = Mock::new(Probe::Awake);
    run(&mut h2, &mut m2, 1_000, 5_000, &mut healthy);
    let halt_set = set(OP_FWHALT);
    run(&mut h2, &mut m2, 5_050, 5_050, &mut healthy);
    let fwhalt = halt_set && m2.calls() == b"crL" && m2.recorded_class == Class::Crash as u32 && h2.class == Class::Crash;
    // ...the injected count persists (a counter only grows): no second crash on the next ticks
    run(&mut h2, &mut m2, 5_100, 20_000, &mut healthy);
    let fwhalt_once = m2.count(b'L') == 1;
    // d. freeze, cleared after 5 s: kicks only, never a bounce
    let mut h3 = Heal::from_boot(None, false);
    h3.baseline(0); // as the AP loop does: the injected FWHALT count above is part of the counter
    let mut m3 = Mock::new(Probe::Awake);
    set(OP_FREEZE);
    run(&mut h3, &mut m3, 1_000, 6_000, &mut healthy);
    set(OP_CLEAR);
    run(&mut h3, &mut m3, 6_050, 200_000, &mut healthy);
    let cleared = m3.count(b'k') >= 5 && m3.count(b'b') + m3.count(b'L') + m3.count(b'R') == 0 && !frozen();
    // e. a persistent freeze: bounce, reload, reload #2 after the backoff, the ONE reboot; the boot after it -> Degrade
    let mut h4 = Heal::from_boot(None, false);
    h4.baseline(0); // as the AP loop does: the injected FWHALT count above is part of the counter
    let mut m4 = Mock::new(Probe::Awake);
    set(OP_FREEZE);
    run(&mut h4, &mut m4, 1_000, 400_000, &mut healthy);
    let mut l4 = [0u64; 4];
    let nl4 = m4.times(b'L', &mut l4);
    let reboot = m4.count(b'b') == 1 && nl4 == 2 && l4[1] - l4[0] >= RELOAD_BACKOFF_MS && m4.count(b'R') == 1 && m4.count(b'D') == 0 && m4.diag_first();
    let mut h5 = Heal::from_boot(Some((F_REBOOTED, [0; WORDS])), false);
    h5.baseline(0); // as the AP loop does: the injected FWHALT count above is part of the counter
    let mut m5 = Mock::new(Probe::Awake);
    run(&mut h5, &mut m5, 1_000, 400_000, &mut healthy);
    let degrade = h5.degraded() && m5.count(b'D') == 1 && m5.count(b'R') == 0;
    set(OP_CLEAR);
    // freeze-dead: kicks, then the reload at 5 s with no bounce, cleared by it. A fresh ladder counts from the
    // first sample (1 s) that is already frozen
    let mut h6 = Heal::from_boot(None, false);
    h6.baseline(0);
    let mut m6 = Mock::new(Probe::Awake); // the radio itself would answer: only the injection makes the probe fail
    let dead_set = set(OP_FREEZE_DEAD) && frozen() && dead();
    run(&mut h6, &mut m6, 1_000, 200_000, &mut healthy);
    let mut l6 = [0u64; 2];
    let dead_ok = dead_set && m6.times(b'L', &mut l6) == 1 && near(l6[0], 1_000 + DEAD_CTL_MS) && m6.count(b'b') + m6.count(b'R') + m6.count(b'D') == 0
        && m6.count(b'k') >= 5 && m6.diag_first() && !frozen() && !dead() && h6.class == Class::Healthy;
    // busfaults: the third injected fault reloads, 100 s after the first; nothing before it and nothing after it
    let mut h7 = Heal::from_boot(None, false);
    h7.baseline(0);
    let mut m7 = Mock::new(Probe::Awake);
    run(&mut h7, &mut m7, 1_000, 5_000, &mut healthy);
    let bus_set = set(OP_BUSFAULTS);
    run(&mut h7, &mut m7, 5_050, 300_000, &mut healthy);
    let mut l7 = [0u64; 2];
    let bus_ok = bus_set && m7.times(b'L', &mut l7) == 1 && near(l7[0], 5_050 + BUS_AT_MS[2]) && m7.recorded_class == Class::BusFaults as u32
        && m7.count(b'k') + m7.count(b'b') + m7.count(b'R') + m7.count(b'D') == 0 && m7.diag_first() && bus_faults(300_000) == 3;
    // f. the op words; anything else refused
    let ops = op_code(b"freeze") == Some(OP_FREEZE) && op_code(b"freeze-once") == Some(OP_FREEZE_ONCE) && op_code(b"fwhalt") == Some(OP_FWHALT)
        && op_code(b"clear") == Some(OP_CLEAR) && op_code(b"reboot").is_none() && !set(0) && !set(9) && op_code(b"panic") == Some(OP_PANIC) && op_code(b"freeze-dead") == Some(OP_FREEZE_DEAD) && op_code(b"busfaults") == Some(OP_BUSFAULTS) && !panic_due(5) && set(OP_PANIC) && !panic_due(5_000) && !panic_due(5_999) && panic_due(6_000) && { PANIC.store(0, core::sync::atomic::Ordering::Relaxed); !panic_due(9_000) };
    let heap = crate::heap::used() == heap0;
    selftest_leave(saved);
    publish(&Heal::from_boot(None, false));
    let pass = idle && ladder && fwhalt && fwhalt_once && cleared && reboot && degrade && dead_ok && bus_ok && ops && heap;
    arch_aarch64::_print(format_args!(
        " [P-wifiheal-bench] {} — BENCH ONLY metal trigger (feature wifiheal-bench, never shipped) shapes the classifier input, the real ladder acts: no injection = nothing={} freeze-once -> kick 100 ms -> bounce 10 s -> reload 25 s -> cleared by the reload, no probe of the synthetic head={} fwhalt -> diagnostics + reload at once={} once only={} freeze cleared before 10 s = kicks only={} persistent freeze -> reload #2 after the backoff -> ONE reboot={} the boot after it -> Degrade={} freeze-dead (the station probe fails too) -> reload at 5 s, no bounce={} busfaults (now, +85 s, +100 s) -> one reload at the third={} op words / unknown refused={} heap growth 0={}\n",
        if pass { "PASS" } else { "FAIL" }, idle, ladder, fwhalt, fwhalt_once, cleared, reboot, degrade, dead_ok, bus_ok, ops, heap
    ));
    pass
}
