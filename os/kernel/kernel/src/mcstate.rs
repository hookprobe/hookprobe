// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! On-device Mission Control STATE (ADR 0047 D2) — what the operator's UI reads from the device:
//! recent detections (fed from the ONE SOAR-ring drain), a windowed QSecBit-lite risk history,
//! per-source incident correlation, and datapath counters. Rendered as the JSON the Mission
//! Control UI already parses (the `crates/hookprobe-api` contract), so the unchanged UI works
//! against a device.
//!
//! Allocation-free by construction: heqk's heap is a bump allocator that never frees, so every
//! render writes into a caller-supplied fixed buffer (`JsonBuf`) and the stores are fixed rings.
//! Pure logic — no MMIO, clock passed in — so it is QEMU-testable (`[P-mc]`).

use crate::events;
use crate::rulecat;
use core::fmt::Write;

/// Fixed-buffer writer. On overflow it stops writing and sets `overflow` (the caller turns that
/// into a truncated-but-valid response by rendering fewer rows, never a half JSON document).
pub struct JsonBuf<'a> {
    buf: &'a mut [u8],
    pub len: usize,
    pub overflow: bool,
}

impl<'a> JsonBuf<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        JsonBuf { buf, len: 0, overflow: false }
    }
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }
    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
    pub fn raw(&mut self, s: &str) {
        let b = s.as_bytes();
        if self.len + b.len() > self.buf.len() {
            self.overflow = true;
            return;
        }
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
    }
    /// A JSON string literal with RFC 8259 escaping.
    pub fn string(&mut self, s: &str) {
        self.raw("\"");
        for c in s.chars() {
            match c {
                '"' => self.raw("\\\""),
                '\\' => self.raw("\\\\"),
                '\n' => self.raw("\\n"),
                '\r' => self.raw("\\r"),
                '\t' => self.raw("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self, "\\u{:04x}", c as u32);
                }
                c => {
                    let mut tmp = [0u8; 4];
                    self.raw(c.encode_utf8(&mut tmp));
                }
            }
        }
        self.raw("\"");
    }
    pub fn mark(&self) -> usize {
        self.len
    }
    pub fn rewind(&mut self, m: usize) {
        self.len = m;
        self.overflow = false;
    }
}

impl Write for JsonBuf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.raw(s);
        if self.overflow { Err(core::fmt::Error) } else { Ok(()) }
    }
}

/// Epoch seconds with millisecond precision, as the UI's `ts` (a float).
fn ts(out: &mut JsonBuf, ms: u64) {
    let _ = write!(out, "{}.{:03}", ms / 1000, ms % 1000);
}

/// Epoch milliseconds written as `ts` writes them (seconds with three decimals), for other modules' JSON.
#[cfg(feature = "planner")]
pub struct TsMs(pub u64);
#[cfg(feature = "planner")]
impl core::fmt::Display for TsMs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{:03}", self.0 / 1000, self.0 % 1000)
    }
}

/// Dotted IPv4 into a small stack buffer.
fn ipv4(src: u32, tmp: &mut [u8; 16]) -> &str {
    let mut w = JsonBuf::new(&mut tmp[..]);
    let _ = write!(w, "{}.{}.{}.{}", src >> 24, (src >> 16) & 0xff, (src >> 8) & 0xff, src & 0xff);
    let n = w.len;
    core::str::from_utf8(&tmp[..n]).unwrap_or("")
}

fn proto_name(p: u8) -> &'static str {
    match p {
        6 => "tcp",
        17 => "udp",
        1 => "icmp",
        _ => "ip",
    }
}

pub const DET_CAP: usize = 256;
const QS_CAP: usize = 64;
/// Raw-score samples kept for the windowed risk (one per heartbeat, ~1 s apart).
const RAW_CAP: usize = 64;
/// Risk decay half-life (parity G5): a burst of detections fades to half its weight in 5 minutes.
pub const RISK_HALF_LIFE_MS: u64 = 300_000;
/// Points-in-window at which risk reaches 0.5 (risk = p / (p + K)).
const RISK_HALF_POINTS: u64 = 20;
/// The danger is kept in 1/`RISK_UNIT` points, fine enough that what is left of it always fades to nothing.
const RISK_UNIT: u64 = 1 << 24;
/// What is left after one second, times 2^32: 2^(-1/300).
const RISK_SECOND: u64 = 4_285_055_270;
const _: () = assert!(RISK_HALF_LIFE_MS == 300_000);

/// `acc` after `secs` whole seconds. The same for one long step and for many short ones.
fn fade(mut acc: u64, mut secs: u64) -> u64 {
    if secs >= 64 * (RISK_HALF_LIFE_MS / 1000) {
        return 0;
    }
    let mut by = RISK_SECOND;
    while secs > 0 {
        if secs & 1 == 1 {
            acc = ((u128::from(acc) * u128::from(by)) >> 32) as u64;
        }
        by = (by * by) >> 32;
        secs >>= 1;
    }
    acc
}
const MAX_INCIDENTS: usize = 32;

#[derive(Clone, Copy, Default)]
pub struct Det {
    pub seq: u64,
    pub ts_ms: u64,
    pub src: u32,
    pub rule_id: u16,
    pub sev_points: u8,
    pub verdict: u8,
    pub class: u8,
    /// Wall-clock-anchored row (restored from a prior boot): a clock step never moves it.
    pub abs: bool,
    pub dst: u32,
    pub dport: u16,
    /// Protocol and source port of the frame that fired; 0 = not said, and always so for a row restored after a start.
    pub proto: u8,
    pub sport: u16,
    /// The build that detected it: an index into `McState::builds` (1-based; 0 = unknown, e.g. a record written
    /// before builds were tagged).
    pub build: u8, #[cfg(feature = "graphsrv")] first: [u8; 6], #[cfg(feature = "graphsrv")] stored_ms: u64, // bench: see `McState::label_first_for`, `stored_time`
}

/// Distinct builds a detection list can name at once (the running one + those its restored history came from).
pub const BUILDS_CAP: usize = 8;

/// No real reply can predate this build era (2026-01-01T00:00:00Z): an older time is a forged or
/// unsynchronised server and is refused.
pub const NTP_FLOOR_UNIX: u64 = 1_767_225_600;

/// Validate one SNTP reply against our request: server mode (4), not "alarm" (LI 3), stratum
/// 1..=15, the Originate Timestamp equal to the nonce we sent (RFC 4330 §5 — an off-path
/// forger cannot guess it), a non-zero Transmit Timestamp, and a time at or after the build
/// floor. Returns the Transmit Timestamp in Unix milliseconds.
pub fn sntp_parse_strict(r: &[u8], nonce: u64) -> Option<u64> {
    if r.len() < 48 || nonce == 0 {
        return None;
    }
    let (li, mode, stratum) = (r[0] >> 6, r[0] & 7, r[1]);
    if mode != 4 || li == 3 || stratum == 0 || stratum > 15 {
        return None;
    }
    let orig = u64::from_be_bytes([r[24], r[25], r[26], r[27], r[28], r[29], r[30], r[31]]);
    if orig != nonce {
        return None;
    }
    let secs = u32::from_be_bytes([r[40], r[41], r[42], r[43]]) as u64;
    let frac = u32::from_be_bytes([r[44], r[45], r[46], r[47]]) as u64;
    let unix = secs.checked_sub(2_208_988_800)?;
    if unix < NTP_FLOOR_UNIX {
        return None;
    }
    Some(unix * 1000 + ((frac * 1000) >> 32))
}

/// LAN hosts remembered for the "My Network" count (bounded; the oldest-seen is replaced).
pub const HOST_CAP: usize = 256;
/// A host counts as active if it was seen within this window.
pub const HOST_ACTIVE_MS: u64 = 600_000;

/// What the AP knows about its WAN, for the "Get Online" tile.
#[derive(Clone, Copy, Debug, Default)]
pub struct WanFacts {
    pub up: bool,
    pub ip: [u8; 4],
    /// 0 DHCP, 1 static, 2 PPPoE
    pub mode: u8,
    pub ipv6: bool,
    pub clients: u32,
    pub pkts_out: u64,
    pub pkts_in: u64,
    /// Client DNS queries the AP answered by forwarding them upstream through the IDS.
    pub dns_inspected: u64,
    /// Shield: client queries answered as blocked (blocklisted name) — they never left the device.
    pub dns_blocked: u64,
    /// Domains in the active blocklist (0 = Shield off: counting only).
    pub blocklist: u32,
}

/// The network configuration the AP applied (`GET /api/network`, the "Get Online" pillar) — read-only;
/// changes go through the signed WIFI.TXT / WAN.TXT / POLICY.TXT (or a future owner-journal kind).
#[derive(Clone, Copy, Debug)]
pub struct NetInfo {
    pub ssid: [u8; 32],
    pub ssid_len: u8,
    /// The per-device setup AP (no signed WIFI.TXT yet).
    pub setup_ap: bool,
    pub channel: u16,
    pub width_mhz: u16,
    /// WAN 802.1Q VLAN (0 = untagged) and the management sub-interface (0 = none).
    pub wan_vlan: u16,
    pub mgmt_vlan: u16,
    pub mgmt_ip: [u8; 4],
    /// The AP's own LAN address and prefix length (the clients' network), e.g. 10.99.0.1/24.
    pub lan_ip: [u8; 4],
    pub lan_prefix: u8,
    pub gw: [u8; 4],
    pub v6_prefix: [u8; 8],
    pub v6_up: bool,
    /// POLICY.TXT: 0 none, 1 signed (verified), 2 unsigned (standalone image), 3 refused.
    pub policy: u8,
    pub policy_gen: u64,
    /// Trust anchor (ADR 0049 D1): 0 unknown, 1 pinned now, 2 pinned earlier, 3 image key conflict (pin kept), 4 standalone.
    pub anchor: u8,
    pub anchor_fp: u32,
}

pub const NET0: NetInfo = NetInfo { ssid: [0; 32], ssid_len: 0, setup_ap: false, channel: 0, width_mhz: 0, wan_vlan: 0, mgmt_vlan: 0, mgmt_ip: [0; 4], lan_ip: [0; 4], lan_prefix: 0, gw: [0; 4], v6_prefix: [0; 8], v6_up: false, policy: 0, policy_gen: 0, anchor: 0, anchor_fp: 0 };

/// The device's Mission Control state. One instance, owned by the serve loop.
pub struct McState {
    dets: [Det; DET_CAP],
    /// Build ids (HEQK_BUILD_ID, zero-padded to 16 B) named by `Det::build`.
    builds: [[u8; 16]; BUILDS_CAP],
    nbuilds: u8,
    /// `Det::build` of this boot's live detections (0 until `set_current_build`).
    cur_build: u8,
    dhead: usize,
    dlen: usize,
    next_seq: u64,
    /// (epoch ms, risk in thousandths) — the QSecBit-lite history the Home orb plots.
    qs: [(u64, u32); QS_CAP],
    qhead: usize,
    qlen: usize,
    raw: [(u64, u32); RAW_CAP],
    /// Decaying risk accumulator (points × 1000), the last raw score and when it was sampled.
    q_acc: u64,
    q_last_raw: u64,
    q_last_ms: u64,
    rhead: usize,
    rlen: usize,
    boot_epoch_ms: u64,
    boot_ticks: u64,
    cntfrq: u64,
    pub seen: u64,
    pub dropped: u64,
    pub forwarded: u64,
    /// Bumps on every new detection or QSecBit sample — SSE clients compare against it.
    pub change: u64,
    /// Deployment mode truth for the UI badge: true only while the MSSP control-plane session is
    /// Established (set by the serve loop from `ControlPlane::established()`); otherwise standalone.
    pub cloud_linked: bool,
    /// True once a validated SNTP reply has set the wall clock (the UI shows "unsynced" otherwise).
    pub clock_synced: bool,
    /// The device's own WAN (the AP image): None on a passive sensor.
    /// The AP's WAN facts (`set_wan` / `wan`). Stored as a value + flag, not `Option<WanFacts>`:
    /// the Option's `None` niche (up = 2) made the whole 33 KB state non-zero -> .data (image budget).
    wan_v: WanFacts,
    wan_ok: bool,
    net_v: NetInfo,
    net_ok: bool,
    /// How many of the newest detections the device seals across a reboot (0 = none persisted).
    pub sealed_cap: u16,
    /// Passive inventory: (IPv4 host order, last seen epoch ms). 0 = empty slot.
    /// (ip, first seen, last seen) — epoch ms, or ms since the anchor before the clock syncs.
    /// DHCP leases (AP/LAN images): the real device inventory (MAC, name, fingerprint). Lease times are
    /// monotonic seconds; `lease_secs_at` is the cntpct-seconds of the copy for activity.
    leases: [arch_aarch64::dhcpd::Lease; arch_aarch64::dhcpd::LEASES],
    nleases: usize,
    lease_now: u64,
    hosts: [(u32, u64, u64); HOST_CAP],
}

/// A wall-clock re-sync larger than this is refused once the clock is synced (a forged reply can
/// not drag the timeline by days; the first sync has nothing better to compare against).
pub const MAX_RESYNC_STEP_MS: i64 = 3_600_000;

impl McState {
    pub const fn new() -> Self {
        McState {
            dets: [Det { seq: 0, ts_ms: 0, src: 0, rule_id: 0, sev_points: 0, verdict: 0, class: 0, abs: false, dst: 0, dport: 0, proto: 0, sport: 0, build: 0, #[cfg(feature = "graphsrv")] stored_ms: 0, #[cfg(feature = "graphsrv")] first: [0; 6] }; DET_CAP],
            builds: [[0; 16]; BUILDS_CAP],
            nbuilds: 0,
            cur_build: 0,
            dhead: 0,
            dlen: 0,
            next_seq: 0,
            qs: [(0, 0); QS_CAP],
            qhead: 0,
            qlen: 0,
            raw: [(0, 0); RAW_CAP],
            q_acc: 0,
            q_last_raw: 0,
            q_last_ms: 0,
            rhead: 0,
            rlen: 0,
            boot_epoch_ms: 0,
            boot_ticks: 0,
            cntfrq: 0, // read through frq() (>= 1); zero keeps STATE in .bss (image budget)
            seen: 0,
            dropped: 0,
            forwarded: 0,
            change: 0,
            cloud_linked: false,
            clock_synced: false,
            wan_v: WanFacts { up: false, ip: [0; 4], mode: 0, ipv6: false, clients: 0, pkts_out: 0, pkts_in: 0, dns_inspected: 0, dns_blocked: 0, blocklist: 0 },
            wan_ok: false,
            net_v: NET0,
            net_ok: false,
            sealed_cap: 0,
            hosts: [(0, 0, 0); HOST_CAP],
            leases: [arch_aarch64::dhcpd::LEASE0; arch_aarch64::dhcpd::LEASES],
            nleases: 0,
            lease_now: 0,
        }
    }

    /// Counter frequency, never zero (the static starts all-zero so it lives in .bss).
    #[inline]
    fn frq(&self) -> u64 {
        self.cntfrq.max(1)
    }

    /// Record the AP's WAN facts (shown by /api/health).
    pub fn set_wan(&mut self, f: WanFacts) {
        self.wan_v = f;
        self.wan_ok = true;
    }

    /// Record the applied network configuration (`GET /api/network`).
    pub fn set_net(&mut self, n: NetInfo) {
        self.net_v = n;
        self.net_ok = true;
    }

    pub fn net(&self) -> Option<NetInfo> {
        if self.net_ok { Some(self.net_v) } else { None }
    }

    /// The AP's WAN facts, once the AP loop has reported them.
    pub fn wan(&self) -> Option<WanFacts> {
        if self.wan_ok { Some(self.wan_v) } else { None }
    }

    /// Anchor `cntpct` ticks to wall time: `boot_epoch_ms` is the epoch at `boot_ticks`.
    pub fn set_clock(&mut self, boot_epoch_ms: u64, boot_ticks: u64, cntfrq: u64) {
        self.boot_epoch_ms = boot_epoch_ms;
        self.boot_ticks = boot_ticks;
        self.cntfrq = cntfrq.max(1);
    }

    /// Set the wall clock from a validated time source: `epoch_ms` is true at `now_ticks`. Every
    /// timestamp already recorded (detections, QSecBit history) moves by the same step, so
    /// pre-sync rows land at their real time instead of 1970. Returns the step, or `None` when a
    /// re-sync would step more than `MAX_RESYNC_STEP_MS` (refused, clock unchanged).
    pub fn sync_clock(&mut self, epoch_ms: u64, now_ticks: u64) -> Option<i64> {
        let step = epoch_ms as i64 - self.epoch_ms(now_ticks) as i64;
        if self.clock_synced && step.abs() > MAX_RESYNC_STEP_MS {
            return None;
        }
        let mv = |t: u64| (t as i64).saturating_add(step).max(0) as u64;
        self.boot_epoch_ms = mv(self.boot_epoch_ms);
        for d in self.dets.iter_mut().filter(|d| !d.abs) {
            d.ts_ms = mv(d.ts_ms); #[cfg(feature = "graphsrv")] if d.stored_ms == 0 { d.stored_ms = stored_time(d.ts_ms); }
        }
        for q in self.qs.iter_mut() {
            q.0 = mv(q.0);
        }
        for r in self.raw.iter_mut() {
            r.0 = mv(r.0);
        }
        for h in self.hosts.iter_mut().filter(|h| h.0 != 0) {
            h.1 = mv(h.1);
            h.2 = mv(h.2);
        }
        self.clock_synced = true;
        self.change += 1;
        Some(step)
    }

    /// Readiness 3.7: set the wall clock from the board RTC before NTP answers. Timestamps become real time at once,
    /// but the clock stays NOT synced — the first NTP reply may still step it by any amount (an RTC that drifted or
    /// was set wrong is corrected, never locked in by the re-sync bound).
    pub fn set_clock_provisional(&mut self, epoch_ms: u64, now_ticks: u64) -> i64 {
        let step = self.sync_clock(epoch_ms, now_ticks).unwrap_or(0);
        self.clock_synced = false;
        step
    }

    /// Wall time for a duration measured from the clock anchor (`boot_ticks`) — the serve loop's
    /// `now_ms` convention.
    pub fn epoch_at_ms(&self, ms_since_anchor: u64) -> u64 {
        self.boot_epoch_ms.saturating_add(ms_since_anchor)
    }

    /// The `cntpct` value at `ms_since_anchor` (the serve loop's `now_ms`).
    pub fn ticks_at_ms(&self, ms_since_anchor: u64) -> u64 {
        self.boot_ticks.saturating_add(ms_since_anchor.saturating_mul(self.frq()) / 1000)
    }

    pub fn epoch_ms(&self, ticks: u64) -> u64 {
        let dt = ticks.saturating_sub(self.boot_ticks);
        { let f = self.frq(); self.boot_epoch_ms + dt / f * 1000 + (dt % f) * 1000 / f }
    }

    /// Record one drained SOAR event (the oldest is overwritten at capacity).
    pub fn push_event(&mut self, ev: &events::Event) {
        let ms = self.epoch_ms(ev.ts); #[cfg(feature = "evqueue")] crate::evqueue::detection(self, ev, ms);
        self.push_at(ev, ms, false, self.cur_build);
    }

    /// The index of build tag `tag` (16 B, zero-padded), registered on first sight; 0 when the tag is all zero
    /// (unknown) or the table is full.
    pub fn build_index(&mut self, tag: &[u8; 16]) -> u8 {
        if tag.iter().all(|&b| b == 0) {
            return 0;
        }
        if let Some(i) = self.builds[..self.nbuilds as usize].iter().position(|b| b == tag) {
            return i as u8 + 1;
        }
        if (self.nbuilds as usize) < BUILDS_CAP {
            self.builds[self.nbuilds as usize] = *tag;
            self.nbuilds += 1;
            return self.nbuilds;
        }
        0
    }

    /// The running build: live detections from now on name it.
    pub fn set_current_build(&mut self, tag: &[u8; 16]) {
        self.cur_build = self.build_index(tag);
    }

    /// A restored detection's build (from its evidence record's tag; all-zero = unknown).
    pub fn push_restored_from(&mut self, ev: &events::Event, epoch_ms: u64, tag: &[u8; 16]) {
        let b = self.build_index(tag);
        self.push_at(ev, epoch_ms, true, b);
    }

    /// Restore one prior-boot detection at its persisted wall-clock time (D1: the UI's detection
    /// list survives a reboot). Call before live events so restored rows are the oldest.
    pub fn push_restored(&mut self, ev: &events::Event, epoch_ms: u64) {
        self.push_at(ev, epoch_ms, true, 0);
    }

    fn push_at(&mut self, ev: &events::Event, ts_ms: u64, abs: bool, build: u8) {
        let d = Det {
            seq: self.next_seq,
            ts_ms,
            src: ev.src,
            rule_id: ev.rule_id,
            sev_points: ev.severity,
            verdict: ev.verdict,
            class: ev.class,
            abs,
            dst: ev.dst,
            dport: ev.dport,
            proto: ev.proto,
            sport: ev.sport,
            build, #[cfg(feature = "graphsrv")] stored_ms: stored_time(ts_ms), #[cfg(feature = "graphsrv")] first: self.label_first_for(ev.src, ev.rule_id),
        };
        self.next_seq += 1;
        self.dets[(self.dhead + self.dlen) % DET_CAP] = d;
        if self.dlen < DET_CAP {
            self.dlen += 1;
        } else {
            self.dhead = (self.dhead + 1) % DET_CAP;
        }
        self.change += 1;
    }

    /// Remember a LAN source (open addressing, 8 probes; when all are taken the least recently
    /// seen of them is replaced — bounded memory, an honest "active" count).
    pub fn note_host(&mut self, ip: u32, now_ms: u64) {
        let h = (ip.wrapping_mul(0x9E37_79B1) >> 24) as usize % HOST_CAP;
        let mut victim = h;
        for k in 0..8 {
            let i = (h + k) % HOST_CAP;
            if self.hosts[i].0 == ip {
                self.hosts[i].2 = now_ms;
                return;
            }
            if self.hosts[i].0 == 0 {
                self.hosts[i] = (ip, now_ms, now_ms);
                return;
            }
            if self.hosts[i].2 < self.hosts[victim].2 {
                victim = i;
            }
        }
        self.hosts[victim] = (ip, now_ms, now_ms);
    }

    /// LAN hosts seen within `HOST_ACTIVE_MS` of `now_ms`.
    pub fn hosts_active(&self, now_ms: u64) -> usize {
        self.hosts.iter().filter(|&&(ip, _, t)| ip != 0 && now_ms.saturating_sub(t) <= HOST_ACTIVE_MS).count()
    }

    /// `GET /api/devices` → `{devices (most recently seen first), count}` — the LAN hosts this
    /// device has actually observed (IP only: heqk keeps no MAC per host, so `mac` is null rather
    /// than invented). Timestamps in epoch seconds, like `/api/detections`.
    /// Copy the DHCP lease table (AP/LAN images) — the device inventory `/api/devices` serves.
    pub fn set_leases(&mut self, d: &arch_aarch64::dhcpd::ApDhcp) {
        self.nleases = d.nleases;
        self.leases[..d.nleases].copy_from_slice(&d.leases[..d.nleases]);
        self.lease_now = d.now;
        self.change += 1;
    }

    /// The lease table as last copied, and the DHCP server's clock at that moment (D-01: who is asking, what is known).
    pub fn lease_table(&self) -> (&[arch_aarch64::dhcpd::Lease], u64) {
        (&self.leases[..self.nleases], self.lease_now)
    }

    fn render_lease_devices(&self, limit: usize, out: &mut JsonBuf) {
        use arch_aarch64::dhcpd::{mac_is_private, os_guess};
        let mut idx = [0u16; arch_aarch64::dhcpd::LEASES];
        let mut n = 0usize;
        for (i, l) in self.leases[..self.nleases].iter().enumerate() {
            if l.used {
                idx[n] = i as u16;
                n += 1;
            }
        }
        hal::coldsort::sort_by(&mut idx[..n], |&a, &b| self.leases[a as usize].last > self.leases[b as usize].last);
        out.raw("{\"devices\":[");
        let mut k = 0usize;
        for &i in idx[..n].iter().take(limit) {
            let l = &self.leases[i as usize];
            let m = out.mark();
            if k > 0 {
                out.raw(",");
            }
            let [a, b, c, d] = l.ip;
            let mm = l.mac;
            let ep = |s: u64| self.epoch_ms(s.saturating_mul(self.frq())) / 1000;
            let _ = write!(out, "{{\"id\":\"dev-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}\",\"ip\":\"{a}.{b}.{c}.{d}\",\"mac\":\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\",\"first_seen\":{},\"last_seen\":{},\"hostname\":",
                mm[0], mm[1], mm[2], mm[3], mm[4], mm[5], mm[0], mm[1], mm[2], mm[3], mm[4], mm[5], ep(l.first), ep(l.last));
            if l.hlen > 0 {
                out.string(core::str::from_utf8(&l.host[..l.hlen as usize]).unwrap_or(""));
            } else {
                out.raw("null");
            }
            // Discovery D1 (legacy Fingerbank parity): model / vendor / category / OS with its source and
            // confidence, and an identity key that links a device across private-MAC rotations.
            let id = crate::devid::classify(&l.mac, &l.host[..l.hlen as usize], &l.vendor[..l.vlen as usize], &l.prl[..l.plen as usize]);
            let os = if id.os.is_empty() { os_guess(&l.vendor[..l.vlen as usize], &l.prl[..l.plen as usize]) } else { id.os };
            let opt = |out: &mut JsonBuf, k: &str, v: &str| {
                let _ = write!(out, ",\"{}\":", k);
                if v.is_empty() { out.raw("null") } else { out.string(v) }
            };
            opt(out, "os", os);
            opt(out, "model", id.model);
            opt(out, "vendor", id.vendor);
            opt(out, "category", id.category);
            let _ = write!(out, ",\"confidence\":{},\"id_source\":\"{}\",\"identity\":\"{:016x}\",\"identity_basis\":\"{}\"",
                id.confidence, id.source, id.identity, id.identity_basis);
            // D2: what the device announced about itself (mDNS / SSDP), verbatim (sanitised, bounded)
            if let Some(d) = crate::discovery::lookup(&l.mac) {
                opt(out, "mdns_name", core::str::from_utf8(&d.name[..d.nl as usize]).unwrap_or(""));
                opt(out, "mdns_model", core::str::from_utf8(&d.model[..d.ml as usize]).unwrap_or(""));
                opt(out, "ssdp_server", core::str::from_utf8(&d.server[..d.sl as usize]).unwrap_or(""));
                let _ = write!(out, ",\"services\":{}", d.services);
            }
            // G32: distinct TLS client fingerprints seen from this MAC + the private-MAC rotation hint (never a merge)
            let _ = write!(out, ",\"ja4_fingerprints\":{},\"likely_same_as\":", crate::ja4id::count(&l.mac));
            match crate::ja4id::likely_same_as(&l.mac) {
                Some((m, c, j)) => {
                    let _ = write!(out, "{{\"mac\":\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\",\"basis\":\"ja4\",\"common\":{},\"jaccard\":{}}}", m[0], m[1], m[2], m[3], m[4], m[5], c, j);
                }
                None => out.raw("null"),
            }
            // D-01: `policy_basis` tells "restricted because new" (new_device) from "restricted by a rule" (signed / owner_rule)
            let (pol, basis) = crate::devpolicy::policy_basis(&l.mac);
            let mut lb = [0u8; 31];
            let ll = crate::devpolicy::label_of(&l.mac, &mut lb);
            let _ = write!(out, ",\"private_mac\":{},\"active\":{},\"source\":\"dhcp\",\"policy\":\"{}\",\"policy_basis\":\"{}\",\"shield_profile\":\"{}\",\"label\":", mac_is_private(&l.mac), l.expires > self.lease_now, pol.name(), basis.name(), crate::devpolicy::shield_profile(&l.mac).name());
            if ll > 0 {
                out.string(core::str::from_utf8(&lb[..ll]).unwrap_or(""));
            } else {
                out.raw("null");
            }
            out.raw("}");
            if out.overflow || out.len + 32 > out.buf.len() {
                out.rewind(m);
                break;
            }
            k += 1;
        }
        let _ = write!(out, "],\"count\":{}}}", k);
    }

    pub fn render_devices(&self, limit: usize, out: &mut JsonBuf) {
        if self.nleases > 0 {
            return self.render_lease_devices(limit, out);
        }
        let mut idx = [0u16; HOST_CAP];
        let mut n = 0usize;
        for (i, h) in self.hosts.iter().enumerate() {
            if h.0 != 0 {
                idx[n] = i as u16;
                n += 1;
            }
        }
        // newest first (insertion sort: <= 256 rows, no allocator)
        for a in 1..n {
            let mut b = a;
            while b > 0 && self.hosts[idx[b - 1] as usize].2 < self.hosts[idx[b] as usize].2 {
                idx.swap(b - 1, b);
                b -= 1;
            }
        }
        out.raw("{\"devices\":[");
        let mut k = 0usize;
        for &i in idx[..n].iter().take(limit) {
            let (ip, first, last) = self.hosts[i as usize];
            let m = out.mark();
            if k > 0 {
                out.raw(",");
            }
            let [a, b, c, d] = ip.to_be_bytes();
            let _ = write!(out, "{{\"id\":\"host-{a}.{b}.{c}.{d}\",\"ip\":\"{a}.{b}.{c}.{d}\",\"mac\":null,\"first_seen\":{},\"last_seen\":{}}}", first / 1000, last / 1000);
            if out.overflow || out.len + 32 > out.buf.len() {
                out.rewind(m);
                break;
            }
            k += 1;
        }
        let _ = write!(out, "],\"count\":{}}}", k);
    }

    /// (detections kept, capacity, oldest kept timestamp in epoch ms).
    pub fn retention(&self) -> (usize, usize, u64) {
        let oldest = if self.dlen == 0 { 0 } else { self.dets[self.dhead].ts_ms };
        (self.dlen, DET_CAP, oldest)
    }

    /// The `i`-th newest detection's timestamp (epoch ms) — for the self-tests.
    pub fn health_ts(&self, i: usize) -> Option<u64> {
        self.newest(i).map(|d| d.ts_ms)
    }

    pub fn detections(&self) -> usize {
        self.dlen
    }

    /// The `i`-th NEWEST detection (0 = most recent).
    fn newest(&self, i: usize) -> Option<&Det> {
        if i >= self.dlen {
            return None;
        }
        Some(&self.dets[(self.dhead + self.dlen - 1 - i) % DET_CAP])
    }

    /// Sample the kernel's lifetime QSecBit-lite score (a saturating, never-decaying sum of rule-hit
    /// severity points + faults) and derive the CURRENT risk (parity G5): new points enter a decaying
    /// accumulator (half-life `RISK_HALF_LIFE_MS`), so risk rises under attack and falls back smoothly
    /// after it — not to GREEN a minute later (the old hard 60-s window). Every detection now scores by
    /// severity whatever its wire verdict (`rules::fire`), so observe-only threats move the score too.
    pub fn sample_qsecbit(&mut self, now_ticks: u64, raw_score: u64) {
        let now = self.epoch_ms(now_ticks);
        // the raw series stays u32 for display (saturates); the risk delta below uses the full 64-bit score
        self.raw[(self.rhead + self.rlen) % RAW_CAP] = (now, raw_score.min(u32::MAX as u64) as u32);
        if self.rlen < RAW_CAP {
            self.rlen += 1;
        } else {
            self.rhead = (self.rhead + 1) % RAW_CAP;
        }
        if self.q_last_ms == 0 && self.q_last_raw == 0 && self.q_acc == 0 {
            self.q_last_raw = raw_score; // first sample: the baseline, not an attack
            self.q_last_ms = now; // a lifetime score that predates the first sample is not current risk
        }
        self.q_last_ms = self.q_last_ms.min(now); // the clock was set back: go on from here
        let secs = (now - self.q_last_ms) / 1000;
        let acc = fade(self.q_acc, secs)
            .saturating_add(raw_score.saturating_sub(self.q_last_raw).saturating_mul(RISK_UNIT))
            .min(u64::MAX / 2);
        self.q_acc = acc;
        self.q_last_raw = raw_score;
        self.q_last_ms += secs * 1000; // the rest of a second counts next time
        let risk = (u128::from(acc) * 1000 / u128::from(acc + RISK_HALF_POINTS * RISK_UNIT)) as u32;
        self.qs[(self.qhead + self.qlen) % QS_CAP] = (now, risk);
        if self.qlen < QS_CAP {
            self.qlen += 1;
        } else {
            self.qhead = (self.qhead + 1) % QS_CAP;
        }
        self.change += 1;
    }

    /// The latest risk sample (0..1000), 0 if none.
    pub fn latest_risk(&self) -> u32 {
        if self.qlen == 0 { 0 } else { self.qs[(self.qhead + self.qlen - 1) % QS_CAP].1 }
    }

    fn band(risk_milli: u32) -> &'static str {
        if risk_milli < 300 {
            "GREEN"
        } else if risk_milli < 700 {
            "AMBER"
        } else {
            "RED"
        }
    }

    fn qs_row(out: &mut JsonBuf, (t, r): (u64, u32)) {
        out.raw("{\"ts\":");
        ts(out, t);
        let _ = write!(out, ",\"score\":{}.{:03},\"band\":", r / 1000, r % 1000);
        out.string(Self::band(r));
        out.raw("}");
    }

    /// The latest QSECBIT sample (risk milli-units, band) and how many are held — the producer behind
    /// `GET /api/qsecbit` and the management ABI's GET_QSECBIT (one data model).
    pub fn qsecbit_latest(&self) -> Option<(u32, &'static str, u32)> {
        if self.qlen == 0 {
            return None;
        }
        let r = self.qs[(self.qhead + self.qlen - 1) % QS_CAP].1;
        Some((r, Self::band(r), self.qlen as u32))
    }

    /// `GET /api/qsecbit` → `{latest, history (newest first), count}`.
    pub fn render_qsecbit(&self, limit: usize, out: &mut JsonBuf) {
        out.raw("{\"latest\":");
        if self.qlen == 0 {
            out.raw("null");
        } else {
            Self::qs_row(out, self.qs[(self.qhead + self.qlen - 1) % QS_CAP]);
        }
        out.raw(",\"history\":[");
        let n = limit.min(self.qlen);
        for i in 0..n {
            if i > 0 {
                out.raw(",");
            }
            Self::qs_row(out, self.qs[(self.qhead + self.qlen - 1 - i) % QS_CAP]);
        }
        let _ = write!(out, "],\"count\":{}}}", n);
    }

    fn class_confidence(class: u8) -> &'static str {
        match class {
            crate::verdict::CLASS_QUARANTINE | crate::verdict::CLASS_FRAMEDROP | crate::verdict::CLASS_RATELIMIT_OVER => "0.9",
            crate::verdict::CLASS_RATELIMIT_UNDER => "0.7",
            crate::verdict::CLASS_OBSERVE => "0.6",
            crate::verdict::CLASS_ALLOWLISTED => "0.3",
            _ => "0.5",
        }
    }

    fn class_name(class: u8) -> &'static str {
        match class {
            crate::verdict::CLASS_ALLOWLISTED => "allowlisted",
            crate::verdict::CLASS_OBSERVE => "observe",
            crate::verdict::CLASS_RATELIMIT_UNDER => "ratelimit",
            crate::verdict::CLASS_RATELIMIT_OVER => "ratelimit_enforced",
            crate::verdict::CLASS_FRAMEDROP => "framedrop",
            crate::verdict::CLASS_QUARANTINE => "quarantine",
            _ => "unknown",
        }
    }

    fn det_row(&self, out: &mut JsonBuf, d: &Det) {
        let info = rulecat::lookup_or_generic(d.rule_id);
        let mut tmp = [0u8; 16];
        let src = if d.src == 0 || rulecat::src_is_mac_hash(d.rule_id) { "" } else { ipv4(d.src, &mut tmp) };
        let _ = write!(out, "{{\"id\":\"det:heqk:{}\",\"ts\":", d.seq);
        ts(out, d.ts_ms);
        let _ = write!(out, ",\"rule_id\":{},\"rule_msg\":", rulecat::HEQK_RULE_BAND + d.rule_id as u32);
        // "<message> (<wire action>, <class>)" — WHY it passed or dropped, in the list itself.
        let mut msg = [0u8; 128];
        let mut mw = JsonBuf::new(&mut msg[..]);
        let (sep, part) = if d.rule_id == crate::rules::RULE_COMPONENT { (": ", hal::superv::component_name(d.src as u8)) } else { ("", "") };
        let _ = write!(mw, "{}{}{} ({}, {})", info.msg, sep, part, if d.verdict == 2 { "DROP" } else { "PASS" }, Self::class_name(d.class));
        let ml = mw.len;
        out.string(core::str::from_utf8(&msg[..ml]).unwrap_or(info.msg));
        out.raw(",\"category\":");
        out.string(info.category);
        let _ = write!(out, ",\"severity\":{},\"mitre\":", info.severity);
        out.string(info.mitre);
        out.raw(",\"src_ip\":");
        out.string(src);
        // G36: an IPv6-only device's detections carry its MAC (its 248/5 key is not an address to show)
        if let Some(m) = crate::srckey::v6_only_mac(d.src) {
            let _ = write!(out, ",\"src_device\":\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\",\"src_ipv6_only\":true", m[0], m[1], m[2], m[3], m[4], m[5]);
        }
        let mut tmp2 = [0u8; 16];
        let dst = if d.dst == 0 { "" } else { ipv4(d.dst, &mut tmp2) };
        out.raw(",\"dst_ip\":");
        out.string(dst);
        let _ = write!(out, ",\"dst_port\":{}", d.dport);
        // The connection it was seen in, as `/api/flows` names its parts; a missing key = not said
        if d.proto != 0 {
            let _ = write!(out, ",\"proto\":\"{}\"", proto_name(d.proto));
        }
        if d.sport != 0 {
            let _ = write!(out, ",\"src_port\":{}", d.sport);
        }
        let _ = write!(out, ",\"confidence\":{},\"build\":", Self::class_confidence(d.class));
        // Which build detected it (evidence history survives OTA updates, EVID-01): null when unknown.
        match self.builds.get((d.build as usize).wrapping_sub(1)).filter(|_| d.build != 0) {
            Some(b) => out.string(core::str::from_utf8(&b[..b.iter().position(|&c| c == 0).unwrap_or(16)]).unwrap_or("")),
            None => out.raw("null"),
        } #[cfg(feature = "graphsrv")] label_show(out, neuro_core::labeltab::T_DETECTION, self.label_target(neuro_core::labeltab::T_DETECTION, Some(d.seq)), false);
        out.raw("}");
    }

    /// `GET /api/detections` → `{count, detections (newest first)}`. Rows that would overflow the
    /// buffer are dropped from the END, so the document is always valid JSON.
    pub fn render_detections(&self, limit: usize, out: &mut JsonBuf) {
        out.raw("{\"detections\":[");
        let mut n = 0usize;
        for i in 0..limit.min(self.dlen) {
            let Some(d) = self.newest(i) else { break };
            let m = out.mark();
            if n > 0 {
                out.raw(",");
            }
            self.det_row(out, d);
            // keep room for the closing `],"count":N}`
            if out.overflow || out.len + 32 > out.buf.len() {
                out.rewind(m);
                break;
            }
            n += 1;
        }
        let _ = write!(out, "],\"count\":{}}}", n);
    }

    /// `GET /api/incidents` — one incident per attributed source (the "one traceable story"):
    /// worst canonical severity → priority + score, newest activity as ts. Computed on demand
    /// from the detection ring (bounded: ≤ DET_CAP rows, ≤ MAX_INCIDENTS sources).
    pub fn render_incidents(&self, limit: usize, out: &mut JsonBuf) {
        // (src, worst_sev, last_ts_ms, count, worst_rule)
        let mut inc: [(u32, u8, u64, u32, u16); MAX_INCIDENTS] = [(0, 0, 0, 0, 0); MAX_INCIDENTS];
        let mut ni = 0usize;
        for i in 0..self.dlen {
            let Some(d) = self.newest(i) else { break };
            if d.src == 0 || rulecat::src_is_mac_hash(d.rule_id) {
                continue;
            }
            let sev = rulecat::lookup_or_generic(d.rule_id).severity;
            match inc[..ni].iter_mut().find(|e| e.0 == d.src) {
                Some(e) => {
                    e.3 += 1;
                    if sev < e.1 {
                        e.1 = sev;
                        e.4 = d.rule_id;
                    }
                }
                None if ni < MAX_INCIDENTS => {
                    inc[ni] = (d.src, sev, d.ts_ms, 1, d.rule_id);
                    ni += 1;
                }
                None => {}
            }
        }
        out.raw("{\"incidents\":[");
        let n = ni.min(limit);
        for (k, e) in inc[..n].iter().enumerate() {
            if k > 0 {
                out.raw(",");
            }
            let mut tmp = [0u8; 16];
            let ip = ipv4(e.0, &mut tmp);
            out.raw("{\"id\":");
            let mut idb = [0u8; 32];
            let mut iw = JsonBuf::new(&mut idb[..]);
            let _ = write!(iw, "inc:heqk:{}", ip);
            let il = iw.len;
            out.string(core::str::from_utf8(&idb[..il]).unwrap_or("inc:heqk"));
            out.raw(",\"ts\":");
            ts(out, e.2);
            out.raw(",\"title\":");
            let mut tb = [0u8; 96];
            let mut tw = JsonBuf::new(&mut tb[..]);
            let _ = write!(tw, "{} from {} ({} detections)", rulecat::lookup_or_generic(e.4).msg, ip, e.3);
            let tl = tw.len;
            out.string(core::str::from_utf8(&tb[..tl]).unwrap_or("heqk incident"));
            out.raw(",\"device_ip\":");
            out.string(ip);
            // threat_score = (6 - worst severity) / 5, the evidence graph's formula.
            let worst = e.1.clamp(1, 5);
            let score = match worst { 1 => "1.0", 2 => "0.8", 3 => "0.6", 4 => "0.4", _ => "0.2" };
            let _ = write!(out, ",\"priority\":\"{}\",\"status\":\"{}\",\"threat_score\":{}}}",
                if worst <= rulecat::SEV_HIGH { "High" } else { "Medium" }, if crate::actions::acked(e.0) { "acknowledged" } else { "open" }, score); #[cfg(feature = "graphsrv")] label_show(out, neuro_core::labeltab::T_INCIDENT, self.label_target(neuro_core::labeltab::T_INCIDENT, self.label_incident_seq(e.0)), true);
        }
        let _ = write!(out, "],\"count\":{}}}", n);
    }

    /// Detections with `seq > after`, oldest first (SIEM export cursor, parity G15). `f` gets
    /// (det, epoch ms or 0 when the clock is not set).
    pub fn for_each_det_after(&self, after: Option<u64>, f: &mut dyn FnMut(&Det, u64)) {
        for i in (0..self.dlen).rev() {
            let Some(d) = self.newest(i) else { continue };
            if after.is_none_or(|a| d.seq > a) {
                f(d, if self.clock_synced || d.abs { d.ts_ms } else { 0 });
            }
        }
    }

    /// Where the export goes on after a restart: the number of the newest stored alert the collector already has (`ms` =
    /// the time it is kept under, 0 = none). By place in the log, not by time alone: a clock that was wrong for a while
    /// must not hold later alerts back. If that alert is no longer stored, the newest one before its time.
    #[cfg_attr(not(all(feature = "netsvc", feature = "securechannel")), allow(dead_code))]
    pub fn sent_up_to(&self, ms: u64) -> Option<u64> {
        let all = || (0..self.dlen).filter_map(|i| self.newest(i)).filter(|d| d.stored_ms() != 0);
        (ms != 0).then(|| all().find(|d| d.stored_ms() == ms).or_else(|| all().find(|d| d.stored_ms() < ms)).map(|d| d.seq))?
    }

    /// The time the newest alert is kept under, if it is the one numbered `seq`: everything up to it has been handled.
    #[cfg_attr(not(all(feature = "netsvc", feature = "securechannel")), allow(dead_code))]
    pub fn kept_ms_of_newest(&self, seq: u64) -> Option<u64> {
        self.newest(0).filter(|d| d.seq == seq).map(|d| d.stored_ms()).filter(|&ms| ms != 0)
    }

    /// `GET /api/flows` → the AP's live translated flows (NAT table), most recent first. Empty on
    /// images without the AP data path (the passive sensor keeps no per-flow table).
    pub fn render_flows(&self, now_ticks: u64, limit: usize, out: &mut JsonBuf) {
        let mut v: [Option<arch_aarch64::nat::FlowView>; 256] = [None; 256];
        let mut n = 0usize;
        arch_aarch64::nat::for_each_flow(now_ticks, &mut |f| {
            if n < v.len() {
                v[n] = Some(*f);
                n += 1;
            }
        });
        let flows = &mut v[..n];
        hal::coldsort::sort_by(flows, |a, b| a.map(|x| x.last) > b.map(|x| x.last));
        out.raw("{\"flows\":[");
        let mut k = 0usize;
        for f in flows.iter().take(limit).flatten() {
            let m = out.mark();
            if k > 0 {
                out.raw(",");
            }
            self.flow_row(out, f, now_ticks);
            if out.overflow || out.len + 32 > out.buf.len() {
                out.rewind(m);
                break;
            }
            k += 1;
        }
        let _ = write!(out, "],\"count\":{}}}", k);
    }

    fn flow_row(&self, out: &mut JsonBuf, f: &arch_aarch64::nat::FlowView, now_ticks: u64) {
        let (a, b) = (f.src, f.dst);
        let _ = write!(out, "{{\"id\":\"flow:heqk:{}:{}\",\"ts\":", f.slot, f.first);
        ts(out, self.epoch_ms(f.first));
        let idle = now_ticks.saturating_sub(f.last) > 30 * self.frq();
        let _ = write!(out, ",\"src_ip\":\"{}.{}.{}.{}\",\"src_port\":{},\"dst_ip\":\"{}.{}.{}.{}\",\"dst_port\":{},\"proto\":\"{}\",\"conn_state\":\"{}\",\"orig_bytes\":{},\"resp_bytes\":{}}}",
            a[0], a[1], a[2], a[3], if f.proto == 1 { 0 } else { f.sport }, b[0], b[1], b[2], b[3], f.dport,
            proto_name(f.proto),
            if idle { "idle" } else { "active" }, f.bytes_out, f.bytes_in);
    }

    /// The incident for source `src` (as `/api/incidents` aggregates it): (worst severity, newest ts,
    /// detections, worst rule). None = no detections from that source.
    fn incident_of(&self, src: u32) -> Option<(u8, u64, u32, u16)> {
        let mut r: Option<(u8, u64, u32, u16)> = None;
        for i in 0..self.dlen {
            let Some(d) = self.newest(i) else { break };
            if d.src != src || rulecat::src_is_mac_hash(d.rule_id) {
                continue;
            }
            let sev = rulecat::lookup_or_generic(d.rule_id).severity;
            r = Some(match r {
                None => (sev, d.ts_ms, 1, d.rule_id),
                Some((w, t, c, rl)) => if sev < w { (sev, t, c + 1, d.rule_id) } else { (w, t, c + 1, rl) },
            });
        }
        r
    }

    /// Bench `planner`: the incident's newest detection (as `/api/incidents` attributes it) as the job issuer's input.
    #[cfg(feature = "planner")]
    pub fn newest_detection_of(&self, src: u32) -> Option<crate::jobissue::DetIn> {
        (0..self.dlen).filter_map(|i| self.newest(i)).find(|d| d.src == src && !rulecat::src_is_mac_hash(d.rule_id)).map(|d| crate::jobissue::DetIn { rule_id: d.rule_id, src: d.src, dst: d.dst, dport: d.dport, ts_ms: d.ts_ms })
    }

    /// `inc:heqk:a.b.c.d` (URL-decoded `:`) → the source address.
    pub fn parse_incident_id(id: &str) -> Option<u32> {
        let mut buf = [0u8; 40];
        let mut n = 0usize;
        let b = id.as_bytes();
        let mut i = 0usize;
        while i < b.len() {
            let c = if b[i] == b'%' && b.get(i + 1..i + 3).is_some_and(|h| h.eq_ignore_ascii_case(b"3A")) {
                i += 3;
                b':'
            } else {
                i += 1;
                b[i - 1]
            };
            if n >= buf.len() {
                return None;
            }
            buf[n] = c;
            n += 1;
        }
        let ip = core::str::from_utf8(&buf[..n]).ok()?.strip_prefix("inc:heqk:")?;
        let mut v = 0u32;
        let mut parts = 0;
        for p in ip.split('.') {
            if p.is_empty() || p.len() > 3 || !p.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let o: u32 = p.parse().ok()?;
            if o > 255 {
                return None;
            }
            v = (v << 8) | o;
            parts += 1;
        }
        if parts == 4 { Some(v) } else { None }
    }

    /// `GET /api/incidents/:id` — the incident with its explanation (deterministic: the rule
    /// matches on this device; no AI planner has run, so `model` is null) and its attack path
    /// (source → targets it touched, rules that fired). None = unknown incident (404).
    pub fn render_incident(&self, src: u32, out: &mut JsonBuf) -> bool {
        let Some((worst, last, count, rule)) = self.incident_of(src) else { return false };
        let mut tmp = [0u8; 16];
        let ip = ipv4(src, &mut tmp);
        let worst = worst.clamp(1, 5);
        let score = match worst { 1 => "1.0", 2 => "0.8", 3 => "0.6", 4 => "0.4", _ => "0.2" };
        let _ = write!(out, "{{\"id\":\"inc:heqk:{}\",\"ts\":", ip);
        ts(out, last);
        out.raw(",\"title\":");
        let mut tb = [0u8; 96];
        let mut tw = JsonBuf::new(&mut tb[..]);
        let _ = write!(tw, "{} from {} ({} detections)", rulecat::lookup_or_generic(rule).msg, ip, count);
        let tl = tw.len;
        out.string(core::str::from_utf8(&tb[..tl]).unwrap_or("heqk incident"));
        let _ = write!(out, ",\"device_ip\":\"{}\",\"priority\":\"{}\",\"status\":\"{}\",\"threat_score\":{}", ip,
            if worst <= rulecat::SEV_HIGH { "High" } else { "Medium" }, if crate::actions::acked(src) { "acknowledged" } else { "open" }, score);
        // distinct rules + targets, newest first (bounded)
        let mut rules: [u16; 8] = [0; 8];
        let mut nr = 0usize;
        let mut tgts: [(u32, u16); 8] = [(0, 0); 8];
        let mut nt = 0usize;
        let mut conf = "0.5";
        for i in 0..self.dlen {
            let Some(d) = self.newest(i) else { break };
            if d.src != src || rulecat::src_is_mac_hash(d.rule_id) {
                continue;
            }
            if nr < rules.len() && !rules[..nr].contains(&d.rule_id) {
                rules[nr] = d.rule_id;
                nr += 1;
            }
            if d.dst != 0 && nt < tgts.len() && !tgts[..nt].contains(&(d.dst, d.dport)) {
                tgts[nt] = (d.dst, d.dport);
                nt += 1;
            }
            if Self::class_confidence(d.class) == "0.9" {
                conf = "0.9";
            }
        }
        out.raw(",\"explanation\":{\"why\":");
        let mut wb = [0u8; 320];
        let mut ww = JsonBuf::new(&mut wb[..]);
        let _ = write!(ww, "{} detection(s) from {} matched {} rule(s) on this device:", count, ip, nr);
        for (k, r) in rules[..nr].iter().enumerate().take(3) {
            let _ = write!(ww, "{} {}", if k > 0 { ";" } else { "" }, rulecat::lookup_or_generic(*r).msg);
        }
        let _ = write!(ww, ". Deterministic rule match (no AI planner run).");
        let wl = ww.len;
        out.string(core::str::from_utf8(&wb[..wl]).unwrap_or("rule match"));
        let _ = write!(out, ",\"confidence\":{},\"evidence\":{},\"model\":null,\"related_events\":[", conf, count);
        let mut k = 0;
        for i in 0..self.dlen {
            let Some(d) = self.newest(i) else { break };
            if d.src == src && !rulecat::src_is_mac_hash(d.rule_id) && k < 10 {
                let _ = write!(out, "{}\"det:heqk:{}\"", if k > 0 { "," } else { "" }, d.seq);
                k += 1;
            }
        }
        // attack path: source -> each target; each rule -> source
        let _ = write!(out, "]}},\"attack_path\":{{\"incident\":\"inc:heqk:{}\",", ip);
        self.path_json(src, out);
        out.raw("}}"); #[cfg(feature = "graphsrv")] label_show(out, neuro_core::labeltab::T_INCIDENT, self.label_target(neuro_core::labeltab::T_INCIDENT, self.label_incident_seq(src)), true); // closes attack_path and the incident object
        !out.overflow
    }

    /// Distinct rules and (target, port) pairs a source triggered, newest first (bounded).
    /// The rules and targets of a source, and whether there are more than fit.
    fn path_parts(&self, src: u32) -> ([u16; 8], usize, [(u32, u16); 8], usize, bool) {
        let mut cut = false;
        let mut rules: [u16; 8] = [0; 8];
        let mut nr = 0usize;
        let mut tgts: [(u32, u16); 8] = [(0, 0); 8];
        let mut nt = 0usize;
        for i in 0..self.dlen {
            let Some(d) = self.newest(i) else { break };
            if d.src != src || rulecat::src_is_mac_hash(d.rule_id) {
                continue;
            }
            if !rules[..nr].contains(&d.rule_id) {
                if nr < rules.len() {
                    rules[nr] = d.rule_id;
                    nr += 1;
                } else {
                    cut = true;
                }
            }
            if d.dst != 0 && !tgts[..nt].contains(&(d.dst, d.dport)) {
                if nt < tgts.len() {
                    tgts[nt] = (d.dst, d.dport);
                    nt += 1;
                } else {
                    cut = true;
                }
            }
        }
        (rules, nr, tgts, nt, cut)
    }

    /// `"node_count":N,"edge_count":E,"nodes":[…],"edges":[…]` for a source's subgraph: the source
    /// device, every target it touched, every rule that fired on it (+ the device's DHCP identity).
    fn path_json(&self, src: u32, out: &mut JsonBuf) {
        let (rules, nr, tgts, nt, cut) = self.path_parts(src);
        let mut tmp = [0u8; 16];
        let ip = ipv4(src, &mut tmp);
        let lease = self.leases[..self.nleases].iter().find(|l| l.used && u32::from_be_bytes(l.ip) == src);
        let nl = lease.is_some() as usize;
        let _ = write!(out, "\"node_count\":{},\"edge_count\":{},\"truncated\":{},\"nodes\":[", 1 + nt + nr + nl, nt + nr + nl, cut);
        let _ = write!(out, "{{\"id\":\"ip:{}\",\"type\":\"Device\",\"label\":\"{}\"}}", ip, ip);
        if let Some(l) = lease {
            let m = l.mac;
            let _ = write!(out, ",{{\"id\":\"dev-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}\",\"type\":\"Interface\",\"label\":", m[0], m[1], m[2], m[3], m[4], m[5]);
            let mut lb = [0u8; 64];
            let mut lw = JsonBuf::new(&mut lb[..]);
            if l.hlen > 0 {
                let _ = write!(lw, "{} ", core::str::from_utf8(&l.host[..l.hlen as usize]).unwrap_or(""));
            }
            let _ = write!(lw, "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]);
            let ll = lw.len;
            out.string(core::str::from_utf8(&lb[..ll]).unwrap_or("device"));
            out.raw("}");
        }
        for &(d, p) in &tgts[..nt] {
            let mut t2 = [0u8; 16];
            let dip = ipv4(d, &mut t2);
            let _ = write!(out, ",{{\"id\":\"conn:{}:{}\",\"type\":\"Connection\",\"label\":\"{}:{}\"}}", dip, p, dip, p);
        }
        for &r in &rules[..nr] {
            let _ = write!(out, ",{{\"id\":\"rule:{}\",\"type\":\"Threat\",\"label\":", rulecat::HEQK_RULE_BAND + r as u32);
            out.string(rulecat::lookup_or_generic(r).msg);
            out.raw("}");
        }
        out.raw("],\"edges\":[");
        let mut e = 0;
        if let Some(l) = lease {
            let m = l.mac;
            let _ = write!(out, "{{\"src\":\"dev-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}\",\"type\":\"has_address\",\"dst\":\"ip:{}\"}}", m[0], m[1], m[2], m[3], m[4], m[5], ip);
            e += 1;
        }
        for &(d, p) in &tgts[..nt] {
            let mut t2 = [0u8; 16];
            let dip = ipv4(d, &mut t2);
            let _ = write!(out, "{}{{\"src\":\"ip:{}\",\"type\":\"connected_to\",\"dst\":\"conn:{}:{}\"}}", if e > 0 { "," } else { "" }, ip, dip, p);
            e += 1;
        }
        for &r in &rules[..nr] {
            let _ = write!(out, "{}{{\"src\":\"rule:{}\",\"type\":\"detected_on\",\"dst\":\"ip:{}\"}}", if e > 0 { "," } else { "" }, rulecat::HEQK_RULE_BAND + r as u32, ip);
            e += 1;
        }
        out.raw("]");
    }

    /// Detection tiers (by catalogue category) for `/api/engines`.
    const TIERS: [(&'static str, &'static str, &'static [&'static str]); 5] = [
        ("Signature rules (BPF)", "signature", &["signature", "ioc_match"]),
        ("Scan & flood detection", "stateful", &["port_scan", "syn_flood", "evasion"]),
        ("Behavioral (beacon / lateral / exfil / DGA)", "behavioral", &["beaconing", "lateral_movement", "exfiltration", "dns_dga"]),
        ("L2 guard (ARP / MAC flood / storm / RA)", "l2", &["arp_spoof", "mac_flood", "bcast_storm", "malformed_frame", "ra_flood", "rogue_ra"]),
        ("Resource shed (DoS / exhaustion)", "shed", &["resource_shed"]),
    ];

    /// `GET /api/engines` — the device's real detection tiers: catalogue rules per tier, hits in the
    /// retained detections, last hit; plus Shield (DNS). `source` is always `"real"` (heqk-served).
    pub fn render_engines(&self, shield: (usize, u64), out: &mut JsonBuf) {
        out.raw("{\"engines\":[");
        for (k, (name, kind, cats)) in Self::TIERS.iter().enumerate() {
            let mut rules = 0u32;
            for id in 0u16..1024 {
                if rulecat::lookup(id).is_some_and(|r| cats.contains(&r.category)) {
                    rules += 1;
                }
            }
            if *kind == "signature" {
                rules = rules.max(crate::rules::active_rules() as u32);
            }
            let (mut hits, mut last) = (0u32, 0u64);
            for i in 0..self.dlen {
                let Some(d) = self.newest(i) else { break };
                if cats.contains(&rulecat::lookup_or_generic(d.rule_id).category) {
                    hits += 1;
                    last = last.max(d.ts_ms);
                }
            }
            out.raw(if k > 0 { ",{\"name\":" } else { "{\"name\":" });
            out.string(name);
            let _ = write!(out, ",\"kind\":\"{}\",\"source\":\"real\",\"status\":\"{}\",\"loaded_rules\":{},\"skipped_rules\":0,\"hits\":{},\"last_run_ts\":",
                kind, if rules > 0 { "active" } else { "not_yet_run" }, rules, hits);
            if last > 0 {
                ts(out, last);
            } else {
                out.raw("null");
            }
            out.raw("}");
        }
        let rp = crate::rulepack::info();
        let _ = write!(out, ",{{\"name\":\"Signed rule pack (RULES.BIN)\",\"kind\":\"rule_pack\",\"source\":\"real\",\"status\":\"{}\",\"loaded_rules\":{},\"skipped_rules\":{},\"hits\":null,\"last_run_ts\":null}}",
            if rp.loaded > 0 { "active" } else { "not_yet_run" }, rp.loaded, rp.refused_verify + rp.refused_meta);
        let _ = write!(out, ",{{\"name\":\"Shield DNS (ADR 0052)\",\"kind\":\"dns\",\"source\":\"real\",\"status\":\"{}\",\"loaded_rules\":{},\"skipped_rules\":0,\"hits\":{},\"last_run_ts\":null}}]}}",
            if shield.0 > 0 { "active" } else { "not_yet_run" }, shield.0, shield.1);
    }

    /// Distinct attributed sources (incidents) in the ring.
    fn incident_sources(&self, out: &mut [u32; MAX_INCIDENTS]) -> usize {
        let mut n = 0;
        for i in 0..self.dlen {
            let Some(d) = self.newest(i) else { break };
            if d.src == 0 || rulecat::src_is_mac_hash(d.rule_id) || out[..n].contains(&d.src) {
                continue;
            }
            if n < MAX_INCIDENTS {
                out[n] = d.src;
                n += 1;
            }
        }
        n
    }

    /// `GET /api/evidence/stats` — what the device holds in memory now (no database: RAM rings, never
    /// pruned — oldest overwritten; `last_prune` is therefore null, never fabricated).
    pub fn render_evidence_stats(&self, flows: usize, dns_queries: u64, out: &mut JsonBuf) {
        let mut inc = [0u32; MAX_INCIDENTS];
        let ni = self.incident_sources(&mut inc);
        let devices = if self.nleases > 0 { self.leases[..self.nleases].iter().filter(|l| l.used).count() } else { self.hosts.iter().filter(|h| h.0 != 0).count() };
        let attributed = (0..self.dlen).filter_map(|i| self.newest(i)).filter(|d| d.src != 0 && !rulecat::src_is_mac_hash(d.rule_id)).count();
        let targeted = (0..self.dlen).filter_map(|i| self.newest(i)).filter(|d| d.dst != 0).count();
        let bytes = core::mem::size_of::<Det>() * DET_CAP + core::mem::size_of_val(&self.leases);
        let _ = write!(out, "{{\"nodes\":{{\"devices\":{},\"detections\":{},\"incidents\":{},\"flows\":{},\"dns_queries\":{},\"reports\":{}}},\"total_edges\":{},\"edges_by_type\":{{\"incident_includes_detection\":{},\"detection_targets\":{}}},\"db_size_bytes\":{},\"storage\":\"ram\",\"last_prune\":null}}",
            devices, self.dlen, ni, flows, dns_queries, ni, attributed + targeted, attributed, targeted, bytes);
    }

    /// `GET /api/evidence/graph?node=<id>` — the subgraph around any node id the UI shows:
    /// `inc:heqk:IP`, `ip:IP`, `rep:heqk:IP`, `det:heqk:SEQ`, `dev-<mac>`, `rule:ID`. None = unknown node.
    pub fn render_graph(&self, node: &str, out: &mut JsonBuf) -> bool {
        let node_dec = |p: &str| -> Option<u32> {
            let mut v = 0u32;
            let mut parts = 0;
            for t in p.split('.') {
                let o: u32 = t.parse().ok().filter(|&o| o <= 255 && !t.is_empty() && t.len() <= 3)?;
                v = (v << 8) | o;
                parts += 1;
            }
            (parts == 4).then_some(v)
        };
        let src = if let Some(r) = node.strip_prefix("inc:heqk:").or_else(|| node.strip_prefix("rep:heqk:")).or_else(|| node.strip_prefix("ip:")) {
            node_dec(r)
        } else if let Some(r) = node.strip_prefix("det:heqk:") {
            let seq: u64 = r.parse().ok().unwrap_or(u64::MAX);
            (0..self.dlen).filter_map(|i| self.newest(i)).find(|d| d.seq == seq).map(|d| d.src).filter(|&s| s != 0)
        } else if let Some(r) = node.strip_prefix("dev-") {
            self.leases[..self.nleases].iter().find(|l| {
                let mut hb = [0u8; 12];
                for (k, b) in l.mac.iter().enumerate() {
                    hb[2 * k] = b"0123456789abcdef"[(b >> 4) as usize];
                    hb[2 * k + 1] = b"0123456789abcdef"[(b & 15) as usize];
                }
                l.used && r.as_bytes() == &hb[..]
            }).map(|l| u32::from_be_bytes(l.ip))
        } else if let Some(r) = node.strip_prefix("rule:") {
            // a rule: the rule + every source it fired on (none for a rule whose source is no address)
            let Some(id) = r.parse::<u32>().ok().and_then(|v| v.checked_sub(rulecat::HEQK_RULE_BAND)).filter(|&v| v <= u16::MAX as u32) else { return false };
            let id = id as u16;
            let mut srcs = [0u32; 16];
            let (mut n, mut fired, mut cut) = (0, false, false);
            for i in 0..self.dlen {
                let Some(d) = self.newest(i) else { break };
                if d.rule_id != id || d.src == 0 {
                    continue;
                }
                fired = true;
                if !rulecat::src_is_mac_hash(id) && !srcs[..n].contains(&d.src) {
                    if n < 16 {
                        srcs[n] = d.src;
                        n += 1;
                    } else {
                        cut = true;
                    }
                }
            }
            if !fired {
                return false;
            }
            out.raw("{\"node\":");
            out.string(node);
            out.raw(",\"incident\":");
            out.string(node);
            let _ = write!(out, ",\"node_count\":{},\"edge_count\":{},\"truncated\":{},\"nodes\":[{{\"id\":\"rule:{}\",\"type\":\"Threat\",\"label\":", 1 + n, n, cut, rulecat::HEQK_RULE_BAND + id as u32);
            out.string(rulecat::lookup_or_generic(id).msg);
            out.raw("}");
            for &sv in &srcs[..n] {
                let mut t = [0u8; 16];
                let sp = ipv4(sv, &mut t);
                let _ = write!(out, ",{{\"id\":\"ip:{}\",\"type\":\"Device\",\"label\":\"{}\"}}", sp, sp);
            }
            out.raw("],\"edges\":[");
            for (k, &sv) in srcs[..n].iter().enumerate() {
                let mut t = [0u8; 16];
                let _ = write!(out, "{}{{\"src\":\"rule:{}\",\"type\":\"detected_on\",\"dst\":\"ip:{}\"}}", if k > 0 { "," } else { "" }, rulecat::HEQK_RULE_BAND + id as u32, ipv4(sv, &mut t));
            }
            out.raw("]}");
            return !out.overflow;
        } else {
            None
        };
        let Some(src) = src else { return false };
        let known = (0..self.dlen).filter_map(|i| self.newest(i)).any(|d| d.src == src)
            || self.leases[..self.nleases].iter().any(|l| l.used && u32::from_be_bytes(l.ip) == src);
        if !known {
            return false;
        }
        out.raw("{\"node\":");
        out.string(node);
        out.raw(",\"incident\":");
        out.string(node);
        out.raw(",");
        self.path_json(src, out);
        out.raw("}");
        !out.overflow
    }

    /// `GET /api/reports` — one deterministic report per incident (generated on demand from the evidence).
    pub fn render_reports(&self, limit: usize, out: &mut JsonBuf) {
        let mut inc = [0u32; MAX_INCIDENTS];
        let ni = self.incident_sources(&mut inc);
        out.raw("{\"reports\":[");
        let mut k = 0;
        for &src in inc[..ni].iter().take(limit) {
            let Some((worst, last, count, rule)) = self.incident_of(src) else { continue };
            let m = out.mark();
            let mut t = [0u8; 16];
            let ip = ipv4(src, &mut t);
            let _ = write!(out, "{}{{\"id\":\"rep:heqk:{}\",\"ts\":", if k > 0 { "," } else { "" }, ip);
            ts(out, last);
            let _ = write!(out, ",\"incident_id\":\"inc:heqk:{}\",\"title\":", ip);
            let mut tb = [0u8; 128];
            let mut tw = JsonBuf::new(&mut tb[..]);
            let _ = write!(tw, "Incident report — {} from {}", rulecat::lookup_or_generic(rule).msg, ip);
            let tl = tw.len;
            out.string(core::str::from_utf8(&tb[..tl]).unwrap_or("Incident report"));
            out.raw(",\"summary\":");
            let mut sb = [0u8; 200];
            let mut sw = JsonBuf::new(&mut sb[..]);
            let _ = write!(sw, "{} detection(s); worst severity {}; generated on this device from its own evidence (deterministic, no AI).", count, worst);
            let sl = sw.len;
            out.string(core::str::from_utf8(&sb[..sl]).unwrap_or(""));
            out.raw("}");
            if out.overflow || out.len + 32 > out.buf.len() {
                out.rewind(m);
                break;
            }
            k += 1;
        }
        let _ = write!(out, "],\"count\":{}}}", k);
    }

    /// `GET /api/reports/:id` — the incident frozen into a report: MITRE techniques, the timeline, the
    /// responses the device actually took (from each detection's wire verdict/class), evidence ids.
    pub fn render_report(&self, src: u32, now_ticks: u64, out: &mut JsonBuf) -> bool {
        let Some((worst, last, count, rule)) = self.incident_of(src) else { return false };
        let mut t = [0u8; 16];
        let ip = ipv4(src, &mut t);
        let worst = worst.clamp(1, 5);
        let _ = write!(out, "{{\"id\":\"rep:heqk:{}\",\"ts\":", ip);
        ts(out, last);
        let _ = write!(out, ",\"incident_id\":\"inc:heqk:{}\",\"title\":", ip);
        let mut tb = [0u8; 128];
        let mut tw = JsonBuf::new(&mut tb[..]);
        let _ = write!(tw, "Incident report — {} from {}", rulecat::lookup_or_generic(rule).msg, ip);
        let tl = tw.len;
        let title = core::str::from_utf8(&tb[..tl]).unwrap_or("Incident report");
        out.string(title);
        let _ = write!(out, ",\"summary\":\"{} detection(s) attributed to {}\",\"report\":{{\"incident_id\":\"inc:heqk:{}\",\"title\":", count, ip, ip);
        out.string(title);
        let conf = (0..self.dlen).filter_map(|i| self.newest(i)).filter(|d| d.src == src).any(|d| Self::class_confidence(d.class) == "0.9");
        let _ = write!(out, ",\"device_ip\":\"{}\",\"priority\":\"{}\",\"status\":\"open\",\"confidence\":{},\"mitre_techniques\":[", ip,
            if worst <= rulecat::SEV_HIGH { "High" } else { "Medium" }, if conf { "0.9" } else { "0.5" });
        let (rules, nr, ..) = self.path_parts(src);
        let mut seen: [&str; 8] = [""; 8];
        let mut ns = 0;
        for &r in &rules[..nr] {
            let m = rulecat::lookup_or_generic(r).mitre;
            if !m.is_empty() && !seen[..ns].contains(&m) && ns < 8 {
                seen[ns] = m;
                ns += 1;
            }
        }
        for (k, m) in seen[..ns].iter().enumerate() {
            if k > 0 {
                out.raw(",");
            }
            out.string(m);
        }
        out.raw("],\"timeline\":");
        let tm = out.mark();
        // reuse the timeline renderer, then keep only its events array
        let mut tlb = [0u8; 8192];
        let mut tlw = JsonBuf::new(&mut tlb[..]);
        self.render_timeline(src, now_ticks, &mut tlw);
        let tj = core::str::from_utf8(tlw.bytes()).unwrap_or("");
        match (tj.find("\"events\":"), tj.rfind("],\"count\"")) {
            (Some(a), Some(b)) if b > a => out.raw(&tj[a + 9..b + 1]),
            _ => {
                out.rewind(tm);
                out.raw("[]");
            }
        }
        out.raw(",\"process_tree\":[],\"response_taken\":[");
        let mut k = 0;
        for i in 0..self.dlen {
            let Some(d) = self.newest(i) else { break };
            if d.src != src || k >= 20 {
                continue;
            }
            let action = if d.verdict == 2 { Self::class_name(d.class) } else { "observed" };
            let _ = write!(out, "{}{{\"id\":\"resp:heqk:{}\",\"ts\":", if k > 0 { "," } else { "" }, d.seq);
            ts(out, d.ts_ms);
            let _ = write!(out, ",\"action\":\"{}\",\"target\":\"{}\",\"mechanism\":\"heqk inline verdict\",\"detail\":", action, ip);
            out.string(rulecat::lookup_or_generic(d.rule_id).msg);
            let _ = write!(out, ",\"status\":\"{}\"}}", if d.verdict == 2 { "enforced" } else { "observe-only" });
            k += 1;
        }
        out.raw("],\"evidence_node_ids\":[");
        let mut k = 0;
        for i in 0..self.dlen {
            let Some(d) = self.newest(i) else { break };
            if d.src == src && k < 32 {
                let _ = write!(out, "{}\"det:heqk:{}\"", if k > 0 { "," } else { "" }, d.seq);
                k += 1;
            }
        }
        out.raw("],\"generated_ts\":");
        ts(out, self.epoch_ms(now_ticks));
        out.raw("}}");
        !out.overflow
    }

    /// `GET /api/incidents/:id/timeline` — the source's detections and its live flows, oldest first.
    pub fn render_timeline(&self, src: u32, now_ticks: u64, out: &mut JsonBuf) {
        let found = self.incident_of(src).is_some();
        let mut tmp = [0u8; 16];
        let ip = ipv4(src, &mut tmp);
        let _ = write!(out, "{{\"incident\":\"inc:heqk:{}\",\"found\":{},\"events\":[", ip, found);
        // (ts_ms, is_flow, index)
        let mut ev: [(u64, bool, u16); 96] = [(0, false, 0); 96];
        let mut n = 0usize;
        if found {
            for i in (0..self.dlen).rev() {
                let Some(d) = self.newest(i) else { continue };
                if d.src == src && !rulecat::src_is_mac_hash(d.rule_id) && n < 64 {
                    ev[n] = (d.ts_ms, false, i as u16);
                    n += 1;
                }
            }
            let srcb = src.to_be_bytes();
            let mut fl: [Option<arch_aarch64::nat::FlowView>; 32] = [None; 32];
            let mut nf = 0usize;
            arch_aarch64::nat::for_each_flow(now_ticks, &mut |f| {
                if (f.src == srcb || f.dst == srcb) && nf < fl.len() {
                    fl[nf] = Some(*f);
                    nf += 1;
                }
            });
            for (j, f) in fl[..nf].iter().flatten().enumerate() {
                if n < ev.len() {
                    ev[n] = (self.epoch_ms(f.first), true, j as u16);
                    n += 1;
                }
            }
            hal::coldsort::sort_by(&mut ev[..n], |a, b| a.0 < b.0);
            for (k, &(t, is_flow, idx)) in ev[..n].iter().enumerate() {
                let m = out.mark();
                if k > 0 {
                    out.raw(",");
                }
                if is_flow {
                    let f = fl[idx as usize].unwrap();
                    let _ = write!(out, "{{\"id\":\"flow:heqk:{}:{}\",\"ts\":", f.slot, f.first);
                    ts(out, t);
                    let _ = write!(out, ",\"kind\":\"flow\",\"label\":\"{} {}.{}.{}.{} -> {}.{}.{}.{}:{} ({} B out / {} B in)\"}}",
                        match f.proto { 6 => "TCP", 17 => "UDP", 1 => "ICMP", _ => "IP" },
                        f.src[0], f.src[1], f.src[2], f.src[3], f.dst[0], f.dst[1], f.dst[2], f.dst[3], f.dport, f.bytes_out, f.bytes_in);
                } else {
                    let Some(d) = self.newest(idx as usize) else { continue };
                    let _ = write!(out, "{{\"id\":\"det:heqk:{}\",\"ts\":", d.seq);
                    ts(out, t);
                    out.raw(",\"kind\":\"detection\",\"label\":");
                    let mut lb = [0u8; 160];
                    let mut lw = JsonBuf::new(&mut lb[..]);
                    let mut t2 = [0u8; 16];
                    let _ = write!(lw, "{} ({}, {})", rulecat::lookup_or_generic(d.rule_id).msg, if d.verdict == 2 { "DROP" } else { "PASS" }, Self::class_name(d.class));
                    if d.dst != 0 {
                        let _ = write!(lw, " -> {}:{}", ipv4(d.dst, &mut t2), d.dport);
                    }
                    let ll = lw.len;
                    out.string(core::str::from_utf8(&lb[..ll]).unwrap_or("detection"));
                    out.raw("}");
                }
                if out.overflow || out.len + 32 > out.buf.len() {
                    out.rewind(m);
                    n = k;
                    break;
                }
            }
        }
        let _ = write!(out, "],\"count\":{}}}", n);
    }

    /// SSE `update` payload: the newest detections since `since_change` was observed is not
    /// tracked per row, so clients treat it as "something changed, re-fetch" (the UI contract):
    /// carry the newest few detections + the latest QSecBit sample.
    pub fn render_update(&self, out: &mut JsonBuf) {
        out.raw("{\"detections\":");
        let m = out.mark();
        let mut inner = [0u8; 2048];
        let mut iw = JsonBuf::new(&mut inner[..]);
        self.render_detections(5, &mut iw);
        // render_detections emits {"detections":[...],"count":n}; reuse just the array.
        let b = iw.bytes();
        let start = b.iter().position(|&c| c == b'[').unwrap_or(0);
        let end = b.iter().rposition(|&c| c == b']').map(|e| e + 1).unwrap_or(b.len());
        out.raw(core::str::from_utf8(&b[start..end]).unwrap_or("[]"));
        if out.overflow {
            out.rewind(m);
            out.raw("[]");
        }
        out.raw(",\"incidents\":[],\"qsecbit\":[");
        if self.qlen > 0 {
            Self::qs_row(out, self.qs[(self.qhead + self.qlen - 1) % QS_CAP]);
        }
        out.raw("]}");
    }
}

#[cfg(feature = "graphsrv")]
impl McState {
    /// Is detection `seq` in the ring (something `/api/detections` can show)?
    pub fn label_has_detection(&self, seq: u64) -> bool {
        (0..self.dlen).filter_map(|i| self.newest(i)).any(|d| d.seq == seq)
    }

    /// `Det::first` for the detection `push_at` is about to store: the sequence number of the first detection of
    /// its source's incident, 48 bits, little-endian. If the ring holds a detection of the same source (one an
    /// incident is made of: a source address, not a MAC-hash rule), the new one takes that one's value; else its
    /// own sequence number. So every detection of a source in the ring carries the same value, and it stays when
    /// the ring overwrites the first detection, also when the overwriting detection is the source's own.
    ///
    /// This is the whole per-incident state: six bytes in each ring entry (they were padding, checked below), no
    /// table, so nothing can be full. Its limit: a source with NO detection left in the ring has no incident and
    /// nothing is remembered of it; detected again, it starts with a new number, and a label given to its earlier
    /// incident is not shown on the new one. A restored detection has a new number: `graphlabel::target_of` finds its answer.
    /// A sequence number of 2^48 or more would be cut here; `graphlabel::target_id` has the same 48-bit limit.
    fn label_first_for(&self, src: u32, rule_id: u16) -> [u8; 6] {
        let own = self.next_seq;
        let first = if src != 0 && !rulecat::src_is_mac_hash(rule_id) {
            (0..self.dlen).filter_map(|i| self.newest(i)).find(|d| d.src == src && !rulecat::src_is_mac_hash(d.rule_id)).map_or(own, |d| d.label_first())
        } else {
            own
        };
        let b = first.to_le_bytes();
        [b[0], b[1], b[2], b[3], b[4], b[5]]
    }

    /// The sequence number an incident's label id is made from (`label_first_for`). None when `/api/incidents`
    /// shows no incident for `src`.
    pub fn label_incident_seq(&self, src: u32) -> Option<u64> {
        if src == 0 {
            return None;
        }
        (0..self.dlen).filter_map(|i| self.newest(i)).find(|d| d.src == src && !rulecat::src_is_mac_hash(d.rule_id)).map(|d| d.label_first())
    }
}

/// The time under which the evidence log keeps a detection shown at `ts_ms`: that time once a clock is known, 0 before.
/// It is taken at the detection, or when the first clock arrives (`EvLog::anchor` does the same), and never moves
/// again; `ts_ms` follows every later correction of the clock (K-NIR, #2664 2026-12-29).
#[cfg(feature = "graphsrv")]
fn stored_time(ts_ms: u64) -> u64 {
    if ts_ms / 1000 >= NTP_FLOOR_UNIX { ts_ms } else { 0 }
}

/// Finding an answered row again after a restart (`graphlabel::target_of`).
#[cfg(feature = "graphsrv")]
impl McState {
    /// The target id a row's label is looked up under; None outside a request that shows labels.
    fn label_target(&self, tkind: u8, seq: Option<u64>) -> Option<u64> {
        if !crate::graphlabel::showing() {
            return None;
        }
        crate::graphlabel::target_of(self, tkind, seq?)
    }

    fn label_rows(&self) -> impl Iterator<Item = &Det> {
        (0..self.dlen).filter_map(|i| self.newest(i))
    }

    /// (source, rule) of target `seq` if it can have been answered before a restart: a restored detection, or an
    /// incident (its `seq` is `label_incident_seq`) that holds one. None for a row of this boot.
    pub fn label_restored(&self, tkind: u8, seq: u64) -> Option<(u32, u16)> {
        if tkind == neuro_core::labeltab::T_DETECTION {
            return self.label_rows().find(|d| d.seq == seq).filter(|d| d.abs).map(|d| (d.src, d.rule_id));
        }
        self.label_rows().find(|d| d.abs && d.src != 0 && d.label_first() == seq && !rulecat::src_is_mac_hash(d.rule_id)).map(|d| (d.src, 0))
    }

    /// The restored detection of the key's source and rule nearest to its time, `NEAR_MS` at most (the newest of equals).
    pub fn label_nearest(&self, key: &crate::graphlabel::Key) -> Option<u64> {
        self.label_rows().filter(|d| d.abs && d.src == key.src && d.rule_id == key.rule && d.ts_ms.abs_diff(key.ms) <= crate::graphlabel::NEAR_MS)
            .min_by_key(|d| d.ts_ms.abs_diff(key.ms)).map(|d| d.seq)
    }

    /// Does `src`'s incident hold a restored detection from `ms` or earlier?
    pub fn label_restored_before(&self, src: u32, ms: u64) -> bool {
        self.label_rows().any(|d| d.abs && d.src == src && d.ts_ms <= ms && !rulecat::src_is_mac_hash(d.rule_id))
    }

    /// The key kept with an answer to target `seq` given at `now_ms` (wall clock). `NO_KEY` when that time, or the
    /// detection's, is not a real one.
    pub fn label_key(&self, tkind: u8, seq: u64, now_ms: u64) -> crate::graphlabel::Key {
        let k = match (tkind, self.label_rows().find(|d| if tkind == neuro_core::labeltab::T_DETECTION { d.seq == seq } else { d.label_first() == seq })) {
            (_, None) => return crate::graphlabel::NO_KEY,
            (neuro_core::labeltab::T_DETECTION, Some(d)) => crate::graphlabel::Key { src: d.src, rule: d.rule_id, ms: d.stored_ms },
            (_, Some(d)) => {
                // not before any time already stored: the clock may have been set back since
                let last = self.label_rows().filter(|r| r.label_first() == seq).map(|r| r.stored_ms).max().unwrap_or(0);
                crate::graphlabel::Key { src: d.src, rule: 0, ms: if now_ms / 1000 >= NTP_FLOOR_UNIX { now_ms.max(last) } else { 0 } }
            }
        };
        if k.ms / 1000 >= NTP_FLOOR_UNIX { k } else { crate::graphlabel::NO_KEY }
    }
}

#[cfg(feature = "graphsrv")]
impl Det {
    fn label_first(&self) -> u64 {
        let f = self.first;
        u64::from_le_bytes([f[0], f[1], f[2], f[3], f[4], f[5], 0, 0])
    }
}

/// 36 bytes of fields without `graphsrv`, 50 with it (`first` and `stored_ms`): what one entry of the ring costs.
const _: () = assert!(core::mem::size_of::<Det>() == if cfg!(feature = "graphsrv") { 56 } else { 40 });

/// Bench `graphsrv`: `,"label":{"verdict":..,"reason":..,"at":..,"clock":..}` for the target id `target`, when the
/// labels read for this request (`graphlabel::show_begin`) hold one; nothing otherwise. `at` is the time the label
/// was stored with; `clock` is false when that time is seconds since start, not wall-clock seconds
/// (`graphlabel::label_time`). `reopen`: `out` ends with the `}` of the object the label belongs in; the label goes
/// before it. A label that does not fit is left out: the answer is then the one a build without this would give.
#[cfg(feature = "graphsrv")]
fn label_show(out: &mut JsonBuf, tkind: u8, target: Option<u64>, reopen: bool) {
    let Some((verdict, reason, at, clock)) = target.and_then(|t| crate::graphlabel::shown_id(tkind, t)) else { return };
    let mut b = [0u8; 128];
    let mut w = JsonBuf::new(&mut b[..]);
    let _ = write!(w, ",\"label\":{{\"verdict\":\"{}\",\"reason\":\"{}\",\"at\":{},\"clock\":{}}}{}", verdict, reason, at, clock, if reopen { "}" } else { "" });
    let (n, cut) = (w.len, w.overflow);
    if cut || out.overflow {
        return;
    }
    if reopen {
        if out.len == 0 || out.buf[out.len - 1] != b'}' || out.len - 1 + n > out.buf.len() {
            return;
        }
        out.len -= 1;
    } else if out.len + n > out.buf.len() {
        return;
    }
    out.raw(core::str::from_utf8(&b[..n]).unwrap_or(""));
}

/// Bench `graphsrv`, `GET /api/graph/explain`: what the route needs of the alert ring and the lease table.
#[cfg(any(feature = "graphsrv", feature = "srvgraph", feature = "evqueue"))]
impl McState {
    /// (`src`, rule id, `dst`, time) of the detection with sequence number `seq`, if the ring holds it. The time is
    /// `Det::ts_ms`, on the scale of `epoch_at_ms`.
    #[cfg(any(feature = "graphsrv", feature = "srvgraph"))]
    pub fn explain_det(&self, seq: u64) -> Option<(u32, u16, u32, u64)> {
        (0..self.dlen).filter_map(|i| self.newest(i)).find(|d| d.seq == seq).map(|d| (d.src, d.rule_id, d.dst, d.ts_ms))
    }

    /// The MAC of the device a detection's `src` names: the remembered MAC of an IPv6-only device's key
    /// (`srckey::v6_only_mac`), else the lease that holds `src` as its address now (the table `set_leases` copied;
    /// the same match as `path_json`). None for a rule whose `src` is not an address (`rulecat::src_is_mac_hash`),
    /// for 0, and for an address without a lease, which includes every source that is not a client of this device.
    ///
    /// K-NIR's review of #2941: the lease must have begun before the detection, or the address has since gone to
    /// another device and the answer would show that device's history under this detection. `det_age_ms` is how
    /// long ago the detection was made; the lease's age is `lease_now - first` on the DHCP server's own clock, so
    /// the two clocks are never mixed (`explain_lease_covers`). A detection restored from before this start is older
    /// than every lease of this start, so it names no device.
    pub fn explain_mac(&self, src: u32, rule_id: u16, det_age_ms: u64) -> Option<[u8; 6]> {
        if src == 0 || rulecat::src_is_mac_hash(rule_id) {
            return None;
        }
        crate::srckey::v6_only_mac(src).or_else(|| {
            self.leases[..self.nleases].iter().find(|l| l.used && u32::from_be_bytes(l.ip) == src && explain_lease_covers(self.lease_now.saturating_sub(l.first), det_age_ms)).map(|l| l.mac)
        })
    }
}

/// Did a lease that is `lease_age_s` old exist when a detection `det_age_ms` old was made? The lease's times are
/// whole seconds, so one second is allowed for.
#[cfg(any(feature = "graphsrv", feature = "srvgraph", feature = "evqueue"))]
pub fn explain_lease_covers(lease_age_s: u64, det_age_ms: u64) -> bool {
    lease_age_s.saturating_add(1).saturating_mul(1000) >= det_age_ms
}

/// Bench `graphsrv`, `GET /api/graph/access?from=`: the newest detections of a source address, at most `max`.
#[cfg(any(feature = "graphsrv", feature = "srvgraph"))]
impl McState {
    /// Each to `f`: sequence number, rule id, time (`Det::ts_ms`).
    pub fn access_detections(&self, src: u32, max: usize, mut f: impl FnMut(u64, u16, u64)) {
        for d in (0..self.dlen).filter_map(|i| self.newest(i)).filter(|d| d.src == src && !rulecat::src_is_mac_hash(d.rule_id)).take(max) {
            f(d.seq, d.rule_id, d.ts_ms);
        }
    }
}

/// KR-15 (bench `devnum`): every device with a lease, the hour it was last seen (0: no clock yet) and whether it has a name.
#[cfg(feature = "devnum")]
impl McState {
    pub fn for_each_device(&self, f: &mut dyn FnMut(&[u8; 6], u32, bool)) {
        for l in self.leases[..self.nleases].iter().filter(|l| l.used) {
            let ms = if self.boot_epoch_ms == 0 { 0 } else { self.epoch_ms(l.last.saturating_mul(self.frq())) };
            f(&l.mac, u32::try_from(ms / 3_600_000).unwrap_or(0), crate::devpolicy::label_of(&l.mac, &mut [0; 31]) > 0);
        }
    }
}

impl Det {
    /// The time the evidence log keeps this detection under (see `stored_time`); 0 = not known (no clock yet; in a build
    /// that does not keep it: every alert made since the start).
    #[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
    pub fn stored_ms(&self) -> u64 {
        #[cfg(feature = "graphsrv")]
        return self.stored_ms;
        #[cfg(not(feature = "graphsrv"))]
        if self.abs { self.ts_ms } else { 0 }
    }
}
