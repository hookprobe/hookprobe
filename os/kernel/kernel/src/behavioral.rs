// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! M2.4 — L7 / behavioral OBSERVE-ONLY detectors (the LAST M2 detection-parity port).
//!
//! These detectors close the DETECTION half of the separation-matrix behavioral rows
//! (A10 beacon/lateral, L8 NTP-beacon exemption, plus exfil + DNS analytics). They are
//! **observe-only BY CONSTRUCTION** (CLAUDE.md / ADR 0023): a C2 beacon, an east-west
//! lateral sweep, a bulk-exfil flow, and a tunneled/DGA DNS name are all things the SOC
//! must SEE, but none is a suspicion-free confirmed drop — so every one routes through
//! `verdict::decide(FindingClass::Behavioral, …)`, which maps UNCONDITIONALLY to
//! `Verdict::Observe` (PASS on the wire). There is **zero legit-drop risk**: even a false
//! positive here only emits a SOAR alert, never a wire action. This mirrors the Linux
//! posture exactly — `napse_loader::{beacon,lateral}` run in the userspace observation
//! stream (`bin/napse-dpi.rs`), never in the tc-bpf drop fast-path.
//!
//! Parity source (Linux, metal-proven): `modules/napse-capture/loader/src/beacon.rs`
//! (rule 1000040), `.../lateral.rs` (1000041), the exfil rule (1000025), and the DNS
//! analytics band (1000002/1000021/1000011).
//!
//! `no_std` discipline (no float, no alloc): the Linux beacon uses a floating-point
//! coefficient-of-variation (stddev/mean). heqk has neither float nor `libm` in the
//! kernel, so this port uses an INTEGER mean-absolute-deviation proxy (`mad*100/mean`
//! vs a percentage bar) — a sound, slightly-more-permissive stand-in for CV that catches
//! a `sleep(N)+jitter%` implant while rejecting bursty/human traffic. This is an honest
//! heuristic, documented as such, not a claim of Shannon-entropy/statistical parity.
//!
//! State discipline (identical to M2.1–M2.3): direct-mapped, gen-tagged, windowed,
//! lock-free per-source/per-key tables; a colliding key EVICTS the slot's prior occupant
//! (never counts against it); `src == 0` (no IPv4 attribution) never accrues state, so
//! the datapath's src==0 short-circuit keeps PHprod/PH6-net green. Tests use isolated
//! ids (TEST-NET / RFC1918 ranges used nowhere else) and an injected clock where the
//! window boundary must be deterministic.

use core::sync::atomic::{AtomicU64, Ordering};

#[inline]
fn cntpct() -> u64 {
    crate::clock::ticks() // the hardware counter, or the replayed frame's time (detbench)
}
#[inline]
fn cntfrq() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack)) };
    v
}

/// Monotonic seconds since boot — the real-clock source for the live behavioral tier
/// (beacon needs a `now`). Same clock the internal detectors already use.
#[inline]
pub fn now_secs() -> u64 {
    // ADR 0067 D1 work counter, compiled into self-test builds only (a work counter must not cost on
    // the path it counts in a shipped image).
    #[cfg(feature = "securechannel-selftest")]
    NOW_SECS_CALLS.store(NOW_SECS_CALLS.load(core::sync::atomic::Ordering::Relaxed).wrapping_add(1), core::sync::atomic::Ordering::Relaxed);
    cntpct() / cntfrq().max(1)
}

/// Calls of `now_secs` since boot (self-test builds only).
#[cfg(feature = "securechannel-selftest")]
pub static NOW_SECS_CALLS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// RFC1918 + loopback "internal" test on a HOST-ORDER IPv4 u32 — parity with
/// `napse_loader::lateral::is_private_ipv4` (which also treats 127/8 as private). Used by
/// the lateral (internal→internal) and exfil (internal→external) direction guards.
///
/// PS-14: an ADDRESS property only — it never says which side a frame came from. Every caller is audited: the AP
/// device baseline (apcore client path) and the segmentation reach gate test a DESTINATION on a frame already known
/// to be LAN-side; the passive "My Network" inventory (prod-mc single-NIC sensor, mcserve) has no port distinction,
/// so the address is the only signal there. Anything that decides "is the SENDER a LAN device" on a routed path
/// must use the ingress port (`packet::verdict_lan` / `verdict_wan`, `packet::ingress_side`), as rules 1/2/3 and
/// rule 126 do.
///
/// Audit D9: unlike `net::is_lan_v4` it leaves out CGNAT 100.64/10 on purpose. On this router 100.64/10 is the
/// ISP side (a CGNAT WAN), so a LAN device sending there is "external" for exfil and not "lateral"; `is_lan_v4`
/// counts it private because it only keys meters (rules 132/133), where the direction does not matter.
#[inline]
pub fn is_internal(ip: u32) -> bool {
    let o = ip.to_be_bytes();
    match o[0] {
        10 | 127 => true,
        172 => (16..=31).contains(&o[1]),
        192 => o[1] == 168,
        _ => false,
    }
}

// =====================================================================================
// BEACON (rule 1000040 / matrix A10 detection-half + L8 NTP exemption)
// Per-(src,dst,port) timing periodicity. Fires when connection inter-arrival intervals
// are both NUMEROUS (>= MIN_CONNECTIONS) and REGULAR (integer MAD/mean proxy for CV).
// NTP (dst port 123) is exempt FIRST, before any state is touched (FP guard #4 / L8).
// =====================================================================================

/// FP guard #2 parity — a couple of coincidental reconnects can't trip a pattern.
pub const BEACON_MIN_CONNECTIONS: u64 = 6;
/// Integer MAD/mean bar (percent). Parity intent with the Linux `max_cv = 0.15`: a
/// `sleep(N)+jitter%` loop clusters intervals within ~±15% of the mean; human/bursty
/// traffic sits far above. MAD <= stddev, so this is a marginally looser (safe, still
/// observe-only) integer proxy for the CV bar.
pub const BEACON_MAX_MAD_PCT: u64 = 15;
/// FP guard #3 parity — a rapid low-jitter retry storm (sub-interval) is NOT a beacon,
/// however regular. Real C2 sleeps are seconds-to-minutes. Same unit as the injected
/// `now` (whole "seconds" in the test / the live wrapper).
pub const BEACON_MIN_MEAN_INTERVAL: u64 = 8;
/// NTP — exempt by default regardless of how regular the interval (FP guard #4 / L8).
pub const BEACON_NTP_PORT: u16 = 123;

/// 2-way set-associative (was 256 direct-mapped by `key % 256` — the low 8 bits of the key are the SOURCE's
/// last octet only, so every (dst, port) a host used landed in ONE slot and evicted the last: a host that
/// talked to anything besides its C2 never accumulated a beacon ring). 4096 slots, hashed sets, and a miss
/// evicts the candidate with the shorter history, so a ring that is building towards a verdict survives churn.
const BEACON_KEYS: usize = 4096;
/// Ring depth: last N timestamps → up to N-1 intervals. 8 holds MIN_CONNECTIONS (6) with
/// headroom while keeping the per-key state tiny.
const BEACON_RING: usize = 8;

static BC_KEY: [AtomicU64; BEACON_KEYS] = [const { AtomicU64::new(0) }; BEACON_KEYS];
static BC_FILL: [AtomicU64; BEACON_KEYS] = [const { AtomicU64::new(0) }; BEACON_KEYS];
static BC_POS: [AtomicU64; BEACON_KEYS] = [const { AtomicU64::new(0) }; BEACON_KEYS];
static BC_TS: [[AtomicU64; BEACON_RING]; BEACON_KEYS] =
    [const { [const { AtomicU64::new(0) }; BEACON_RING] }; BEACON_KEYS];

/// Fold (src,dst,port) into a non-zero per-destination key (bit 48 set distinguishes any
/// real key from the empty-slot sentinel). Per-`(src,dst,port)` scoping mirrors the Linux
/// tracker: independent periodic services on one host are judged separately, never
/// conflated. Placed by `beacon_observe_at` (2-way, hashed); a colliding key evicts the shorter history.
#[inline]
pub fn beacon_key(src: u32, dst: u32, port: u16) -> u64 {
    (((src as u64) ^ ((dst as u64) << 16) ^ ((port as u64) << 33)) & ((1u64 << 48) - 1)) | (1u64 << 48)
}

/// Beacon observe with an INJECTED clock (`now` in whole "seconds") — the deterministic,
/// QEMU-provable entry point. Returns `true` the moment this destination's interval
/// sequence reads as regular-enough beaconing. NTP (dst port 123) returns `false` FIRST,
/// touching no state (L8 exemption). `src == 0` never accrues state.
pub fn beacon_observe_at(src: u32, dst: u32, dst_port: u16, now: u64) -> bool {
    // FP guard #4 / matrix L8 — NTP is allowlisted before any state is touched.
    if dst_port == BEACON_NTP_PORT {
        return false;
    }
    if src == 0 {
        return false;
    }
    let key = beacon_key(src, dst, dst_port);
    let set = crate::ratelimit::slot(key, BEACON_KEYS / 2) * 2;
    // our own way if present; else the other way if it holds us, or to evict the shorter history
    let i = if BC_KEY[set].load(Ordering::Relaxed) != key
        && (BC_KEY[set + 1].load(Ordering::Relaxed) == key || BC_FILL[set + 1].load(Ordering::Relaxed) < BC_FILL[set].load(Ordering::Relaxed))
    {
        set + 1
    } else {
        set
    };
    // Collision-reset: a different (src,dst,port) taking this slot evicts the prior
    // occupant's ring so one destination's timing is never counted against another's.
    if BC_KEY[i].load(Ordering::Relaxed) != key {
        BC_KEY[i].store(key, Ordering::Relaxed);
        BC_FILL[i].store(0, Ordering::Relaxed);
        BC_POS[i].store(0, Ordering::Relaxed);
    }
    // Push `now` into the circular ring.
    let pos = BC_POS[i].load(Ordering::Relaxed) as usize % BEACON_RING;
    BC_TS[i][pos].store(now, Ordering::Relaxed);
    BC_POS[i].store(((pos + 1) % BEACON_RING) as u64, Ordering::Relaxed);
    let fill = {
        let f = BC_FILL[i].load(Ordering::Relaxed);
        let nf = (f + 1).min(BEACON_RING as u64);
        BC_FILL[i].store(nf, Ordering::Relaxed);
        nf
    };

    // FP guard #2 — not enough samples for the statistics to mean anything yet.
    if fill < BEACON_MIN_CONNECTIONS {
        return false;
    }

    // Reconstruct the ordered (oldest→newest) timestamps and their inter-arrival intervals.
    let head = BC_POS[i].load(Ordering::Relaxed) as usize; // one past the newest
    let fill_u = fill as usize;
    let mut prev = 0u64;
    let mut sum = 0u64;
    let n_int = fill_u - 1;
    // First pass: mean of intervals.
    for k in 0..fill_u {
        let idx = (head + BEACON_RING - fill_u + k) % BEACON_RING;
        let ts = BC_TS[i][idx].load(Ordering::Relaxed);
        if k > 0 {
            sum += ts.wrapping_sub(prev);
        }
        prev = ts;
    }
    let mean = sum / (n_int as u64);
    // FP guard #3 — exclude rapid retry-storm patterns regardless of jitter.
    if mean < BEACON_MIN_MEAN_INTERVAL {
        return false;
    }
    // Second pass: mean absolute deviation of the intervals.
    let mut mad_sum = 0u64;
    prev = 0;
    for k in 0..fill_u {
        let idx = (head + BEACON_RING - fill_u + k) % BEACON_RING;
        let ts = BC_TS[i][idx].load(Ordering::Relaxed);
        if k > 0 {
            let iv = ts.wrapping_sub(prev);
            mad_sum += iv.abs_diff(mean);
        }
        prev = ts;
    }
    let mad = mad_sum / (n_int as u64);
    // Regular enough? mad/mean <= MAX_MAD_PCT% (integer, div-safe: mean >= MIN_MEAN > 0).
    mad.saturating_mul(100) <= BEACON_MAX_MAD_PCT.saturating_mul(mean)
}

/// Live beacon observe — the metal wrapper on the ARM generic-counter clock, converting
/// `cntpct` ticks to whole seconds so the same integer bars apply. Honest note: beacon
/// periodicity only becomes visible over LONG windows (tens of minutes), so this live
/// path is real but slow to trip; the deterministic QEMU proof is `beacon_observe_at`.
/// Not exercised by the QEMU selftest (which injects the clock), hence `allow(dead_code)`
/// — it is the metal datapath entry point for when the observation stream is wired in.
#[allow(dead_code)]
pub fn beacon_observe(src: u32, dst: u32, dst_port: u16) -> bool {
    let secs = cntpct() / cntfrq().max(1);
    beacon_observe_at(src, dst, dst_port, secs)
}

// =====================================================================================
// LATERAL MOVEMENT (rule 1000041 / matrix A10 detection-half)
// One INTERNAL source fanning out across many DISTINCT INTERNAL peers on admin ports.
// FP guards (Linux parity): internal→internal only; distinct-PEER (not per-connection)
// threshold; short window; self-connections never count.
// =====================================================================================

/// Admin / remote-access ports lateral movement rides — SMB, RDP, VNC, WinRM(http/https),
/// SSH. Parity with `napse_loader::lateral::LATERAL_PORTS`.
/// Neuro doc 119 (operator go 2026-12-27): Telnet (23, 2323) and the Android debug port (5555), the ports the Mirai
/// family and Kimwolf spread on inside a home. Counted on 27 smart-home devices over 1,047 device-days: never more
/// than one inside peer in five minutes.
pub const LATERAL_PORTS: &[u16] = &[22, 23, 445, 2323, 3389, 5555, 5900, 5985, 5986];
/// Distinct internal peers (on any tracked port) within the window that trigger the
/// finding. Parity with `DEFAULT_LATERAL_THRESHOLD` (a normal client touches ONE file
/// server / jump host → distinct==1, can never cross this).
pub const LATERAL_THRESHOLD: u64 = 5;

const LAT_SRCS: usize = 64;
const LAT_PEER_SET: usize = 64;
/// A short window — a real sweep is fast (parity with `DEFAULT_LATERAL_WINDOW_SECS`=300s).
const LAT_WINDOW_SECS: u64 = 300;

static LAT_WIN: [AtomicU64; LAT_SRCS] = [const { AtomicU64::new(0) }; LAT_SRCS];
static LAT_GEN: [AtomicU64; LAT_SRCS] = [const { AtomicU64::new(1) }; LAT_SRCS];
static LAT_SRC: [AtomicU64; LAT_SRCS] = [const { AtomicU64::new(0) }; LAT_SRCS];
static LAT_DISTINCT: [AtomicU64; LAT_SRCS] = [const { AtomicU64::new(0) }; LAT_SRCS];
static LAT_PEER_GEN: [[AtomicU64; LAT_PEER_SET]; LAT_SRCS] =
    [const { [const { AtomicU64::new(0) }; LAT_PEER_SET] }; LAT_SRCS];
static LAT_PEER_KEY: [[AtomicU64; LAT_PEER_SET]; LAT_SRCS] =
    [const { [const { AtomicU64::new(0) }; LAT_PEER_SET] }; LAT_SRCS];

#[inline]
fn lat_is_tracked_port(port: u16) -> bool {
    let mut i = 0;
    while i < LATERAL_PORTS.len() {
        if LATERAL_PORTS[i] == port {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn lat_touch(src: u64) -> usize {
    let s = crate::ratelimit::slot(src, LAT_SRCS);
    let now = cntpct();
    let win = cntfrq().max(1).saturating_mul(LAT_WINDOW_SECS);
    let start = LAT_WIN[s].load(Ordering::Relaxed);
    if LAT_SRC[s].load(Ordering::Relaxed) != src || now.wrapping_sub(start) >= win {
        LAT_SRC[s].store(src, Ordering::Relaxed);
        LAT_WIN[s].store(now, Ordering::Relaxed);
        LAT_GEN[s].fetch_add(1, Ordering::Relaxed);
        LAT_DISTINCT[s].store(0, Ordering::Relaxed);
    }
    s
}

/// Observe one internal→internal connection ATTEMPT on a tracked admin port; add the
/// distinct internal PEER to the source's window set; return `true` once the distinct
/// peer count EXCEEDS `LATERAL_THRESHOLD`. All FP guards applied before any state is
/// touched: non-tracked port, non-internal src/dst, or a self-connection returns `false`.
pub fn lateral_observe(src: u32, dst: u32, dst_port: u16) -> bool {
    if src == 0 {
        return false;
    }
    // FP guard #1/#4: tracked port, internal→internal, not a self-connection.
    if !lat_is_tracked_port(dst_port) || !is_internal(src) || !is_internal(dst) || src == dst {
        return false;
    }
    let s = lat_touch(src as u64);
    let gen = LAT_GEN[s].load(Ordering::Relaxed);
    let pk = (dst as u64) | (1u64 << 48); // non-zero peer key
    let i = crate::ratelimit::slot(dst as u64, LAT_PEER_SET);
    if crate::ratelimit::set2_new(&LAT_PEER_GEN[s], &LAT_PEER_KEY[s], i, gen, pk) {
        LAT_DISTINCT[s].fetch_add(1, Ordering::Relaxed); // audit D7: two-way set, no re-count on a collision
    }
    LAT_DISTINCT[s].load(Ordering::Relaxed) > LATERAL_THRESHOLD
}

/// Distinct internal-peer count for `src` this window (0 if evicted / unattributed) — for
/// the selftest / SIEM context.
pub fn lateral_distinct_peers(src: u32) -> u64 {
    if src == 0 {
        return 0;
    }
    let s = crate::ratelimit::slot(src as u64, LAT_SRCS);
    if LAT_SRC[s].load(Ordering::Relaxed) != src as u64 {
        return 0;
    }
    LAT_DISTINCT[s].load(Ordering::Relaxed)
}

// =====================================================================================
// EXFIL (rule 1000025 / bulk outbound volume) — anomalous OUTBOUND (internal→external)
// byte volume from one source within a window. Volume-based; the upload/download RATIO
// refinement needs bidirectional flow accounting heqk does not yet carry (deferred, §2).
// =====================================================================================

/// Bytes from one source (internal→external) within the window before it's flagged as a
/// bulk-exfil candidate. A conservative bar; observe-only, so a generous default only
/// affects alert volume, never the wire.
pub const EXFIL_BYTES_THRESH: u64 = 50_000_000; // 50 MB / window
const EXFIL_SRCS: usize = 64;
const EXFIL_WINDOW_SECS: u64 = 60;

static EX_WIN: [AtomicU64; EXFIL_SRCS] = [const { AtomicU64::new(0) }; EXFIL_SRCS];
static EX_SRC: [AtomicU64; EXFIL_SRCS] = [const { AtomicU64::new(0) }; EXFIL_SRCS];
static EX_BYTES: [AtomicU64; EXFIL_SRCS] = [const { AtomicU64::new(0) }; EXFIL_SRCS];

/// Observe `bytes` of OUTBOUND traffic from `src`. Direction guard: internal source,
/// EXTERNAL destination (an internal→internal transfer is not exfil; an inbound flow is
/// not either). Accumulates per-source per-window; returns `true` once the window total
/// EXCEEDS `EXFIL_BYTES_THRESH`. Self-reverting by the window.
pub fn exfil_observe(src: u32, dst: u32, bytes: u64) -> bool {
    if src == 0 {
        return false;
    }
    // Outbound only: internal src → external dst.
    if !is_internal(src) || is_internal(dst) {
        return false;
    }
    exfil_count(src, dst, bytes)
}

/// The same meter for a device's IPv6 upload (operator go 2026-12-27; before, IPv6 was not counted at all, so a
/// device that uploads over IPv6 never raised rule 118). `src` is the device's behavioural identity: its IPv4 lease,
/// or its IPv6-only key in 248.0.0.0/5. `dst_key` is the outside address folded into 240.0.0.0/5
/// (`srckey::v6_peer`), which no IPv4 destination uses. IPv4 and IPv6 bytes of one device add up in one window.
pub fn exfil_observe6(src: u32, dst_key: u32, bytes: u64) -> bool {
    if src == 0 || !(is_internal(src) || src >> 27 == 0x1f) || dst_key >> 27 != 0x1e {
        return false;
    }
    exfil_count(src, dst_key, bytes)
}

/// Forget rule 118's byte counts (the replay's reset between its passes: the second pass added to the first, so
/// 30 MB raised the rule on the router path; Neuro's gap cases, 2026-12-27).
#[cfg_attr(not(feature = "detbench"), allow(dead_code))]
pub fn exfil_reset() {
    for a in EX_SRC.iter().chain(EX_BYTES.iter()).chain(EXS_KEY.iter()).chain(EXS_BYTES.iter()) {
        a.store(0, Ordering::Relaxed);
    }
}

fn exfil_count(src: u32, dst: u32, bytes: u64) -> bool {
    exfil_count_at(src, dst, bytes, cntpct(), cntfrq().max(1))
}

/// Eight places side by side for each key (one cache line of keys).
const SEATS: usize = 8;

/// The place of `key`: (index, its window is open). A key without one takes, among its eight, a place whose window is
/// over, or else the one with the smallest count. So two busy devices do not reset each other's count, which happened
/// to about 95 % of homes with 20 busy devices when each key had one place.
fn seat(keys: &[AtomicU64], starts: &[AtomicU64], counts: &[AtomicU64], key: u64, now: u64, window: u64) -> (usize, bool) {
    seat_by(keys, starts, key, now, window, |i| counts[i].load(Ordering::Relaxed))
}

/// `seat` with the caller's measure of what a place holds.
pub(crate) fn seat_by(keys: &[AtomicU64], starts: &[AtomicU64], key: u64, now: u64, window: u64, holds: impl Fn(usize) -> u64) -> (usize, bool) {
    let base = crate::ratelimit::slot(key, keys.len() / SEATS) * SEATS;
    let (mut at, mut least) = (base, u64::MAX);
    for i in base..base + SEATS {
        let k = keys[i].load(Ordering::Relaxed);
        let open = k != 0 && now.wrapping_sub(starts[i].load(Ordering::Relaxed)) < window;
        if k == key {
            return (i, open);
        }
        let n = if open { holds(i).saturating_add(1) } else { 0 };
        if n < least {
            (at, least) = (i, n);
        }
    }
    (at, false)
}

fn exfil_count_at(src: u32, dst: u32, bytes: u64, now: u64, freq: u64) -> bool {
    let (s, open) = seat(&EX_SRC, &EX_WIN, &EX_BYTES, src as u64, now, freq.saturating_mul(EXFIL_WINDOW_SECS));
    let total = if open {
        EX_BYTES[s].fetch_add(bytes, Ordering::Relaxed).saturating_add(bytes)
    } else {
        EX_SRC[s].store(src as u64, Ordering::Relaxed);
        EX_WIN[s].store(now, Ordering::Relaxed);
        EX_BYTES[s].store(bytes, Ordering::Relaxed);
        bytes
    };
    // the packet that opens a window counts in the slow tier too
    total > EXFIL_BYTES_THRESH || exfil_slow(src, dst, bytes, now, freq)
}

/// Low-and-slow tier (detection benchmark 2026-11-09: 8 MB/min for 15 min passed under the 50 MB/min bar):
/// more than `EXFIL_SLOW_BYTES` from one inside source to ONE outside destination within
/// `EXFIL_SLOW_SECS`. Per destination, so a household's many cloud services do not add up.
pub const EXFIL_SLOW_BYTES: u64 = 100_000_000;
const EXFIL_SLOW_SECS: u64 = 900;
const EXS_N: usize = 64;
static EXS_KEY: [AtomicU64; EXS_N] = [const { AtomicU64::new(0) }; EXS_N];
static EXS_WIN: [AtomicU64; EXS_N] = [const { AtomicU64::new(0) }; EXS_N];
static EXS_BYTES: [AtomicU64; EXS_N] = [const { AtomicU64::new(0) }; EXS_N];
fn exfil_slow(src: u32, dst: u32, bytes: u64, now: u64, freq: u64) -> bool {
    let key = ((src as u64) << 32) | dst as u64;
    let (i, open) = seat(&EXS_KEY, &EXS_WIN, &EXS_BYTES, key, now, freq.saturating_mul(EXFIL_SLOW_SECS));
    if !open {
        EXS_KEY[i].store(key, Ordering::Relaxed);
        EXS_WIN[i].store(now, Ordering::Relaxed);
        EXS_BYTES[i].store(bytes, Ordering::Relaxed);
        return false;
    }
    EXS_BYTES[i].fetch_add(bytes, Ordering::Relaxed) + bytes > EXFIL_SLOW_BYTES
}

/// `[P-exfil-seats]`: rule 118 with a whole home sending at once, and a slow upload whose every packet opens a window.
#[cfg(not(feature = "cm5"))]
pub fn exfil_seats_selftest() -> bool {
    exfil_reset();
    let out = |i: u32| u32::from_be_bytes([203, 0, 113, i as u8]);
    let dev = |i: u32| u32::from_be_bytes([10, 99, 0, 10 + i as u8]);
    // 20 devices send in turn, 60 MB each within one minute: every one of them is noticed
    let mut seen = 0u32;
    for round in 0..12u64 {
        for i in 0..20 {
            if exfil_count_at(dev(i), out(1), 5_000_000, 1_000 + round * 4, 1) {
                seen |= 1 << i;
            }
        }
    }
    let busy = seen == (1 << 20) - 1;
    exfil_reset();
    // the same devices with 2 MB each: none
    let mut quiet = true;
    for round in 0..4u64 {
        for i in 0..20 {
            quiet &= !exfil_count_at(dev(i), out(2), 500_000, 1_000 + round * 10, 1);
        }
    }
    exfil_reset();
    // 26 MB every 61 s to one address: over 100 MB with the fourth
    let hits: [bool; 4] = core::array::from_fn(|n| exfil_count_at(dev(1), out(3), 26_000_000, 5_000 + n as u64 * 61, 1));
    exfil_reset();
    // more keys than places: the largest count keeps its place
    let _ = exfil_count_at(dev(1), out(4), 40_000_000, 9_000, 1);
    for i in 0..2_000u32 {
        let _ = exfil_count_at(0x0A64_0000 + i, out(5), 1_500, 9_001, 1);
    }
    let kept = exfil_count_at(dev(1), out(4), 11_000_000, 9_002, 1);
    exfil_reset();
    let pass = busy && quiet && hits == [false, false, false, true] && kept;
    arch_aarch64::_print(format_args!(
        " [P-exfil-seats] {} — rule 118: 20 devices with 60 MB each in one minute are all noticed={} with 2 MB none={} 26 MB every 61 s counts from the first packet={} 2,000 small senders do not push out a large one={}\n",
        if pass { "PASS" } else { "FAIL" }, busy, quiet, hits == [false, false, false, true], kept));
    pass
}

// =====================================================================================
// DNS ANALYTICS (rules 1000002 / 1000021 / 1000011) — tunneling / DGA / high-entropy
// QNAME. FEASIBLE on heqk: `net::parse` locates the UDP L4 header; the DNS message
// follows the 8-byte UDP header, so the QNAME is parsable in-kernel. Heuristic (honest):
//   * TUNNELING — an excessively long total QNAME, or one very long label (base32/base64
//     data smuggled as a hostname).
//   * DGA / high-entropy — a long label whose byte-diversity is near its length AND that
//     mixes digits (the tell of an algorithmically-generated domain vs a dictionary word).
// DEFERRED (noted, not faked): true Shannon-entropy / n-gram / NN DGA scoring, and DNS
// name-compression-pointer following — this reads the QNAME up to the first pointer.
// =====================================================================================

pub const DNS_PORT: u16 = 53;
/// Total QNAME length above which the name is tunneling-shaped.
pub const DNS_TUNNEL_QNAME_LEN: usize = 100;
/// A single label longer than this is data-smuggling-shaped (base32/64 blob).
pub const DNS_TUNNEL_LABEL_LEN: usize = 50;
/// A label must be at least this long before DGA/entropy scoring applies.
pub const DNS_DGA_MIN_LABEL: usize = 12;

/// Analyze the QNAME of a DNS query/response frame. `None` = not a DNS packet (or
/// unparseable) — the caller emits nothing. `Some(true)` = tunneling/DGA/high-entropy
/// shaped; `Some(false)` = a normal-looking name. Pure, stateless, bounds-checked
/// (`.get()` everywhere) — no OOB on a crafted/truncated frame.
pub fn dns_qname_anomaly(frame: &[u8]) -> Option<bool> {
    let meta = crate::net::parse(frame)?;
    if meta.ip_proto != crate::net::IPPROTO_UDP || !meta.has_l4_ports() {
        return None;
    }
    if meta.dst_port != DNS_PORT && meta.src_port != DNS_PORT {
        return None;
    }
    // DNS message = UDP payload = l4_off + 8 (UDP header). Need the 12-byte DNS header.
    let dns = meta.l4_off + 8;
    if dns + 12 > frame.len() {
        return None;
    }
    // QNAME begins right after the fixed 12-byte header.
    let mut off = dns + 12;
    let mut total_len = 0usize;
    let mut longest_len = 0usize;
    let mut longest_distinct = 0u32;
    let mut longest_digits = 0usize;
    // Bound the label walk (a legit QNAME has few labels; this also caps a hostile loop).
    for _ in 0..64 {
        let len = *frame.get(off)? as usize;
        if len == 0 {
            break; // end of name
        }
        if len & 0xc0 != 0 {
            break; // compression pointer / reserved — stop (deferred: pointer following)
        }
        let label = frame.get(off + 1..off + 1 + len)?;
        total_len += len + 1;
        if len > longest_len {
            longest_len = len;
            // Byte-diversity (distinct byte values) + digit count over this label.
            let mut seen = [0u64; 4]; // 256-bit presence bitset, no alloc
            let mut distinct = 0u32;
            let mut digits = 0usize;
            for &b in label {
                let w = (b >> 6) as usize;
                let bit = 1u64 << (b & 0x3f);
                if seen[w] & bit == 0 {
                    seen[w] |= bit;
                    distinct += 1;
                }
                if b.is_ascii_digit() {
                    digits += 1;
                }
            }
            longest_distinct = distinct;
            longest_digits = digits;
        }
        off += 1 + len;
    }

    // TUNNELING — an over-long total name or a single over-long label.
    if total_len > DNS_TUNNEL_QNAME_LEN || longest_len > DNS_TUNNEL_LABEL_LEN {
        return Some(true);
    }
    // DGA / high-entropy — a long label whose byte-diversity is near its length AND that
    // mixes in digits (dictionary words are low-diversity and rarely digit-laden).
    if longest_len >= DNS_DGA_MIN_LABEL
        && (longest_distinct as usize) * 4 >= longest_len * 3
        && longest_digits * 4 >= longest_len
    {
        return Some(true);
    }
    Some(false)
}

// ---- test-only reset hooks (isolate the injected-clock beacon table between assertions)
#[cfg(not(feature = "cm5"))]
pub fn beacon_reset_for_test() {
    let mut i = 0;
    while i < BEACON_KEYS {
        BC_KEY[i].store(0, Ordering::Relaxed);
        BC_FILL[i].store(0, Ordering::Relaxed);
        BC_POS[i].store(0, Ordering::Relaxed);
        i += 1;
    }
}


// =====================================================================================
// BRUTE FORCE (rule 124, T1110) — many connection attempts from ONE source to ONE admin service on ONE
// server: password guessing against SSH / RDP / VNC / SMB / databases / mail. The port-scan tier counts
// DISTINCT ports, so a single-port guessing burst never reaches it. Legacy NAPSE counted > 50 SYN-only
// packets to an admin port with no evidence the service exists. Here (ADR 0049 D3 rule): it fires only if
// that server ANSWERED at least once in the window (a SYN-ACK was seen) — hammering a closed or absent
// service is noise, not a login attempt. Observe-only (behavioural, ADR 0023); the management floor is
// exempt (the operator's own SSH); a refire cooldown keeps one burst one alert.
// =====================================================================================

pub const BRUTE_PORTS: &[u16] = &[21, 22, 23, 25, 110, 143, 445, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 27017];
/// Attempts to one service within the window that make a burst.
pub const BRUTE_THRESHOLD: u64 = 20;
const BRUTE_WINDOW_SECS: u64 = 60;
const BRUTE_COOLDOWN_SECS: u64 = 600;
const BRUTE_SLOTS: usize = 128;

static BF_KEY: [AtomicU64; BRUTE_SLOTS] = [const { AtomicU64::new(0) }; BRUTE_SLOTS];
static BF_WIN: [AtomicU64; BRUTE_SLOTS] = [const { AtomicU64::new(0) }; BRUTE_SLOTS];
static BF_COUNT: [AtomicU64; BRUTE_SLOTS] = [const { AtomicU64::new(0) }; BRUTE_SLOTS];
static BF_ANSWERED: [AtomicU64; BRUTE_SLOTS] = [const { AtomicU64::new(0) }; BRUTE_SLOTS];
static BF_FIRED: [AtomicU64; BRUTE_SLOTS] = [const { AtomicU64::new(0) }; BRUTE_SLOTS];
/// Audit D9: the tuple `BF_FIRED` belongs to. A colliding tuple that takes the slot starts with no cooldown
/// (before, it inherited the evicted tuple's and stayed silent for up to `BRUTE_COOLDOWN_SECS`).
static BF_FIRED_KEY: [AtomicU64; BRUTE_SLOTS] = [const { AtomicU64::new(0) }; BRUTE_SLOTS];
/// Slow tier (detection benchmark 2026-11-09: one attempt every 30 s never reached 20 per minute): the same
/// (client, server, service) with `BRUTE_SLOW_THRESHOLD` attempts in `BRUTE_SLOW_SECS`, answered.
pub const BRUTE_SLOW_THRESHOLD: u64 = 30;
const BRUTE_SLOW_SECS: u64 = 1800;
static BFS_WIN: [AtomicU64; BRUTE_SLOTS] = [const { AtomicU64::new(0) }; BRUTE_SLOTS];
static BFS_COUNT: [AtomicU64; BRUTE_SLOTS] = [const { AtomicU64::new(0) }; BRUTE_SLOTS];
static BFS_KEY: [AtomicU64; BRUTE_SLOTS] = [const { AtomicU64::new(0) }; BRUTE_SLOTS];
static BFS_ANSWERED: [AtomicU64; BRUTE_SLOTS] = [const { AtomicU64::new(0) }; BRUTE_SLOTS];

fn brute_key(src: u32, dst: u32, port: u16) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in src.to_be_bytes().iter().chain(dst.to_be_bytes().iter()).chain(port.to_be_bytes().iter()) {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h | 1
}

/// The place of a key. Not `k % BRUTE_SLOTS`: every key is odd, so half of the places stayed empty.
fn brute_slot(k: u64) -> usize {
    crate::ratelimit::slot(k, BRUTE_SLOTS)
}

/// Test hook: is an attempt from `src` to `dst:port` in the (slow-tier) brute-force window?
pub fn brute_tracked(src: u32, dst: u32, port: u16) -> bool {
    let k = brute_key(src, dst, port);
    BFS_KEY[brute_slot(k)].load(Ordering::Relaxed) == k
}

/// The admin SERVER answered `client` on `port` (a SYN-ACK from server -> client).
pub fn brute_answer_at(server: u32, client: u32, port: u16, now: u64) {
    if !BRUTE_PORTS.contains(&port) || client == 0 {
        return;
    }
    let k = brute_key(client, server, port);
    let s = brute_slot(k);
    if BF_KEY[s].load(Ordering::Relaxed) == k && now.saturating_sub(BF_WIN[s].load(Ordering::Relaxed)) < BRUTE_WINDOW_SECS {
        BF_ANSWERED[s].store(1, Ordering::Relaxed);
    }
    if BFS_KEY[s].load(Ordering::Relaxed) == k && now.saturating_sub(BFS_WIN[s].load(Ordering::Relaxed)) < BRUTE_SLOW_SECS {
        BFS_ANSWERED[s].store(1, Ordering::Relaxed);
    }
}

/// A connection attempt (SYN-only) from `src` to `dst:port`. True once per burst (then cooldown).
pub fn brute_attempt_at(src: u32, dst: u32, port: u16, now: u64) -> bool {
    if src == 0 || !BRUTE_PORTS.contains(&port) || crate::verdict::is_allowlisted(src) {
        return false;
    }
    let k = brute_key(src, dst, port);
    let s = brute_slot(k);
    // slow tier first (its own window; the fast path below may return early)
    let slow = if BFS_KEY[s].load(Ordering::Relaxed) != k || now.saturating_sub(BFS_WIN[s].load(Ordering::Relaxed)) >= BRUTE_SLOW_SECS {
        BFS_KEY[s].store(k, Ordering::Relaxed);
        BFS_WIN[s].store(now, Ordering::Relaxed);
        BFS_COUNT[s].store(1, Ordering::Relaxed);
        BFS_ANSWERED[s].store(0, Ordering::Relaxed);
        false
    } else {
        BFS_COUNT[s].fetch_add(1, Ordering::Relaxed) + 1 >= BRUTE_SLOW_THRESHOLD && BFS_ANSWERED[s].load(Ordering::Relaxed) != 0
    };
    if slow {
        let last = brute_fired(s, k);
        if last == 0 || now.saturating_sub(last) >= BRUTE_COOLDOWN_SECS {
            brute_set_fired(s, k, now);
            return true;
        }
    }
    if BF_KEY[s].load(Ordering::Relaxed) != k || now.saturating_sub(BF_WIN[s].load(Ordering::Relaxed)) >= BRUTE_WINDOW_SECS {
        BF_KEY[s].store(k, Ordering::Relaxed);
        BF_WIN[s].store(now, Ordering::Relaxed);
        BF_COUNT[s].store(1, Ordering::Relaxed);
        BF_ANSWERED[s].store(0, Ordering::Relaxed);
        return false;
    }
    let n = BF_COUNT[s].fetch_add(1, Ordering::Relaxed) + 1;
    if n < BRUTE_THRESHOLD || BF_ANSWERED[s].load(Ordering::Relaxed) == 0 {
        return false;
    }
    let last = brute_fired(s, k);
    if last != 0 && now.saturating_sub(last) < BRUTE_COOLDOWN_SECS {
        return false;
    }
    brute_set_fired(s, k, now);
    true
}

/// When this slot last fired FOR TUPLE `k` (0 = never, or another tuple fired it).
fn brute_fired(s: usize, k: u64) -> u64 {
    if BF_FIRED_KEY[s].load(Ordering::Relaxed) == k { BF_FIRED[s].load(Ordering::Relaxed) } else { 0 }
}

fn brute_set_fired(s: usize, k: u64, now: u64) {
    BF_FIRED_KEY[s].store(k, Ordering::Relaxed);
    BF_FIRED[s].store(now.max(1), Ordering::Relaxed);
}

/// Clear the table (tests).
pub fn brute_reset() {
    for s in 0..BRUTE_SLOTS {
        BF_KEY[s].store(0, Ordering::Relaxed);
        BF_FIRED[s].store(0, Ordering::Relaxed);
        BF_FIRED_KEY[s].store(0, Ordering::Relaxed);
        BFS_KEY[s].store(0, Ordering::Relaxed);
    }
}

/// `[P-brute]`: fires on an answered single-service burst, once; silent on a closed service, a few
/// logins, a different-ports pattern, and the management floor.
pub fn brute_selftest() -> bool {
    brute_reset();
    let (att, srv) = (0xC633_6401u32, 0x0A63_000Au32); // 198.51.100.1 -> 10.99.0.10
    let t = 1_000u64;
    let _ = brute_attempt_at(att, srv, 22, t);
    brute_answer_at(srv, att, 22, t);
    let mut fired = 0;
    for i in 1..40u64 {
        if brute_attempt_at(att, srv, 22, t + i) { fired += 1; }
        brute_answer_at(srv, att, 22, t + i);
    }
    let burst = fired == 1;
    // closed service: 40 SYNs, never answered
    let mut closed = false;
    for i in 0..40u64 { closed |= brute_attempt_at(att, srv, 3389, t + i); }
    // a few legit logins
    let mut few = false;
    for i in 0..5u64 { few |= brute_attempt_at(0x0A63_0014, srv, 22, t + i); brute_answer_at(srv, 0x0A63_0014, 22, t + i); }
    // one attempt per port across ports (the scan tier's case, not brute force)
    let mut spread = false;
    for (i, p) in BRUTE_PORTS.iter().enumerate() { spread |= brute_attempt_at(0xC633_6402, srv, *p, t + i as u64); brute_answer_at(srv, 0xC633_6402, *p, t + i as u64); }
    // management floor source never fires
    let (fnet, _, _) = crate::verdict::mgmt_floor();
    let mut mgmt = false;
    for i in 0..40u64 { mgmt |= brute_attempt_at(fnet | 5, srv, 22, t + i); brute_answer_at(srv, fnet | 5, 22, t + i); }
    brute_reset();
    // audit D9: a cooldown belongs to the tuple that fired, not to the slot (a colliding tuple starts clean)
    brute_set_fired(5, 0x1111, t);
    let own_cooldown = brute_fired(5, 0x1111) == t;
    let collider_clean = brute_fired(5, 0x2222) == 0;
    brute_reset();
    let per_key = own_cooldown && collider_clean;
    // all places are used: 1,000 different attempts reach at least 120 of the 128
    let mut used = [false; BRUTE_SLOTS];
    for i in 0..1_000u32 {
        used[brute_slot(brute_key(0xC633_0000 + i, srv, 22))] = true;
    }
    let places = used.iter().filter(|u| **u).count();
    let pass = burst && !closed && !few && !spread && !mgmt && per_key && places >= 120;
    arch_aarch64::_print(format_args!(
        " [P-brute] {} — rule 124 brute force (T1110, observe-only): answered 40-attempt burst on :22 fires once={} | closed service (never answered) silent={} | 5 legit logins silent={} | one-per-port spread silent={} | management floor exempt={} | cooldown per tuple, not per slot (D9)={} | places used {} of {}\n",
        if pass { "PASS" } else { "FAIL" }, burst, !closed, !few, !spread, !mgmt, per_key, places, BRUTE_SLOTS
    ));
    pass
}

/// `[P-beacon-busy]` — beaconing from a BUSY host. Before the fix every (dst, port) of one source shared a single
/// slot, so a host that did anything besides beaconing never accumulated a ring. Here a host beacons to its C2
/// every 60 s (8 beats) while opening 40 connections to other destinations between beats: it must be detected;
/// a host with the same churn and no regular destination must not be.
#[cfg(not(feature = "cm5"))]
pub fn beacon_busy_selftest() -> bool {
    beacon_reset_for_test();
    let host = u32::from_be_bytes([10, 99, 0, 10]);
    let c2 = u32::from_be_bytes([203, 0, 113, 50]);
    let mut fired = false;
    let mut t = 1_000u64;
    for beat in 0..8u32 {
        fired |= beacon_observe_at(host, c2, 443, t);
        for k in 0..40u32 {
            // browsing: distinct destinations, irregular times (never a beacon themselves)
            let d = u32::from_be_bytes([100, 64, (beat * 40 + k) as u8, (k * 7) as u8]);
            let _ = beacon_observe_at(host, d, 443, t + 1 + (k as u64 * 13) % 50);
        }
        t += 60;
    }
    // control: the same churn, no regular destination -> no beacon
    beacon_reset_for_test();
    let quiet = u32::from_be_bytes([10, 99, 0, 11]);
    let mut false_pos = false;
    let mut t = 1_000u64;
    for beat in 0..8u32 {
        for k in 0..40u32 {
            let d = u32::from_be_bytes([100, 65, (beat * 40 + k) as u8, (k * 7) as u8]);
            false_pos |= beacon_observe_at(quiet, d, 443, t + 1 + (k as u64 * 13) % 50);
        }
        t += 60;
    }
    beacon_reset_for_test();
    let pass = fired && !false_pos;
    arch_aarch64::_print(format_args!(
        " [P-beacon-busy] {} — beaconing from a busy host (C2 every 60 s x8 + 40 other connections between beats) detected={} | same churn, no regular destination, no beacon={}\n",
        if pass { "PASS" } else { "FAIL" }, fired, !false_pos
    ));
    pass
}
