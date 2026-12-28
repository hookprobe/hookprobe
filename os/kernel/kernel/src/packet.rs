// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P5 — Packet Engine: the zero-copy SPSC datapath (the north-star).
//!
//! A descriptor ring carries indices + metadata; packet payloads live once in a
//! frame pool and are inspected IN PLACE (never copied through the ring). The
//! producer (NIC-side) writes a packet into a pool frame and publishes a
//! descriptor with release ordering; the consumer (detection-side) acquires it,
//! runs a verdict against the payload in place, and frees the slot. Layout per
//! ZEROCOPY_IPC_RING.md. The verdict here is a native stand-in for the JIT'd
//! RFC 9669 BPF program (that's the AI Runtime, P6); the datapath is the point.

use core::ptr::{addr_of_mut, write_volatile};
use core::sync::atomic::{AtomicU32, Ordering};

const RING_SIZE: u32 = 8; // power of two
const POOL: usize = 8;
pub const FRAME_SZ: usize = 2048;
const BLOCKED_PORT: u16 = 4444;

pub const PASS: u16 = 1;
pub const DROP: u16 = 2;

#[derive(Clone, Copy)]
struct Desc {
    frame: u32,
    len: u16,
    verdict: u16,
}

// Region A: producer/consumer indices (own cache lines in production — separated
// to avoid false sharing). Region B: the descriptor ring.
static HEAD: AtomicU32 = AtomicU32::new(0);
static TAIL: AtomicU32 = AtomicU32::new(0);
static mut DESCS: [Desc; RING_SIZE as usize] =
    [Desc { frame: 0, len: 0, verdict: 0 }; RING_SIZE as usize];

fn frame_ptr(pool_base: usize, frame: usize) -> usize {
    pool_base + frame * FRAME_SZ
}

/// NIC-side: "receive" packet `idx` by writing its bytes into a pool frame (the
/// DMA-equivalent write — the only data move), then publish a descriptor.
/// Returns false if the ring is full (backpressure).
pub fn produce(pool_base: usize, idx: usize) -> bool {
    let h = HEAD.load(Ordering::Relaxed);
    let t = TAIL.load(Ordering::Acquire);
    if h.wrapping_sub(t) >= RING_SIZE {
        return false; // ring full
    }
    let frame = (h as usize) % POOL;
    let p = frame_ptr(pool_base, frame) as *mut u8;
    // A REAL Ethernet/IPv4/UDP frame with the dst port at its true L4 offset, so
    // the datapath exercises the parser + L4-offset rule end to end.
    let port: u16 = if idx.is_multiple_of(2) { BLOCKED_PORT } else { 80 };
    let flen = {
        let buf = unsafe { core::slice::from_raw_parts_mut(p, FRAME_SZ) };
        build_udp_frame(buf, port)
    };
    let slot = (h % RING_SIZE) as usize;
    unsafe {
        addr_of_mut!(DESCS)
            .cast::<Desc>()
            .add(slot)
            .write(Desc { frame: frame as u32, len: flen as u16, verdict: 0 });
    }
    HEAD.store(h.wrapping_add(1), Ordering::Release); // publish (release)
    true
}

/// Like `produce`, but for a REAL packet: copy `bytes` into a pool frame (the
/// NIC's DMA already delivered them; this is the driver handing them to the
/// engine) and publish a descriptor. Returns false if the ring is full.
pub fn produce_raw(pool_base: usize, bytes: &[u8]) -> bool {
    let h = HEAD.load(Ordering::Relaxed);
    let t = TAIL.load(Ordering::Acquire);
    if h.wrapping_sub(t) >= RING_SIZE {
        return false;
    }
    let frame = (h as usize) % POOL;
    let p = frame_ptr(pool_base, frame) as *mut u8;
    let n = bytes.len().min(FRAME_SZ);
    for (i, b) in bytes.iter().take(n).enumerate() {
        unsafe { write_volatile(p.add(i), *b) };
    }
    let slot = (h % RING_SIZE) as usize;
    unsafe {
        addr_of_mut!(DESCS)
            .cast::<Desc>()
            .add(slot)
            .write(Desc { frame: frame as u32, len: n as u16, verdict: 0 });
    }
    HEAD.store(h.wrapping_add(1), Ordering::Release);
    true
}

/// Detection-side: dequeue one descriptor, inspect the payload IN PLACE (no
/// copy) via the verdict, write the verdict back, free the slot. Returns
/// (dst_port, verdict), or None if the ring is empty.
pub fn consume_one(pool_base: usize) -> Option<(u16, u16)> {
    let t = TAIL.load(Ordering::Relaxed);
    let h = HEAD.load(Ordering::Acquire); // see the published descriptor + payload
    if t == h {
        return None; // empty
    }
    let slot = (t % RING_SIZE) as usize;
    let dp = unsafe { addr_of_mut!(DESCS).cast::<Desc>().add(slot) };
    let mut d = unsafe { dp.read() };
    let p = frame_ptr(pool_base, d.frame as usize) as *const u8;
    // Parse + classify in place (zero copy): one parse yields both the real
    // L4 dst-port and the verdict.
    let frame = unsafe { core::slice::from_raw_parts(p, d.len as usize) };
    let (port, verdict) = classify(frame);
    if verdict == DROP {
        // DET-10: COUNT the drop but do not add to the score here. A rule-driven drop
        // was already scored with its rule's SEVERITY inside classify (emit_rule_hit);
        // adding the generic PacketDrop weight too would double-count it. A malformed
        // drop is fail-closed hygiene that shouldn't inflate the threat score.
        crate::telemetry::emit_count(crate::telemetry::Event::PacketDrop);
    }
    d.verdict = verdict;
    unsafe { dp.write(d) };
    TAIL.store(t.wrapping_add(1), Ordering::Release); // free the slot
    Some((port, verdict))
}

/// The verdict IS the AI Runtime (P6): parse the frame (Ethernet/IPv4/L4, all
/// bounds-checked in `net.rs`), then run the signed threat rule against the
/// located L4 header in place. Returns (dst_port, verdict). Malformed/truncated
/// frames fail safe to DROP; non-TCP/UDP frames (ARP, ICMP, …) carry no port
/// threat and PASS.
/// DET-4: the L2 and FLOW tiers self-parse at FIXED offsets (ethertype@12, IP@14,
/// proto@23, src@26, TCP-flags@47). A single 802.1Q tag shifts every field +4, so a
/// tagged SYN flood or blocklisted source reads as a non-IPv4 frame and slips the
/// ARP-guard, the rate-limiter and the threat-feed. Normalize by STRIPPING VLAN tags
/// into `buf` so those tiers always see a canonical untagged frame. Returns the raw
/// frame unchanged on the fast path (no tags → no copy).
// G34: the VLAN-normalised view used to live in a ZEROED 2 KB stack array — twice per packet (verdict +
// classify_tiers), ~4 KB of memset on every frame even when the frame is untagged and the buffer is never
// touched. The datapath is single-core with IRQs off, so one static scratch serves both; a re-entrancy guard
// falls back to a stack buffer if that assumption is ever broken (correctness never depends on it).
static mut SCRATCH: [u8; FRAME_SZ] = [0; FRAME_SZ];
static SCRATCH_BUSY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Run `f` with the VLAN-normalised view of `frame`.
fn with_normalized<R>(frame: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    use core::sync::atomic::Ordering;
    let et = if frame.len() >= 14 { ((frame[12] as u16) << 8) | frame[13] as u16 } else { 0 };
    if et != crate::net::ETHERTYPE_VLAN && et != crate::net::ETHERTYPE_QINQ {
        return f(frame); // untagged (the common case): no copy, no buffer
    }
    if SCRATCH_BUSY.swap(true, Ordering::Acquire) {
        let mut local = [0u8; FRAME_SZ];
        return f(strip_vlan(frame, &mut local));
    }
    let r = f(strip_vlan(frame, unsafe { &mut *core::ptr::addr_of_mut!(SCRATCH) }));
    SCRATCH_BUSY.store(false, Ordering::Release);
    r
}

fn strip_vlan<'a>(frame: &'a [u8], buf: &'a mut [u8]) -> &'a [u8] {
    use crate::net::{ETHERTYPE_QINQ, ETHERTYPE_VLAN, MAX_VLAN_TAGS};
    if frame.len() < 16 {
        return frame; // too short to carry a tag; nothing to strip
    }
    let et0 = ((frame[12] as u16) << 8) | frame[13] as u16;
    if et0 != ETHERTYPE_VLAN && et0 != ETHERTYPE_QINQ {
        return frame; // fast path: untagged
    }
    // Walk (bounded) to the inner ethertype and the L3 start, mirroring net::parse.
    let mut l3 = crate::net::ETH_HLEN; // 14
    let mut inner = et0;
    let mut tags = 0;
    while (inner == ETHERTYPE_VLAN || inner == ETHERTYPE_QINQ) && tags < MAX_VLAN_TAGS {
        // AUD-NET-1: a VLAN tag is [TPID:2][TCI:2][inner ethertype:2]. `l3` points at
        // the TCI, so the inner ethertype is at l3+2 — NOT l3 (which is the TCI). The
        // original code read the TCI as the ethertype, writing garbage into the
        // normalized frame and re-opening the DET-4 bypass. Mirror net::parse exactly.
        if l3 + 4 > frame.len() {
            return frame; // truncated tag; leave to net::parse to fail-close
        }
        inner = ((frame[l3 + 2] as u16) << 8) | frame[l3 + 3] as u16; // ethertype after the 2-byte TCI
        l3 += 4;
        tags += 1;
    }
    // Build dst(6)+src(6)+inner_ethertype(2)+L3.. into buf.
    let l3_len = frame.len() - l3;
    if 14 + l3_len > buf.len() {
        return frame; // won't fit; raw frame is the safe fallback
    }
    buf[..12].copy_from_slice(&frame[..12]);
    buf[12] = (inner >> 8) as u8;
    buf[13] = inner as u8;
    buf[14..14 + l3_len].copy_from_slice(&frame[l3..]);
    &buf[..14 + l3_len]
}

/// segmetal metal observability: total segmentation reach-DROPs since boot (the armed-DROP
/// proof reads this — a reach-drop is otherwise event-less by design). segmetal-only, never shipped.
#[cfg(feature = "segmetal")]
static SEG_REACH_DROPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "segmetal")]
pub fn seg_reach_drops() -> u64 {
    SEG_REACH_DROPS.load(core::sync::atomic::Ordering::Relaxed)
}

/// P17 — the public verdict entry point. Both IPS gates (netq::rx_publish on
/// ingress, netq::tx_drain on egress) call THIS so the userspace IP service is a
/// *client* of the signed rule plane, never a bypass of it. Returns
/// (dst_port, verdict) where verdict is PASS or DROP. Malformed/truncated frames
/// fail closed to DROP. Same code path as the inline datapath verdict.
/// Which side the frame being classified arrived on (PS-14). Set only around one `verdict_lan` / `verdict_wan` call on
/// core 0's packet path (single writer, ADR 0060); every other entry point leaves it UNSCOPED: a path with no port
/// distinction (the single-NIC sensor, the management plane, benches). Rules 1/2/3 treat UNSCOPED as the internet
/// (fail-closed); rule 126 falls back to the source address there.
pub(crate) const ING_UNSCOPED: u8 = 0;
pub(crate) const ING_LAN: u8 = 1;
pub(crate) const ING_WAN: u8 = 2;
static INGRESS: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(ING_UNSCOPED);

/// Run `f` with the ingress side set to `side` (restored to UNSCOPED after).
pub(crate) fn with_ingress<R>(side: u8, f: impl FnOnce() -> R) -> R {
    INGRESS.store(side, Ordering::Relaxed);
    let r = f();
    INGRESS.store(ING_UNSCOPED, Ordering::Relaxed);
    r
}

/// `verdict` for a frame received on a LAN-side port (operator 2026-11-30, Neuro doc 62 R-M5: the classic port blocks
/// drop inbound traffic only; a LAN device's own use of those ports is observed). The scope comes from the ingress
/// port, never from the source address: a WAN-side RFC 1918 / CGNAT neighbour or a spoofed private source is still
/// the internet.
pub fn verdict_lan(frame: &[u8]) -> (u16, u16) {
    with_ingress(ING_LAN, || verdict(frame))
}

/// `verdict` for a frame received on the WAN port (PS-14): whatever its source address, it is not a LAN device's
/// (rule 126 never enforces on it; rules 1/2/3 drop it).
pub fn verdict_wan(frame: &[u8]) -> (u16, u16) {
    with_ingress(ING_WAN, || verdict(frame))
}

/// True only inside `verdict_lan`.
pub fn ingress_is_lan() -> bool {
    INGRESS.load(Ordering::Relaxed) == ING_LAN
}

/// The ingress side: `Some(true)` inside `verdict_lan`, `Some(false)` inside `verdict_wan`, `None` on an unscoped path.
pub fn ingress_side() -> Option<bool> {
    match INGRESS.load(Ordering::Relaxed) {
        ING_LAN => Some(true),
        ING_WAN => Some(false),
        _ => None,
    }
}

pub fn verdict(frame: &[u8]) -> (u16, u16) {
    // Bench HTTP lens: every LAN-side or unscoped frame, and WAN-side IPv6 (no NAT). WAN-side IPv4 is tapped after
    // un-NAT instead (apcore, beside scan_response_hook): here it is still addressed to the WAN IP.
    #[cfg(feature = "httplens")]
    if ingress_side() != Some(false) || (frame.len() >= 14 && frame[12..14] == [0x86, 0xDD]) {
        crate::httplens::tap(frame, ingress_side() == Some(true)); // LAN side: a station (doc 100 device-days)
    }
    let (port, v) = classify(frame); #[cfg(feature = "svcdeps")] crate::svcprobe::note_classified(); // ADR 0089 D3 detect.tap (bench)
    // M-segmentation reach gate (C6): a POLICY drop applied AFTER the threat pipeline has
    // PASSed the frame — the kill-switch pattern, NOT a FindingClass. Inert unless the reach
    // plane is ARMED (C7) by an authenticated authority; fail-open (Full default / mgmt floor
    // / infra carve-out) otherwise. A threat DROP is never second-guessed here (threats drop
    // regardless of reach). Keyed on the frame's OWN src MAC (no victim-framing path).
    // G34: while the plane is disarmed reach_allow is `true` for every frame — skip the address work.
    if v == PASS && frame.len() >= 12 && crate::segment::reach_armed() {
        let mac_key = crate::ratelimit::mac_hash(&frame[6..12]);
        let (src, dst) = with_normalized(frame, |nframe| (crate::net::eth_ipv4_src(nframe), crate::net::eth_ipv4_dst(nframe).unwrap_or(0)));
        let dst_internal = dst != 0 && crate::behavioral::is_internal(dst);
        if !crate::segment::reach_allow(src, mac_key, dst, dst_internal) {
            // Segmentation POLICY drop — a distinct INFO event (C5), NOT a threat: it must not
            // feed QSecBit / corroboration / the threat score, so it is NOT run through the
            // detection event ring here.
            // segmetal metal observability ONLY: count reach-drops so the armed-DROP proof has a
            // signal distinct from threat drops (a reach-drop emits no event by design). Additive.
            #[cfg(feature = "segmetal")]
            SEG_REACH_DROPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            return (port, DROP);
        }
    }
    (port, v)
}

/// AUD-NET-1 regression guard: prove strip_vlan reconstructs the CANONICAL untagged
/// frame for 1 and 2 (QinQ) tags — a VLAN-tagged frame, stripped, must be byte-identical
/// to the same frame untagged (so the L2/FLOW fixed-offset tiers see the true ethertype
/// and IP source). The off-by-2 bug (reading the TCI as the ethertype) fails this.
pub fn strip_vlan_selftest() -> bool {
    let mut u = [0u8; FRAME_SZ];
    let ulen = build_udp_frame(&mut u, 4444); // untagged eth/IPv4/UDP -> :4444
    // Insert `ntags` 802.1Q tags after the eth src (offset 12): [0x8100][TCI].
    let tagged = |ntags: usize, out: &mut [u8]| -> usize {
        out[..12].copy_from_slice(&u[..12]);
        let mut p = 12;
        for _ in 0..ntags {
            out[p] = 0x81;
            out[p + 1] = 0x00; // TPID 0x8100
            out[p + 2] = 0x0a;
            out[p + 3] = 0xbc; // TCI (arbitrary vid/pcp — MUST NOT leak into the ethertype)
            p += 4;
        }
        out[p..p + (ulen - 12)].copy_from_slice(&u[12..ulen]);
        p + (ulen - 12)
    };
    let mut ok = true;
    for ntags in 1..=2 {
        let mut t = [0u8; FRAME_SZ];
        let tlen = tagged(ntags, &mut t);
        let mut nbuf = [0u8; FRAME_SZ];
        let stripped = strip_vlan(&t[..tlen], &mut nbuf);
        // The stripped frame must equal the original untagged frame byte-for-byte.
        if stripped != &u[..ulen] {
            ok = false;
        }
        // And its IPv4 source must be recovered (DET-11), not 0/garbage.
        if crate::net::eth_ipv4_src(stripped) != crate::net::eth_ipv4_src(&u[..ulen]) {
            ok = false;
        }
    }
    ok
}

/// PH1 production-datapath proof. The persistent sensor's core decision is: for each
/// frame, `verdict()` -> ENFORCE (PASS => forward on the wire, threat => drop). This
/// runs a mixed batch (benign :53 + threat :4444) as the continuous loop would see it
/// and asserts EVERY benign frame is forwarded and EVERY threat frame dropped. The
/// metal `cm5_prod_service` loop wraps this exact decision around a real EL0-driven
/// NIC (with self-heal on driver crash); this gates the enforce logic on QEMU.
/// Returns (ok, forwarded, dropped).
pub fn prod_datapath_selftest() -> (bool, u32, u32) {
    let mut benign = [0u8; FRAME_SZ];
    let blen = build_udp_frame(&mut benign, 53);
    let mut threat = [0u8; FRAME_SZ];
    let tlen = build_udp_frame(&mut threat, 4444);
    let (mut forwarded, mut dropped, mut ok) = (0u32, 0u32, true);
    for i in 0..16u32 {
        let is_threat = i % 3 == 0; // threats at 0,3,6,9,12,15 -> 6 threat, 10 benign
        let frame: &[u8] = if is_threat { &threat[..tlen] } else { &benign[..blen] };
        let (_port, v) = verdict(frame);
        let forward = v == PASS;
        if forward {
            forwarded += 1;
        } else {
            dropped += 1;
        }
        // The enforce invariant: benign MUST forward, threat MUST drop.
        if is_threat && forward {
            ok = false;
        }
        if !is_threat && !forward {
            ok = false;
        }
    }
    ok = ok && forwarded == 10 && dropped == 6;
    (ok, forwarded, dropped)
}

fn classify(frame: &[u8]) -> (u16, u16) {
    // Destination context for any hit the tiers record (the UI's dst column), cleared after.
    // (eth_ipv4_dst + net::parse walk VLAN tags themselves: no strip/copy on the hot path.)
    // G34 step 2: the headers are parsed ONCE here and the result handed to every tier (this used to
    // run net::parse twice and the IPv4-dst walk three times per frame).
    let meta = crate::net::parse(frame);
    let dst = crate::net::eth_ipv4_dst(frame).unwrap_or(0);
    let dport = if dst != 0 { meta.filter(|m| m.has_l4_ports()).map_or(0, |m| m.dst_port) } else { 0 };
    crate::events::set_ctx(dst, dport);
    // DET-4: run the fixed-offset L2 + FLOW tiers on a VLAN-normalized view (G34: no per-packet zeroing).
    let r = with_normalized(frame, |nframe| classify_tiers_n(frame, nframe, meta, dst));
    crate::events::set_ctx(0, 0);
    r
}

fn classify_tiers_n(frame: &[u8], nframe: &[u8], meta: Option<crate::net::PacketMeta>, dst: u32) -> (u16, u16) {
    // DET-11: the IPv4 source (0 if not IPv4), attributed on any detection below.
    let src = crate::net::eth_ipv4_src(nframe);
    // M2.1 — structural + stateful L2 tier (F6/F7/F8 structural anomalies + mac-flood
    // + broadcast-storm), on the ORIGINAL frame (MAC offsets, length, and VLAN-tag
    // depth are pre-normalization facts). Port 0 = the single datapath ingress today
    // (RTL8111/eth1 RX is the P9 follow-on). M2 A1/A2: the role is now SOURCED from the
    // per-port role table (`port_role_for`, manifest seam) instead of a hardcoded stub —
    // an Access port's genuine mac-flood DROPs (A1), an Uplink's stays Observe (A2/D12).
    // Port 0 defaults to the fail-safe `Uplink` until a manifest narrows it.
    // audit D5: a LAN device's packet to an IOC-listed IPv4 destination (observe-only, rule 302)
    if dst != 0 && src != 0 && ingress_is_lan() {
        let _ = crate::rules::ioc_dst_v4(src, dst);
    }
    let port: u64 = 0;
    let port_role = crate::verdict::port_role_for(port);
    if let Some(v) = crate::rules::l2_stateful_verdict(frame, src, port, port_role) {
        if v.is_drop() {
            return (0, DROP);
        }
    }
    // L2 structural tier (napse-l2guard parity: malformed-ARP / ARP-spoof) — runs
    // on EVERY frame, R1 = the (normalized) L2 start, before any L4 parsing.
    if crate::rules::run_l2(nframe, src) == DROP {
        return (0, DROP);
    }
    // Stateful flow tier (per-source SYN-flood rate-limit) — self-parses IPv4/TCP/SYN
    // and keys the limiter by IP source, on the normalized frame.
    if crate::rules::run_flow(nframe, src) == DROP {
        return (0, DROP);
    }
    // M2.2 — stateful distinct-dst-port scan tier (rule 1000003). Self-parses TCP; keys
    // per-source flow-state on the distinct SYN-only dst-port set. A confirmed sweep
    // (>= CONFIRM ports, zero establishment) → Quarantine (DROP); a moderate one →
    // bounded RateLimit (DROP); everything a legit source produces (established flows,
    // few distinct ports) → Observe (PASS). All graduated through decide().
    if let Some(v) = crate::rules::flow_scan_verdict(nframe, src) {
        if v.is_drop() {
            return (0, DROP);
        }
    }
    // M2.3 — L1 blanket per-source new-connection-rate cap (resource-shed). Meters SYN-only
    // new-conn attempts per source; over DEFAULT_NEW_CONN_PPS (400/s) → a SELF-REVERTING
    // RateLimit (DROP) keyed on RATE reality, reverting next window. The mgmt Allowlisted
    // floor is honored (never shed). L2 (conntrack-saturation) and L3 (scheduler-pressure)
    // sheds are contextual, not per-packet, and are driven by the reconciler/telemetry loop
    // with real saturation/PSI (Gate R metal) — see ratelimit::{saturation_shed,pressure_shed}.
    if let Some(v) = crate::rules::conn_rate_shed_verdict(nframe, src) {
        if v.is_drop() {
            return (0, DROP);
        }
    }
    // M2.3 L2/L3 — conntrack-saturation (A7) / scheduler-pressure (A8) top-talker shed,
    // self-reverting + identity-blind (keyed on the resource wall + measured dominance).
    // A legit heavy source in an un-saturated table / low-PSI box (L9) returns None here.
    if let Some(v) = crate::rules::resource_shed_verdict(src) {
        if v.is_drop() {
            return (0, DROP);
        }
    }
    // Neuro doc 94 R-M8: rule 135, a packet flood toward one LAN host on any IPv4 protocol (ICMP, fragments, GRE and
    // flag-shaped TCP included, so it runs before the ports-only observers below). Observe-only; paused with the other
    // observers under CPU pressure (ADR 0067 D8), so it never changes the wire verdict.
    // audit D8 (2026-12-09): ONE shed decision per frame. skip_observers() counts every call as an observation, and it
    // was called up to three times per frame - the shed counters and rule 129's figure were per-call multiples.
    let mut shed: Option<bool> = None;
    if src != 0 && !*shed.get_or_insert_with(crate::inspshed::skip_observers) {
        let _ = crate::rules::victim_flood_observe(nframe, src, dst, crate::behavioral::now_secs());
    }
    match meta {
        Some(m) if m.has_l4_ports() => {
            // M2.4 BEHAVIORAL tier (A10 lateral / L8 beacon / DNS) — DETECTION half, wired
            // live off the connection-observation stream. Observe-ONLY by construction
            // (FindingClass::Behavioral → unconditional Observe; verdict.rs), so these NEVER
            // affect the drop decision — call-and-continue; each fires its own event when it
            // trips (SEPDIAG-visible). NTP:123 is exempt inside beacon_observe_at (row L8).
            // (dst: parsed once in classify — eth_ipv4_dst walks the VLAN tags itself)
            // One observation per CONNECTION (a pure SYN), not per packet: a keep-alive or a long
            // transfer is not a series of beacons (parity G4; V1's per-packet lateral was an FP factory).
            let tcp = m.ip_proto == crate::net::IPPROTO_TCP;
            // audit C4: TCP flags only from inside the IP datagram (`payload_off` = its end), never Ethernet padding
            let dgram = &frame[..m.payload_off.min(frame.len())];
            let syn = tcp && dgram.get(m.l4_off + 13).is_some_and(|&f| f & 0x12 == 0x02);
            let synack = tcp && dgram.get(m.l4_off + 13).is_some_and(|&f| f & 0x12 == 0x12);
            // ADR 0067 D8: under CPU pressure these observe-only detectors are paused (counted and
            // reported as evidence, `inspshed`); they can never drop, so the wire verdict is unchanged.
            let observe = (syn || synack || m.dst_port == 53) && !*shed.get_or_insert_with(crate::inspshed::skip_observers);
            // Rule 132 (enforced, operator 2026-12-01): a LAN device flooding UDP to the internet with no conversation is
            // capped (self-reverting RateLimit). Metered OUTSIDE the inspshed pause: a flood must never be able to switch
            // its own enforcement off by loading the CPU.
            if m.ip_proto == crate::net::IPPROTO_UDP {
                if let Some(v) = crate::rules::udp_flood_verdict(src, dst, frame.len()) {
                    if v.is_drop() {
                        return (m.dst_port, DROP);
                    }
                }
            }
            // R-M1 (Neuro doc 60): victim-keyed flood meters, observe-only (rules 130 / 131) — a SYN flood under the
            // per-source caps or from many sources, and UDP reflection from a service port, are invisible to the
            // source-keyed rules above. Paused with the other observers under CPU pressure.
            if !*shed.get_or_insert_with(crate::inspshed::skip_observers) { #[cfg(feature = "ctlwatch")] if tcp { crate::ctlwatch::frame_v4(dgram, m.l4_off, src, dst, m.src_port, m.dst_port); }
                if syn {
                    let _ = crate::rules::victim_syn_verdict(src, dst, m.dst_port);
                    // Neuro doc 62 R-M4: one source probing one port across many addresses (rule 133)
                    let _ = crate::rules::sweep_observe(src, dst, m.dst_port);
                } else if synack {
                    // the probed destination answered: not evidence of a sweep (ADR 0049 D3)
                    crate::ratelimit::sweep_answer(src, m.src_port, dst);
                } else if tcp && frame.get(m.l4_off + 13).is_some_and(|&f| f & 0x16 == 0x10) {
                    crate::rules::victim_ack(dst, m.dst_port); // ACK, no SYN / RST: a live connection credits the service
                } else if m.ip_proto == crate::net::IPPROTO_UDP {
                    let _ = crate::rules::udp_reflect_verdict(src, dst, m.src_port);
                }
            }
            if observe {
                if syn {
                    if m.dst_port == 53 {
                        crate::dnswatch::packet6(frame, &m, true); // audit E7b: an IPv6 client's TCP/53 connection
                    }
                    let _ = crate::rules::beacon_verdict(src, dst, m.dst_port);
                    let _ = crate::rules::lateral_verdict(src, dst, m.dst_port);
                    let _ = crate::rules::brute_verdict(src, dst, m.dst_port);
                } else if synack {
                    // a SYN-ACK: the admin service answered (rule 124's evidence; server = src, client = dst)
                    crate::behavioral::brute_answer_at(src, dst, m.src_port, crate::behavioral::now_secs());
                } else {
                    // neither: `observe` was true for dst port 53
                    let _ = crate::rules::dns_verdict(frame);
                    crate::dnswatch::packet6(frame, &m, false); // audit E7b: an IPv6 client's query (Shield does not count these again)
                }
            }
            // Passive TLS ClientHello fingerprint (JA4 + SNI): two byte compares on every other segment.
            // audit D2: an IPv6 ClientHello the caller already fingerprinted under the device is not counted again
            if m.ip_proto == crate::net::IPPROTO_TCP && !crate::rules::v6_ja4_done() {
                // audit C4: the TLS bytes end where the IP datagram ends (no Ethernet padding, no trailing FCS)
                let end = m.payload_off.min(frame.len());
                if let Some(&off) = frame[..end].get(m.l4_off + 12) {
                    let pay = m.l4_off + ((off >> 4) as usize) * 4;
                    if pay < end && frame.len() >= 12 {
                        let mut mac = [0u8; 6];
                        mac.copy_from_slice(&frame[6..12]);
                        // H-10: an IPv4 segment carries its flow (destination, ports, sequence number), so a
                        // ClientHello that spans segments is joined; any other frame is read alone, as before
                        let seq = if m.ethertype == crate::net::ETHERTYPE_IPV4 { frame[..end].get(m.l4_off + 4..m.l4_off + 8) } else { None };
                        let refuse = match seq {
                            Some(q) => crate::ja4::observe_dev_flow(&frame[pay..end], src, &mac, crate::ja4::Flow::v4(dst, m.src_port, m.dst_port, u32::from_be_bytes([q[0], q[1], q[2], q[3]]))),
                            None => crate::ja4::observe_dev(&frame[pay..end], src, &mac),
                        };
                        if refuse {
                            return (0, DROP); // rule 126 enforcement: DNS bypass to a Shield-blocked name
                        }
                    }
                }
            }
            #[cfg(feature = "quictap")] crate::quictap::observe(frame, &m, src); // ADR 0089 D7 (bench). Run the signed rule set on a normalized L4 view: R1 = L4 header, so
            // each rule reads dst-port at a fixed offset regardless of eth/VLAN/IHL.
            let l4 = &frame[m.l4_off..];
            // TCP-flag scan tier (NULL/FIN/Xmas/SYN-FIN) — TCP only.
            if m.ip_proto == crate::net::IPPROTO_TCP && crate::rules::run_tcp(l4, src) == DROP {
                return (m.dst_port, DROP);
            }
            // Port/threat rules (TCP + UDP). A DROP scores a QSecBit hit.
            let v = crate::rules::run_l4(l4, src);
            (m.dst_port, v)
        }
        Some(m) => (m.dst_port, PASS), // valid non-port traffic (ARP/ICMP/…)
        None => {
            // malformed/truncated -> fail-closed. SG-2: attribute it to the event ring so
            // matrix row F4 is observable on metal (the wire action was always correct;
            // only the per-event attribution was missing). sepdiag / apsepdiag (AP bench, PS-13) only.
            #[cfg(any(feature = "sepdiag", feature = "apsepdiag"))]
            crate::events::push_hit(crate::rules::RULE_TRUNCATED, crate::rules::SEV_MED as u8, DROP as u8, crate::verdict::CLASS_FRAMEDROP, src);
            (0, DROP)
        }
    }
}

/// Build a minimal real Ethernet/IPv4/UDP frame with `dst_port` into `buf`,
/// returning the frame length. Used by the synthetic producer so the P5 test
/// exercises the real parser + L4-offset rule (not a hand-placed port at 0..1).
fn build_udp_frame(buf: &mut [u8], dst_port: u16) -> usize {
    const N: usize = 14 + 20 + 8; // eth + ipv4(IHL=5) + udp
    for b in buf.iter_mut().take(N) {
        *b = 0;
    }
    buf[12] = 0x08; // ethertype IPv4
    buf[13] = 0x00;
    buf[14] = 0x45; // IPv4, IHL=5
    let total = 20 + 8; // IP total length
    buf[16] = (total >> 8) as u8;
    buf[17] = (total & 0xff) as u8;
    buf[23] = 17; // protocol = UDP
    // UDP header at offset 34: src(0..2)=1234, dst(2..4)=dst_port.
    buf[34] = 0x04;
    buf[35] = 0xd2; // src port 1234
    buf[36] = (dst_port >> 8) as u8;
    buf[37] = (dst_port & 0xff) as u8;
    N
}
