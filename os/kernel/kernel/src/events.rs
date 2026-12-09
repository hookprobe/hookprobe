// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P8 / SOAR — the async telemetry exfiltration path ("the OS is the sensor" can
//! now REPORT). The BPF verdict engine, in the TCB, pushes a fixed-size event
//! HEADER (never the packet payload) into an SPSC ring on a rule hit; an EL0
//! Telemetry Exporter drains it and ships it (TLS/MQTT) to the SIEM.
//!
//! Non-blocking by construction: if the ring is full, `push` increments an
//! OVERRUN counter and DROPS the export (the inline packet drop already
//! happened) — an attacker who triggers a flood of events must NOT be able to
//! stall the datapath. Losing visibility (a counted overrun the SIEM sees) is
//! acceptable; stalling the wire is not. Same zero-copy/release-acquire discipline
//! as the P5 packet ring; the EL0 exporter's wakeup is a batched P12 Notification.

use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicU32, Ordering};

/// One telemetry event — a compact header (24 bytes in RAM). No payload bytes ever leave
/// the TCB through here (privacy + bounded size).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Event {
    pub ts: u64,      // cntpct at detection
    /// Source attribution. For the IPv4-scoped rules this is the host-order IPv4
    /// source (0 if not flow-scoped). RULE-KEYED EXCEPTION (A9-5, security-auditor
    /// ruling 2026-09-11): for the IPv6 RA rules 121/122/123 (`RULE_ROGUE_RA`,
    /// `RULE_RA_FLOOD`, `RULE_IPV6_UNPARSEABLE`) an IPv6 frame has no IPv4 source, so
    /// this carries the low 32 bits of `ratelimit::mac_hash(src MAC)` — the source
    /// MAC's first four octets, LE. The exporter serializes it as a raw LE u32
    /// (`export.rs`), never renders it as an address; consumers MUST key the
    /// interpretation on `rule_id`.
    pub src: u32,
    pub rule_id: u16, // which signed rule fired
    pub severity: u8, // QSecBit severity points
    pub verdict: u8,  // 1 = PASS, 2 = DROP (the wire action — unchanged meaning)
    /// Tri-state class behind `verdict` (`verdict::CLASS_*`, 0 = unknown): Observe vs an
    /// under/over-limit RateLimit vs FrameDrop vs Quarantine vs the Allowlisted floor.
    pub class: u8,
    /// IPv4 destination (host order) and L4 destination port of the frame that fired (0 = not
    /// IPv4 / no ports). Fits the struct's former padding: still 24 bytes. Not in the 16-byte
    /// persist/export image (those stay unchanged).
    pub dport: u16, // offset 18 (existing offsets 0..17 unchanged)
    pub dst: u32,   // offset 20
}

impl Event {
    pub const EMPTY: Event = Event { ts: 0, src: 0, rule_id: 0, severity: 0, verdict: 0, class: 0, dst: 0, dport: 0 };
}
const EMPTY: Event = Event::EMPTY;

const RING: usize = 64; // power of two
static mut BUF: [Event; RING] = [EMPTY; RING];
static HEAD: AtomicU32 = AtomicU32::new(0); // producer (verdict engine)
static TAIL: AtomicU32 = AtomicU32::new(0); // consumer (EL0 exporter)
static OVERRUN: AtomicU32 = AtomicU32::new(0);

#[inline]
fn cntpct() -> u64 {
    let c: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) c, options(nomem, nostack)) };
    c
}

// The frame being classified (set by `packet::classify` around the rule tiers, single core, IRQs
// off in the datapath): every hit recorded meanwhile carries its destination.
static CTX_DST: AtomicU32 = AtomicU32::new(0);
static CTX_DPORT: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);

/// Set (or clear with 0, 0) the destination context stamped onto hits.
pub fn set_ctx(dst: u32, dport: u16) {
    CTX_DST.store(dst, Ordering::Relaxed);
    CTX_DPORT.store(dport, Ordering::Relaxed);
}

/// While set, hits are counted in `MUTED` and have no effect at all: no event, no alert de-duplication entry, no
/// QSecBit score (the boot IDS cost bench, `idsbench`: its synthetic frames tripped rule 112 at every boot and reached
/// Mission Control and the evidence log as a real broadcast storm).
static MUTE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static MUTED: AtomicU32 = AtomicU32::new(0);

/// Mute (or unmute) the export of hits; returns the hits muted so far.
pub fn mute(on: bool) -> u32 {
    MUTE.store(on, Ordering::Relaxed);
    MUTED.load(Ordering::Relaxed)
}

/// `[P-ev-mute]`: a hit raised while muted, directly or through `rules::fire`, is counted and has no effect: it never
/// reaches the ring and adds nothing to the QSecBit score (nothing is pushed for real here; the ring is left as found).
pub fn mute_selftest() -> bool {
    let (p0, h0, s0) = (pending(), crate::telemetry::rule_hits(), crate::telemetry::score());
    let m0 = mute(true);
    push_hit(112, 2, 0, 0, 0x6440_004d);
    crate::rules::fire_muted_probe();
    let counted = mute(false).wrapping_sub(m0) == 2;
    let not_queued = pending() == p0;
    let no_score = crate::telemetry::rule_hits() == h0 && crate::telemetry::score() == s0;
    let pass = counted && not_queued && no_score;
    arch_aarch64::_print(format_args!(" [P-ev-mute] {} — the boot IDS bench mutes its synthetic hits: muted hits counted={} | not queued={} | no QSecBit score or rule-hit count={}\n",
        if pass { "PASS" } else { "FAIL" }, counted, not_queued, no_score));
    pass
}

/// True (and counted) while muted: `rules::fire` checks this before any side effect of a hit, and `push_hit` for the
/// hits raised outside `fire`.
pub fn muted_hit() -> bool {
    if MUTE.load(Ordering::Relaxed) {
        MUTED.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    false
}

/// Producer (in the TCB): record a rule hit. Non-blocking — full ring ⇒ count an
/// overrun and drop the export. Stamps the timestamp internally.
pub fn push_hit(rule_id: u16, severity: u8, verdict: u8, class: u8, src: u32) {
    if muted_hit() {
        return;
    }
    let h = HEAD.load(Ordering::Relaxed);
    let t = TAIL.load(Ordering::Acquire);
    if h.wrapping_sub(t) >= RING as u32 {
        OVERRUN.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let ev = Event { ts: cntpct(), src, rule_id, severity, verdict, class, dst: CTX_DST.load(Ordering::Relaxed), dport: CTX_DPORT.load(Ordering::Relaxed) };
    unsafe { core::ptr::write_volatile(addr_of_mut!(BUF).cast::<Event>().add((h as usize) % RING), ev) };
    HEAD.store(h.wrapping_add(1), Ordering::Release); // publish (release)
}

/// Events waiting in the ring (the serve loop drains on demand once this passes a threshold, so
/// a burst between heartbeats does not overrun the 64-slot ring).
pub fn pending() -> usize {
    HEAD.load(Ordering::Acquire).wrapping_sub(TAIL.load(Ordering::Relaxed)) as usize
}

/// Ring capacity.
pub const CAPACITY: usize = RING;

/// Consumer (the EL0 Telemetry Exporter): drain up to `out.len()` events into
/// `out`, returning the count. Zero-copy read + release the slot.
pub fn drain(out: &mut [Event]) -> usize {
    let mut n = 0;
    while n < out.len() {
        let t = TAIL.load(Ordering::Relaxed);
        let h = HEAD.load(Ordering::Acquire); // see the published event
        if t == h {
            break; // empty
        }
        out[n] = unsafe { core::ptr::read_volatile(addr_of!(BUF).cast::<Event>().add((t as usize) % RING)) };
        TAIL.store(t.wrapping_add(1), Ordering::Release); // free the slot
        n += 1;
    }
    n
}

/// Non-consuming peek at the most recently PUSHED event (None if nothing was ever
/// pushed). For self-tests that need to assert what a detector just recorded
/// without stealing the event from the EL0 exporter's drain.
pub fn peek_last() -> Option<Event> {
    let h = HEAD.load(Ordering::Acquire);
    if h == 0 {
        return None;
    }
    let i = (h.wrapping_sub(1) as usize) % RING;
    Some(unsafe { core::ptr::read_volatile(addr_of!(BUF).cast::<Event>().add(i)) })
}

/// Count of events dropped because the ring was full (a SIEM-visible signal).
pub fn overruns() -> u32 {
    OVERRUN.load(Ordering::Relaxed)
}

const _: () = assert!(core::mem::size_of::<Event>() == 24);
