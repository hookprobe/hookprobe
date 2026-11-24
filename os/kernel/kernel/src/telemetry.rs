// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P6b — Telemetry Bus ("the OS is the sensor") + a QSecBit-lite scorer.
//!
//! The capability kernel mediates every resource access, so it can emit
//! tamper-evident security events from the TCB itself: capability revocations,
//! contained faults, dropped packets, and self-heals. A weighted sum of those
//! events is a running threat score (QSecBit-lite). This is the differentiator
//! that justifies a custom kernel — detection rooted in a tiny owned TCB.

use core::sync::atomic::{AtomicU32, Ordering};

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Event {
    CapRevoke = 0,
    Fault = 1,
    PacketDrop = 2,
    SelfHeal = 3,
}

const N: usize = 4;
static COUNTS: [AtomicU32; N] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];
static SCORE: AtomicU32 = AtomicU32::new(0);
/// The same lifetime score in 64 bits (pre-soak finding 5): `SCORE` saturates at u32::MAX (about 4×10⁸ severity
/// points), after which its delta — what the QSecBit risk is computed from — is always 0 and risk reads "all clear".
/// This one never saturates in practice; the risk window reads it.
static SCORE_WIDE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn weight(e: Event) -> u32 {
    match e {
        Event::CapRevoke => 1,
        Event::PacketDrop => 2,
        Event::SelfHeal => 3,
        Event::Fault => 5,
    }
}

/// Record a security event from the TCB and update the threat score.
pub fn emit(e: Event) {
    COUNTS[e as usize].fetch_add(1, Ordering::Relaxed);
    // Saturating: an event flood must not wrap the monotonic threat score back
    // through zero (which a detector reads as "all clear").
    let _ = SCORE.try_update(Ordering::Relaxed, Ordering::Relaxed, |s| {
        Some(s.saturating_add(weight(e)))
    });
    SCORE_WIDE.fetch_add(weight(e) as u64, Ordering::Relaxed);
}

/// DET-10: record an event for the COUNT/telemetry WITHOUT adding to the QSecBit
/// score. Used for a rule-driven PacketDrop, which is already scored (with its rule's
/// severity) by `emit_rule_hit` — emitting the generic PacketDrop weight too would
/// double-count it. Also the right call for a malformed-frame drop: fail-closed
/// hygiene that should be counted but must not inflate the threat score on noisy
/// links. (The lifetime SCORE stays monotonic; a time-decayed "current level" view is
/// a documented follow-up, not implemented here to avoid perturbing QSecBit semantics.)
pub fn emit_count(e: Event) {
    COUNTS[e as usize].fetch_add(1, Ordering::Relaxed);
}

pub fn count(e: Event) -> u32 {
    COUNTS[e as usize].load(Ordering::Relaxed)
}

/// The running QSecBit-lite threat score.
pub fn score() -> u32 {
    SCORE.load(Ordering::Relaxed)
}

/// The lifetime score in 64 bits (never saturates in practice) — for the risk window (`sample_qsecbit`).
pub fn score_wide() -> u64 {
    SCORE_WIDE.load(Ordering::Relaxed)
}

// --- P8: live QSecBit scoring from the detection plane -----------------------
// A signed BPF rule firing on real traffic is a first-class threat signal. Each
// hit adds its rule's SEVERITY (not a flat weight) to the score, and the per-rule
// tally is the "OS is the sensor" evidence a detector reasons about.
static RULE_HITS: AtomicU32 = AtomicU32::new(0);

/// Record that a signed threat rule fired on a live packet, adding `severity`
/// points to the QSecBit score. Called from the datapath verdict (`packet.rs`).
pub fn emit_rule_hit(severity: u32) {
    RULE_HITS.fetch_add(1, Ordering::Relaxed);
    let _ = SCORE.try_update(Ordering::Relaxed, Ordering::Relaxed, |s| {
        Some(s.saturating_add(severity))
    });
    SCORE_WIDE.fetch_add(severity as u64, Ordering::Relaxed);
}

/// Total signed-rule hits observed on live traffic.
pub fn rule_hits() -> u32 {
    RULE_HITS.load(Ordering::Relaxed)
}
