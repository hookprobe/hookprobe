// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Operator actions from Mission Control (ADR 0053, accepted with safeguards 2026-11-08).
//!
//! Only reversible, time-bounded operations. Limits are enforced here, not in the UI. Actions are kept
//! in RAM on the monotonic clock: they expire by themselves and a reboot clears them, so recovery never
//! depends on Mission Control. Nothing here writes a signed file or changes WAN, firewall or trust
//! configuration.

/// Longest allowed lifetime of any action (kernel-enforced).
pub const MAX_TTL_S: u64 = 24 * 3600;
/// Shortest allowed lifetime.
pub const MIN_TTL_S: u64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// Mark an incident as acknowledged (no enforcement).
    Ack = 0,
    /// Hold traffic from/to one IPv4 address for a while.
    HoldIp = 1,
    /// Put one device (by MAC) into the quarantine policy for a while.
    Isolate = 2,
    /// Let one domain through Shield for a while.
    ShieldAllow = 3,
    /// Pause Shield's blocklists for one client (by IPv4) for at most an hour (parity G22). The system
    /// floor and the bypass controls (DDR, canary, Private Relay, DoH, DoT) keep applying.
    ShieldPause = 4,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "ack" => Some(Kind::Ack),
            "hold_ip" => Some(Kind::HoldIp),
            "isolate" => Some(Kind::Isolate),
            "shield_allow" => Some(Kind::ShieldAllow),
            "shield_pause" => Some(Kind::ShieldPause),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Ack => "ack",
            Kind::HoldIp => "hold_ip",
            Kind::Isolate => "isolate",
            Kind::ShieldAllow => "shield_allow",
            Kind::ShieldPause => "shield_pause",
        }
    }

    /// Kinds that need the owner key entered again (re-authentication).
    pub fn needs_reauth(self) -> bool {
        matches!(self, Kind::Isolate | Kind::ShieldAllow | Kind::ShieldPause)
    }

    /// The longest lifetime the kernel allows for this kind (ADR 0053 D1: a Shield pause is at most 1 h).
    pub fn max_ttl_s(self) -> u64 {
        if self == Kind::ShieldPause { 3600 } else { MAX_TTL_S }
    }

    /// Kinds that carry a lifetime (an ack does not expire).
    pub fn has_ttl(self) -> bool {
        !matches!(self, Kind::Ack)
    }
}

/// Clamp a requested lifetime into the kernel's bounds.
pub fn clamp_ttl(req_s: u64) -> u64 {
    req_s.clamp(MIN_TTL_S, MAX_TTL_S)
}

/// What an action applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Incident(u32),
    Ip(u32),
    Mac([u8; 6]),
    /// Domain: hash of the lowercase name.
    Domain(u64),
}

#[derive(Clone, Copy)]
pub struct Entry {
    pub id: u32,
    pub kind: Kind,
    pub target: Target,
    pub created_ms: u64,
    /// 0 = does not expire (ack).
    pub expires_ms: u64,
    pub live: bool,
}

const SLOTS: usize = 64;
const EMPTY: Entry = Entry { id: 0, kind: Kind::Ack, target: Target::Incident(0), created_ms: 0, expires_ms: 0, live: false };

struct Store {
    e: [Entry; SLOTS],
    next_id: u32,
    now_ms: u64,
}

// All-zero initializer on purpose: the store lives in .bss and costs no image bytes.
static mut STORE: Store = Store { e: [EMPTY; SLOTS], next_id: 0, now_ms: 0 };

fn store() -> &'static mut Store {
    unsafe { &mut *core::ptr::addr_of_mut!(STORE) }
}

/// Advance the monotonic clock (ms since the anchor) and drop expired entries.
pub fn tick(now_ms: u64) {
    let s = store();
    s.now_ms = now_ms;
    for e in s.e.iter_mut() {
        if e.live && e.expires_ms != 0 && now_ms >= e.expires_ms {
            e.live = false;
        }
    }
}

fn active(e: &Entry, now: u64) -> bool {
    e.live && (e.expires_ms == 0 || now < e.expires_ms)
}

/// Where a new action goes: an acknowledgement of the same alert takes its old place; then a free place; then that of the oldest
/// acknowledgement. An acknowledgement never ends by itself, so 64 of them would otherwise leave no room for a hold or an isolation.
/// What the owner has in force (a hold, an isolation, an exception, a pause) never gives way.
fn place(s: &Store, kind: Kind, target: Target) -> Option<usize> {
    let is_ack = |e: &Entry| active(e, s.now_ms) && e.kind == Kind::Ack;
    (kind == Kind::Ack).then(|| s.e.iter().position(|e| is_ack(e) && e.target == target)).flatten()
        .or_else(|| s.e.iter().position(|e| !active(e, s.now_ms)))
        .or_else(|| s.e.iter().enumerate().filter(|(_, e)| is_ack(e)).min_by_key(|(_, e)| (e.created_ms, e.id)).map(|(i, _)| i))
}

/// Add an action. Returns its id, or None when the store is full of actions in force.
pub fn add(kind: Kind, target: Target, ttl_s: u64) -> Option<u32> {
    let s = store();
    let now = s.now_ms;
    let slot = place(s, kind, target)?;
    s.next_id = s.next_id.wrapping_add(1).max(1);
    let id = s.next_id;
    let expires_ms = if kind.has_ttl() { now + clamp_ttl(ttl_s) * 1000 } else { 0 };
    s.e[slot] = Entry { id, kind, target, created_ms: now, expires_ms, live: true };
    Some(id)
}

/// End an action early. Returns whether it was active.
pub fn revoke(id: u32) -> bool {
    let s = store();
    let now = s.now_ms;
    match s.e.iter_mut().find(|e| e.id == id && active(e, now)) {
        Some(e) => {
            e.live = false;
            true
        }
        None => false,
    }
}

fn any(f: impl Fn(&Entry) -> bool) -> bool {
    let s = store();
    let now = s.now_ms;
    s.e.iter().any(|e| active(e, now) && f(e))
}

// The management sub-interface's own subnet (set once it has an address). A session can never hold an
// address on the management path — the compile-time / WAN.TXT floor alone does not cover it (metal
// 2026-11-08: the floor was the 10.200.0.0/24 default while management ran on 192.168.200.0/24).
static MGMT_NET: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Record the management sub-interface subnet (`ip/prefix`); 0 prefix clears it.
pub fn set_mgmt_net(ip: u32, prefix: u8) {
    let v = if prefix == 0 { 0 } else { ((ip as u64) << 8) | prefix.min(32) as u64 };
    MGMT_NET.store(v, core::sync::atomic::Ordering::Relaxed);
}

/// Is this address on the management path (the floor, or the management sub-interface subnet)?
pub fn on_mgmt_path(ip: u32) -> bool {
    if crate::verdict::is_allowlisted(ip) {
        return true;
    }
    let v = MGMT_NET.load(core::sync::atomic::Ordering::Relaxed);
    let prefix = (v & 0xff) as u32;
    if prefix == 0 {
        return false;
    }
    let net = (v >> 8) as u32;
    let mask = u32::MAX << (32 - prefix);
    (ip & mask) == (net & mask)
}

/// Is traffic from/to this IPv4 address held right now?
pub fn ip_held(ip: u32) -> bool {
    // Defence in depth: the management floor is never held, whatever is in the store.
    ip != 0 && !on_mgmt_path(ip) && any(|e| e.kind == Kind::HoldIp && e.target == Target::Ip(ip))
}

/// Is this device isolated right now?
pub fn isolated(mac: &[u8; 6]) -> bool {
    any(|e| e.kind == Kind::Isolate && e.target == Target::Mac(*mac))
}

/// Is this domain hash allowed through Shield right now?
pub fn shield_allowed(hash: u64) -> bool {
    any(|e| e.kind == Kind::ShieldAllow && e.target == Target::Domain(hash))
}

/// Is Shield paused for this client right now?
pub fn shield_paused(ip: u32) -> bool {
    ip != 0 && any(|e| e.kind == Kind::ShieldPause && e.target == Target::Ip(ip))
}

/// Has this incident (keyed by source address) been acknowledged?
pub fn acked(src: u32) -> bool {
    any(|e| e.kind == Kind::Ack && e.target == Target::Incident(src))
}

/// Visit every active entry.
pub fn for_each(f: &mut dyn FnMut(&Entry, u64)) {
    let s = store();
    let now = s.now_ms;
    for e in s.e.iter().filter(|e| active(e, now)) {
        f(e, now);
    }
}

/// Part of `[P-actions]`: acknowledged alerts never take the room of an action in force.
pub fn room_selftest() -> bool {
    let count = |k: Kind| { let mut n = 0; for_each(&mut |e, _| n += (e.kind == k) as usize); n };
    reset();
    tick(1_000);
    let same = (0..3).all(|_| add(Kind::Ack, Target::Incident(1), 0).is_some()) && count(Kind::Ack) == 1;
    let more = (2..=SLOTS as u32 + 6).all(|i| { tick(1_000 + i as u64); add(Kind::Ack, Target::Incident(i), 0).is_some() });
    let oldest = more && count(Kind::Ack) == SLOTS && !acked(6) && acked(7) && acked(SLOTS as u32 + 6);
    let hold = add(Kind::HoldIp, Target::Ip(0xCB00_7109), 600).is_some() && ip_held(0xCB00_7109) && !acked(7);
    let iso = add(Kind::Isolate, Target::Mac([2, 0, 0, 0, 0, 7]), 600).is_some() && isolated(&[2, 0, 0, 0, 0, 7]) && ip_held(0xCB00_7109);
    // only actions in force: nothing gives way, and that is said
    let rest = (0..SLOTS as u32 - 2).all(|i| add(Kind::HoldIp, Target::Ip(0xCB00_7200 + i), 600).is_some());
    let full = rest && count(Kind::Ack) == 0 && add(Kind::Ack, Target::Incident(1), 0).is_none() && add(Kind::HoldIp, Target::Ip(0xCB00_7300), 600).is_none()
        && ip_held(0xCB00_7109) && isolated(&[2, 0, 0, 0, 0, 7]);
    reset();
    same && oldest && hold && iso && full
}

/// Clear everything (tests).
pub fn reset() {
    let s = store();
    s.e = [EMPTY; SLOTS];
    s.next_id = 0;
}

// ---- audit log: every attempt, accepted or refused ----

#[derive(Clone, Copy)]
pub struct Audit {
    pub ms: u64,
    pub session: [u8; 4],
    pub kind: Kind,
    pub target: Target,
    pub ttl_s: u64,
    pub ok: bool,
    /// why it was refused (None when accepted). An Option so the static log is all-zero (.bss, not image bytes).
    pub refusal: Option<&'static str>,
    pub reason: [u8; 64],
    pub rlen: u8,
}

const LOG: usize = 128;
const A0: Audit = Audit { ms: 0, session: [0; 4], kind: Kind::Ack, target: Target::Incident(0), ttl_s: 0, ok: false, refusal: None, reason: [0; 64], rlen: 0 };

struct Log {
    e: [Audit; LOG],
    head: usize,
    len: usize,
}

static mut AUDIT_LOG: Log = Log { e: [A0; LOG], head: 0, len: 0 };

/// Record one attempt. `reason` is the operator's text (printable ASCII kept, ≤ 64 bytes).
pub fn audit(session: [u8; 4], kind: Kind, target: Target, ttl_s: u64, ok: bool, refusal: &'static str, reason: &[u8]) {
    let l = unsafe { &mut *core::ptr::addr_of_mut!(AUDIT_LOG) };
    let mut a = Audit { ms: store().now_ms, session, kind, target, ttl_s, ok, refusal: if ok { None } else { Some(refusal) }, reason: [0; 64], rlen: 0 };
    let mut n = 0;
    for &c in reason {
        if n >= a.reason.len() {
            break;
        }
        if (0x20..0x7f).contains(&c) && c != b'"' && c != b'\\' {
            a.reason[n] = c;
            n += 1;
        }
    }
    a.rlen = n as u8;
    l.e[(l.head + l.len) % LOG] = a;
    if l.len < LOG {
        l.len += 1;
    } else {
        l.head = (l.head + 1) % LOG;
    }
}

/// Visit the audit log, newest first.
pub fn for_each_audit(f: &mut dyn FnMut(&Audit)) {
    let l = unsafe { &*core::ptr::addr_of!(AUDIT_LOG) };
    for i in 0..l.len {
        f(&l.e[(l.head + l.len - 1 - i) % LOG]);
    }
}

/// Clear the audit log (tests).
pub fn reset_audit() {
    let l = unsafe { &mut *core::ptr::addr_of_mut!(AUDIT_LOG) };
    l.head = 0;
    l.len = 0;
}

// ---- replay guard: a strictly increasing sequence number per session ----

static mut SEQS: [([u8; 4], u64); 8] = [([0; 4], 0); 8];
/// The highest sequence number an EVICTED entry had (audit §2.1 #5, ADR 0053): a session whose entry was pushed
/// out by newer sessions must continue ABOVE it — else a captured old request of that session replays once its
/// memory is gone. `last_seq` reports it for an unknown session, so clients (they read `next_seq`) just work.
static mut SEQ_FLOOR: u64 = 0;

/// Forget all sessions (tests).
pub fn reset_seqs() {
    unsafe { (SEQS, SEQ_FLOOR) = ([([0; 4], 0); 8], 0) };
}

/// Accept `seq` for this session only if it is greater than the last accepted one.
pub fn accept_seq(session: [u8; 4], seq: u64) -> bool {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(SEQS) };
    if seq == 0 {
        return false;
    }
    if let Some(e) = t.iter_mut().find(|e| e.0 == session) {
        if seq <= e.1 {
            return false;
        }
        e.1 = seq;
        return true;
    }
    // new (or evicted) session: never at or below what an evicted entry had reached
    let floor = unsafe { &mut *core::ptr::addr_of_mut!(SEQ_FLOOR) };
    if seq <= *floor {
        return false;
    }
    // take the slot with the lowest seq (oldest); its high-water mark becomes the floor
    let i = (0..t.len()).min_by_key(|&i| t[i].1).unwrap_or(0);
    if t[i].1 > *floor {
        *floor = t[i].1;
    }
    t[i] = (session, seq);
    true
}

// ---- write rate limit per session (audit 2026-11-10 §2.1 #5, ADR 0053 / 0055) ----

/// Writes (actions + owner-rule changes) one session may make per minute — far above a person clicking,
/// far below a runaway script or a hijacked tab rewriting policy in a loop.
pub const WRITES_PER_MIN: u32 = 20;
static mut RATE: [([u8; 4], u64, u32); 8] = [([0; 4], 0, 0); 8];

/// Count one write for `session` at `now_ms`; false = over the limit for this minute (refused, audited).
pub fn rate_ok(session: [u8; 4], now_ms: u64) -> bool {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(RATE) };
    let i = (0..t.len()).find(|&i| t[i].0 == session && t[i].1 != 0)
        .unwrap_or_else(|| (0..t.len()).min_by_key(|&i| t[i].1).unwrap_or(0));
    if t[i].0 != session || t[i].1 == 0 || now_ms.saturating_sub(t[i].1) >= 60_000 {
        t[i] = (session, now_ms.max(1), 0);
    }
    if t[i].2 >= WRITES_PER_MIN {
        return false;
    }
    t[i].2 += 1;
    true
}

/// `[P-write-rate]`: 20 writes a minute per session, the 21st refused, another session unaffected, the
/// next minute open again.
pub fn rate_selftest() -> bool {
    let (a, b) = ([1u8, 2, 3, 4], [9u8, 9, 9, 9]);
    let first = (0..WRITES_PER_MIN).all(|k| rate_ok(a, 1_000 + k as u64));
    let capped = !rate_ok(a, 2_000);
    let other = rate_ok(b, 2_001);
    let reopened = rate_ok(a, 61_500);
    let pass = first && capped && other && reopened;
    arch_aarch64::_print(format_args!(
        " [P-write-rate] {} — per-session write limit (ADR 0053/0055, audit §2.1 #5): {} writes a minute accepted={} the next one refused={} another session unaffected={} open again after the minute={}\n",
        if pass { "PASS" } else { "FAIL" }, WRITES_PER_MIN, first, capped, other, reopened));
    pass
}

/// The last accepted sequence number for a session (0 if none) — the UI starts above it.
pub fn last_seq(session: [u8; 4]) -> u64 {
    let t = unsafe { &*core::ptr::addr_of!(SEQS) };
    t.iter().find(|e| e.0 == session).map_or(unsafe { SEQ_FLOOR }, |e| e.1)
}

/// `[P-seq-floor]`: replay protection survives the eviction of a session's sequence entry.
pub fn seq_floor_selftest() -> bool {
    let a = [0xA0u8, 0, 0, 1];
    let base = last_seq(a) + 1; // whatever earlier tests left
    let ok1 = accept_seq(a, base + 5) && !accept_seq(a, base + 5);
    // 8 other sessions push a's entry out
    let mut pushed = true;
    for k in 0..8u8 {
        let o = [0xB0u8, 0, 0, k];
        pushed &= accept_seq(o, last_seq(o) + base + 100 + k as u64);
    }
    let gone = unsafe { (*core::ptr::addr_of!(SEQS)).iter().all(|e| e.0 != a) };
    let replay_refused = !accept_seq(a, base + 5) && !accept_seq(a, base + 6);
    let next = last_seq(a) + 1; // what /api/session tells the client
    let continues = accept_seq(a, next);
    let pass = ok1 && pushed && gone && replay_refused && continues;
    arch_aarch64::_print(format_args!(
        " [P-seq-floor] {} — ADR 0053 replay guard survives eviction: in-session replay refused={} 8 newer sessions evicted it={} an old request of the evicted session refused={} the client's next_seq still accepted={}\n",
        if pass { "PASS" } else { "FAIL" }, ok1, pushed && gone, replay_refused, continues));
    pass
}
