// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P8 — stateful detection substrate: a fixed-window per-key rate limiter, the
//! FIRST BPF helper (kernel-owned state a signed rule can consult via a `CALL`).
//! This is what single-packet rules can't do — decide on a RATE. It unlocks the
//! stateful WAN tier: SYN-flood rate-limit (first user), and later connection-
//! rate limiting, an LPM threat-feed blocklist, and conntrack-style flow state.
//!
//! v1 keys into a small fixed table and windows on the ARM generic counter
//! (`cntpct_el0`, ~1 s per `cntfrq_el0`). The BPF `CALL` opcode dispatches here;
//! the JIT declines programs that use `CALL` (interpreter-only), which is fine —
//! rate-checked packets (SYNs) are a small fraction of the datapath.

use core::sync::atomic::{AtomicU64, Ordering};

// DET-5/XC-12: a per-slot KEY tag turns the shared `key % SLOTS` counters into
// per-key state. Without it, distinct sources that alias the same slot share a
// counter: an attacker could pick a source IP colliding with a victim's and inflate
// the victim's SYN budget (false DROP / targeted DoS) or deflate his own across
// non-colliding keys. Larger table + tag makes collisions rare and, when they do
// happen, a mismatch RESETS the slot to the new key so one key's traffic can never
// be counted against another's. Residual (documented): a colliding key can still
// EVICT another's in-flight window — acceptable vs the count-min complexity at this
// tier; enlarge SLOTS or move to a sketch if that eviction ever matters.
const SLOTS: usize = 256; // power of two

/// Slot index for a source key. Every table here used `key % N`: for the BPF SYN limiter the key is the IPv4
/// source loaded little-endian (low byte = FIRST octet), so every 10.x.x.x client shared ONE slot and each
/// other client's SYN reset a flooder's count (the per-source limiter never tripped on a busy LAN); the
/// flow/scan tables (big-endian keys, 16 slots) collided on hosts 16 addresses apart. A multiplicative hash
/// makes collisions rare and random; the per-slot KEY tag still keeps an aliasing source from sharing counts.
/// 2026-11-09 (detection benchmark): the multiply-and-take-bits-32..40 hash only carried differences
/// UPWARD — keys differing only above bit 40 (the LAST octet of a MAC in `mac_hash`'s packing, the one that
/// differs between a vendor's devices) all shared a slot, so two such stations alternating frames looked
/// like a stream of new MACs and rule 111 (MAC flood) fired continuously. Full 64-bit avalanche now
/// (splitmix64 finalizer): every key bit affects the slot.
#[inline]
pub fn slot(key: u64, n: usize) -> usize {
    let mut x = key;
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    (x as usize) % n
}
static WIN_START: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
static COUNT: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
static KEY: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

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

/// Fixed-window rate check: bump `key`'s counter and return 1 if the count now
/// EXCEEDS `limit` within the current ~1 s window, else 0. The window resets once
/// `cntfrq` ticks have elapsed since it opened, so a sustained flood trips it but
/// a normal low rate never accumulates across windows.
pub fn syn_rate_over(key: u64, limit: u64) -> u64 {
    let i = slot(key, SLOTS);
    let now = cntpct();
    let win = cntfrq().max(1); // ~1 second in counter ticks
    let start = WIN_START[i].load(Ordering::Relaxed);
    // DET-5/XC-12: reset the slot for a NEW window OR when a different key aliases
    // this slot — so one source's SYNs are never counted against another's.
    if KEY[i].load(Ordering::Relaxed) != key || now.wrapping_sub(start) >= win {
        KEY[i].store(key, Ordering::Relaxed);
        WIN_START[i].store(now, Ordering::Relaxed);
        COUNT[i].store(1, Ordering::Relaxed);
        return 0;
    }
    let c = COUNT[i].fetch_add(1, Ordering::Relaxed) + 1;
    if c > limit {
        1
    } else {
        0
    }
}

/// BPF `CALL` (opcode 0x85) dispatch: `R0 = helper(imm)(R1, R2)`. Only signed,
/// verifier-approved helper ids are reachable; an unknown id returns a benign 0
/// (the verifier already rejects programs that call an unknown helper).
pub fn call_helper(id: u32, r1: u64, r2: u64) -> u64 {
    match id {
        HELPER_SYN_RATE_OVER => syn_rate_over(r1, r2),
        HELPER_IP_BLOCKED => crate::blocklist::ip_blocked(r1),
        HELPER_PAYLOAD_MATCH => crate::l7::payload_match(r1, r2),
        _ => 0,
    }
}

/// The JIT's view of `call_helper` (stable C ABI: x0 = id, x1 = R1, x2 = R2 -> x0).
pub extern "C" fn call_helper_c(id: u64, r1: u64, r2: u64) -> u64 {
    call_helper(id as u32, r1, r2)
}

/// Helper ids the JIT may call natively: the SCALAR-argument ones. `payload_match` (3) dereferences a packet
/// pointer and keeps the interpreter's extra per-call bounds check, so its rules stay interpreted.
pub const JIT_HELPERS: u64 = (1 << HELPER_SYN_RATE_OVER) | (1 << HELPER_IP_BLOCKED);

/// Helper id: `R0 = syn_rate_over(R1=key, R2=limit)`.
pub const HELPER_SYN_RATE_OVER: u32 = 1;
/// Helper id: `R0 = ip_blocked(R1=IP source)` — threat-feed blocklist lookup.
pub const HELPER_IP_BLOCKED: u32 = 2;
/// Helper id: `R0 = payload_match(R1=ptr, R2=pattern_id)` — L7 signature match.
pub const HELPER_PAYLOAD_MATCH: u32 = 3;
/// Highest valid helper id (the verifier bounds `CALL imm` by this).
pub const MAX_HELPER_ID: u32 = 3;

// =====================================================================================
// M2.1 — L2 fan-out state (the SEED of the M2.2 flow table, scoped to exactly what
// mac-flood + broadcast-storm need). Per-PORT, windowed, `no_std`, lock-free.
// =====================================================================================

/// How many ports carry independent fan-out state (QEMU has one NIC = port 0; tests
/// use higher ids to stay isolated). Sourced per-interface from the manifest in
/// production (M2 follow-on).
const FANOUT_PORTS: usize = 8;
/// Per-port direct-mapped distinct-source-MAC set (gen-tagged so a new window costs
/// O(1), never an O(N) clear). 512 slots hold the uplink/AP bar (>300) with headroom.
const MAC_SET: usize = 512;
/// The fan-out measurement window (distinct MACs / broadcast rate accrue over this).
const FANOUT_WINDOW_SECS: u64 = 10;

static MAC_WIN: [AtomicU64; FANOUT_PORTS] = [const { AtomicU64::new(0) }; FANOUT_PORTS];
static MAC_GEN: [AtomicU64; FANOUT_PORTS] = [const { AtomicU64::new(1) }; FANOUT_PORTS];
static MAC_DISTINCT: [AtomicU64; FANOUT_PORTS] = [const { AtomicU64::new(0) }; FANOUT_PORTS];
static MAC_SLOT_GEN: [[AtomicU64; MAC_SET]; FANOUT_PORTS] =
    [const { [const { AtomicU64::new(0) }; MAC_SET] }; FANOUT_PORTS];
static MAC_SLOT_KEY: [[AtomicU64; MAC_SET]; FANOUT_PORTS] =
    [const { [const { AtomicU64::new(0) }; MAC_SET] }; FANOUT_PORTS];

/// Per-SOURCE broadcast-storm state (V1 l2guard parity: a storm is ONE source flooding). Direct-mapped,
/// keyed on the source MAC; a colliding source takes the slot over (worst case a flooder's count restarts).
const BCAST_SRC: usize = 64;
static BSRC_KEY: [[AtomicU64; BCAST_SRC]; FANOUT_PORTS] = [const { [const { AtomicU64::new(0) }; BCAST_SRC] }; FANOUT_PORTS];
static BSRC_WIN: [[AtomicU64; BCAST_SRC]; FANOUT_PORTS] = [const { [const { AtomicU64::new(0) }; BCAST_SRC] }; FANOUT_PORTS];
static BSRC_COUNT: [[AtomicU64; BCAST_SRC]; FANOUT_PORTS] = [const { [const { AtomicU64::new(0) }; BCAST_SRC] }; FANOUT_PORTS];

/// Fold a 6-byte MAC into a non-zero u64 key (bit 48 set distinguishes any real MAC
/// from the `0` empty-slot sentinel).
pub fn mac_hash(mac: &[u8]) -> u64 {
    let mut h = 0u64;
    for (i, &b) in mac.iter().take(6).enumerate() {
        h |= (b as u64) << (i * 8);
    }
    h | (1u64 << 48)
}

/// Audit D7 (2026-12-09): a two-way distinct-key set. `true` = `key` is NEW in generation `gen` (and is now stored).
/// The one-way sets re-counted two keys sharing a slot on every alternation, so two stations colliding in the MAC
/// set (about one pair expected at 30 devices in 512 slots) inflated rule 111, and two servers colliding in a
/// source's 64-slot peer set made a false lateral alert (rule 117). A key now lives in slot `i` or its neighbour;
/// only a third key on a full pair is counted without being kept (a rare over-count, never an under-count).
pub fn set2_new(gens: &[AtomicU64], keys: &[AtomicU64], i: usize, gen: u64, key: u64) -> bool {
    debug_assert!(key != 0);
    let n = gens.len().min(keys.len());
    if n == 0 {
        return true;
    }
    let (a, b) = (i % n, (i + 1) % n);
    // a slot is taken only by a non-zero key of this generation (the tables start zeroed, generation 0 included)
    let live = |j: usize| gens[j].load(Ordering::Relaxed) == gen && keys[j].load(Ordering::Relaxed) != 0;
    if (live(a) && keys[a].load(Ordering::Relaxed) == key) || (live(b) && keys[b].load(Ordering::Relaxed) == key) {
        return false;
    }
    if let Some(j) = [a, b].into_iter().find(|&j| !live(j)) {
        gens[j].store(gen, Ordering::Relaxed);
        keys[j].store(key, Ordering::Relaxed);
    }
    true
}

/// `[SEPDIAG-D7]`: two keys sharing a slot are each counted once (they alternated +1 forever); a third on the full
/// pair is counted; a new generation starts empty; a zeroed table is empty in generation 0.
#[cfg_attr(not(any(feature = "sepdiag", feature = "apsepdiag")), allow(dead_code))]
pub fn set2_selftest() -> bool {
    let g: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
    let k: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
    let (a, b, c) = (0x1_0000_0000_00a1u64, 0x1_0000_0000_00b2, 0x1_0000_0000_00c3);
    let first = set2_new(&g, &k, 3, 0, a) && set2_new(&g, &k, 3, 0, b);
    let mut repeats = 0;
    for _ in 0..10 {
        repeats += set2_new(&g, &k, 3, 0, a) as u32 + set2_new(&g, &k, 3, 0, b) as u32;
    }
    let third = set2_new(&g, &k, 3, 0, c);
    let next_gen = set2_new(&g, &k, 3, 1, a) && !set2_new(&g, &k, 3, 1, a);
    first && repeats == 0 && third && next_gen
}

/// mac-flood: count DISTINCT source MACs seen on `port` within the window; return 1
/// once the distinct count EXCEEDS `threshold`, else 0. A new window bumps the port's
/// generation (O(1), invalidating every slot) and resets the distinct count, so a
/// sustained fan-out trips it but ordinary churn never accumulates across windows.
pub fn mac_flood_over(port: u64, mac_key: u64, threshold: u64) -> u64 {
    let p = (port as usize) % FANOUT_PORTS;
    let now = cntpct();
    let win = cntfrq().max(1).saturating_mul(FANOUT_WINDOW_SECS);
    let start = MAC_WIN[p].load(Ordering::Relaxed);
    if now.wrapping_sub(start) >= win {
        MAC_WIN[p].store(now, Ordering::Relaxed);
        MAC_GEN[p].fetch_add(1, Ordering::Relaxed);
        MAC_DISTINCT[p].store(0, Ordering::Relaxed);
    }
    let gen = MAC_GEN[p].load(Ordering::Relaxed);
    let i = slot(mac_key, MAC_SET); // mixed: a raw low-bits index keyed only on the FIRST octet (every x2/x6/xA/xE MAC collided)
    if set2_new(&MAC_SLOT_GEN[p], &MAC_SLOT_KEY[p], i, gen, mac_key) {
        MAC_DISTINCT[p].fetch_add(1, Ordering::Relaxed);
    }
    if MAC_DISTINCT[p].load(Ordering::Relaxed) > threshold {
        1
    } else {
        0
    }
}

/// Clear the per-source broadcast meters (after the boot IDS bench's synthetic frames).
#[cfg_attr(not(feature = "cm5"), allow(dead_code))] // reached only from the board's boot bench (`idsbench::run`)
pub fn bcast_reset() {
    for t in [&BSRC_KEY, &BSRC_WIN, &BSRC_COUNT] {
        t.iter().flatten().for_each(|a| a.store(0, Ordering::Relaxed));
    }
}

/// broadcast-storm, per SOURCE: count the broadcast/multicast frames ONE source MAC (`mac_key`, from
/// [`mac_hash`]) sends on `port` within the window; 1 once that source's count EXCEEDS `threshold`.
/// The old per-port aggregate counter made every device's broadcasts share one budget: a household's
/// ordinary ARP / DHCP / NetBIOS chatter crossed it and the rate limit then dropped EVERYONE's broadcasts
/// (metal 2026-11-10: an unattributed "Broadcast storm (DROP)" on the bench). Legit traffic must pass
/// (ADR 0023); only the flooding source is shed.
///
/// Returns this source's broadcast/multicast frame count in the current window, this frame included (1 at a new
/// window). Rule 112 alerts above one level and caps only above a far higher one (Neuro doc 94 R-M7).
pub fn bcast_count_src(port: u64, mac_key: u64) -> u64 {
    let p = (port as usize) % FANOUT_PORTS;
    let i = slot(mac_key, BCAST_SRC);
    let now = cntpct();
    let win = cntfrq().max(1).saturating_mul(FANOUT_WINDOW_SECS);
    if BSRC_KEY[p][i].load(Ordering::Relaxed) != mac_key
        || now.wrapping_sub(BSRC_WIN[p][i].load(Ordering::Relaxed)) >= win
    {
        BSRC_KEY[p][i].store(mac_key, Ordering::Relaxed);
        BSRC_WIN[p][i].store(now, Ordering::Relaxed);
        BSRC_COUNT[p][i].store(1, Ordering::Relaxed);
        return 1;
    }
    BSRC_COUNT[p][i].fetch_add(1, Ordering::Relaxed) + 1
}


// =====================================================================================
// M2.2 — FLOW STATE (the conntrack-equivalent). Per-SOURCE state, gen-tagged + windowed
// exactly like the M2.1 mac-flood seed, but keyed on the L3 IPv4 source. Two facts per
// source: a DISTINCT SYN-only dst-port set (rule 1000003 port-scan counter), and an
// ESTABLISHED-flow count (heqk's handshake-completed signal — the ADR-0018 confirmation
// input `decide()` needs). Plus a pure flow-table saturation evaluator (A7 signal).
//
// LEGIT-SAFETY KEYSTONE. Every escalation below is gated on `est == 0` (zero
// established flows). An ESTABLISHED (handshake-completed) flow is definitionally NOT a
// scan, so a legit busy source — a NAS with 150 concurrent established flows, a phone
// doing a 100/s web-load burst — can NEVER cross the RateLimit or Confirm bar, however
// many distinct ports its SYNs briefly touch. The verdict keys on scan SHAPE (SYN-only
// to many distinct ports WITHOUT establishment), never on flow COUNT. This deliberately
// favors MISSING a scanner that found one open port over DROPPING a legit source — the
// operator's hard rule (ADR 0023): a legitimate customer connection must ALWAYS pass.
// =====================================================================================

/// Distinct source slots (direct-mapped by IP low bits, gen-tagged, collision-reset —
/// a colliding source EVICTS the slot's prior occupant, never counts against it).
const FLOW_SRCS: usize = 64; // per-source flow/scan state (was 16: fewer slots than devices on a home LAN)
/// Per-source distinct-dst-port set (gen-tagged so a new window is an O(1) generation
/// bump, never an O(N) clear). 256 slots hold the confirm bar (>=100) with headroom.
const SCAN_PORT_SET: usize = 256;
/// The scan measurement window (distinct SYN-only ports accrue over this).
const SCAN_WINDOW_SECS: u64 = 10;

/// Distinct SYN-only dst-port bars (rule 1000003 parity). Crossing RATELIMIT (with zero
/// establishment) is a bounded, self-reverting cap; crossing the higher CONFIRM bar
/// (still zero establishment) is a durable Quarantine — a thorough sweep is stronger
/// evidence, and the anti-spoof cost of a durable block is only paid once confirmation
/// is unambiguous.
pub const SCAN_PORTS_RATELIMIT: u64 = 50;
pub const SCAN_PORTS_CONFIRM: u64 = 100;
/// Establishment holds scan escalation off only when it is SUBSTANTIAL relative to the sweep:
/// `established × RATIO >= distinct answered ports`, where "established" = distinct ports with a real
/// handshake (target SYN-ACK seen, then the source's ACK — ADR 0049 D3). (Audit 2026-10-08 "connect-scan gap": the hold used to
/// be `established == 0`, so a connect() scan that completed ONE handshake on an open port — or a scanner
/// that opened one real connection first — disabled detection for the whole window.) A legit busy host
/// (many established segments, few distinct SYN ports) stays held; zero establishment = unchanged.
pub const SCAN_EST_RATIO: u64 = 8;

/// Blanket per-source new-connection rate ceiling — parity with the Linux
/// `scan_responder::DEFAULT_NEW_CONN_PPS`. A legit heavy burst (~100/s) sits far under
/// it; the self-reverting meter that ENFORCES this is M2.3 (here it is the reconciled
/// cap VALUE only, so a legit burst is provably under the wall).
pub const DEFAULT_NEW_CONN_PPS: u64 = 400;

/// The flow-table saturation shed wall (A7 / L9), a RESOURCE-REALITY percentage — never
/// keyed on identity. The self-reverting per-source top-talker shed ACTION is M2.3; M2.2
/// supplies the SIGNAL + the verdict map only.
pub const SATURATION_SHED_PCT: u64 = 80;

static SCAN_WIN: [AtomicU64; FLOW_SRCS] = [const { AtomicU64::new(0) }; FLOW_SRCS];
static SCAN_GEN: [AtomicU64; FLOW_SRCS] = [const { AtomicU64::new(1) }; FLOW_SRCS];
static SCAN_SRC: [AtomicU64; FLOW_SRCS] = [const { AtomicU64::new(0) }; FLOW_SRCS];
static SCAN_DISTINCT: [AtomicU64; FLOW_SRCS] = [const { AtomicU64::new(0) }; FLOW_SRCS];
static SCAN_EST: [AtomicU64; FLOW_SRCS] = [const { AtomicU64::new(0) }; FLOW_SRCS];
static SCAN_PORT_GEN: [[AtomicU64; SCAN_PORT_SET]; FLOW_SRCS] =
    [const { [const { AtomicU64::new(0) }; SCAN_PORT_SET] }; FLOW_SRCS];
static SCAN_PORT_KEY: [[AtomicU64; SCAN_PORT_SET]; FLOW_SRCS] =
    [const { [const { AtomicU64::new(0) }; SCAN_PORT_SET] }; FLOW_SRCS];
/// ADR 0049 D3 — per (source, port) evidence bits, valid when the entry's gen + key match.
static SCAN_PORT_FLAGS: [[AtomicU64; SCAN_PORT_SET]; FLOW_SRCS] =
    [const { [const { AtomicU64::new(0) }; SCAN_PORT_SET] }; FLOW_SRCS];
const P_SYN: u64 = 1; // the source sent a SYN-only probe to this port
const P_ANS: u64 = 2; // the target answered it (RST or SYN-ACK) — or the target is this device
const P_SYNACK: u64 = 4; // the target accepted (SYN-ACK seen)
const P_EST: u64 = 8; // the source ACKed after the SYN-ACK: a real handshake (credit, once per port)

/// This device's own addresses (WAN lease, AP / LAN address, management address): a probe to one of them
/// needs no observed response — the device knows its own port state (ADR 0049 D3).
static LOCAL_IPS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// Register (or clear with 0) local address slot `i` (host-order IPv4).
pub fn set_local_ip(i: usize, ip: u32) {
    if let Some(a) = LOCAL_IPS.get(i) {
        a.store(ip as u64, Ordering::Relaxed);
    }
}

pub fn is_local_ip(ip: u32) -> bool {
    ip != 0 && LOCAL_IPS.iter().any(|a| a.load(Ordering::Relaxed) == ip as u64)
}

/// This device's own LAN hardware addresses (0 the Wi-Fi AP, 1 the wired LAN port, 2 self-tests), as [`mac_hash`] keys.
static LOCAL_MACS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Register (or clear with `None`) the device's own hardware address `i`.
#[allow(dead_code)] // the AP, detbench and the SEPDIAG self-test; unused in the partial builds the lint ratchet checks
pub fn set_local_mac(i: usize, mac: Option<&[u8; 6]>) {
    if let Some(a) = LOCAL_MACS.get(i) {
        a.store(mac.map_or(0, |m| mac_hash(m)), Ordering::Relaxed);
    }
}

pub fn is_local_mac(mac: &[u8]) -> bool {
    let h = mac_hash(mac);
    mac.len() == 6 && LOCAL_MACS.iter().any(|a| a.load(Ordering::Relaxed) == h)
}

/// One of the device's own IPv4 addresses (self-tests).
pub fn first_local_ip() -> Option<u32> {
    LOCAL_IPS.iter().map(|a| a.load(Ordering::Relaxed) as u32).find(|&ip| ip != 0)
}

/// Does `net`/`len` contain one of the device's own addresses? (R5, code review 2026-11-18: an A-01 owner exception
/// may never cover the device itself — the network address alone is not the test.)
pub fn prefix_has_local_ip(net: u32, len: u8) -> bool {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len.min(32) as u32) };
    LOCAL_IPS.iter().any(|a| {
        let ip = a.load(Ordering::Relaxed) as u32;
        ip != 0 && ip & mask == net & mask
    })
}

/// The GLOBAL flow-table occupancy GAUGE (the conntrack-equivalent fill) behind the A7
/// saturation signal. heqk tracks no teardown, so occupancy is measured as NEW flows
/// (SYN-only segments) inside a sliding `FLOW_IDLE_SECS` horizon — two buckets, the
/// previous one weighted by its remaining overlap. It DECAYS on its own: once new-flow
/// arrivals stop, the gauge reaches 0 within 2×horizon, so the shed self-reverts.
///
/// (Was a lifetime counter bumped on every ACK-bearing segment and never decremented:
/// ~80k ACKs — one large download — latched `saturated` true until reboot and turned the
/// shed into a durable legit-drop, violating ADR 0023.)
pub const FLOW_IDLE_SECS: u64 = 60;
static FLOW_BUCKET_START: AtomicU64 = AtomicU64::new(0);
static FLOW_CUR: AtomicU64 = AtomicU64::new(0);
static FLOW_PREV: AtomicU64 = AtomicU64::new(0);

/// Advance the two-bucket window to `now`; returns ticks elapsed in the current bucket.
#[inline]
fn flow_roll(now: u64, win: u64) -> u64 {
    let start = FLOW_BUCKET_START.load(Ordering::Relaxed);
    let el = now.wrapping_sub(start);
    if el >= win.saturating_mul(2) {
        FLOW_PREV.store(0, Ordering::Relaxed);
        FLOW_CUR.store(0, Ordering::Relaxed);
        FLOW_BUCKET_START.store(now, Ordering::Relaxed);
        0
    } else if el >= win {
        FLOW_PREV.store(FLOW_CUR.load(Ordering::Relaxed), Ordering::Relaxed);
        FLOW_CUR.store(0, Ordering::Relaxed);
        FLOW_BUCKET_START.store(start.wrapping_add(win), Ordering::Relaxed);
        el - win
    } else {
        el
    }
}

/// Record a NEW flow (a SYN-only connection attempt) at an INJECTED clock.
pub fn flow_new_at(now: u64, win: u64) {
    flow_roll(now, win);
    FLOW_CUR.fetch_add(1, Ordering::Relaxed);
}

/// Occupancy gauge at an INJECTED clock (so the decay is QEMU-provable without sleeping).
pub fn flow_count_at(now: u64, win: u64) -> u64 {
    let win = win.max(1);
    let el = flow_roll(now, win);
    let prev = FLOW_PREV.load(Ordering::Relaxed);
    FLOW_CUR.load(Ordering::Relaxed) + prev.saturating_mul(win - el.min(win)) / win
}

#[inline]
fn flow_win() -> u64 {
    cntfrq().max(1).saturating_mul(FLOW_IDLE_SECS)
}

/// Record a new flow on the live ARM generic-counter clock.
pub fn flow_new() {
    flow_new_at(cntpct(), flow_win());
}

/// Locate + refresh source `src`'s slot for the CURRENT window. A new source aliasing
/// the slot, or an expired window, resets the slot (generation bump invalidates the
/// distinct-port set in O(1), and the distinct + established counters reset). Mirrors the
/// `syn_rate_over` / `mac_flood_over` collision-reset discipline so one source's state is
/// never counted against another's.
#[inline]
fn touch_scan_slot(src: u64) -> usize {
    let s = slot(src, FLOW_SRCS);
    let now = cntpct();
    let win = cntfrq().max(1).saturating_mul(SCAN_WINDOW_SECS);
    let start = SCAN_WIN[s].load(Ordering::Relaxed);
    if SCAN_SRC[s].load(Ordering::Relaxed) != src || now.wrapping_sub(start) >= win {
        SCAN_SRC[s].store(src, Ordering::Relaxed);
        SCAN_WIN[s].store(now, Ordering::Relaxed);
        SCAN_GEN[s].fetch_add(1, Ordering::Relaxed);
        SCAN_DISTINCT[s].store(0, Ordering::Relaxed);
        SCAN_EST[s].store(0, Ordering::Relaxed);
    }
    s
}

/// The port entry for `dst_port` in slot `s` (current generation), created when `create`.
fn port_entry(s: usize, dst_port: u16, create: bool) -> Option<usize> {
    let gen = SCAN_GEN[s].load(Ordering::Relaxed);
    let pk = (dst_port as u64) | (1u64 << 48); // non-zero key (port 0 is a real port)
    let i = (dst_port as usize) % SCAN_PORT_SET;
    let live = SCAN_PORT_GEN[s][i].load(Ordering::Relaxed) == gen && SCAN_PORT_KEY[s][i].load(Ordering::Relaxed) == pk;
    if live {
        return Some(i);
    }
    if !create {
        return None;
    }
    SCAN_PORT_GEN[s][i].store(gen, Ordering::Relaxed);
    SCAN_PORT_KEY[s][i].store(pk, Ordering::Relaxed);
    SCAN_PORT_FLAGS[s][i].store(0, Ordering::Relaxed);
    Some(i)
}

/// Set `bit` on the entry; returns true if it was newly set.
fn set_flag(s: usize, i: usize, bit: u64) -> bool {
    SCAN_PORT_FLAGS[s][i].fetch_or(bit, Ordering::Relaxed) & bit == 0
}

/// Record a SYN-only probe from `src` to `dst_port` (host-order IPv4). ADR 0049 D3: the port COUNTS toward
/// the scan only once the target is seen answering (`scan_response_observe`) — or at once when the target is
/// this device (`local_target`). One-sided / spoofed SYN traffic never counts. Returns the distinct
/// answered-probe count.
pub fn syn_scan_observe(src: u64, dst_port: u16, local_target: bool) -> u64 {
    if src == 0 {
        return 0;
    }
    let s = touch_scan_slot(src);
    if let Some(i) = port_entry(s, dst_port, true) {
        set_flag(s, i, P_SYN);
        if local_target && set_flag(s, i, P_ANS) {
            SCAN_DISTINCT[s].fetch_add(1, Ordering::Relaxed);
        }
    }
    SCAN_DISTINCT[s].load(Ordering::Relaxed)
}

/// The TARGET answered `scanner`'s probe to `port`: an RST (closed) or a SYN-ACK (`synack`, open). Only an
/// outstanding probe in the scanner's current window is credited — an unsolicited response creates nothing.
/// Returns whether the frame answered an OUTSTANDING probe (A-03: only then may the slow tier count it — a
/// client's abort RST to a server it was talking to answers no probe).
pub fn scan_response_observe(scanner: u64, port: u16, synack: bool) -> bool {
    if scanner == 0 {
        return false;
    }
    let s = slot(scanner, FLOW_SRCS);
    if SCAN_SRC[s].load(Ordering::Relaxed) != scanner {
        return false;
    }
    let Some(i) = port_entry(s, port, false) else { return false };
    if SCAN_PORT_FLAGS[s][i].load(Ordering::Relaxed) & P_SYN == 0 {
        return false;
    }
    if set_flag(s, i, P_ANS) {
        SCAN_DISTINCT[s].fetch_add(1, Ordering::Relaxed);
    }
    if synack {
        set_flag(s, i, P_SYNACK);
    }
    true
}

/// Slow-scan tier (detection benchmark 2026-11-09: one port every 20 s never reached the 10-second wall):
/// DISTINCT ports answered CLOSED (RST) to `scanner` within `SLOW_SCAN_SECS`; true when the count crosses
/// `SLOW_SCAN_PORTS` (once per window). A 1024-bit port set per scanner (port mod 1024 — collisions only
/// under-count, never invent a port).
pub const SLOW_SCAN_PORTS: u64 = 40;
const SLOW_SCAN_SECS: u64 = 1800;
const SLOW_N: usize = 32;
static SLOW_SRC: [AtomicU64; SLOW_N] = [const { AtomicU64::new(0) }; SLOW_N];
static SLOW_AT: [AtomicU64; SLOW_N] = [const { AtomicU64::new(0) }; SLOW_N];
static SLOW_CNT: [AtomicU64; SLOW_N] = [const { AtomicU64::new(0) }; SLOW_N];
static SLOW_BITS: [[AtomicU64; 16]; SLOW_N] = [const { [const { AtomicU64::new(0) }; 16] }; SLOW_N];

/// Clear the port-scan tracker, fast tier and slow tier (the detection benchmark, between its passes: audit D10).
#[cfg_attr(not(feature = "detbench"), allow(dead_code))]
pub fn scan_reset() {
    for s in 0..FLOW_SRCS {
        SCAN_WIN[s].store(0, Ordering::Relaxed);
        SCAN_GEN[s].store(1, Ordering::Relaxed);
        SCAN_SRC[s].store(0, Ordering::Relaxed);
        SCAN_DISTINCT[s].store(0, Ordering::Relaxed);
        SCAN_EST[s].store(0, Ordering::Relaxed);
        for i in 0..SCAN_PORT_SET {
            SCAN_PORT_GEN[s][i].store(0, Ordering::Relaxed);
            SCAN_PORT_KEY[s][i].store(0, Ordering::Relaxed);
            SCAN_PORT_FLAGS[s][i].store(0, Ordering::Relaxed);
        }
    }
    for s in 0..SLOW_N {
        SLOW_SRC[s].store(0, Ordering::Relaxed);
        SLOW_AT[s].store(0, Ordering::Relaxed);
        SLOW_CNT[s].store(0, Ordering::Relaxed);
        for b in &SLOW_BITS[s] {
            b.store(0, Ordering::Relaxed);
        }
    }
}
/// Distinct closed-port answers counted for `scanner` in its current slow-scan window (0 = none / evicted).
pub fn slow_scan_count(scanner: u64) -> u64 {
    let s = slot(scanner | (3 << 40), SLOW_N);
    if scanner == 0 || SLOW_SRC[s].load(Ordering::Relaxed) != scanner {
        return 0;
    }
    SLOW_CNT[s].load(Ordering::Relaxed)
}

pub fn slow_scan_observe(scanner: u64, port: u16, now: u64) -> bool {
    if scanner == 0 {
        return false;
    }
    let s = slot(scanner | (3 << 40), SLOW_N);
    if SLOW_SRC[s].load(Ordering::Relaxed) != scanner || now.saturating_sub(SLOW_AT[s].load(Ordering::Relaxed)) >= SLOW_SCAN_SECS {
        SLOW_SRC[s].store(scanner, Ordering::Relaxed);
        SLOW_AT[s].store(now, Ordering::Relaxed);
        SLOW_CNT[s].store(0, Ordering::Relaxed);
        for w in &SLOW_BITS[s] {
            w.store(0, Ordering::Relaxed);
        }
    }
    let b = (port % 1024) as usize;
    let old = SLOW_BITS[s][b / 64].fetch_or(1 << (b % 64), Ordering::Relaxed);
    if old & (1 << (b % 64)) != 0 {
        return false;
    }
    SLOW_CNT[s].fetch_add(1, Ordering::Relaxed) + 1 == SLOW_SCAN_PORTS
}

/// An ACK from `src` to `dst_port`. ADR 0049 D3: it earns establishment credit ONLY after the target's
/// SYN-ACK was seen for that port, and only once per port — stray ACKs (the padding evasion) earn nothing.
pub fn flow_ack_observe(src: u64, dst_port: u16) {
    if src == 0 {
        return;
    }
    let s = slot(src, FLOW_SRCS);
    if SCAN_SRC[s].load(Ordering::Relaxed) != src {
        return;
    }
    let Some(i) = port_entry(s, dst_port, false) else { return };
    if SCAN_PORT_FLAGS[s][i].load(Ordering::Relaxed) & P_SYNACK != 0 && set_flag(s, i, P_EST) {
        SCAN_EST[s].fetch_add(1, Ordering::Relaxed);
    }
}

/// Distinct ANSWERED-probe dst-port count for `src` in the current window (0 if the slot was
/// evicted by another source, or no attribution).
pub fn scan_distinct_ports(src: u64) -> u64 {
    match scan_slot_live(src) {
        Some(s) => SCAN_DISTINCT[s].load(Ordering::Relaxed),
        None => 0,
    }
}

/// `src`'s slot, only while its window is still open. Every read goes through here, so
/// enforcement ends when the window ends, with no packet needed to end it.
#[inline]
fn scan_slot_live(src: u64) -> Option<usize> {
    if src == 0 {
        return None;
    }
    let s = slot(src, FLOW_SRCS);
    if SCAN_SRC[s].load(Ordering::Relaxed) != src {
        return None;
    }
    let win = cntfrq().max(1).saturating_mul(SCAN_WINDOW_SECS);
    if cntpct().wrapping_sub(SCAN_WIN[s].load(Ordering::Relaxed)) >= win {
        return None;
    }
    Some(s)
}

/// Self-test only: `src`'s window opened one whole window ago, as if the time had passed.
#[cfg(not(feature = "cm5"))]
pub fn scan_window_elapse(src: u64) {
    let s = slot(src, FLOW_SRCS);
    if SCAN_SRC[s].load(Ordering::Relaxed) == src {
        SCAN_WIN[s].store(cntpct().wrapping_sub(cntfrq().max(1).saturating_mul(SCAN_WINDOW_SECS)), Ordering::Relaxed);
    }
}

/// Established-flow count for `src` in the current window (0 if evicted / unattributed).
pub fn flow_established_count(src: u64) -> u64 {
    match scan_slot_live(src) {
        Some(s) => SCAN_EST[s].load(Ordering::Relaxed),
        None => 0,
    }
}

/// One source the scan tier is currently tracking (parity G23: `/api/enforcement`).
#[derive(Clone, Copy, Debug)]
pub struct ScanState {
    pub src: u32,
    pub distinct: u64,
    pub established: u64,
    /// Seconds left in the window (enforcement self-reverts when it ends).
    pub expires_in: u64,
    /// 0 watching, 1 rate-limited, 2 quarantined (confirmed scan, ADR 0018).
    pub level: u8,
}

/// Every source with a live scan window and at least one answered probe.
pub fn for_each_scan_source(f: &mut dyn FnMut(&ScanState)) {
    let now = cntpct();
    let fr = cntfrq().max(1);
    for s in 0..FLOW_SRCS {
        let src = SCAN_SRC[s].load(Ordering::Relaxed);
        let d = SCAN_DISTINCT[s].load(Ordering::Relaxed);
        if src == 0 || src > u32::MAX as u64 || d == 0 {
            continue;
        }
        let age = now.wrapping_sub(SCAN_WIN[s].load(Ordering::Relaxed)) / fr;
        if age >= SCAN_WINDOW_SECS {
            continue;
        }
        let e = SCAN_EST[s].load(Ordering::Relaxed);
        let level = if d >= SCAN_PORTS_CONFIRM && e.saturating_mul(SCAN_EST_RATIO) < d {
            2
        } else if d >= SCAN_PORTS_RATELIMIT && e.saturating_mul(SCAN_EST_RATIO) < d {
            1
        } else {
            0
        };
        f(&ScanState { src: src as u32, distinct: d, established: e, expires_in: SCAN_WINDOW_SECS - age, level });
    }
}

/// The bounded-RateLimit gate: a SYN-only distinct-port scan crossed the RATELIMIT bar
/// WITH ZERO establishment. Keyed on scan SHAPE + no-establishment, never flow count.
pub fn scan_over_ratelimit(src: u64) -> bool {
    let d = scan_distinct_ports(src);
    d >= SCAN_PORTS_RATELIMIT && flow_established_count(src).saturating_mul(SCAN_EST_RATIO) < d
}

/// Whether the scan wall acts on THIS frame: only on a connection attempt (SYN without ACK or RST) from a source
/// that is over the wall. A scan is made of connection attempts, so those are what the wall stops. A reply is
/// never one, and a source address alone proves nothing: connections that are up stay up (ADR 0023).
pub fn scan_enforce_frame(src: u64, tcp_flags: u8) -> bool {
    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const ACK: u8 = 0x10;
    tcp_flags & SYN != 0 && tcp_flags & (ACK | RST) == 0 && scan_over_ratelimit(src)
}

/// The ADR-0018 CONFIRMATION signal for a durable Quarantine: a SYN-only sweep to
/// >= CONFIRM distinct ports from one source WITH ZERO establishment. Any establishment
/// > (a single completed handshake) holds this at `false` forever within the window — this
/// > is precisely why a legit busy source (150 established flows) can NEVER be confirmed.
pub fn scan_confirmed(src: u64) -> bool {
    let d = scan_distinct_ports(src);
    d >= SCAN_PORTS_CONFIRM && flow_established_count(src).saturating_mul(SCAN_EST_RATIO) < d
}

/// The new-flow gauge on the live clock. It counts connection ATTEMPTS, which anyone can forge, so no wall is
/// keyed on it: the live A7 signal is the occupancy of the real connection table (`rules::resource_shed_verdict`).
#[inline]
pub fn flow_count() -> u64 {
    flow_count_at(cntpct(), flow_win())
}

/// Pure, deterministic saturation evaluator (mirrors the Linux
/// `evaluate_resource_reality` conntrack ratio): `count/max` as a percentage. Used by the
/// verdict map + selftest so the A7/L9 rows are provable without wall-clock/global state.
pub fn saturation_pct(count: u64, max: u64) -> u64 {
    if max == 0 {
        return 0;
    }
    count.saturating_mul(100) / max
}

/// Does the flow-table fill cross the resource-reality shed wall (>= 80%)? Keyed on
/// RESOURCE REALITY (table fill), never identity — a legit busy source in an un-saturated
/// table (L9) is never a shed candidate.
pub fn table_saturated(count: u64, max: u64) -> bool {
    saturation_pct(count, max) >= SATURATION_SHED_PCT
}

// =====================================================================================
// M2.3 — RESOURCE-SHED. ADR 0023's FOURTH suspicion-free inline drop: a SELF-REVERTING
// drop keyed on MEASURED RESOURCE REALITY (rate / table-fill / scheduler pressure),
// NEVER on identity. This is where the M2.2 saturation SIGNAL reaches the datapath and
// where a `RateLimit` gets its self-reverting wire meter. Three layers (Linux parity):
//   L1 — a blanket per-source new-connection-rate cap (self-reverting by the ~1s window)
//   L2 — conntrack saturation: the trigger below; the live path records it and drops nothing
//   L3 — a heqk-native PSI-equivalent scheduler-pressure shed (top-talker sheds first)
// EVERY shed routes through `decide()` (FloodRate → RateLimit{over_limit}); the mgmt
// `Allowlisted` floor short-circuits there, so a mgmt source is NEVER shed however hot.
// The TRIGGERS below are deliberately IDENTITY-BLIND (they measure only rate/fill/
// pressure + a source's measured SHARE); the floor is applied at the verdict layer.
// =====================================================================================

// ---- L1: the blanket per-source new-connection-rate cap ----

/// Per-source new-conn meter slots (direct-mapped, collision-reset like `syn_rate_over`).
const CR_SLOTS: usize = 256;
static CR_WIN: [AtomicU64; CR_SLOTS] = [const { AtomicU64::new(0) }; CR_SLOTS];
static CR_KEY: [AtomicU64; CR_SLOTS] = [const { AtomicU64::new(0) }; CR_SLOTS];
static CR_COUNT: [AtomicU64; CR_SLOTS] = [const { AtomicU64::new(0) }; CR_SLOTS];

/// L1 core — the windowed per-source new-conn meter with an INJECTED clock (so the
/// self-revert property is deterministically provable in QEMU without a wall-clock
/// sleep). Bumps `src`'s counter; returns true iff it now EXCEEDS `cap` within the
/// window `[start, start+win)`. SELF-REVERTING: crossing a window boundary
/// (`now - start >= win`) resets the counter to 1, so a source back under `cap` next
/// window immediately returns false (PASS) — the shed reverts the instant the rate
/// falls, never a durable block. Keyed on RATE reality; `src == 0` never sheds.
pub fn conn_rate_over_at(src: u64, cap: u64, now: u64, win: u64) -> bool {
    if src == 0 {
        return false;
    }
    let i = slot(src, CR_SLOTS);
    let start = CR_WIN[i].load(Ordering::Relaxed);
    if CR_KEY[i].load(Ordering::Relaxed) != src || now.wrapping_sub(start) >= win {
        CR_KEY[i].store(src, Ordering::Relaxed);
        CR_WIN[i].store(now, Ordering::Relaxed);
        CR_COUNT[i].store(1, Ordering::Relaxed);
        return false; // first conn of a fresh window is always under cap
    }
    let c = CR_COUNT[i].fetch_add(1, Ordering::Relaxed) + 1;
    c > cap
}

/// L1 live wrapper — the blanket new-conn-rate cap on the real ARM generic-counter clock
/// (~1 s window). `cap` is `DEFAULT_NEW_CONN_PPS` (400/s) at the call site; a legit heavy
/// burst (~100/s) sits far under it.
pub fn conn_rate_over(src: u64, cap: u64) -> bool {
    conn_rate_over_at(src, cap, cntpct(), cntfrq().max(1))
}

// ---- A9-3: per-(port, source-MAC) Router-Advertisement rate meter (RFC 4861 pacing) ----
//
// The security-auditor A9 ruling (heqk-detection-parity.md §5, 2026-09-11) embargoes the
// first-sight Access-port RA FrameDrop but APPROVES this arm now, on any port: a legit
// router paces its RAs (MinRtrAdvInterval >= 3 s, MIN_DELAY_BETWEEN_RAS 3 s, 3 initial
// RAs <= 16 s apart per RFC 4861 §6.2.4/§6.2.6) so it emits at most ~4 per 10 s even
// while answering solicitations; `fake_router6`/`mitm6` flood hundreds per second. So
// the count EXCEEDING `RA_FLOOD_THRESH` in a `RA_FLOOD_WINDOW_SECS` window is RATE
// REALITY (ADR 0023 D3), identity-blind, self-reverting at the window boundary, and it
// isolates the flooder: the meter is keyed on (port, src MAC), so a legit router beside
// a flooder on the same port keeps its own under-threshold budget.

const RA_SLOTS: usize = 64;
static RA_WIN: [AtomicU64; RA_SLOTS] = [const { AtomicU64::new(0) }; RA_SLOTS];
static RA_KEY: [AtomicU64; RA_SLOTS] = [const { AtomicU64::new(0) }; RA_SLOTS];
static RA_COUNT: [AtomicU64; RA_SLOTS] = [const { AtomicU64::new(0) }; RA_SLOTS];
/// RAs per window per (port, src MAC) before it is a flood — 2.5x the RFC 4861 maximum
/// legit pacing (~4 per 10 s), 1-2 orders below any flooding tool.
pub const RA_FLOOD_THRESH: u64 = 10;
pub const RA_FLOOD_WINDOW_SECS: u64 = 10;

/// RA meter core with an INJECTED clock (deterministic self-revert proof in QEMU, as
/// `conn_rate_over_at`). Bumps `key`'s counter; true iff it now EXCEEDS `limit` within
/// `[start, start+win)`. A new window or a slot re-keyed by an aliasing key resets to
/// 1 (never counts one key's RAs against another's). `key == 0` never trips.
pub fn ra_rate_over_at(key: u64, limit: u64, now: u64, win: u64) -> bool {
    if key == 0 {
        return false;
    }
    let i = slot(key, RA_SLOTS);
    let start = RA_WIN[i].load(Ordering::Relaxed);
    if RA_KEY[i].load(Ordering::Relaxed) != key || now.wrapping_sub(start) >= win {
        RA_KEY[i].store(key, Ordering::Relaxed);
        RA_WIN[i].store(now, Ordering::Relaxed);
        RA_COUNT[i].store(1, Ordering::Relaxed);
        return false;
    }
    let c = RA_COUNT[i].fetch_add(1, Ordering::Relaxed) + 1;
    c > limit
}

/// The (port, src-MAC) RA-meter key: `mac_hash` occupies bits 0..48, the port id sits
/// above it, so the same MAC on two ports meters independently.
#[inline]
pub fn ra_key(port: u64, mac_key: u64) -> u64 {
    mac_key ^ ((port & 0xff) << 56)
}

/// Live RA meter on the real generic-counter clock (`RA_FLOOD_WINDOW_SECS` window).
pub fn ra_rate_over(port: u64, mac_key: u64, limit: u64) -> bool {
    let win = cntfrq().max(1).saturating_mul(RA_FLOOD_WINDOW_SECS);
    ra_rate_over_at(ra_key(port, mac_key), limit, cntpct(), win)
}

// ---- L2/L3 shared: the top-talker (highest new-conn/flow-rate source) tracker ----

/// A source below this measured flow/conn count is NEVER treated as a shed-worthy
/// top-talker, even if it is the current maximum in a saturated table — so a saturated
/// table full of many SMALL legit sources sheds none of them (only a genuine flood).
pub const SHED_TOPTALKER_MIN_FLOWS: u64 = 100;

/// The scheduler-pressure shed wall (parity with the Linux PSI `some avg60 >= 40%`).
pub const PSI_SHED_PCT: u64 = 40;

const CT_WINDOW_SECS: u64 = 10;
static CT_WIN: [AtomicU64; FLOW_SRCS] = [const { AtomicU64::new(0) }; FLOW_SRCS];
static CT_SRC: [AtomicU64; FLOW_SRCS] = [const { AtomicU64::new(0) }; FLOW_SRCS];
static CT_COUNT: [AtomicU64; FLOW_SRCS] = [const { AtomicU64::new(0) }; FLOW_SRCS];
static TOP_SRC: AtomicU64 = AtomicU64::new(0);
static TOP_FLOWS: AtomicU64 = AtomicU64::new(0);
static TOP_WIN: AtomicU64 = AtomicU64::new(0);

#[inline]
fn ct_touch_at(src: u64, now: u64, win: u64) -> usize {
    let s = slot(src, FLOW_SRCS);
    let start = CT_WIN[s].load(Ordering::Relaxed);
    if CT_SRC[s].load(Ordering::Relaxed) != src || now.wrapping_sub(start) >= win {
        CT_SRC[s].store(src, Ordering::Relaxed);
        CT_WIN[s].store(now, Ordering::Relaxed);
        CT_COUNT[s].store(0, Ordering::Relaxed);
    }
    s
}

/// Record one new connection/flow from `src` for the top-talker census. Bumps the
/// per-source windowed count and, if it becomes the new maximum, promotes `src` to the
/// current top-talker. The census + top slot are windowed, so the "top" self-reverts as
/// traffic ages out. `src == 0` (no attribution) is ignored.
pub fn flow_record(src: u64) {
    if src == 0 {
        return;
    }
    // Window the global top slot alongside the per-source census (one clock read for both).
    let now = cntpct();
    let win = cntfrq().max(1).saturating_mul(CT_WINDOW_SECS);
    if now.wrapping_sub(TOP_WIN.load(Ordering::Relaxed)) >= win {
        TOP_WIN.store(now, Ordering::Relaxed);
        TOP_SRC.store(0, Ordering::Relaxed);
        TOP_FLOWS.store(0, Ordering::Relaxed);
    }
    let s = ct_touch_at(src, now, win);
    let c = CT_COUNT[s].fetch_add(1, Ordering::Relaxed) + 1;
    if c > TOP_FLOWS.load(Ordering::Relaxed) {
        TOP_FLOWS.store(c, Ordering::Relaxed);
        TOP_SRC.store(src, Ordering::Relaxed);
    }
}

/// The current top-talker source key (0 if none this window).
pub fn top_talker() -> u64 {
    TOP_SRC.load(Ordering::Relaxed)
}

/// The top-talker's measured new-conn/flow count this window.
pub fn top_talker_flows() -> u64 {
    TOP_FLOWS.load(Ordering::Relaxed)
}

/// Is `src` the current measured top-talker (and a real one, above the dominance floor)?
pub fn is_top_talker(src: u64) -> bool {
    src != 0 && TOP_SRC.load(Ordering::Relaxed) == src && TOP_FLOWS.load(Ordering::Relaxed) >= SHED_TOPTALKER_MIN_FLOWS
}

// ---- L2: conntrack-saturation top-talker shed ----
// The live datapath does NOT drop on this trigger. "Top talker" counts every frame, so the source it names is the
// busiest one (a video server, the busiest client), not the one filling the table, and dropping it frees no entry.

/// L2 — the conntrack-saturation shed TRIGGER for `src` (identity-blind). Fires iff the
/// flow table is SATURATED (`table_count/table_max >= 80%`) AND `src` is the measured
/// dominant top-talker. Keyed on FILL REALITY + the source's measured share, never
/// identity. SELF-REVERTING: as the table drains below the wall, `table_saturated` goes
/// false and this returns false — the source PASSes again with no durable mark. A legit
/// source in an un-saturated table (L9), or a small source in a saturated one, never
/// fires. The `Allowlisted` floor is applied by `shed_verdict`, not here.
pub fn saturation_shed(src: u64, table_count: u64, table_max: u64) -> bool {
    table_saturated(table_count, table_max) && is_top_talker(src)
}

// ---- L3: heqk-native PSI-equivalent (scheduler-pressure) shed ----

/// Synthetic pressure override (0..=100). `SYNTH_UNSET` = not injected → derive from the
/// real scheduler. The selftest injects a value so the shed LOGIC is QEMU-provable
/// deterministically; production/metal leaves it unset and derives real pressure.
const SYNTH_UNSET: u64 = u64::MAX;
static SYNTH_PSI: AtomicU64 = AtomicU64::new(SYNTH_UNSET);

/// TEST/GATE-R hook — inject a synthetic CPU-pressure percentage (0..=100). When set it
/// is AUTHORITATIVE (the QEMU path has no real contention to measure), so the shed logic
/// is deterministically provable. Metal leaves it unset (see `cpu_pressure_pct`).
pub fn set_synthetic_pressure(pct: u64) {
    SYNTH_PSI.store(pct.min(100), Ordering::Relaxed);
}

/// TEST hook — clear the synthetic override, restoring the real (metal) derivation.
pub fn clear_synthetic_pressure() {
    SYNTH_PSI.store(SYNTH_UNSET, Ordering::Relaxed);
}

/// heqk-native CPU-pressure percentage (0..=100) — the PSI-equivalent. heqk IS the
/// scheduler, so there is no `/proc/pressure` to read; it EXPOSES its own signal.
///
/// HONEST QEMU-vs-METAL SPLIT: when a synthetic value is injected (selftest / Gate-R
/// harness) it is authoritative and the shed LOGIC is fully QEMU-provable. Otherwise the
/// signal is DERIVED from the real runqueue depth (runnable-but-waiting threads — the
/// classic CPU-pressure proxy) via `scheduler::runnable_depth`. Under QEMU with no
/// contention that depth is ~0, so the REAL pressure signal only becomes meaningful under
/// genuine metal load (Gate R). A future refinement folds in allocator/frame-pool
/// occupancy; that is NOT claimed here. No metal pressure is fabricated.
pub fn cpu_pressure_pct() -> u64 {
    let synth = SYNTH_PSI.load(Ordering::Relaxed);
    if synth != SYNTH_UNSET {
        return synth; // QEMU / Gate-R: the injected signal is authoritative
    }
    // METAL: real runqueue-depth-derived pressure (each runnable-but-waiting thread ≈ 10%,
    // capped). ~0 under QEMU idle; rises only under real contention.
    let rq = crate::scheduler::runnable_depth() as u64;
    rq.saturating_mul(10).min(100)
}

/// Is the scheduler under sustained CPU pressure (>= `PSI_SHED_PCT`)?
pub fn under_pressure() -> bool {
    cpu_pressure_pct() >= PSI_SHED_PCT
}

/// L3 / A8 — the scheduler-pressure shed TRIGGER for `src` (identity-blind): under CPU
/// pressure, the measured TOP-TALKER sheds first. Keyed on PRESSURE REALITY + the highest-
/// rate source, never identity. SELF-REVERTING: pressure clears → false. The `Allowlisted`
/// floor is applied by `shed_verdict`, not here.
pub fn pressure_shed(src: u64) -> bool {
    under_pressure() && is_top_talker(src)
}

// ---- R-M1 (Neuro doc 60): per-VICTIM meters, observe-only ----
//
// Every flood rule above is keyed on the SOURCE (one host sending too much). A SYN flood that stays under 400/s per
// source, or comes from many / spoofed sources, and a UDP reflection flood (many devices answering one victim from a
// service port) are invisible to them. These two meters key on the DESTINATION. They only ever feed observe-only rules
// (FindingClass::Behavioral): a victim-keyed meter must never drop, because the victim's own legit traffic shares the
// key (ADR 0023 — enforcement separation).

/// A small windowed counter table (direct-mapped, collision-reset like `syn_rate_over`). Two counters per key: `a` and
/// `b`, both reset when the window ends or the slot is re-keyed.
pub struct VictimMeter<const N: usize> {
    key: [AtomicU64; N],
    win: [AtomicU64; N],
    a: [AtomicU64; N],
    b: [AtomicU64; N],
}

impl<const N: usize> VictimMeter<N> {
    pub const fn new() -> Self {
        VictimMeter {
            key: [const { AtomicU64::new(0) }; N],
            win: [const { AtomicU64::new(0) }; N],
            a: [const { AtomicU64::new(0) }; N],
            b: [const { AtomicU64::new(0) }; N],
        }
    }

    /// Bump counter `a` (`which == 0`) or `b` (`which == 1`) of `key` at `now` (window `win`, both in seconds).
    /// Returns (a, b) after the bump. `key == 0` counts nothing.
    pub fn bump_at(&self, key: u64, which: u8, now: u64, win: u64) -> (u64, u64) {
        if key == 0 {
            return (0, 0);
        }
        let i = slot(key, N);
        if self.key[i].load(Ordering::Relaxed) != key || now.wrapping_sub(self.win[i].load(Ordering::Relaxed)) >= win {
            self.key[i].store(key, Ordering::Relaxed);
            self.win[i].store(now, Ordering::Relaxed);
            self.a[i].store(0, Ordering::Relaxed);
            self.b[i].store(0, Ordering::Relaxed);
        }
        if which == 0 {
            self.a[i].fetch_add(1, Ordering::Relaxed);
        } else {
            self.b[i].fetch_add(1, Ordering::Relaxed);
        }
        (self.a[i].load(Ordering::Relaxed), self.b[i].load(Ordering::Relaxed))
    }

    #[allow(dead_code)] // detbench + self-tests only
    pub fn reset(&self) {
        for i in 0..N {
            self.key[i].store(0, Ordering::Relaxed);
        }
    }
}

/// Half-open SYN flood on one victim service: pure SYNs to (dst, dport) not matched by handshake-completing ACKs.
pub static VICTIM_SYN: VictimMeter<128> = VictimMeter::new();
/// Half-open SYNs to one (victim, port) in `VICTIM_WINDOW_SECS` before rule 130 fires (10/s sustained). A legit service
/// sees its SYNs answered by ACKs, so its half-open count stays near 0 however busy it is.
pub const VICTIM_HALF_OPEN: u64 = 100;
pub const VICTIM_WINDOW_SECS: u64 = 10;

/// The (victim, port) key: never 0 (tag bit 48).
#[inline]
pub fn victim_key(dst: u32, dport: u16) -> u64 {
    dst as u64 | (dport as u64) << 32 | 1 << 48
}

/// A pure SYN to (dst, dport): true iff the half-open count (SYNs minus ACKs this window) now EXCEEDS the limit.
/// ACKs are not paired with SYNs (no per-flow state here), so a victim busy with other ACK-heavy traffic on the SAME
/// port masks a flood — a miss, never a false alert.
pub fn victim_syn_at(dst: u32, dport: u16, now: u64) -> bool {
    let (syn, ack) = VICTIM_SYN.bump_at(victim_key(dst, dport), 0, now, VICTIM_WINDOW_SECS);
    syn.saturating_sub(ack) > VICTIM_HALF_OPEN
}

/// An ACK (no SYN) to (dst, dport): a completed handshake / live connection credits the service.
pub fn victim_ack_at(dst: u32, dport: u16, now: u64) {
    let k = victim_key(dst, dport);
    let i = slot(k, 128);
    // only credit a key already being metered (an ACK alone never opens a window)
    if VICTIM_SYN.key[i].load(Ordering::Relaxed) == k {
        let _ = VICTIM_SYN.bump_at(k, 1, now, VICTIM_WINDOW_SECS);
    }
}

/// UDP reflection / amplification: unicast UDP from a reflection-prone service port to one victim.
pub static REFLECT: VictimMeter<64> = VictimMeter::new();
/// Frames from reflection ports to one victim in `REFLECT_WINDOW_SECS` before rule 131 fires (20/s sustained). A
/// legit client gets one NTP answer per query, a handful of SSDP replies per M-SEARCH: orders of magnitude below.
pub const REFLECT_LIMIT: u64 = 200;
pub const REFLECT_WINDOW_SECS: u64 = 10;

/// UDP source ports whose services answer a small request with a large reply (or to anyone): chargen, NTP, SNMP,
/// CLDAP, SSDP, WS-Discovery, memcached. DNS (53) is excluded: a resolver legitimately answers at high rates.
pub fn is_reflect_port(sport: u16) -> bool {
    matches!(sport, 19 | 123 | 161 | 389 | 1900 | 3702 | 11211)
}

/// One UDP frame from a reflection port. `dst` unicast keys on the victim; a multicast `dst` (SSDP NOTIFY to
/// 239.255.255.250) keys on the SOURCE, so one device multicasting at storm rate is counted (rule 112 exempts the
/// SSDP group outright) while many devices' normal NOTIFYs never add up under one key. True iff over the limit.
pub fn reflect_at(src: u32, dst: u32, now: u64) -> bool {
    let key = if dst >> 28 == 0xE { src as u64 | 2 << 48 } else { dst as u64 | 1 << 48 };
    let (n, _) = REFLECT.bump_at(key, 0, now, REFLECT_WINDOW_SECS);
    n > REFLECT_LIMIT
}

// ---- Neuro doc 62 (operator go 2026-11-30): rule 132 (UDP flood from one LAN source) and rule 133 (one-port sweep) ----

/// Rule 132: sustained UDP from one LAN source with (almost) nothing coming back. Enforced since 2026-12-01
/// (operator): once tripped, the source's outbound UDP to non-LAN destinations is CAPPED per second (frames and
/// bytes), self-reverting the first second it stops flooding. Trip and cap are set from the CM5's MEASURED
/// forwarding capacity (operator: "the balance based on the capabilities of the hardware ... at maximum level"):
/// trip only near the real limit, cap = the most generous rate that keeps every other client at full throughput.
/// Two tiers (bench measurement 2026-12-01, ~/heqk-metal-logs/20261201-capacity: ONE Wi-Fi client pushed 24,554
/// frames/s of 64-B UDP and 8,689 frames/s = ~97 Mbit/s of 1,400-B UDP through the CM5 AP+NAT with <2 % loss and the
/// loop gap unchanged — the client's ceiling, not the CM5's):
/// ALERT tier (detection, as validated on IoT-23 by Neuro, unchanged): more than this many frames per second ...
pub const UDP_FLOOD_PPS: u64 = 2_000;
/// ENFORCE tier: about half of one client's measured ceiling (frames or bytes per second, no-reply UDP) ...
pub const UDP_FLOOD_ENFORCE_PPS: u64 = 12_000;
pub const UDP_FLOOD_ENFORCE_BPS: u64 = 6_000_000;
/// ... sustained UDP_FLOOD_SECS caps the source at about a quarter of that ceiling; the rest of the airtime and the
/// forwarding stays with the other clients. Over the cap a frame is dropped (RateLimit, self-reverting).
pub const UDP_FLOOD_CAP_PPS: u64 = 6_000;
pub const UDP_FLOOD_CAP_BPS: u64 = 3_000_000;
/// While a flood goes on, rule 132 alerts again this often, with its duration.
pub const UDP_FLOOD_REALERT_SECS: u64 = 300;
pub const UDP_FLOOD_SECS: u32 = 3;
/// At most 1 reply per this many frames sent counts as "no conversation".
pub const UDP_FLOOD_REPLY_RATIO: u64 = 20;
const UF_N: usize = 64;
#[derive(Clone, Copy)]
struct UdpFlow {
    src: u32,
    sec: u64,
    sent: u64,
    recv: u64,
    streak: u32,
    /// the last second that was a flood second (the streak counts only consecutive ones)
    last_flood: u64,
    /// bytes sent in the current second
    bytes: u64,
    /// consecutive seconds over the ENFORCE tier (no-reply)
    enf_streak: u32,
    /// capped (ENFORCE tier) since `cap_since`; `last_alert` paces the re-alerts while the ALERT-tier flood goes on
    capped: bool,
    cap_since: u64,
    last_alert: u64,
}
const UF_EMPTY: UdpFlow = UdpFlow { src: 0, sec: 0, sent: 0, recv: 0, streak: 0, last_flood: 0, bytes: 0, enf_streak: 0, capped: false, cap_since: 0, last_alert: 0 };

/// What one outbound frame did to the rule-132 meter.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct FloodStep {
    /// the source has just completed its UDP_FLOOD_SECS-th consecutive ALERT-tier flood second (alert)
    pub tripped: bool,
    /// the source has just completed its UDP_FLOOD_SECS-th consecutive ENFORCE-tier second (the cap starts)
    pub capped_now: bool,
    /// the flood is still going and UDP_FLOOD_REALERT_SECS have passed since the last alert
    pub realert: bool,
    /// capped and over the per-second cap: this frame is dropped
    pub over_cap: bool,
    /// seconds since the ALERT-tier flood was first detected
    pub duration: u64,
}
static mut UF: [UdpFlow; UF_N] = [UF_EMPTY; UF_N];

fn uf_slot(src: u32) -> usize {
    slot(src as u64 | 3 << 48, UF_N)
}

/// One outbound UDP frame from LAN source `src` at second `now`. True when the source has just completed its
/// `UDP_FLOOD_SECS`-th consecutive flood second (more than `UDP_FLOOD_PPS` sent, fewer than 1 in
/// `UDP_FLOOD_REPLY_RATIO` answered). Single writer (the classify path).
pub fn udp_flood_sent_at(src: u32, now: u64) -> bool {
    udp_flood_step(src, now, 60).tripped
}

/// One outbound UDP frame of `len` bytes from LAN source `src` to the internet at second `now` (rule 132 meter + cap).
pub fn udp_flood_step(src: u32, now: u64, len: usize) -> FloodStep {
    let e = unsafe { &mut (*core::ptr::addr_of_mut!(UF))[uf_slot(src)] };
    uf_meter(e, src, now, len, true)
}

/// R-M6 (Neuro doc 63 §5, shipped per doc 65): one LAN-to-LAN unicast UDP frame from `src`. Its own table, so it never
/// touches the internet meter; ALERT tier only — `enforce = false`, it can never cap (rule 132's cap stays
/// LAN-to-internet: a LAN-to-LAN cap would sit on the AP's own client-to-client forwarding).
pub fn udp_flood_lan_step(src: u32, now: u64, len: usize) -> FloodStep {
    let e = unsafe { &mut (*core::ptr::addr_of_mut!(UFL))[ufl_slot(src)] };
    uf_meter(e, src, now, len, false)
}

/// R-M6: a LAN-to-LAN UDP frame TO `dst` credits `dst`'s own LAN flow as a reply (a two-way stream never trips).
pub fn udp_flood_lan_reply_at(dst: u32, now: u64) {
    let e = unsafe { &mut (*core::ptr::addr_of_mut!(UFL))[ufl_slot(dst)] };
    if e.src == dst && e.sec == now {
        e.recv += 1;
    }
}

static mut UFL: [UdpFlow; UF_N] = [UF_EMPTY; UF_N];

fn ufl_slot(src: u32) -> usize {
    slot(src as u64 | 5 << 48, UF_N)
}

/// The rule-132 meter on one table entry. `enforce = false` (R-M6, LAN-to-LAN) never engages the cap.
fn uf_meter(e: &mut UdpFlow, src: u32, now: u64, len: usize, enforce: bool) -> FloodStep {
    let mut st = FloodStep::default();
    if src == 0 {
        return st;
    }
    if e.src != src {
        // a colliding source takes the slot only once the metered one has been idle for 2 s: a chatty neighbour
        // must not keep wiping a flood that is being counted (code review 2026-11-30)
        if e.src != 0 && now <= e.sec + 1 {
            return st;
        }
        *e = UdpFlow { src, sec: now, ..UF_EMPTY };
    }
    if now != e.sec {
        // the second that just ended (e.sec): a flood second continues the streak only if the previous flood
        // second was the one right before it (sustained means consecutive; a quiet gap restarts at 1)
        let consecutive = e.last_flood + 1 == e.sec;
        let no_reply = e.recv * UDP_FLOOD_REPLY_RATIO < e.sent;
        if e.sent > UDP_FLOOD_PPS && no_reply {
            e.streak = if e.streak > 0 && consecutive { e.streak + 1 } else { 1 };
            e.last_flood = e.sec;
        } else {
            e.streak = 0;
        }
        let enforce_sec = enforce && no_reply && (e.sent > UDP_FLOOD_ENFORCE_PPS || e.bytes > UDP_FLOOD_ENFORCE_BPS);
        e.enf_streak = if enforce_sec && e.streak > 0 { if e.enf_streak > 0 && consecutive { e.enf_streak + 1 } else { 1 } } else { 0 };
        // the offered rate fell under the ENFORCE tier, or a gap of a second or more: the cap lifts (self-reverting)
        if e.enf_streak == 0 || now != e.sec + 1 {
            e.capped = false;
        }
        if e.streak == UDP_FLOOD_SECS {
            st.tripped = true;
            e.cap_since = now;
            e.last_alert = now;
        }
        if e.enf_streak == UDP_FLOOD_SECS && !e.capped {
            st.capped_now = true;
            e.capped = true;
        }
        e.sec = now;
        e.sent = 0;
        e.recv = 0;
        e.bytes = 0;
    }
    e.sent += 1;
    e.bytes += len as u64;
    if e.streak >= UDP_FLOOD_SECS {
        st.duration = now.saturating_sub(e.cap_since);
        if !st.tripped && now >= e.last_alert + UDP_FLOOD_REALERT_SECS {
            st.realert = true;
            e.last_alert = now;
        }
    }
    if e.capped {
        st.over_cap = e.sent > UDP_FLOOD_CAP_PPS || e.bytes > UDP_FLOOD_CAP_BPS;
    }
    st
}

/// A UDP frame TO LAN address `dst` (a reply): credits that source's current second, if it is being metered.
pub fn udp_flood_reply_at(dst: u32, now: u64) {
    let e = unsafe { &mut (*core::ptr::addr_of_mut!(UF))[uf_slot(dst)] };
    if e.src == dst && e.sec == now {
        e.recv += 1;
    }
}

/// Self-test helper: do two sources share a rule-132 slot?
#[allow(dead_code)]
pub fn uf_collides(a: u32, b: u32) -> bool {
    a != b && uf_slot(a) == uf_slot(b)
}

pub fn udp_flood_reset() {
    unsafe { *core::ptr::addr_of_mut!(UF) = [UF_EMPTY; UF_N] };
    unsafe { *core::ptr::addr_of_mut!(UFL) = [UF_EMPTY; UF_N] };
}

/// Rule 133: one source probing ONE destination port across many addresses (a horizontal sweep; rule 113 counts
/// distinct PORTS, so it never sees this). Distinct destinations are estimated with a 256-bit bitmap per
/// (source, port); a destination that answered SYN-ACK is cleared from the count (ADR 0049 D3: only unanswered
/// probes are evidence of a sweep, so a client connecting to many real servers on 443 does not count).
pub const SWEEP_DISTINCT: u32 = 64;
pub const SWEEP_WINDOW_SECS: u64 = 60;
const SW_N: usize = 64;
#[derive(Clone, Copy)]
struct Sweep {
    key: u64,
    start: u64,
    probed: [u64; 4],
    answered: [u64; 4],
    fired: bool,
}
static mut SW: [Sweep; SW_N] = [Sweep { key: 0, start: 0, probed: [0; 4], answered: [0; 4], fired: false }; SW_N];

fn sweep_key(src: u32, dport: u16) -> u64 {
    src as u64 | (dport as u64) << 32 | 4 << 48
}
fn dst_bit(dst: u32) -> (usize, u64) {
    let h = (dst.wrapping_mul(0x9E37_79B1) >> 24) as usize;
    (h >> 6, 1u64 << (h & 63))
}
fn sweep_count(e: &Sweep) -> u32 {
    (0..4).map(|i| (e.probed[i] & !e.answered[i]).count_ones()).sum()
}

/// A pure SYN from `src` to (`dst`, `dport`) at second `now`. True once per window, when the unanswered distinct
/// destinations reach `SWEEP_DISTINCT`.
pub fn sweep_syn_at(src: u32, dst: u32, dport: u16, now: u64) -> bool {
    if src == 0 || dst == 0 {
        return false;
    }
    let k = sweep_key(src, dport);
    let e = unsafe { &mut (*core::ptr::addr_of_mut!(SW))[slot(k, SW_N)] };
    let expired = now.saturating_sub(e.start) >= SWEEP_WINDOW_SECS;
    if e.key != k && e.key != 0 && !expired {
        // a colliding (source, port) waits for the window to end: it must not wipe a sweep being counted
        return false;
    }
    if e.key != k || expired {
        *e = Sweep { key: k, start: now, probed: [0; 4], answered: [0; 4], fired: false };
    }
    let (w, b) = dst_bit(dst);
    e.probed[w] |= b;
    if !e.fired && sweep_count(e) >= SWEEP_DISTINCT {
        e.fired = true;
        return true;
    }
    false
}

/// A SYN-ACK from `server`:`sport` to `client`: the probe of that destination was answered.
pub fn sweep_answer(server: u32, sport: u16, client: u32) {
    let k = sweep_key(client, sport);
    let e = unsafe { &mut (*core::ptr::addr_of_mut!(SW))[slot(k, SW_N)] };
    if e.key == k {
        let (w, b) = dst_bit(server);
        e.answered[w] |= b;
    }
    // rule 150's table too: without it a client of many real servers would be counted there
    let e = unsafe { &mut (*core::ptr::addr_of_mut!(SLOW))[slot(k, SLOWSW_N)] };
    if e.key == k {
        let (w, b) = dst_bit(server);
        e.answered[w] |= b;
    }
}

pub fn sweep_reset() {
    unsafe { *core::ptr::addr_of_mut!(SW) = [Sweep { key: 0, start: 0, probed: [0; 4], answered: [0; 4], fired: false }; SW_N] };
    unsafe { *core::ptr::addr_of_mut!(SLOW) = [Sweep { key: 0, start: 0, probed: [0; 4], answered: [0; 4], fired: false }; SLOWSW_N] };
    SLOW_SKIPPED.store(0, Ordering::Relaxed);
    SLOW_TAKEN.store(0, Ordering::Relaxed);
}

// ---- Neuro doc 111 (operator go 2026-12-26): rule 150, the slow tier of rule 133. Event only. ----
//
// The same counter as rule 133 with a 600 s window and a limit of 32: a device that contacts many addresses on one
// port without an answer too slowly for rule 133 (Neuro's held-out test: spam and IRC-port fan-out). Same key
// (source, destination port), same 256-bit maps, a SYN-ACK clears the address, one event per window. It has its own
// table, because a slot is held ten times longer. `rules::slow_sweep_observe` applies the direction filter (a LAN
// source, a public destination) and raises the event; nothing here or there drops, limits or feeds scan escalation.
pub const SLOW_DISTINCT: u32 = 32;
pub const SLOW_WINDOW_SECS: u64 = 600;
/// A colliding (source, port) may take a slot that holds fewer unanswered addresses than this and has not raised
/// its event (Neuro doc 111 section 9, measured on its dev data: 256 slots with this takeover kept the weakest bot's
/// alert within 15 minutes in at least 99.5 % of trials; without it 512 slots gave 35 %).
pub const SLOW_TAKEOVER: u32 = 4;
const SLOWSW_N: usize = 256;
static mut SLOW: [Sweep; SLOWSW_N] = [Sweep { key: 0, start: 0, probed: [0; 4], answered: [0; 4], fired: false }; SLOWSW_N];
/// SYNs not counted because another (source, port) held the slot; and slots taken over from a nearly empty holder.
pub static SLOW_SKIPPED: AtomicU64 = AtomicU64::new(0);
pub static SLOW_TAKEN: AtomicU64 = AtomicU64::new(0);

/// The slot a (source, port) pair uses (the self-test builds colliding pairs with it).
pub fn slow_slot(src: u32, dport: u16) -> usize {
    slot(sweep_key(src, dport), SLOWSW_N)
}

/// A pure SYN from `src` to (`dst`, `dport`) at second `now`. True once per window, when the unanswered distinct
/// destinations reach `SLOW_DISTINCT`.
pub fn slow_syn_at(src: u32, dst: u32, dport: u16, now: u64) -> bool {
    if src == 0 || dst == 0 {
        return false;
    }
    let k = sweep_key(src, dport);
    let e = unsafe { &mut (*core::ptr::addr_of_mut!(SLOW))[slot(k, SLOWSW_N)] };
    let expired = now.saturating_sub(e.start) >= SLOW_WINDOW_SECS;
    if e.key != k && e.key != 0 && !expired {
        if e.fired || sweep_count(e) >= SLOW_TAKEOVER {
            SLOW_SKIPPED.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        SLOW_TAKEN.fetch_add(1, Ordering::Relaxed);
    }
    if e.key != k || expired {
        *e = Sweep { key: k, start: now, probed: [0; 4], answered: [0; 4], fired: false };
    }
    let (w, b) = dst_bit(dst);
    e.probed[w] |= b;
    if !e.fired && sweep_count(e) >= SLOW_DISTINCT {
        e.fired = true;
        return true;
    }
    false
}

/// Rule 150 counts public destinations only: not a private, CGNAT, loopback, link-local, "this network",
/// multicast or reserved address.
pub fn slow_public(dst: u32) -> bool {
    let b = dst.to_be_bytes();
    !(crate::net::is_lan_v4(dst) || b[0] == 0 || b[0] == 127 || b[0] >= 224 || (b[0] == 169 && b[1] == 254))
}


// ---- Neuro doc 94 R-M8 (operator go 2026-12-08): rule 135, a packet flood toward one LAN host ----
//
// A LAN host's own sends mark a conversation live: the flow (host, peer, protocol, host port, peer port) and the peer
// (host, peer, protocol). A frame TO a LAN host that matches neither, within `CONV_SECS`, is outside any conversation
// the host spoke in. Benign home traffic (24 h, 13 hosts, measured 2026-12-08) peaked at 209 such frames per second on
// one host; floods (ICMP, fragments, RST-FIN, PSH-ACK, GRE) run at thousands. Observe-only.

const CONV_N: usize = 4096;
/// A conversation stays live this long after the host's last send.
pub const CONV_SECS: u64 = 30;
static CONV_KEY: [AtomicU64; CONV_N] = [const { AtomicU64::new(0) }; CONV_N];
static CONV_AT: [AtomicU64; CONV_N] = [const { AtomicU64::new(0) }; CONV_N];

fn conv_mark(key: u64, now: u64) {
    let i = slot(key, CONV_N);
    CONV_KEY[i].store(key, Ordering::Relaxed);
    CONV_AT[i].store(now, Ordering::Relaxed);
}

fn conv_live(key: u64, now: u64) -> bool {
    let i = slot(key, CONV_N);
    CONV_KEY[i].load(Ordering::Relaxed) == key && now.saturating_sub(CONV_AT[i].load(Ordering::Relaxed)) <= CONV_SECS
}

/// The two keys of a conversation, seen from `host`. Never 0 (tag bits 62 and 63).
fn conv_keys(host: u32, peer: u32, proto: u8, hport: u16, pport: u16) -> (u64, u64) {
    let hp = (host as u64) << 32 | peer as u64;
    let flow = hp.rotate_left(17) ^ ((proto as u64) << 32 | (hport as u64) << 16 | pport as u64) | 1 << 63;
    let pair = hp.rotate_left(29) ^ (proto as u64) << 8 | 1 << 62;
    (flow, pair)
}

/// `host` (a LAN address) sent to `peer`. `initiates` (a TCP SYN without ACK, a UDP send, an ICMP echo request) marks
/// the pair and the flow; any other send that is not a reaction marks the flow only. The caller never passes a
/// reaction (TCP RST, ICMP echo reply or error): a flood's victim answering it must not make the flood a conversation.
pub fn conv_sent_at(host: u32, peer: u32, proto: u8, hport: u16, pport: u16, initiates: bool, now: u64) {
    let (flow, pair) = conv_keys(host, peer, proto, hport, pport);
    conv_mark(flow, now);
    if initiates {
        conv_mark(pair, now);
    }
}

/// A frame from `peer` to `host` (a LAN address): is it inside a conversation `host` spoke in?
pub fn conv_answered_at(host: u32, peer: u32, proto: u8, hport: u16, pport: u16, now: u64) -> bool {
    let (flow, pair) = conv_keys(host, peer, proto, hport, pport);
    conv_live(flow, now) || conv_live(pair, now)
}

const VFLOOD_N: usize = 64;
/// Frames outside any conversation, to one host in one second, before that second counts toward rule 135.
pub const VFLOOD_PPS: u64 = 500;
/// Consecutive seconds over `VFLOOD_PPS` before rule 135 fires.
pub const VFLOOD_SECS: u64 = 3;
static VF_KEY: [AtomicU64; VFLOOD_N] = [const { AtomicU64::new(0) }; VFLOOD_N];
static VF_SEC: [AtomicU64; VFLOOD_N] = [const { AtomicU64::new(0) }; VFLOOD_N];
static VF_CNT: [AtomicU64; VFLOOD_N] = [const { AtomicU64::new(0) }; VFLOOD_N];
static VF_RUN: [AtomicU64; VFLOOD_N] = [const { AtomicU64::new(0) }; VFLOOD_N];

/// One frame outside any conversation to `host` at second `now`. Returns the number of consecutive seconds (this
/// one included) in which `host` has received more than `VFLOOD_PPS` such frames: the caller fires when it reaches
/// `VFLOOD_SECS`. A second is counted once, on the frame that crosses the level.
pub fn vflood_at(host: u32, now: u64) -> u64 {
    let key = host as u64 | 1 << 40;
    let i = slot(key, VFLOOD_N);
    let sec = VF_SEC[i].load(Ordering::Relaxed);
    if VF_KEY[i].load(Ordering::Relaxed) != key {
        VF_KEY[i].store(key, Ordering::Relaxed);
        VF_SEC[i].store(now, Ordering::Relaxed);
        VF_CNT[i].store(1, Ordering::Relaxed);
        VF_RUN[i].store(0, Ordering::Relaxed);
        return 0;
    }
    if now != sec {
        // a new second: the run survives only if the second before it was over the level
        let prev_over = VF_CNT[i].load(Ordering::Relaxed) > VFLOOD_PPS;
        if now != sec + 1 || !prev_over {
            VF_RUN[i].store(0, Ordering::Relaxed);
        }
        VF_SEC[i].store(now, Ordering::Relaxed);
        VF_CNT[i].store(0, Ordering::Relaxed);
    }
    let c = VF_CNT[i].load(Ordering::Relaxed) + 1;
    VF_CNT[i].store(c, Ordering::Relaxed);
    if c == VFLOOD_PPS + 1 {
        let r = VF_RUN[i].load(Ordering::Relaxed) + 1;
        VF_RUN[i].store(r, Ordering::Relaxed);
        return r;
    }
    0
}

#[allow(dead_code)] // self-tests only
pub fn vflood_reset() {
    for k in VF_KEY.iter() {
        k.store(0, Ordering::Relaxed);
    }
    for k in CONV_KEY.iter() {
        k.store(0, Ordering::Relaxed);
    }
}

/// Self-test helper: local address slot `i` (to put a slot back after a test registered an address in it).
#[cfg(feature = "securechannel-selftest")]
pub fn local_ip_at(i: usize) -> u32 {
    LOCAL_IPS.get(i).map_or(0, |a| a.load(Ordering::Relaxed) as u32)
}
