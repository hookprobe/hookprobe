// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P8 — HookProbe rule plane: a registry of signed BPF threat rules, each
//! statically verified (PREVAIL) and JIT-compiled at load, run on every packet's
//! L4 header. **Rule parity**: the SAME RFC 9669 bytecode that runs on the
//! Linux/FreeBSD/QNX HookProbe substrates runs here unchanged — the corpus is
//! pluggable; this is the mechanism. On a target without a ready JIT backend
//! (e.g. CM5 metal, whose runtime frame allocator differs) a rule falls back to
//! the bounds-checked interpreter — same verdict, slower.

use crate::verdict::{self, DecideCtx, FindingClass, PortRole, Verdict};
use crate::{bpf, telemetry};
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Severity → QSecBit points added when the rule fires on live traffic.
pub const SEV_LOW: u32 = 1;
pub const SEV_MED: u32 = 3;
pub const SEV_HIGH: u32 = 5;
/// A11 corroboration: when a source has tripped >= CORR_CRITICAL_AXES independent axes,
/// its alerts are stamped CRITICAL for the SOC/QSECBIT. This is a SEVERITY escalation
/// ONLY — the wire verdict is unchanged (corroboration never drops; security-auditor
/// 2026-09-08). Higher than SEV_HIGH so the SOC can rank corroborated sources first.
pub const SEV_CRIT: u32 = 7;

/// Map a fired rule's `FindingClass` to a corroboration axis (None = not a corroboration
/// axis, e.g. a structural/signature/spoof finding). REPUTATION (blocklist/IOC) and
/// SCAN are the axes carried by signed rules; BEACON/LATERAL/EXFIL/DNS are recorded at
/// their behavioral wrappers.
#[inline]
fn axis_for_class(c: FindingClass) -> Option<u32> {
    match c {
        FindingClass::IdentityReputation => Some(crate::corroboration::AXIS_REPUTATION),
        FindingClass::ScanShape => Some(crate::corroboration::AXIS_SCAN),
        _ => None,
    }
}

pub struct Rule {
    pub id: u16,
    pub name: &'static str,
    pub prog: &'static [u64],
    pub severity: u32,
    /// DET-SEP — what firing this rule MEANS. `run_set` feeds it to `verdict::decide`
    /// so a match is an ALERT graduated to a tri-state verdict, never an inline drop.
    pub class: FindingClass,
}

/// The signed L4 corpus. R1 = the L4 header (net.rs normalizes eth/VLAN/IHL
/// away), so every rule reads dst-port at a fixed offset regardless of framing.
pub static RULES: &[Rule] = &[
    Rule { id: 1, name: "block-port-4444", prog: &bpf::THREAT_RULE, severity: SEV_HIGH, class: FindingClass::Signature },
    Rule { id: 2, name: "block-telnet-23", prog: &bpf::BLOCK_TELNET, severity: SEV_MED, class: FindingClass::Signature },
    Rule { id: 3, name: "block-backdoor-31337", prog: &bpf::BLOCK_BACKDOOR, severity: SEV_HIGH, class: FindingClass::Signature },
];

/// The signed L2 corpus — parity with HookProbe `napse-l2guard` (Ring-0
/// deterministic frame/ARP enforcement). R1 = the raw L2 FRAME start; these run
/// on EVERY frame (before the L4 tier), mirroring `dpi::ArpObs` predicates.
pub static L2_RULES: &[Rule] = &[
    Rule { id: 101, name: "arp-malformed", prog: &bpf::ARP_MALFORMED, severity: SEV_MED, class: FindingClass::MalformedFrame },
    // DET-SEP / matrix row L3: a single-packet eth-src≠sender-mac is the shape a
    // legit gratuitous/proxy/NAT-rebind ARP ALSO presents; observe, never FrameDrop.
    Rule { id: 102, name: "arp-spoof", prog: &bpf::ARP_SPOOF, severity: SEV_HIGH, class: FindingClass::IdentitySpoof },
];

/// The signed TCP corpus — stateless anomalous-flag scan detection (Nmap/
/// Suricata-style). R1 = the TCP header; classify runs these ONLY on TCP.
pub static TCP_RULES: &[Rule] = &[
    Rule { id: 201, name: "tcp-null-scan", prog: &bpf::TCP_NULL_SCAN, severity: SEV_HIGH, class: FindingClass::ScanShape },
    Rule { id: 202, name: "tcp-fin-scan", prog: &bpf::TCP_FIN_SCAN, severity: SEV_MED, class: FindingClass::ScanShape },
    Rule { id: 203, name: "tcp-xmas-scan", prog: &bpf::TCP_XMAS_SCAN, severity: SEV_HIGH, class: FindingClass::ScanShape },
    Rule { id: 204, name: "tcp-syn-fin", prog: &bpf::TCP_SYNFIN, severity: SEV_HIGH, class: FindingClass::ScanShape },
];

/// The signed FLOW corpus — STATEFUL rules on the full L2 frame (R1 = frame),
/// keyed per-source via the rate-limiter CALL helper. Runs on every frame; each
/// rule self-parses (IPv4/TCP/…) and PASSes non-matching traffic.
pub static FLOW_RULES: &[Rule] = &[
    // Fires only when the per-source SYN RATE wall is crossed this window → a bounded,
    // self-reverting drop keyed on rate reality (ADR 0023 D2/D3), never identity.
    Rule { id: 301, name: "syn-flood-per-src", prog: &bpf::TCP_SYN_FLOOD_SRC, severity: SEV_HIGH, class: FindingClass::FloodRate },
    // DET-SEP / matrix row L11: a single threat-feed IOC hit must never drop a
    // customer; observe (corroboration → higher verdict is the M2 follow-on).
    Rule { id: 302, name: "ip-blocklist", prog: &bpf::IP_BLOCKLIST, severity: SEV_HIGH, class: FindingClass::IdentityReputation },
];

const MAX_RULES: usize = 16;
const G_NONE: u8 = 0;
const G_DPORT: u8 = 1;
const G_BYTE: u8 = 2;
#[derive(Clone, Copy)]
pub(crate) struct RState {
    pub(crate) verified: bool,
    pub(crate) min_len: u64,
    pub(crate) jit: usize, // compiled fn VA, or 0 => interpreter only
    /// ADR 0067 D5 steps 1-2: the guard read from the program when it was installed. Outside its
    /// guard the program is PASS with no effect, so the runner skips it.
    /// `G_DPORT`: dst port (u16 BE at 2..4) in `g_lo..=g_hi` (`bpf::dport_guard`).
    /// `G_BYTE`: `(pkt[g_lo] & (g_hi >> 8)) == (g_hi & 0xff)` (`bpf::byte_guard`).
    pub(crate) gkind: u8,
    pub(crate) g_lo: u16,
    pub(crate) g_hi: u16,
}
impl RState {
    pub(crate) const EMPTY: RState = RState { verified: false, min_len: 0, jit: 0, gkind: G_NONE, g_lo: 0, g_hi: 0 };
    /// A verified rule: its guard is read from the program itself.
    pub(crate) fn armed(prog: &[u64], min_len: u64, jit: usize) -> RState {
        let (gkind, g_lo, g_hi) = if let Some((lo, hi)) = bpf::dport_guard(prog) {
            (G_DPORT, lo, hi)
        } else if let Some((off, mask, val)) = bpf::byte_guard(prog) {
            (G_BYTE, off, (mask as u16) << 8 | val as u16)
        } else {
            (G_NONE, 0, 0)
        };
        RState { verified: true, min_len, jit, gkind, g_lo, g_hi }
    }
}
static mut RSTATE: [RState; MAX_RULES] =
    [RState::EMPTY; MAX_RULES];
static mut RSTATE_L2: [RState; MAX_RULES] =
    [RState::EMPTY; MAX_RULES];
static mut RSTATE_TCP: [RState; MAX_RULES] =
    [RState::EMPTY; MAX_RULES];
static mut RSTATE_FLOW: [RState; MAX_RULES] =
    [RState::EMPTY; MAX_RULES];
/// ADR 0067 D1 work counter: rule programs executed (JIT or interpreter) since boot.
pub(crate) static PROG_RUNS: AtomicUsize = AtomicUsize::new(0);
/// Guards on (the shipped behaviour). The self-test turns them off to get the reference result.
pub(crate) static GUARDS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);
static NRULES: AtomicUsize = AtomicUsize::new(0);
static NRULES_L2: AtomicUsize = AtomicUsize::new(0);
static NRULES_TCP: AtomicUsize = AtomicUsize::new(0);
static NRULES_FLOW: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn rstate(state: *mut RState, i: usize) -> RState {
    unsafe { state.add(i).read() }
}

/// Verify + JIT-compile a rule set into `state`. A rule that fails verification
/// is DISABLED (never run) — the plane admits only statically-proven-safe rules.
/// Returns (verified, jitted).
///
/// DET-2 — INTEGRITY MODEL. The corpus passed here is `&'static` bytecode baked into
/// the kernel image, and the image is **hybrid-signed (ed25519 + SLH-DSA) and measured
/// into PCR1** by HBoot. So a rule cannot be tampered without breaking the image
/// signature: "signed rule" is backed by IMAGE-LEVEL signing + measured boot for the
/// static corpus, NOT by a per-rule signature. `verify_prevail` here proves memory
/// SAFETY (an independent property); it is not an authenticity check.
///
/// HARD PREREQUISITE for any future DYNAMIC rule source (loaded from storage / HYDRA,
/// i.e. NOT this static corpus): a per-rule authenticity gate MUST be added at the top
/// of this function — verify an ed25519 / FIPS-205 signature over the rule bytecode
/// (reuse `attest_svc`) and refuse any rule whose signature does not verify — BEFORE
/// `verify_prevail`. Until that gate exists, there must be no code path that feeds a
/// non-static rule into `compile_set`.
/// DET-2 — the PINNED dynamic-rule signing ROOT (the fixture's pubkey today; a real
/// deployment bakes the HYDRA/operator rule-root here). A presented key is NEVER trusted —
/// the gate verifies against THIS pinned key, the confused-deputy a trust root avoids.
const RULE_ROOT_PK: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixture_rule.pk"));
/// DET-2 — the signed dynamic-rule fixture (valid BPF bytecode + its signature), for the
/// [P8-det2] gate proof (a real dynamic source would supply these from storage/HYDRA).
pub const DYN_RULE_BIN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixture_rule.bin"));
pub const DYN_RULE_SIG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fixture_rule.sig"));

/// DET-2 — the per-rule AUTHENTICITY GATE (the HARD PREREQUISITE for any dynamic rule
/// source named in compile_set's integrity note). Verify an Ed25519 signature over the rule
/// BYTECODE against the PINNED rule-signing root. Returns `true` iff authentic; a tampered or
/// unsigned rule is refused fail-closed and must NEVER reach verify_prevail or the datapath.
/// This is authenticity (provenance); `verify_prevail` remains the separate memory-safety leg.
pub fn rule_sig_ok(prog: &[u8], sig: &[u8]) -> bool {
    use ed25519_compact::{PublicKey, Signature};
    (|| {
        let pk = PublicKey::from_slice(RULE_ROOT_PK).ok()?;
        let s = Signature::from_slice(sig).ok()?;
        pk.verify(prog, &s).ok()
    })()
    .is_some()
}

/// PS-30: where a JIT'd rule's loads go when a mispredicted min_len check runs it on a too-short packet. Zeroed
/// .bss (no image bytes), never written.
static mut SPEC_SINK: [u8; crate::packet::FRAME_SZ] = [0; crate::packet::FRAME_SZ];

fn spec_sink() -> u64 {
    core::ptr::addr_of!(SPEC_SINK) as u64
}

/// May a rule with this proven `min_len` be JIT-compiled? Only if the speculation sink covers every load it makes.
/// No frame exceeds `FRAME_SZ`, so a longer rule could never match anyway. It stays on the interpreter, whose
/// loads are masked one by one.
pub(crate) fn jit_ok(min_len: u64) -> bool {
    min_len <= crate::packet::FRAME_SZ as u64
}

/// Rule 101's "not a complete 42-byte ARP" leg (`ArpObs::is_malformed`). Its program proves min_len 42 through the
/// LDX at offset 38, and since XC-11 a frame under a rule's min_len skips the rule. That made a truncated ARP
/// unreachable: only a Wi-Fi station can send one, since wired frames are padded to 60. Found by the Gate-R[ap] LAN
/// row F5, 2026-12-03. An ARP frame under rule 101's min_len IS the finding; every other short frame still skips
/// (XC-11 unchanged).
fn arp_truncated(id: u16, pkt: &[u8]) -> bool {
    id == 101 && pkt.len() >= 14 && pkt[12] == 0x08 && pkt[13] == 0x06
}

fn compile_set(rules: &[Rule], state: *mut RState) -> (usize, usize) {
    let mut verified = 0usize;
    let mut jitted = 0usize;
    let n = rules.len().min(MAX_RULES);
    for (i, rule) in rules.iter().enumerate().take(n) {
        let st = match bpf::verify_prevail(rule.prog) {
            Ok(min_len) => {
                verified += 1;
                let jit = if jit_ok(min_len) { arch_aarch64::bpf_jit::compile_with_helper(rule.prog, crate::ratelimit::call_helper_c as *const () as usize, crate::ratelimit::JIT_HELPERS).unwrap_or(0) } else { 0 };
                if jit != 0 {
                    jitted += 1;
                }
                RState::armed(rule.prog, min_len, jit)
            }
            Err(_) => RState::EMPTY,
        };
        unsafe { state.add(i).write(st) };
    }
    (verified, jitted)
}

/// Rules VERIFIED and active across all tiers (0 until `init` runs). Until `init`, every rule is
/// `verified=false` and skipped, so `packet::verdict` PASSES EVERYTHING — an entry path that
/// forgets `init` runs an IPS that detects nothing. Surface this count (heartbeat, `/api/health`)
/// so an unarmed rule plane is never silent.
pub fn active_rules() -> usize {
    VERIFIED_TOTAL.load(Ordering::Relaxed)
}
static VERIFIED_TOTAL: AtomicUsize = AtomicUsize::new(0);

/// Verify + JIT-compile the L4 AND L2 corpora once, at boot. Returns the combined
/// (verified_count, jitted_count) across both tiers.
pub fn init() -> (usize, usize) {
    let (v4, j4) = compile_set(RULES, addr_of_mut!(RSTATE).cast::<RState>());
    NRULES.store(RULES.len().min(MAX_RULES), Ordering::Relaxed);
    let (v2, j2) = compile_set(L2_RULES, addr_of_mut!(RSTATE_L2).cast::<RState>());
    NRULES_L2.store(L2_RULES.len().min(MAX_RULES), Ordering::Relaxed);
    let (vt, jt) = compile_set(TCP_RULES, addr_of_mut!(RSTATE_TCP).cast::<RState>());
    NRULES_TCP.store(TCP_RULES.len().min(MAX_RULES), Ordering::Relaxed);
    let (vf, jf) = compile_set(FLOW_RULES, addr_of_mut!(RSTATE_FLOW).cast::<RState>());
    NRULES_FLOW.store(FLOW_RULES.len().min(MAX_RULES), Ordering::Relaxed);
    VERIFIED_TOTAL.store(v4 + v2 + vt + vf, Ordering::Relaxed);
    (v4 + v2 + vt + vf, j4 + j2 + jt + jf)
}

/// DET-SEP — run a rule set against a byte view `pkt` (R1 = pkt start) and return
/// the TRI-STATE verdict. A matching rule is an ALERT: its `FindingClass` is fed to
/// `decide_fn` (`verdict::decide` or `decide_l2`), whose default is `Observe`
/// (PASS). `None` = no rule fired (clean). Uses the JIT when `pkt` is long enough
/// for the rule's proven `min_len`, else the bounds-checked interpreter.
///
/// A DROP-verdict is authoritative and short-circuits; an OBSERVE-verdict is
/// recorded but scanning CONTINUES (a later rule may be a genuine structural drop —
/// e.g. a blocklisted source whose frame is ALSO malformed must still FrameDrop).
/// Only a drop-verdict scores a QSecBit hit; every fire (observe or drop) is
/// exported to the SOAR ring with its REAL wire verdict, so an observed threat is
/// still reported to the SIEM without touching the wire.
/// The shared evaluation step, for the signed dynamic rule pack (parity G6) — same min_len gate,
/// JIT/interpreter choice, decide() graduation and alerting as the built-in corpus.
pub(crate) fn run_set_verdict_pub(rules: &[Rule], state: *mut RState, n: usize, pkt: &[u8], src: u32, decide_fn: fn(FindingClass, DecideCtx) -> Verdict) -> Option<Verdict> {
    run_set_verdict(rules, state, n, pkt, src, decide_fn)
}

fn run_set_verdict(
    rules: &[Rule],
    state: *mut RState,
    n: usize,
    pkt: &[u8],
    src: u32,
    decide_fn: fn(FindingClass, DecideCtx) -> Verdict,
) -> Option<Verdict> {
    // The decide() context (management floor + scan confirmation: two table lookups with clock reads)
    // is needed only when a rule MATCHES. It was built on every call of every tier, for every packet;
    // it is built at the first match now (once per call, as before, when anything matches).
    let mut ctx_cache: Option<DecideCtx> = None;
    let mut observed: Option<Verdict> = None;
    for i in 0..n {
        let st = rstate(state, i);
        if !st.verified {
            continue;
        }
        // XC-11/DET-1 — CLOSE THE KERNEL-READ ORACLE on the interpreter path. `min_len` is
        // the verifier-proven lower bound for EVERY in-bounds access this rule makes —
        // including helper POINTER args (payload_match derefs R1 for pattern_len bytes with
        // no internal bounds check; the verifier folds that length into min_len). The JIT
        // path was already gated on `pkt.len() >= min_len`, but the interpreter FALLBACK ran
        // UNCONDITIONALLY — so a rule that omits a touch-load could drive payload_match's read
        // OOB on a short packet (an arbitrary-kernel-read oracle, CVE-2021-4204 class). Latent
        // while the rule corpus is static+trusted; live the moment untrusted/dynamic rules
        // load. Enforce min_len on BOTH backends: a packet shorter than the rule's proven
        // minimum cannot satisfy it, so SKIP it — fail-closed, never a spurious match, and it
        // makes the verifier's `min_len` a runtime reality independent of a rule's structure.
        let short = (pkt.len() as u64) < st.min_len;
        if short && !arp_truncated(rules[i].id, pkt) {
            continue;
        }
        // ADR 0067 D5 step 1: a guarded rule is PASS, with no effect, for every other dst port —
        // skipping it is the same as running it ([P-ruleguard] checks that over all 65,536 ports, and
        // over all 256 values of a guarded byte).
        if st.gkind != G_NONE && GUARDS.load(Ordering::Relaxed) {
            if st.gkind == G_DPORT {
                if pkt.len() >= 4 {
                    let dp = u16::from_be_bytes([pkt[2], pkt[3]]);
                    if dp < st.g_lo || dp > st.g_hi {
                        continue;
                    }
                }
            } else if let Some(&b) = pkt.get(st.g_lo as usize) {
                if b & (st.g_hi >> 8) as u8 != st.g_hi as u8 {
                    continue;
                }
            }
        }
        // A plain load + store, not `fetch_add`: this target has no LSE atomics, so `fetch_add` is an
        // exclusive load/store loop on the per-packet path (the first metal run after the guards
        // showed the unguarded tiers slower: l2 20 -> 30 ns, flow 53 -> 68 ns). The data plane runs
        // on one core (os/kernel/ARCHITECTURE.md) and this is a diagnostic count, so a lost update
        // under a future SMP data plane would cost a count, never a verdict.
        PROG_RUNS.store(PROG_RUNS.load(Ordering::Relaxed).wrapping_add(1), Ordering::Relaxed);
        let v = if short {
            bpf::DROP // rule 101 on a truncated ARP frame (`arp_truncated`): the shortness is the finding
        } else if st.jit != 0 {
            let f: extern "C" fn(*const u8) -> u64 =
                unsafe { core::mem::transmute::<usize, extern "C" fn(*const u8) -> u64>(st.jit) };
            // PS-30: the JIT has no per-load checks (the verifier discharged them for len >= min_len), so the
            // min_len branch above is the only bound. CSEL + CSDB give the code the zero sink on a refused length.
            // A JIT'd rule's min_len never exceeds the sink (`jit_ok`), so even speculative loads stay inside it.
            f(arch_aarch64::spec::sel_ge(pkt.as_ptr() as u64, pkt.len() as u64, st.min_len, spec_sink()) as *const u8)
        } else {
            bpf::run(rules[i].prog, pkt.as_ptr(), pkt.len())
        };
        if v == bpf::DROP {
            // The rule MATCHED — an alert, not a wire action. decide() graduates it.
            let ctx = *ctx_cache.get_or_insert_with(|| DecideCtx::for_src(src));
            let verdict = port_block_scope(rules[i].id, crate::packet::ingress_is_lan(), decide_fn(rules[i].class, ctx));
            // A11 corroboration (SEVERITY only, never the wire): record this axis for the
            // source and, if it is now corroborated across >= K axes, stamp the alert
            // CRITICAL. `verdict` is UNCHANGED — decide_fn already mapped a reputation/scan
            // finding to its own (observe/graduated) verdict; corroboration does not touch it.
            let sev = match axis_for_class(rules[i].class) {
                Some(ax) => {
                    crate::corroboration::corr_observe(src as u64, ax);
                    if crate::corroboration::is_corroborated(src as u64) {
                        SEV_CRIT
                    } else {
                        rules[i].severity
                    }
                }
                None => rules[i].severity,
            };
            fire(flagless_name(rules[i].id, src), sev, verdict, src);
            if verdict.is_drop() {
                return Some(verdict);
            }
            // Observed (observe-by-default): keep scanning for a genuine drop.
            if observed.is_none() {
                observed = Some(verdict);
            }
        } else if v != bpf::PASS {
            // DET-9: v == INVALID (VM fault: OOB / step-limit / unknown op on a
            // malformed frame). Fail CLOSED as a STRUCTURAL FrameDrop, but do NOT
            // attribute it to a signed rule firing (that inflated QSecBit and
            // mislabelled a parse fault as a detection). Emit a distinct Fault event.
            telemetry::emit(telemetry::Event::Fault);
            return Some(Verdict::FrameDrop);
        }
    }
    observed
}

/// The classic port blocks (rules 1/2/3: 4444, Telnet 23, 31337). Operator decision 2026-11-30 (Neuro doc 62 R-M5):
/// they keep dropping traffic FROM THE INTERNET (worm / backdoor ingress: 10.6 M Telnet-worm frames dropped in IoT-23),
/// but a LAN device's OWN use of those ports (an old NAS admin page over Telnet, say) is observed, never dropped —
/// ADR 0023: legitimate traffic passes. The alert fires either way. "LAN" is the ingress port
/// (`packet::verdict_lan`), never the source address: an RFC 1918 / CGNAT neighbour on the WAN side (double NAT)
/// or a spoofed private source on the WAN is still dropped, and it works the same for IPv6.
pub const PORT_BLOCK_RULES: [u16; 3] = [1, 2, 3];

fn port_block_scope(id: u16, from_lan: bool, v: Verdict) -> Verdict {
    if v == Verdict::FrameDrop && PORT_BLOCK_RULES.contains(&id) && from_lan {
        Verdict::Observe
    } else {
        v
    }
}

// ---- Tri-state verdict entry points (for the enforcement-separation matrix) ----

/// L4-header tier verdict. `src` = host-order IPv4 source (DET-11 attribution + the
/// `Allowlisted` floor). `None` = clean.
pub fn verdict_l4(l4: &[u8], src: u32) -> Option<Verdict> {
    run_set_verdict(RULES, addr_of_mut!(RSTATE).cast::<RState>(), NRULES.load(Ordering::Relaxed), l4, src, verdict::decide)
        .or_else(|| crate::rulepack::verdict(0, l4, src, verdict::decide))
}

/// L2 frame-tier verdict (`napse-l2guard` parity: malformed-ARP / ARP-spoof).
pub fn verdict_l2(frame: &[u8], src: u32) -> Option<Verdict> {
    run_set_verdict(L2_RULES, addr_of_mut!(RSTATE_L2).cast::<RState>(), NRULES_L2.load(Ordering::Relaxed), frame, src, verdict::decide_l2)
        .or_else(|| crate::rulepack::verdict(1, frame, src, verdict::decide_l2))
}

/// TCP-flag scan-tier verdict (NULL/FIN/Xmas/SYN-FIN). classify runs this ONLY on TCP.
pub fn verdict_tcp(tcp: &[u8], src: u32) -> Option<Verdict> {
    run_set_verdict(TCP_RULES, addr_of_mut!(RSTATE_TCP).cast::<RState>(), NRULES_TCP.load(Ordering::Relaxed), tcp, src, verdict::decide)
        .or_else(|| crate::rulepack::verdict(2, tcp, src, verdict::decide))
}

/// Stateful flow-tier verdict (per-source SYN-flood rate-limit, blocklist).
pub fn verdict_flow(frame: &[u8], src: u32) -> Option<Verdict> {
    run_set_verdict(FLOW_RULES, addr_of_mut!(RSTATE_FLOW).cast::<RState>(), NRULES_FLOW.load(Ordering::Relaxed), frame, src, verdict::decide)
        .or_else(|| crate::rulepack::verdict(3, frame, src, verdict::decide))
}

// ---- On-wire (u16) wrappers — the datapath (`packet::classify`, `netq`) consumes
// these; each derives its wire int from the tri-state verdict above. `None`/observe
// → PASS; only a drop-verdict → DROP. ----

/// Run the L4-header rule set against `l4` (R1 = L4 header). Wire verdict.
pub fn run_l4(l4: &[u8], src: u32) -> u16 {
    verdict_l4(l4, src).map_or(crate::packet::PASS, Verdict::to_wire)
}

/// Run the L2 rule set against the raw `frame` (R1 = L2 start). Wire verdict.
pub fn run_l2(frame: &[u8], src: u32) -> u16 {
    verdict_l2(frame, src).map_or(crate::packet::PASS, Verdict::to_wire)
}

/// Run the TCP-flag scan tier against the TCP header `tcp` (R1 = TCP header). Wire verdict.
pub fn run_tcp(tcp: &[u8], src: u32) -> u16 {
    verdict_tcp(tcp, src).map_or(crate::packet::PASS, Verdict::to_wire)
}

/// Run the STATEFUL flow tier against the raw `frame` (R1 = L2 start). Wire verdict.
pub fn run_flow(frame: &[u8], src: u32) -> u16 {
    verdict_flow(frame, src).map_or(crate::packet::PASS, Verdict::to_wire)
}

/// R-M2: the last fired DROP as `rule_id << 8 | class_code` (0 = none since the bench zeroed it). `detbench` only.
#[cfg(feature = "detbench")]
pub static LAST_DROP: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// DET-SEP — a detector FIRED: export the SOAR event with the REAL wire verdict
/// (PASS for an observed finding) and score a QSecBit hit ONLY on an enforced
/// (wire-DROP) verdict. Shared by the bytecode tiers and the M2.1 stateful L2 tier.
/// Audit D1 (2026-12-09): the identity of the IPv6 frame being classified (0 = none). `classify` derives `src` from
/// the IPv4 header only, so every IPv6 hit used to carry source 0.0.0.0 - and, the alert dedup being keyed on
/// (rule, source), every IPv6 source on the network collapsed into one event per window. The AP's IPv6 paths, which
/// know the device (`srckey::v6_attrib`) or the internet peer (`srckey::v6_peer`), set it around their verdict call.
/// A station's ARP / VLAN frame has no IPv4 source either: `apcore::lan_l2_ids` sets its lease the same way (phase 2
/// metal, 2026-12-09: rule 102 was raised as 0.0.0.0, rule 127 named only the claimed address).
/// Attribution only: the meters keep their IPv4 keys.
static V6_ATTR: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Audit D2: the caller already fingerprinted this frame's TLS ClientHello under the device (`ja4::observe6`).
static V6_JA4_DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Run `f` (a verdict call for an IPv6 frame) with its events attributed to `attr`; `ja4_done` = the caller already
/// ran `ja4::observe6` on it (D2: it was fingerprinted twice, once as 0.0.0.0).
pub fn with_v6_attr<R>(attr: u32, ja4_done: bool, f: impl FnOnce() -> R) -> R {
    use core::sync::atomic::Ordering::Relaxed;
    V6_ATTR.store(attr, Relaxed);
    V6_JA4_DONE.store(ja4_done, Relaxed);
    let r = f();
    V6_ATTR.store(0, Relaxed);
    V6_JA4_DONE.store(false, Relaxed);
    r
}

/// Audit E7b: the device an IPv6 frame under judgement belongs to (0 outside `with_v6_attr`).
#[cfg_attr(not(feature = "apmode"), allow(dead_code))]
pub fn v6_attr() -> u32 {
    V6_ATTR.load(core::sync::atomic::Ordering::Relaxed)
}

/// D2: true inside `with_v6_attr(_, true, _)`.
pub fn v6_ja4_done() -> bool {
    V6_JA4_DONE.load(core::sync::atomic::Ordering::Relaxed)
}

fn fire(rule_id: u16, severity: u32, v: Verdict, src: u32) {
    // the boot IDS cost bench's synthetic frames: no event, no de-duplication entry, no score (`events::mute`)
    if crate::events::muted_hit() {
        return;
    }
    // D1: an IPv6 frame's hit is attributed to its device / peer, not to 0.0.0.0
    let src = if src == 0 { V6_ATTR.load(core::sync::atomic::Ordering::Relaxed) } else { src };
    // Alert de-duplication (detection benchmark 2026-11-09: one port scan raised 974 events, one flow to a
    // blocklisted address 9,001 — each evicting the 256-row detection ring). The WIRE verdict is untouched
    // (a drop still drops every packet); only a repeat EVENT for the same (rule, source) within
    // `ALERT_DEDUP_SECS` is suppressed and counted. Behavioral rules keep their own longer cooldown.
    let wire = v.to_wire();
    // R-M2 (Neuro doc 60): the detection bench attributes each DROPPED frame to the rule + verdict class that
    // dropped it. Recorded BEFORE the alert dedup below (events are one per rule and source per 60 s; drops are per
    // frame). Bench feature only: no production image carries this.
    #[cfg(feature = "detbench")]
    if wire == crate::packet::DROP {
        LAST_DROP.store((rule_id as u32) << 8 | v.class_code() as u32, core::sync::atomic::Ordering::Relaxed);
    }
    // an ESCALATION (a stronger wire verdict, or a higher severity) is never folded into an earlier, weaker event
    if !alert_ok_rank(rule_id, src, crate::behavioral::now_secs(), (wire as u8) << 4 | (severity.min(15) as u8)) {
        return;
    }
    // D10 step 2 (2026-12-09): a source on the WAN side can be spoofed, so how many sources there are is the
    // attacker's choice (a SYN flood from 607 blocklisted addresses raised 607 rule-302 events and flushed the
    // detection ring). Such events are budgeted per rule; the rest are counted. The wire verdict above is untouched.
    // The side decides, not the address: a private source on the WAN is as spoofable as any other (review
    // 2026-12-09), and a LAN device's events (LAN side) are never budgeted.
    if crate::packet::ingress_side() == Some(false) && src != 0 && !wan_event_ok(rule_id, crate::behavioral::now_secs()) {
        return;
    }
    crate::events::push_hit(rule_id, severity as u8, wire as u8, v.class_code(), src);
    // Parity G5: every detection scores by SEVERITY, whatever its wire verdict — an observed beacon,
    // lateral sweep or ARP spoof is a threat even though ADR 0023 forbids dropping it. (Behavioral
    // repeats are already throttled by the refire cooldown, so one noisy source cannot pin the score.)
    telemetry::emit_rule_hit(severity);
}

/// Audit E2 (operator 2026-12-11, event-only): a Router Advertisement from a LAN client reached the router's own
/// IPv6 side, which drops it before the IDS (`ip6lan::on_lan`), so rule 121 never recorded it. This records that
/// drop: one rule-121 event per sending MAC per alert window (`fire`'s de-duplication), attributed like the
/// other RA events (A9-5: the low 32 bits of `mac_hash`). It decides nothing: the caller drops the frame as before.
pub fn lan_ra_dropped(frame: &[u8]) {
    if frame.len() >= 12 {
        // the frame never reached the IDS: without this the event would carry the destination of the frame judged last
        crate::events::set_ctx(0, 0);
        crate::packet::with_ingress(crate::packet::ING_LAN, || fire(RULE_ROGUE_RA, SEV_HIGH, Verdict::FrameDrop, crate::ratelimit::mac_hash(&frame[6..12]) as u32));
    }
}

/// Audit E1 (Neuro doc 103, operator go 2026-12-14, event-only): an event about a LAN station from `dhcpwatch`.
/// `src` = the low 32 bits of the station's `mac_hash` (rules 137 to 142, as the RA rules); `dport` = 67 or 547.
/// It decides nothing.
#[cfg_attr(not(feature = "apmode"), allow(dead_code))]
pub fn lan_station_event(rule_id: u16, sev: u32, v: Verdict, src: u32, dport: u16) {
    crate::events::set_ctx(0, dport);
    crate::packet::with_ingress(crate::packet::ING_LAN, || fire(rule_id, sev, v, src));
}

/// Audit E4 (operator 2026-12-11, event-only): the NAT refused `frame` as an overlapping fragment
/// (`nat::frag_overlaps` moved). Attributed to the IPv4 source, with the frame's own destination (a later fragment
/// has no port). `from_wan` names the side it came in on: `fire` budgets WAN-side events per rule only inside that
/// scope, and the NAT runs after the IDS call, outside it (review 2026-12-11: the budget did not apply).
/// It decides nothing: the frame was already refused.
pub fn frag_overlap_dropped(frame: &[u8], from_wan: bool) {
    if frame.len() >= 34 {
        crate::events::set_ctx(u32::from_be_bytes([frame[30], frame[31], frame[32], frame[33]]), 0);
        let side = if from_wan { crate::packet::ING_WAN } else { crate::packet::ING_LAN };
        crate::packet::with_ingress(side, || fire(RULE_FRAG_OVERLAP, SEV_LOW, Verdict::FrameDrop, u32::from_be_bytes([frame[26], frame[27], frame[28], frame[29]])));
    }
}

/// `[P-ev-mute]`: one rule-112 hit through `fire` while the caller has muted events.
#[cfg_attr(not(feature = "securechannel-selftest"), allow(dead_code))] // the QEMU self-test block only
pub fn fire_muted_probe() {
    fire(112, SEV_HIGH, Verdict::Observe, 0x6440_004d);
}

/// Events per rule per `WAN_EVENT_WINDOW_SECS` from sources on the WAN side (`fire`).
pub const WAN_EVENT_BUDGET: u32 = 10;
pub const WAN_EVENT_WINDOW_SECS: u64 = 60;
const WAN_EV_N: usize = 64;
static WAN_EV_AT: [core::sync::atomic::AtomicU64; WAN_EV_N] = [const { core::sync::atomic::AtomicU64::new(0) }; WAN_EV_N];
static WAN_EV_N_: [core::sync::atomic::AtomicU32; WAN_EV_N] = [const { core::sync::atomic::AtomicU32::new(0) }; WAN_EV_N];
static WAN_EV_RULE: [core::sync::atomic::AtomicU32; WAN_EV_N] = [const { core::sync::atomic::AtomicU32::new(0) }; WAN_EV_N];
/// Events from outside WAN sources held back by the per-rule budget (the wire verdict was applied to each frame).
pub static WAN_EVENT_SUPPRESSED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// True if one more WAN-side event for `rule_id` fits this window (and counts it). Each rule has its own slot: a
/// rule probes from `rule_id % 64` to its own slot or the first free or expired one, so two rules never restart each
/// other's window (review 2026-12-09: alternating rules 2 and 130 escaped the budget). With all 64 slots live, a
/// rule that has none is over budget.
fn wan_event_ok(rule_id: u16, now: u64) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    let r = rule_id as u32 + 1;
    let live = |k: usize| WAN_EV_RULE[k].load(Relaxed) != 0 && now.saturating_sub(WAN_EV_AT[k].load(Relaxed)) < WAN_EVENT_WINDOW_SECS;
    let mut free = None;
    for n in 0..WAN_EV_N {
        let k = (rule_id as usize + n) % WAN_EV_N;
        if WAN_EV_RULE[k].load(Relaxed) == r {
            if !live(k) {
                WAN_EV_AT[k].store(now, Relaxed);
                WAN_EV_N_[k].store(1, Relaxed);
                return true;
            }
            if WAN_EV_N_[k].fetch_add(1, Relaxed) < WAN_EVENT_BUDGET {
                return true;
            }
            WAN_EVENT_SUPPRESSED.fetch_add(1, Relaxed);
            return false;
        }
        if free.is_none() && !live(k) {
            free = Some(k);
        }
    }
    match free {
        Some(k) => {
            WAN_EV_RULE[k].store(r, Relaxed);
            WAN_EV_AT[k].store(now, Relaxed);
            WAN_EV_N_[k].store(1, Relaxed);
            true
        }
        None => {
            WAN_EVENT_SUPPRESSED.fetch_add(1, Relaxed);
            false
        }
    }
}

/// Clear the WAN event budget (the detection benchmark, between passes).
#[cfg_attr(not(feature = "detbench"), allow(dead_code))]
pub fn wan_event_reset() {
    for r in WAN_EV_RULE.iter() {
        r.store(0, core::sync::atomic::Ordering::Relaxed);
    }
}

// ---- M2.1: the structural + stateful L2 tier (F6/F7/F8 + mac-flood + broadcast-storm)
// ----

/// ARP cache poisoning: an ARP reply / announcement claiming an IPv4 address that was bound to a DIFFERENT
/// MAC within `ARP_BIND_SECS`, UNSOLICITED (a reply answering a who-has from the last 2 s is proxy ARP — a
/// router / range extender — not poisoning; real-traffic benchmark 2026-11-09). Observe-only.
pub const RULE_ARP_POISON: u16 = 127;
const ARP_BIND_SECS: u64 = 600;
const ARP_N: usize = 128;
const ARP_REQ_N: usize = 64;
static ARP_REQ_IP: [core::sync::atomic::AtomicU64; ARP_REQ_N] = [const { core::sync::atomic::AtomicU64::new(0) }; ARP_REQ_N];
static ARP_REQ_AT: [core::sync::atomic::AtomicU64; ARP_REQ_N] = [const { core::sync::atomic::AtomicU64::new(0) }; ARP_REQ_N];
/// Audit A4 (2026-12-09): who asked (src-MAC hash of the who-has). A reply is solicited only when it goes back to the
/// asker and comes from someone else: before, an attacker could send his own who-has and then "answer" it.
static ARP_REQ_BY: [core::sync::atomic::AtomicU64; ARP_REQ_N] = [const { core::sync::atomic::AtomicU64::new(0) }; ARP_REQ_N];
fn now_ms() -> u64 {
    crate::clock::ticks().saturating_mul(1000) / crate::clock::freq().max(1)
}
static ARP_IP: [core::sync::atomic::AtomicU64; ARP_N] = [const { core::sync::atomic::AtomicU64::new(0) }; ARP_N];
static ARP_MAC: [core::sync::atomic::AtomicU64; ARP_N] = [const { core::sync::atomic::AtomicU64::new(0) }; ARP_N];
static ARP_AT: [core::sync::atomic::AtomicU64; ARP_N] = [const { core::sync::atomic::AtomicU64::new(0) }; ARP_N];

/// Learn IP -> MAC from ARP replies / gratuitous ARPs; return the claimed IP when a claim conflicts with a
/// recent binding (a re-bind after `ARP_BIND_SECS` — a DHCP address reused by a new device — is learned
/// silently). Requests asking for someone else teach nothing.
pub fn arp_binding_conflict(f: &[u8], now: u64) -> Option<u32> {
    use core::sync::atomic::Ordering::Relaxed;
    if f.len() < 42 || f[12] != 0x08 || f[13] != 0x06 || f[14..16] != [0, 1] || f[16..18] != [8, 0] {
        return None;
    }
    let op = u16::from_be_bytes([f[20], f[21]]);
    let sip = u32::from_be_bytes([f[28], f[29], f[30], f[31]]);
    let tip = u32::from_be_bytes([f[38], f[39], f[40], f[41]]);
    // a who-has for `tip`: remember it — a reply that ANSWERS a recent request is solicited (proxy ARP by a
    // router / range extender answers requests; poisoning tools send unsolicited replies)
    if op == 1 && sip != tip {
        let j = crate::ratelimit::slot(tip as u64 | (2 << 40), ARP_REQ_N);
        ARP_REQ_IP[j].store(tip as u64 | (2 << 40), Relaxed);
        ARP_REQ_AT[j].store(now_ms(), Relaxed);
        ARP_REQ_BY[j].store(crate::ratelimit::mac_hash(&f[22..28]), Relaxed);
        return None;
    }
    if sip == 0 || !(op == 2 || (op == 1 && sip == tip)) {
        return None;
    }
    // Neuro doc 119 (operator go 2026-12-27): the device's own address. Its own ARP frames never pass this path, so no
    // binding for it was ever learnt here and a station that claimed the router's address was the first to bind it:
    // silent. A reply or announcement that names one of the device's own addresses as its sender is a claim by
    // somebody else, solicited or not, and it never becomes a binding. Not on the WAN side: there the gateway check
    // (audit A2) watches, and an upstream bridge may send the device's own announcement back to it. A claim that names
    // the device's true hardware address (its own broadcast echoed by a switch or the radio) misleads nobody: quiet.
    if crate::ratelimit::is_local_ip(sip) && crate::packet::ingress_side() != Some(false) {
        return if crate::ratelimit::is_local_mac(&f[22..28]) { None } else { Some(sip) };
    }
    let mac = crate::ratelimit::mac_hash(&f[22..28]);
    let solicited = op == 2 && {
        let j = crate::ratelimit::slot(sip as u64 | (2 << 40), ARP_REQ_N);
        let asker = ARP_REQ_BY[j].load(Relaxed);
        ARP_REQ_IP[j].load(Relaxed) == sip as u64 | (2 << 40)
            && now_ms().saturating_sub(ARP_REQ_AT[j].load(Relaxed)) < 2_000
            && crate::ratelimit::mac_hash(&f[32..38]) == asker // answers the asker (target hardware address)
            && mac != asker // and is not the asker answering itself
    };
    let i = crate::ratelimit::slot(sip as u64 | (1 << 40), ARP_N);
    let (kip, kmac, kat) = (ARP_IP[i].load(Relaxed), ARP_MAC[i].load(Relaxed), ARP_AT[i].load(Relaxed));
    let key = sip as u64 | (1 << 40);
    let bound_other = kip == key && kmac != mac && now.saturating_sub(kat) < ARP_BIND_SECS;
    let conflict = bound_other && !solicited;
    // Audit A4: a solicited proxy answer does not alert, but it does not take the binding over either; before, it
    // did, and the genuine owner's next reply was then the one flagged as poisoning
    if !bound_other {
        ARP_IP[i].store(key, Relaxed);
        ARP_MAC[i].store(mac, Relaxed);
        ARP_AT[i].store(now, Relaxed);
    }
    conflict.then_some(sip)
}

/// Test hook.
#[cfg_attr(not(feature = "detbench"), allow(dead_code))]
pub fn arp_binding_reset() {
    use core::sync::atomic::Ordering::Relaxed;
    for a in &ARP_IP {
        a.store(0, Relaxed);
    }
}

/// Rule IDs for the M2.1 tier (kept distinct from the bytecode L2 corpus 101/102).
pub const RULE_STRUCT_ANOMALY: u16 = 110;
pub const RULE_MAC_FLOOD: u16 = 111;
pub const RULE_BCAST_STORM: u16 = 112;
/// RA-guard (RFC 6105): a rogue ICMPv6 Router Advertisement on a non-router port
/// (matrix A9); a legit RA on an uplink is Observed (L4). Kept distinct from the L2
/// tier 110-112 and the truncated/behavioral ids.
pub const RULE_ROGUE_RA: u16 = 121;
/// Audit E4 (operator 2026-12-11, event-only): an IPv4 fragment that overlaps bytes of its datagram already
/// forwarded (teardrop-style, or a replay). The NAT refused it before and after this rule existed.
pub const RULE_FRAG_OVERLAP: u16 = 136;
/// A9-3: an RA FLOOD from one source MAC on one port (> `ratelimit::RA_FLOOD_THRESH`
/// per window) → `FloodRate` → self-reverting `RateLimit` on ANY port — rate reality,
/// identity-blind, the one RA arm the security-auditor ruling approved to arm now.
pub const RULE_RA_FLOOD: u16 = 122;
/// A9-7: an IPv6 frame whose extension chain `parse_ipv6` refuses (evasion made VISIBLE). Audit D3, operator
/// 2026-12-09: the frame is DROPPED (fail-closed, as `classify` always did for an unparseable frame) and the event
/// says so; before, the event said Observe while the same frame was dropped a few lines later.
pub const RULE_IPV6_UNPARSEABLE: u16 = 123;

/// Distinct-source-MAC-per-window thresholds (ADR 0023 D12). Access is tight; the
/// uplink/AP bar is deliberately far higher (many client MACs are legitimate there).
const MAC_FLOOD_ACCESS: u64 = 20;
const MAC_FLOOD_UPLINK: u64 = 300;
/// Broadcast/multicast frames per source per 10 s window before rule 112 ALERTS (well above legit ARP / DHCP
/// rates). Observe only: a chatty device on a dense IoT LAN crosses it (Neuro doc 94 R-M7: 910 benign frames of a
/// 105-device lab were capped at this level, 0.0105 %).
const BCAST_STORM_THRESH: u64 = 50;
/// Frames per source per window before rule 112 CAPS (50 frames/s for the whole window): a genuine storm floods far
/// past it in its first second. Whether any benign source of doc 94's corpora reaches it is for Neuro's rerun to say.
const BCAST_STORM_CAP: u64 = 500;

/// M2.1 — structural + stateful L2 tier. Runs on the ORIGINAL frame (MAC offsets,
/// length, and VLAN-tag depth are pre-normalization facts). EVERY finding routes
/// through `verdict::decide_l2` — no rule drops inline. Returns the tri-state verdict
/// (or `None` if nothing fired). `port` = the ingress port id (fan-out state is
/// per-port); `port_role` gates the mac-flood FP guard.
pub fn l2_stateful_verdict(frame: &[u8], src: u32, port: u64, port_role: PortRole) -> Option<Verdict> {
    let ctx = DecideCtx::for_l2(src, port_role);

    // F6/F7/F8 — a STRUCTURAL fact (multicast-src / oversize / double-tag) → a
    // MalformedFrame FrameDrop keyed on WHAT THE FRAME IS. Authoritative; the
    // Allowlisted floor correctly does not exempt it.
    if crate::net::structural_anomaly(frame) {
        let v = verdict::decide_l2(FindingClass::MalformedFrame, ctx);
        fire(RULE_STRUCT_ANOMALY, SEV_MED, v, src);
        return Some(v);
    }

    let mut observed: Option<Verdict> = None;

    // RA-guard (RFC 6105 / matrix L4 legit + A9 rogue): an ICMPv6 Router Advertisement
    // is legitimate ONLY from a designated router/uplink port. Port-role-gated via
    // decide_l2(RaGuard): Access → FrameDrop (a RA on a client-only port is a rogue
    // gateway-hijack), Uplink → Observe (the legit downstream-router RA, accepted +
    // logged). Fail-safe: the live aggregate port defaults Uplink, so a real RA is
    // never dropped until a manifest marks a specific access interface. The IPv4 mgmt
    // floor does NOT cover this path (`src` is 0 for IPv6 frames) and the Access
    // FrameDrop arm is embargoed from arming — see heqk-detection-parity.md §5 (A9).
    // Guards ICMPv6 type 134 only (Redirect 137 / NA-Override 136 / DHCPv6 scoped-absent).
    //
    // A9-5 attribution: an IPv6 frame has no IPv4 `src`, so rules 121-123 carry the
    // low 32 bits of `ratelimit::mac_hash(src MAC)` in `Event.src` instead (documented
    // rule-keyed interpretation in events.rs) — without it the D16 promote/confirm loop
    // is impossible and a guard-caused outage undiagnosable.
    let mac_attr = if frame.len() >= 12 { crate::ratelimit::mac_hash(&frame[6..12]) } else { 0 };
    if crate::net::is_icmpv6_ra(frame) {
        let v = verdict::decide_l2(FindingClass::RaGuard, ctx);
        // R-M3 / DET-01 proposal 1: on an uplink (Observe) the established router's own RAs are not news. The
        // first router seen on a port alerts once and becomes the incumbent; any OTHER router advertising itself
        // as a default router while the incumbent is live keeps alerting. An access-port RA (the A9 FrameDrop)
        // always alerts. See `ra_alert_at`.
        let lifetime = crate::net::icmpv6_ra_lifetime(frame).unwrap_or(0);
        if v.is_drop() || ra_alert_at(port, mac_attr, lifetime, crate::behavioral::now_secs()) {
            fire(RULE_ROGUE_RA, SEV_HIGH, v, mac_attr as u32);
        }
        if v.is_drop() {
            return Some(v);
        }
        if observed.is_none() {
            observed = Some(v);
        }
        // A9-3: the RA FLOOD arm — approved to arm NOW on any port. A legit router paces
        // to ~4 RAs / 10 s (RFC 4861); exceeding RA_FLOOD_THRESH from ONE source MAC on
        // this port is a rate wall crossed → FloodRate → bounded, self-reverting
        // RateLimit (the same shape as the A3 broadcast-storm shed). Keyed per
        // (port, src MAC): a legit router beside the flooder keeps its own budget.
        if crate::ratelimit::ra_rate_over(port, mac_attr, crate::ratelimit::RA_FLOOD_THRESH) {
            let v = verdict::decide_l2(FindingClass::FloodRate, ctx);
            fire(RULE_RA_FLOOD, SEV_HIGH, v, mac_attr as u32);
            if v.is_drop() {
                return Some(v);
            }
        }
    } else if crate::net::ipv6_unparseable(frame) {
        // A9-7: an IPv6 extension chain parse_ipv6 refuses is INVISIBLE to the RA-guard
        // (an RA behind a padded Hop-by-Hop chain bypasses it silently). Audit D3 (operator
        // 2026-12-09: record the drop): it is a malformed frame, dropped here with the event
        // naming the drop. `classify` dropped it anyway (`parse` -> None); the management
        // floor still never enforces (`decide_l2` -> Allowlisted).
        let v = verdict::decide_l2(FindingClass::MalformedFrame, ctx);
        fire(RULE_IPV6_UNPARSEABLE, SEV_LOW, v, mac_attr as u32);
        if v.is_drop() {
            return Some(v);
        }
        if observed.is_none() {
            observed = Some(v);
        }
    }

    // ARP cache poisoning (detection benchmark 2026-11-09: rule 102 only catches an ARP whose sender MAC
    // disagrees with the Ethernet source; a poisoner sends consistent MACs). Observe-only (ADR 0023).
    // Only an ARP frame can carry a binding; the clock (a counter read, a frequency read and a 64-bit
    // division) is read for those only. It was read for every frame, TCP data included.
    let is_arp = frame.len() >= 14 && frame[12] == 0x08 && frame[13] == 0x06;
    if let Some(claim) = if is_arp { arp_binding_conflict(frame, crate::behavioral::now_secs()) } else { None } {
        let v = verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(claim));
        // Phase 2 metal row (2026-12-09): when the sender is a known station (its lease, set by `apcore::lan_l2_ids`),
        // the event names that device and carries the claimed address as its destination. Before, it named only the
        // claimed address, and nothing pointed at the poisoner.
        let dev = V6_ATTR.load(core::sync::atomic::Ordering::Relaxed);
        if dev != 0 && dev != claim {
            crate::events::set_ctx(claim, 0);
            fire(RULE_ARP_POISON, SEV_HIGH, v, dev);
            crate::events::set_ctx(0, 0);
        } else {
            fire(RULE_ARP_POISON, SEV_HIGH, v, claim);
        }
        if observed.is_none() {
            observed = Some(v);
        }
    }

    // mac-flood — DISTINCT source MACs per port within the window. On an Access port
    // a genuine fan-out → RateLimit (drop); on an Uplink/AP port it stays Observe
    // (decide_l2 D12) so a busy radio's many legit client MACs are NEVER wire-dropped.
    if frame.len() >= 12 {
        let key = crate::ratelimit::mac_hash(&frame[6..12]);
        let threshold = match port_role {
            PortRole::Access => MAC_FLOOD_ACCESS,
            PortRole::Uplink => MAC_FLOOD_UPLINK,
        };
        if crate::ratelimit::mac_flood_over(port, key, threshold) == 1 {
            let v = verdict::decide_l2(FindingClass::L2Flood, ctx);
            fire(RULE_MAC_FLOOD, SEV_MED, v, src);
            if v.is_drop() {
                return Some(v);
            }
            observed = Some(v);
        }
    }

    // broadcast-storm — count only NON-EXEMPT broadcast/multicast dst frames (mDNS/
    // SSDP/LLMNR are exempt before counting, so a chatty-but-legit device is never a
    // storm), PER SOURCE MAC (V1 l2guard parity — many devices' normal broadcasts never add up to one). A genuine flood on an Access port → RateLimit; Uplink → Observe.
    let bcast = if crate::net::dst_is_bcast_or_mcast(frame) && !is_exempt_multicast(&frame[0..6]) && frame.len() >= 12 {
        crate::ratelimit::bcast_count_src(port, crate::ratelimit::mac_hash(&frame[6..12]))
    } else {
        0
    };
    if bcast > BCAST_STORM_THRESH {
            // attribute the flooder: an ARP storm has no IPv4 header — take the ARP sender address
            let src = if src == 0 && frame.len() >= 32 && frame[12] == 0x08 && frame[13] == 0x06 {
                u32::from_be_bytes([frame[28], frame[29], frame[30], frame[31]])
            } else {
                src
            };
            // A3 FIX: a NON-EXEMPT broadcast/multicast FLOOD is resource-exhaustion, not
            // legit many-client traffic (legit mDNS/SSDP/LLMNR are exempted above, row L1).
            // So it is a rate wall crossed → FindingClass::FloodRate → a bounded, self-
            // reverting RateLimit on ANY port (mgmt floor still honored), NOT L2Flood's
            // port-role gate (which is correct only for mac-flood's legit-many-MACs case).
            // R-M7 (Neuro doc 94): between the alert level and the cap a LAN's own broadcast is observed, never capped
            let v = if bcast > BCAST_STORM_CAP { verdict::decide_l2(FindingClass::FloodRate, ctx) } else { Verdict::Observe };
            fire(RULE_BCAST_STORM, SEV_MED, v, src);
            if v.is_drop() {
                return Some(v);
            }
            if observed.is_none() {
                observed = Some(v);
            }
        }

    observed
}

// ---- M2.2: the stateful distinct-dst-port scan tier (rule 1000003 parity) ----

/// Rule ID for the M2.2 distinct-dst-port scan detector (Linux rule 1000003 parity;
/// kept distinct from the M2.1 L2 tier 110-112 and the bytecode corpus 101/102/201-204).
pub const RULE_PORT_SCAN: u16 = 113;

/// M2.2 — the STATEFUL distinct-dst-port scan detector (rule 1000003), the
/// conntrack-equivalent scan counter. Runs on the VLAN-NORMALIZED frame (R1 = L2 start);
/// self-parses IPv4/TCP. Only SYN-only (SYN set, ACK clear) segments — connection
/// ATTEMPTS — feed the per-source distinct-dst-port set; an ACK-bearing segment marks the
/// flow ESTABLISHED (heqk's handshake-completed proxy). Returns the tri-state verdict via
/// `decide()` (or `None` below the scan bar / no attribution).
///
/// LEGIT-SAFETY (ADR 0023 keystone): the escalation keys on scan SHAPE — SYN-only to many
/// DISTINCT ports WITHOUT establishment — never on flow COUNT. `ratelimit::scan_confirmed`
/// / `scan_over_ratelimit` gate every escalation on `est == 0`, so a legit busy source
/// (a NAS with 150 established flows, a phone's 100/s web-load burst) can NEVER reach
/// `RateLimit`/`Quarantine`: an ESTABLISHED flow is definitionally not a scan.
pub fn flow_scan_verdict(frame: &[u8], src: u32) -> Option<Verdict> {
    if src == 0 {
        return None; // the port-scan verdict is identity-keyed; no attribution → nothing
    }
    let meta = crate::net::parse(frame)?;
    if meta.ip_proto != crate::net::IPPROTO_TCP || !meta.has_l4_ports() {
        return None; // only TCP carries the SYN/ACK scan shape
    }
    // TCP flags live at L4 offset + 13; bounds-checked read.
    let flags = *frame.get(meta.l4_off + 13)?;
    const TCP_SYN: u8 = 0x02;
    const TCP_ACK: u8 = 0x10;
    let src64 = src as u64;
    const TCP_RST: u8 = 0x04;
    // ADR 0049 D3 — scans count only with evidence the probe reached a real host, and establishment credit
    // needs the target's SYN-ACK. The responder's frame (SYN-ACK / RST) is keyed on its DESTINATION (the
    // prober) and its SOURCE port (the probed port).
    let dst = crate::net::eth_ipv4_dst(frame).unwrap_or(0);
    // A-03 (LAN assessment 2026-11-14): this device never probes anyone, and client traffic is classified
    // BEFORE NAT. So a frame FROM one of its own addresses is never a scan, and an RST / SYN-ACK TO one of them
    // is a client ending (or a peer answering) a connection the device served — e.g. every nmap -sT / curl
    // abort RST to Mission Control — not a "closed-port answer to the device's probe". Crediting those named
    // the device itself as a port scanner (rule 113 with src = the management address). The device's OWN answers
    // (src = local) still credit the prober below — they are the evidence ADR 0049 D3 wants.
    let to_self = crate::ratelimit::is_local_ip(dst);
    if to_self && (flags & TCP_RST != 0 || (flags & TCP_SYN != 0 && flags & TCP_ACK != 0)) {
        // nothing to credit (see above); fall through to the source's own wall check
    } else if flags & TCP_RST != 0 || (flags & TCP_SYN != 0 && flags & TCP_ACK != 0) {
        let probed = crate::ratelimit::scan_response_observe(dst as u64, meta.src_port, flags & TCP_SYN != 0);
        // slow-scan tier: a CLOSED-port answer (RST) to `dst`'s probe, counted over 30 minutes. Observe-only:
        // the fast tier owns enforcement; this only makes a patient sweep visible. Only an RST answering a SYN
        // probe `dst` really sent counts (A-03) — a client abort RST answers none.
        if flags & TCP_RST != 0 && probed && crate::ratelimit::slow_scan_observe(dst as u64, meta.src_port, crate::behavioral::now_secs()) {
            let v = verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(dst));
            fire(RULE_PORT_SCAN, SEV_MED, v, dst);
        }
    } else if flags & TCP_ACK != 0 {
        // An ACK on a flow: establishment credit for this (source, port) — only after a SYN-ACK.
        crate::ratelimit::flow_ack_observe(src64, meta.dst_port);
    } else if flags & TCP_SYN != 0 {
        // A SYN-only connection attempt ⇒ a NEW flow (occupancy gauge) and a probe of this port.
        crate::ratelimit::flow_new();
        crate::ratelimit::syn_scan_observe(src64, meta.dst_port, crate::ratelimit::is_local_ip(dst));
    }

    if crate::ratelimit::is_local_ip(src) || !crate::ratelimit::scan_enforce_frame(src64, flags) {
        // the device's own frame, below the distinct-port wall (or established), or not a connection
        // attempt: the wall stops a source's SYNs, never its replies on a connection → Observe
        return None;
    }
    // The distinct-port wall is crossed with zero establishment. Build the ctx: `for_src`
    // already sources `confirmed` from `scan_confirmed` (>= CONFIRM ports ⇒ durable
    // Quarantine); set `over_limit` so the sub-confirm case is a bounded cap that touches
    // the wire (a real sweep), not a mere Observe.
    let mut ctx = DecideCtx::for_src(src);
    ctx.over_limit = true;
    let v = verdict::decide(FindingClass::ScanShape, ctx);
    // A11 corroboration (SEVERITY only): record the SCAN axis; stamp CRITICAL if the source
    // is now corroborated across >= K axes. `v` is UNCHANGED (the scan's own graduated
    // verdict stands — corroboration never escalates the wire action).
    crate::corroboration::corr_observe(src64, crate::corroboration::AXIS_SCAN);
    let sev = if crate::corroboration::is_corroborated(src64) { SEV_CRIT } else { SEV_HIGH };
    fire(RULE_PORT_SCAN, sev, v, src);
    Some(v)
}

/// ADR 0049 D2 (parity G24a/G18) — the same scan SHAPE for an IPv6 TCP frame, OBSERVE-ONLY. `src` is the
/// tagged key of the frame's sender (`srckey::dev` on our LAN, `srckey::v6net` from the internet) and
/// `dst` the key of its receiver — used when the frame is an ANSWER (RST / SYN-ACK), which credits the prober
/// exactly as `flow_scan_verdict` does for IPv4 (ADR 0049 D3: no answer, no count). Never a wire action:
/// IPv6 sources stay observe-only until the separation matrix has its IPv6 rows on metal. Returns true when
/// `src` is over the scan wall.
#[allow(dead_code)] // the srckey self-tests count-only entry (QEMU builds)
pub fn flow_scan_observe6(frame: &[u8], src: u64, dst: u64) -> bool {
    flow_scan_observe6_at(frame, src, dst, 0)
}

/// Audit D4 (2026-12-09): `flow_scan_observe6` that also RAISES rule 113 (observe-only) for a source over the wall,
/// attributed to `attr` (the LAN device's identity, `srckey::v6_attrib`, or an internet peer's `srckey::v6_peer`).
/// Before, an IPv6 scan only bumped console counters; Mission Control and the SIEM never saw it. `attr == 0` = count
/// only (the self-tests).
pub fn flow_scan_observe6_at(frame: &[u8], src: u64, dst: u64, attr: u32) -> bool {
    if src == 0 {
        return false;
    }
    let Some(meta) = crate::net::parse(frame) else { return false };
    if meta.ethertype != crate::net::ETHERTYPE_IPV6 || meta.ip_proto != crate::net::IPPROTO_TCP || !meta.has_l4_ports() {
        return false;
    }
    let Some(&flags) = frame.get(meta.l4_off + 13) else { return false };
    if flags & 0x04 != 0 || (flags & 0x02 != 0 && flags & 0x10 != 0) {
        crate::ratelimit::scan_response_observe(dst, meta.src_port, flags & 0x02 != 0);
        return false;
    } else if flags & 0x10 != 0 {
        crate::ratelimit::flow_ack_observe(src, meta.dst_port);
    } else if flags & 0x02 != 0 {
        crate::ratelimit::syn_scan_observe(src, meta.dst_port, false); #[cfg(feature = "conn6")] crate::conn6::syn(src, attr);
    }
    if crate::ratelimit::scan_over_ratelimit(src) {
        let confirmed = crate::ratelimit::scan_confirmed(src);
        crate::srckey::note_v6_scan(src, confirmed);
        if attr != 0 {
            // observe-only by construction (Behavioral); one event per source per dedup window
            let v = verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(attr));
            fire(RULE_PORT_SCAN, if confirmed { SEV_HIGH } else { SEV_MED }, v, attr);
        }
        return true;
    }
    false
}

/// G36: the IPv6 half of the behavioural tier for a dual-stack LAN device. Its IPv6 connection attempts
/// (pure SYNs) feed beacon + brute force under the device's IPv4 `lease` (the identity the owner knows),
/// the peer folded by `srckey::v6_peer`. Observe-only like the IPv4 tier; a device with no lease is skipped.
pub fn behavioral_observe6(frame: &[u8], lease: u32) {
    if lease == 0 || frame.len() < 54 {
        return;
    }
    let Some(m) = crate::net::parse(frame) else { return };
    if m.ethertype != crate::net::ETHERTYPE_IPV6 || m.ip_proto != crate::net::IPPROTO_TCP || !m.has_l4_ports() {
        return;
    }
    if frame.get(m.l4_off + 13).is_none_or(|&f| f & 0x12 != 0x02) {
        return;
    }
    let mut d6 = [0u8; 16];
    d6.copy_from_slice(&frame[38..54]);
    let peer = crate::srckey::v6_peer(&d6);
    let _ = beacon_verdict(lease, peer, m.dst_port);
    let _ = brute_verdict(lease, peer, m.dst_port);
}

/// G36 / audit Phase 4: IPv6 LATERAL movement between two LAN devices (the station-to-station relay). A pure
/// SYN from one device's IPv6 address to another's feeds the same lateral tier as IPv4, keyed on both
/// devices' IPv4 leases (the identities the owner knows) — so a dual-stack worm sweeping SMB / RDP / SSH over
/// IPv6 is no longer invisible. Observe-only, like every behavioural finding. Returns true when it fired.
pub fn lateral_observe6(frame: &[u8], src_lease: u32, dst_lease: u32) -> bool {
    if src_lease == 0 || dst_lease == 0 || frame.len() < 54 {
        return false;
    }
    let Some(m) = crate::net::parse(frame) else { return false };
    if m.ethertype != crate::net::ETHERTYPE_IPV6 || m.ip_proto != crate::net::IPPROTO_TCP || !m.has_l4_ports() {
        return false;
    }
    if frame.get(m.l4_off + 13).is_none_or(|&f| f & 0x12 != 0x02) {
        return false;
    }
    lateral_verdict(src_lease, dst_lease, m.dst_port).is_some()
}

/// Phase 4 (device baseline): a single-purpose device used a service it never used before (rule 128).
/// Behavioral → observe-only (never a drop).
pub fn baseline_change(src: u32) {
    let v = verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(src));
    fire(crate::devbase::RULE_BASELINE, SEV_MED, v, src);
}

/// G24a: an IPv6 peer on the signed IOC pack — the same observe-only IOC detection (rule 302, identity
/// reputation: never a drop) the IPv4 flow tier raises, attributed to the LAN device's IPv4 lease.
pub fn ioc_v6_hit(lease: u32, peer: &[u8; 16]) -> bool {
    if lease == 0 || !crate::ioc::ip6_listed(peer) {
        return false;
    }
    let v = verdict::decide(FindingClass::IdentityReputation, DecideCtx::for_src(lease));
    if refire_ok(302, lease, crate::behavioral::now_secs()) {
        fire(302, SEV_HIGH, v, lease);
    }
    true
}

/// Audit D5 (2026-12-09): a LAN device sending to an IOC-listed IPv4 address (rule 302, observe-only). The bytecode
/// IOC program reads only the IP SOURCE, so the device's own connection to a listed C2 was never seen (its reply,
/// classified before un-NAT, named the C2 instead); IPv6 already checked both ends (`ioc_v6_hit`). Behavioral, so
/// it never drops: the device is the one to look at, not the flow to cut.
pub fn ioc_dst_v4(src: u32, dst: u32) -> bool {
    if src == 0 || dst == 0 || crate::blocklist::ip_blocked(dst.swap_bytes() as u64) == 0 {
        return false;
    }
    let v = verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(src));
    if refire_ok(302, src, crate::behavioral::now_secs()) {
        fire(302, SEV_HIGH, v, src);
    }
    true
}

/// G36: an inbound IPv6 SYN-ACK to a LAN device = the D3 evidence that the service it is hammering exists.
pub fn brute_answer6(frame: &[u8], lease: u32) {
    if lease == 0 || frame.len() < 54 {
        return;
    }
    let Some(m) = crate::net::parse(frame) else { return };
    if m.ethertype != crate::net::ETHERTYPE_IPV6 || m.ip_proto != crate::net::IPPROTO_TCP || !m.has_l4_ports() {
        return;
    }
    if frame.get(m.l4_off + 13).is_none_or(|&f| f & 0x12 != 0x12) {
        return;
    }
    let mut s6 = [0u8; 16];
    s6.copy_from_slice(&frame[22..38]);
    crate::behavioral::brute_answer_at(crate::srckey::v6_peer(&s6), lease, m.src_port, crate::behavioral::now_secs());
}

/// ADR 0049 D3 on the AP's NAT path: the IDS sees inbound answers BEFORE un-NAT (addressed to the WAN IP),
/// so a LAN client's probes could never be matched. The un-NATed frame (addressed to the client) is fed here
/// so the target's RST / SYN-ACK credits the right prober. Observation only — no verdict.
pub fn scan_response_hook(frame: &[u8]) {
    let Some(meta) = crate::net::parse(frame) else { return };
    // Rule 132 (UDP flood): a reply to a LAN client, credited AFTER un-NAT. Before un-NAT the IDS sees it addressed
    // to the WAN IP, so classify cannot match it to the LAN device that is being metered.
    if meta.ip_proto == crate::net::IPPROTO_UDP {
        if let Some(dst) = crate::net::eth_ipv4_dst(frame) {
            if crate::net::is_lan_v4(dst) {
                crate::ratelimit::udp_flood_reply_at(dst, crate::behavioral::now_secs());
            }
        }
        return;
    }
    if meta.ip_proto != crate::net::IPPROTO_TCP || !meta.has_l4_ports() {
        return;
    }
    let Some(&flags) = frame.get(meta.l4_off + 13) else { return };
    if flags & 0x04 != 0 || (flags & 0x02 != 0 && flags & 0x10 != 0) {
        let dst = crate::net::eth_ipv4_dst(frame).unwrap_or(0);
        crate::ratelimit::scan_response_observe(dst as u64, meta.src_port, flags & 0x02 != 0);
        // Rule 124's evidence too: on the AP the IDS sees the server's SYN-ACK BEFORE un-NAT (addressed to the
        // WAN IP), so the answer must be credited here, to the real LAN client (metal 2026-11-08: a 30-attempt
        // SSH burst from a LAN client was missed until this).
        if flags & 0x12 == 0x12 {
            let server = crate::net::eth_ipv4_src(frame);
            crate::behavioral::brute_answer_at(server, dst, meta.src_port, crate::behavioral::now_secs());
            // Rule 133 (one-port sweep): the probed server answered the real LAN client (same reason as above).
            crate::ratelimit::sweep_answer(server, meta.src_port, dst);
        }
    }
}

// ---- M2.3: resource-shed verdict routing (ADR 0023's fourth suspicion-free drop) ----

/// Rule IDs for the M2.3 resource-shed layers (distinct from the M2.1/M2.2 tiers).
pub const RULE_CONN_RATE_SHED: u16 = 114; // L1 blanket per-source new-conn cap
pub const RULE_RESOURCE_SHED: u16 = 115; // L2 saturation / L3 pressure top-talker shed
/// ADR 0067 D8: observe-only detectors were paused under pressure for an interval (an evidence
/// event, never a wire action). Its `src` field carries the number of observations skipped.
pub const RULE_INSPECTION_SHED: u16 = 129;
/// Many wrong owner keys at Mission Control (ADR 0092 step 1, operator 2026-12-28, event only): `hal::access`.
pub const RULE_OWNER_KEY: u16 = 152;
/// A component of the kernel keeps failing (operator 2026-12-28, event only): `hal::superv::Watch`. `src` is the
/// component's id, not an address.
pub const RULE_COMPONENT: u16 = 153;

/// Report without a security score: these count toward it only once their false alarms are known (ADR 0092 D8).
fn report(rule_id: u16, severity: u32, src: u32) {
    crate::events::set_ctx(0, 0);
    crate::events::push_hit(rule_id, severity as u8, crate::packet::PASS as u8, verdict::CLASS_OBSERVE, src);
}
/// Rule 152; `peer` is the client's address (0 = not known).
#[cfg(feature = "netsvc")]
pub fn owner_key_event(peer: u32) {
    report(RULE_OWNER_KEY, SEV_MED, peer);
}
/// Rule 153.
pub fn component_event(component: u8) {
    report(RULE_COMPONENT, SEV_MED, component as u32);
}

/// Storage (operator 2026-12-15, event only): one device replaced or deleted many objects on the node in one hour,
/// what ransomware does to a share (`hsp_core::Core::mass_change`). `src` is the storage device's id, not an address.
#[cfg(feature = "storsvc")]
pub const RULE_STOR_MASS: u16 = 149;

/// M2.3 — map a resource-shed TRIGGER (rate / saturation / pressure — all identity-blind)
/// to a tri-state verdict via `decide()`, so the mgmt `Allowlisted` floor is HONORED: a
/// mgmt-path source is NEVER shed however hot it is (ADR 0022 D2 — never self-lock-out),
/// while any other source over a genuine resource wall gets a bounded, self-reverting
/// `RateLimit` (wire DROP). `triggered == false` → `Observe` (PASS). The FloodRate class
/// is the right one: a shed is a rate/resource-reality event, not an identity finding.
pub fn shed_verdict(rule_id: u16, src: u32, triggered: bool) -> Verdict {
    if !triggered {
        return Verdict::Observe;
    }
    let mut ctx = DecideCtx::for_src(src);
    ctx.over_limit = true;
    // decide(FloodRate): allowlisted → Allowlisted (floor, PASS); else RateLimit{true} (DROP).
    let v = verdict::decide(FindingClass::FloodRate, ctx);
    fire(rule_id, SEV_MED, v, src);
    v
}

/// M2.3 / L1 — the blanket per-source new-connection-rate cap on the live datapath, on
/// the VLAN-normalized frame. Self-parses TCP; only SYN-only (new-conn ATTEMPT) segments
/// are metered. Over `DEFAULT_NEW_CONN_PPS` (400/s) this window → a SELF-REVERTING
/// `RateLimit` (wire DROP), reverting the instant the source's rate falls next window.
/// Routes through `shed_verdict` so the mgmt floor is honored. Returns the verdict or None.
pub fn conn_rate_shed_verdict(frame: &[u8], src: u32) -> Option<Verdict> {
    if src == 0 {
        return None; // datapath src=0 short-circuits (never poisons; PHprod/PH6-net clean)
    }
    let meta = crate::net::parse(frame)?;
    if meta.ip_proto != crate::net::IPPROTO_TCP || !meta.has_l4_ports() {
        return None;
    }
    let flags = *frame.get(meta.l4_off + 13)?;
    const TCP_SYN: u8 = 0x02;
    const TCP_ACK: u8 = 0x10;
    if !(flags & TCP_SYN != 0 && flags & TCP_ACK == 0) {
        return None; // only new-connection attempts count toward the blanket cap
    }
    let over = crate::ratelimit::conn_rate_over(src as u64, crate::ratelimit::DEFAULT_NEW_CONN_PPS);
    if !over {
        return None;
    }
    Some(shed_verdict(RULE_CONN_RATE_SHED, src, true))
}

// ---- M2.4: L7 / behavioral OBSERVE-ONLY detectors (detection parity, NEVER a drop) ----

/// Rule IDs for the M2.4 behavioral tier (distinct from 110-115). Comments carry the
/// Linux parity rule numbers (1000040/1000041/1000025/1000002) these mirror.
pub const RULE_BEACON: u16 = 116; // parity: napse-capture beacon 1000040 (A10/L8)
pub const RULE_LATERAL: u16 = 117; // parity: napse-capture lateral 1000041 (A10)
pub const RULE_EXFIL: u16 = 118; // parity: bulk outbound exfil 1000025
pub const RULE_DNS: u16 = 119; // parity: DNS tunneling/DGA 1000002/1000021/1000011
pub const RULE_TLS_IOC: u16 = 125; // known-malicious TLS client (JA4 in the signed IOC pack)
pub const RULE_TLS_BYPASS: u16 = 126; // TLS to a name Shield blocks: the device resolved it without Shield
pub const RULE_BRUTE: u16 = 124; // brute force on one admin service (T1110), observe-only
pub const RULE_TRUNCATED: u16 = 120; // SG-2: net::parse None -> fail-closed drop (matrix F4)

/// M2.3 L2/L3 RESOURCE-SHED (matrix A7 conntrack-saturation / A8 scheduler-pressure / L9
/// legit-heavy-no-shed) — wired live off the connection stream. Records `src` into the
/// top-talker census, then sheds IFF the scheduler-pressure wall is crossed AND `src` is the
/// dominant top-talker (A8 = CPU/scheduler pressure at or over the PSI floor). A7 (the connection
/// table 80% full or more) is recorded as an event and drops nothing. Identity-BLIND +
/// SELF-REVERTING (windowed top + re-checked every frame → the source PASSes again the moment the wall clears; L9's legit heavy source in an
/// un-saturated table / low-PSI box never fires). mgmt `Allowlisted` floor honored in
/// `shed_verdict`. Returns `None` (no shed) in the common case.
pub fn resource_shed_verdict(src: u32) -> Option<Verdict> {
    if src == 0 {
        return None;
    }
    let s = src as u64;
    crate::ratelimit::flow_record(s); // top-talker census (windowed → self-reverting)
    // G34: both checks below also require `s` to be THE top talker — two atomic loads. Almost every packet
    // is not, so answer that first and skip the flow-count clock read and the run-queue query (same verdict).
    if !crate::ratelimit::is_top_talker(s) {
        return None;
    }
    if crate::ratelimit::pressure_shed(s) {
        return Some(shed_verdict(RULE_RESOURCE_SHED, src, true));
    }
    conn_table_watch(src);
    None
}

/// A7: how full the real connection table (the NAT's) is, looked at once per `CONN_LOOK_SECS` (the count walks the
/// table). Over the wall it raises an observe-only event naming the current top talker. It never drops: the talker
/// with the most frames is not the one that filled the table, and the table recycles its own entries, per client.
fn conn_table_watch(src: u32) {
    const CONN_LOOK_SECS: u64 = 10;
    static NEXT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let now = crate::clock::ticks();
    if now < NEXT.load(Ordering::Relaxed) {
        return;
    }
    NEXT.store(now.saturating_add(crate::clock::freq().max(1).saturating_mul(CONN_LOOK_SECS)), Ordering::Relaxed);
    let live = arch_aarch64::nat::live_entries(now) as u64;
    if crate::ratelimit::table_saturated(live, arch_aarch64::nat::TABLE_SLOTS as u64) {
        fire(RULE_RESOURCE_SHED, SEV_MED, Verdict::Observe, src);
    }
}

/// Behavioral alert refire cooldown (parity G4): once a (rule, source) has alerted, further trips within
/// this window are counted (corroboration still sees them) but raise no new event — a regular beacon or
/// a sustained transfer would otherwise alert on every packet and evict the 256-row detection ring.
pub const BEHAVIORAL_COOLDOWN_SECS: u64 = 300;
/// Beaconing re-alert window (soak 2026-11-11: a 5-minute-period beacon re-alerted every period, 108 events in
/// 9 h for one flow, because the 300-s window ended just before each beacon). A beacon IS periodic, so its
/// alert is held for an hour per source; every suppressed trip still feeds corroboration and the counter.
pub const BEACON_COOLDOWN_SECS: u64 = 3600;
fn cooldown_for(rule_id: u16) -> u64 {
    match rule_id {
        RULE_BEACON => BEACON_COOLDOWN_SECS,
        302 => IOC_DEVICE_COOLDOWN_SECS,
        _ => BEHAVIORAL_COOLDOWN_SECS,
    }
}
/// Rule 302 keyed on the LAN DEVICE (`ioc_dst_v4`, `ioc_v6_hit`): "this device talks to a listed address" is one
/// finding per hour, not one per connection. A beacon every few minutes otherwise re-raised it each time past the
/// 300 s behavioural cooldown (detection bench 2026-12-09: jitterbeacon 302 went 24 -> 40, an alert storm). The
/// address-keyed 302 (the bytecode IOC program, the C2's own frames) keeps the normal 60 s dedup.
const IOC_DEVICE_COOLDOWN_SECS: u64 = 3600;
const COOL_N: usize = 128;
static COOL_KEY: [core::sync::atomic::AtomicU64; COOL_N] = [const { core::sync::atomic::AtomicU64::new(0) }; COOL_N];
static COOL_AT: [core::sync::atomic::AtomicU64; COOL_N] = [const { core::sync::atomic::AtomicU64::new(0) }; COOL_N];
pub static COOL_SUPPRESSED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// True if (rule, src) may raise an event now (and arms the cooldown). `now` in seconds.
pub fn refire_ok(rule_id: u16, src: u32, now: u64) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    let key = ((rule_id as u64) << 32) | src as u64 | (1u64 << 63);
    let i = (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 57) as usize % COOL_N;
    if COOL_KEY[i].load(Relaxed) == key && now.saturating_sub(COOL_AT[i].load(Relaxed)) < cooldown_for(rule_id) {
        COOL_SUPPRESSED.fetch_add(1, Relaxed);
        return false;
    }
    COOL_KEY[i].store(key, Relaxed);
    COOL_AT[i].store(now, Relaxed);
    true
}

/// Repeat-event window for `fire()` (all rules): one event per (rule, source) per minute.
pub const ALERT_DEDUP_SECS: u64 = 60;
const DEDUP_N: usize = 512;
static DEDUP_KEY: [core::sync::atomic::AtomicU64; DEDUP_N] = [const { core::sync::atomic::AtomicU64::new(0) }; DEDUP_N];
static DEDUP_AT: [core::sync::atomic::AtomicU64; DEDUP_N] = [const { core::sync::atomic::AtomicU64::new(0) }; DEDUP_N];
/// The strength of the last event let through per slot: wire verdict << 4 | severity.
static DEDUP_RANK: [core::sync::atomic::AtomicU8; DEDUP_N] = [const { core::sync::atomic::AtomicU8::new(0) }; DEDUP_N];
pub static DEDUP_SUPPRESSED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static DEDUP_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

/// True if (rule, src) may raise an event now (and arms the window). An aliasing pair just evicts — at worst
/// one extra event, never a lost one.
pub fn alert_ok(rule_id: u16, src: u32, now: u64) -> bool {
    alert_ok_rank(rule_id, src, now, 0)
}

/// `alert_ok` with the event's strength (`wire << 4 | severity`): a repeat inside the window is suppressed only if it
/// is not STRONGER than the event already raised. Separation matrix on the CM5, 2026-11-20: a fast port scan whose
/// probes were answered crossed the slow tier first (observe, severity 3) and the fast tier's rate-limit DROP
/// (severity 5) seconds later was folded into it — the wire dropped, the record said "observe". An escalation now
/// raises its own event.
pub fn alert_ok_rank(rule_id: u16, src: u32, now: u64, rank: u8) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    if !DEDUP_ON.load(Relaxed) {
        return true;
    }
    let key = ((rule_id as u64) << 32) | src as u64 | (1u64 << 62);
    let i = crate::ratelimit::slot(key, DEDUP_N);
    if DEDUP_KEY[i].load(Relaxed) == key && now.saturating_sub(DEDUP_AT[i].load(Relaxed)) < ALERT_DEDUP_SECS
        && rank <= DEDUP_RANK[i].load(Relaxed)
    {
        DEDUP_SUPPRESSED.fetch_add(1, Relaxed);
        return false;
    }
    let fresh = DEDUP_KEY[i].load(Relaxed) != key || now.saturating_sub(DEDUP_AT[i].load(Relaxed)) >= ALERT_DEDUP_SECS;
    DEDUP_KEY[i].store(key, Relaxed);
    if fresh {
        DEDUP_AT[i].store(now, Relaxed); // an escalation keeps the window it escalated in
    }
    DEDUP_RANK[i].store(rank, Relaxed);
    true
}

/// The next event of (rule, src) is not a repeat: for a rule with a stricter limit of its own.
fn alert_forget(rule_id: u16, src: u32) {
    let key = ((rule_id as u64) << 32) | src as u64 | (1u64 << 62);
    let _ = DEDUP_KEY[crate::ratelimit::slot(key, DEDUP_N)].compare_exchange(key, 0, core::sync::atomic::Ordering::Relaxed, core::sync::atomic::Ordering::Relaxed);
}

/// Self-tests that count individual events switch the de-duplication off (and back on).
pub fn alert_dedup(on: bool) {
    DEDUP_ON.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// `[P-lazyctx]` (ADR 0067) — the decide() context is built when a rule matches, not on every call
/// of every rule tier. Counted with `verdict::CTX_BUILDS`.
pub fn lazy_ctx_selftest() -> bool {
    let builds = || crate::verdict::CTX_BUILDS.load(Ordering::Relaxed);
    let src = 0x0A4D_0009u32; // 10.77.0.9
    let l4 = |port: u16, flags: u8| {
        let mut h = [0u8; 20];
        h[2..4].copy_from_slice(&port.to_be_bytes());
        h[12] = 0x50;
        h[13] = flags;
        h
    };
    // the two header tiers on a packet no rule matches: no context is built
    let b0 = builds();
    let quiet = verdict_l4(&l4(443, 0x10), src).is_none() && verdict_tcp(&l4(443, 0x10), src).is_none();
    let benign_tiers = builds() - b0;
    // a match builds it once for the call and decides as before
    let b1 = builds();
    let hit = verdict_l4(&l4(4444, 0x10), src).is_some();
    let on_match = builds() - b1;
    let b2 = builds();
    let xmas = verdict_tcp(&l4(443, 0x29), src).is_some();
    let on_xmas = builds() - b2;
    // the whole per-packet path on a plain TCP ACK (every tier the datapath runs)
    let mut f = [0u8; 64];
    f[12] = 0x08;
    f[14] = 0x45;
    f[16..18].copy_from_slice(&40u16.to_be_bytes());
    f[22] = 64;
    f[23] = 6;
    f[26..30].copy_from_slice(&[100, 64, 0, 78]);
    f[30..34].copy_from_slice(&[198, 51, 100, 10]);
    f[34..36].copy_from_slice(&443u16.to_be_bytes());
    f[36..38].copy_from_slice(&51_000u16.to_be_bytes());
    f[46] = 0x50;
    f[47] = 0x10;
    let _ = crate::packet::verdict(&f[..54]); // warm any first-packet state
    let b3 = builds();
    let passed = crate::packet::verdict(&f[..54]).1 == crate::packet::PASS;
    let per_packet = builds() - b3;
    arch_aarch64::perfctr::emit("ids_decide_ctx_builds_per_ack", per_packet as u64);
    let pass = quiet && benign_tiers == 0 && hit && on_match == 1 && xmas && on_xmas == 1 && passed;
    arch_aarch64::_print(format_args!(
        " [P-lazyctx] {} — the decide() context (management floor + scan confirmation) is built when a rule matches, not on every call of every rule tier: no match in the L4 and TCP-flag tiers -> {} contexts built (was one per tier call)={} a port-rule match builds exactly one={} a TCP-flag match builds exactly one={} a plain ACK through the whole per-packet path still passes={} contexts built for that packet: {}\n",
        if pass { "PASS" } else { "FAIL" }, benign_tiers, quiet && benign_tiers == 0, hit && on_match == 1, xmas && on_xmas == 1, passed, per_packet
    ));
    pass
}

/// `[P-l2clock]` (ADR 0067) — the L2-stateful tier reads the seconds clock for an ARP frame only.
#[cfg(feature = "securechannel-selftest")]
pub fn l2_clock_selftest() -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    let calls = || crate::behavioral::NOW_SECS_CALLS.load(Relaxed);
    let role = crate::verdict::PortRole::Uplink;
    // a unicast TCP data frame (not ARP, not broadcast)
    let mut t = [0u8; 64];
    t[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    t[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x77]);
    t[12] = 0x08;
    t[14] = 0x45;
    t[16..18].copy_from_slice(&40u16.to_be_bytes());
    t[22] = 64;
    t[23] = 6;
    t[26..30].copy_from_slice(&[100, 64, 0, 79]);
    t[30..34].copy_from_slice(&[198, 51, 100, 10]);
    t[46] = 0x50;
    t[47] = 0x10;
    let src = u32::from_be_bytes([100, 64, 0, 79]);
    let c0 = calls();
    let tcp_ok = l2_stateful_verdict(&t[..54], src, 0, role).is_none();
    let tcp_reads = calls() - c0;
    // an ARP request (broadcast): the binding check runs and reads the clock
    let mut a = [0u8; 60];
    a[0..6].fill(0xff);
    a[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x78]);
    a[12] = 0x08;
    a[13] = 0x06;
    a[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    a[22..28].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x78]);
    a[28..32].copy_from_slice(&[100, 64, 0, 80]);
    a[38..42].copy_from_slice(&[100, 64, 0, 1]);
    let c1 = calls();
    let _ = l2_stateful_verdict(&a, 0, 0, role);
    let arp_reads = calls() - c1;
    arch_aarch64::perfctr::emit("l2_stateful_clock_reads_tcp", tcp_reads as u64);
    let pass = tcp_ok && tcp_reads == 0 && arp_reads >= 1;
    arch_aarch64::_print(format_args!(
        " [P-l2clock] {} — the L2-stateful tier reads the seconds clock (counter + frequency + 64-bit division) for an ARP frame only: a TCP data frame passes={} and reads it {} times (was once per frame, for the ARP binding check)={} an ARP request still reads it ({} reads) so the binding check runs={}\n",
        if pass { "PASS" } else { "FAIL" }, tcp_ok, tcp_reads, tcp_reads == 0, arp_reads, arp_reads >= 1
    ));
    pass
}

/// `[P-wan-budget]`: the WAN event budget holds for two rules sharing a slot (2 and 130 alternate), a private
/// source counts like any other on the WAN side, and a rule gets a fresh window once its own expires.
#[cfg_attr(not(feature = "securechannel-selftest"), allow(dead_code))] // the QEMU self-test block only
pub fn wan_budget_selftest() -> bool {
    wan_event_reset();
    let s0 = WAN_EVENT_SUPPRESSED.load(core::sync::atomic::Ordering::Relaxed);
    let t = 5_000;
    let mut passed = [0u32; 2];
    for i in 0..40 {
        let (k, rule) = if i % 2 == 0 { (0, 2u16) } else { (1, 130u16) };
        if wan_event_ok(rule, t) {
            passed[k] += 1;
        }
    }
    let collide = passed == [WAN_EVENT_BUDGET, WAN_EVENT_BUDGET];
    let counted = WAN_EVENT_SUPPRESSED.load(core::sync::atomic::Ordering::Relaxed) - s0 == 40 - 2 * WAN_EVENT_BUDGET as u64;
    let fresh = wan_event_ok(2, t + WAN_EVENT_WINDOW_SECS);
    wan_event_reset();
    let pass = collide && counted && fresh;
    arch_aarch64::_print(format_args!(" [P-wan-budget] {} — WAN-side events are budgeted per rule: rules 2 and 130 share a slot and alternate, {}+{} of 40 passed (budget {} each) | the rest counted={} | a new window after {} s={}\n",
        if pass { "PASS" } else { "FAIL" }, passed[0], passed[1], WAN_EVENT_BUDGET, counted, WAN_EVENT_WINDOW_SECS, fresh));
    pass
}

/// `[P-alert-dedup]` — one event per (rule, source) per window; the wire verdict is untouched.
#[cfg_attr(not(feature = "securechannel-selftest"), allow(dead_code))]
pub fn dedup_selftest() -> bool {
    refire_reset();
    let mut evs = [crate::events::Event { ts: 0, src: 0, rule_id: 0, severity: 0, verdict: 0, class: 0, dport: 0, dst: 0, proto: 0, sport: 0 }; 64];
    let _ = crate::events::drain(&mut evs);
    let first = alert_ok(113, 0x0a63_0042, 1000);
    let repeats = (0..50).all(|i| !alert_ok(113, 0x0a63_0042, 1000 + i));
    let other_src = alert_ok(113, 0x0a63_0043, 1001);
    let other_rule = alert_ok(124, 0x0a63_0042, 1001);
    let after = alert_ok(113, 0x0a63_0042, 1000 + ALERT_DEDUP_SECS);
    // an escalation inside the window is its own event (observe sev 3 -> drop sev 5); its repeat is not
    let observe = alert_ok_rank(113, 0x0a63_0044, 2000, 1 << 4 | 3);
    let escalated = alert_ok_rank(113, 0x0a63_0044, 2002, 2 << 4 | 5);
    let not_again = !alert_ok_rank(113, 0x0a63_0044, 2003, 2 << 4 | 5) && !alert_ok_rank(113, 0x0a63_0044, 2004, 1 << 4 | 3);
    let suppressed = DEDUP_SUPPRESSED.load(core::sync::atomic::Ordering::Relaxed) >= 50;
    refire_reset();
    let pass = first && repeats && other_src && other_rule && after && suppressed && observe && escalated && not_again;
    arch_aarch64::_print(format_args!(
        " [P-alert-dedup] {} — repeat alerts collapse to one event per (rule, source) per {} s (a port scan raised 974 events, a blocklisted flow 9,001 — detection benchmark 2026-11-09): first alert={} 50 repeats suppressed + counted={} another source still alerts={} another rule still alerts={} next window alerts again={} a stronger repeat (observe -> drop) is its own event and its repeat is not={}\n",
        if pass { "PASS" } else { "FAIL" }, ALERT_DEDUP_SECS, first, repeats && suppressed, other_src, other_rule, after, observe && escalated && not_again
    ));
    pass
}

/// Test hook: clear the cooldown table.
pub fn refire_reset() {
    use core::sync::atomic::Ordering::Relaxed;
    for i in 0..COOL_N {
        COOL_KEY[i].store(0, Relaxed);
        COOL_AT[i].store(0, Relaxed);
    }
    for i in 0..DEDUP_N {
        DEDUP_KEY[i].store(0, Relaxed);
        DEDUP_AT[i].store(0, Relaxed);
        DEDUP_RANK[i].store(0, Relaxed);
    }
}

/// M2.4 shared verdict step: a behavioral detector FIRED → route through `decide()` as
/// `FindingClass::Behavioral`, OBSERVE-ONLY by construction; `fire()` exports the alert (subject to
/// the refire cooldown); the wire is never touched — detection parity WITHOUT enforcement.
#[inline]
fn behavioral_verdict(rule_id: u16, src: u32, axis: u32) -> Verdict {
    behavioral_verdict_at(rule_id, src, axis, crate::behavioral::now_secs())
}

fn behavioral_verdict_at(rule_id: u16, src: u32, axis: u32, now: u64) -> Verdict {
    behavioral_said(rule_id, src, axis, now, verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(src)))
}

/// The event of a behavioral rule, which says `v`: what was decided about the frame.
fn behavioral_said(rule_id: u16, src: u32, axis: u32, now: u64, v: Verdict) -> Verdict {
    // A11 corroboration (SEVERITY only): record this behavioral axis; a source corroborated
    // across >= K axes is stamped CRITICAL for the SOC. `v` stays `Observe` — behavioral is
    // observe-only by construction, and corroboration NEVER changes the wire verdict.
    crate::corroboration::corr_observe(src as u64, axis);
    let sev = if crate::corroboration::is_corroborated(src as u64) { SEV_CRIT } else { SEV_MED };
    if refire_ok(rule_id, src, now) {
        fire(rule_id, sev, v, src);
    }
    v
}

/// M2.4 / BEACON (A10 detection-half + L8 NTP exemption) — C2 beacon periodicity, with an
/// INJECTED clock (`now` in whole seconds) for deterministic proof. Fed from the connection
/// observation stream (src/dst/dst_port), NOT the drop fast-path — parity with the Linux
/// beacon tracker that runs in userspace. NTP (dst port 123) is exempt inside
/// `beacon_observe_at` (returns None here). Always `Some(Observe)` when it fires.
pub fn beacon_verdict_at(src: u32, dst: u32, dst_port: u16, now: u64) -> Option<Verdict> {
    if !crate::behavioral::beacon_observe_at(src, dst, dst_port, now) {
        return None;
    }
    Some(behavioral_verdict_at(RULE_BEACON, src, crate::corroboration::AXIS_BEACON, now))
}

/// Live-clock wrapper for the datapath (M2.4 A10/L8 wiring): same as `beacon_verdict_at`
/// but sources `now` from the real monotonic clock instead of an injected test value.
pub fn beacon_verdict(src: u32, dst: u32, dst_port: u16) -> Option<Verdict> {
    beacon_verdict_at(src, dst, dst_port, crate::behavioral::now_secs())
}

/// Rule 125 — a TLS ClientHello whose JA4 is in the signed IOC pack (observe-only, like every IOC match).
pub fn tls_ioc_verdict(src: u32) {
    let _ = behavioral_verdict(RULE_TLS_IOC, src, crate::corroboration::AXIS_REPUTATION); // audit D9: an IOC match is reputation
}

/// Rule 126 — TLS to a Shield-blocked name: DNS protection was bypassed (DoH / hard-coded IP / stale
/// answer). The rule itself decides nothing. `refused`: the device's Shield refused this hello (`ja4::record`), and the
/// event says so instead of "observed".
pub fn tls_bypass_verdict(src: u32, refused: bool) {
    let axis = crate::corroboration::AXIS_DNS; // audit D9: a DNS bypass is the DNS axis
    if refused {
        behavioral_said(RULE_TLS_BYPASS, src, axis, crate::behavioral::now_secs(), Verdict::FrameDrop);
    } else {
        let _ = behavioral_verdict(RULE_TLS_BYPASS, src, axis);
    }
}

/// Rule 124 brute force — a connection ATTEMPT (SYN-only) to an admin service; fires (observe-only) once per
/// answered burst. `brute_answer` records the server's SYN-ACK (the D3 evidence the service exists).
pub fn brute_verdict(src: u32, dst: u32, dst_port: u16) -> Option<Verdict> {
    if !crate::behavioral::brute_attempt_at(src, dst, dst_port, crate::behavioral::now_secs()) {
        return None;
    }
    Some(behavioral_verdict(RULE_BRUTE, src, crate::corroboration::AXIS_SCAN)) // audit D9: active probing of one service, not fan-out
}

/// M2.4 / LATERAL (A10 detection-half) — one internal source fanning out across many
/// distinct internal peers on admin ports. FP guards (internal→internal, distinct-peer,
/// self-conn) live in `lateral_observe`. Always `Some(Observe)` when it fires.
pub fn lateral_verdict(src: u32, dst: u32, dst_port: u16) -> Option<Verdict> {
    if !crate::behavioral::lateral_observe(src, dst, dst_port) {
        return None;
    }
    Some(behavioral_verdict(RULE_LATERAL, src, crate::corroboration::AXIS_LATERAL))
}

/// M2.4 / EXFIL — anomalous OUTBOUND (internal→external) byte volume from one source.
/// Direction + windowing guards live in `exfil_observe`. Always `Some(Observe)` when it fires.
pub fn exfil_verdict(src: u32, dst: u32, bytes: u64) -> Option<Verdict> {
    if !crate::behavioral::exfil_observe(src, dst, bytes) {
        return None;
    }
    Some(behavioral_verdict(RULE_EXFIL, src, crate::corroboration::AXIS_EXFIL))
}

/// Rule 151 (`dnswatch::reply`): a public name answered with an inside address, `addr` (0 for an IPv6 one) carried as
/// the event's destination. Behavioural: observe-only, one event per client in the cooldown; `zero` (0.0.0.0 or `::`)
/// has one per client and DAY, in a table of its own (`dnswatch::zero_due`), so that a filtering DNS service neither
/// fills the event list nor hides a home address.
pub fn dns_private_verdict(client: u32, addr: u32, zero: bool) {
    let v = verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(client));
    let now = crate::behavioral::now_secs();
    if if zero { crate::dnswatch::zero_due(client, now) } else { refire_ok(crate::dnswatch::RULE_DNS_PRIVATE, client, now) } {
        alert_forget(crate::dnswatch::RULE_DNS_PRIVATE, client); // the two cooldowns above are the limit, not `fire`'s
        crate::events::set_ctx(addr, 0);
        fire(crate::dnswatch::RULE_DNS_PRIVATE, SEV_LOW, v, client);
        crate::events::set_ctx(0, 0);
    }
}

/// Rule 118 for IPv6: the bytes a LAN device sends to a global IPv6 address, under the device's behavioural identity
/// (`srckey::v6_attrib`). Observe-only, like the IPv4 feed.
pub fn exfil_verdict6(src_id: u32, dst: &[u8; 16], bytes: u64) -> Option<Verdict> {
    if dst[0] & 0xe0 != 0x20 || !crate::behavioral::exfil_observe6(src_id, crate::srckey::v6_peer(dst), bytes) {
        return None;
    }
    Some(behavioral_verdict(RULE_EXFIL, src_id, crate::corroboration::AXIS_EXFIL))
}

/// M2.4 / DNS ANALYTICS — tunneling / DGA / high-entropy QNAME. Self-parses the frame
/// (UDP:53) and the QNAME. `None` = not DNS or a normal name; a hostile-shaped name →
/// `Some(Observe)` (detected, PASS). `src` is attributed from the frame for the SOAR alert.
pub fn dns_verdict(frame: &[u8]) -> Option<Verdict> {
    if crate::behavioral::dns_qname_anomaly(frame)? {
        // Neuro doc 105 R-119b (operator go 2026-12-14): an IPv6 query has no IPv4 source. `fire` already names the
        // device in the EVENT (audit D1, `V6_ATTR`), but the refire and corroboration keys were 0 for every IPv6
        // client: one event per cooldown for all of them together. Key them on the same device attribution. With
        // no attribution (a caller outside `with_v6_attr`) the key stays 0, as before.
        let v4 = crate::net::eth_ipv4_src(frame);
        let src = if v4 == 0 { V6_ATTR.load(core::sync::atomic::Ordering::Relaxed) } else { v4 };
        Some(behavioral_verdict(RULE_DNS, src, crate::corroboration::AXIS_DNS))
    } else {
        None // parsed as DNS but the name is normal
    }
}

/// Parity G7: a Shield query for an IOC-pack domain — `ioc_match` (rule 302's catalogue entry),
/// observe-only + refire-cooled per source (identity-based intel never drops, ADR 0023).
pub fn ioc_domain_verdict(src: u32) -> Verdict {
    behavioral_verdict(302, src, crate::corroboration::AXIS_DNS)
}

/// Audit E7 (Neuro doc 105, operator go 2026-12-14): a DNS volume finding for client `src` (rules 146 to 148, from
/// `dnswatch`). Behavioural like rule 119: observe-only, refire-cooled per (rule, client), the DNS corroboration
/// axis. True when an event was raised (not held by the refire).
#[cfg_attr(not(feature = "apmode"), allow(dead_code))]
pub fn dns_volume_verdict(rule_id: u16, src: u32) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    let held = COOL_SUPPRESSED.load(Relaxed);
    let _ = behavioral_verdict(rule_id, src, crate::corroboration::AXIS_DNS);
    COOL_SUPPRESSED.load(Relaxed) == held
}

/// Parity G8: a Shield query whose name scored as DGA / lookalike / tunnel (`dga::score`). Observe-only
/// (`dns_dga`), refire-cooled per source; the name itself is still answered normally.
pub fn shield_dga_verdict(src: u32) -> Verdict {
    behavioral_verdict(RULE_DNS, src, crate::corroboration::AXIS_DNS)
}

/// mDNS / SSDP / LLMNR and IPv6-multicast destination groups — well-known service
/// discovery a chatty-but-legit device emits; EXEMPT from the storm counter before it
/// can ever reach a drop path (ADR 0023 D13 / the matrix broadcast LEGIT row).
fn is_exempt_multicast(dst: &[u8]) -> bool {
    if dst.len() < 6 {
        return false;
    }
    // IPv6 multicast (33:33:xx:xx:xx:xx) — includes mDNSv6 (ff02::fb → 33:33:00:00:00:fb).
    if dst[0] == 0x33 && dst[1] == 0x33 {
        return true;
    }
    // IPv4 link-local multicast (01:00:5e:..): mDNS .fb, LLMNR .fc, SSDP .fa.
    if dst[0] == 0x01 && dst[1] == 0x00 && dst[2] == 0x5e {
        let g = [dst[3], dst[4], dst[5]];
        return g == [0x00, 0x00, 0xfb] || g == [0x00, 0x00, 0xfc] || g == [0x7f, 0xff, 0xfa];
    }
    false
}

/// DET-6 — a view of one VERIFIED + JIT-compiled live rule, for the boot-time
/// JIT<->interpreter differential self-test. `jit` is the native entry VA already
/// published by `init()` (reused, NOT recompiled — no extra exec pages).
#[cfg(not(feature = "cm5"))]
#[derive(Clone, Copy)]
pub struct JittedRule {
    pub name: &'static str,
    pub prog: &'static [u64],
    pub min_len: u64,
    pub jit: usize,
}

/// DET-6 — enumerate EVERY verified + JIT-compiled rule across the L4/L2/TCP
/// corpora into `out`, returning the count. The FLOW corpus is deliberately
/// excluded: its rules use the `CALL` helper (opcode 0x85) which the JIT rejects
/// (`compile` -> None => `jit == 0`), so they run interpreter-only and there is no
/// native codegen to cross-check. The `jit != 0` guard below also excludes any
/// such interpreter-only rule regardless of tier. MUST be called after `init()`.
#[cfg(not(feature = "cm5"))]
pub fn jitted_rules(out: &mut [JittedRule]) -> usize {
    let mut k = 0usize;
    let sets: [(&[Rule], *mut RState, &AtomicUsize); 3] = [
        (RULES, addr_of_mut!(RSTATE).cast::<RState>(), &NRULES),
        (L2_RULES, addr_of_mut!(RSTATE_L2).cast::<RState>(), &NRULES_L2),
        (TCP_RULES, addr_of_mut!(RSTATE_TCP).cast::<RState>(), &NRULES_TCP),
    ];
    for (rules, state, n) in sets {
        let cnt = n.load(Ordering::Relaxed).min(rules.len());
        for i in 0..cnt {
            let st = rstate(state, i);
            if st.verified && st.jit != 0 && k < out.len() {
                out[k] = JittedRule {
                    name: rules[i].name,
                    prog: rules[i].prog,
                    min_len: st.min_len,
                    jit: st.jit,
                };
                k += 1;
            }
        }
    }
    k
}

/// How many rules are active (verified) across all tiers — for the boot report.
pub fn active() -> usize {
    let a = (0..NRULES.load(Ordering::Relaxed))
        .filter(|&i| rstate(addr_of_mut!(RSTATE).cast::<RState>(), i).verified).count();
    let b = (0..NRULES_L2.load(Ordering::Relaxed))
        .filter(|&i| rstate(addr_of_mut!(RSTATE_L2).cast::<RState>(), i).verified).count();
    let c = (0..NRULES_TCP.load(Ordering::Relaxed))
        .filter(|&i| rstate(addr_of_mut!(RSTATE_TCP).cast::<RState>(), i).verified).count();
    let d = (0..NRULES_FLOW.load(Ordering::Relaxed))
        .filter(|&i| rstate(addr_of_mut!(RSTATE_FLOW).cast::<RState>(), i).verified).count();
    a + b + c + d
}

/// `[P-ps30]` — Spectre-v1 barriers on the BPF bounds checks (PS-30): `spec::sel_ge` selects by CMP + CSEL + CSDB
/// (taken at equality, refused one below, unsigned at the extremes); a rule whose min_len exceeds the sink stays off
/// the JIT; a JIT'd rule fed the sink (the refused-length path) reads only zeros and returns; the interpreter's masked
/// loads still read the right bytes and still refuse one byte past the end.
pub fn spec_selftest() -> bool {
    use crate::bpf::{insn, run, INVALID};
    use arch_aarch64::spec::sel_ge;
    let sel = sel_ge(7, 10, 10, 9) == 7 && sel_ge(7, 9, 10, 9) == 9 && sel_ge(7, u64::MAX, 0, 9) == 7 && sel_ge(7, 0, 1, 9) == 9;
    let bound = jit_ok(crate::packet::FRAME_SZ as u64) && !jit_ok(crate::packet::FRAME_SZ as u64 + 1);
    // r0 = byte[3]; exit — min_len 4
    let prog = [insn(0x71, 0, 1, 3, 0), insn(0x95, 0, 0, 0, 0)];
    let min = crate::bpf::verify_prevail(&prog).unwrap_or(0);
    let interp = run(&prog, [1u8, 2, 3, 0x5a].as_ptr(), 4) == 0x5a && run(&prog, [1u8, 2, 3].as_ptr(), 3) == INVALID;
    let sink = match arch_aarch64::bpf_jit::compile(&prog) {
        Some(va) => {
            let f: extern "C" fn(*const u8) -> u64 = unsafe { core::mem::transmute::<usize, extern "C" fn(*const u8) -> u64>(va) };
            let short = [0xffu8; 2];
            let p = sel_ge(short.as_ptr() as u64, short.len() as u64, min, spec_sink());
            p == spec_sink() && f(p as *const u8) == 0
        }
        None => false,
    };
    let pass = sel && bound && min == 4 && interp && sink;
    arch_aarch64::_print(format_args!(
        " [P-ps30] {} — Spectre-v1 barriers on the BPF bounds checks: CMP+CSEL+CSDB select (equal taken, one below refused, unsigned extremes)={} | rule longer than the sink stays off the JIT={} | refused length gives the JIT the zero sink, reads zeros={} | interpreter masked loads read the byte + refuse one past the end={} (min_len {})\n",
        if pass { "PASS" } else { "FAIL" }, sel, bound, sink, interp, min));
    pass
}

/// `[P8-JIT-CALL]` — the JIT's BPF CALL support, differential against the interpreter (QEMU + metal):
/// (1) `ip-blocklist` (helper 2) over 4096 frames — listed / unlisted sources, non-IPv4; (2) `syn-flood-per-src`
/// (helper 1, stateful) — the same verdict sequence across the rate limit from a fresh key on each side;
/// (3) register preservation — R3..R9 set, a CALL, then summed: 42 on both; (4) plain `compile` still declines.
pub fn jit_call_selftest() -> bool {
    use crate::bpf::{insn, run, IP_BLOCKLIST, SYN_LIMIT, TCP_SYN_FLOOD_SRC};
    let comp = |p: &[u64]| arch_aarch64::bpf_jit::compile_with_helper(p, crate::ratelimit::call_helper_c as *const () as usize, crate::ratelimit::JIT_HELPERS);
    let call = |va: usize, f: &[u8]| -> u64 {
        let fun: extern "C" fn(*const u8) -> u64 = unsafe { core::mem::transmute::<usize, extern "C" fn(*const u8) -> u64>(va) };
        fun(f.as_ptr())
    };
    let mut f = [0u8; 64];
    let ipv4 = |f: &mut [u8; 64], src: [u8; 4], proto: u8, flags: u8| {
        f.fill(0);
        f[12] = 0x08;
        f[14] = 0x45;
        f[23] = proto;
        f[26..30].copy_from_slice(&src);
        f[47] = flags;
    };
    // (1) blocklist
    let mut bl_ok = false;
    let mut bl_mis = 0u32;
    let mut bl_hits = 0u32;
    if let Some(va) = comp(&IP_BLOCKLIST) {
        bl_ok = true;
        for i in 0u32..4096 {
            let b = (i & 0xff) as u8;
            let src = match i % 5 {
                0 => [192, 0, 2, b],
                1 => [10, 66, 66, b],
                2 => [203, 0, 113, b],
                3 => [100, 64, (i >> 8) as u8, b],
                _ => [b, (i >> 8) as u8, 7, 9],
            };
            ipv4(&mut f, src, 6, 0x10);
            if i % 97 == 0 {
                f[12] = 0x08;
                f[13] = 0x06; // ARP: the no-call path
            }
            let (j, r) = (call(va, &f), run(&IP_BLOCKLIST, f.as_ptr(), f.len()));
            bl_hits += (r == crate::bpf::DROP) as u32;
            if j != r {
                bl_mis += 1;
            }
        }
    }
    // (2) per-source SYN flood: interpreter on key A, JIT on key B, same sequence
    let mut syn_ok = false;
    let mut syn_mis = 0u32;
    let mut drops = 0u32;
    if let Some(va) = comp(&TCP_SYN_FLOOD_SRC) {
        syn_ok = true;
        let n = SYN_LIMIT as usize + 20;
        let mut seq = [0u64; 512];
        ipv4(&mut f, [100, 127, 1, 1], 6, 0x02);
        for v in seq.iter_mut().take(n) {
            *v = run(&TCP_SYN_FLOOD_SRC, f.as_ptr(), f.len());
        }
        ipv4(&mut f, [100, 127, 1, 2], 6, 0x02);
        for v in seq.iter().take(n) {
            let j = call(va, &f);
            drops += (j == crate::bpf::DROP) as u32;
            syn_mis += (j != *v) as u32;
        }
    }
    // (2b) regression: a flooder on a busy LAN. The slot used to be the FIRST octet, so 10.0.0.10's SYNs reset
    // 10.0.0.66's count and the per-source limiter never tripped. Now it must.
    let mut busy_drops = 0u32;
    for k in 0..(SYN_LIMIT as u32 + 40) {
        ipv4(&mut f, [10, 0, 0, 66], 6, 0x02);
        busy_drops += (run(&TCP_SYN_FLOOD_SRC, f.as_ptr(), f.len()) == crate::bpf::DROP) as u32;
        if k % 4 == 0 {
            ipv4(&mut f, [10, 0, 0, 10], 6, 0x02);
            let _ = run(&TCP_SYN_FLOOD_SRC, f.as_ptr(), f.len());
        }
    }
    // (3) register preservation across CALL
    let prog: [u64; 18] = [
        insn(0xb7, 3, 0, 0, 3),
        insn(0xb7, 4, 0, 0, 4),
        insn(0xb7, 5, 0, 0, 5),
        insn(0xb7, 6, 0, 0, 6),
        insn(0xb7, 7, 0, 0, 7),
        insn(0xb7, 8, 0, 0, 8),
        insn(0xb7, 9, 0, 0, 9),
        insn(0xb7, 1, 0, 0, 0),
        insn(0xb7, 2, 0, 0, 0),
        insn(0x85, 0, 0, 0, crate::ratelimit::HELPER_IP_BLOCKED as i32),
        insn(0x0f, 0, 3, 0, 0),
        insn(0x0f, 0, 4, 0, 0),
        insn(0x0f, 0, 5, 0, 0),
        insn(0x0f, 0, 6, 0, 0),
        insn(0x0f, 0, 7, 0, 0),
        insn(0x0f, 0, 8, 0, 0),
        insn(0x0f, 0, 9, 0, 0),
        insn(0x95, 0, 0, 0, 0),
    ];
    let interp = run(&prog, f.as_ptr(), f.len());
    let regs = comp(&prog).map(|va| call(va, &f));
    let regs_ok = interp == 42 && regs == Some(42);
    // (4) the call-less entry point still declines CALL; a helper outside the allowlist declines too
    let declines = arch_aarch64::bpf_jit::compile(&TCP_SYN_FLOOD_SRC).is_none()
        && arch_aarch64::bpf_jit::compile_with_helper(&IP_BLOCKLIST, crate::ratelimit::call_helper_c as *const () as usize, 1 << crate::ratelimit::HELPER_SYN_RATE_OVER).is_none();
    let pass = bl_ok && bl_mis == 0 && bl_hits > 0 && syn_ok && syn_mis == 0 && drops > 0 && busy_drops > 0 && regs_ok && declines;
    arch_aarch64::_print(format_args!(
        " [P8-JIT-CALL] {} — BPF CALL in the JIT (scalar helpers 1/2, x1..x10 preserved, frame per calling rule): ip-blocklist 4096 frames {} mismatches ({} listed) | syn-flood-per-src {} SYNs {} mismatches ({} over the limit) | busy-LAN flooder trips the limiter ({} drops) | registers across CALL interp={} jit={:?} | call-less compile + off-allowlist helper decline={}\n",
        if pass { "PASS" } else { "FAIL" }, bl_mis, bl_hits, SYN_LIMIT as u32 + 20, syn_mis, drops, busy_drops, interp, regs, declines
    ));
    pass
}

/// `[P-lateral6]` — IPv6 lateral movement between LAN devices is detected under their IPv4 leases.
pub fn lateral6_selftest() -> bool {
    fn syn6(dport: u16, d: u8) -> [u8; 74] {
        let mut f = [0u8; 74];
        f[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, d]);
        f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x50]);
        f[12..14].copy_from_slice(&[0x86, 0xdd]);
        f[14] = 0x60;
        f[18..20].copy_from_slice(&20u16.to_be_bytes()); // payload length
        f[20] = 6; // TCP
        f[21] = 64;
        f[22..24].copy_from_slice(&[0xfe, 0x80]);
        f[37] = 0x50;
        f[38..40].copy_from_slice(&[0xfe, 0x80]);
        f[53] = d;
        f[54..56].copy_from_slice(&49152u16.to_be_bytes());
        f[56..58].copy_from_slice(&dport.to_be_bytes());
        f[66] = 0x50; // data offset 5
        f[67] = 0x02; // SYN
        f
    }
    let src = u32::from_be_bytes([10, 99, 0, 50]);
    // an SMB sweep over IPv6 to 8 devices: fires once more than LATERAL_THRESHOLD peers were touched
    let mut fired = false;
    for d in 0..8u8 {
        fired |= lateral_observe6(&syn6(445, 0x60 + d), src, u32::from_be_bytes([10, 99, 0, 60 + d]));
    }
    // a device talking SMB to ONE file server over IPv6, many times: never lateral
    let one = u32::from_be_bytes([10, 99, 0, 51]);
    let quiet = (0..8).all(|_| !lateral_observe6(&syn6(445, 0x70), one, u32::from_be_bytes([10, 99, 0, 70])));
    // a web port is not a lateral-movement port; unknown leases are skipped
    let web = !lateral_observe6(&syn6(443, 0x71), u32::from_be_bytes([10, 99, 0, 52]), u32::from_be_bytes([10, 99, 0, 71]))
        && !lateral_observe6(&syn6(445, 0x72), 0, u32::from_be_bytes([10, 99, 0, 72]));
    // Neuro doc 119: Telnet (23, 2323) and the Android debug port (5555) count like the other remote-access ports;
    // a sweep of 8 inside devices on each raises the finding, the same sweep on 8080 does not.
    let sweep4 = |port: u16, n: u8| (0..8u8).fold(false, |f, d| f | crate::behavioral::lateral_observe(u32::from_be_bytes([10, 99, 3, n]), u32::from_be_bytes([10, 99, 3, 100 + d]), port));
    let bot_ports = sweep4(23, 1) && sweep4(2323, 2) && sweep4(5555, 3) && !sweep4(8080, 4);
    let pass = fired && quiet && web && bot_ports;
    arch_aarch64::_print(format_args!(
        " [P-lateral6] {} — IPv6 lateral movement between LAN devices (station relay, G36): an SMB sweep over IPv6 to 8 devices raises the lateral finding under the sender's IPv4 lease={} ; repeated SMB to one file server stays quiet={} ; a web port / an unknown lease never counts={} ; IPv4 sweeps on 23, 2323 and 5555 raise it and one on 8080 does not={} (observe-only)\n",
        if pass { "PASS" } else { "FAIL" }, fired, quiet, web, bot_ports));
    pass
}


// ---- R-M3 (Neuro doc 60, DET-01 proposal 1): rule 121 learns the incumbent router per port ----
//
// Rule 121 used to alert on EVERY RA, so the household's own router raised one event per RA interval forever (DET-01:
// 756 alerts in 24 h; doc 60: 50 on Mirai's network). The routers a port has seen are remembered (`RA_ROUTERS`):
// - the first router with lifetime > 0 on a port becomes the INCUMBENT: one alert at first sight, then silent;
// - a router advertising lifetime 0 (prefixes / routes only, e.g. a Thread border router; RFC 4861 §4.2) alerts once
//   at first sight (visibility), then silent;
// - a SECOND router with lifetime > 0 while the incumbent is live is a CHALLENGER: it alerts on every RA (with the
//   normal 60 s dedup) — that is the rogue-router case the rule exists for;
// - a challenger becomes the incumbent only once the old incumbent has expired (2 x its lifetime, at least 30 min).
// Observation only: the wire verdict is unchanged (Observe on an uplink, the A9 FrameDrop on an access port, which
// always alerts).

#[derive(Clone, Copy)]
struct RaRouter {
    port: u64,
    mac: u64,
    expires: u64,
    kind: u8, // 0 = free, 1 = incumbent, 2 = info (lifetime 0), 3 = challenger
}
const RA_ROUTER_N: usize = 8;
static mut RA_ROUTERS: [RaRouter; RA_ROUTER_N] = [RaRouter { port: 0, mac: 0, expires: 0, kind: 0 }; RA_ROUTER_N];
const RA_INCUMBENT_MIN_HOLD: u64 = 1800;
const RA_INFO_HOLD: u64 = 3600;

fn ra_hold(lifetime: u16) -> u64 {
    if lifetime == 0 { RA_INFO_HOLD } else { (2 * lifetime as u64).max(RA_INCUMBENT_MIN_HOLD) }
}

/// Whether an uplink RA from `mac` (its `mac_hash`) on `port` raises rule 121. `now` in seconds. Single writer (the
/// classify path on core 0), so the table needs no lock.
pub fn ra_alert_at(port: u64, mac: u64, lifetime: u16, now: u64) -> bool {
    let t = unsafe { &mut *addr_of_mut!(RA_ROUTERS) };
    for r in t.iter_mut() {
        if r.kind != 0 && now >= r.expires {
            r.kind = 0;
        }
    }
    let incumbent_live = |t: &[RaRouter; RA_ROUTER_N], except: u64| t.iter().any(|r| r.kind == 1 && r.port == port && r.mac != except);
    if let Some(i) = t.iter().position(|r| r.kind != 0 && r.port == port && r.mac == mac) {
        let other = incumbent_live(t, mac);
        let r = &mut t[i];
        r.expires = now + ra_hold(lifetime);
        return match (r.kind, lifetime) {
            (1, _) => false,
            (2, 0) => false,
            (3, 0) => false, // a challenger that stopped claiming the default route: no longer a contender
            _ if other => {
                r.kind = 3;
                true
            }
            (3, _) => {
                r.kind = 1; // the old incumbent expired: the challenger is now the established router
                false
            }
            _ => {
                r.kind = 1; // an info-only router started announcing the default route with no incumbent: first sight
                true
            }
        };
    }
    let kind = if lifetime == 0 { 2 } else if incumbent_live(t, mac) { 3 } else { 1 };
    // a free slot, else the entry expiring first (at worst a forgotten router alerts once more)
    let i = t.iter().position(|r| r.kind == 0).unwrap_or_else(|| (0..RA_ROUTER_N).min_by_key(|&i| t[i].expires).unwrap_or(0));
    t[i] = RaRouter { port, mac, expires: now + ra_hold(lifetime), kind };
    true
}

/// Forget every learned router (detbench replays and self-tests start clean).
#[allow(dead_code)] // detbench + the netsvc self-test only
pub fn ra_router_reset() {
    unsafe { *addr_of_mut!(RA_ROUTERS) = [RaRouter { port: 0, mac: 0, expires: 0, kind: 0 }; RA_ROUTER_N] };
}

// ---- R-M1 (Neuro doc 60): victim-keyed flood detection, observe-only ----

/// Half-open SYN flood on one victim service (many SYNs to one (host, port), few completed handshakes).
pub const RULE_SYN_VICTIM: u16 = 130;
/// UDP reflection / amplification flood (one victim flooded from a reflection-prone service port, or one device
/// multicasting SSDP / WS-Discovery at storm rate).
pub const RULE_UDP_REFLECT: u16 = 131;

/// A pure SYN from `src` to (`dst`, `dport`). Observe-only (FindingClass::Behavioral): the victim's own legit
/// clients share the key, so this can never drop (ADR 0023). One event per victim per behavioural cooldown, attributed
/// to the SYN's source (the event's dst / dport name the victim).
pub fn victim_syn_verdict(src: u32, dst: u32, dport: u16) -> Option<Verdict> {
    victim_syn_verdict_at(src, dst, dport, crate::behavioral::now_secs())
}

pub fn victim_syn_verdict_at(src: u32, dst: u32, dport: u16, now: u64) -> Option<Verdict> {
    if dst == 0 || crate::ratelimit::is_local_ip(src) || !crate::ratelimit::victim_syn_at(dst, dport, now) {
        return None;
    }
    if !refire_ok(RULE_SYN_VICTIM, dst, now) {
        return None;
    }
    let v = verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(src));
    fire(RULE_SYN_VICTIM, SEV_HIGH, v, src);
    Some(v)
}

/// An ACK (no SYN) to (`dst`, `dport`): credits the victim meter (a completed / live connection).
pub fn victim_ack(dst: u32, dport: u16) {
    crate::ratelimit::victim_ack_at(dst, dport, crate::behavioral::now_secs());
}

/// A UDP frame from `src`:`sport` to `dst`. Observe-only, like rule 130.
pub fn udp_reflect_verdict(src: u32, dst: u32, sport: u16) -> Option<Verdict> {
    udp_reflect_verdict_at(src, dst, sport, crate::behavioral::now_secs())
}

pub fn udp_reflect_verdict_at(src: u32, dst: u32, sport: u16, now: u64) -> Option<Verdict> {
    // dst == 0: not an IPv4 frame (no victim address to key on) — IPv6 is out of scope here
    if dst == 0 || src == 0 || !crate::ratelimit::is_reflect_port(sport) || crate::ratelimit::is_local_ip(src) || !crate::ratelimit::reflect_at(src, dst, now) {
        return None;
    }
    let key = if dst >> 28 == 0xE { src } else { dst };
    if !refire_ok(RULE_UDP_REFLECT, key, now) {
        return None;
    }
    let v = verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(src));
    fire(RULE_UDP_REFLECT, SEV_MED, v, src);
    Some(v)
}

/// UDP flood from one LAN source (Neuro doc 62 R-M1; operator go 2026-11-30). Enforced since 2026-12-01: two tiers
/// (alert at the validated level, cap only near the hardware's measured limit).
pub const RULE_UDP_FLOOD: u16 = 132;
/// One-port horizontal sweep (Neuro doc 62 R-M4; operator go 2026-11-30). Observe-only.
pub const RULE_PORT_SWEEP: u16 = 133;

/// A UDP frame `src` -> `dst` of `len` bytes. Outbound from a LAN device to a non-LAN address feeds rule 132; a frame
/// to a LAN device credits its replies. Rule 132 alerts at the ALERT tier and, at the ENFORCE tier (operator
/// 2026-12-01), caps the source: frames over the per-second cap get a self-reverting `RateLimit`
/// (FindingClass::FloodRate through `shed_verdict` — a genuine outbound flood, the one drop ADR 0023 allows; the mgmt
/// floor still passes). Alerts at detection, when the cap starts, then every `UDP_FLOOD_REALERT_SECS` with duration.
pub fn udp_flood_verdict(src: u32, dst: u32, len: usize) -> Option<Verdict> {
    // multicast (224/4), reserved 240/4 and limited broadcast are not a conversation with an internet host: IPTV,
    // NDI / Dante audio or a camera's multicast RTP at high rate must never look like a flood
    if dst >> 28 >= 0xE {
        return None;
    }
    let now = crate::behavioral::now_secs();
    let (src_lan, dst_lan) = (crate::net::is_lan_v4(src), crate::net::is_lan_v4(dst));
    if dst_lan && !src_lan {
        crate::ratelimit::udp_flood_reply_at(dst, now);
        return None;
    }
    if !src_lan || crate::ratelimit::is_local_ip(src) || crate::ratelimit::is_local_ip(dst) {
        return None;
    }
    // R-M6 (operator-approved via Neuro doc 65): LAN-to-LAN unicast is metered on its own ALERT-only table, and the
    // frame credits the receiver's own LAN flow as a reply; it can never be capped (no verdict is returned).
    if dst_lan {
        // review 2026-12-02: a subnet-directed broadcast (x.y.z.255) or network address (x.y.z.0) is not a unicast
        // conversation (game / discovery / NetBIOS broadcast): never metered. This table is alert-only, so the
        // conservative /24 reading can only miss an alert on a real .255 host of a wider LAN, never drop a frame.
        if !lan_unicast(dst) {
            return None;
        }
        crate::ratelimit::udp_flood_lan_reply_at(dst, now);
        let st = crate::ratelimit::udp_flood_lan_step(src, now, len);
        if st.tripped || st.realert {
            let (b, d) = (src.to_be_bytes(), dst.to_be_bytes());
            arch_aarch64::_print(format_args!(
                " [RULE-132] LAN-to-LAN UDP flood from {}.{}.{}.{} to {}.{}.{}.{} {} after {} s (observe-only)\n",
                b[0], b[1], b[2], b[3], d[0], d[1], d[2], d[3], if st.tripped { "detected" } else { "still going" }, st.duration
            ));
            fire(RULE_UDP_FLOOD, SEV_MED, Verdict::Observe, src);
        }
        return None;
    }
    let st = crate::ratelimit::udp_flood_step(src, now, len);
    if st.tripped || st.realert || st.capped_now {
        let b = src.to_be_bytes();
        let what = if st.capped_now { "over the enforce tier: CAPPED" } else if st.tripped { "detected" } else { "still going" };
        arch_aarch64::_print(format_args!(
            " [RULE-132] UDP flood from {}.{}.{}.{} {} after {} s (cap {} frames/s, {} B/s, self-reverting)\n",
            b[0], b[1], b[2], b[3], what, st.duration, crate::ratelimit::UDP_FLOOD_CAP_PPS, crate::ratelimit::UDP_FLOOD_CAP_BPS
        ));
        fire(RULE_UDP_FLOOD, SEV_MED, Verdict::RateLimit { over_limit: false }, src);
    }
    if st.over_cap {
        return Some(shed_verdict(RULE_UDP_FLOOD, src, true));
    }
    None
}

/// Neuro doc 94 R-M9: flagless TCP at flood rate from one source. Rule 201's shape is right for both a NULL scan and
/// a flood of flagless packets (CICIoT2023's TCP floods), but "TCP NULL scan" misleads an operator about the second.
/// Past `FLAGLESS_FLOOD_PER_WIN` matches in `FLAGLESS_WIN_SECS` the same match is reported as rule 134. Only the
/// name changes: the verdict is rule 201's (ScanShape, observe on the wire).
pub const RULE_FLAGLESS_FLOOD: u16 = 134;
/// 200 flagless segments per second from one source, sustained over the window: well past a NULL scan's pace at
/// nmap's default timing; a flood runs at thousands.
const FLAGLESS_FLOOD_PER_WIN: u64 = 2000;
const FLAGLESS_WIN_SECS: u64 = 10;
static FLAGLESS: crate::ratelimit::VictimMeter<64> = crate::ratelimit::VictimMeter::new();

/// The id a rule-201 match is reported under: 134 once its source is past the flood rate, else 201. Any other id
/// is returned unchanged.
pub fn flagless_name(id: u16, src: u32) -> u16 {
    if id != 201 || src == 0 {
        return id;
    }
    let (n, _) = FLAGLESS.bump_at(src as u64 | 1 << 40, 0, crate::behavioral::now_secs(), FLAGLESS_WIN_SECS);
    if n > FLAGLESS_FLOOD_PER_WIN { RULE_FLAGLESS_FLOOD } else { id }
}

/// Neuro doc 94 R-M8 (operator go 2026-12-08): a packet flood toward one LAN host, protocol-blind. Observe-only.
pub const RULE_VICTIM_FLOOD: u16 = 135;

/// Rule 135 on one IPv4 frame (normalized: the IPv4 header at offset 14). A LAN source's frame marks its
/// conversation; a frame to a LAN unicast host outside every conversation that host spoke in counts toward the
/// host's per-second level. The verdict is always Observe: this never drops, and `None` means nothing fired.
pub fn victim_flood_observe(nframe: &[u8], src: u32, dst: u32, now: u64) -> Option<Verdict> {
    if nframe.len() < 34 || dst == 0 {
        return None;
    }
    let ihl = ((nframe[14] & 15) as usize) * 4;
    let proto = nframe[23];
    let frag_off = u16::from_be_bytes([nframe[20], nframe[21]]) & 0x1FFF;
    let (mut sp, mut dp) = (0u16, 0u16);
    if frag_off == 0 && (proto == crate::net::IPPROTO_TCP || proto == crate::net::IPPROTO_UDP) && nframe.len() >= 14 + ihl + 4 {
        sp = u16::from_be_bytes([nframe[14 + ihl], nframe[15 + ihl]]);
        dp = u16::from_be_bytes([nframe[16 + ihl], nframe[17 + ihl]]);
    }
    if src != 0 && crate::net::is_lan_v4(src) {
        // what the host initiates marks the pair; a reaction (RST, ICMP echo reply or error) marks nothing
        let first = (frag_off == 0).then(|| nframe.get(14 + ihl).copied()).flatten();
        let tcp_flags = (proto == crate::net::IPPROTO_TCP && frag_off == 0).then(|| nframe.get(14 + ihl + 13).copied()).flatten();
        let (reaction, initiates) = match proto {
            crate::net::IPPROTO_TCP => (tcp_flags.is_some_and(|f| f & 0x04 != 0), tcp_flags.is_some_and(|f| f & 0x12 == 0x02)),
            crate::net::IPPROTO_UDP => (false, true),
            1 => (first != Some(8), first == Some(8)),
            _ => (false, false),
        };
        if !reaction {
            crate::ratelimit::conv_sent_at(src, dst, proto, sp, dp, initiates, now);
        }
    }
    // the device's own addresses are not a LAN host here: with a private WAN address (a bench or a carrier NAT), the
    // replies of every download would look outside a conversation the device never marks for itself
    if !crate::net::is_lan_v4(dst) || !lan_unicast(dst) || crate::ratelimit::is_local_ip(dst)
        || crate::ratelimit::conv_answered_at(dst, src, proto, dp, sp, now) {
        return None;
    }
    // audit D6 (2026-12-09): `>=`, not `==` - the run counter passes VFLOOD_SECS once, so a flood that outlived the
    // refire cooldown never alerted again; now it re-alerts once per cooldown while it lasts
    if crate::ratelimit::vflood_at(dst, now) < crate::ratelimit::VFLOOD_SECS || !refire_ok(RULE_VICTIM_FLOOD, dst, now) {
        return None;
    }
    let d = dst.to_be_bytes();
    arch_aarch64::_print(format_args!(
        " [RULE-135] packet flood toward {}.{}.{}.{}: over {} frames/s outside any conversation it spoke in, {} s running (observe-only)\n",
        d[0], d[1], d[2], d[3], crate::ratelimit::VFLOOD_PPS, crate::ratelimit::VFLOOD_SECS
    ));
    // audit D6: the event's source is the sender of the frame that crossed the level (the victim is its destination,
    // the event's dst column, set by `packet::classify`); it used to name the victim as the source, so the victim collected the threat score
    fire(RULE_VICTIM_FLOOD, SEV_MED, Verdict::Observe, if src != 0 { src } else { dst });
    Some(Verdict::Observe)
}

/// A pure SYN `src` -> (`dst`, `dport`): rule 133's sweep meter. Observe-only.
pub fn sweep_observe(src: u32, dst: u32, dport: u16) -> Option<Verdict> {
    let now = crate::behavioral::now_secs();
    if crate::ratelimit::is_local_ip(src) {
        return None;
    }
    slow_sweep_observe(src, dst, dport, now);
    if !crate::ratelimit::sweep_syn_at(src, dst, dport, now) {
        return None;
    }
    if !refire_ok(RULE_PORT_SWEEP, src, now) {
        return None;
    }
    let v = verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(src));
    fire(RULE_PORT_SWEEP, SEV_MED, v, src);
    Some(v)
}

/// Rule 150 (Neuro doc 111, operator go 2026-12-26): the slow tier of rule 133, a LAN source that contacted
/// `SLOW_DISTINCT` public addresses on one port in `SLOW_WINDOW_SECS` without an answer. An event and nothing else:
/// the verdict is `Observe` by construction (not through `verdict::decide`), so no confidence or repeat can turn it
/// into a limit or a quarantine, and it has no caller that reads a result.
fn slow_sweep_observe(src: u32, dst: u32, dport: u16, now: u64) {
    // a frame known to have come in on the WAN side is never counted, whatever its source address says
    if crate::packet::ingress_side() == Some(false) || !crate::net::is_lan_v4(src) || !crate::ratelimit::slow_public(dst) || !crate::ratelimit::slow_syn_at(src, dst, dport, now) {
        return;
    }
    if refire_ok(RULE_SLOW_SWEEP, src, now) {
        fire(RULE_SLOW_SWEEP, SEV_LOW, Verdict::Observe, src);
    }
}
pub const RULE_SLOW_SWEEP: u16 = 150;

/// R-M6's meter takes LAN unicast only: a /24 network (x.y.z.0) or subnet-directed broadcast (x.y.z.255) address is
/// not one host's conversation (review 2026-12-02).
fn lan_unicast(dst: u32) -> bool {
    !matches!(dst & 0xFF, 0 | 0xFF)
}

/// `[P-slowsweep]`: rule 150's counter on a synthetic clock (part of `[P-rm4]`).
fn slow_sweep_selftest() -> bool {
    use crate::ratelimit as rl;
    use core::sync::atomic::Ordering::Relaxed;
    let dev = 0x0A63_0042u32;
    let t0 = 3_000_000u64;
    let addr = |i: u32| 0x2D00_0000 + i * 7919;
    // one address every 12 s on port 25: far under rule 133's 64 in 60 s, over rule 150's 32 in 600 s
    rl::sweep_reset();
    let (mut slow_at, mut fast) = (0u32, false);
    for i in 0..45u32 {
        let now = t0 + i as u64 * 12;
        fast |= rl::sweep_syn_at(dev, addr(i), 25, now);
        if rl::slow_syn_at(dev, addr(i), 25, now) && slow_at == 0 {
            slow_at = i + 1;
        }
    }
    let fires = (rl::SLOW_DISTINCT..=rl::SLOW_DISTINCT + 4).contains(&slow_at) && !fast; // a hashed map: a few collisions
    // one event per window: the further addresses of the same window raise nothing
    let once = !(45..60u32).any(|i| rl::slow_syn_at(dev, addr(i), 25, t0 + 45 * 12 + i as u64));
    // answered destinations do not count, and one answer clears the address in both tables
    rl::sweep_reset();
    let mut answered = false;
    for i in 0..200u32 {
        answered |= rl::slow_syn_at(dev, addr(i), 443, t0 + i as u64);
        rl::sweep_answer(addr(i), 443, dev);
    }
    // a new window starts the count again: 20 addresses, 601 s later 20 more, no event
    rl::sweep_reset();
    let mut windowed = false;
    for i in 0..20u32 {
        windowed |= rl::slow_syn_at(dev, addr(i), 6667, t0);
    }
    for i in 20..40u32 {
        windowed |= rl::slow_syn_at(dev, addr(i), 6667, t0 + rl::SLOW_WINDOW_SECS + 1);
    }
    // a colliding (source, port): a holder with fewer than SLOW_TAKEOVER addresses gives its slot up, a holder with
    // that many keeps it (the newcomer's SYNs are counted as skipped), and a holder that raised its event keeps it
    rl::sweep_reset();
    let s = rl::slow_slot(dev, 25);
    let other = (1..100_000u32).map(|i| dev + i).find(|&o| rl::slow_slot(o, 25) == s).unwrap_or(0);
    for i in 0..rl::SLOW_TAKEOVER - 1 {
        let _ = rl::slow_syn_at(dev, addr(i), 25, t0);
    }
    let _ = rl::slow_syn_at(other, addr(900), 25, t0 + 1);
    let taken = rl::SLOW_TAKEN.load(Relaxed) == 1 && rl::SLOW_SKIPPED.load(Relaxed) == 0;
    rl::sweep_reset();
    for i in 0..rl::SLOW_TAKEOVER {
        let _ = rl::slow_syn_at(dev, addr(i), 25, t0);
    }
    for i in 0..3u32 {
        let _ = rl::slow_syn_at(other, addr(900 + i), 25, t0 + 1);
    }
    let mut kept_at = 0u32;
    for i in rl::SLOW_TAKEOVER..45 {
        if rl::slow_syn_at(dev, addr(i), 25, t0 + 2) && kept_at == 0 {
            kept_at = i + 1;
        }
    }
    let _ = rl::slow_syn_at(other, addr(903), 25, t0 + 3); // the holder has raised its event: still not taken
    let kept = other != 0 && rl::SLOW_TAKEN.load(Relaxed) == 0 && rl::SLOW_SKIPPED.load(Relaxed) == 4 && (rl::SLOW_DISTINCT..=rl::SLOW_DISTINCT + 4).contains(&kept_at);
    // after the window the colliding pair gets the slot
    let _ = rl::slow_syn_at(other, addr(904), 25, t0 + rl::SLOW_WINDOW_SECS + 2);
    let freed = rl::SLOW_SKIPPED.load(Relaxed) == 4 && rl::SLOW_TAKEN.load(Relaxed) == 0;
    // the direction filter: public destinations only
    let filter = rl::slow_public(0x2D00_0001)
        && ![0x0A00_0001u32, 0xAC10_0001, 0xC0A8_0101, 0x6440_0001, 0x7F00_0001, 0xA9FE_0101, 0xE000_00FB, 0xFFFF_FFFF, 0x0000_0001].iter().any(|&a| rl::slow_public(a));
    rl::sweep_reset();
    let pass = fires && once && !answered && !windowed && taken && kept && freed && filter;
    arch_aarch64::_print(format_args!(
        " [P-slowsweep] {} — Neuro doc 111, rule 150 (event only): one address every 12 s on one port raises the event at address {} (limit {}, window {} s) while rule 133 stays silent {} | one event per window {} | 200 answered destinations never {} | a new window starts the count again {} | a colliding (source, port) takes a slot holding under {} addresses {}, waits for a fuller or fired one (4 SYNs counted as skipped, the holder still alerts at {}) {}, and gets it after the window {} | public destinations only {}\n",
        if pass { "PASS" } else { "FAIL" }, slow_at, rl::SLOW_DISTINCT, rl::SLOW_WINDOW_SECS, !fast, once, !answered, !windowed, rl::SLOW_TAKEOVER, taken, kept_at, kept, freed, filter
    ));
    pass
}

/// `[P-rm4]`: rules 132 / 133 on a synthetic clock, and the inbound-only port blocks.
#[allow(dead_code)] // called from the netsvc self-test block
pub fn rm4_selftest() -> bool {
    use crate::ratelimit as rl;
    let dev = 0x0A63_0042u32;
    let t0 = 2_000_000u64;
    // ---- rule 132 ----
    rl::udp_flood_reset();
    let mut fired_at = 0u32;
    for sec in 0..5u64 {
        for _ in 0..2_500 {
            if rl::udp_flood_sent_at(dev, t0 + sec) && fired_at == 0 {
                fired_at = sec as u32 + 1;
            }
        }
    }
    // the 3rd flood second completes when the 4th second's first frame arrives
    let flood = fired_at == 4;
    // a conversation (1 reply per 4 sent) at the same rate never trips
    rl::udp_flood_reset();
    let mut conv = false;
    for sec in 0..6u64 {
        for i in 0..2_500u64 {
            conv |= rl::udp_flood_sent_at(dev, t0 + sec);
            if i % 4 == 0 {
                rl::udp_flood_reply_at(dev, t0 + sec);
            }
        }
    }
    // below the rate, or not sustained (one flood second, then a quiet one, then one more), never trips
    rl::udp_flood_reset();
    let mut burst = false;
    for (sec, n) in [(0u64, 3_000u32), (1, 100), (2, 3_000), (3, 100), (4, 3_000), (5, 10)] {
        for _ in 0..n {
            burst |= rl::udp_flood_sent_at(dev, t0 + sec);
        }
    }
    // code review 2026-11-30: flood seconds 0,1,2 then silence until 10 still complete the streak (late, not lost);
    // flood 0, quiet 1-4, flood 5 and 6 is only 2 consecutive seconds and never trips
    rl::udp_flood_reset();
    let mut late = false;
    for (sec, n) in [(0u64, 3_000u32), (1, 3_000), (2, 3_000), (10, 1)] {
        for _ in 0..n {
            late |= rl::udp_flood_sent_at(dev, t0 + sec);
        }
    }
    rl::udp_flood_reset();
    let mut gap = false;
    for (sec, n) in [(0u64, 3_000u32), (5, 3_000), (6, 3_000), (7, 1)] {
        for _ in 0..n {
            gap |= rl::udp_flood_sent_at(dev, t0 + sec);
        }
    }
    // a colliding neighbour cannot wipe a flood in progress: interleave another source on every frame
    rl::udp_flood_reset();
    let mut shared = 0u32;
    let other = (1u32..).map(|k| dev.wrapping_add(k << 8)).find(|&o| rl::uf_collides(dev, o)).unwrap_or(dev);
    for sec in 0..5u64 {
        for _ in 0..2_500 {
            if rl::udp_flood_sent_at(dev, t0 + sec) && shared == 0 {
                shared = sec as u32 + 1;
            }
            let _ = rl::udp_flood_sent_at(other, t0 + sec);
        }
    }
    let streak_ok = late && !gap && shared == 4 && other != dev;
    // ENFORCE tier (operator 2026-12-01): over UDP_FLOOD_ENFORCE_PPS for 3 s caps the source per second, the first
    // frames under the cap pass, a flood that goes on re-alerts every UDP_FLOOD_REALERT_SECS with its duration, and one
    // quiet second lifts the cap.
    rl::udp_flood_reset();
    let per_sec = rl::UDP_FLOOD_ENFORCE_PPS + 1;
    let (mut trip_sec, mut cap_start, mut capped_sec4, mut realert_at, mut realert_dur) = (u64::MAX, u64::MAX, 0u64, 0u64, 0u64);
    for sec in 0..(rl::UDP_FLOOD_REALERT_SECS + 6) {
        for _ in 0..per_sec {
            let st = rl::udp_flood_step(dev, t0 + sec, 60);
            if st.tripped && trip_sec == u64::MAX {
                trip_sec = sec;
            }
            if st.capped_now && cap_start == u64::MAX {
                cap_start = sec;
            }
            if sec == 4 && st.over_cap {
                capped_sec4 += 1;
            }
            if st.realert && realert_at == 0 {
                realert_at = sec;
                realert_dur = st.duration;
            }
        }
    }
    let lifted = !rl::udp_flood_step(dev, t0 + rl::UDP_FLOOD_REALERT_SECS + 8, 60).over_cap;
    // an ALERT-tier flood under the ENFORCE tier is alerted but never capped (detection without enforcement)
    rl::udp_flood_reset();
    let (mut alert_only_tripped, mut alert_only_capped) = (false, false);
    for sec in 0..6u64 {
        for _ in 0..(rl::UDP_FLOOD_PPS + 500) {
            let st = rl::udp_flood_step(dev, t0 + 1000 + sec, 60);
            alert_only_tripped |= st.tripped;
            alert_only_capped |= st.over_cap || st.capped_now;
        }
    }
    // R-M6: a LAN-to-LAN flood trips the ALERT tier on its own table and is never capped; a two-way LAN stream (the
    // receiver answers 1 in 4) never trips; the internet meter does not see LAN-to-LAN frames.
    rl::udp_flood_reset();
    let (mut lan_trip, mut lan_cap) = (u64::MAX, false);
    for sec in 0..6u64 {
        for _ in 0..(rl::UDP_FLOOD_ENFORCE_PPS + 1) {
            let st = rl::udp_flood_lan_step(dev, t0 + 2000 + sec, 60);
            if st.tripped && lan_trip == u64::MAX {
                lan_trip = sec;
            }
            lan_cap |= st.over_cap || st.capped_now;
        }
    }
    let internet_untouched = !rl::udp_flood_step(dev, t0 + 2006, 60).over_cap;
    rl::udp_flood_reset();
    let mut lan_conv = false;
    for sec in 0..6u64 {
        for i in 0..(rl::UDP_FLOOD_PPS + 500) {
            lan_conv |= rl::udp_flood_lan_step(dev, t0 + 3000 + sec, 60).tripped;
            if i % 4 == 0 {
                rl::udp_flood_lan_reply_at(dev, t0 + 3000 + sec);
            }
        }
    }
    let rm6 = lan_trip == 3 && !lan_cap && internet_untouched && !lan_conv
        && !lan_unicast(0x0A63_00FF) && !lan_unicast(0x0A63_0000) && lan_unicast(0x0A63_0005);
    rl::udp_flood_reset();
    let enforce = trip_sec == 3
        && cap_start == 3
        && capped_sec4 == per_sec.saturating_sub(rl::UDP_FLOOD_CAP_PPS)
        && realert_at == 3 + rl::UDP_FLOOD_REALERT_SECS
        && realert_dur == rl::UDP_FLOOD_REALERT_SECS
        && lifted
        && alert_only_tripped
        && !alert_only_capped;
    rl::udp_flood_reset();
    // multicast / broadcast destinations never feed rule 132 (no side effect: returns before metering)
    let mcast = udp_flood_verdict(dev, 0xEF01_0203, 60).is_none() && udp_flood_verdict(dev, 0xFFFF_FFFF, 60).is_none();
    rl::udp_flood_reset();
    // ---- rule 133 ----
    rl::sweep_reset();
    let mut sweep_at = 0u32;
    for i in 0..200u32 {
        if rl::sweep_syn_at(dev, 0x2D00_0000 + i * 7919, 37215, t0 + (i / 300) as u64) && sweep_at == 0 {
            sweep_at = i + 1;
        }
    }
    let sweep = (rl::SWEEP_DISTINCT..=rl::SWEEP_DISTINCT + 16).contains(&sweep_at); // bitmap estimate: a few collisions
    // a client connecting to 200 real servers on 443 (each answers) never trips
    rl::sweep_reset();
    let mut browse = false;
    for i in 0..200u32 {
        let srv = 0x3400_0000 + i * 104_729;
        browse |= rl::sweep_syn_at(dev, srv, 443, t0);
        rl::sweep_answer(srv, 443, dev);
    }
    // the window expires: a new window starts from zero
    rl::sweep_reset();
    for i in 0..40u32 {
        let _ = rl::sweep_syn_at(dev, 0x2D00_0000 + i * 7919, 22, t0);
    }
    let windowed = !(40..80u32).any(|i| rl::sweep_syn_at(dev, 0x2D00_0000 + i * 7919, 22, t0 + rl::SWEEP_WINDOW_SECS + 1));
    rl::sweep_reset();
    // ---- inbound-only port blocks (rules 1/2/3) ----
    // scoped by INGRESS: from a LAN port observed, from the WAN (any source address, RFC 1918 included) dropped
    let ports = port_block_scope(2, true, Verdict::FrameDrop) == Verdict::Observe
        && port_block_scope(1, true, Verdict::FrameDrop) == Verdict::Observe
        && port_block_scope(2, false, Verdict::FrameDrop) == Verdict::FrameDrop
        && port_block_scope(3, false, Verdict::FrameDrop) == Verdict::FrameDrop
        && port_block_scope(302, true, Verdict::FrameDrop) == Verdict::FrameDrop // other rules untouched
        && !crate::packet::ingress_is_lan(); // false outside verdict_lan
    let observe = verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(dev)) == Verdict::Observe;
    let slow = slow_sweep_selftest(); #[cfg(feature = "securechannel-selftest")] let slow = slow_gate::selftest() && slow; // [P-slowgate]
    let pass = flood && !conv && !burst && streak_ok && enforce && rm6 && mcast && sweep && !browse && windowed && ports && observe && slow;
    arch_aarch64::_print(format_args!(
        " [P-rm4] {} — Neuro doc 62: rule 132 UDP flood from one LAN source fires after 3 sustained seconds (at second {}, want 4) a conversation never {} bursty / not sustained never {} consecutive-only + no wipe by a colliding source {} | ENFORCE tier: capped from second {} to {} frames/s, re-alert after {} s, cap lifts after one quiet second, alert-tier flood never capped {} | R-M6 LAN-to-LAN alert-only (trips, never capped, two-way never, internet meter untouched, subnet broadcast not metered) {} | multicast ignored {} | rule 133 one-port sweep fires at {} unanswered destinations (want ~{}) a client of 200 answering servers never {} windowed {} | rules 1/2/3 drop inbound only, scoped by ingress port (from a LAN port observed, from the WAN dropped whatever the source address, other rules untouched) {} | observe-only {}\n",
        if pass { "PASS" } else { "FAIL" }, fired_at, !conv, !burst, streak_ok, cap_start, rl::UDP_FLOOD_CAP_PPS, realert_at.saturating_sub(trip_sec), enforce, rm6, mcast, sweep_at, rl::SWEEP_DISTINCT, !browse, windowed, ports, observe
    ));
    pass
}

/// `[P-rm13]`: rule 130 / 131 meters and the rule 121 incumbent table, on a synthetic clock.
#[allow(dead_code)] // called from the netsvc self-test block
pub fn rm13_selftest() -> bool {
    // ---- R-M3: the incumbent router ----
    ra_router_reset();
    let (p, r1, r2, br) = (9u64, 0x1111u64, 0x2222u64, 0x3333u64);
    let t0 = 1_000_000u64;
    let first = ra_alert_at(p, r1, 1800, t0);
    let quiet = (1..=50).all(|k| !ra_alert_at(p, r1, 1800, t0 + 87 * k)); // Mirai's ~87 s cadence: silent
    let br_once = ra_alert_at(p, br, 0, t0 + 10) && !ra_alert_at(p, br, 0, t0 + 200) && !ra_alert_at(p, br, 0, t0 + 400);
    let rogue = ra_alert_at(p, r2, 1800, t0 + 500) && ra_alert_at(p, r2, 1800, t0 + 600) && ra_alert_at(p, r2, 600, t0 + 700)
        && ra_alert_at(p, r2, 1800, t0 + 7000);
    let other_port = ra_alert_at(p + 1, r1, 1800, t0 + 800); // a router is learned per port
    // the incumbent goes away (no RA for > 2 x 1800 s): the challenger becomes the established router
    let t1 = t0 + 87 * 50 + 3601;
    let takeover = !ra_alert_at(p, r2, 1800, t1) && !ra_alert_at(p, r2, 1800, t1 + 100);
    ra_router_reset();
    let ra_ok = first && quiet && br_once && rogue && other_port && takeover;

    // ---- R-M1: rule 130 victim half-open meter ----
    crate::ratelimit::VICTIM_SYN.reset();
    let (cam, att, cli) = (0x0A63_0005u32, 0xC0A8_0164u32, 0x0A63_0007u32);
    let lim = crate::ratelimit::VICTIM_HALF_OPEN;
    let mut over_at = 0u64;
    for k in 0..(lim + 5) {
        // 15 SYNs/s from one source: far below rule 301's 400/s per source
        if crate::ratelimit::victim_syn_at(cam, 80, t0 + k / 15) && over_at == 0 {
            over_at = k + 1;
        }
    }
    let syn_flood = over_at == lim + 1;
    // a busy legit service: 300 SYNs in the window, each answered by an ACK -> never over
    crate::ratelimit::VICTIM_SYN.reset();
    let mut legit_over = false;
    for k in 0..300u64 {
        legit_over |= crate::ratelimit::victim_syn_at(cam, 443, t0 + k / 40);
        crate::ratelimit::victim_ack_at(cam, 443, t0 + k / 40);
    }
    // self-reverting: the next window starts from zero
    crate::ratelimit::VICTIM_SYN.reset();
    for k in 0..(lim + 5) {
        let _ = crate::ratelimit::victim_syn_at(cam, 80, t0 + k / 15);
    }
    let reverts = !crate::ratelimit::victim_syn_at(cam, 80, t0 + 60);
    crate::ratelimit::VICTIM_SYN.reset();

    // ---- R-M1: rule 131 reflection meter ----
    crate::ratelimit::REFLECT.reset();
    let dvr = 0x0A63_0009u32;
    let rl = crate::ratelimit::REFLECT_LIMIT;
    let mut refl_over = 0u64;
    for k in 0..(rl + 5) {
        // 20 cameras answering from udp/1900 to one DVR, round-robin
        if crate::ratelimit::reflect_at(0x0A63_0100 + (k % 20) as u32, dvr, t0 + k / 25) && refl_over == 0 {
            refl_over = k + 1;
        }
    }
    let reflect = refl_over == rl + 1;
    // 20 devices each sending 10 SSDP NOTIFYs to the multicast group: keyed per source, never adds up
    crate::ratelimit::REFLECT.reset();
    let mut notify_over = false;
    for d in 0..20u32 {
        for _ in 0..10 {
            notify_over |= crate::ratelimit::reflect_at(0x0A63_0100 + d, 0xEFFF_FFFA, t0);
        }
    }
    // one device multicasting at storm rate: counted under its own key
    let mut storm_over = false;
    for _ in 0..(rl + 1) {
        storm_over |= crate::ratelimit::reflect_at(0x0A63_0200, 0xEFFF_FFFA, t0 + 1);
    }
    let ports = crate::ratelimit::is_reflect_port(1900) && crate::ratelimit::is_reflect_port(123) && !crate::ratelimit::is_reflect_port(53) && !crate::ratelimit::is_reflect_port(443);
    crate::ratelimit::REFLECT.reset();

    // ---- observe-only by construction ----
    let observe = verdict::decide(FindingClass::Behavioral, DecideCtx::for_src(att)) == Verdict::Observe;
    let _ = cli;

    let pass = ra_ok && syn_flood && !legit_over && reverts && reflect && !notify_over && storm_over && ports && observe;
    arch_aarch64::_print(format_args!(
        " [P-rm13] {} — R-M3 rule 121 incumbent: first sight alerts {} own router silent x50 {} lifetime-0 router once {} challenger keeps alerting {} per-port {} takeover after expiry {} | R-M1 rule 130 half-open flood at 15/s/source over at SYN {} (want {}) answered service never {} self-reverting {} | rule 131 reflection over at {} (want {}) multicast NOTIFYs never add up {} one source storming counted {} reflection ports {} | observe-only {}\n",
        if pass { "PASS" } else { "FAIL" }, first, quiet, br_once, rogue, other_port, takeover, over_at, lim + 1, !legit_over, reverts, refl_over, rl + 1, !notify_over, storm_over, ports, observe
    ));
    pass
}

/// `[P-r119-v6]` — Neuro doc 105 R-119b: rule 119 for IPv6 queries is keyed per device, not once for all IPv6
/// clients. Two devices' anomalous IPv6 queries inside one cooldown give two events, each naming its device; the
/// same device again gives none; an IPv4 query is keyed on its address as before.
pub fn r119_v6_selftest() -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    // an IPv6 or IPv4 UDP query to port 53 for a one-label name
    fn query(v6: bool, last: u8, qname: &[u8], out: &mut [u8; 200]) -> usize {
        out.fill(0);
        out[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
        out[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0x77, last]);
        let dns = 12 + 1 + qname.len() + 1 + 4;
        let udp = 8 + dns;
        let l4 = if v6 {
            out[12..14].copy_from_slice(&[0x86, 0xdd]);
            out[14] = 0x60;
            out[18..20].copy_from_slice(&(udp as u16).to_be_bytes());
            out[20] = 17;
            out[21] = 64;
            out[22..24].copy_from_slice(&[0xfd, 0x00]);
            out[37] = last; // source fd00::<last>
            out[38..40].copy_from_slice(&[0xfd, 0x00]);
            out[53] = 0x53; // destination fd00::53
            54
        } else {
            out[12..14].copy_from_slice(&[0x08, 0x00]);
            out[14] = 0x45;
            out[16..18].copy_from_slice(&((20 + udp) as u16).to_be_bytes());
            out[22] = 64;
            out[23] = 17;
            out[26..30].copy_from_slice(&[10, 99, 0, last]);
            out[30..34].copy_from_slice(&[10, 99, 0, 1]);
            34
        };
        out[l4..l4 + 2].copy_from_slice(&40_000u16.to_be_bytes());
        out[l4 + 2..l4 + 4].copy_from_slice(&53u16.to_be_bytes());
        out[l4 + 4..l4 + 6].copy_from_slice(&(udp as u16).to_be_bytes());
        let q = l4 + 8 + 12;
        out[q] = qname.len() as u8;
        out[q + 1..q + 1 + qname.len()].copy_from_slice(qname);
        l4 + udp
    }
    const TUNNEL: &[u8] = b"mfrgg2dfmzqwy3dpn5xhi4tvmqqgk3tenb2giz3fmvqxezlgnfxgk2a";
    let (dev_a, dev_b) = (0x0a63_0041u32, crate::srckey::v6_only(&[0x02, 0, 0, 0, 0x77, 0x42])); // a lease; an IPv6-only device
    let mut f = [0u8; 200];
    let last = |rule: u16| crate::events::peek_last().filter(|e| e.rule_id == rule).map(|e| e.src);
    let sup = || COOL_SUPPRESSED.load(Relaxed);
    // the analytic sees the IPv6 query at all
    let n = query(true, 0x41, TUNNEL, &mut f);
    let parsed = crate::behavioral::dns_qname_anomaly(&f[..n]) == Some(true);
    let normal = {
        let mut g = [0u8; 200];
        let m = query(true, 0x41, b"google", &mut g);
        crate::behavioral::dns_qname_anomaly(&g[..m]) == Some(false)
    };
    // device A, then device B inside A's cooldown: two events, each names its device
    let s0 = sup();
    let va = with_v6_attr(dev_a, false, || dns_verdict(&f[..n]));
    let a_named = va.is_some() && last(RULE_DNS) == Some(dev_a);
    let n = query(true, 0x42, TUNNEL, &mut f);
    let vb = with_v6_attr(dev_b, false, || dns_verdict(&f[..n]));
    let b_named = vb.is_some() && dev_b != 0 && dev_b != dev_a && last(RULE_DNS) == Some(dev_b) && sup() == s0;
    // device A again: its own cooldown holds (no new event), and so does B's
    let n = query(true, 0x41, TUNNEL, &mut f);
    let _ = with_v6_attr(dev_a, false, || dns_verdict(&f[..n]));
    let a_cooled = sup() == s0 + 1 && last(RULE_DNS) == Some(dev_b);
    // an IPv4 query is keyed on its address, with or without an IPv6 attribution around it
    let n = query(false, 0x43, TUNNEL, &mut f);
    let v4 = with_v6_attr(dev_a, false, || dns_verdict(&f[..n]));
    let v4_named = v4.is_some() && last(RULE_DNS) == Some(0x0a63_0043) && sup() == s0 + 1;
    // observe-only, every time
    let observe = [va, vb, v4].iter().all(|v| matches!(v, Some(Verdict::Observe)));
    let pass = parsed && normal && a_named && b_named && a_cooled && v4_named && observe;
    arch_aarch64::_print(format_args!(
        " [P-r119-v6] {} — rule 119 for IPv6 queries is keyed per device (Neuro doc 105 R-119b): the analytic reads an IPv6 query={} and passes a normal name={} | device A's anomalous IPv6 query raises an event naming A={} | device B's, inside A's cooldown, raises one naming B (it was suppressed under the shared key 0)={} | A again is held by A's own cooldown={} | an IPv4 query is keyed on its address={} | all observe-only={}\n",
        if pass { "PASS" } else { "FAIL" }, parsed, normal, a_named, b_named, a_cooled, v4_named, observe
    ));
    pass
}

/// `[P-slowgate]`: Neuro's 18 synthetic SYN / SYN-ACK sequences for rule 150 (the reference model
/// `tools/neuro-research/bench/slowscan/gate_cases.rs`, doc 111 sections 2 and 9) run through the kernel's own
/// functions. The sequences are a line-by-line port of the model's; every figure in `WANT` is the one written by hand
/// in the model file, none is computed here. Addresses are the model's made-up ones. QEMU self-test builds only.
///
/// What runs where: a SYN goes through `slow_sweep_observe` (rule 150: the direction filter, the table, the refire
/// cooldown, `fire`) and `ratelimit::sweep_syn_at` (rule 133's table); a SYN-ACK through `ratelimit::sweep_answer`.
/// A rule 150 event is a hit that reached `fire` (counted by `events::mute`, so nothing enters the event ring or
/// the score). "The box itself" (case 13) is decided in `sweep_observe`, which reads the real clock: that case runs
/// through `sweep_observe` with the box's address registered, all 200 SYNs inside the real second it runs in.
#[cfg(feature = "securechannel-selftest")]
mod slow_gate {
    use super::*;
    use crate::packet::{with_ingress, ING_LAN, ING_UNSCOPED, ING_WAN};
    use crate::ratelimit as rl;
    use core::sync::atomic::Ordering::Relaxed;

    const BOX: u32 = 0x0A63_0001; // the device's own address in the model, 10.99.0.1
    const DEV: u32 = 0x0A63_0042; // a LAN device, 10.99.0.66
    const SHARER: u32 = 0x0A63_00A3; // the model's `collider(25)`: the first address after DEV in DEV's slot for port 25
    const T0: u64 = 2_000_000;
    /// The model's `targets(base, n)` as data: the n-th address from `base` upward, leaving out the offsets in `skip`
    /// (the addresses that fall on a bit of the 256-bit map an earlier one already has).
    const D_BASE: u32 = 0x2D00_0000; // from 45.0.0.0: 200 addresses, the last is 45.0.0.212
    const D_SKIP: [u32; 13] = [148, 153, 157, 162, 167, 171, 176, 180, 185, 190, 194, 199, 208];
    const LAN_BASE: u32 = 0x0A63_0100; // from 10.99.1.0: 200 addresses
    const LAN_SKIP: [u32; 13] = [144, 153, 158, 162, 167, 172, 176, 181, 185, 190, 195, 199, 204];
    const MCAST_BASE: u32 = 0xE000_0001; // from 224.0.0.1: 100 addresses, none left out
    fn target(base: u32, skip: &[u32], i: u64) -> u32 {
        let mut a = i as u32;
        for &s in skip {
            if s <= a {
                a += 1;
            }
        }
        base + a
    }
    fn d(i: u64) -> u32 {
        target(D_BASE, &D_SKIP, i)
    }

    /// The model's figures: rule 150 event times in seconds from the start, rule 133 events, and the slow table's
    /// skipped SYNs and takeovers.
    struct Want {
        name: &'static str,
        at: &'static [u64],
        r133: u32,
        skipped: u64,
        taken: u64,
    }
    const fn w(name: &'static str, at: &'static [u64], r133: u32, skipped: u64, taken: u64) -> Want {
        Want { name, at, r133, skipped, taken }
    }
    const WANT: [Want; 18] = [
        w("1 31 addresses, 10 s apart", &[], 0, 0, 0),
        w("2 50 addresses, 10 s apart: the 32nd alerts, once", &[310], 0, 0, 0),
        w("3 200 addresses, one a second, all answered", &[], 0, 0, 0),
        w("4 32 addresses, one answered: silent until the 33rd", &[320], 0, 0, 0),
        w("5 32nd address in the window's last second", &[599], 0, 0, 0),
        w("6 32nd address one second later: a new window", &[], 0, 0, 0),
        w("7 100 addresses, 10 s apart: one alert in each window", &[310, 910], 0, 0, 0),
        w("8 one address, 200 SYNs", &[], 0, 0, 0),
        w("9 20 addresses on each of two ports", &[], 0, 0, 0),
        w("10 70 addresses in 35 s: both rules", &[15], 1, 0, 0),
        w("11 LAN device to 200 LAN addresses, 2 s apart", &[], 0, 0, 0),
        w("12 internet source to 200 public addresses, 2 s apart", &[], 0, 0, 0),
        w("13 the box itself to 200 public addresses, 2 s apart", &[], 0, 0, 0),
        w("14 LAN device to 100 multicast addresses, 2 s apart", &[], 0, 0, 0),
        w("15 slot held with 3 unanswered: the newcomer takes it", &[310], 0, 0, 1),
        w("16 slot held with 4 unanswered: the newcomer is skipped", &[], 0, 32, 0),
        w("17 a sweep being counted survives a newcomer", &[310], 0, 10, 0),
        w("18 slot held with 10 answered: the newcomer takes it", &[310], 0, 0, 1),
    ];

    /// One case's run. `side` is the ingress side the SYNs are seen on; `real` sends them through `sweep_observe`
    /// (the real clock, case 13) instead of the two functions under a synthetic clock.
    struct Run {
        side: u8,
        real: bool,
        at: [u64; 4],
        n: usize,
        held: u64,
        r133: u32,
    }
    impl Run {
        fn syn(&mut self, now: u64, src: u32, dst: u32, port: u16) {
            let (m0, c0) = (crate::events::mute(true), COOL_SUPPRESSED.load(Relaxed));
            if self.real {
                let _ = with_ingress(self.side, || sweep_observe(src, dst, port));
            } else {
                with_ingress(self.side, || slow_sweep_observe(src, dst, port, now));
            }
            // a hit that reached `fire`: rule 150's event (through `sweep_observe`, rule 133's would count here too)
            for _ in 0..crate::events::mute(true).wrapping_sub(m0) {
                if self.n < self.at.len() {
                    self.at[self.n] = now - T0;
                }
                self.n += 1;
            }
            self.held += COOL_SUPPRESSED.load(Relaxed) - c0;
            if !self.real {
                self.r133 += rl::sweep_syn_at(src, dst, port, now) as u32;
            }
        }
        fn ack(&mut self, server: u32, port: u16, client: u32) {
            rl::sweep_answer(server, port, client);
        }
        fn events(&self) -> &[u64] {
            &self.at[..self.n.min(self.at.len())]
        }
        /// The model's `assert_eq!`, plus: no event was held back by the refire cooldown.
        fn matches(&self, want: &Want) -> bool {
            self.n <= self.at.len() && self.events() == want.at && self.r133 == want.r133 && self.held == 0
                && rl::SLOW_SKIPPED.load(Relaxed) == want.skipped && rl::SLOW_TAKEN.load(Relaxed) == want.taken
        }
    }

    /// The sequences, in the model's order and wording (`s.syn(now, src, dst, port)`, `s.ack(server, port, client)`).
    fn sequence(case: usize, s: &mut Run) {
        match case {
            1 => (0..31).for_each(|i| s.syn(T0 + i * 10, DEV, d(i), 25)),
            2 => (0..50).for_each(|i| s.syn(T0 + i * 10, DEV, d(i), 25)),
            3 => (0..200).for_each(|i| {
                s.syn(T0 + i, DEV, d(i), 443);
                s.ack(d(i), 443, DEV);
            }),
            4 => {
                (0..31).for_each(|i| s.syn(T0 + i * 10, DEV, d(i), 25));
                s.ack(d(0), 25, DEV);
                s.syn(T0 + 310, DEV, d(31), 25);
                s.syn(T0 + 320, DEV, d(32), 25);
            }
            5 => {
                (0..31).for_each(|i| s.syn(T0 + i, DEV, d(i), 25));
                s.syn(T0 + 599, DEV, d(31), 25);
            }
            6 => {
                (0..31).for_each(|i| s.syn(T0 + i, DEV, d(i), 25));
                s.syn(T0 + 600, DEV, d(31), 25);
            }
            7 => (0..100).for_each(|i| s.syn(T0 + i * 10, DEV, d(i), 25)),
            8 => (0..200).for_each(|i| s.syn(T0 + i, DEV, d(0), 25)),
            9 => (0..40).for_each(|i| s.syn(T0 + i, DEV, d(i / 2), [23, 2323][i as usize % 2])),
            10 => (0..70).for_each(|i| s.syn(T0 + i / 2, DEV, d(i), 22)),
            11 => (0..200).for_each(|i| s.syn(T0 + i * 2, DEV, target(LAN_BASE, &LAN_SKIP, i), 445)),
            12 => (0..200).for_each(|i| s.syn(T0 + i * 2, 0x5000_0007, d(i), 23)),
            13 => (0..200).for_each(|i| s.syn(T0 + i * 2, BOX, d(i), 443)),
            14 => (0..100).for_each(|i| s.syn(T0 + i * 2, DEV, target(MCAST_BASE, &[], i), 80)),
            15 => {
                (0..3).for_each(|i| s.syn(T0, SHARER, d(100 + i), 25));
                (0..32).for_each(|i| s.syn(T0 + i * 10, DEV, d(i), 25));
            }
            16 => {
                (0..4).for_each(|i| s.syn(T0, SHARER, d(100 + i), 25));
                (0..32).for_each(|i| s.syn(T0 + i * 10, DEV, d(i), 25));
            }
            17 => (0..32).for_each(|i| {
                s.syn(T0 + i * 10, DEV, d(i), 25);
                if (10..20).contains(&i) {
                    s.syn(T0 + i * 10, SHARER, d(100 + i), 25);
                }
            }),
            18 => {
                (0..10).for_each(|i| {
                    s.syn(T0, SHARER, d(100 + i), 25);
                    s.ack(d(100 + i), 25, SHARER);
                });
                (0..32).for_each(|i| s.syn(T0 + i * 10, DEV, d(i), 25));
            }
            _ => {}
        }
    }

    /// Forget rule 150's refire cooldowns: every case starts at the same second `T0`, as in the model, where each
    /// case has new tables. (Rule 150 has no cooldown entry of real traffic at this point of a self-test boot.)
    fn forget_cooldowns() {
        for (k, at) in COOL_KEY.iter().zip(COOL_AT.iter()) {
            if k.load(Relaxed) >> 32 == (1 << 31) | RULE_SLOW_SWEEP as u64 {
                k.store(0, Relaxed);
                at.store(0, Relaxed);
            }
        }
    }

    /// Run `case` (1-based) on new tables. The tables are left as the run ended, for `Run::matches`.
    fn run(case: usize, side: u8, real: bool) -> Run {
        rl::sweep_reset();
        forget_cooldowns();
        let mut s = Run { side, real, at: [0; 4], n: 0, held: 0, r133: 0 };
        sequence(case, &mut s);
        s
    }

    fn show(level: &str, want: &Want, s: &Run, ok: bool) {
        arch_aarch64::_print(format_args!(
            "   [slowgate] {} | {} | model: rule 150 at {:?} s, rule 133 events {}, skipped {}, takeovers {} | kernel: rule 150 at {:?} s ({} events), rule 133 events {}, skipped {}, takeovers {}, held by the cooldown {} | {}\n",
            want.name, level, want.at, want.r133, want.skipped, want.taken, s.events(), s.n, s.r133, rl::SLOW_SKIPPED.load(Relaxed), rl::SLOW_TAKEN.load(Relaxed), s.held, if ok { "match" } else { "MISMATCH" }
        ));
    }

    pub fn selftest() -> bool {
        let muted0 = crate::events::mute(true);
        // the data is the model's: its slot sharer is the first address after DEV in DEV's slot
        let sharer = (DEV + 1..=SHARER).find(|&a| rl::slow_slot(a, 25) == rl::slow_slot(DEV, 25)) == Some(SHARER);
        // every case but 13 on an unscoped path, then as frames from a LAN port (where a LAN device's SYN arrives)
        let (mut unscoped, mut lan_port) = (0u32, 0u32);
        for (i, want) in WANT.iter().enumerate().filter(|(i, _)| i + 1 != 13) {
            let s = run(i + 1, ING_UNSCOPED, false);
            let ok = s.matches(want);
            show("slow_sweep_observe + sweep_syn_at, synthetic clock", want, &s, ok);
            unscoped += ok as u32;
            let s = run(i + 1, ING_LAN, false);
            let ok = s.matches(want);
            if !ok {
                show("the same from a LAN port", want, &s, ok);
            }
            lan_port += ok as u32;
        }
        // case 13: the box's own address is known to `sweep_observe` only. Register it (a free slot, or the last
        // one, put back after) and send the sequence through `sweep_observe`: no hit of either rule reaches `fire`.
        let slot = (0..4).find(|&i| rl::local_ip_at(i) == 0).unwrap_or(3);
        let before = rl::local_ip_at(slot);
        rl::set_local_ip(slot, BOX);
        let s = run(13, ING_LAN, true);
        rl::set_local_ip(slot, before);
        let own = s.matches(&WANT[12]);
        show("sweep_observe with the box's address registered, real clock (200 SYNs in one second)", &WANT[12], &s, own);
        // controls (figures from the kernel's own code, not from the model): the same SYNs under the tables alone
        // do raise the event, at the 32nd address (62 s), so it is `sweep_observe`'s test that keeps case 13 silent;
        // and a LAN source address seen on the WAN port is not counted (case 2's sequence, silent).
        let s = run(13, ING_UNSCOPED, false);
        let own_control = s.matches(&w("13 control", &[62], 0, 0, 0));
        let s = run(12, ING_WAN, false);
        let wan12 = s.matches(&WANT[11]);
        let s = run(2, ING_WAN, false);
        let wan_control = s.matches(&w("2 control", &[], 0, 0, 0));
        rl::sweep_reset();
        forget_cooldowns();
        let muted = crate::events::mute(false).wrapping_sub(muted0);
        let pass = sharer && unscoped == 17 && lan_port == 17 && own && own_control && wan12 && wan_control;
        arch_aarch64::_print(format_args!(
            " [P-slowgate] {} — Neuro doc 111 gate cases (the model's 18 sequences and its hand-written figures) through the kernel's functions: cases 1-12 and 14-18 through slow_sweep_observe + sweep_syn_at + sweep_answer on a synthetic clock match the model {}/17, the same as frames from a LAN port {}/17 | case 13 (the box itself) through sweep_observe on the real clock is silent {} (control: without that test the tables alert at 62 s {}) | case 12 on the WAN port is silent {} (control: a LAN source address on the WAN port is not counted {}) | the model's slot sharer shares the slot {} | hits muted, none in the event ring: {}\n",
            if pass { "PASS" } else { "FAIL" }, unscoped, lan_port, own, own_control, wan12, wan_control, sharer, muted
        ));
        pass
    }
}

/// More new IPv6 connections in one second than IPv4's limit allows (bench `conn6`, operator 2026-12-29, report only).
#[cfg(feature = "conn6")]
pub const RULE_CONN6: u16 = 154;
/// Rule 154; `attr` names the device or the internet source, as for the other IPv6 events.
#[cfg(feature = "conn6")]
pub fn conn6_event(attr: u32) {
    report(RULE_CONN6, SEV_LOW, attr);
}
