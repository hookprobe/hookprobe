// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 D3 / K-NIR KN-2 + KN-4 (bench feature `svcdeps`, never shipped): the service-level probes behind
//! `hal::svcdeps`, and the [P-svcdeps] self-test. Nothing here runs in the AP loop yet; the live wiring (the resolver
//! query on the WAN, the idle-slot check for the TLS probe, the probe clock) is the next step.
//!
//! - `lansvc.call` / `tlshost.call`: the existing H4a/H4b probes, unchanged.
//! - `dns.resolver`: the resolver's answer to the device's own ". IN NS" query is accepted (`wandns::accept`).
//! - `dns.upstream`: that accepted answer walks through `el0-lansvc` (the Shield path) to the same facts as the
//!   in-kernel parser (no accepted answer = nothing to walk = fails, and the resolver node decides the cause).
//! - `tls.hello`: a TLS 1.3 ClientHello gets a ServerHello and encrypted records from `el0-tlshost`. With no certificate
//!   (HTTPS off) there is nothing to serve and the probe passes. It uses the TLS host's last session slot: the live
//!   wiring must run it only while that slot is idle.

use hal::svcdeps::{Resolver, Verdict, NODES};
use hal::svcdeps::{N_DNS_RESOLVER, N_DNS_UPSTREAM, N_LANSVC_CALL, N_TLSHOST_CALL, N_TLS_HELLO, N_WAN_LINK, N_WIFI_SRV_CALL, N_WIFI_LINK, N_DETECT};

static mut W_EL0: crate::dnswire::Walk = crate::dnswire::WALK0;
static mut W_REF: crate::dnswire::Walk = crate::dnswire::WALK0;

/// `dns.upstream`: `answer` walks through el0-lansvc to the in-kernel facts.
pub fn dns_upstream(answer: &[u8]) -> bool {
    let (a, b) = unsafe { (&mut *core::ptr::addr_of_mut!(W_EL0), &mut *core::ptr::addr_of_mut!(W_REF)) };
    let e = crate::lansvc::dns_walk(answer, a).is_some();
    let r = crate::dnswire::walk_answers(answer, b).is_some();
    e && r && a.qnl == b.qnl && a.qend == b.qend && a.qname[..a.qnl] == b.qname[..b.qnl] && a.ncname == b.ncname
}

/// `tls.hello` (see the module header for the slot rule).
pub fn tls_hello() -> bool {
    let Some(h) = crate::tlshost::host() else { return false };
    if !h.ready {
        return true;
    }
    let mut sh = ([0u8; 8], 0usize);
    h.swifi_handshake(0, Some(&mut sh)).is_some() && sh.1 > 0 && sh.0[0] == 0x16 && sh.0[..sh.1].contains(&0x17)
}

fn us_since(t0: u64) -> u64 {
    crate::clock::ticks().saturating_sub(t0) / (crate::clock::freq() / 1_000_000).max(1)
}

/// The probe for node `i` in the self-test: real where the server exists in QEMU; `wan` stands in for the uplink and
/// `answer`/`id` for the resolver's reply. Wi-Fi and the detection tap are not in this image (they pass).
#[cfg(not(feature = "cm5"))]
fn probe(i: u8, wan: bool, lansvc_up: bool, answer: &[u8], id: u16) -> bool {
    match i {
        N_LANSVC_CALL => lansvc_up && crate::lansvc::probe(false) == Some(true),
        N_WAN_LINK => wan,
        N_DNS_RESOLVER => crate::wandns::accept(answer, id),
        N_DNS_UPSTREAM => lansvc_up && crate::wandns::accept(answer, id) && dns_upstream(answer),
        N_TLSHOST_CALL => crate::tlshost::probe(false) == Some(true),
        N_TLS_HELLO => tls_hello(),
        _ => true,
    }
}

/// [P-svcdeps]: the dependency rule on the real servers. Each scenario must leave the recovery journal untouched (a
/// Blocked node spends no rung) and the TLS host's restart count unchanged.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    let wandns_ok = crate::wandns::selftest();
    let Some(r0) = crate::tlshost::host().map(|h| h.restarts) else {
        arch_aarch64::_print(format_args!(" [P-svcdeps] FAIL — the EL0 TLS server is not loaded\n"));
        return false;
    };
    let cert = crate::tlshost::host().is_some_and(|h| h.ready);
    let j0 = crate::superv::journal().total();
    let id = 0x5eed;
    let mut good = [0u8; 64];
    let n = crate::wandns::sample_answer(id, &mut good);
    let ans = &good[..n];

    // 1. everything up: every node Healthy, each probe once; timed per probe and for the whole pass
    let mut each = [0u64; 9];
    for (i, t) in each.iter_mut().enumerate() {
        let t0 = crate::clock::ticks();
        let _ = probe(i as u8, true, true, ans, id);
        *t = us_since(t0);
    }
    let t0 = crate::clock::ticks();
    let healthy = {
        let mut r = Resolver::new(&NODES, |i| probe(i, true, true, ans, id));
        (0..NODES.len() as u8).all(|i| r.resolve(i) == Verdict::Healthy) && r.probes == NODES.len() as u32
    };
    let pass_us = us_since(t0);

    // 2. the resolver does not answer ours (a reply to another id): dns.upstream is blocked on it, lansvc untouched
    let one = |node: u8, wan: bool, lansvc_up: bool, a: &[u8]| Resolver::new(&NODES, |i| probe(i, wan, lansvc_up, a, id)).resolve(node);
    let mut other = [0u8; 64];
    let m = crate::wandns::sample_answer(id ^ 1, &mut other);
    let resolver_down = one(N_DNS_UPSTREAM, true, true, &other[..m]) == Verdict::Blocked { cause: N_DNS_RESOLVER };
    // 3. the WAN is down: the deepest cause is the WAN
    let wan_down = one(N_DNS_UPSTREAM, false, true, &[]) == Verdict::Blocked { cause: N_WAN_LINK };
    // 4. lansvc's call path fails and the WAN lost its lease with it (simulated, no fault injected): DNS and the WAN are
    //    both blocked on lansvc, lansvc is the one to act on, and the TLS chain is unaffected. (A WAN that still holds
    //    its lease while lansvc is down stays Healthy: it only needs lansvc to renew.)
    let lansvc_root = one(N_DNS_UPSTREAM, false, false, ans) == Verdict::Blocked { cause: N_LANSVC_CALL }
        && one(N_WAN_LINK, false, false, ans) == Verdict::Blocked { cause: N_LANSVC_CALL }
        && one(N_WAN_LINK, true, false, ans) == Verdict::Healthy
        && one(N_LANSVC_CALL, true, false, ans) == Verdict::Act
        && one(N_TLS_HELLO, false, false, ans) == Verdict::Healthy;
    // 5. the walk itself: a truncated answer is refused by both parsers, so it never passes dns.upstream
    let walk_refuses_junk = !dns_upstream(&good[..13]);

    let no_rung = crate::superv::journal().total() == j0 && crate::tlshost::host().is_some_and(|h| h.restarts == r0);
    let pass = wandns_ok && healthy && resolver_down && wan_down && lansvc_root && walk_refuses_junk && no_rung;
    arch_aarch64::_print(format_args!(
        " [P-svcdeps] {} — ADR 0089 D3 (needs between probes) on the real EL0 servers: all nodes healthy, each probe once={} | the resolver silent -> dns.upstream Blocked on dns.resolver={} | the WAN down -> Blocked on wan.link={} | lansvc failing with the lease lost -> DNS and WAN Blocked on it, a held lease stays healthy, lansvc to act on, TLS unaffected={} | a junk answer fails the walk={} | no rung spent, journal and TLS restarts unchanged={} | certificate={}\n",
        if pass { "PASS" } else { "FAIL" }, healthy, resolver_down, wan_down, lansvc_root, walk_refuses_junk, no_rung, cert
    ));
    arch_aarch64::_print(format_args!(
        "   [svcdeps] probe cost (QEMU, not metal; the AP-loop budget is measured on the CM5): lansvc.call {} us, dns.upstream {} us, tlshost.call {} us, tls.hello {} us; a full pass over {} nodes {} us\n",
        each[N_LANSVC_CALL as usize], each[N_DNS_UPSTREAM as usize], each[N_TLSHOST_CALL as usize], each[N_TLS_HELLO as usize], NODES.len(), pass_us
    ));
    pass
}

// ---- the live resolver (shadow): one target per beat on the CM5 AP loop, observe only ----

/// The local UDP port of the resolver probe (beside `wanntp::NTP_PORT_LOCAL`).
pub const DNS_PORT_LOCAL: u16 = 39_153;
const _: () = assert!(DNS_PORT_LOCAL < arch_aarch64::nat::EXT_BASE);
/// One target resolved per period; the four targets cover every chain, so each is seen once a minute.
pub const PERIOD_MS: u64 = 15_000;
/// The resolver's last accepted answer counts as fresh for two periods plus slack (one lost reply is tolerated).
const FRESH_MS: u64 = 2 * PERIOD_MS + 5_000;
/// Every node is a target in turn, so each has its own verdict (a node that is only a need is otherwise asked only when
/// a dependent fails, and `/api/svcdeps` could never show it: CM5 bench 2026-12-20). The leaves first; the needs after
/// them are cached facts (the last supervisor probe, the WAN state, the last answer's age) and cost almost nothing.
/// One cycle: 9 beats (135 s); `tls.hello`, the one costly probe, once per cycle.
const TARGETS: [u8; 9] = [hal::svcdeps::N_DNS_UPSTREAM, N_TLS_HELLO, hal::svcdeps::N_WIFI_LINK, hal::svcdeps::N_DETECT,
    N_LANSVC_CALL, N_WAN_LINK, N_DNS_RESOLVER, N_TLSHOST_CALL, N_WIFI_SRV_CALL];

/// Shadow state: what the resolver WOULD do. Nothing here restarts anything; `superv::probe_tick` keeps today's policy.
pub struct Live {
    pub resolver: [u8; 4],
    id: u16,
    ans: [u8; 512],
    ans_len: usize,
    ans_ms: Option<u64>,
    #[cfg_attr(not(feature = "cm5"), allow(dead_code))]
    next_ms: u64,
    cursor: usize,
    /// The last outcome of `superv::probe_tick` per slot (el0-lansvc, el0-tlshost, el0-hsh, el0-wpa); healthy until asked.
    call_ok: [bool; 4],
    /// Per node: 0 not resolved yet, 1 Healthy, 2 Blocked (cause in `cause`), 3 Act.
    pub state: [u8; NODES.len()],
    pub cause: [u8; NODES.len()],
    pub resolves: u64,
    pub changes: u64,
    pub sent: u64,
    pub accepted: u64,
    pub refused: u64,
    pub tls_skipped: u64,
    pub cost_max_us: u64,
    /// The worst resolve per target node (µs): which probe the cost comes from.
    pub cost_us: [u32; NODES.len()],
    /// wifiheal's class at its last step was Healthy (`note_wifi`); healthy until it has stepped.
    wifi_link_ok: bool,
    /// `rules::PROG_RUNS` and `CLASSIFIED` when detect.tap was last resolved.
    last_runs: usize,
    last_classified: usize,
    /// Resolve a node out of turn when one of its cheap inputs changes (row 2b, 2026-12-21: in turn, wan.link took
    /// 93 to 113 s to fail; a cycle is 9 beats of 15 s). Off only for the self-test rows that steer `cursor`.
    prompt: bool,
    /// The cheap inputs at the last resolve, one bit per node (`inputs`); `u16::MAX` = none seen yet.
    last_in: u16,
    /// Nodes to resolve before the round robin resumes: a changed node and everything that needs it.
    pending: u16,
}

/// Frames handed to `packet::verdict` (the detector's tap), counted on its existing `classify` line (bench only).
static CLASSIFIED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Called from `packet::verdict` for every frame it classifies.
#[inline(always)]
pub fn note_classified() {
    use core::sync::atomic::Ordering::Relaxed;
    CLASSIFIED.store(CLASSIFIED.load(Relaxed).wrapping_add(1), Relaxed); // one data-plane core: a plain load + store
}

/// Called beside `superv::wifi_heal` with wifiheal's verdict for this step.
#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub fn note_wifi(healthy: bool) {
    live().wifi_link_ok = healthy;
}

static mut LIVE: Live = Live::new();

pub fn live() -> &'static mut Live {
    unsafe { &mut *core::ptr::addr_of_mut!(LIVE) }
}

/// Called from `superv::probe_tick` with each probe outcome (slot order of `superv::PROBE_NAMES`).
pub fn note_call(slot: usize, ok: bool) {
    if let Some(c) = live().call_ok.get_mut(slot) {
        *c = ok;
    }
}

/// Is `f` an IPv4/UDP frame to `wan_ip`:`DNS_PORT_LOCAL`? (Then it is consumed, never NATed.)
fn is_ours(f: &[u8], wan_ip: [u8; 4]) -> bool {
    if f.len() < 42 || f[12..14] != [0x08, 0x00] || f[14] >> 4 != 4 || f[23] != 17 || f[30..34] != wan_ip {
        return false;
    }
    let u = 14 + ((f[14] & 0x0f) as usize) * 4;
    u + 8 <= f.len() && u16::from_be_bytes([f[u + 2], f[u + 3]]) == DNS_PORT_LOCAL
}

impl Live {
    pub const fn new() -> Live {
        Live { resolver: [0; 4], id: 0, ans: [0; 512], ans_len: 0, ans_ms: None, next_ms: 0, cursor: 0, call_ok: [true; 4],
            state: [0; NODES.len()], cause: [0; NODES.len()], resolves: 0, changes: 0, sent: 0, accepted: 0, refused: 0,
            tls_skipped: 0, cost_max_us: 0, cost_us: [0; NODES.len()], wifi_link_ok: true, last_runs: 0, last_classified: 0, prompt: true, last_in: u16::MAX, pending: 0 }
    }

    /// An inbound WAN frame. True = it was for the probe's port (consumed); the answer is kept only if it comes from the
    /// resolver we asked, from port 53, and `wandns::accept` takes it.
    pub fn on_wan_frame(&mut self, f: &[u8], wan_ip: [u8; 4], now_ms: u64) -> bool {
        if !is_ours(f, wan_ip) {
            return false;
        }
        let u = 14 + ((f[14] & 0x0f) as usize) * 4;
        let from = [f[26], f[27], f[28], f[29]];
        let sport = u16::from_be_bytes([f[u], f[u + 1]]);
        let ulen = (u16::from_be_bytes([f[u + 4], f[u + 5]]) as usize).min(f.len() - u);
        let p = f.get(u + 8..u + ulen.max(8)).unwrap_or(&[]);
        if from == self.resolver && sport == 53 && p.len() <= self.ans.len() && crate::wandns::accept(p, self.id) {
            self.ans[..p.len()].copy_from_slice(p);
            self.ans_len = p.len();
            self.ans_ms = Some(now_ms);
            self.accepted += 1;
        } else {
            self.refused += 1;
        }
        true
    }

    /// The query frame for this beat (None = nothing to send). `id` from the hardware RNG.
    #[allow(clippy::too_many_arguments)]
    fn query_frame(&mut self, id: u16, resolver: [u8; 4], wan_ip: [u8; 4], mac: &[u8; 6], gw_mac: &[u8; 6], out: &mut [u8; 128]) -> usize {
        self.id = id;
        self.resolver = resolver;
        self.sent += 1;
        crate::wanntp::udp4(out, mac, gw_mac, wan_ip, resolver, DNS_PORT_LOCAL, 53, &crate::wandns::query(id))
    }

    /// detect.tap, Observed (no frame is injected: a synthetic hit would write per-rule state and go through
    /// `decide()` on a live device): the rule plane is armed, and if frames reached the tap since the last check, the
    /// rule programs ran on them.
    fn detect_tap(&mut self) -> bool {
        use core::sync::atomic::Ordering::Relaxed;
        let (runs, cls) = (crate::rules::PROG_RUNS.load(Relaxed), CLASSIFIED.load(Relaxed));
        let ok = crate::rules::active_rules() > 0 && (cls == self.last_classified || runs != self.last_runs);
        (self.last_runs, self.last_classified) = (runs, cls);
        ok
    }

    /// Resolve the next target with the live facts. Returns (target, verdict) when a target was resolved.
    fn resolve_next(&mut self, now_ms: u64, wan_up: bool, tls_idle: bool, wifi_srv: bool) -> (u8, Verdict) {
        let fresh = self.ans_ms.is_some_and(|t| now_ms.saturating_sub(t) <= FRESH_MS);
        let target = match self.prompt_target(fresh, wan_up, wifi_srv) {
            Some(t) => t,
            None => {
                let t = TARGETS[self.cursor % TARGETS.len()];
                self.cursor = self.cursor.wrapping_add(1);
                t
            }
        };
        let (call, n) = (self.call_ok, self.ans_len);
        let ans = self.ans;
        let wifi_link = self.wifi_link_ok;
        let detect = target != hal::svcdeps::N_DETECT || self.detect_tap();
        let mut skipped = false;
        let t0 = crate::clock::ticks();
        let v = Resolver::new(&NODES, |i| match i {
            N_LANSVC_CALL => call[0],
            N_TLSHOST_CALL => call[1],
            N_WAN_LINK => wan_up,
            N_DNS_RESOLVER => fresh,
            N_DNS_UPSTREAM => call[0] && fresh && dns_upstream(&ans[..n]),
            N_TLS_HELLO if tls_idle => tls_hello(),
            N_TLS_HELLO => {
                skipped = true;
                true // a client holds the slot: not asked this time
            }
            N_WIFI_SRV_CALL => wifi_srv,
            N_WIFI_LINK => wifi_link,
            N_DETECT => detect,
            _ => true,
        })
        .resolve(target);
        let us = us_since(t0);
        self.cost_max_us = self.cost_max_us.max(us);
        let c = &mut self.cost_us[target as usize];
        *c = (*c).max(us.min(u32::MAX as u64) as u32);
        self.tls_skipped += skipped as u64;
        self.resolves += 1;
        (target, v)
    }

    fn record(&mut self, target: u8, v: Verdict) -> bool {
        let (s, c) = match v {
            Verdict::Healthy => (1, 0),
            Verdict::Blocked { cause } => (2, cause),
            Verdict::Act => (3, 0),
        };
        let t = target as usize;
        let changed = self.state[t] != s || self.cause[t] != c;
        if changed {
            self.state[t] = s;
            self.cause[t] = c;
            self.changes += 1;
        }
        changed
    }
}

/// One AP-loop beat (CM5 bench, `svcdeps`): due once per `PERIOD_MS`. Sends the resolver probe on the WAN, resolves
/// one target, and prints only when a target's verdict changes. `tls_idle`: the TLS host's last session slot is idle.
#[cfg(feature = "cm5")]
pub fn live_beat(up: &arch_aarch64::uplink::UplinkResult, tls_idle: bool, now_ms: u64) {
    let l = live();
    if now_ms < l.next_ms {
        return;
    }
    l.next_ms = now_ms + PERIOD_MS;
    // the lease AND a frame on the internet sub-interface within 15 s (the 5 s ARP probe to the gateway answers it):
    // the AP's own WAN-up test (G16), so a gateway gone with the link up fails wan.link (row 2b)
    let wan_up = wan_usable(arch_aarch64::uplink::wan_alive(up, 15_000), up.gw_mac != [0u8; 6], wan_carrier());
    if wan_up {
        if let Some(w) = arch_aarch64::rng200::next_word_strict() {
            let resolver = if up.dhcp.dns != [0u8; 4] { up.dhcp.dns } else { [8, 8, 8, 8] };
            let mut tb = [0u8; 128];
            let k = l.query_frame(w as u16, resolver, up.dhcp.yiaddr, &up.mac, &up.gw_mac, &mut tb);
            let _ = arch_aarch64::uplink::wan_tx(up, &tb[..k]);
        }
    }
    // wifi.srv: the el0-wifi bus server is not in its restart backoff ("absent": none in this flavour, nothing to block on)
    let wifi_srv = crate::el0srv::keyer::bus_health().0 != "backoff";
    let (target, v) = l.resolve_next(now_ms, wan_up, tls_idle, wifi_srv);
    if l.record(target, v) {
        let name = hal::svcdeps::node_name(target);
        match v {
            Verdict::Healthy => arch_aarch64::_print(format_args!(" [SVCDEPS] {} healthy (shadow)\n", name)),
            Verdict::Blocked { cause } => arch_aarch64::_print(format_args!(
                " [SVCDEPS] {} Blocked on {} (shadow: no rung would be spent)\n", name, hal::svcdeps::node_name(cause))),
            Verdict::Act => arch_aarch64::_print(format_args!(
                " [SVCDEPS] {} failed with its needs healthy (shadow: would act on {})\n",
                name, hal::svcdeps::owner(target).map_or("nothing, probe-only: report", hal::superv::component_name))),
        }
    }
}

/// The live resolver driven without the AP loop (QEMU): a reply frame from the resolver is consumed and accepted, one
/// from elsewhere is consumed and refused, the targets resolve in turn, a stale answer blocks dns.upstream on the
/// resolver, and a busy TLS slot is skipped, not probed.
#[cfg(not(feature = "cm5"))]
pub fn live_selftest() -> bool {
    let saved = core::mem::replace(live(), Live::new());
    let l = live();
    l.prompt = false; // the rows below steer `cursor`; the out-of-turn row is last
    let (wan_ip, res, mac, gw) = ([192, 0, 2, 10], [192, 0, 2, 53], [2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
    let mut q = [0u8; 128];
    let k = l.query_frame(0x1234, res, wan_ip, &mac, &gw, &mut q);
    let query_ok = k == 14 + 20 + 8 + crate::wandns::QUERY_LEN && q[36..38] == 53u16.to_be_bytes();
    // the resolver's answer, framed back to us
    let mut a = [0u8; 64];
    let n = crate::wandns::sample_answer(0x1234, &mut a);
    let mut f = [0u8; 128];
    let m = crate::wanntp::udp4(&mut f, &gw, &mac, res, wan_ip, 53, DNS_PORT_LOCAL, &a[..n]);
    let consumed = l.on_wan_frame(&f[..m], wan_ip, 1_000) && l.accepted == 1;
    let mut g = [0u8; 128];
    let m2 = crate::wanntp::udp4(&mut g, &gw, &mac, [198, 51, 100, 1], wan_ip, 53, DNS_PORT_LOCAL, &a[..n]);
    let foreign = l.on_wan_frame(&g[..m2], wan_ip, 1_000) && l.refused == 1 && !l.on_wan_frame(&g[..m2], [192, 0, 2, 11], 1_000);
    // fresh answer, WAN up: the four leaves resolve Healthy in turn
    let all = (0..4).all(|_| l.resolve_next(2_000, true, true, true).1 == Verdict::Healthy) && l.cursor == 4;
    // ...and a whole cycle records a verdict for every node, needs included (none left "unresolved": CM5 2026-12-20)
    l.cursor = 0;
    for _ in 0..TARGETS.len() {
        let (t, v) = l.resolve_next(2_000, true, true, true);
        l.record(t, v);
    }
    let every = l.state.iter().all(|&s| s == 1) && TARGETS.len() == NODES.len();
    l.state = [0; NODES.len()];
    l.cause = [0; NODES.len()];
    // the answer goes stale: dns.upstream is Blocked on the resolver
    let stale = l.resolve_next(2_000 + FRESH_MS + 1_000, true, true, true) == (N_DNS_UPSTREAM, Verdict::Blocked { cause: N_DNS_RESOLVER });
    // the WAN goes down: the cause moves to the WAN, and record() reports the change once
    let (t, v) = { l.cursor = 0; l.resolve_next(2_000 + FRESH_MS + 1_000, false, true, true) };
    let wan = v == Verdict::Blocked { cause: N_WAN_LINK } && l.record(t, v) && !l.record(t, v);
    // lansvc's last probe failed: blocked on lansvc
    l.call_ok[0] = false;
    l.cursor = 0;
    let lansvc = l.resolve_next(2_000, true, true, true).1 == Verdict::Blocked { cause: N_LANSVC_CALL };
    // Two faults on one chain (ADR 0089 D10, #2668): lansvc failing AND the WAN down, the answer stale. Every
    // dependent names the deepest cause, lansvc.call, and lansvc.call itself acts.
    let tw = 2_000 + FRESH_MS + 1_000;
    l.cursor = 0;
    let up2 = l.resolve_next(tw, false, true, true);
    l.cursor = 4;
    let ls2 = l.resolve_next(tw, false, true, true);
    l.cursor = 5;
    let wl2 = l.resolve_next(tw, false, true, true);
    l.cursor = 6;
    let dr2 = l.resolve_next(tw, false, true, true);
    let deep = Verdict::Blocked { cause: N_LANSVC_CALL };
    let two_faults = up2 == (N_DNS_UPSTREAM, deep) && ls2 == (N_LANSVC_CALL, Verdict::Act) && wl2 == (N_WAN_LINK, deep) && dr2 == (N_DNS_RESOLVER, deep);
    // Detection coverage (ADR 0089 D10, #2668): lansvc's own echo probe says healthy, but its DNS service is broken
    // (here: a fresh, accepted answer it cannot walk). The dependent's service-level probe, dns.upstream, fails with
    // every need healthy, and the shadow verdict acts on its owner, el0-lansvc.
    l.call_ok[0] = true;
    let keep = l.ans_len;
    l.ans_len = 12; // the DNS header only
    l.cursor = 0;
    let covered = l.resolve_next(2_000, true, true, true) == (N_DNS_UPSTREAM, Verdict::Act)
        && hal::svcdeps::owner(N_DNS_UPSTREAM).map(hal::superv::component_name) == Some("el0-lansvc");
    l.ans_len = keep;
    // The carrier is cut and the lease lives on (CM5 row 2, 2026-12-20): wan.link fails on the wire, so it acts, and
    // with the answer stale dns.resolver and dns.upstream are blocked on wan.link, not blamed themselves.
    let rule = wan_usable(true, true, None) && wan_usable(true, true, Some(true)) && !wan_usable(true, true, Some(false))
        && !wan_usable(false, true, Some(true)) && !wan_usable(true, false, None) && wan_carrier().is_none();
    let cut = wan_usable(true, true, Some(false));
    l.cursor = 5;
    let cwl = l.resolve_next(tw, cut, true, true);
    l.cursor = 6;
    let cdr = l.resolve_next(tw, cut, true, true);
    l.cursor = 0;
    let cup = l.resolve_next(tw, cut, true, true);
    let onw = Verdict::Blocked { cause: N_WAN_LINK };
    let carrier = rule && cwl == (N_WAN_LINK, Verdict::Act) && cdr == (N_DNS_RESOLVER, onw) && cup == (N_DNS_UPSTREAM, onw);
    l.call_ok[0] = false;
    // a client holds the TLS slot: tls.hello is skipped, never probed
    l.cursor = 1;
    let busy = l.resolve_next(2_000, true, false, true).1 == Verdict::Healthy && l.tls_skipped == 1;
    // wifi: the bus server in backoff blocks wifi.link on wifi.srv; the server up and the link unhealthy -> act on wifi
    l.call_ok[0] = true;
    l.wifi_link_ok = false;
    l.cursor = 2;
    let wifi_blocked = l.resolve_next(2_000, true, true, false) == (hal::svcdeps::N_WIFI_LINK, Verdict::Blocked { cause: N_WIFI_SRV_CALL });
    l.cursor = 2;
    let wifi_act = l.resolve_next(2_000, true, true, true).1 == Verdict::Act;
    // detect.tap: frames reached the tap and no rule ran -> act (probe-only: report); rules ran -> healthy; no frames -> healthy
    use core::sync::atomic::Ordering::Relaxed;
    let armed = crate::rules::active_rules() > 0;
    let runs = crate::rules::PROG_RUNS.load(Relaxed);
    (l.last_runs, l.last_classified) = (runs, CLASSIFIED.load(Relaxed));
    note_classified();
    l.cursor = 3;
    let tap_dead = l.resolve_next(2_000, true, true, true).1 == Verdict::Act;
    l.last_runs = runs.wrapping_sub(1);
    note_classified();
    l.cursor = 3;
    let tap_ok = l.resolve_next(2_000, true, true, true).1 == Verdict::Healthy;
    l.cursor = 3;
    let tap_idle = l.resolve_next(2_000, true, true, true).1 == Verdict::Healthy;
    let detect = armed && tap_dead && tap_ok && tap_idle;
    // Out of turn (row 2b, 2026-12-21): with everything steady the round robin goes on; the WAN input flips and the
    // next three resolves are wan.link (act), then dns.resolver and dns.upstream (blocked on it), whatever the cursor
    // says; then the round robin resumes where it was. The WAN back: wan.link is resolved at once again (healthy).
    let tf = 2_000 + FRESH_MS + 1_000;
    (l.prompt, l.last_in, l.pending, l.call_ok, l.wifi_link_ok) = (true, u16::MAX, 0, [true; 4], true);
    l.cursor = 1;
    let steady = l.resolve_next(tf, true, true, true).0 == TARGETS[1] && l.resolve_next(tf, true, true, true).0 == TARGETS[2];
    let r1 = l.resolve_next(tf, false, true, true);
    let r2 = l.resolve_next(tf, false, true, true);
    let r3 = l.resolve_next(tf, false, true, true);
    let onw = Verdict::Blocked { cause: N_WAN_LINK };
    let resumed = l.resolve_next(tf, false, true, true).0 == TARGETS[3];
    let back = l.resolve_next(tf, true, true, true).0 == N_WAN_LINK;
    let prompt = steady && r1 == (N_WAN_LINK, Verdict::Act) && r2 == (N_DNS_RESOLVER, onw) && r3 == (N_DNS_UPSTREAM, onw) && resumed && back;
    let pass = query_ok && consumed && foreign && all && every && stale && wan && lansvc && two_faults && covered && carrier && busy && wifi_blocked && wifi_act && detect && prompt;
    arch_aarch64::_print(format_args!(
        " [P-svcdeps-live] {} — ADR 0089 D3 live resolver (shadow, observe only): the query frame={} | the resolver's reply consumed and accepted={} | a reply from another address consumed and refused, another destination left alone={} | four leaves healthy in turn={} | one cycle gives every node a verdict={} | a stale answer blocks dns.upstream on dns.resolver={} | the WAN down moves the cause, reported once={} | lansvc's failed probe blocks DNS on it={} | two faults on one chain (lansvc + WAN): every dependent names lansvc.call, it acts={} | a fault lansvc's own probe misses is found by dns.upstream's and acts on el0-lansvc={} | the carrier cut with the lease alive: wan.link acts, dns.resolver and dns.upstream are blocked on it={} | a busy TLS slot is skipped, not probed={} | el0-wifi in backoff blocks wifi.link on wifi.srv={} | wifi.link down with its server up acts={} | detect.tap: frames reached the tap with no rule run acts, rules ran or no frames is healthy={} | an input that flips is resolved out of turn, cause first, then the round robin resumes={} | worst resolve {} us (QEMU)\n",
        if pass { "PASS" } else { "FAIL" }, query_ok, consumed, foreign, all, every, stale, wan, lansvc, two_faults, covered, carrier, busy, wifi_blocked, wifi_act, detect, prompt, l.cost_max_us
    ));
    *live() = saved;
    pass
}

/// `GET /api/svcdeps` (bench `svcdeps`, owner session): the shadow resolver's view of the nine probes, for the metal
/// row and Mission Control. `state` is what it last resolved for the node ("unresolved" until its first beat: a
/// cycle is 135 s); `cost_max_us` its worst resolve; `cause` is the
/// need it was blocked on. Read only; nothing here acts.
pub fn render(w: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write;
    let l = live();
    let _ = write!(w, "{{\"mode\":\"shadow\",\"period_ms\":{},\"nodes\":[", PERIOD_MS);
    for (i, n) in NODES.iter().enumerate() {
        w.raw(if i > 0 { ",{\"name\":" } else { "{\"name\":" });
        w.string(n.name);
        w.raw(",\"owner\":");
        match n.owner {
            Some(o) => w.string(hal::superv::component_name(o)),
            None => w.raw("null"),
        }
        w.raw(",\"needs\":[");
        for (j, &k) in n.needs.iter().enumerate() {
            if j > 0 {
                w.raw(",");
            }
            w.string(hal::svcdeps::node_name(k));
        }
        w.raw("],\"state\":");
        w.string(match l.state[i] {
            1 => "healthy",
            2 => "blocked",
            3 => "act",
            _ => "unresolved",
        });
        let _ = write!(w, ",\"cost_max_us\":{}", l.cost_us[i]);
        w.raw(",\"cause\":");
        if l.state[i] == 2 {
            w.string(hal::svcdeps::node_name(l.cause[i]));
        } else {
            w.raw("null");
        }
        w.raw("}");
    }
    let _ = write!(w, "],\"resolves\":{},\"changes\":{},\"resolver_queries\":{},\"resolver_answers\":{},\"refused_frames\":{},\"tls_skipped\":{},\"cost_max_us\":{}}}",
        l.resolves, l.changes, l.sent, l.accepted, l.refused, l.tls_skipped, l.cost_max_us);
}

/// The WAN port's carrier (K-NIR row 2, 2026-12-20): a DHCP lease outlives a pulled cable, so `wan.link` needs the
/// wire itself. On CM5 the WAN is end0 (the GEM, `uplink::wan_start(Nic::End0, ..)`), and its PHY's own link bit
/// (`gem::phy_link_up(0)`, BMSR read twice) is the reliable signal (the RP1 RGMII status bit reads 0 at a negotiated
/// 1G). One MDIO read pair, no register writes, safe in the running datapath. Call it only after the WAN came up
/// (MDC/MPE are set by the GEM bring-up), as `live_beat` runs. `None` = not known here (QEMU, or not CM5).
#[cfg(feature = "cm5")]
pub fn wan_carrier() -> Option<bool> {
    Some(arch_aarch64::gem::phy_link_up(0))
}
/// See the CM5 version: there is no WAN PHY to read here.
#[cfg(not(feature = "cm5"))]
pub fn wan_carrier() -> Option<bool> {
    None
}

/// `wan.link`'s own probe. `lease`: on CM5, `uplink::wan_alive(up, 15_000)`: a usable lease AND a frame received on
/// the internet sub-interface within 15 s. The datapath ARPs the gateway every 5 s, so a gateway that is there
/// keeps it true even when its upstream is dead (that is dns.resolver's to find), and a gateway gone with the link
/// up makes it false (row 2b). `gateway`: its MAC is known. `carrier`: the WAN PHY's link bit; a lease outlives a
/// pulled cable (CM5 row 2, 2026-12-20), and `None` (not known here) leaves the other two to decide.
pub fn wan_usable(lease: bool, gateway: bool, carrier: Option<bool>) -> bool {
    lease && gateway && carrier != Some(false)
}

/// The probes whose input is known without asking (one bit per node): an input that flips is a reason to resolve
/// its node now. tls.hello, dns.upstream and detect.tap are asked only in turn.
fn inputs(call: [bool; 4], fresh: bool, wan_up: bool, wifi_srv: bool, wifi_link: bool) -> u16 {
    let b = |on: bool, n: u8| (on as u16) << n;
    b(call[0], N_LANSVC_CALL) | b(call[1], N_TLSHOST_CALL) | b(wan_up, N_WAN_LINK) | b(fresh, N_DNS_RESOLVER) | b(wifi_srv, N_WIFI_SRV_CALL)
        | b(wifi_link, hal::svcdeps::N_WIFI_LINK)
}

/// `nodes` and every node that needs one of them, directly or through others.
fn with_dependents(mut nodes: u16) -> u16 {
    for _ in 0..NODES.len() {
        for (i, n) in NODES.iter().enumerate() {
            if n.needs.iter().any(|&d| nodes & (1 << d) != 0) {
                nodes |= 1 << i;
            }
        }
    }
    nodes
}

impl Live {
    /// A node to resolve out of turn, if an input changed: the changed nodes and their dependents, each one whose
    /// needs are not themselves pending first (the cause before what it blocks). None = the round robin's turn.
    fn prompt_target(&mut self, fresh: bool, wan_up: bool, wifi_srv: bool) -> Option<u8> {
        if !self.prompt {
            return None;
        }
        let now = inputs(self.call_ok, fresh, wan_up, wifi_srv, self.wifi_link_ok);
        if self.last_in != u16::MAX {
            self.pending |= with_dependents(now ^ self.last_in);
        }
        self.last_in = now;
        let pending = self.pending;
        let pick = (0..NODES.len() as u8).find(|&i| pending & (1 << i) != 0 && NODES[i as usize].needs.iter().all(|&d| pending & (1 << d) == 0))?;
        self.pending &= !(1 << pick);
        Some(pick)
    }
}
