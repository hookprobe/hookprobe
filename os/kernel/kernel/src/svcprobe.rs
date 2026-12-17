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
use hal::svcdeps::{N_DNS_RESOLVER, N_DNS_UPSTREAM, N_LANSVC_CALL, N_TLSHOST_CALL, N_TLS_HELLO, N_WAN_LINK};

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
