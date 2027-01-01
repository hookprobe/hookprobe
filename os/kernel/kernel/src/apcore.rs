// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! G0 — the AP data plane, pulled out of the `cm5`-only AP loop in `main.rs` so QEMU can test it.
//!
//! Step 1 (this file): `forward4`, the decision ladder for one client IPv4 frame leaving the LAN (Wi-Fi or
//! eth1): `<if> in` ACL / prefix-lists → route (WAN or management sub-interface, by prefix / source / metric /
//! liveness) → `<egress> out` → session hold (ADR 0053) → per-device policy (G9) → exfil accounting (G3) →
//! Shield (ADR 0052: answer / reject DNS) → SNAT + send, or reject / drop. It was the `fwd4!` macro; the AP
//! loop now calls this with a hardware `ApNic` and the self-test with a recording fake.
//!
//! Nothing here names a driver (cyw43, uplink, rtl8111, gem): every effect goes through `ApNic`, so the
//! code QEMU runs is the code the board runs. Generic over `N: ApNic` (monomorphised, no `dyn` on the
//! hot path) and copy-free (the frame is borrowed; SNAT writes into the caller's scratch buffer).

use arch_aarch64::nat::{self, NatStats};
use hal::policy::{Act, Dir, If, Policy};

/// The management sub-interface as the data plane needs it (a copy — never a reference into a driver static).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MgmtView {
    pub ip: [u8; 4],
    pub mac: [u8; 6],
    pub gw: [u8; 4],
    /// The gateway MAC is resolved (a route via mgmt is usable).
    pub up: bool,
}

/// The WAN lease as the data plane needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WanView {
    pub ip: [u8; 4],
    pub mac: [u8; 6],
    pub gw_mac: [u8; 6],
    pub dns: [u8; 4],
}

/// Every effect the data plane has on the outside world.
pub trait ApNic {
    fn ticks(&self) -> u64;
    /// The WAN is usable for routing (link + recent RX + G16 health probes).
    fn wan_up(&self) -> bool;
    fn wan(&self) -> WanView;
    /// ARP-resolved MAC of a WAN next hop (`route … via wan gw X`), None = not resolved yet.
    fn wan_nexthop(&mut self, ip: [u8; 4]) -> Option<[u8; 6]>;
    fn wan_tx(&mut self, f: &[u8]) -> bool;
    fn mgmt(&self) -> Option<MgmtView>;
    fn mgmt_nexthop(&mut self, ip: [u8; 4]) -> Option<[u8; 6]>;
    fn mgmt_tx(&mut self, f: &[u8]) -> bool;
    /// IPv6 packet (no Ethernet header) out the WAN.
    fn wan_tx6(&mut self, ip6: &[u8]) -> bool;
    /// Monotonic counter + its frequency (rate windows).
    fn now(&self) -> u64;
    fn freq(&self) -> u64;
    /// F1: the largest IPv4 packet the WAN carries (1492 in a PPPoE session, else 1500).
    fn wan_mtu(&self) -> usize {
        1500
    }
}

/// Per-interface policy counters `[lan, eth1, wan, mgmt]` + forwarding failures (the beat prints them).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FwdCounters {
    pub pol_drop: [u32; 4],
    pub pol_block: [u32; 4],
    pub pol_via_mgmt: u32,
    /// Routed to a next hop whose MAC is not resolved yet (mgmt or a `via wan gw`).
    pub pol_mgmt_nh_miss: u32,
    pub nat_tx_fail: u32,
    /// `lan|eth1 out` blocks after un-NAT act as drops (a reject would have to be re-NATed).
    pub block_as_drop: u32,
    /// G19: flows the signed `tunnel` carries whose route said `via mgmt` — sent through the tunnel (or dropped
    /// when it cannot send), never in cleartext out the management interface (routing review 2026-11-11).
    pub g19_over_mgmt_route: u32,
    /// A-03: client frames for one of the device's OWN addresses (management / WAN) refused here, never
    /// routed out to come back as a hairpin through the upstream router.
    pub to_self_refused: u32,
    /// Client frames refused because of who sent them or where they go by the owner's word: the device's policy
    /// (quarantine, isolate, internet_only / lan_only) or an owner hold on an address. They are not ACL drops and
    /// are not in `pol_drop`; before this counter nothing on the device showed them (live rows 2026-12-25).
    pub dev_refused: u32,
    /// A-01: client packets refused because they went to an upstream private network.
    pub upstream_private_refused: u32,
    /// A route's `gw` stopped answering ARP: taken out of route selection (metric failover) until it answers.
    pub nh_dead: u32,
    /// F1 (MVP gap plan 2026-12-09): ICMP Time Exceeded sent for a forwarded packet with TTL <= 1.
    pub icmp_ttl: u32,
    /// F1: ICMP Fragmentation Needed sent for a DF packet larger than the WAN MTU (PMTU discovery).
    pub icmp_frag_needed: u32,
    /// F1: packets without DF larger than the WAN MTU, sent as fragments (RFC 791 / RFC 1812 §5.2.6).
    pub frag_out: u32,
    /// F1: an ICMP error not sent because 20 had gone out in the last second (RFC 1812 §4.3.2.8).
    pub icmp_limited: u32,
    /// F1: an over-MTU packet not sent (IP options, or a fragment would not fit): dropped and counted.
    pub too_big_drop: u32,
    /// F1: the ICMP error rate window (second start, count).
    pub icmp_win: (u64, u32),
}

/// F1: at most 20 ICMP errors per second toward the LAN.
fn icmp_ok<N: ApNic>(c: &mut FwdCounters, nic: &N) -> bool {
    let sec = nic.now() / nic.freq().max(1);
    if c.icmp_win.0 != sec {
        c.icmp_win = (sec, 0);
    }
    if c.icmp_win.1 >= 20 {
        c.icmp_limited += 1;
        return false;
    }
    c.icmp_win.1 += 1;
    true
}

/// F1: before a client IPv4 packet is routed out: TTL <= 1 gets ICMP Time Exceeded; a DF packet larger than `mtu`
/// gets ICMP Fragmentation Needed carrying `mtu`. Returns true when the packet stops here (an answer was due).
fn icmp_feedback<N: ApNic>(frame: &[u8], mtu: usize, cfg: &FwdCfg, c: &mut FwdCounters, nic: &N, reply: &mut dyn FnMut(&[u8]) -> bool) -> bool {
    if frame.len() < 34 || frame[12] != 0x08 || frame[13] != 0x00 {
        return false;
    }
    let tot = u16::from_be_bytes([frame[16], frame[17]]) as usize;
    let df = frame[20] & 0x40 != 0;
    let head = if frame[22] <= 1 {
        [11u8, 0, 0, 0, 0, 0, 0, 0]
    } else if tot > mtu && df {
        let m = (mtu as u16).to_be_bytes();
        [3u8, 4, 0, 0, 0, 0, m[0], m[1]]
    } else {
        return false;
    };
    // built first: a packet that gets no answer (an ICMP error, a broadcast source) spends no rate budget. The
    // counters count errors SENT (review 2026-12-09: they went up for withheld and rate-limited ones too).
    let mut out = [0u8; 128];
    if let Some(k) = arch_aarch64::reject::icmp4_error(frame, &cfg.our_ip, &cfg.me, head, &mut out) {
        if icmp_ok(c, nic) {
            let _ = reply(&out[..k]);
            if head[0] == 11 {
                c.icmp_ttl += 1;
            } else {
                c.icmp_frag_needed += 1;
            }
        }
    }
    true
}

/// F1: send an Ethernet/IPv4 packet `f` (already NATed) larger than `mtu` as fragments of at most `mtu` bytes
/// (RFC 791): every fragment carries the 20-byte header with MF and the offset set and its own checksum. A packet
/// with IP options is not fragmented (RFC 791 option copying is not implemented): false, the caller counts it.
pub fn send_fragments(f: &[u8], mtu: usize, send: &mut dyn FnMut(&[u8]) -> bool) -> bool {
    if f.len() < 34 || f[14] != 0x45 || mtu < 68 {
        return false;
    }
    let tot = (u16::from_be_bytes([f[16], f[17]]) as usize).min(f.len() - 14);
    let fl = u16::from_be_bytes([f[20], f[21]]);
    if fl & 0x4000 != 0 || tot <= 20 {
        return false; // DF: never fragmented here (the caller answers Fragmentation Needed)
    }
    let base = (fl & 0x1fff) as usize; // already a fragment: keep its place in the original datagram
    let orig_mf = fl & 0x2000 != 0;
    let chunk = ((mtu - 20) / 8) * 8;
    let payload = &f[34..14 + tot];
    let mut buf = [0u8; 1514];
    let mut off = 0usize;
    let mut ok = true;
    while off < payload.len() {
        let n = chunk.min(payload.len() - off);
        let last = off + n == payload.len();
        if 34 + n > buf.len() {
            return false;
        }
        buf[..34].copy_from_slice(&f[..34]);
        buf[34..34 + n].copy_from_slice(&payload[off..off + n]);
        buf[16..18].copy_from_slice(&((20 + n) as u16).to_be_bytes());
        let mf = if last { orig_mf } else { true };
        let fo = (base + off / 8) as u16 | if mf { 0x2000 } else { 0 };
        buf[20..22].copy_from_slice(&fo.to_be_bytes());
        buf[24] = 0;
        buf[25] = 0;
        let ck = hal::inet_csum(&buf[14..34], 0);
        buf[24..26].copy_from_slice(&ck.to_be_bytes());
        ok &= send(&buf[..34 + n]);
        off += n;
    }
    ok
}

// ---- next-hop liveness (routing review 2026-11-11) -----------------------------------------------------------
// A `route … gw X` whose X never answers ARP used to blackhole: the route stayed selected and every packet was
// dropped "next hop unresolved". Now X counts as down once it has stayed unresolved for NH_DEAD_MS (≈3 ARP
// requests at the 1/s limit) and route selection skips it, so the metric failover applies; while down it is
// re-probed at most once a second and comes back as soon as it answers. Single writer: the forwarding path.
// Keyed by (egress, gateway) — a VRF id joins the key with R1 (ADR 0060/0061).
const NH_DEAD_MS: u64 = 3_000;
const NH_SLOTS: usize = 8;
#[derive(Clone, Copy)]
struct NhLive {
    via: u8,
    gw: [u8; 4],
    first_miss_ms: u64,
    dead: bool,
    last_probe_ms: u64,
}
static mut NH: [NhLive; NH_SLOTS] = [NhLive { via: 0xff, gw: [0; 4], first_miss_ms: 0, dead: false, last_probe_ms: 0 }; NH_SLOTS];

fn nh_tab() -> &'static mut [NhLive; NH_SLOTS] {
    unsafe { &mut *core::ptr::addr_of_mut!(NH) }
}
fn nh_is_dead(via: If, gw: [u8; 4]) -> bool {
    nh_tab().iter().any(|e| e.via == via as u8 && e.gw == gw && e.dead)
}
/// Record a next-hop resolution result. Returns true when this call declared the next hop dead.
fn nh_note(via: If, gw: [u8; 4], resolved: bool, now_ms: u64) -> bool {
    let t = nh_tab();
    let i = match t.iter().position(|e| e.via == via as u8 && e.gw == gw) {
        Some(i) => i,
        None if resolved => return false,
        None => {
            // a free slot, else the oldest live entry (a dead one is kept: it must stay out of selection)
            let i = t.iter().position(|e| e.via == 0xff).or_else(|| t.iter().position(|e| !e.dead)).unwrap_or(0);
            t[i] = NhLive { via: via as u8, gw, first_miss_ms: now_ms, dead: false, last_probe_ms: now_ms };
            i
        }
    };
    if resolved {
        t[i].via = 0xff;
        t[i].dead = false;
        return false;
    }
    if !t[i].dead && now_ms.saturating_sub(t[i].first_miss_ms) >= NH_DEAD_MS {
        t[i].dead = true;
        return true;
    }
    false
}
/// Re-probe dead next hops (at most once a second each; the resolver itself rate-limits its ARP requests).
fn nh_probe<N: ApNic>(nic: &mut N, now_ms: u64) {
    for i in 0..NH_SLOTS {
        let e = nh_tab()[i];
        if !e.dead || now_ms.saturating_sub(e.last_probe_ms) < 1000 {
            continue;
        }
        nh_tab()[i].last_probe_ms = now_ms;
        let ok = if e.via == If::Mgmt as u8 { nic.mgmt_nexthop(e.gw).is_some() } else { nic.wan_nexthop(e.gw).is_some() };
        if ok {
            let _ = nh_note(if e.via == If::Mgmt as u8 { If::Mgmt } else { If::Wan }, e.gw, true, now_ms);
        }
    }
}
/// `[P-apcore]` only: pretend the tunnel carries this destination (the real `carries` needs a live tunnel).
#[cfg(feature = "securechannel")]
static mut TEST_CARRY: Option<[u8; 4]> = None;
#[cfg(feature = "securechannel")]
fn g19_carries(dst: [u8; 4]) -> bool {
    (unsafe { TEST_CARRY }) == Some(dst) || crate::g19::carries(dst)
}
fn nh_clear() {
    for e in nh_tab().iter_mut() {
        e.via = 0xff;
        e.dead = false;
    }
}

/// Fixed per-port facts.
pub struct FwdCfg {
    /// The AP's own address (the router address in rejects; Shield's resolver for redirected DNS).
    pub our_ip: [u8; 4],
    /// The MAC replies come from on this port (the BSSID on Wi-Fi, the eth1 MAC on eth1).
    pub me: [u8; 6],
    pub inside_net: [u8; 3],
}

/// One client IPv4 frame from `pif` (`nif` = the NAT inside-interface id). `reply` sends a frame back to the
/// client port (Shield answers, TCP RST / ICMP admin-prohibited). Returns true if the frame was sent onward.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn forward4<N: ApNic>(
    frame: &[u8],
    pif: If,
    nif: u8,
    cfg: &FwdCfg,
    pol: &mut Policy,
    nst: &mut NatStats,
    c: &mut FwdCounters,
    nbuf: &mut [u8],
    nic: &mut N,
    reply: &mut dyn FnMut(&[u8]) -> bool,
) -> bool {
    let mut act = Act::Allow;
    let mut egress = If::Wan;
    let mut nh_ip: Option<[u8; 4]> = None;
    // A-01: the packet's facts, and whether an explicit POLICY ACL `allow` entry (not the ACL's default) let it in
    let mut pk: Option<hal::policy::Pkt> = None;
    let mut acl_allow = false;
    if let Some(p) = hal::policy::facts(frame) {
        let (a, d) = pol.check(pif, Dir::In, &p);
        act = a;
        acl_allow = a == Act::Allow && matches!(d, hal::policy::Decided::Acl(_, s) if s != u16::MAX);
        pk = Some(p);
        if act == Act::Allow {
            let mgmt_up = nic.mgmt().is_some_and(|m| m.up);
            let wan_up = nic.wan_up();
            let now_ms = nic.now().saturating_mul(1000) / nic.freq().max(1);
            nh_probe(nic, now_ms);
            let live = |r: &hal::policy::Route| {
                let up = match r.via {
                    If::Wan => wan_up,
                    If::Mgmt => mgmt_up,
                    _ => false,
                };
                up && !r.gw.filter(|g| !g.v6).is_some_and(|g| nh_is_dead(r.via, [g.a[0], g.a[1], g.a[2], g.a[3]]))
            };
            // A-01: a specific signed route (not a default route) to this destination is operator intent, like an
            // explicit ACL `allow` — an internal network the operator chose to reach (e.g. `via mgmt`). Live or not:
            // when that route is down the existing metric failover still applies.
            if pol.route(&p.src, &p.dst, &|_| true).is_some_and(|r| r.dst.len > 0) {
                acl_allow = true;
            }
            if let Some(r) = pol.route_live(&p.src, &p.dst, &live) {
                egress = r.via;
                nh_ip = r.gw.filter(|g| !g.v6).map(|g| [g.a[0], g.a[1], g.a[2], g.a[3]]);
            }
            act = pol.check(egress, Dir::Out, &p).0;
        }
    }
    let pi = pif as usize;
    // answered / refused by Shield, a session hold or a device policy — not an ACL drop
    let mut shield = false;
    // A-03 (LAN assessment 2026-11-14): a client frame for one of the device's OWN addresses (the management or
    // WAN address; the AP's own address is excluded below) is never routed out: NATed to that same address and
    // reflected by the upstream router it reached Mission Control as a SYN from the device's own address. The
    // device answers for itself: refused like a policy reject (G12-M — Mission Control is not offered to Wi-Fi).
    // NOT the AP's own address: DNS to it is answered by Shield further down this function (a refusal here broke every
    // client's DNS to the AP — the bench caught it 2026-11-14, the same day).
    let dst4 = [frame.get(30).copied().unwrap_or(0), frame.get(31).copied().unwrap_or(0), frame.get(32).copied().unwrap_or(0), frame.get(33).copied().unwrap_or(0)];
    if act == Act::Allow && frame.len() >= 34 && dst4 != cfg.our_ip && crate::ratelimit::is_local_ip(u32::from_be_bytes(dst4)) {
        let mut dr = [0u8; 600];
        if let Some(k) = arch_aarch64::reject::reject4(frame, &cfg.our_ip, &cfg.me, &mut dr) {
            let _ = reply(&dr[..k]);
        }
        c.to_self_refused += 1;
        act = Act::Drop;
        shield = true;
    }
    // A-01 (operator 2026-11-17): upstream private networks (beyond the WAN: RFC 1918, 169.254/16) are refused unless
    // an owner exception, an explicit POLICY ACL `allow` or a specific signed route covers them — answered at once (ICMP admin-prohibited /
    // TCP RST, like a policy block) and attributed for Mission Control. The AP's own subnet is not upstream.
    if act == Act::Allow && frame.len() >= 34 && dst4[..3] != cfg.inside_net {
        if let Some(p) = pk {
            let mut smac = [0u8; 6];
            smac.copy_from_slice(&frame[6..12]);
            let mg = nic.mgmt().map(|m| (m.ip, m.gw));
            let now_ms = nic.now().saturating_mul(1000) / nic.freq().max(1);
            if crate::lanaccess::check(&smac, p.src, p.dst, p.dport, p.proto, acl_allow, mg, now_ms) == crate::lanaccess::Verdict::Refused {
                let mut dr = [0u8; 600];
                if let Some(k) = arch_aarch64::reject::reject4(frame, &cfg.our_ip, &cfg.me, &mut dr) {
                    let _ = reply(&dr[..k]);
                }
                c.upstream_private_refused += 1;
                act = Act::Drop;
                shield = true;
            }
        }
    }
    // ADR 0053: a session-made, TTL-bound hold on an IPv4 address (either direction)
    if act == Act::Allow && frame.len() >= 34 {
        let (a, b) = (u32::from_be_bytes([frame[26], frame[27], frame[28], frame[29]]), u32::from_be_bytes([frame[30], frame[31], frame[32], frame[33]]));
        if crate::actions::ip_held(a) || crate::actions::ip_held(b) {
            c.dev_refused += 1;
            act = Act::Drop;
            shield = true;
        }
    }
    // Parity G9: the device's declared policy (DEVICES.TXT / owner journal). DNS to the AP is infrastructure
    // (Shield answers it); everything else forwarded here goes to the internet.
    if act == Act::Allow && frame.len() >= 34 {
        let mut smac = [0u8; 6];
        smac.copy_from_slice(&frame[6..12]);
        // Only DNS asked of the AP itself (the resolver DHCP names; redirected to the upstream resolver) is
        // infrastructure. UDP 53 to any other address is internet traffic like the rest: otherwise a quarantined
        // or isolated device kept a two-way channel to any host that listens on port 53.
        let dns = frame[23] == 17 && frame[30..34] == cfg.our_ip && {
            let u = 14 + ((frame[14] & 0x0f) as usize) * 4;
            frame.get(u + 2..u + 4) == Some(&[0, 53][..])
        };
        let d = if dns { crate::devpolicy::Dest::Infra } else { crate::devpolicy::Dest::Internet };
        if !crate::devpolicy::check(&smac, d) {
            c.dev_refused += 1;
            act = Act::Drop;
            shield = true;
        }
    }
    // Exfil (parity G3): outbound bytes per inside source, observe-only + cooldown.
    if act == Act::Allow && frame.len() >= 34 {
        let src = u32::from_be_bytes([frame[26], frame[27], frame[28], frame[29]]);
        let dst = u32::from_be_bytes([frame[30], frame[31], frame[32], frame[33]]);
        let _ = crate::rules::exfil_verdict(src, dst, u16::from_be_bytes([frame[16], frame[17]]) as u64); #[cfg(feature = "newplace")] crate::newplace::sent4(src, dst, u16::from_be_bytes([frame[16], frame[17]]) as u64);
    }
    // Shield v2 (ADR 0052): every client DNS query (any resolver, UDP and TCP), DoT, DoH names.
    if act == Act::Allow {
        let mut dr = [0u8; 600];
        match crate::shield::on_client_frame(frame, &cfg.me, &mut dr, nic.ticks()) {
            crate::shield::Act::Pass => {}
            crate::shield::Act::Drop => { act = Act::Drop; shield = true; } // F-10: counted by Shield (frag_query), not an ACL drop
            crate::shield::Act::Answer(k) => {
                let _ = reply(&dr[..k]);
                act = Act::Drop;
                shield = true;
            }
            crate::shield::Act::Reject => {
                if let Some(k) = arch_aarch64::reject::reject4(frame, &cfg.our_ip, &cfg.me, &mut dr) {
                    let _ = reply(&dr[..k]);
                }
                act = Act::Drop;
                shield = true;
            }
        }
    }
    match act {
        // G19: a flow the signed `tunnel` policy carries rides the Noise tunnel to the super-PoP (NAT to the inner
        // /32, sealed DATA over UDP 7655) — after every check above (holds, device policy, Shield, IDS).
        #[cfg(feature = "securechannel")]
        Act::Allow if frame.len() >= 34 && g19_carries([frame[30], frame[31], frame[32], frame[33]]) => {
            // routing review 2026-11-11: checked BEFORE the `via mgmt` arm — a carried flow never leaves in
            // cleartext out the management interface; if the tunnel cannot send, the packet is dropped (counted)
            if egress == If::Mgmt {
                c.g19_over_mgmt_route += 1;
            }
            let now_ms = (nic.now().saturating_mul(1000) / nic.freq().max(1)) as i64;
            let ok = crate::g19::send(frame, nif, &cfg.inside_net, nst, nic.ticks(), now_ms, &mut |f| nic.wan_tx(f));
            if !ok {
                c.nat_tx_fail += 1;
            }
            ok
        }
        Act::Allow if egress == If::Mgmt => {
            let Some(mg) = nic.mgmt() else { return false };
            if icmp_feedback(frame, 1500, cfg, c, nic, reply) {
                return false;
            }
            let r = nic.mgmt_nexthop(nh_ip.unwrap_or(mg.gw));
            if let Some(g) = nh_ip {
                let now_ms = nic.now().saturating_mul(1000) / nic.freq().max(1);
                if nh_note(If::Mgmt, g, r.is_some(), now_ms) {
                    c.nh_dead += 1;
                }
            }
            match r {
                Some(nmac) => {
                    let fo = nat::frag_overlaps();
                    let sent = nat::outbound_redirect(frame, nif, &cfg.inside_net, None, &mg.ip, &mg.mac, &nmac, nbuf, nic.ticks(), nst);
                    frag_overlap_watch(fo, frame, false);
                    if let Some(k) = sent {
                        c.pol_via_mgmt += 1;
                        nic.mgmt_tx(&nbuf[..k])
                    } else {
                        false
                    }
                }
                None => {
                    c.pol_mgmt_nh_miss += 1;
                    false
                }
            }
        }
        Act::Allow => {
            let w = nic.wan();
            // `route … via wan gw X`: X's MAC (ARP-resolved); the default gateway otherwise.
            let gw_mac = match nh_ip {
                Some(g) => match {
                    let r = nic.wan_nexthop(g);
                    let now_ms = nic.now().saturating_mul(1000) / nic.freq().max(1);
                    if nh_note(If::Wan, g, r.is_some(), now_ms) {
                        c.nh_dead += 1;
                    }
                    r
                } {
                    Some(mac) => mac,
                    None => {
                        c.pol_mgmt_nh_miss += 1; // counted with the mgmt misses: "next hop unresolved"
                        [0u8; 6]
                    }
                },
                None => w.gw_mac,
            };
            let resolver = if w.dns != [0u8; 4] { w.dns } else { [8u8, 8, 8, 8] };
            let mtu = nic.wan_mtu();
            // F1 answered it (TTL / DF over the MTU), or the next hop is not resolved yet (ARP sent): drop, TCP retries
            if icmp_feedback(frame, mtu, cfg, c, nic, reply) || gw_mac == [0u8; 6] {
                false
            } else if let Some(k) = {
                let fo = nat::frag_overlaps();
                let sent = nat::outbound_redirect(frame, nif, &cfg.inside_net, Some((&cfg.our_ip, &resolver)), &w.ip, &w.mac, &gw_mac, nbuf, nic.ticks(), nst);
                frag_overlap_watch(fo, frame, false);
                sent
            } {
                let big = k >= 18 && u16::from_be_bytes([nbuf[16], nbuf[17]]) as usize > mtu;
                let ok = if big {
                    // F1: no DF (a DF packet was answered above): fragments, as RFC 1812 asks of a router
                    let sent = send_fragments(&nbuf[..k], mtu, &mut |p| nic.wan_tx(p));
                    if sent {
                        c.frag_out += 1;
                    } else {
                        c.too_big_drop += 1;
                    }
                    sent
                } else {
                    nic.wan_tx(&nbuf[..k])
                };
                if !ok {
                    c.nat_tx_fail += 1;
                }
                ok
            } else {
                false
            }
        }
        Act::Block => {
            c.pol_block[pi] += 1;
            let mut rj = [0u8; 128];
            if let Some(k) = arch_aarch64::reject::reject4(frame, &cfg.our_ip, &cfg.me, &mut rj) {
                let _ = reply(&rj[..k]);
            }
            false
        }
        Act::Drop => {
            if !shield {
                c.pol_drop[pi] += 1;
            }
            false
        }
    }
}

// ---- step 2: the WAN inbound leg ------------------------------------------------------------------------

/// What makes an inbound IPv6 packet "addressed to us" (the WAN address, or our delegated LAN prefix).
#[derive(Clone, Copy, Debug, Default)]
pub struct V6Us {
    pub wan_na: Option<[u8; 16]>,
    pub lan_up: bool,
    pub lan_prefix: [u8; 8],
    /// Source for rejects when the WAN has no address of its own.
    pub gua: [u8; 16],
}

/// The `wan in` reject rate window (RFC 4443 §2.4(f)): at most 20 rejects per second toward the internet.
#[derive(Clone, Copy, Debug, Default)]
pub struct RejWin {
    pub t0: u64,
    pub n: u32,
}

/// Operator policy `wan in` for NEW inbound traffic (no NAT session / no IPv6 flow). Only traffic ADDRESSED TO
/// US is policed (peer review H3: the GEM is promiscuous — never forge resets for other hosts' flows); a
/// `block` beyond 20/s becomes a drop (no reflector).
pub fn wan_in_new<N: ApNic>(f: &[u8], v6: &V6Us, pol: &mut Policy, rej: &mut RejWin, c: &mut FwdCounters, nic: &mut N) {
    let n = f.len();
    let w = nic.wan();
    let to_us = n >= 14 && f[0..6] == w.mac && match f[12..14] {
        [0x08, 0x00] => n >= 34 && f[30..34] == w.ip,
        [0x86, 0xdd] => n >= 54 && (Some({ let mut d = [0u8; 16]; d.copy_from_slice(&f[38..54]); d }) == v6.wan_na || (v6.lan_up && f[38..46] == v6.lan_prefix)),
        _ => false,
    };
    let a = if !to_us { Act::Allow } else { hal::policy::facts(f).map(|p| pol.check(If::Wan, Dir::In, &p).0).unwrap_or(Act::Allow) };
    let t = nic.now();
    if t.wrapping_sub(rej.t0) > nic.freq() {
        rej.t0 = t;
        rej.n = 0;
    }
    let a = if a == Act::Block && rej.n >= 20 { Act::Drop } else { a };
    if a == Act::Block {
        rej.n += 1;
        c.pol_block[If::Wan as usize] += 1;
        let mut rj = [0u8; 1400];
        if f[12] == 0x86 {
            let src6 = v6.wan_na.unwrap_or(v6.gua);
            if let Some(k) = arch_aarch64::reject::reject6(f, &src6, &w.mac, &mut rj) {
                let _ = nic.wan_tx6(&rj[14..k]);
            }
        } else if let Some(k) = arch_aarch64::reject::reject4(f, &w.ip, &w.mac, &mut rj) {
            let _ = nic.wan_tx(&rj[..k]);
        }
    } else if a == Act::Drop {
        c.pol_drop[If::Wan as usize] += 1;
    }
}

/// Is the home address an un-NATed frame goes to on hold? A hold ends no connection that was open before it: the device's
/// own frames stop in `forward4`, and without this a stream from outside kept arriving until its mapping ran out.
#[inline]
fn home_held(f: &[u8]) -> bool {
    f.get(30..34).is_some_and(|a| crate::actions::ip_held(u32::from_be_bytes([a[0], a[1], a[2], a[3]])))
}

/// The fate of one inbound IPv4 WAN frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wan4 {
    /// From a held address, or for a home address that is held (ADR 0053) — dropped.
    Held,
    /// The IDS dropped it before un-NAT.
    IdsDrop,
    /// No NAT session: new inbound traffic, `wan in` applied.
    New,
    /// `lan|eth1 out` refused it after un-NAT.
    OutDenied,
    /// Too big for the Wi-Fi leg (counted in `nst.in_too_big`).
    TooBig,
    /// Un-NATed into `nbuf[..len]` for the client on `eth1` (else Wi-Fi).
    Deliver { len: usize, eth1: bool },
}

/// One inbound IPv4 frame from the WAN (after the martian floor): session hold → IDS → un-NAT (or `wan in`
/// for new traffic) → `lan|eth1 out` → scan-response credit (ADR 0049 D3) → Shield CNAME check (ADR 0052 D6)
/// → size for the Wi-Fi leg. The caller delivers `Deliver` (queue / eth1 ring stay in the loop for now).
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn wan4<N: ApNic>(f: &[u8], inside_macs: [&[u8; 6]; 2], v6: &V6Us, pol: &mut Policy, rej: &mut RejWin, nst: &mut NatStats, c: &mut FwdCounters, nbuf: &mut [u8], nic: &mut N) -> Wan4 {
    let n = f.len();
    if n >= 34 && f[12] == 0x08 && f[13] == 0x00 && crate::actions::ip_held(u32::from_be_bytes([f[26], f[27], f[28], f[29]])) {
        return Wan4::Held;
    }
    if crate::packet::verdict_wan(f).1 == crate::packet::DROP {
        return Wan4::IdsDrop;
    }
    let w = nic.wan();
    let fo = nat::frag_overlaps();
    let inb = nat::inbound(f, &w.ip, &w.mac, inside_macs, nbuf, nic.now(), nst);
    frag_overlap_watch(fo, f, true);
    let Some((m, in_if)) = inb else {
        wan_in_new(f, v6, pol, rej, c, nic);
        return Wan4::New;
    };
    if home_held(&nbuf[..m]) {
        return Wan4::Held;
    }
    let oif = if in_if == nat::IF_ETH1 { If::Eth1 } else { If::Lan };
    let a = hal::policy::facts(&nbuf[..m]).map(|p| pol.check(oif, Dir::Out, &p).0).unwrap_or(Act::Allow);
    if a != Act::Allow {
        c.pol_drop[oif as usize] += 1;
        if a == Act::Block {
            c.block_as_drop += 1;
        }
        return Wan4::OutDenied;
    }
    crate::rules::scan_response_hook(&nbuf[..m]);
    #[cfg(feature = "httplens")]
    crate::httplens::tap(&nbuf[..m], false); // bench HTTP lens: the inbound IPv4 frame after un-NAT
    let m = crate::shield::on_reply_frame(nbuf, m, nic.ticks()); #[cfg(feature = "devcounts")] crate::devcounts::inbound4(&nbuf[..m]);
    if in_if == nat::IF_ETH1 {
        return Wan4::Deliver { len: m, eth1: true };
    }
    if m > nat::WIFI_MAX_FRAME {
        nst.in_too_big += 1; // the Wi-Fi leg can't carry it (TCP is MSS-clamped; big UDP is lost)
        return Wan4::TooBig;
    }
    Wan4::Deliver { len: m, eth1: false }
}

// ---- step 3a: the Wi-Fi client IPv4 gate chain ---------------------------------------------------------

/// Mission Control on the AP address (TCP 80/443 to `our_ip`). False when the build serves no Mission Control.
pub fn mc_bound(f: &[u8], our_ip: &[u8; 4]) -> bool {
    if !cfg!(feature = "mcserve") || f.len() < 38 || f[12] != 0x08 || f[13] != 0x00 || f[23] != 6 || &f[30..34] != our_ip {
        return false;
    }
    let ihl = ((f[14] & 0x0f) as usize) * 4;
    let Some(p) = f.get(14 + ihl + 2..14 + ihl + 4) else { return false };
    let dport = u16::from_be_bytes([p[0], p[1]]);
    dport == 80 || dport == 443 || alert_flow(f, our_ip)
}

/// The owner alert webhook's return traffic (TCP from the configured receiver ip:port to the AP): the Mission
/// Control node opened that connection, so its SYN-ACK / response must reach the node — also when Mission
/// Control itself is served only on the management VLAN (metal 2026-11-10: the alert never connected).
pub fn alert_flow(f: &[u8], our_ip: &[u8; 4]) -> bool {
    if !cfg!(feature = "mcserve") || f.len() < 38 || f[12] != 0x08 || f[13] != 0x00 || f[23] != 6 || &f[30..34] != our_ip {
        return false;
    }
    let ihl = ((f[14] & 0x0f) as usize) * 4;
    let Some(p) = f.get(14 + ihl..14 + ihl + 2) else { return false };
    crate::alerthook::get().is_some_and(|h| f[26..30] == h.ip && u16::from_be_bytes([p[0], p[1]]) == h.port)
}

/// The fate of one IPv4 frame from a Wi-Fi client that the AP itself did not answer (not DHCP / ARP for us).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Client4 {
    /// An ICMP echo request to the AP itself — answered on the client's port.
    Echo,
    /// (MAC, IP) is not a lease we handed out — anti-hijack.
    BindDrop,
    /// `net::parse` refused it (truncated / oversize) — fail-closed, not a rule drop.
    Trunc,
    /// The signed rule plane (IDS/IPS) dropped it.
    IdsDrop,
    /// Mission Control, but the device's policy (G9) forbids reaching it.
    McDenied,
    /// For Mission Control on the AP address — the caller hands it to the MC node.
    ToMc,
    /// Station → station (G10): the caller relays the frame on Wi-Fi unchanged.
    Relay,
    /// Through `forward4` (true = sent onward).
    Forwarded(bool),
}

/// Audit E4 (event-only): the NAT call just made refused `frame` as an overlapping fragment: record it (rule 136).
#[inline]
fn frag_overlap_watch(before: u32, frame: &[u8], from_wan: bool) {
    if nat::frag_overlaps() != before {
        crate::rules::frag_overlap_dropped(frame, from_wan);
    }
}

/// `[P-drop-events]` — audit E2 + E4 (operator 2026-12-11, event-only): two drops the router already made now leave
/// an event, and nothing else changes.
pub fn drop_events_selftest() -> bool {
    use crate::events::{self, Event};
    let mut evs = [Event::EMPTY; 32];
    while events::drain(&mut evs) > 0 {} // only this test's events below
    crate::rules::alert_dedup(true); // the boot self-tests run with it off; "once per alert window" is the point here
    let mut take = |want_rule: u16| -> (usize, usize, u32, u8, (u32, u16)) {
        // (events, events of `want_rule`, that rule's source, its verdict, its destination and port)
        let (mut n, mut k, mut src, mut v, mut to) = (0, 0, 0, 0, (0, 0));
        loop {
            let m = events::drain(&mut evs);
            if m == 0 {
                break;
            }
            for e in &evs[..m] {
                n += 1;
                if e.rule_id == want_rule {
                    k += 1;
                    src = e.src;
                    v = e.verdict;
                    to = (e.dst, e.dport);
                }
            }
        }
        (n, k, src, v, to)
    };
    let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
    let mut nic = FakeNic { t: 9000, wan_up: true, wan, nexthop: None, mgmt: None, wan_ok: true, wan_n: 0, mgmt_n: 0, last: [0; 1600], last_len: 0 };
    let mut pol = Policy::new();
    let mut c = FwdCounters::default();
    crate::shield::load_text(b"", b"");
    crate::devpolicy::load_text(b"");
    // ---- E2: a Router Advertisement from a LAN client ----
    let me = [0x02, 0x00, 0x00, 0x00, 0x00, 0xaa];
    let cl = [0x02, 0xe2, 0x00, 0x00, 0x00, 0x21];
    let mut v6 = arch_aarch64::ip6lan::V6Lan::new();
    v6.configure(&[0x20, 0x01, 0x0d, 0xb8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 56, u32::MAX, &me, None);
    let nd = |ty: u8, f: &mut [u8; 86]| -> usize {
        *f = [0; 86];
        f[0..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
        f[6..12].copy_from_slice(&cl);
        f[12] = 0x86;
        f[13] = 0xdd;
        f[14] = 0x60;
        f[18..20].copy_from_slice(&32u16.to_be_bytes());
        f[20] = 58;
        f[21] = 255;
        f[22] = 0xfe;
        f[23] = 0x80;
        f[37] = 0x21;
        f[38] = 0xff;
        f[39] = 0x02;
        f[53] = 1;
        f[54] = ty;
        f[58] = 64; // RA: hop limit; the router lifetime follows
        f[60..62].copy_from_slice(&1800u16.to_be_bytes());
        86
    };
    let mut v6buf = [0u8; 1600];
    let none = |_: &[u8; 6]| 0u32;
    let mut f6 = [0u8; 86];
    let n = nd(134, &mut f6);
    let mut replies = 0u32;
    events::set_ctx(0x0a63_0042, 4444); // what the IDS left behind from an unrelated frame
    let r1 = client6(&f6[..n], &mut v6, 1000, true, &me, &mut pol, &mut c, &mut v6buf, &mut nic, &none, &mut |_| { replies += 1; true });
    let (n_ev, n121, src121, v121, to121) = take(crate::rules::RULE_ROGUE_RA);
    let want = crate::ratelimit::mac_hash(&cl) as u32;
    // dropped exactly as before (nothing sent, nothing answered), and now on the record: one event, the sender's MAC key
    let ra_event = matches!(r1, Client6::Ignored) && nic.wan_n == 0 && replies == 0 && n_ev == 1 && n121 == 1 && src121 == want && v121 == crate::packet::DROP as u8 && to121 == (0, 0);
    // the same client again within the alert window: still dropped, no second event
    let r2 = client6(&f6[..n], &mut v6, 1010, true, &me, &mut pol, &mut c, &mut v6buf, &mut nic, &none, &mut |_| true);
    let ra_dedup = matches!(r2, Client6::Ignored) && take(crate::rules::RULE_ROGUE_RA).0 == 0;
    // a Neighbour Advertisement to the link (also not routed): no rogue-RA event
    let n = nd(136, &mut f6);
    let _ = client6(&f6[..n], &mut v6, 1020, true, &me, &mut pol, &mut c, &mut v6buf, &mut nic, &none, &mut |_| true);
    let not_ra = take(crate::rules::RULE_ROGUE_RA).1 == 0;
    // ---- E4: an overlapping IPv4 fragment at the NAT ----
    let cfg = FwdCfg { our_ip: [10, 99, 0, 1], me: [0x02, 0, 0, 0, 0, 0x01], inside_net: [10, 99, 0] };
    let mut nst = NatStats::default();
    let mut nbuf = [0u8; 2048];
    let cl_ip = [10u8, 99, 0, 0x4e];
    let frag = |f: &mut [u8; 600], id: u16, off8: u16, mf: bool, payload: usize, first: bool| -> usize {
        *f = [0; 600];
        f[0..6].copy_from_slice(&cfg.me);
        f[6..12].copy_from_slice(&[0x02, 0xe4, 0, 0, 0, 0x4e]);
        f[12] = 0x08;
        f[14] = 0x45;
        f[16..18].copy_from_slice(&((20 + payload) as u16).to_be_bytes());
        f[18..20].copy_from_slice(&id.to_be_bytes());
        f[20..22].copy_from_slice(&(off8 | if mf { 0x2000 } else { 0 }).to_be_bytes());
        f[22] = 64;
        f[23] = 17;
        f[26..30].copy_from_slice(&cl_ip);
        f[30..34].copy_from_slice(&[203, 0, 113, 5]);
        if first {
            f[34..36].copy_from_slice(&5000u16.to_be_bytes());
            f[36..38].copy_from_slice(&4500u16.to_be_bytes());
            f[38..40].copy_from_slice(&1208u16.to_be_bytes());
        }
        let ck = hal::inet_csum(&f[14..34], 0);
        f[24..26].copy_from_slice(&ck.to_be_bytes());
        34 + payload
    };
    let mut f = [0u8; 600];
    macro_rules! go {
        ($n:expr) => {
            forward4(&f[..$n], If::Lan, nat::IF_WIFI, &cfg, &mut pol, &mut nst, &mut c, &mut nbuf, &mut nic, &mut |_| true)
        };
    }
    let n = frag(&mut f, 0x4e01, 0, true, 400, true);
    let first = go!(n);
    let d0 = nst.out_frag_drop;
    let n = frag(&mut f, 0x4e01, 40, true, 400, false); // 400 bytes were forwarded (50 units): this one starts at unit 40
    let w0 = nic.wan_n;
    let refused = !go!(n) && nic.wan_n == w0 && nst.out_frag_drop == d0 + 1;
    let (n_ev, n136, src136, v136, to136) = take(crate::rules::RULE_FRAG_OVERLAP);
    let overlap_event = first && refused && n_ev == 1 && n136 == 1 && src136 == u32::from_be_bytes(cl_ip) && v136 == crate::packet::DROP as u8 && to136 == (u32::from_be_bytes([203, 0, 113, 5]), 0);
    // a later fragment with no first one is refused as before, and is not an overlap: no event
    let n = frag(&mut f, 0x4e02, 50, false, 100, false);
    let orphan = !go!(n) && take(crate::rules::RULE_FRAG_OVERLAP).1 == 0;
    // a whole datagram in order: forwarded, no event
    let n = frag(&mut f, 0x4e03, 0, true, 400, true);
    let a = go!(n);
    let n = frag(&mut f, 0x4e03, 50, false, 100, false);
    let in_order = a && go!(n) && take(crate::rules::RULE_FRAG_OVERLAP).0 == 0;
    // review 2026-12-11: the side the frame came in on decides the event budget. Fourteen spoofed WAN sources leave
    // WAN_EVENT_BUDGET events; fourteen LAN devices leave fourteen (a LAN device's events are never budgeted).
    let mut burst = |from_wan: bool, net: u8| -> usize {
        for i in 0..14u8 {
            f[26..30].copy_from_slice(&[net, 51, 100, 1 + i]);
            crate::rules::frag_overlap_dropped(&f[..n], from_wan);
        }
        take(crate::rules::RULE_FRAG_OVERLAP).1
    };
    let (wan_n, lan_n) = (burst(true, 198), burst(false, 10));
    let budget = wan_n == crate::rules::WAN_EVENT_BUDGET as usize && lan_n == 14;
    crate::rules::alert_dedup(false);
    let pass = ra_event && ra_dedup && not_ra && overlap_event && orphan && in_order && budget;
    arch_aarch64::_print(format_args!(
        " [P-drop-events] {} — audit E2 + E4 (event-only): a LAN client's Router Advertisement is dropped by the router as before and recorded as rule 121 under the sender's MAC key={} once per alert window={} another ND message is not={} | an overlapping IPv4 fragment is refused by the NAT as before and recorded as rule 136 under its source={} an orphan fragment is refused without that event={} a datagram in order passes without one={} | each event carries its own frame's destination; 14 spoofed WAN sources leave {} events (the per-rule budget), 14 LAN devices {}\n",
        if pass { "PASS" } else { "FAIL" }, ra_event, ra_dedup, not_ra, overlap_event, orphan, in_order, wan_n, lan_n
    ));
    pass
}

/// Which LAN port a client frame came in on, and what that port may do beyond routing.
#[derive(Clone, Copy, Debug)]
pub struct LanPort {
    pub pif: If,
    pub nif: u8,
    /// Mission Control is served on this port.
    pub mc: bool,
    /// Station-to-station relay applies on this port (Wi-Fi: `ap_isolate` makes heqk the relay).
    pub relay: bool,
}
pub const WIFI_PORT: LanPort = LanPort { pif: If::Lan, nif: nat::IF_WIFI, mc: true, relay: true };
/// Audit F5 (bench feature `lanbridge`): the wired port relays to Wi-Fi stations too (wired to wired is the
/// switch's: `lanport::same_wire`).
pub const ETH1_PORT: LanPort = LanPort { pif: If::Eth1, nif: nat::IF_ETH1, mc: false, relay: cfg!(feature = "lanbridge") };

/// Lease binding → parse → IDS → Mission Control (device policy) → station relay → `forward4`, in that order.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn client4<N: ApNic>(
    frame: &[u8],
    port: LanPort,
    now_s: u64,
    dh: &mut arch_aarch64::dhcpd::ApDhcp,
    cfg: &FwdCfg,
    pol: &mut Policy,
    nst: &mut NatStats,
    c: &mut FwdCounters,
    nbuf: &mut [u8],
    nic: &mut N,
    reply: &mut dyn FnMut(&[u8]) -> bool,
) -> Client4 {
    // PS-38: the reads below need an Ethernet + IPv4 header. Both loop callers check `>= 34` first; the check is here
    // too so the function carries its own bound (a new caller cannot turn a short frame into an EL1 panic).
    if frame.len() < 34 {
        return Client4::Trunc;
    }
    let mut smac = [0u8; 6];
    smac.copy_from_slice(&frame[6..12]);
    let mut sip = [0u8; 4];
    sip.copy_from_slice(&frame[26..30]);
    if !arch_aarch64::dhcpd::src_ok(&smac) {
        return Client4::BindDrop;
    }
    dh.now = now_s;
    dh.seen(&smac);
    if !dh.binding_ok(&smac, &sip) {
        return Client4::BindDrop;
    }
    if crate::net::parse(frame).is_none() {
        return Client4::Trunc;
    }
    if crate::packet::verdict_lan(frame).1 == crate::packet::DROP {
        return Client4::IdsDrop;
    }
    #[cfg(all(feature = "htpcm5", feature = "cm5"))] if crate::htplive::on_lan(frame, &cfg.our_ip) { return Client4::Echo; } if port.mc && mc_bound(frame, &cfg.our_ip) {
        return if crate::devpolicy::check(&smac, crate::devpolicy::Dest::DeviceMgmt) { Client4::ToMc } else { Client4::McDenied };
    }
    // ICMP echo to the AP itself (customers and support ping the router): answered here, after the lease
    // binding and the IDS — one reply per request, same size, back to the asking client only.
    if frame.len() >= 42 && frame[12] == 0x08 && frame[13] == 0x00 && frame[23] == 1 && frame[30..34] == cfg.our_ip {
        let ihl = ((frame[14] & 0x0f) as usize) * 4;
        let l4 = 14 + ihl;
        let tot = u16::from_be_bytes([frame[16], frame[17]]) as usize;
        let n = 14 + tot;
        if frame.get(l4) == Some(&8) && tot >= ihl + 8 && n <= frame.len() && n <= 1514 {
            let mut r = [0u8; 1514];
            r[..n].copy_from_slice(&frame[..n]);
            r[0..6].copy_from_slice(&smac);
            r[6..12].copy_from_slice(&cfg.me);
            r[22] = 64; // TTL
            r[26..30].copy_from_slice(&cfg.our_ip);
            r[30..34].copy_from_slice(&sip);
            r[24] = 0;
            r[25] = 0;
            let c = hal::inet_csum(&r[14..l4], 0);
            r[24..26].copy_from_slice(&c.to_be_bytes());
            r[l4] = 0; // echo reply
            r[l4 + 2] = 0;
            r[l4 + 3] = 0;
            let c = hal::inet_csum(&r[l4..n], 0);
            r[l4 + 2..l4 + 4].copy_from_slice(&c.to_be_bytes());
            let _ = reply(&r[..n]);
            return Client4::Echo;
        }
    }
    if port.relay && crate::lanrelay::relay_target(frame, dh) {
        return Client4::Relay;
    }
    // Phase 4: the per-device behaviour baseline — outbound TCP SYNs / UDP to the internet (observe-only)
    if frame.len() >= 38 && frame[12] == 0x08 && frame[13] == 0x00 && matches!(frame[23], 6 | 17) {
        let ihl = ((frame[14] & 0x0f) as usize) * 4;
        let l4 = 14 + ihl;
        let dst = u32::from_be_bytes([frame[30], frame[31], frame[32], frame[33]]);
        let syn_or_udp = frame[23] == 17 || frame.get(l4 + 13).is_some_and(|&f| f & 0x12 == 0x02);
        if syn_or_udp && frame.len() >= l4 + 4 && !crate::behavioral::is_internal(dst) {
            let dport = u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]);
            let single = || {
                dh.leases.iter().find(|l| l.used && l.mac == smac).is_some_and(|l| {
                    let id = crate::devid::classify(&smac, &l.host[..l.hlen as usize], &l.vendor[..l.vlen as usize], &l.prl[..l.plen as usize]); #[cfg(feature = "newplace")] crate::devbase::note_class(u32::from_be_bytes(sip), id.category);
                    crate::devbase::is_single_purpose(id.category)
                })
            };
            let _ = crate::devbase::observe(u32::from_be_bytes(sip), single, frame[23], dport, now_s);
            // the (device, destination) pair baseline: the job issuer's `baseline_pairs` (observe-only)
            crate::pairbase::observe(u32::from_be_bytes(sip), dst, now_s);
        }
    }
    Client4::Forwarded(forward4(frame, port.pif, port.nif, cfg, pol, nst, c, nbuf, nic, reply))
}

/// G0 step 5b: the SIEM export's per-beat counters (the beat prints them).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SiemStats {
    pub sent: u32,
    pub lost: u32,
    /// Beats with nothing to send through (no source address or next hop yet).
    pub unrouted: u32,
}

/// G0 step 5b (parity G15): send the detections newer than `cursor` to the signed POLICY.TXT `export syslog` collector
/// (RFC 5424 or OCSF JSON over UDP), at most 32 per beat, via the WAN lease or the management sub-interface; `cursor`
/// advances past every detection handled (sent or lost — a lost UDP datagram is counted, never re-sent). Returns
/// whether a route existed this beat.
#[cfg(feature = "netsvc")]
pub fn siem_export<N: ApNic>(nic: &mut N, ex: &hal::policy::Export, st: &crate::mcstate::McState, cursor: &mut Option<u64>, stats: &mut SiemStats) -> bool {
    let (via_wan, src_ip, src_mac, nh) = match ex.via {
        If::Mgmt => match nic.mgmt() {
            Some(m) => (false, m.ip, m.mac, nic.mgmt_nexthop(ex.ip)),
            None => (false, [0; 4], [0; 6], None),
        },
        _ => {
            let w = nic.wan();
            (true, w.ip, w.mac, (w.gw_mac != [0u8; 6]).then_some(w.gw_mac))
        }
    };
    let Some(dmac) = nh.filter(|_| src_ip != [0; 4]) else {
        stats.unrouted += 1;
        return false;
    };
    let mut sent = 0u32;
    let mut last = *cursor;
    st.for_each_det_after(*cursor, &mut |d, ms| {
        if sent >= 32 {
            return; // bounded per beat; the rest go next beat
        }
        let info = crate::rulecat::lookup_or_generic(d.rule_id);
        let det = crate::siem::Det {
            seq: d.seq, ts_ms: ms, rule_id: crate::rulecat::HEQK_RULE_BAND + d.rule_id as u32, msg: info.msg,
            category: info.category, mitre: info.mitre, severity: info.severity, src: d.src, dst: d.dst,
            dport: d.dport, stored_ms: d.stored_ms(), action: if d.verdict == 2 { "dropped" } else { "observed" },
        };
        let mut msg = [0u8; crate::siem::MSG_MAX];
        let n = if ex.json { crate::siem::ocsf_json(&det, "heqk-ap", &mut msg) } else { crate::siem::rfc5424(&det, "heqk-ap", &mut msg) };
        let mut fr = [0u8; crate::siem::MSG_MAX + 60];
        if n > 0 {
            let k = crate::wanntp::udp4(&mut fr, &src_mac, &dmac, src_ip, ex.ip, 40514, ex.port, &msg[..n]);
            let ok = if via_wan { nic.wan_tx(&fr[..k]) } else { nic.mgmt_tx(&fr[..k]) };
            if ok { stats.sent += 1 } else { stats.lost += 1 }
        } else {
            stats.lost += 1; // did not fit: counted, never silent
        }
        last = Some(d.seq);
        sent += 1;
    });
    *cursor = last;
    true
}

/// The collector of an export line as one number (address, port).
#[cfg(all(feature = "netsvc", feature = "securechannel"))]
fn siem_to(ex: &hal::policy::Export) -> u64 {
    (u32::from_be_bytes(ex.ip) as u64) << 16 | ex.port as u64
}

/// [`siem_export`] that goes on where the last start stopped (`sent`, kept in the sealed snapshot): alerts stored before
/// a restart are not sent again to a collector that has them. True = `sent` changed. It is saved with the snapshot, every
/// five minutes at most, so a power cut can still repeat the last minutes; a repeat keeps its id.
#[cfg(all(feature = "netsvc", feature = "securechannel"))]
pub fn siem_export_kept<N: ApNic>(nic: &mut N, ex: &hal::policy::Export, st: &crate::mcstate::McState, cursor: &mut Option<u64>, stats: &mut SiemStats, sent: &mut crate::snapshot::Sent) -> bool {
    let to = siem_to(ex);
    if cursor.is_none() && sent.to == to {
        *cursor = st.sent_up_to(sent.ms);
        if cursor.is_none() {
            // nothing of it is stored any more: forget the time, or a clock set back could hold a new alert back
            sent.ms = 0;
        }
    }
    siem_export(nic, ex, st, cursor, stats);
    let now = match cursor.and_then(|c| st.kept_ms_of_newest(c)) {
        Some(ms) => crate::snapshot::Sent { ms, to },
        None => return false,
    };
    core::mem::replace(sent, now) != now
}

/// `[P-apcore-siem]` — step 5b on the fake NIC.
#[cfg(feature = "netsvc")]
pub fn siem_selftest() -> bool {
    let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
    let mut nic = FakeNic { t: 1000, wan_up: true, wan, nexthop: None, mgmt: None, wan_ok: true, wan_n: 0, mgmt_n: 0, last: [0; 1600], last_len: 0 };
    let mut st = crate::mcstate::McState::new();
    st.set_clock(1_800_000_000_000, 0, 1000);
    for i in 0..40u32 {
        st.push_event(&crate::events::Event { ts: i as u64, src: 0x0a63_000a, rule_id: 4, severity: 5, verdict: if i % 2 == 0 { 2 } else { 1 }, class: 0, dst: 0x5db8_d822, dport: 4444, proto: 0, sport: 0 });
    }
    let ex = hal::policy::Export { ip: [192, 168, 200, 10], port: 514, via: If::Wan, json: false };
    let mut cur = None;
    let mut ss = SiemStats::default();
    // 40 new detections: 32 this beat over the WAN to the collector (UDP 514, from the lease), 8 the next, then none
    let b1 = siem_export(&mut nic, &ex, &st, &mut cur, &mut ss) && ss.sent == 32 && nic.wan_n == 32
        && nic.last[0..6] == wan.gw_mac && nic.last[26..30] == wan.ip && nic.last[30..34] == [192, 168, 200, 10] && nic.last[36..38] == 514u16.to_be_bytes();
    let b2 = siem_export(&mut nic, &ex, &st, &mut cur, &mut ss) && ss.sent == 40 && nic.wan_n == 40;
    let b3 = siem_export(&mut nic, &ex, &st, &mut cur, &mut ss) && ss.sent == 40 && nic.wan_n == 40;
    // OCSF JSON when asked
    let mut cur_j = None;
    let exj = hal::policy::Export { json: true, ..ex };
    let _ = siem_export(&mut nic, &exj, &st, &mut cur_j, &mut ss);
    let json = nic.last[42] == b'{';
    // via mgmt with no management sub-interface: unrouted, the cursor does not move (nothing is lost)
    let exm = hal::policy::Export { via: If::Mgmt, ..ex };
    let mut cur_m = None;
    let unrouted = !siem_export(&mut nic, &exm, &st, &mut cur_m, &mut ss) && ss.unrouted == 1 && cur_m.is_none();
    // a failed send is counted as lost and not retried
    nic.wan_ok = false;
    st.push_event(&crate::events::Event { ts: 50, src: 0x0a63_000a, rule_id: 4, severity: 5, verdict: 2, class: 0, dst: 0, dport: 0, proto: 0, sport: 0 });
    let lost = siem_export(&mut nic, &ex, &st, &mut cur, &mut ss) && ss.lost == 1 && siem_export(&mut nic, &ex, &st, &mut cur, &mut ss) && ss.lost == 1;
    // A restart: 5 stored alerts, all sent; after it none is sent again, one made while nothing was sent is, another
    // collector gets all of them, and so does one that never had any.
    #[cfg(feature = "securechannel")]
    let restart = {
        nic.wan_ok = true;
        let t0 = 1_790_000_000_000u64;
        let stored = |n: u64| {
            let mut m = crate::mcstate::McState::new();
            for i in 0..n {
                m.push_restored(&crate::events::Event { ts: 0, src: 0x0a63_000a, rule_id: 4, severity: 5, verdict: 1, class: 0, dst: 0, dport: 0, proto: 0, sport: 0 }, t0 + i * 1000);
            }
            m
        };
        let mut run = |n: u64, ex: &hal::policy::Export, sent: &mut crate::snapshot::Sent| {
            let (m, mut c, mut s) = (stored(n), None, SiemStats::default());
            let moved = siem_export_kept(&mut nic, ex, &m, &mut c, &mut s, sent);
            let again = siem_export_kept(&mut nic, ex, &m, &mut c, &mut s, sent);
            (s.sent, moved, again)
        };
        let mut sent = crate::snapshot::Sent::default();
        let first = run(5, &ex, &mut sent) == (5, true, false) && sent.ms == t0 + 4000;
        let other = hal::policy::Export { port: 1514, ..ex };
        let mut sent2 = sent;
        first
            && run(5, &ex, &mut sent) == (0, false, false)
            && run(6, &ex, &mut sent) == (1, true, false)
            && run(3, &ex, &mut sent) == (0, true, false)
            && run(5, &other, &mut sent2) == (5, true, false)
            && { let mut old = crate::snapshot::Sent { ms: t0 - 1, to: sent.to }; run(0, &ex, &mut old) == (0, false, false) && old.ms == 0 }
    };
    #[cfg(not(feature = "securechannel"))]
    let restart = true; // a build without the sealed snapshot keeps nothing over a restart: nothing to test
    let pass = b1 && b2 && b3 && json && unrouted && lost && restart;
    arch_aarch64::_print(format_args!(
        " [P-apcore-siem] {} — G0 step 5b: the SIEM export (parity G15) on the fake NIC: 40 detections -> 32 this beat to the collector over the WAN (UDP, from the lease, via the gateway)={} the other 8 next beat={} then nothing re-sent={} OCSF JSON when asked={} via mgmt without a management interface: unrouted, cursor kept={} a failed send counted lost, not retried={} after a restart only new alerts go out, another collector gets all={}\n",
        if pass { "PASS" } else { "FAIL" }, b1, b2, b3, json, unrouted, lost, restart
    ));
    pass
}

/// G0 step 5a: the LAN IPv6 lifecycle, decided once per loop from the WAN's delegation and usability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V6Step {
    /// Nothing to change.
    Keep,
    /// Number the LAN from the delegation (first time, or after a withdrawal).
    Configure,
    /// The delegation now names ANOTHER prefix (ISP renumbering): withdraw the old one with a zero-lifetime RA, then
    /// configure the new one — clients must not keep the dead prefix preferred (RFC 7084 L-13).
    Renumber,
    /// The prefix is gone (`expired` = not renewed / withdrawn; else the WAN is down): one zero-lifetime RA, then stop.
    Withdraw { expired: bool },
}

/// `lan_up` / `lan_prefix` = what the LAN advertises now; `pd` = the WAN's delegated prefix (first 8 bytes), if any.
pub fn v6_lan_step(lan_up: bool, lan_prefix: &[u8; 16], pd: Option<&[u8; 16]>, wan_usable: bool) -> V6Step {
    match (lan_up, pd, wan_usable) {
        (true, None, _) => V6Step::Withdraw { expired: true },
        (true, Some(_), false) => V6Step::Withdraw { expired: false },
        (true, Some(p), true) if p[..8] != lan_prefix[..8] => V6Step::Renumber,
        (false, Some(_), true) => V6Step::Configure,
        _ => V6Step::Keep,
    }
}

/// G0 step 5a: count one wire DROP of `rule` in the beat's small per-rule table (first free or matching slot; a full
/// table of other rules leaves it uncounted — the table is a diagnostic, never a limit).
pub fn note_rule_drop(t: &mut [(u16, u32)], rule: u16) -> bool {
    match t.iter_mut().find(|s| s.0 == rule || s.1 == 0) {
        Some(s) => {
            s.0 = rule;
            s.1 += 1;
            true
        }
        None => false,
    }
}

/// `[P-apcore-tick]` — step 5a.
pub fn tick_selftest() -> bool {
    let a = [0x20u8, 0x01, 0x0d, 0xb8, 0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let b = [0x20u8, 0x01, 0x0d, 0xb8, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let z = [0u8; 16];
    let first = v6_lan_step(false, &z, Some(&a), true) == V6Step::Configure;
    let wait_wan = v6_lan_step(false, &z, Some(&a), false) == V6Step::Keep;
    let none = v6_lan_step(false, &z, None, true) == V6Step::Keep;
    let steady = v6_lan_step(true, &a, Some(&a), true) == V6Step::Keep;
    let lapsed = v6_lan_step(true, &a, None, true) == V6Step::Withdraw { expired: true };
    let wan_down = v6_lan_step(true, &a, Some(&a), false) == V6Step::Withdraw { expired: false };
    let renumber = v6_lan_step(true, &a, Some(&b), true) == V6Step::Renumber;
    let mut t = [(0u16, 0u32); 3];
    let counted = note_rule_drop(&mut t, 4) && note_rule_drop(&mut t, 4) && note_rule_drop(&mut t, 9) && note_rule_drop(&mut t, 12)
        && !note_rule_drop(&mut t, 13) && t == [(4, 2), (9, 1), (12, 1)];
    let pass = first && wait_wan && none && steady && lapsed && wan_down && renumber && counted;
    arch_aarch64::_print(format_args!(
        " [P-apcore-tick] {} — G0 step 5a: LAN IPv6 lifecycle — first delegation configures={} waits for a usable WAN={} no delegation, nothing={} steady keeps={} lapsed delegation withdraws (zero lifetimes)={} WAN down withdraws={} ISP renumbering withdraws the old prefix then configures the new={} | per-rule drop table counts, a full table leaves others uncounted={}\n",
        if pass { "PASS" } else { "FAIL" }, first, wait_wan, none, steady, lapsed, wan_down, renumber, counted
    ));
    pass
}

/// G0 step 4: where one frame received on the management sub-interface goes (after `mgmt_poll` answered ARP / ping).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MgmtOut {
    /// Dropped (`mgmt in` refused it, nothing serves it, or a policy / IDS / size check after un-NAT); counted.
    Dropped,
    /// For the Mission Control node: `mcbuf[..len]` (re-addressed to the node, `mgmt in` and the IDS passed).
    ForMc(usize),
    /// A reply to a flow routed out management, un-NATed for a client: `nbuf[..len]` to eth1.
    ToEth1(usize),
    /// … to a Wi-Fi client: `nbuf[..len]`.
    ToWifi(usize),
    /// L-02: an mDNS answer for the device's own names, back out the management VLAN: `nbuf[..len]`.
    ToMgmt(usize),
}

/// The management sub-interface's inbound path (was inline in the AP loop): stateful like `wan in` — a reply to a flow
/// routed out management (NAT session) is un-NATed, checked against `<lan|eth1> out` and the IDS, and goes to its
/// client; anything else is new inbound traffic for `mgmt in`, and only Mission Control (G12-M, TCP 80 / 443 to the
/// management address, when `mc_on_mgmt`) is served. `mgmt_ip` / `mgmt_mac` = the sub-interface; `inside` = the AP
/// and eth1 MACs (the un-NATed frame's source).
#[allow(clippy::too_many_arguments)]
pub fn on_mgmt_frame(frame: &[u8], mgmt_ip: &[u8; 4], mgmt_mac: &[u8; 6], inside: [&[u8; 6]; 2], node_mac: &[u8; 6], mc_on_mgmt: bool,
    pol: &mut Policy, nst: &mut NatStats, c: &mut FwdCounters, ids_drop_in: &mut u32, nbuf: &mut [u8], mcbuf: &mut [u8], now: u64) -> MgmtOut {
    // F3 (MVP gap plan 2026-12-09): the same entry checks as `wan4`: an ADR 0053 hold on the sender, in either direction
    if frame.len() >= 34 && frame[12] == 0x08 && frame[13] == 0x00 && crate::actions::ip_held(u32::from_be_bytes([frame[26], frame[27], frame[28], frame[29]])) {
        *ids_drop_in += 1;
        return MgmtOut::Dropped;
    }
    let fo = nat::frag_overlaps();
    let inb = nat::inbound(frame, mgmt_ip, mgmt_mac, inside, nbuf, now, nst);
    frag_overlap_watch(fo, frame, true);
    let Some((mm, in_if)) = inb else {
        // DET-03: a reply on the node's own outbound connection (the alert hook) is not new inbound traffic: the
        // stateless `mgmt in` ACL is for connections TO the device; the IDS verdict below still applies
        let own_flow = mc_on_mgmt && crate::mcmgmt::is_out_flow(frame, *mgmt_ip);
        let allow = own_flow || hal::policy::facts(frame).map(|p| pol.check(If::Mgmt, Dir::In, &p).0).unwrap_or(Act::Drop) == Act::Allow; // unparseable = drop (H2)
        if !allow {
            c.pol_drop[If::Mgmt as usize] += 1;
            return MgmtOut::Dropped;
        }
        // L-02: the device's own names over mDNS, to hosts `mgmt in` lets in, where Mission Control is served
        if mc_on_mgmt {
            if let Some(k) = crate::mdnsresp::on_mgmt(frame, mgmt_mac, *mgmt_ip, crate::mdnsresp::now_s(), nbuf) {
                return MgmtOut::ToMgmt(k);
            }
        }
        // G12-M: Mission Control on the management address (after `mgmt in`)
        if mc_on_mgmt {
            if let Some(l) = crate::mcmgmt::ingress(frame, *mgmt_ip, *node_mac, mcbuf) {
                if crate::packet::verdict(&mcbuf[..l]).1 != crate::packet::DROP {
                    return MgmtOut::ForMc(l);
                }
                *ids_drop_in += 1;
            }
        }
        return MgmtOut::Dropped;
    };
    if home_held(&nbuf[..mm]) {
        *ids_drop_in += 1;
        return MgmtOut::Dropped;
    }
    let oif = if in_if == nat::IF_ETH1 { If::Eth1 } else { If::Lan };
    let a = hal::policy::facts(&nbuf[..mm]).map(|p| pol.check(oif, Dir::Out, &p).0).unwrap_or(Act::Allow);
    if a != Act::Allow {
        c.pol_drop[oif as usize] += 1;
        MgmtOut::Dropped
    } else if crate::packet::verdict_wan(&nbuf[..mm]).1 == crate::packet::DROP {
        // F3: WAN-side scope (PS-14): the sender came in on the WAN port, it is never a LAN device
        *ids_drop_in += 1;
        MgmtOut::Dropped
    } else {
        // F3: as on `wan4`: the scan-response credit, then Shield's reply hook (CNAME tracking for DNS routed this way)
        crate::rules::scan_response_hook(&nbuf[..mm]);
        #[cfg(feature = "httplens")]
        crate::httplens::tap(&nbuf[..mm], false); // bench HTTP lens: the inbound IPv4 frame after un-NAT
        let mm = crate::shield::on_reply_frame(nbuf, mm, now);
        if in_if == nat::IF_ETH1 {
            MgmtOut::ToEth1(mm)
        } else if mm <= nat::WIFI_MAX_FRAME {
            MgmtOut::ToWifi(mm)
        } else {
            nst.in_too_big += 1;
            MgmtOut::Dropped
        }
    }
}

/// `[P-apcore-mgmt]` — step 4: the management inbound path on hand-built frames.
pub fn mgmt_selftest() -> bool {
    let mgmt_ip = [192u8, 168, 200, 146];
    let mgmt_mac = [0x02u8, 0x4d, 0, 0, 0, 0x46];
    let ap = [0x02u8, 0, 0, 0, 0, 0x01];
    let lan = [0x02u8, 0x0e, 0, 0, 0, 0x01];
    let node = [0x02u8, 0x0c, 0, 0, 0, 0x01];
    let mut pol = Policy::new();
    let mut nst = NatStats::default();
    let mut c = FwdCounters::default();
    let mut ids = 0u32;
    let (mut nbuf, mut mcbuf) = ([0u8; 2048], [0u8; 1600]);
    let mut f = [0u8; 400];
    // an admin's SYN to the management address :443 (new inbound: `mgmt in`)
    let syn = |dport: u16, f: &mut [u8; 400]| -> usize {
        let n = frame4(6, mgmt_ip, dport, &[], f);
        f[0..6].copy_from_slice(&mgmt_mac);
        f[6..12].copy_from_slice(&[0x02, 0xad, 0, 0, 0, 0x01]);
        f[26..30].copy_from_slice(&[192, 168, 200, 1]);
        n
    };
    let n = syn(443, &mut f);
    let to_mc = matches!(on_mgmt_frame(&f[..n], &mgmt_ip, &mgmt_mac, [&ap, &lan], &node, true, &mut pol, &mut nst, &mut c, &mut ids, &mut nbuf, &mut mcbuf, 1), MgmtOut::ForMc(l) if l == n && mcbuf[0..6] == node);
    // Mission Control not served on management (setup AP / no `mgmt` MC): nothing serves it
    let not_served = on_mgmt_frame(&f[..n], &mgmt_ip, &mgmt_mac, [&ap, &lan], &node, false, &mut pol, &mut nst, &mut c, &mut ids, &mut nbuf, &mut mcbuf, 2) == MgmtOut::Dropped;
    // another port (22): not Mission Control
    let n22 = syn(22, &mut f);
    let other_port = on_mgmt_frame(&f[..n22], &mgmt_ip, &mgmt_mac, [&ap, &lan], &node, true, &mut pol, &mut nst, &mut c, &mut ids, &mut nbuf, &mut mcbuf, 3) == MgmtOut::Dropped;
    // `mgmt in` refusing the admin: dropped and counted on the mgmt column, Mission Control never reached
    hal::policy::parse_policy(b"HQPOL1\nacl MGMT-IN seq 10 drop any any any\ninterface mgmt acl in MGMT-IN\n", &mut pol).ok();
    let n = syn(443, &mut f);
    let refused = on_mgmt_frame(&f[..n], &mgmt_ip, &mgmt_mac, [&ap, &lan], &node, true, &mut pol, &mut nst, &mut c, &mut ids, &mut nbuf, &mut mcbuf, 4) == MgmtOut::Dropped
        && c.pol_drop[If::Mgmt as usize] == 1;
    pol = Policy::new();
    // a reply to a client flow routed out management (NAT session): un-NATed to the Wi-Fi client
    let n = frame4(6, [10, 20, 0, 5], 443, &[], &mut f);
    let mut o = [0u8; 2048];
    let k = nat::outbound_redirect(&f[..n], nat::IF_WIFI, &[10, 99, 0], None, &mgmt_ip, &mgmt_mac, &[0x02, 0xad, 0, 0, 0, 0x01], &mut o, 5, &mut nst).unwrap_or(0);
    let mut r = [0u8; 400];
    r[..k].copy_from_slice(&o[..k]);
    r[0..6].copy_from_slice(&mgmt_mac);
    r[6..12].copy_from_slice(&[0x02, 0xad, 0, 0, 0, 0x01]);
    r[26..30].copy_from_slice(&o[30..34]); // server -> our management address, ports swapped
    r[30..34].copy_from_slice(&o[26..30]);
    r[34..36].copy_from_slice(&o[36..38]);
    r[36..38].copy_from_slice(&o[34..36]);
    r[47] = 0x12; // SYN-ACK
    let replied = k > 0 && matches!(on_mgmt_frame(&r[..k], &mgmt_ip, &mgmt_mac, [&ap, &lan], &node, true, &mut pol, &mut nst, &mut c, &mut ids, &mut nbuf, &mut mcbuf, 6),
        MgmtOut::ToWifi(m) if nbuf[30..34] == [10, 99, 0, 10] && m == k);
    // F3: an ADR 0053 hold on the remote applies on this path too (it was checked on `wan4` only)
    let remote = u32::from_be_bytes([r[26], r[27], r[28], r[29]]);
    let held = match crate::actions::add(crate::actions::Kind::HoldIp, crate::actions::Target::Ip(remote), 60) {
        Some(id) => {
            let d = on_mgmt_frame(&r[..k], &mgmt_ip, &mgmt_mac, [&ap, &lan], &node, true, &mut pol, &mut nst, &mut c, &mut ids, &mut nbuf, &mut mcbuf, 6) == MgmtOut::Dropped;
            crate::actions::revoke(id) && d
        }
        None => false,
    };
    // the client itself is held while its connection is open: here and on `wan4` the reply arrives before the hold and
    // after it, and not during it
    let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
    let mut nic = FakeNic { t: 6, wan_up: true, wan, nexthop: None, mgmt: None, wan_ok: true, wan_n: 0, mgmt_n: 0, last: [0; 1600], last_len: 0 };
    let n = frame4(6, [93, 184, 216, 34], 443, &[], &mut f);
    let kw = nat::outbound_redirect(&f[..n], nat::IF_WIFI, &[10, 99, 0], None, &wan.ip, &wan.mac, &wan.gw_mac, &mut o, 6, &mut nst).unwrap_or(0);
    let mut rw = [0u8; 400];
    rw[..kw].copy_from_slice(&o[..kw]);
    rw[0..6].copy_from_slice(&wan.mac);
    rw[6..12].copy_from_slice(&wan.gw_mac);
    rw[26..30].copy_from_slice(&o[30..34]);
    rw[30..34].copy_from_slice(&o[26..30]);
    rw[34..36].copy_from_slice(&o[36..38]);
    rw[36..38].copy_from_slice(&o[34..36]);
    rw[47] = 0x12; // SYN-ACK
    let v6 = V6Us { wan_na: None, lan_up: false, lan_prefix: [0; 8], gua: [0; 16] };
    let mut rej = RejWin::default();
    let mut both = |want: bool| {
        let m = on_mgmt_frame(&r[..k], &mgmt_ip, &mgmt_mac, [&ap, &lan], &node, true, &mut pol, &mut nst, &mut c, &mut ids, &mut nbuf, &mut mcbuf, 6);
        let w = wan4(&rw[..kw], [&ap, &lan], &v6, &mut pol, &mut rej, &mut nst, &mut c, &mut nbuf, &mut nic);
        if want { matches!(m, MgmtOut::ToWifi(_)) && matches!(w, Wan4::Deliver { eth1: false, .. }) } else { m == MgmtOut::Dropped && w == Wan4::Held }
    };
    let home = kw > 0 && both(true) && match crate::actions::add(crate::actions::Kind::HoldIp, crate::actions::Target::Ip(0x0a63_000a), 60) {
        Some(id) => {
            let d = both(false);
            crate::actions::revoke(id) && d && both(true)
        }
        None => false,
    };
    let held = held && home;
    // `lan out` blocking that reply: dropped and counted on the lan column
    hal::policy::parse_policy(b"HQPOL1\nacl LAN-OUT seq 10 drop any any any\ninterface lan acl out LAN-OUT\n", &mut pol).ok();
    let lan_out = on_mgmt_frame(&r[..k], &mgmt_ip, &mgmt_mac, [&ap, &lan], &node, true, &mut pol, &mut nst, &mut c, &mut ids, &mut nbuf, &mut mcbuf, 7) == MgmtOut::Dropped
        && c.pol_drop[If::Lan as usize] == 1;
    let pass = to_mc && not_served && other_port && refused && replied && held && lan_out;
    arch_aarch64::_print(format_args!(
        " [P-apcore-mgmt] {} — G0 step 4: the management inbound path (was inline in the AP loop): an admin's SYN to :443 -> the Mission Control node={} not served when MC is not on management={} another port not Mission Control={} `mgmt in` drop counted, MC never reached={} a reply to a flow routed out management -> un-NATed to its Wi-Fi client={} the same reply from a held address (F3), and for a held home address here and on the WAN, dropped={} `lan out` drop on that reply counted={}\n",
        if pass { "PASS" } else { "FAIL" }, to_mc, not_served, other_port, refused, replied, held, lan_out
    ));
    pass
}

/// `[P-apcore-lan]` — step 3a on the fake NIC.
pub fn lan_selftest() -> bool {
    use arch_aarch64::dhcpd::ApDhcp;
    let cfg = FwdCfg { our_ip: [10, 99, 0, 1], me: [0x02, 0, 0, 0, 0, 0x01], inside_net: [10, 99, 0] };
    let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
    let mut nic = FakeNic { t: 9000, wan_up: true, wan, nexthop: None, mgmt: None, wan_ok: true, wan_n: 0, mgmt_n: 0, last: [0; 1600], last_len: 0 };
    let mut pol = Policy::new();
    let mut nst = NatStats::default();
    let mut c = FwdCounters::default();
    let mut nbuf = [0u8; 2048];
    let mut dh = ApDhcp::new();
    let (a_mac, b_mac) = ([0x02, 0, 0, 0, 0, 0x0a], [0x02, 0, 0, 0, 0, 0x0b]);
    dh.now = 100;
    let a_ip = dh.alloc_for(&a_mac, &[10, 99, 0, 10]).unwrap_or([0; 4]);
    dh.commit(&a_mac);
    let b_ip = dh.alloc_for(&b_mac, &[10, 99, 0, 10]).unwrap_or([0; 4]);
    dh.commit(&b_mac);
    crate::shield::load_text(b"", b"");
    crate::devpolicy::load_text(b"");
    let mut f = [0u8; 400];
    let mut go = |fr: &[u8], dh: &mut ApDhcp, nic: &mut FakeNic, pol: &mut Policy| client4(fr, WIFI_PORT, 100, dh, &cfg, pol, &mut nst, &mut c, &mut nbuf, nic, &mut |_| true);
    // A (leased) to the internet: forwarded through NAT
    let n = frame4(6, [93, 184, 216, 34], 443, &[], &mut f);
    f[26..30].copy_from_slice(&a_ip);
    let fwd = go(&f[..n], &mut dh, &mut nic, &mut pol) == Client4::Forwarded(true) && nic.wan_n == 1;
    // the same frame claiming another IP (not its lease): bind drop, nothing sent
    let mut spoof = f;
    spoof[26..30].copy_from_slice(&[10, 99, 0, 77]);
    let bind = go(&spoof[..n], &mut dh, &mut nic, &mut pol) == Client4::BindDrop && nic.wan_n == 1;
    // a truncated frame (IPv4 total length past the end)
    let mut tr = f;
    tr[16..18].copy_from_slice(&1400u16.to_be_bytes());
    let trunc = go(&tr[..n], &mut dh, &mut nic, &mut pol) == Client4::Trunc;
    // Mission Control on the AP address: handed to the MC node — unless the device is internet_only
    let mut mc = f;
    mc[30..34].copy_from_slice(&cfg.our_ip);
    mc[36..38].copy_from_slice(&443u16.to_be_bytes());
    let r = go(&mc[..n], &mut dh, &mut nic, &mut pol);
    let to_mc = if cfg!(feature = "mcserve") { r == Client4::ToMc } else { matches!(r, Client4::Forwarded(_)) }; // no MC in this build
    crate::devpolicy::load_text(b"02:00:00:00:00:0a internet_only
");
    let mc_denied = !cfg!(feature = "mcserve") || go(&mc[..n], &mut dh, &mut nic, &mut pol) == Client4::McDenied;
    crate::devpolicy::load_text(b"");
    // A -> B (both leased, B's MAC as destination): station relay, not the internet path
    let mut ab = f;
    ab[0..6].copy_from_slice(&b_mac);
    ab[30..34].copy_from_slice(&b_ip);
    let w0 = nic.wan_n;
    let relay = go(&ab[..n], &mut dh, &mut nic, &mut pol) == Client4::Relay && nic.wan_n == w0;
    // eth1: the same gates, no Mission Control; no station relay either, except under `lanbridge` (audit F5)
    let r_eth = client4(&ab[..n], ETH1_PORT, 100, &mut dh, &cfg, &mut pol, &mut nst, &mut c, &mut nbuf, &mut nic, &mut |_| true);
    let eth1 = (if cfg!(feature = "lanbridge") { r_eth == Client4::Relay } else { matches!(r_eth, Client4::Forwarded(_)) }) && client4(&tr[..n], ETH1_PORT, 100, &mut dh, &cfg, &mut pol, &mut nst, &mut c, &mut nbuf, &mut nic, &mut |_| true) == Client4::Trunc;
    // ping the AP: an echo reply comes back to the client (checksums valid), nothing goes to the WAN
    let mut pg = [0u8; 400];
    let pn = frame4(1, cfg.our_ip, 0, &[0xab; 16], &mut pg);
    pg[26..30].copy_from_slice(&a_ip);
    pg[34] = 8; // echo request
    pg[35] = 0;
    pg[36..38].copy_from_slice(&0u16.to_be_bytes());
    let ck = hal::inet_csum(&pg[34..pn], 0);
    pg[36..38].copy_from_slice(&ck.to_be_bytes());
    let got = core::cell::RefCell::new(([0u8; 128], 0usize));
    let w1 = nic.wan_n;
    let er = client4(&pg[..pn], WIFI_PORT, 100, &mut dh, &cfg, &mut pol, &mut nst, &mut c, &mut nbuf, &mut nic, &mut |fr| {
        let mut g = got.borrow_mut();
        let k = fr.len().min(128);
        g.0[..k].copy_from_slice(&fr[..k]);
        g.1 = fr.len();
        true
    });
    let (rb, rl) = *got.borrow();
    let echo = er == Client4::Echo && nic.wan_n == w1 && rl == pn && rb[34] == 0 && rb[26..30] == cfg.our_ip && rb[30..34] == a_ip
        && rb[0..6] == a_mac && hal::inet_csum(&rb[14..34], 0) == 0 && hal::inet_csum(&rb[34..rl.min(128)], 0) == 0;
    crate::shield::reset_stats();
    let pass = fwd && bind && trunc && to_mc && mc_denied && relay && eth1 && echo;
    arch_aarch64::_print(format_args!(
        " [P-apcore-lan] {} — G0 step 3a: the Wi-Fi client IPv4 gate chain (lease binding -> parse -> IDS -> Mission Control + device policy -> station relay -> forward) on the fake NIC: leased client forwarded through NAT={} a frame claiming another IP dropped (anti-hijack)={} truncated frame fail-closed, not a rule drop={} Mission Control on the AP address handed to the MC node={} internet_only device kept off Mission Control={} station -> station relayed, not sent to the internet={} eth1 port: same gates, no MC / relay, truncation fail-closed={} ping to the AP answered (valid checksums, nothing to the WAN)={}\n",
        if pass { "PASS" } else { "FAIL" }, fwd, bind, trunc, to_mc, mc_denied, relay, eth1, echo
    ));
    pass
}

// ---- step 3c: the Wi-Fi data ladder (which path a client frame takes) -------------------------------------

/// Which handler a Wi-Fi client frame goes to, after the AP's own DHCP / ARP-for-us answer (`act`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiPath {
    /// The AP answered it (DHCP / ARP for us) — nothing more.
    Answered,
    /// mDNS / SSDP / LLMNR from a station -> the other stations (G10, IDS first).
    Discovery,
    /// IPv6 station -> station (G10, IDS first).
    StationRelay6,
    /// ARP from a station (proxy-ARP for another station, G10).
    ProxyArp,
    /// IPv6 through the AP's IPv6 router (only when it is up).
    Ipv6,
    /// IPv4 through the client gate chain (`client4`), when an uplink (WAN or management) is usable.
    Ipv4,
    /// Nothing to do with it.
    Ignore,
}

/// The ladder's ORDER is a decision (it was an `else if` chain in the loop): discovery before the IPv6 station
/// relay, the station relay before proxy-ARP, IPv6 only with the router up, IPv4 only with a usable uplink.
pub fn wifi_path(frame: &[u8], act: u8, dh: &arch_aarch64::dhcpd::ApDhcp, v6_up: bool, uplink: bool) -> WifiPath {
    if act != 0 {
        return WifiPath::Answered;
    }
    let et = if frame.len() >= 14 { [frame[12], frame[13]] } else { return WifiPath::Ignore };
    if crate::lanrelay::is_discovery_mcast(frame) {
        WifiPath::Discovery
    } else if crate::lanrelay::relay_target6(frame, dh) {
        WifiPath::StationRelay6
    } else if frame.len() >= 42 && et == [0x08, 0x06] {
        WifiPath::ProxyArp
    } else if frame.len() >= 54 && et == [0x86, 0xdd] && v6_up {
        WifiPath::Ipv6
    } else if uplink && frame.len() >= 34 && et == [0x08, 0x00] {
        WifiPath::Ipv4
    } else {
        WifiPath::Ignore
    }
}

/// `[P-apcore-ladder]` — step 3c.
pub fn ladder_selftest() -> bool {
    use arch_aarch64::dhcpd::ApDhcp;
    let mut dh = ApDhcp::new();
    dh.now = 100;
    let a = [0x02, 0, 0, 0, 0, 0x0a];
    let _ = dh.alloc_for(&a, &[10, 99, 0, 10]);
    dh.commit(&a);
    let mut f = [0u8; 120];
    let eth = |dst: [u8; 6], et: [u8; 2], f: &mut [u8; 120]| {
        f.fill(0);
        f[0..6].copy_from_slice(&dst);
        f[6..12].copy_from_slice(&a);
        f[12..14].copy_from_slice(&et);
    };
    eth([0xff; 6], [0x08, 0x06], &mut f);
    let arp = wifi_path(&f[..60], 0, &dh, true, true) == WifiPath::ProxyArp;
    let answered = wifi_path(&f[..60], b'A', &dh, true, true) == WifiPath::Answered;
    // mDNS to 224.0.0.251:5353 (IPv4 multicast MAC)
    eth([0x01, 0x00, 0x5e, 0, 0, 0xfb], [0x08, 0x00], &mut f);
    f[14] = 0x45;
    f[23] = 17;
    f[26..30].copy_from_slice(&[10, 99, 0, 10]);
    f[30..34].copy_from_slice(&[224, 0, 0, 251]);
    f[34..36].copy_from_slice(&5353u16.to_be_bytes());
    f[36..38].copy_from_slice(&5353u16.to_be_bytes());
    let mdns = wifi_path(&f[..80], 0, &dh, true, true) == WifiPath::Discovery;
    // unicast IPv4 to the internet: client4 when an uplink is usable, ignored otherwise
    eth([0x02, 0, 0, 0, 0, 0x01], [0x08, 0x00], &mut f);
    f[14] = 0x45;
    f[23] = 6;
    f[26..30].copy_from_slice(&[10, 99, 0, 10]);
    f[30..34].copy_from_slice(&[93, 184, 216, 34]);
    let v4 = wifi_path(&f[..60], 0, &dh, true, true) == WifiPath::Ipv4 && wifi_path(&f[..60], 0, &dh, true, false) == WifiPath::Ignore;
    // IPv6 to the internet: the router path only while it is up
    eth([0x02, 0, 0, 0, 0, 0x01], [0x86, 0xdd], &mut f);
    f[14] = 0x60;
    f[20] = 6;
    f[38] = 0x20;
    let v6 = wifi_path(&f[..80], 0, &dh, true, true) == WifiPath::Ipv6 && wifi_path(&f[..80], 0, &dh, false, true) == WifiPath::Ignore;
    let short = wifi_path(&f[..10], 0, &dh, true, true) == WifiPath::Ignore;
    let pass = arp && answered && mdns && v4 && v6 && short;
    arch_aarch64::_print(format_args!(
        " [P-apcore-ladder] {} — G0 step 3c: the Wi-Fi data ladder order (answered -> discovery -> IPv6 station relay -> proxy-ARP -> IPv6 router -> IPv4 gate chain): ARP -> proxy-ARP={} AP-answered stops={} mDNS -> discovery relay={} IPv4 only with a usable uplink={} IPv6 only with the router up={} runt ignored={}\n",
        if pass { "PASS" } else { "FAIL" }, arp, answered, mdns, v4, v6, short
    ));
    pass
}

// ---- step 3b: the Wi-Fi client IPv6 branch --------------------------------------------------------------

/// The fate of one IPv6 frame from a Wi-Fi client (the AP's IPv6 LAN router is up).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "apmode"), allow(dead_code))]
pub enum Client6 {
    /// RS / NS answered by the router: send `v6buf[..len]` back to the client.
    Reply(usize),
    /// Routed out the WAN (true = sent; the flow's inbound pinhole opened).
    Forwarded(bool),
    /// `lan in` / `wan out` block: a reject went back to the client.
    Blocked,
    /// `lan in` / `wan out` drop.
    Dropped,
    /// The IDS dropped it.
    IdsDrop,
    /// Nothing to do (not routable / for us / malformed).
    Ignored,
}

/// The client IPv6 branch: the LAN router (RS/NS/forwarding decision), then `lan in` and `wan out` (IPv6
/// egress is the internet sub-interface — the management VLAN carries no IPv6), the observe-only IPv6
/// detectors keyed on the device (scan shape, JA4, beacon / brute force, IOC — `lease_of` maps the client MAC
/// to its IPv4 lease for attribution), the IDS, and the send. The pinhole opens only after a successful send.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(feature = "apmode"), allow(dead_code))]
pub fn client6<N: ApNic>(
    frame: &[u8],
    v6: &mut arch_aarch64::ip6lan::V6Lan,
    now_ms: u64,
    wan_usable: bool,
    me: &[u8; 6],
    pol: &mut Policy,
    c: &mut FwdCounters,
    v6buf: &mut [u8],
    nic: &mut N,
    lease_of: &dyn Fn(&[u8; 6]) -> u32,
    reply: &mut dyn FnMut(&[u8]) -> bool,
) -> Client6 {
    use arch_aarch64::ip6lan::LanAction;
    // Audit E2 (event-only): a client's Router Advertisement is dropped by the router below, before the IDS; record
    // it as rule 121. (TCP / UDP frames skip the parse.)
    if frame.len() >= 55 && !matches!(frame[20], 6 | 17) && crate::net::is_icmpv6_ra(frame) {
        crate::rules::lan_ra_dropped(frame);
    }
    // F1 (review 2026-12-09): an ICMPv6 error is judged like the packet it answers. Policy, A-01 and the IDS run first;
    // only a packet they would let out gets Time Exceeded / Packet Too Big, as `icmp_feedback` on the IPv4 path.
    let (k, err) = match v6.on_lan(frame, now_ms, v6buf) {
        LanAction::Reply(k) => return Client6::Reply(k),
        LanAction::Forward(k) => (k, false),
        LanAction::Error(k) => (k, true),
        _ => return Client6::Ignored,
    };
    {
        {
            // A-01 (operator 2026-11-17): an upstream ULA (fc00::/7) is refused unless an owner exception or an explicit
            // POLICY ACL `allow` covers it — the same fast reject as a `lan in` block, attributed for Mission Control
            let mut a01 = false;
            let pa = hal::policy::facts(frame)
                .map(|p| {
                    let (a, d) = pol.check(If::Lan, Dir::In, &p);
                    if a == Act::Allow && frame.len() >= 12 {
                        // R6 (code review 2026-11-18): a specific signed route to the destination is operator intent here
                        // too, as on the IPv4 path (`forward4`) — the same policy must not be read differently per family
                        let acl_allow = matches!(d, hal::policy::Decided::Acl(_, s) if s != u16::MAX)
                            || pol.route(&p.src, &p.dst, &|_| true).is_some_and(|r| r.dst.len > 0);
                        let mut sm = [0u8; 6];
                        sm.copy_from_slice(&frame[6..12]);
                        if crate::lanaccess::check(&sm, p.src, p.dst, p.dport, p.proto, acl_allow, None, now_ms) == crate::lanaccess::Verdict::Refused {
                            a01 = true;
                            return (Act::Block, If::Lan as usize);
                        }
                    }
                    if a == Act::Allow { (pol.check(If::Wan, Dir::Out, &p).0, If::Wan as usize) } else { (a, If::Lan as usize) }
                })
                .unwrap_or((Act::Allow, 0));
            if a01 {
                c.upstream_private_refused += 1;
                let mut rj = [0u8; 1400];
                if let Some(r) = arch_aarch64::reject::reject6(frame, &v6.gua, me, &mut rj) {
                    let _ = reply(&rj[..r]);
                }
                return Client6::Blocked;
            }
            if frame.len() >= 54 {
                let mut sm = [0u8; 6];
                sm.copy_from_slice(&frame[6..12]);
                let mut d6 = [0u8; 16];
                d6.copy_from_slice(&frame[38..54]);
                // G36: an IPv6-only device (no lease) keys on its 248/5 identity instead of being skipped
                let lease = crate::srckey::v6_attrib(lease_of(&sm), &sm);
                let _ = crate::rules::flow_scan_observe6_at(frame, crate::srckey::dev(&sm), crate::srckey::v6net(&d6), lease);
                if frame[20] == 6 {
                    if crate::ja4::observe6(frame, lease) {
                        return Client6::IdsDrop; // rule 126 enforcement (Shield-blocked name over a DNS bypass)
                    }
                    crate::rules::behavioral_observe6(frame, lease);
                }
                #[cfg(feature = "quictap")] crate::quictap::observe6(frame, lease); #[cfg(feature = "newplace")] crate::newplace::sent6(lease, &d6, 40 + u16::from_be_bytes([frame[18], frame[19]]) as u64); let _ = crate::rules::ioc_v6_hit(lease, &d6); // + ADR 0089 D7 QUIC (bench)
            }
            // The device's declared policy, an operator isolation (both keyed on the MAC) and a hold on the device's
            // IPv4 address apply to IPv6 as to IPv4 (`forward4`): everything forwarded here goes to the internet.
            // Without this a quarantined, LAN-only or isolated device kept its whole IPv6 internet. As on the IPv4
            // path it is not an ACL drop (the device-policy counter has it).
            if pa.0 == Act::Allow && frame.len() >= 12 {
                let mut sm = [0u8; 6];
                sm.copy_from_slice(&frame[6..12]);
                let l = lease_of(&sm);
                if !crate::devpolicy::check(&sm, crate::devpolicy::Dest::Internet) || (l != 0 && crate::actions::ip_held(l)) {
                    c.dev_refused += 1;
                    return Client6::Dropped;
                }
            }
            match pa {
                (Act::Allow, _) => {
                    // audit D1/D2: events attributed to the device; its ClientHello was fingerprinted above
                    let attr = if frame.len() >= 12 {
                        let mut sm = [0u8; 6];
                        sm.copy_from_slice(&frame[6..12]);
                        crate::srckey::v6_attrib(lease_of(&sm), &sm)
                    } else {
                        0
                    };
                    // Rule 118 (bulk upload) counts IPv6 as it counts IPv4: the datagram's length, under the device.
                    // Not a datagram that is answered with an error (Packet Too Big, ...): it is not forwarded.
                    if frame.len() >= 54 && !err {
                        let mut d6 = [0u8; 16];
                        d6.copy_from_slice(&frame[38..54]);
                        let _ = crate::rules::exfil_verdict6(attr, &d6, 40 + u16::from_be_bytes([frame[18], frame[19]]) as u64);
                    }
                    if crate::rules::with_v6_attr(attr, frame.len() >= 54, || crate::packet::verdict_lan(frame)).1 == crate::packet::DROP {
                        Client6::IdsDrop
                    } else if err {
                        v6.stats.err_tx += 1;
                        Client6::Reply(k)
                    } else if shield6(frame, attr, me, &v6.gua, nic.ticks(), reply) {
                        // F-14: Shield answered or refused it (its own counters have it; not an ACL drop)
                        Client6::Dropped
                    } else if wan_usable && nic.wan_tx6(&v6buf[..k]) {
                        v6.commit(now_ms);
                        Client6::Forwarded(true)
                    } else {
                        Client6::Forwarded(false)
                    }
                }
                (Act::Block, i) => {
                    c.pol_block[i] += 1;
                    let mut rj = [0u8; 1400];
                    if let Some(r) = arch_aarch64::reject::reject6(frame, &v6.gua, me, &mut rj) {
                        let _ = reply(&rj[..r]);
                    }
                    Client6::Blocked
                }
                (Act::Drop, i) => {
                    c.pol_drop[i] += 1;
                    Client6::Dropped
                }
            }
        }
    }
}

/// F-14: Shield on a client's IPv6 packet the router is about to forward (after `lan in` / `wan out`, the device
/// policy and the IDS, as on the IPv4 path): plain DNS (UDP and TCP port 53) by the device's decision, DoT and DoQ
/// (TCP / UDP port 853) by the `encrypted_dns` setting. `on_lan` has already refused extension headers and
/// fragments. True = not forwarded: a blocked name was answered (NXDOMAIN from the resolver the client asked), or
/// the packet was refused (`reject6`: TCP RST, or ICMPv6 administratively prohibited from `gua`).
fn shield6(frame: &[u8], attr: u32, me: &[u8; 6], gua: &[u8; 16], ticks: u64, reply: &mut dyn FnMut(&[u8]) -> bool) -> bool {
    let mut dr = [0u8; 1400];
    match crate::shield::on_client_frame6(frame, attr, me, &mut dr, ticks) {
        crate::shield::Act::Pass => return false,
        crate::shield::Act::Drop => {}
        crate::shield::Act::Answer(n) => {
            if let Some(a) = dr.get(..n) {
                let _ = reply(a);
            }
        }
        crate::shield::Act::Reject => {
            if let Some(r) = arch_aarch64::reject::reject6(frame, gua, me, &mut dr) {
                let _ = reply(&dr[..r]);
            }
        }
    }
    true
}

// ---- step 2b: the WAN IPv6 branch ---------------------------------------------------------------------------

/// The fate of one IPv6 frame from the ISP (step 2b of the plan: the WAN drain's IPv6 branch out of the loop).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "apmode"), allow(dead_code))]
pub enum Wan6 {
    /// Admitted and allowed by `lan out` + the IDS: send `v6buf[..len]` to the LAN client.
    Deliver(usize),
    /// Admitted, but the neighbour is unknown: send the Neighbor Solicitation in `v6buf[..len]` on the LAN.
    Solicit(usize),
    /// Genuinely NEW inbound traffic (no flow): the operator's stateful `wan in` decides (the loop calls it).
    NewInbound,
    /// `lan out` refused the delivery (a block is applied as a drop on the way in).
    PolicyDrop,
    /// The IDS dropped the delivery.
    IdsDrop,
    /// Dropped by the router itself (neighbour table, hop limit, malformed): not a policy event.
    Ignored,
}

/// The WAN IPv6 branch: the observe-only detectors keyed on the internet source's /64 and on the LAN device (ADR 0049
/// D2, G36 brute-force answers, G24a IOC), the stateful router (`V6Lan::on_wan`), then `lan out` and the IDS on what it
/// would deliver. `wan in` judges only NEW traffic (no flow): a neighbour-table miss / hop-limit / malformed drop is
/// never turned into a reject of a legitimate reply (peer review SEC-M5, ADR 0023). `lease_of` maps a LAN MAC to its
/// IPv4 lease (0 = none) for attribution. Sends stay in the caller (the Wi-Fi queue).
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(feature = "apmode"), allow(dead_code))]
pub fn wan6(frame: &[u8], v6: &mut arch_aarch64::ip6lan::V6Lan, now_ms: u64, pol: &mut Policy, c: &mut FwdCounters, v6buf: &mut [u8],
    lease_of: &dyn Fn(&[u8; 6]) -> u32) -> Wan6 {
    use arch_aarch64::ip6lan::WanAction;
    if frame.len() < 54 || frame[12] != 0x86 || frame[13] != 0xdd {
        return Wan6::Ignored;
    }
    let no_flow0 = v6.stats.drop_no_flow;
    let attrib = {
        let mut s6 = [0u8; 16];
        s6.copy_from_slice(&frame[22..38]);
        let mut d6 = [0u8; 16];
        d6.copy_from_slice(&frame[38..54]);
        let dmac = v6.mac_of(&d6);
        let dk = dmac.map(|m| crate::srckey::dev(&m)).unwrap_or(0);
        let _ = crate::rules::flow_scan_observe6_at(frame, crate::srckey::v6net(&s6), dk, crate::srckey::v6_peer(&s6)); // D4
        let attrib = dmac.map_or(0, |m| crate::srckey::v6_attrib(lease_of(&m), &m));
        if frame[20] == 6 {
            crate::rules::brute_answer6(frame, attrib); // G36: the answer that makes IPv6 brute force count
        }
        let _ = crate::rules::ioc_v6_hit(attrib, &s6); // G24a: an IOC-listed IPv6 source reaching a LAN device
        attrib
    };
    match v6.on_wan(&frame[14..], now_ms, v6buf) {
        WanAction::Drop if v6.stats.drop_no_flow != no_flow0 => Wan6::NewInbound,
        WanAction::Drop => Wan6::Ignored,
        WanAction::Solicit(k) => Wan6::Solicit(k),
        WanAction::Deliver(k) => {
            let lan_out = hal::policy::facts(&v6buf[..k]).map(|p| pol.check(If::Lan, Dir::Out, &p).0).unwrap_or(Act::Allow);
            if lan_out != Act::Allow {
                c.pol_drop[0] += 1;
                if lan_out == Act::Block {
                    c.block_as_drop += 1;
                }
                Wan6::PolicyDrop
            } else if wan6_ids_drop(&v6buf[..k]) {
                Wan6::IdsDrop
            } else {
                // F-14: Shield's reply check (a CNAME into a blocked name), as `wan4` does for IPv4
                #[cfg(feature = "devcounts")] crate::devcounts::inbound6(&v6buf[..k], attrib); Wan6::Deliver(crate::shield::on_reply_frame6(v6buf, k, attrib, crate::clock::ticks()))
            }
        }
    }
}

/// `[P-apcore-wan6]` — step 2b: a frame that is not IPv6 or too short is ignored; an unsolicited inbound IPv6 packet to
/// a LAN address is NEW traffic (`wan in` decides); a router-level drop of a packet with no flow is not double-counted.
pub fn wan6_selftest() -> bool {
    let mut v6 = arch_aarch64::ip6lan::V6Lan::new();
    let pd = [0x20, 0x01, 0x0d, 0xb8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let me = [0x02, 0x00, 0x00, 0x00, 0x00, 0xaa];
    v6.configure(&pd, 56, u32::MAX, &me, None);
    let mut pol = Policy::new();
    let mut c = FwdCounters::default();
    let mut buf = [0u8; 256];
    let none = |_: &[u8; 6]| 0u32;
    // not IPv6 / too short
    let mut v4 = [0u8; 60];
    v4[12] = 0x08;
    let ignored_v4 = wan6(&v4, &mut v6, 1, &mut pol, &mut c, &mut buf, &none) == Wan6::Ignored;
    let runt = wan6(&[0u8; 40], &mut v6, 1, &mut pol, &mut c, &mut buf, &none) == Wan6::Ignored;
    // an unsolicited TCP SYN from the internet to a LAN address: no flow -> NEW inbound
    let mut f = [0u8; 74];
    f[0..6].copy_from_slice(&me);
    f[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    f[12] = 0x86;
    f[13] = 0xdd;
    f[14] = 0x60;
    f[18..20].copy_from_slice(&20u16.to_be_bytes());
    f[20] = 6;
    f[21] = 64;
    f[22..38].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0xee, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let mut dst = pd;
    dst[15] = 0x10;
    f[38..54].copy_from_slice(&dst);
    f[54..56].copy_from_slice(&40000u16.to_be_bytes());
    f[56..58].copy_from_slice(&22u16.to_be_bytes());
    f[67] = 0x02; // SYN
    let nf0 = v6.stats.drop_no_flow;
    let new_in = wan6(&f, &mut v6, 2, &mut pol, &mut c, &mut buf, &none) == Wan6::NewInbound && v6.stats.drop_no_flow == nf0 + 1;
    let no_policy_counted = c.pol_drop == [0; 4] && c.block_as_drop == 0;
    let pass = ignored_v4 && runt && new_in && no_policy_counted;
    arch_aarch64::_print(format_args!(
        " [P-apcore-wan6] {} — G0 step 2b: the WAN IPv6 branch in apcore::wan6: not IPv6 ignored={} runt ignored={} | unsolicited inbound = NEW traffic for `wan in`={} | no policy counter touched={}\n",
        if pass { "PASS" } else { "FAIL" }, ignored_v4, runt, new_in, no_policy_counted
    ));
    pass
}

/// Audit D1: the IDS verdict on an IPv6 frame delivered from the internet, its hits attributed to the internet peer
/// (`srckey::v6_peer`), not 0.0.0.0.
fn wan6_ids_drop(f: &[u8]) -> bool {
    let mut s6 = [0u8; 16];
    let attr = if f.len() >= 54 {
        s6.copy_from_slice(&f[22..38]);
        crate::srckey::v6_peer(&s6)
    } else {
        0
    };
    crate::rules::with_v6_attr(attr, false, || crate::packet::verdict_wan(f)).1 == crate::packet::DROP
}

// ---- step 3c: station-to-station (G10) ------------------------------------------------------------------

/// The station-to-station branches a client frame can take before routing (G10): discovery multicast
/// (mDNS / SSDP / LLMNR) copied to the other stations, IPv6 station -> station, and ARP for another station
/// (proxy-ARP — the firmware's `ap_isolate` keeps stations from talking directly). Every copy passes the IDS
/// first. Returns true when the frame belonged to one of these branches (whatever was sent).
pub fn station_relay(frame: &[u8], dh: &arch_aarch64::dhcpd::ApDhcp, now_s: u64, send: &mut dyn FnMut(&[u8]) -> bool) -> bool {
    use crate::lanrelay;
    // audit D1: an IPv6 copy's hits are attributed to the sending device, not 0.0.0.0
    let attr = if frame.len() >= 14 && frame[12..14] == [0x86, 0xdd] {
        let mut sm = [0u8; 6];
        sm.copy_from_slice(&frame[6..12]);
        crate::srckey::v6_attrib(dh.lease_for(&sm).map_or(0, u32::from_be_bytes), &sm)
    } else {
        0
    };
    let ids_ok = || crate::rules::with_v6_attr(attr, false, || crate::packet::verdict_lan(frame)).1 != crate::packet::DROP;
    if lanrelay::is_discovery_mcast(frame) {
        if ids_ok() {
            let _ = lanrelay::relay_discovery(frame, dh, now_s, send);
        }
        true
    } else if lanrelay::relay_target6(frame, dh) {
        if ids_ok() {
            // Phase 4 (G36): station-to-station IPv6 connection attempts feed the lateral tier under both
            // devices' IPv4 leases (observe-only).
            if frame.len() >= 54 && frame[20] == 6 {
                let mut sm = [0u8; 6];
                let mut dm = [0u8; 6];
                sm.copy_from_slice(&frame[6..12]);
                dm.copy_from_slice(&frame[0..6]);
                let l = |m: &[u8; 6]| crate::srckey::v6_attrib(dh.lease_for(m).map_or(0, u32::from_be_bytes), m);
                let _ = crate::rules::lateral_observe6(frame, l(&sm), l(&dm));
            }
            let _ = send(frame);
        }
        true
    } else if frame.len() >= 42 && frame[12] == 0x08 && frame[13] == 0x06 {
        let mut ab = [0u8; 64];
        let k = lanrelay::proxy_arp(frame, dh, &mut ab);
        if k > 0 {
            let _ = send(&ab[..k]);
        }
        true
    } else {
        false
    }
}

/// PS-13 finding (Gate-R[ap] LAN rows, 2026-12-03): the L2 frames from a station that the AP consumes itself (ARP: its
/// own responder, proxy-ARP; any length, a truncated one too) or would ignore (802.1Q / 802.1ad tagged). They pass
/// `packet::verdict_lan` before anything answers or drops them, or rules 101 (malformed ARP), 102 (ARP spoof,
/// observe-only) and 110 (stacked VLAN tags) never see a Wi-Fi client.
pub fn lan_ids_first(frame: &[u8]) -> bool {
    frame.len() >= 14 && matches!([frame[12], frame[13]], [0x08, 0x06] | [0x81, 0x00] | [0x88, 0xa8])
}

/// The PS-13 L2 gate (`lan_ids_first` + `verdict_lan`) for one station frame, with its events attributed to the
/// sender's lease (phase 2 metal, 2026-12-09: a station's ARP carries no IPv4 source, so rule 102 was raised as 0.0.0.0
/// and rule 127 named only the address claimed). True = the IDS dropped it.
#[cfg(any(feature = "cm5", feature = "detbench"))]
pub fn lan_l2_ids(frame: &[u8], dh: &arch_aarch64::dhcpd::ApDhcp) -> bool {
    if !lan_ids_first(frame) {
        return false;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[6..12]);
    let attr = dh.lease_for(&mac).map_or(0, u32::from_be_bytes);
    crate::rules::with_v6_attr(attr, false, || crate::packet::verdict_lan(frame)).1 == crate::packet::DROP
}

/// `[P-ap-lan-l2]` — the Gate-R LAN-row shapes from a station, through `lan_ids_first` + `verdict_lan`: F9 (bad
/// hlen/plen) and F5 (34-byte unpadded) ARP are refused (rule 101), F8 (stacked 802.1Q) is refused (rule 110), F10 (ARP
/// sender != frame source) is observed and passes (rule 102 never drops), a 42-byte ARP request for the gateway passes,
/// and IPv4 is not on this path.
pub fn lan_l2_selftest() -> bool {
    let sta = [0x02u8, 0x5a, 0, 0, 0, 0x10];
    let arp = |hlen: u8, plen: u8, sender: [u8; 6], len: usize| -> ([u8; 64], usize) {
        let mut f = [0u8; 64];
        f[0..6].copy_from_slice(&[0xff; 6]);
        f[6..12].copy_from_slice(&sta);
        f[12..14].copy_from_slice(&[0x08, 0x06]);
        f[14..22].copy_from_slice(&[0, 1, 8, 0, hlen, plen, 0, 1]);
        f[22..28].copy_from_slice(&sender);
        f[28..32].copy_from_slice(&[10, 99, 0, 10]);
        f[38..42].copy_from_slice(&[10, 99, 0, 1]);
        (f, len)
    };
    let refused = |f: &[u8]| lan_ids_first(f) && crate::packet::verdict_lan(f).1 == crate::packet::DROP;
    let passes = |f: &[u8]| lan_ids_first(f) && crate::packet::verdict_lan(f).1 == crate::packet::PASS;
    let (f9, n9) = arp(99, 99, [0; 6], 60);
    let f9_refused = refused(&f9[..n9]);
    let (f5, _) = arp(6, 4, sta, 0);
    let f5_refused = refused(&f5[..34]);
    let (f10, n10) = arp(6, 4, [0x02, 0x10, 0x10, 0x10, 0x10, 0x01], 60);
    let f10_passes = passes(&f10[..n10]);
    let (ok, nok) = arp(6, 4, sta, 42);
    let gw_passes = passes(&ok[..nok]);
    let mut f8 = [0u8; 64];
    f8[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    f8[6..12].copy_from_slice(&sta);
    f8[12..22].copy_from_slice(&[0x81, 0x00, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]);
    f8[22] = 0x45;
    let f8_refused = refused(&f8[..60]);
    let mut v4 = [0u8; 60];
    v4[12..14].copy_from_slice(&[0x08, 0x00]);
    let v4_not = !lan_ids_first(&v4);
    let pass = f9_refused && f5_refused && f8_refused && f10_passes && gw_passes && v4_not;
    arch_aarch64::_print(format_args!(
        " [P-ap-lan-l2] {} — PS-13 finding: a Wi-Fi station's ARP / VLAN-tagged frames pass the IDS before the AP answers, proxies or ignores them: F9 malformed ARP refused={} F5 34-byte ARP refused={} F8 stacked 802.1Q refused={} | F10 sender!=source observed, passes={} gateway ARP passes={} | IPv4 not on this path={}\n",
        if pass { "PASS" } else { "FAIL" }, f9_refused, f5_refused, f8_refused, f10_passes, gw_passes, v4_not));
    pass
}

/// `[P-ap-icmp]` — F1 (MVP gap plan 2026-12-09): the router's ICMP feedback on the forward path. A client packet with
/// TTL 1 gets Time Exceeded (traceroute's first hop); a DF packet larger than the WAN MTU gets Fragmentation Needed
/// carrying the MTU (PMTU discovery); the same packet without DF leaves as fragments that cover it exactly; an ICMP
/// error is never answered with one; at most 20 errors a second.
pub fn icmp_selftest() -> bool {
    let cfg = FwdCfg { our_ip: [10, 99, 0, 1], me: [0x02, 0, 0, 0, 0, 0x01], inside_net: [10, 99, 0] };
    let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
    let mut nic = FakeNic { t: 1000, wan_up: true, wan, nexthop: None, mgmt: None, wan_ok: true, wan_n: 0, mgmt_n: 0, last: [0; 1600], last_len: 0 };
    let mut pol = Policy::new();
    let mut nst = NatStats::default();
    let mut c = FwdCounters::default();
    let mut nbuf = [0u8; 2048];
    crate::shield::load_text(b"", b"");
    crate::devpolicy::load_text(b"");
    let mut rlast = [0u8; 128];
    let mut rlen = 0usize;
    let mut replies = 0u32;
    macro_rules! go {
        ($fr:expr) => {{
            let mut rep = |r: &[u8]| {
                replies += 1;
                rlen = r.len().min(128);
                rlast[..rlen].copy_from_slice(&r[..rlen]);
                true
            };
            forward4($fr, If::Lan, nat::IF_WIFI, &cfg, &mut pol, &mut nst, &mut c, &mut nbuf, &mut nic, &mut rep)
        }};
    }
    fn ip_ok(f: &[u8]) -> bool {
        f.len() >= 34 && hal::inet_csum(&f[14..34], 0) == 0
    }
    // 1. TTL 1: Time Exceeded from the AP address to the client, quoting the header, nothing to the WAN
    let mut f = [0u8; 400];
    let n = frame4(17, [93, 184, 216, 34], 33434, &[0x55; 32], &mut f);
    f[22] = 1;
    f[24..26].copy_from_slice(&[0, 0]);
    let ck = hal::inet_csum(&f[14..34], 0);
    f[24..26].copy_from_slice(&ck.to_be_bytes());
    let sent = go!(&f[..n]);
    let ttl = !sent && nic.wan_n == 0 && replies == 1 && rlen >= 14 + 20 + 8 + 28 && rlast[0..6] == f[6..12] && rlast[23] == 1
        && rlast[26..30] == cfg.our_ip && rlast[30..34] == f[26..30] && rlast[34] == 11 && rlast[35] == 0
        && ip_ok(&rlast[..rlen]) && hal::inet_csum(&rlast[34..rlen], 0) == 0 && rlast[42..62] == f[14..34] && c.icmp_ttl == 1;
    // 2. an ICMP error with TTL 1: dropped, never answered with an error
    let mut e = f;
    e[23] = 1;
    e[34] = 3; // destination unreachable
    e[24..26].copy_from_slice(&[0, 0]);
    let ck = hal::inet_csum(&e[14..34], 0);
    e[24..26].copy_from_slice(&ck.to_be_bytes());
    let r0 = replies;
    let no_err_on_err = !go!(&e[..n]) && replies == r0 && nic.wan_n == 0 && c.icmp_ttl == 1;
    // 3. a 1600-byte DF datagram over the 1500 WAN: Fragmentation Needed with next-hop MTU 1500
    let mut big = [0u8; 1700];
    big[..42].copy_from_slice(&f[..42]);
    big[16..18].copy_from_slice(&1600u16.to_be_bytes());
    big[20] = 0x40; // DF
    big[22] = 64;
    big[38..40].copy_from_slice(&1580u16.to_be_bytes());
    big[40..42].copy_from_slice(&[0, 0]);
    for (i, b) in big[42..1614].iter_mut().enumerate() {
        *b = i as u8;
    }
    big[24..26].copy_from_slice(&[0, 0]);
    let ck = hal::inet_csum(&big[14..34], 0);
    big[24..26].copy_from_slice(&ck.to_be_bytes());
    let r1 = replies;
    let df = !go!(&big[..1614]) && nic.wan_n == 0 && replies == r1 + 1 && rlast[34] == 3 && rlast[35] == 4
        && rlast[40..42] == 1500u16.to_be_bytes() && hal::inet_csum(&rlast[34..rlen], 0) == 0 && c.icmp_frag_needed == 1;
    // 4. the same without DF: two fragments (1480 + 100 payload bytes), the last at offset 185 with MF clear
    big[20] = 0;
    big[24..26].copy_from_slice(&[0, 0]);
    let ck = hal::inet_csum(&big[14..34], 0);
    big[24..26].copy_from_slice(&ck.to_be_bytes());
    let l = nic.last_len;
    let frag = go!(&big[..1614]) && nic.wan_n == 2 && c.frag_out == 1 && nic.last_len == 14 + 20 + 100
        && u16::from_be_bytes([nic.last[16], nic.last[17]]) == 120 && u16::from_be_bytes([nic.last[20], nic.last[21]]) == 185
        && nic.last[26..30] == [100, 64, 7, 9] && ip_ok(&nic.last[..nic.last_len]) && nic.last[34..134] == big[34 + 1480..1614] && l == 0;
    // 5. rate limit: a burst of TTL-1 packets in one second gets at most 20 answers
    let r2 = replies;
    for _ in 0..30 {
        let _ = go!(&f[..n]);
    }
    let answered = replies - r2;
    // tests 1 and 3 used 2 of this second's 20; only the errors sent are counted (1 + 18)
    let limited = answered == 18 && c.icmp_limited == 12 && c.icmp_ttl == 19;
    let pass = ttl && no_err_on_err && df && frag && limited;
    arch_aarch64::_print(format_args!(
        " [P-ap-icmp] {} — F1: TTL 1 -> Time Exceeded from the AP={} | ICMP error never answered={} | DF 1600 B over MTU 1500 -> Frag Needed (MTU 1500)={} | no DF -> 2 fragments, last at offset 185, NATed, checksums valid={} | burst of 30: answered {} (18 after 2 earlier), limited {}={}\n",
        if pass { "PASS" } else { "FAIL" }, ttl, no_err_on_err, df, frag, answered, c.icmp_limited, limited));
    pass
}

// ---- AP TX priority (soak 2026-11-10: DNS lost / 2-s tails under a saturating download) -----------------------

/// A frame to a Wi-Fi station that must not wait behind a bulk backlog: ARP, DHCP, DNS answers (UDP from port 53),
/// ICMP / ICMPv6 (incl. neighbour discovery), and TCP segments with NO payload and neither FIN nor RST (pure ACK /
/// SYN / SYN-ACK — they pace the sender; delaying them throttles every flow). Narrow on purpose: generic small UDP
/// (QUIC, games) stays in order with its flow — reordering it would look like loss to its congestion control. A
/// FIN or RST stays in order too (audit F7): on the priority lane it overtook the data of its own flow still in the
/// bulk queue — an RST then aborts the connection before the station has the last segments, a FIN arrives out of
/// order. An ACK may overtake (it is cumulative); the end of a flow may not.
pub fn tx_priority(f: &[u8]) -> bool {
    if f.len() < 14 {
        return false;
    }
    match u16::from_be_bytes([f[12], f[13]]) {
        0x0806 => true, // ARP
        0x0800 if f.len() >= 34 => {
            let ihl = ((f[14] & 0x0f) as usize) * 4;
            let l4 = 14 + ihl;
            let total = u16::from_be_bytes([f[16], f[17]]) as usize;
            match f[23] {
                1 => true, // ICMP
                17 if f.len() >= l4 + 4 => {
                    let (sp, dp) = (u16::from_be_bytes([f[l4], f[l4 + 1]]), u16::from_be_bytes([f[l4 + 2], f[l4 + 3]]));
                    sp == 53 || sp == 67 || dp == 68
                }
                6 if f.len() >= l4 + 14 && ihl >= 20 => {
                    let thl = ((f[l4 + 12] >> 4) as usize) * 4;
                    total > 0 && total <= ihl + thl && f[l4 + 13] & 0x05 == 0 // no payload, not FIN / RST
                }
                _ => false,
            }
        }
        0x86dd if f.len() >= 54 => {
            let plen = u16::from_be_bytes([f[18], f[19]]) as usize;
            match f[20] {
                58 => true, // ICMPv6 (ND, RA, echo)
                17 if f.len() >= 58 => {
                    let (sp, dp) = (u16::from_be_bytes([f[54], f[55]]), u16::from_be_bytes([f[56], f[57]]));
                    sp == 53 || sp == 547 || dp == 546
                }
                6 if f.len() >= 68 => {
                    let thl = ((f[66] >> 4) as usize) * 4;
                    plen > 0 && plen <= thl && f[67] & 0x05 == 0
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// `[P-txprio]`: the priority class — exactly the control frames, never bulk or generic small UDP.
pub fn txprio_selftest() -> bool {
    let mut f = [0u8; 1514];
    let v4 = |f: &mut [u8; 1514], proto: u8, total: u16| {
        *f = [0; 1514];
        f[12] = 0x08; f[13] = 0x00; f[14] = 0x45;
        f[16..18].copy_from_slice(&total.to_be_bytes());
        f[23] = proto;
    };
    // DNS answer (UDP src 53)
    v4(&mut f, 17, 80); f[34..36].copy_from_slice(&53u16.to_be_bytes()); f[36..38].copy_from_slice(&40000u16.to_be_bytes());
    let dns = tx_priority(&f[..94]);
    // QUIC-sized UDP from 443: not priority
    f[34..36].copy_from_slice(&443u16.to_be_bytes());
    let quic = !tx_priority(&f[..94]);
    // pure TCP ACK (20 + 20 header, no payload) vs a 1460-byte segment
    v4(&mut f, 6, 40); f[46] = 0x50;
    f[47] = 0x10;
    let ack = tx_priority(&f[..54]);
    f[47] = 0x12; // SYN-ACK
    let synack = tx_priority(&f[..54]);
    // audit F7: FIN-ACK and RST keep their place in the flow (never ahead of its queued data)
    f[47] = 0x11;
    let fin = !tx_priority(&f[..54]);
    f[47] = 0x04;
    let rst = !tx_priority(&f[..54]);
    f[47] = 0x14;
    let rstack = !tx_priority(&f[..54]);
    v4(&mut f, 6, 1500); f[46] = 0x50;
    let bulk = !tx_priority(&f[..1514]);
    // ARP, ICMP, DHCP offer (dst 68)
    f = [0; 1514]; f[12] = 0x08; f[13] = 0x06;
    let arp = tx_priority(&f[..42]);
    v4(&mut f, 1, 84);
    let icmp = tx_priority(&f[..98]);
    v4(&mut f, 17, 300); f[34..36].copy_from_slice(&67u16.to_be_bytes()); f[36..38].copy_from_slice(&68u16.to_be_bytes());
    let dhcp = tx_priority(&f[..314]);
    // IPv6: ICMPv6 yes, a big TCP segment no, a pure ACK yes
    f = [0; 1514]; f[12] = 0x86; f[13] = 0xdd; f[20] = 58; f[18..20].copy_from_slice(&32u16.to_be_bytes());
    let nd = tx_priority(&f[..86]);
    f[20] = 6; f[18..20].copy_from_slice(&1440u16.to_be_bytes()); f[66] = 0x50;
    let v6bulk = !tx_priority(&f[..1494]);
    f[18..20].copy_from_slice(&20u16.to_be_bytes());
    f[67] = 0x10;
    let v6ack = tx_priority(&f[..74]);
    f[67] = 0x11;
    let v6fin = !tx_priority(&f[..74]);
    f[67] = 0x04;
    let v6rst = !tx_priority(&f[..74]);
    let order = fin && rst && rstack && v6fin && v6rst;
    let pass = dns && quic && ack && synack && bulk && arp && icmp && dhcp && nd && v6bulk && v6ack && order;
    arch_aarch64::_print(format_args!(
        " [P-txprio] {} — AP TX priority class: DNS answer={} generic small UDP stays bulk={} pure TCP ACK={} full segment stays bulk={} ARP={} ICMP={} DHCP={} ICMPv6={} v6 segment bulk={} v6 ACK={} SYN-ACK={} | FIN / RST stay in order with their flow (v4 FIN, RST, RST-ACK, v6 FIN, RST)={}\n",
        if pass { "PASS" } else { "FAIL" }, dns, quic, ack, bulk, arp, icmp, dhcp, nd, v6bulk, v6ack, synack, order));
    pass
}

/// `[P-apcore-relay]` — step 3c.
pub fn relay_selftest() -> bool {
    use arch_aarch64::dhcpd::ApDhcp;
    let mut dh = ApDhcp::new();
    let (a_mac, a_ip, b_mac, b_ip) = ([0x02u8, 0, 0, 0, 0, 0x0a], [10u8, 99, 0, 10], [0x02u8, 0, 0, 0, 0, 0x0b], [10u8, 99, 0, 11]);
    dh.now = 100;
    let ok_a = dh.alloc_for(&a_mac, &[10, 99, 0, 10]).is_some();
    dh.commit(&a_mac);
    let ok_b = dh.alloc_for(&b_mac, &[10, 99, 0, 10]).is_some();
    dh.commit(&b_mac);
    let (a_ip, b_ip) = (dh.lease_for(&a_mac).unwrap_or(a_ip), dh.lease_for(&b_mac).unwrap_or(b_ip));
    crate::devpolicy::load_text(b"");
    let sent = core::cell::Cell::new(0u32);
    let last = core::cell::RefCell::new([0u8; 64]);
    let mut send = |f: &[u8]| {
        sent.set(sent.get() + 1);
        let n = f.len().min(64);
        last.borrow_mut()[..n].copy_from_slice(&f[..n]);
        true
    };
    // ARP who-has B from A -> a proxy answer "B is at B's MAC" back to A
    let mut arp = [0u8; 42];
    arp[0..6].copy_from_slice(&[0xff; 6]);
    arp[6..12].copy_from_slice(&a_mac);
    arp[12..14].copy_from_slice(&[0x08, 0x06]);
    arp[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    arp[22..28].copy_from_slice(&a_mac);
    arp[28..32].copy_from_slice(&a_ip);
    arp[38..42].copy_from_slice(&b_ip);
    let proxied = station_relay(&arp, &dh, 100, &mut send) && sent.get() == 1 && last.borrow()[22..28] == b_mac && last.borrow()[0..6] == a_mac;
    // an IPv4 unicast frame is none of these branches (the routing path decides)
    let mut v4 = [0u8; 60];
    v4[12] = 0x08;
    v4[14] = 0x45;
    let not_ours = !station_relay(&v4, &dh, 100, &mut send) && sent.get() == 1;
    // mDNS from A (224.0.0.251:5353) -> a copy toward B
    let mut md = [0u8; 80];
    md[0..6].copy_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
    md[6..12].copy_from_slice(&a_mac);
    md[12..14].copy_from_slice(&[0x08, 0x00]);
    md[14] = 0x45;
    md[16..18].copy_from_slice(&66u16.to_be_bytes());
    md[22] = 255;
    md[23] = 17;
    md[26..30].copy_from_slice(&a_ip);
    md[30..34].copy_from_slice(&[224, 0, 0, 251]);
    md[34..36].copy_from_slice(&5353u16.to_be_bytes());
    md[36..38].copy_from_slice(&5353u16.to_be_bytes());
    md[38..40].copy_from_slice(&46u16.to_be_bytes());
    let mdns = station_relay(&md, &dh, 100, &mut send) && sent.get() >= 2;
    let pass = ok_a && ok_b && proxied && not_ours && mdns;
    arch_aarch64::_print(format_args!(
        " [P-apcore-relay] {} — G0 step 3c: station-to-station branches (G10) in apcore::station_relay: ARP for another station answered by proxy-ARP={} plain IPv4 left to the routing path={} mDNS copied to the other stations={}\n",
        if pass { "PASS" } else { "FAIL" }, proxied, not_ours, mdns
    ));
    pass
}

// ---- [P-apcore] ---------------------------------------------------------------------------------------------

/// A recording fake: every channel keeps a count and the last frame.
pub struct FakeNic {
    pub t: u64,
    pub wan_up: bool,
    pub wan: WanView,
    pub nexthop: Option<[u8; 6]>,
    pub mgmt: Option<MgmtView>,
    pub wan_ok: bool,
    pub wan_n: u32,
    pub mgmt_n: u32,
    pub last: [u8; 1600],
    pub last_len: usize,
}
impl FakeNic {
    fn keep(&mut self, f: &[u8]) {
        let n = f.len().min(1600);
        self.last[..n].copy_from_slice(&f[..n]);
        self.last_len = n;
    }
}
impl ApNic for FakeNic {
    fn ticks(&self) -> u64 {
        self.t
    }
    fn wan_up(&self) -> bool {
        self.wan_up
    }
    fn wan(&self) -> WanView {
        self.wan
    }
    fn wan_nexthop(&mut self, _ip: [u8; 4]) -> Option<[u8; 6]> {
        self.nexthop
    }
    fn wan_tx(&mut self, f: &[u8]) -> bool {
        self.keep(f);
        self.wan_n += 1;
        self.wan_ok
    }
    fn mgmt(&self) -> Option<MgmtView> {
        self.mgmt
    }
    fn mgmt_nexthop(&mut self, _ip: [u8; 4]) -> Option<[u8; 6]> {
        self.mgmt.filter(|m| m.up).map(|_| [0x02, 0x6d, 0, 0, 0, 1])
    }
    fn mgmt_tx(&mut self, f: &[u8]) -> bool {
        self.keep(f);
        self.mgmt_n += 1;
        true
    }
    fn wan_tx6(&mut self, ip6: &[u8]) -> bool {
        self.keep(ip6);
        self.wan_n += 1;
        self.wan_ok
    }
    fn now(&self) -> u64 {
        self.t
    }
    fn freq(&self) -> u64 {
        1000
    }
}

/// Ethernet/IPv4/UDP or TCP test frame from 10.99.0.10 (02:..:0a) to `dst`:`dport`.
fn frame4(proto: u8, dst: [u8; 4], dport: u16, payload: &[u8], out: &mut [u8; 400]) -> usize {
    out.fill(0);
    out[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]); // the AP
    out[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x0a]); // the client
    out[12..14].copy_from_slice(&[0x08, 0x00]);
    let l4 = if proto == 6 { 20 } else { 8 };
    let tot = 20 + l4 + payload.len();
    out[14] = 0x45;
    out[16..18].copy_from_slice(&(tot as u16).to_be_bytes());
    out[22] = 64;
    out[23] = proto;
    out[26..30].copy_from_slice(&[10, 99, 0, 10]);
    out[30..34].copy_from_slice(&dst);
    let mut s = 0u32;
    for i in (14..34).step_by(2) {
        s += u16::from_be_bytes([out[i], out[i + 1]]) as u32;
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    out[24..26].copy_from_slice(&(!(s as u16)).to_be_bytes());
    out[34..36].copy_from_slice(&40000u16.to_be_bytes());
    out[36..38].copy_from_slice(&dport.to_be_bytes());
    if proto == 6 {
        out[46] = 0x50;
        out[47] = 0x02; // SYN
        out[48..50].copy_from_slice(&64240u16.to_be_bytes());
    } else {
        out[38..40].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    }
    out[34 + l4..34 + l4 + payload.len()].copy_from_slice(payload);
    14 + tot
}

pub fn selftest() -> bool {
    let cfg = FwdCfg { our_ip: [10, 99, 0, 1], me: [0x02, 0, 0, 0, 0, 0x01], inside_net: [10, 99, 0] };
    let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
    let mut nic = FakeNic { t: 1000, wan_up: true, wan, nexthop: Some([0x02, 0x77, 0, 0, 0, 0x02]), mgmt: None, wan_ok: true, wan_n: 0, mgmt_n: 0, last: [0; 1600], last_len: 0 };
    let mut pol = Policy::new();
    let mut nst = NatStats::default();
    let mut c = FwdCounters::default();
    let mut nbuf = [0u8; 2048];
    let mut replies = 0u32;
    let mut rlast = [0u8; 600];
    let mut f = [0u8; 400];
    crate::shield::load_text(b"", b"");
    crate::devpolicy::load_text(b"");
    macro_rules! go {
        ($fr:expr, $pif:expr) => {{
            let mut rep = |r: &[u8]| {
                replies += 1;
                rlast[..r.len().min(600)].copy_from_slice(&r[..r.len().min(600)]);
                true
            };
            forward4($fr, $pif, nat::IF_WIFI, &cfg, &mut pol, &mut nst, &mut c, &mut nbuf, &mut nic, &mut rep)
        }};
    }
    // 1. no policy: a client TCP SYN to 93.184.216.34:443 leaves on the WAN, SNATed to the lease, to the gateway
    let n = frame4(6, [93, 184, 216, 34], 443, &[], &mut f);
    let sent = go!(&f[..n], If::Lan);
    let l = &nic.last;
    let snat = sent && nic.wan_n == 1 && l[0..6] == wan.gw_mac && l[6..12] == wan.mac && l[26..30] == wan.ip && l[30..34] == [93, 184, 216, 34] && nst.out_fwd == 1 && replies == 0;
    // 2. the gateway MAC is not resolved yet: nothing leaves (TCP retries)
    nic.wan.gw_mac = [0; 6];
    let n = frame4(6, [93, 184, 216, 35], 443, &[], &mut f);
    let unresolved = !go!(&f[..n], If::Lan) && nic.wan_n == 1;
    nic.wan.gw_mac = wan.gw_mac;
    // 3. the WAN refuses the frame: counted
    nic.wan_ok = false;
    let n = frame4(6, [93, 184, 216, 36], 443, &[], &mut f);
    let txfail = !go!(&f[..n], If::Lan) && c.nat_tx_fail == 1;
    nic.wan_ok = true;
    // 4. a signed `lan in` block: RST/ICMP back to the client, counted per interface, nothing on the WAN
    let _ = hal::policy::parse_policy(b"HQPOL1\nacl LAN-IN seq 10 block tcp any any 23\nacl LAN-IN seq 20 drop udp any any 9999\nacl LAN-IN default allow\ninterface lan acl in LAN-IN\nroute 0.0.0.0/0 via wan\nroute 0.0.0.0/0 via mgmt gw 192.168.200.1 metric 100\nroute 10.20.0.0/16 via mgmt gw 192.168.200.1\n", &mut pol);
    let wan0 = nic.wan_n;
    let n = frame4(6, [93, 184, 216, 34], 23, &[], &mut f);
    let block = !go!(&f[..n], If::Lan) && c.pol_block[If::Lan as usize] == 1 && replies == 1 && rlast[0..6] == [0x02, 0, 0, 0, 0, 0x0a] && nic.wan_n == wan0;
    let n = frame4(17, [93, 184, 216, 34], 9999, b"x", &mut f);
    let drop = !go!(&f[..n], If::Lan) && c.pol_drop[If::Lan as usize] == 1 && replies == 1 && nic.wan_n == wan0;
    // 5. a route via the management sub-interface: out mgmt (SNAT to the mgmt address) once its gateway is up
    let n = frame4(6, [10, 20, 1, 2], 443, &[], &mut f);
    // the mgmt gateway is not up: the more specific route is unusable, the default via WAN carries it
    let mg_down = go!(&f[..n], If::Lan) && nic.mgmt_n == 0 && nic.wan_n == wan0 + 1;
    nic.mgmt = Some(MgmtView { ip: [192, 168, 200, 146], mac: [0x02, 0x6d, 0, 0, 0, 0x46], gw: [192, 168, 200, 1], up: true });
    let n = frame4(6, [10, 20, 1, 2], 443, &[], &mut f);
    let via_mgmt = go!(&f[..n], If::Lan) && nic.mgmt_n == 1 && c.pol_via_mgmt == 1 && nic.last[26..30] == [192, 168, 200, 146];
    // 6. the WAN is down: the metric-100 default via mgmt takes over (failover), not silently the WAN
    nic.wan_up = false;
    let wan1 = nic.wan_n;
    let n = frame4(6, [93, 184, 216, 34], 443, &[], &mut f);
    let failover = go!(&f[..n], If::Lan) && nic.mgmt_n == 2 && nic.wan_n == wan1;
    nic.wan_up = true;
    nic.mgmt = None;
    pol = Policy::new();
    // 7. Shield: a client DNS query for a blocklisted name is answered here and never leaves
    crate::shield::load_text(b"ads.example\n", b"");
    let q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ads\x07example\x00\x00\x01\x00\x01";
    let n = frame4(17, [1, 1, 1, 1], 53, q, &mut f);
    let w0 = nic.wan_n;
    let shield = !go!(&f[..n], If::Lan) && replies == 2 && nic.wan_n == w0 && c.pol_drop == [1, 0, 0, 0]; // an answer is not an ACL drop
    // A-03 refuse-local, with the device's own addresses registered as on metal (AP = slot 0, management = slot 2):
    // DNS to the AP address is still Shield's (answered here, never refused), while a client packet to the management
    // address is refused locally (RST), never routed out. The first A-03 build refused DNS to the AP too.
    crate::ratelimit::set_local_ip(0, u32::from_be_bytes(cfg.our_ip));
    crate::ratelimit::set_local_ip(2, u32::from_be_bytes([192, 168, 200, 146]));
    let (r0, refused0) = (replies, c.to_self_refused);
    let n = frame4(17, cfg.our_ip, 53, q, &mut f);
    let ap_dns = !go!(&f[..n], If::Lan) && replies == r0 + 1 && c.to_self_refused == refused0 && nic.wan_n == w0;
    let n = frame4(6, [192, 168, 200, 146], 443, &[], &mut f);
    let mgmt_refused = !go!(&f[..n], If::Lan) && c.to_self_refused == refused0 + 1 && replies == r0 + 2 && nic.wan_n == w0;
    crate::ratelimit::set_local_ip(0, 0);
    crate::ratelimit::set_local_ip(2, 0);
    let shield = shield && ap_dns && mgmt_refused;
    // a clean name is forwarded (to the client's resolver through NAT)
    let q2 = b"\x12\x35\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04good\x07example\x00\x00\x01\x00\x01";
    let n = frame4(17, [1, 1, 1, 1], 53, q2, &mut f);
    let clean = go!(&f[..n], If::Lan) && nic.wan_n == w0 + 1;
    crate::shield::load_text(b"", b"");
    // 8. a quarantined device (DEVICES.TXT) never reaches the internet; its DNS is not an ACL drop
    crate::devpolicy::load_text(b"02:00:00:00:00:0a quarantine qtest\n");
    let (w1, dr0) = (nic.wan_n, c.dev_refused);
    let n = frame4(6, [93, 184, 216, 34], 443, &[], &mut f);
    let quarantined = !go!(&f[..n], If::Lan) && nic.wan_n == w1 && c.pol_drop[If::Lan as usize] == 1 && c.dev_refused == dr0 + 1;
    // ... its DNS to the AP still goes to the resolver, and UDP 53 to any other host does not leave
    let n = frame4(17, cfg.our_ip, 53, q2, &mut f);
    let q_dns_ap = go!(&f[..n], If::Lan) && nic.wan_n == w1 + 1 && c.dev_refused == dr0 + 1;
    let n = frame4(17, [203, 0, 113, 53], 53, q2, &mut f);
    let q_dns_other = !go!(&f[..n], If::Lan) && nic.wan_n == w1 + 1 && c.pol_drop[If::Lan as usize] == 1;
    // (TCP 53 is not infrastructure, to the AP either: a quarantined device's truncation fallback does not leave)
    let n = frame4(6, cfg.our_ip, 53, &[], &mut f);
    let q_dns_other = q_dns_other && !go!(&f[..n], If::Lan) && nic.wan_n == w1 + 1 && c.dev_refused == dr0 + 3;
    // ... and the same device over IPv6: forwarded while it has no policy, dropped in quarantine, on a lan_only
    // policy, while isolated and while its IPv4 address is held; another device is not touched
    let v6_rows = {
        let mut v6 = arch_aarch64::ip6lan::V6Lan::new();
        let pd = [0x20, 0x01, 0x0d, 0xb8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        v6.configure(&pd, 56, u32::MAX, &cfg.me, None);
        let mut v6buf = [0u8; 1600];
        let mut f6 = [0u8; 74];
        f6[0..6].copy_from_slice(&cfg.me);
        f6[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x0a]);
        f6[12] = 0x86;
        f6[13] = 0xdd;
        f6[14] = 0x60;
        f6[18..20].copy_from_slice(&20u16.to_be_bytes());
        f6[20] = 6;
        f6[21] = 64;
        let mut src = pd;
        src[15] = 0x0a;
        f6[22..38].copy_from_slice(&src);
        f6[38..54].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0xee, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        f6[54..56].copy_from_slice(&40000u16.to_be_bytes());
        f6[56..58].copy_from_slice(&443u16.to_be_bytes());
        f6[66] = 0x50;
        f6[67] = 0x02; // SYN
        let none = |_: &[u8; 6]| 0u32;
        let held = |_: &[u8; 6]| 0x0a63_000au32;
        let mut go6 = |pol: &mut Policy, c: &mut FwdCounters, nic: &mut FakeNic, f: &[u8], lease: &dyn Fn(&[u8; 6]) -> u32, at: u64| {
            let w = nic.wan_n;
            let r = client6(f, &mut v6, at, true, &cfg.me, pol, c, &mut v6buf, nic, lease, &mut |_| true);
            (r, nic.wan_n - w)
        };
        crate::devpolicy::load_text(b"");
        let free = matches!(go6(&mut pol, &mut c, &mut nic, &f6, &none, 5000), (Client6::Forwarded(true), 1));
        let d0 = c.pol_drop[If::Lan as usize];
        crate::devpolicy::load_text(b"02:00:00:00:00:0a quarantine qtest\n");
        let quar = matches!(go6(&mut pol, &mut c, &mut nic, &f6, &none, 5010), (Client6::Dropped, 0)) && c.pol_drop[If::Lan as usize] == d0;
        // another device on the same link keeps its IPv6
        let mut g6 = f6;
        g6[11] = 0x0b;
        g6[37] = 0x0b;
        let other = matches!(go6(&mut pol, &mut c, &mut nic, &g6, &none, 5020), (Client6::Forwarded(true), 1));
        crate::devpolicy::load_text(b"02:00:00:00:00:0a lan_only ltest\n");
        let lan_only = matches!(go6(&mut pol, &mut c, &mut nic, &f6, &none, 5030), (Client6::Dropped, 0));
        crate::devpolicy::load_text(b"");
        // an operator isolation (by MAC) and a hold on the device's IPv4 address (ADR 0053) stop its IPv6 too
        let held_free = matches!(go6(&mut pol, &mut c, &mut nic, &f6, &held, 5040), (Client6::Forwarded(true), 1));
        crate::actions::reset();
        let _ = crate::actions::add(crate::actions::Kind::HoldIp, crate::actions::Target::Ip(0x0a63_000a), 600);
        let hold = matches!(go6(&mut pol, &mut c, &mut nic, &f6, &held, 5050), (Client6::Dropped, 0));
        crate::actions::reset();
        let _ = crate::actions::add(crate::actions::Kind::Isolate, crate::actions::Target::Mac([0x02, 0, 0, 0, 0, 0x0a]), 600);
        let isolated = matches!(go6(&mut pol, &mut c, &mut nic, &f6, &none, 5060), (Client6::Dropped, 0));
        crate::actions::reset();
        // F-14: Shield on the IPv6 client path. A UDP 53 query for a blocked name to a resolver on the internet is
        // answered to the client (one reply, NXDOMAIN) and not forwarded; an allowed name is forwarded; DNS over
        // QUIC (UDP 853) is refused under the default `encrypted_dns=block` (one ICMPv6 reply, not forwarded).
        let shield6_rows = {
            crate::shield::load_text(b"ads.example\n", b"");
            let mut q4 = [0u8; 200];
            let mut q6 = [0u8; 260];
            let mut twin = |name: &[u8], dport: u16, q6: &mut [u8; 260]| -> usize {
                let n = crate::shield::test_query(name, 1, false, [1, 1, 1, 1], &mut q4);
                q6.fill(0);
                q6[..54].copy_from_slice(&f6[..54]);
                q6[18..20].copy_from_slice(&((n - 34) as u16).to_be_bytes());
                q6[20] = 17;
                q6[54..54 + n - 34].copy_from_slice(&q4[34..n]);
                q6[56..58].copy_from_slice(&dport.to_be_bytes());
                54 + n - 34
            };
            let mut sent = 0u32;
            let mut nx = false;
            let mut icmp6 = false;
            let mut go = |f: &[u8], at: u64| {
                let w = nic.wan_n;
                let r = client6(f, &mut v6, at, true, &cfg.me, &mut pol, &mut c, &mut v6buf, &mut nic, &none, &mut |a: &[u8]| {
                    sent += 1;
                    nx |= a.get(20) == Some(&17) && a.get(65).is_some_and(|b| b & 0x0f == 3);
                    icmp6 |= a.get(20) == Some(&58);
                    true
                });
                (r, nic.wan_n - w)
            };
            let n = twin(b"ads.example", 53, &mut q6);
            let blocked = matches!(go(&q6[..n], 5100), (Client6::Dropped, 0));
            let n = twin(b"good.example", 53, &mut q6);
            let allowed = matches!(go(&q6[..n], 5110), (Client6::Forwarded(true), 1));
            let n = twin(b"good.example", 853, &mut q6);
            let doq = matches!(go(&q6[..n], 5120), (Client6::Dropped, 0));
            crate::shield::load_text(b"", b"");
            blocked && allowed && doq && sent == 2 && nx && icmp6
        };
        (free, quar, other, lan_only, held_free && hold && isolated && shield6_rows)
    };
    let v6_rows = (v6_rows, q_dns_ap, q_dns_other);
    let quarantined = quarantined && v6_rows == ((true, true, true, true, true), true, true);
    crate::devpolicy::load_text(b"");
    crate::shield::reset_stats();
    // 9. routing review 2026-11-11: `via wan gw X` with a dead X fails over by metric instead of blackholing, and
    //    comes back once X answers ARP again
    nh_clear();
    let _ = hal::policy::parse_policy(b"HQPOL1\nroute 0.0.0.0/0 via wan gw 100.64.7.254 metric 10\nroute 0.0.0.0/0 via mgmt metric 100\n", &mut pol);
    nic.mgmt = Some(MgmtView { ip: [192, 168, 200, 146], mac: [0x02, 0x6d, 0, 0, 0, 0x46], gw: [192, 168, 200, 1], up: true });
    nic.nexthop = None;
    let (w2, m2) = (nic.wan_n, nic.mgmt_n);
    let n = frame4(6, [93, 184, 216, 34], 443, &[], &mut f);
    nic.t = 10_000;
    let miss1 = !go!(&f[..n], If::Lan);
    nic.t = 11_500;
    let miss2 = !go!(&f[..n], If::Lan) && c.nh_dead == 0;
    nic.t = 13_100; // unresolved for 3.1 s: declared dead (this packet still dropped)
    let declared = !go!(&f[..n], If::Lan) && c.nh_dead == 1;
    nic.t = 13_200; // the metric-100 route via mgmt carries it now
    let failed_over = go!(&f[..n], If::Lan) && nic.mgmt_n == m2 + 1 && nic.wan_n == w2;
    nic.nexthop = Some([0x02, 0x77, 0, 0, 0, 0xfe]);
    nic.t = 14_300; // re-probe (>= 1 s since the last): X answers -> back on the WAN via X
    let back = go!(&f[..n], If::Lan) && nic.wan_n == w2 + 1 && nic.last[0..6] == [0x02, 0x77, 0, 0, 0, 0xfe];
    let nh_ok = miss1 && miss2 && declared && failed_over && back;
    // 10. G19: a flow the signed tunnel carries, routed `via mgmt`, never leaves in cleartext out mgmt — the tunnel
    //     sends it, or (no tunnel here) it is dropped and counted
    #[cfg(feature = "securechannel")]
    let g19_ok = {
        let _ = hal::policy::parse_policy(b"HQPOL1\nroute 203.0.113.0/24 via mgmt\nroute 0.0.0.0/0 via wan\n", &mut pol);
        unsafe { TEST_CARRY = Some([203, 0, 113, 7]) };
        let (m3, w3, pv) = (nic.mgmt_n, nic.wan_n, c.pol_via_mgmt);
        let n = frame4(6, [203, 0, 113, 7], 443, &[], &mut f);
        let r = !go!(&f[..n], If::Lan) && nic.mgmt_n == m3 && nic.wan_n == w3 && c.g19_over_mgmt_route == 1 && c.pol_via_mgmt == pv;
        unsafe { TEST_CARRY = None };
        r
    };
    #[cfg(not(feature = "securechannel"))]
    let g19_ok = true;
    nic.mgmt = None;
    nh_clear();
    pol = Policy::new();
    let pass = snat && unresolved && txfail && block && drop && mg_down && via_mgmt && failover && shield && clean && quarantined && nh_ok && g19_ok;
    arch_aarch64::_print(format_args!(
        " [P-apcore] {} — G0 step 1: the AP's client IPv4 forwarding ladder (was the cm5-only fwd4! macro) on a recording fake NIC: SNAT to the WAN lease via the gateway={} unresolved next hop -> nothing sent={} WAN tx failure counted={} `lan in` block -> reject to the client, counted={} drop counted, silent={} mgmt gateway down -> default via WAN={} then SNATs to the mgmt address={} WAN down -> metric failover to mgmt={} Shield answers a blocked name locally (also to the AP address, while a client packet to the management address is refused locally, A-03)={} clean DNS forwarded={} quarantined device never forwarded, not an ACL drop (DNS to the AP still forwarded, UDP 53 to another host not; IPv6: free / quarantined / another device / lan_only / held and isolated, then DNS to the AP, UDP 53 elsewhere = {:?})={} | a dead `via wan gw X` (3 s without ARP) fails over by metric and returns when X answers={} a G19-carried flow routed via mgmt never leaves in cleartext on mgmt={}\n",
        if pass { "PASS" } else { "FAIL" }, snat, unresolved, txfail, block, drop, mg_down, via_mgmt, failover, shield, clean, v6_rows, quarantined, nh_ok, g19_ok
    ));
    pass
}

/// `[P-newdev-fwd]` — finding D-01 on the forwarding paths: the owner's `new_devices` setting, through the same
/// `forward4` / `client6` as [P-apcore]. The setting is put in the owner table as a replayed record would.
pub fn newdev_selftest() -> bool {
    use crate::devpolicy::{self as dp, Basis, Dest, Pol};
    use crate::ownerjournal::{self as oj, Kind};
    let cfg = FwdCfg { our_ip: [10, 99, 0, 1], me: [0x02, 0, 0, 0, 0, 0x01], inside_net: [10, 99, 0] };
    let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
    let mut nic = FakeNic { t: 1000, wan_up: true, wan, nexthop: Some([0x02, 0x77, 0, 0, 0, 0x02]), mgmt: None, wan_ok: true, wan_n: 0, mgmt_n: 0, last: [0; 1600], last_len: 0 };
    let mut pol = Policy::new();
    let mut nst = NatStats::default();
    let mut c = FwdCounters::default();
    let mut nbuf = [0u8; 2048];
    let mut f = [0u8; 400];
    crate::shield::load_text(b"", b"");
    dp::load_text(b"");
    oj::clear();
    crate::actions::reset();
    dp::reset_new();
    nh_clear();
    let mut v6 = arch_aarch64::ip6lan::V6Lan::new();
    let pd = [0x20, 0x01, 0x0d, 0xb8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    v6.configure(&pd, 56, u32::MAX, &cfg.me, None);
    let mut v6buf = [0u8; 1600];
    let mut at = 5000u64;
    let q = b"\x12\x35\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04good\x07example\x00\x00\x01\x00\x01";
    // What the device with MAC 02:00:00:00:00:<last> gets: [TCP 443 to the internet, UDP 53 to the AP, UDP 53 to another
    // host, TCP 53 to the AP] over IPv4 (true = left on the WAN), then a TCP 443 SYN to the internet over IPv6.
    macro_rules! probe {
        ($last:expr) => {{
        let last: u8 = $last;
        let mut r4 = [false; 4];
        for (i, (proto, dst, dport, pay)) in [(6u8, [93, 184, 216, 34], 443u16, &[][..]), (17, cfg.our_ip, 53, &q[..]), (17, [203, 0, 113, 53], 53, &q[..]), (6, cfg.our_ip, 53, &[][..])].iter().enumerate() {
            let n = frame4(*proto, *dst, *dport, pay, &mut f);
            f[11] = last;
            let w = nic.wan_n;
            let sent = forward4(&f[..n], If::Lan, nat::IF_WIFI, &cfg, &mut pol, &mut nst, &mut c, &mut nbuf, &mut nic, &mut |_: &[u8]| true);
            r4[i] = sent && nic.wan_n == w + 1;
        }
        let mut f6 = [0u8; 74];
        f6[0..6].copy_from_slice(&cfg.me);
        f6[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, last]);
        f6[12] = 0x86;
        f6[13] = 0xdd;
        f6[14] = 0x60;
        f6[18..20].copy_from_slice(&20u16.to_be_bytes());
        f6[20] = 6;
        f6[21] = 64;
        let mut src = pd;
        src[15] = last;
        f6[22..38].copy_from_slice(&src);
        f6[38..54].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0xee, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        f6[54..56].copy_from_slice(&40000u16.to_be_bytes());
        f6[56..58].copy_from_slice(&443u16.to_be_bytes());
        f6[66] = 0x50;
        f6[67] = 0x02; // SYN
        at += 10;
        let w = nic.wan_n;
        let r = client6(&f6, &mut v6, at, true, &cfg.me, &mut pol, &mut c, &mut v6buf, &mut nic, &|_: &[u8; 6]| 0u32, &mut |_| true);
        (r4, matches!(r, Client6::Forwarded(true)) && nic.wan_n == w + 1)
    }};
    }
    let m = |b: u8| [0x02u8, 0, 0, 0, 0, b];
    // quarantine on these probes: DNS (UDP 53) to the AP and nothing else (TCP 53 to the AP is not infrastructure)
    const DNS_ONLY: ([bool; 4], bool) = ([false, true, false, false], false);
    // the local classes the forwarding probes do not reach: [other LAN hosts, Mission Control, DHCP / ARP / DNS to the AP]
    let local = |b: u8| [dp::check(&m(b), Dest::Lan), dp::check(&m(b), Dest::DeviceMgmt), dp::check(&m(b), Dest::Infra)];
    // 0. the setting absent: an unlisted device is as before
    let base = probe!(0x0a);
    let absent = base.0[0] && base.0[1] && base.1 && dp::policy_basis(&m(0x0a)) == (Pol::Full, Basis::Default) && local(0x0a) == [true, true, true];
    let open = base; // what a free device gets on this harness is the reference for "not touched"
    // 1. quarantine: a new MAC gets DNS to the AP and nothing else, IPv4 and IPv6
    oj::test_rule(Kind::NewDevices, oj::NEW_DEVICES_TARGET, Some(Pol::Quarantine as u8));
    let dr0 = c.dev_refused;
    let quarantine = probe!(0x0a) == DNS_ONLY && c.dev_refused > dr0 && dp::policy_basis(&m(0x0a)) == (Pol::Quarantine, Basis::NewDevice) && local(0x0a) == [false, false, true];
    // 2. approved (an owner rule), signed and pinned devices are not touched
    oj::test_rule(Kind::DevicePolicy, &m(0x0b), Some(Pol::Full as u8));
    dp::load_text(b"02:00:00:00:00:0c full\n02:00:00:00:00:0d internet_only pin\n");
    let approved = probe!(0x0b) == open && dp::policy_basis(&m(0x0b)) == (Pol::Full, Basis::OwnerRule) && local(0x0b) == [true, true, true];
    let signed = probe!(0x0c) == open && dp::policy_basis(&m(0x0c)) == (Pol::Full, Basis::Signed);
    let pinned = probe!(0x0d) == open && dp::policy_basis(&m(0x0d)) == (Pol::InternetOnly, Basis::Signed) && local(0x0d) == [false, false, true];
    // 3. a device quarantined by a rule changes its MAC: the new MAC is a new device and stays restricted; so does a
    //    device that leaves a session isolation behind the same way
    oj::test_rule(Kind::DevicePolicy, &m(0x0e), Some(Pol::Quarantine as u8));
    let _ = crate::actions::add(crate::actions::Kind::Isolate, crate::actions::Target::Mac(m(0x0f)), 600);
    let mac_change = probe!(0x0e) == DNS_ONLY && probe!(0x1e) == DNS_ONLY && probe!(0x0f) == DNS_ONLY && probe!(0x1f) == DNS_ONLY
        && dp::policy_basis(&m(0x0e)) == (Pol::Quarantine, Basis::OwnerRule) && dp::policy_basis(&m(0x1e)) == (Pol::Quarantine, Basis::NewDevice);
    // 4. internet_only: a new MAC reaches the internet (IPv4 and IPv6), not the LAN, not Mission Control; its Shield
    //    profile stays the standard one; an owner rule still decides for its device; an isolation still comes first
    oj::test_rule(Kind::NewDevices, oj::NEW_DEVICES_TARGET, Some(Pol::InternetOnly as u8));
    let internet_only = probe!(0x0a) == open && local(0x0a) == [false, false, true] && dp::policy_basis(&m(0x0a)) == (Pol::InternetOnly, Basis::NewDevice)
        && dp::shield_profile(&m(0x0a)) == dp::ShieldProfile::Standard;
    oj::test_rule(Kind::DevicePolicy, &m(0x2a), Some(Pol::LanOnly as u8));
    let precedence = probe!(0x0f) == DNS_ONLY && probe!(0x0e) == DNS_ONLY && local(0x2a) == [true, true, true] && !dp::check(&m(0x2a), Dest::Internet)
        && probe!(0x0b) == open && probe!(0x0d) == open;
    // 5. the setting removed: every device as before; then the tables are emptied (they are static)
    oj::test_rule(Kind::NewDevices, oj::NEW_DEVICES_TARGET, None);
    let removed = probe!(0x0a) == open && probe!(0x1e) == open && dp::policy_basis(&m(0x1e)) == (Pol::Full, Basis::Default);
    oj::clear();
    dp::load_text(b"");
    crate::actions::reset();
    dp::reset_new();
    crate::shield::reset_stats();
    nh_clear();
    let reset = oj::new_devices().is_none() && dp::policy_of(&m(0x0a)) == Pol::Full;
    let pass = absent && quarantine && approved && signed && pinned && mac_change && internet_only && precedence && removed && reset;
    arch_aarch64::_print(format_args!(
        " [P-newdev-fwd] {} — finding D-01, the owner setting `new_devices` on the forwarding paths (IPv4 `forward4` and IPv6 `client6`; a new device = no signed DEVICES.TXT line and no owner rule): setting absent, an unlisted device is full as before={} (probes: TCP 443 out, DNS to the AP, UDP 53 elsewhere, TCP 53 to the AP, IPv6 TCP 443 out = {:?}) | quarantine: a new MAC gets DNS to the AP only on IPv4 and is not forwarded on IPv6, no LAN, no Mission Control={} | approved by an owner rule={} signed line={} pinned line={} unaffected | a device quarantined by a rule, or isolated, that changes its MAC stays restricted={} | internet_only: internet on IPv4 and IPv6, no LAN, no Mission Control, standard Shield profile={} | isolation and rules come before the setting={} | setting removed: as before={} tables reset={}\n",
        if pass { "PASS" } else { "FAIL" }, absent, open, quarantine, approved, signed, pinned, mac_change, internet_only, precedence, removed, reset
    ));
    pass
}

/// `[P-apcore-wan]` — step 2: the WAN inbound leg on the same fake NIC.
pub fn wan_selftest() -> bool {
    let cfg = FwdCfg { our_ip: [10, 99, 0, 1], me: [0x02, 0, 0, 0, 0, 0x01], inside_net: [10, 99, 0] };
    let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
    let mut nic = FakeNic { t: 5000, wan_up: true, wan, nexthop: None, mgmt: None, wan_ok: true, wan_n: 0, mgmt_n: 0, last: [0; 1600], last_len: 0 };
    let mut pol = Policy::new();
    let mut nst = NatStats::default();
    let mut c = FwdCounters::default();
    let mut rej = RejWin::default();
    let v6 = V6Us::default();
    let mut nbuf = [0u8; 2048];
    let mut f = [0u8; 400];
    let (bssid, eth1) = ([0x02, 0, 0, 0, 0, 0x01], [0x02, 0, 0, 0, 0, 0xe1]);
    crate::shield::load_text(b"", b"");
    crate::devpolicy::load_text(b"");
    // open a flow: client 10.99.0.10:40000 -> 93.184.216.34:443 (SYN), learn the mapped port
    let n = frame4(6, [93, 184, 216, 34], 443, &[], &mut f);
    let opened = forward4(&f[..n], If::Lan, nat::IF_WIFI, &cfg, &mut pol, &mut nst, &mut c, &mut nbuf, &mut nic, &mut |_| true);
    let mport = u16::from_be_bytes([nic.last[34], nic.last[35]]);
    // the server's SYN-ACK to the lease
    let reply = |src: [u8; 4], sport: u16, dmac: [u8; 6], dport: u16, out: &mut [u8; 400]| -> usize {
        let k = frame4(6, wan.ip, dport, &[], out);
        out[0..6].copy_from_slice(&dmac);
        out[6..12].copy_from_slice(&wan.gw_mac);
        out[26..30].copy_from_slice(&src);
        out[34..36].copy_from_slice(&sport.to_be_bytes());
        out[47] = 0x12; // SYN-ACK
        out[24] = 0;
        out[25] = 0;
        let mut s = 0u32;
        for i in (14..34).step_by(2) {
            s += u16::from_be_bytes([out[i], out[i + 1]]) as u32;
        }
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        out[24..26].copy_from_slice(&(!(s as u16)).to_be_bytes());
        k
    };
    let k = reply([93, 184, 216, 34], 443, wan.mac, mport, &mut f);
    let r = wan4(&f[..k], [&bssid, &eth1], &v6, &mut pol, &mut rej, &mut nst, &mut c, &mut nbuf, &mut nic);
    let unnat = opened && matches!(r, Wan4::Deliver { eth1: false, .. }) && nbuf[0..6] == [0x02, 0, 0, 0, 0, 0x0a] && nbuf[30..34] == [10, 99, 0, 10]
        && nbuf[36..38] == 40000u16.to_be_bytes() && nst.in_fwd == 1;
    // unsolicited SYN to the lease with a signed `wan in` block: New + a reject to the sender, counted
    let _ = hal::policy::parse_policy(b"HQPOL1\nacl WAN-IN default block\ninterface wan acl in WAN-IN\nacl LAN-OUT seq 10 block tcp 198.51.100.0/24 any\nacl LAN-OUT default allow\ninterface lan acl out LAN-OUT\n", &mut pol);
    let w0 = nic.wan_n;
    let k = reply([203, 0, 113, 5], 5555, wan.mac, 22, &mut f);
    let newb = wan4(&f[..k], [&bssid, &eth1], &v6, &mut pol, &mut rej, &mut nst, &mut c, &mut nbuf, &mut nic) == Wan4::New
        && c.pol_block[If::Wan as usize] == 1 && nic.wan_n == w0 + 1 && nic.last[30..34] == [203, 0, 113, 5];
    // H3: the same frame NOT addressed to us (another host on a shared segment): never a forged reject
    let k = reply([203, 0, 113, 5], 5555, [0x02, 0x99, 0, 0, 0, 0x99], 22, &mut f);
    let h3 = wan4(&f[..k], [&bssid, &eth1], &v6, &mut pol, &mut rej, &mut nst, &mut c, &mut nbuf, &mut nic) == Wan4::New && nic.wan_n == w0 + 1;
    // reject rate limit: 25 more in the same second -> 19 more rejects (20 total), the rest are drops
    let k = reply([203, 0, 113, 6], 5556, wan.mac, 23, &mut f);
    // (straight into `wan_in_new`: 25 identical SYNs would rightly trip the IDS connection-rate rule first)
    for _ in 0..25 {
        wan_in_new(&f[..k], &v6, &mut pol, &mut rej, &mut c, &mut nic);
    }
    let limited = c.pol_block[If::Wan as usize] == 20 && nic.wan_n == w0 + 20 && c.pol_drop[If::Wan as usize] == 6;
    // a new second: rejects resume
    nic.t += 2000;
    wan_in_new(&f[..k], &v6, &mut pol, &mut rej, &mut c, &mut nic);
    let window = c.pol_block[If::Wan as usize] == 21;
    // `lan out` block after un-NAT acts as a drop (no reject re-NATed toward the internet)
    let n = frame4(6, [198, 51, 100, 7], 443, &[], &mut f);
    let _ = forward4(&f[..n], If::Lan, nat::IF_WIFI, &cfg, &mut pol, &mut nst, &mut c, &mut nbuf, &mut nic, &mut |_| true);
    let mport2 = u16::from_be_bytes([nic.last[34], nic.last[35]]);
    let k = reply([198, 51, 100, 7], 443, wan.mac, mport2, &mut f);
    let d0 = c.pol_drop[If::Lan as usize];
    let outblk = wan4(&f[..k], [&bssid, &eth1], &v6, &mut pol, &mut rej, &mut nst, &mut c, &mut nbuf, &mut nic) == Wan4::OutDenied
        && c.block_as_drop == 1 && c.pol_drop[If::Lan as usize] == d0 + 1;
    crate::shield::reset_stats();
    let pass = unnat && newb && h3 && limited && window && outblk;
    arch_aarch64::_print(format_args!(
        " [P-apcore-wan] {} — G0 step 2: the AP's inbound WAN leg (session hold, IDS, un-NAT, stateful `wan in`, `lan out`, scan credit, Shield CNAME, size) on the fake NIC: a reply to a client flow un-NATs to the client MAC / address / port={} new inbound + `wan in` block -> one reject to the sender, counted={} not addressed to us (shared segment, H3) -> no forged reject={} 20 rejects/s cap, the rest drops={} next second resumes={} `lan out` block after un-NAT acts as a drop={}\n",
        if pass { "PASS" } else { "FAIL" }, unnat, newb, h3, limited, window, outblk
    ));
    pass
}

// ---------------------------------------------------------------------------------------------------------------
// G0 step 5c: the AP loop's small timing state machines (were inline locals in the loop). The hardware diagnostics
// they trigger (firmware counters, bus clock, sta_info) stay in the loop; these decide only WHEN.

/// The SDPCM wedge detector: deliveries are waiting for TX credit and no Wi-Fi frame has been read for 10 s.
#[derive(Clone, Copy, Debug, Default)]
pub struct WedgeWatch {
    frames: u64,
    /// None until the first step: the 10 s window starts then, never at the counter's zero (review 2026-11-14).
    since: Option<u64>,
    reported: bool,
}

impl WedgeWatch {
    /// One loop iteration. True once per episode (the loop logs it; wifiheal does the escalation). A frame read
    /// re-arms it.
    pub fn step(&mut self, now: u64, freq: u64, queued: usize, wifi_frames: u64) -> bool {
        let Some(since) = self.since else {
            (self.frames, self.since) = (wifi_frames, Some(now));
            return false;
        };
        if queued > 0 && wifi_frames == self.frames && now.wrapping_sub(since) > 10 * freq {
            if !self.reported {
                self.reported = true;
                return true;
            }
        } else if wifi_frames != self.frames {
            self.frames = wifi_frames;
            self.since = Some(now);
            self.reported = false;
        }
        false
    }
}

/// What one `CreditEpisode::step` asks the loop to do or log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreditEv {
    None,
    /// Credit has been exhausted for > 2 s with deliveries queued: take the one diagnostic snapshot of this episode.
    Snapshot,
    /// Credit came back after a wifiheal kick (stage 2 = the control frame), `ms` after the episode began.
    Unstuck { ms: u64, stage: u8 },
    /// Credit came back after the snapshot was taken.
    Recovered { ms: u64 },
}

/// The TX-credit stall episode (credit <= 2 with deliveries queued) and its counters:
/// `unstick` = [episodes kicked, recovered by itself (> 250 ms), after stage 1 (DEV_INT, unused), after the kick, reached 2 s].
#[derive(Clone, Copy, Debug, Default)]
pub struct CreditEpisode {
    /// Some(start tick) while an episode is open (review 2026-11-14: 0 was ambiguous as "none").
    since: Option<u64>,
    diag_done: bool,
    stage: u8,
    pub unstick: [u32; 5],
}

impl CreditEpisode {
    /// One loop iteration. `credit_low` = tx_max - tx_seq <= 2; `queued` = deliveries waiting; `kicked` = wifiheal
    /// issued its Kick this iteration.
    pub fn step(&mut self, t: u64, freq: u64, credit_low: bool, queued: bool, kicked: bool) -> CreditEv {
        if credit_low && queued {
            let Some(since) = self.since else {
                self.since = Some(t);
                self.stage = 0;
                return CreditEv::None;
            };
            if kicked {
                if self.stage == 0 {
                    self.unstick[0] += 1;
                    self.stage = 2;
                }
            } else if !self.diag_done && t.wrapping_sub(since) > 2 * freq {
                self.unstick[4] += 1;
                self.diag_done = true;
                return CreditEv::Snapshot;
            }
            return CreditEv::None;
        }
        let mut ev = CreditEv::None;
        if let Some(since) = self.since {
            let ms = t.wrapping_sub(since) * 1000 / freq.max(1);
            if self.diag_done {
                ev = CreditEv::Recovered { ms };
            } else if self.stage > 0 {
                self.unstick[self.stage as usize + 1] += 1;
                ev = CreditEv::Unstuck { ms, stage: self.stage };
            } else if t.wrapping_sub(since) > freq / 4 {
                self.unstick[1] += 1;
            }
        }
        self.stage = 0;
        self.since = None;
        self.diag_done = false;
        ev
    }
}

/// Parity G16 probe scheduling: one ICMP echo per beat, alternating the gateway and an internet anchor
/// (`WanHealth::target`). A probe still unanswered at the next beat is a failure.
#[derive(Clone, Copy, Debug, Default)]
pub struct WanProbe {
    slot: u32,
    /// The outstanding probe: (seq, target address, internet anchor?).
    out: Option<(u16, [u8; 4], bool)>,
    sent_at: u64,
}

/// What a WAN frame was to the prober.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeRx {
    /// Not an echo reply to our probe id: the loop handles the frame.
    NotOurs,
    /// Our probe id but not the outstanding probe (stale, duplicate, or not from the address probed): consumed, ignored.
    Stale,
    /// The outstanding probe's answer: (state change, internet anchor?, rtt ms).
    Answered(Option<crate::wanhealth::State>, bool, u16),
}

impl WanProbe {
    /// The beat: report the previous probe as failed if it was not answered, then send the next one when the WAN has
    /// a lease and a resolved gateway. Returns `(state change, internet)` of the failure report, if any.
    pub fn beat(&mut self, wh: &mut crate::wanhealth::WanHealth, usable: bool, wan: &WanView, gw_ip: [u8; 4], now: u64,
        tx: &mut dyn FnMut(&[u8]) -> bool) -> Option<(crate::wanhealth::State, bool)> {
        let mut change = None;
        if let Some((_, _, internet)) = self.out.take() {
            change = wh.report(internet, false, 0).map(|s| (s, internet));
        }
        if usable && wan.gw_mac != [0u8; 6] {
            let (dst, internet) = crate::wanhealth::WanHealth::target(self.slot, gw_ip);
            let mut pf = [0u8; 64];
            let k = crate::wanhealth::echo_request(&mut pf, &wan.mac, &wan.gw_mac, wan.ip, dst, self.slot as u16);
            // A failed send keeps the slot: the same target is tried next beat (review 2026-11-14 — advancing let
            // alternate TX failures starve the gateway probe).
            if tx(&pf[..k]) {
                self.out = Some((self.slot as u16, dst, internet));
                self.sent_at = now;
                self.slot = self.slot.wrapping_add(1);
            }
        }
        change
    }

    /// A WAN frame. Parsed once: not ours, a stale / foreign answer (consumed), or the outstanding probe's reply —
    /// matched by seq AND by source = the address probed (review 2026-11-14: a reply from anyone else, e.g. a spoofed
    /// echo reply with the predictable seq, must not mark a dead anchor alive).
    pub fn on_frame(&mut self, f: &[u8], wan_ip: [u8; 4], wh: &mut crate::wanhealth::WanHealth, now: u64, freq: u64) -> ProbeRx {
        let Some(seq) = crate::wanhealth::probe_reply(f, wan_ip) else { return ProbeRx::NotOurs };
        let Some((_, _, internet)) = self.out.filter(|w| w.0 == seq && f.get(26..30) == Some(&w.1[..])) else { return ProbeRx::Stale };
        let rtt = (now.wrapping_sub(self.sent_at) / (freq / 1000).max(1)).min(u16::MAX as u64) as u16;
        self.out = None;
        ProbeRx::Answered(wh.report(internet, true, rtt), internet, rtt)
    }
}

/// `[P-apcore-timers]` (G0 step 5c).
pub fn timers_selftest() -> bool {
    let f = 1000u64;
    // the wedge detector: once per episode, re-armed by a frame read, never with nothing queued
    let mut w = WedgeWatch::default();
    let w1 = !w.step(100, f, 3, 5) && !w.step(5_000, f, 3, 5) && w.step(10_200, f, 3, 5) && !w.step(11_000, f, 3, 5);
    let w2 = !w.step(12_000, f, 3, 6) && !w.step(21_900, f, 3, 6) && w.step(22_100, f, 3, 6);
    let w3 = { let mut e = WedgeWatch::default(); !e.step(100, f, 0, 5) && !e.step(60_000, f, 0, 5) };
    // the window starts at the first step, not at tick 0: queued + no frame yet at t = 50 s is not a wedge until 60 s
    let w4 = { let mut e = WedgeWatch::default(); !e.step(50_000, f, 3, 0) && !e.step(59_000, f, 3, 0) && e.step(60_100, f, 3, 0) };
    let wedge = w1 && w2 && w3 && w4;
    // the credit episode
    let mut c = CreditEpisode::default();
    let c1 = c.step(1_000, f, true, true, false) == CreditEv::None && c.step(3_100, f, true, true, false) == CreditEv::Snapshot
        && c.step(3_200, f, true, true, false) == CreditEv::None && c.step(3_500, f, false, true, false) == CreditEv::Recovered { ms: 2_500 }
        && c.unstick[4] == 1;
    let c2 = c.step(5_000, f, true, true, false) == CreditEv::None && c.step(5_100, f, true, true, true) == CreditEv::None
        && c.unstick[0] == 1 && c.step(5_300, f, true, false, false) == CreditEv::Unstuck { ms: 300, stage: 2 } && c.unstick[3] == 1;
    let c3 = c.step(6_000, f, true, true, false) == CreditEv::None && c.step(6_400, f, false, true, false) == CreditEv::None && c.unstick[1] == 1
        && c.step(7_000, f, true, true, false) == CreditEv::None && c.step(7_100, f, false, true, false) == CreditEv::None && c.unstick[1] == 1;
    // an episode starting at tick 0 is still an episode (0 is not "none")
    let c4 = { let mut e = CreditEpisode::default(); e.step(0, f, true, true, false) == CreditEv::None
        && e.step(2_100, f, true, true, false) == CreditEv::Snapshot };
    let credit = c1 && c2 && c3 && c4;
    // WAN-health probes: gateway then anchor, reply matched by seq and timed, an unanswered probe fails at the next beat
    let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
    let gw = [100, 64, 7, 1];
    let mut wh = crate::wanhealth::WanHealth::new();
    let mut p = WanProbe::default();
    let mut sent = 0u32;
    let mut last = [0u8; 64];
    macro_rules! beat {
        ($usable:expr, $w:expr, $t:expr) => {{
            let mut tx = |fr: &[u8]| { sent += 1; last[..fr.len()].copy_from_slice(fr); true };
            p.beat(&mut wh, $usable, $w, gw, $t, &mut tx)
        }};
    }
    let p1 = beat!(true, &wan, 10_000).is_none();
    let to_gw = last[30..34] == gw && last[0..6] == wan.gw_mac && last[26..30] == wan.ip;
    let mut reply = last;
    reply[34] = 0;
    reply[26..30].copy_from_slice(&gw);
    reply[30..34].copy_from_slice(&wan.ip);
    let mut stale = reply;
    stale[41] ^= 1; // another seq
    let mut spoof = reply;
    spoof[26..30].copy_from_slice(&[203, 0, 113, 7]); // right seq, wrong source
    let p2 = p.on_frame(&stale, wan.ip, &mut wh, 10_040, f) == ProbeRx::Stale && p.on_frame(&spoof, wan.ip, &mut wh, 10_040, f) == ProbeRx::Stale
        && p.on_frame(&[0u8; 60], wan.ip, &mut wh, 10_040, f) == ProbeRx::NotOurs;
    let p3 = matches!(p.on_frame(&reply, wan.ip, &mut wh, 10_040, f), ProbeRx::Answered(_, false, 40)) && wh.probes == 1;
    let p4 = p.on_frame(&reply, wan.ip, &mut wh, 10_050, f) == ProbeRx::Stale && wh.probes == 1; // answered once only
    let _ = beat!(true, &wan, 15_000);
    let to_anchor = last[30..34] == crate::wanhealth::ANCHORS[0];
    let _ = beat!(false, &wan, 20_000); // unanswered -> a failure; not usable -> nothing sent
    let p5 = wh.probes == 2 && sent == 2;
    let nogw = WanView { gw_mac: [0; 6], ..wan };
    let _ = beat!(true, &nogw, 25_000);
    let p6 = sent == 2 && wh.probes == 2; // no gateway MAC: nothing sent, nothing outstanding to fail
    // a failed send keeps the slot: the next beat retries the same target (slot 2 = the gateway)
    let mut fail = |_: &[u8]| false;
    let _ = p.beat(&mut wh, true, &wan, gw, 30_000, &mut fail); // slot 2 (gateway) fails
    let _ = beat!(true, &wan, 35_000);
    let retried = last[30..34] == gw && sent == 3;
    let probe = p1 && to_gw && p2 && p3 && p4 && to_anchor && p5 && p6 && retried;
    let pass = wedge && credit && probe;
    arch_aarch64::_print(format_args!(
        " [P-apcore-timers] {} — G0 step 5c: the Wi-Fi wedge detector fires once per 10 s episode, re-armed by a frame read, never with nothing queued, window from the first step not tick 0={} the TX-credit episode (snapshot at 2 s, recovered, kick -> unstuck, self-recovery counted, a < 250 ms blip not, an episode at tick 0)={} WAN-health probes (gateway first, reply matched by seq + source + timed 40 ms, stale/duplicate/spoofed source ignored, a failed send retries the same target, anchor next, unanswered = failure at the next beat, nothing sent without a lease or gateway MAC)={}\n",
        if pass { "PASS" } else { "FAIL" }, wedge, credit, probe
    ));
    pass
}

// ---- [P-apsepdiag] (PS-13, bench feature apsepdiag) ---------------------------------------------------------

/// PS-13: the Gate-R attribution of the AP bench flavour, end to end on the code the board runs. The `[SEPDIAG-*]`
/// boot self-tests (`sepdiag_boot_selftests` in main.rs, the call the AP makes before its loop) print PASS; then three WAN
/// frames go through `apcore::wan4` (the AP's inbound WAN leg: IDS before un-NAT) on the fake NIC, the SOAR ring is
/// drained the way the AP loop drains it (`sepdiag::print_event` per event, the real console bytes) and each line
/// is checked in gate-r-run.py's `rule=N verdict=V src=0x…` shape: a DROP rule (rule 1, UDP to :4444 from the
/// internet), an observe rule (rule 302, a source on the IOC list: PASS, never a wire drop) and the truncated-frame
/// fail-closed (an IPv4 header claiming more than the frame carries: dropped, attributed to rule 120).
#[cfg(all(feature = "apsepdiag", not(feature = "cm5")))] // QEMU only: the board runs boot_selftests + the loop drain
pub fn sepdiag_selftest() -> bool {
    use crate::events::{self, Event};
    use core::fmt::Write;
    struct Buf {
        b: [u8; 160],
        n: usize,
    }
    impl core::fmt::Write for Buf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let s = s.as_bytes();
            let end = self.n + s.len();
            if end > self.b.len() {
                return Err(core::fmt::Error);
            }
            self.b[self.n..end].copy_from_slice(s);
            self.n = end;
            Ok(())
        }
    }
    let selftests = crate::sepdiag_boot_selftests();
    let mut evs = [Event::EMPTY; 32];
    while events::drain(&mut evs) > 0 {} // only this test's events below
    let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
    let mut nic = FakeNic { t: 5000, wan_up: true, wan, nexthop: None, mgmt: None, wan_ok: true, wan_n: 0, mgmt_n: 0, last: [0; 1600], last_len: 0 };
    let mut pol = Policy::new();
    let mut nst = NatStats::default();
    let mut c = FwdCounters::default();
    let mut rej = RejWin::default();
    let v6 = V6Us::default();
    let mut nbuf = [0u8; 2048];
    let (bssid, eth1) = ([0x02, 0, 0, 0, 0, 0x01], [0x02, 0, 0, 0, 0, 0xe1]);
    // an inbound frame from `src` to the WAN lease, as uplink::wan_poll hands it over (VLAN tag already stripped)
    let inbound = |proto: u8, src: [u8; 4], dport: u16, out: &mut [u8; 400]| -> usize {
        let k = frame4(proto, wan.ip, dport, &[], out);
        out[0..6].copy_from_slice(&wan.mac);
        out[6..12].copy_from_slice(&wan.gw_mac);
        out[26..30].copy_from_slice(&src);
        out[24] = 0;
        out[25] = 0;
        let mut s = 0u32;
        for i in (14..34).step_by(2) {
            s += u16::from_be_bytes([out[i], out[i + 1]]) as u32;
        }
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        out[24..26].copy_from_slice(&(!(s as u16)).to_be_bytes());
        k
    };
    let mut f = [0u8; 400];
    // DROP rule: UDP to :4444 from 203.0.113.41 (TEST-NET-3)
    let k = inbound(17, [203, 0, 113, 41], 4444, &mut f);
    let drop_wire = wan4(&f[..k], [&bssid, &eth1], &v6, &mut pol, &mut rej, &mut nst, &mut c, &mut nbuf, &mut nic) == Wan4::IdsDrop;
    // observe rule: a TCP SYN to :443 from 192.0.2.141 (on the built-in IOC list): rule 302 fires, the frame passes
    let k = inbound(6, [192, 0, 2, 141], 443, &mut f);
    let obs_wire = wan4(&f[..k], [&bssid, &eth1], &v6, &mut pol, &mut rej, &mut nst, &mut c, &mut nbuf, &mut nic) != Wan4::IdsDrop;
    // truncated: a 60-byte wire frame whose IPv4 total length claims 200 bytes -> net::parse refuses it
    let k = inbound(17, [203, 0, 113, 42], 53, &mut f).max(60);
    f[16..18].copy_from_slice(&200u16.to_be_bytes());
    let trunc_wire = wan4(&f[..k], [&bssid, &eth1], &v6, &mut pol, &mut rej, &mut nst, &mut c, &mut nbuf, &mut nic) == Wan4::IdsDrop;
    // drain as the AP loop does; each event printed by the shared line, then checked in the parser's shape
    const WANT: [&str; 3] = ["rule=1 verdict=DROP src=0xcb007129 ", "rule=302 verdict=PASS src=0xc000028d ", "rule=120 verdict=DROP src="];
    let mut seen = [false; 3];
    let mut lines = 0u32;
    loop {
        let n = events::drain(&mut evs);
        for e in &evs[..n] {
            crate::sepdiag::print_event(e);
            lines += 1;
            let mut b = Buf { b: [0; 160], n: 0 };
            let ok = write!(b, "{} ", crate::sepdiag::Line(e)).is_ok();
            let s = core::str::from_utf8(&b.b[..b.n]).unwrap_or("");
            for (w, hit) in WANT.iter().zip(seen.iter_mut()) {
                if ok && s.starts_with(w) && s.contains(" sev=") && s.contains(" class=") {
                    *hit = true;
                }
            }
        }
        if n < evs.len() {
            break;
        }
    }
    let [l_drop, l_obs, l_trunc] = seen;
    let pass = selftests && drop_wire && obs_wire && trunc_wire && l_drop && l_obs && l_trunc;
    arch_aarch64::_print(format_args!(
        " [P-apsepdiag] {} — PS-13 AP Gate-R attribution (bench apsepdiag): [SEPDIAG-*] boot self-tests all PASS={} | WAN frames through apcore::wan4 on the fake NIC: :4444 from the internet dropped={} IOC source passed={} truncated IPv4 dropped={} | drained {} event(s), [SEPDIAG] lines: DROP rule 1={} observe rule 302 PASS={} truncated fail-closed rule 120 DROP={}\n",
        if pass { "PASS" } else { "FAIL" }, selftests, drop_wire, obs_wire, trunc_wire, lines, l_drop, l_obs, l_trunc
    ));
    pass
}

// ---------------------------------------------------------------------------------------------------------
// G0 step 3 (the last piece): the Wi-Fi queue. It was two rings of locals in the AP loop (`wq` 128 x 1536,
// the priority lane `pq` 32 x 600), the `wifi_send!` macro and the flush at the end of each iteration; now
// it is `WifiQ` over a `WifiRadio`, so `[P-apcore-wifiq]` runs the same code on a recording fake. Behaviour
// is unchanged: control frames (`tx_priority`) go first, the bulk ring keeps order, a head the radio refuses
// three times with credit available is dropped (metal 2026-11-04: one unsendable frame wedged every delivery).

/// The radio under the Wi-Fi queue (cyw43 on the board).
pub trait WifiRadio {
    /// The firmware's data window has room (SDPCM TX credit).
    fn credit_ok(&self) -> bool;
    /// Send one frame now; false = refused (no credit, a bus error).
    fn tx(&mut self, f: &[u8]) -> bool;
    /// ADR 0067 E1 vectored writes: how many frames one EL0 round trip takes (0 = not built).
    fn txv_room(&self) -> usize {
        0
    }
    fn txv_push(&mut self, _f: &[u8]) -> bool {
        false
    }
    /// Sends what was pushed; returns how many frames went out, in order.
    fn txv_commit(&mut self) -> usize {
        0
    }
}

/// Where a frame handed to `WifiQ::send_bulk` went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiSent {
    Sent,
    Queued,
    Dropped,
}

/// The AP's Wi-Fi transmit queue: a priority lane (`PN` frames of up to `PS` bytes) drained before the bulk
/// ring (`WN` frames of up to `WS` bytes). The board uses `WifiQ<128, 1536, 32, 600>` (a static, in BSS).
pub struct WifiQ<const WN: usize, const WS: usize, const PN: usize, const PS: usize> {
    wq: [[u8; WS]; WN],
    wq_len: [usize; WN],
    wq_head: usize,
    wq_n: usize,
    wq_head_fail: u32,
    pq: [[u8; PS]; PN],
    pq_len: [usize; PN],
    pq_head: usize,
    pq_n: usize,
    pq_fail: u32,
    /// bulk frames queued (not sent at once) / sent from the ring / dropped (full, oversize, radio off,
    /// refused head, or cleared at a BSS restart) / of those, refused-head drops
    pub queued: u32,
    pub flushed: u32,
    pub dropped: u32,
    pub head_drop: u32,
    /// priority lane: sent at once / queued / dropped (lane full or a refused head)
    pub prio_direct: u32,
    pub prio_queued: u32,
    pub prio_dropped: u32,
    /// credit-stall diagnostics: the last four bulk frames handed to the firmware (dst MAC low 3 bytes, len)
    sent_ring: [(u32, u16); 4],
    sent_i: usize,
}

impl<const WN: usize, const WS: usize, const PN: usize, const PS: usize> WifiQ<WN, WS, PN, PS> {
    pub const fn new() -> Self {
        Self {
            wq: [[0; WS]; WN],
            wq_len: [0; WN],
            wq_head: 0,
            wq_n: 0,
            wq_head_fail: 0,
            pq: [[0; PS]; PN],
            pq_len: [0; PN],
            pq_head: 0,
            pq_n: 0,
            pq_fail: 0,
            queued: 0,
            flushed: 0,
            dropped: 0,
            head_drop: 0,
            prio_direct: 0,
            prio_queued: 0,
            prio_dropped: 0,
            sent_ring: [(0, 0); 4],
            sent_i: 0,
        }
    }

    /// Frames waiting in both rings.
    #[inline]
    pub fn pending(&self) -> usize {
        self.wq_n + self.pq_n
    }

    /// Frames waiting in the bulk ring / the priority lane.
    #[inline]
    pub fn bulk_pending(&self) -> usize {
        self.wq_n
    }

    #[inline]
    pub fn prio_pending(&self) -> usize {
        self.pq_n
    }

    /// Free slots in the bulk ring (the WAN drain budget is bounded by it).
    #[inline]
    pub fn bulk_room(&self) -> usize {
        WN - self.wq_n
    }

    /// Send one frame to the Wi-Fi clients: direct when nothing is queued and credit allows, else queued in
    /// order (control frames in the priority lane); false only if it had to be dropped.
    #[inline]
    pub fn send<R: WifiRadio>(&mut self, f: &[u8], r: &mut R) -> bool {
        if f.len() <= PS && tx_priority(f) {
            if self.pq_n == 0 && r.credit_ok() && r.tx(f) {
                self.prio_direct += 1;
                true
            } else if self.pq_n < PN {
                let j = (self.pq_head + self.pq_n) % PN;
                self.pq[j][..f.len()].copy_from_slice(f);
                self.pq_len[j] = f.len();
                self.pq_n += 1;
                self.prio_queued += 1;
                true
            } else {
                self.prio_dropped += 1;
                false
            }
        } else if self.wq_n == 0 && self.pq_n == 0 && r.credit_ok() && r.tx(f) {
            true
        } else {
            self.push_bulk(f)
        }
    }

    /// The WAN-to-Wi-Fi NAT leg: no priority lane, order kept behind anything queued.
    #[inline]
    pub fn send_bulk<R: WifiRadio>(&mut self, f: &[u8], r: &mut R) -> WifiSent {
        if self.wq_n == 0 && self.pq_n == 0 && r.credit_ok() && r.tx(f) {
            WifiSent::Sent
        } else if self.push_bulk(f) {
            WifiSent::Queued
        } else {
            WifiSent::Dropped
        }
    }

    #[inline]
    fn push_bulk(&mut self, f: &[u8]) -> bool {
        if self.wq_n < WN && f.len() <= WS {
            let j = (self.wq_head + self.wq_n) % WN;
            self.wq[j][..f.len()].copy_from_slice(f);
            self.wq_len[j] = f.len();
            self.wq_n += 1;
            self.queued += 1;
            true
        } else {
            self.dropped += 1;
            false
        }
    }

    /// One flush: the priority lane first (control traffic never waits behind the bulk ring), then the bulk
    /// ring, vectored when `vec` and the radio takes more than one frame per round trip, else one by one.
    /// `round` counts radio writes against `budget` (shared with the caller's other sends this iteration).
    pub fn flush<R: WifiRadio>(&mut self, r: &mut R, vec: bool, round: &mut i32, budget: i32) {
        while self.pq_n > 0 && r.credit_ok() && *round < budget {
            *round += 1;
            let i = self.pq_head;
            if r.tx(&self.pq[i][..self.pq_len[i]]) {
                self.pq_head = (i + 1) % PN;
                self.pq_n -= 1;
                self.pq_fail = 0;
            } else {
                self.pq_fail += 1;
                if self.pq_fail >= 3 {
                    self.pq_head = (i + 1) % PN;
                    self.pq_n -= 1;
                    self.prio_dropped += 1;
                    self.pq_fail = 0;
                    continue;
                }
                break;
            }
        }
        // ADR 0067 E1: up to txv_room() frames per EL0 round trip; frames not sent stay queued (same order)
        while vec && self.wq_n > 1 && self.pq_n == 0 && *round < budget {
            let room = r.txv_room().min(self.wq_n).min((budget - *round) as usize);
            if room < 2 {
                break;
            }
            let mut queued = 0usize;
            for k in 0..room {
                let i = (self.wq_head + k) % WN;
                if !r.txv_push(&self.wq[i][..self.wq_len[i]]) {
                    break;
                }
                queued += 1;
            }
            let sent = r.txv_commit();
            *round += queued.max(1) as i32;
            for _ in 0..sent.min(self.wq_n) {
                self.pop_sent();
            }
            if sent < queued || queued == 0 {
                break; // the single-frame path below takes the next frame (and counts its failure)
            }
        }
        while self.wq_n > 0 && self.pq_n == 0 && r.credit_ok() && *round < budget {
            *round += 1;
            let i = self.wq_head;
            if r.tx(&self.wq[i][..self.wq_len[i]]) {
                self.pop_sent();
                self.wq_head_fail = 0;
            } else {
                // Credit was available, so this is not flow control: the radio refused THIS frame. Retry a few
                // times (a transient CMD53 error), then drop it: one lost frame, never a wedged queue.
                self.wq_head_fail += 1;
                if self.wq_head_fail >= 3 {
                    self.wq_head = (i + 1) % WN;
                    self.wq_n -= 1;
                    self.dropped += 1;
                    self.head_drop += 1;
                    self.wq_head_fail = 0;
                    continue;
                }
                break;
            }
        }
    }

    #[inline]
    fn pop_sent(&mut self) {
        let i = self.wq_head;
        let w = &self.wq[i];
        self.sent_ring[self.sent_i % 4] = (u32::from_be_bytes([0, w[3], w[4], w[5]]), self.wq_len[i] as u16);
        self.sent_i += 1;
        self.wq_head = (i + 1) % WN;
        self.wq_n -= 1;
        self.flushed += 1;
    }

    /// The stations re-join (BSS restart, heal, degrade): whatever was queued for them is stale; counted as
    /// dropped.
    pub fn drop_all(&mut self) {
        self.dropped += self.pending() as u32;
        self.discard();
    }

    /// Forget the queued frames without counting them (a live Wi-Fi reconfiguration: the old BSS's
    /// deliveries are void).
    pub fn discard(&mut self) {
        self.wq_n = 0;
        self.pq_n = 0;
    }

    /// Destination MAC of the next frame to go out (priority lane first), for the self-heal sample.
    pub fn head_mac(&self) -> Option<[u8; 6]> {
        let s = if self.pq_n > 0 {
            &self.pq[self.pq_head][..6]
        } else if self.wq_n > 0 {
            &self.wq[self.wq_head % WN][..6]
        } else {
            return None;
        };
        let mut m = [0u8; 6];
        m.copy_from_slice(s);
        Some(m)
    }

    /// The bulk ring's head slot's destination MAC, queued or not (the stall diagnostics ask the firmware
    /// about that station).
    pub fn bulk_head_slot_mac(&self) -> [u8; 6] {
        let mut m = [0u8; 6];
        m.copy_from_slice(&self.wq[self.wq_head % WN][..6]);
        m
    }

    /// The `k`-th queued bulk frame (0 = head), for the stall diagnostics.
    pub fn bulk_peek(&self, k: usize) -> Option<&[u8]> {
        (k < self.wq_n).then(|| {
            let j = (self.wq_head + k) % WN;
            &self.wq[j][..self.wq_len[j]]
        })
    }

    /// The last four bulk frames handed to the firmware, oldest first (dst MAC low 3 bytes, len).
    pub fn last_sent(&self, k: usize) -> (u32, u16) {
        self.sent_ring[(self.sent_i + k) % 4]
    }
}

/// `[P-apcore-wifiq]` (G0 step 3, the Wi-Fi queue).
pub fn wifiq_selftest() -> bool {
    struct Fake {
        credit: bool,
        refuse: u32,
        room: usize,
        log: [(u8, u16); 64],
        n: usize,
        pushed: usize,
        commit_max: usize,
    }
    impl Fake {
        fn rec(&mut self, f: &[u8]) {
            if self.n < self.log.len() {
                self.log[self.n] = (f[5], f.len() as u16);
                self.n += 1;
            }
        }
        fn tags(&self) -> [u8; 16] {
            let mut t = [0u8; 16];
            for (k, e) in self.log[..self.n.min(16)].iter().enumerate() {
                t[k] = e.0;
            }
            t
        }
    }
    impl WifiRadio for Fake {
        fn credit_ok(&self) -> bool {
            self.credit
        }
        fn tx(&mut self, f: &[u8]) -> bool {
            if self.refuse > 0 {
                self.refuse -= 1;
                return false;
            }
            self.rec(f);
            true
        }
        fn txv_room(&self) -> usize {
            self.room
        }
        fn txv_push(&mut self, _f: &[u8]) -> bool {
            if self.pushed < self.room {
                self.pushed += 1;
                true
            } else {
                false
            }
        }
        fn txv_commit(&mut self) -> usize {
            let s = self.pushed.min(self.commit_max);
            self.pushed = 0;
            s
        }
    }
    let new_fake = || Fake { credit: true, refuse: 0, room: 0, log: [(0, 0); 64], n: 0, pushed: 0, commit_max: 0 };
    // frames: a bulk IPv4 TCP segment and an ARP; the tag is the last byte of the destination MAC (`last_sent` reads it)
    let bulk = |tag: u8| {
        let mut f = [0u8; 200];
        f[5] = tag;
        f[12] = 0x08;
        f[14] = 0x45;
        f[16..18].copy_from_slice(&186u16.to_be_bytes());
        f[23] = 6;
        f[46] = 0x50;
        f[47] = 0x18;
        f[60] = tag;
        f
    };
    let arp = || {
        let mut f = [0u8; 42];
        f[12] = 0x08;
        f[13] = 0x06;
        f[5] = 0xA0;
        f
    };
    type Q = WifiQ<4, 256, 2, 64>;
    static mut SQ: Q = Q::new();
    let q = unsafe { &mut *core::ptr::addr_of_mut!(SQ) };
    *q = Q::new();
    let mut r = new_fake();
    // 1. credit and nothing queued: straight out, nothing queued
    let direct = q.send(&bulk(1), &mut r) && r.n == 1 && q.pending() == 0 && q.queued == 0;
    // 2. no credit: four bulk frames queue in order, the fifth is dropped (ring full), an ARP takes the lane
    r.credit = false;
    let mut ok = true;
    for t in 2..=5 {
        ok &= q.send(&bulk(t), &mut r);
    }
    let full = ok && !q.send(&bulk(6), &mut r) && q.dropped == 1 && q.bulk_pending() == 4 && q.bulk_room() == 0;
    let lane = q.send(&arp(), &mut r) && q.prio_pending() == 1 && q.prio_queued == 1 && q.head_mac() == Some([0, 0, 0, 0, 0, 0xA0]);
    // 3. a bulk frame never overtakes the queue: credit back, the ring still full, so it is dropped, not sent
    r.credit = true;
    let order = q.send_bulk(&bulk(7), &mut r) == WifiSent::Dropped && r.n == 1 && q.dropped == 2;
    // 4. flush: the ARP first, then the bulk ring in order, bounded by the budget
    let mut round = 0;
    q.flush(&mut r, false, &mut round, 3);
    let first = r.n == 4 && r.log[1].0 == 0xA0 && q.prio_pending() == 0 && q.bulk_pending() == 2 && round == 3;
    round = 0;
    q.flush(&mut r, false, &mut round, 8);
    let rest = r.n == 6 && q.pending() == 0 && q.flushed == 4;
    // on the air: 1 (direct), the ARP, then 2..5 in order (6 and 7 were dropped at the full ring)
    let tags = r.tags();
    let in_order = tags[..6] == [1, 0xA0, 2, 3, 4, 5]
        && q.last_sent(3).0 == 5 && q.last_sent(2).0 == 4;
    // 5. a head the radio refuses three times with credit available is dropped, the next frame goes out
    let _ = q.send(&bulk(8), &mut r); // sent at once
    r.credit = false;
    let _ = q.send(&bulk(9), &mut r);
    let _ = q.send(&bulk(10), &mut r);
    r.credit = true;
    r.refuse = 3;
    let mut tries = 0;
    while q.bulk_pending() == 2 && tries < 5 {
        let mut rd = 0;
        q.flush(&mut r, false, &mut rd, 1);
        tries += 1;
    }
    let refused = q.head_drop == 1 && q.bulk_pending() == 1 && tries == 3 && q.bulk_peek(0).map(|f| f[5]) == Some(10)
        && q.bulk_head_slot_mac()[5] == 10;
    let mut rd = 0;
    q.flush(&mut r, false, &mut rd, 4);
    let after = q.pending() == 0;
    // 6. vectored: four queued, the radio takes three per trip and sends two: two leave, two stay in order
    r.credit = false;
    for t in 11..=14 {
        let _ = q.send(&bulk(t), &mut r);
    }
    r.credit = true;
    r.room = 3;
    r.commit_max = 2;
    let before = q.flushed;
    let mut rv = 0;
    q.flush(&mut r, true, &mut rv, 1); // budget 1: the vectored path needs room for 2, so one single frame
    let vec_budget = q.flushed == before + 1 && q.bulk_pending() == 3;
    let mut rv = 0;
    let n0 = r.n;
    q.flush(&mut r, true, &mut rv, 4); // vectored: pushes 3, two sent (the fake logs no vectored frame), then one single
    let vec_ok = q.flushed == before + 4 && q.pending() == 0 && r.n == n0 + 1 && q.last_sent(3).0 == 14;
    // 7. a BSS restart: queued frames are stale and counted; a live reconfiguration discards uncounted
    r.credit = false;
    let _ = q.send(&bulk(15), &mut r);
    let _ = q.send(&arp(), &mut r);
    let d0 = q.dropped;
    q.drop_all();
    let cleared = q.pending() == 0 && q.dropped == d0 + 2 && q.head_mac().is_none();
    let _ = q.send(&bulk(16), &mut r);
    q.discard();
    let discarded = q.pending() == 0 && q.dropped == d0 + 2;
    // 8. oversize: a frame larger than a slot is dropped, never truncated
    let big = [0u8; 300];
    let oversize = matches!(q.send_bulk(&big, &mut r), WifiSent::Dropped) && q.pending() == 0;
    let pass = direct && full && lane && order && first && rest && in_order && refused && after && vec_budget && vec_ok
        && cleared && discarded && oversize;
    arch_aarch64::_print(format_args!(
        " [P-apcore-wifiq] {} — G0 step 3: the AP's Wi-Fi queue in apcore: credit + empty queue sends at once={} a full ring drops and counts={} an ARP takes the priority lane={} a bulk frame never overtakes the queue={} the flush sends the lane first, bounded by the budget={} then the bulk ring in order={} order on the air={} a head refused 3 times with credit is dropped, the next one stays={} queue empties={} vectored: budget respected={} partial commit keeps order={} a BSS restart drops and counts={} a live reconfiguration discards={} oversize dropped, never truncated={}\n",
        if pass { "PASS" } else { "FAIL" },
        direct, full, lane, order, first, rest, in_order, refused, after, vec_budget, vec_ok, cleared, discarded, oversize
    ));
    pass
}

/// `[P-lan-src]` — a frame whose sender is not an address a device can have (all zero, or a group address) gets no
/// lease, is not a device in the IPv6 neighbour table and is not forwarded, IPv4 and IPv6; a normal sender of the same
/// frame passes each of the three.
#[cfg(not(feature = "cm5"))]
pub fn src_addr_selftest() -> bool {
    use arch_aarch64::dhcpd::{chaddr_ok, src_ok, ApDhcp};
    let good = [0x02u8, 0x51, 0, 0, 0, 0x31];
    let bad = [[0u8; 6], [0x01, 0, 0x5e, 0, 0, 1], [0xff; 6], [0x03, 0x51, 0, 0, 0, 0x31]];
    let table = src_ok(&good) && bad.iter().all(|m| !src_ok(m)) && !src_ok(&good[..5]);
    // DHCP: the sender names itself in both places
    let mut dh = ApDhcp::new();
    let mut dhcp = |m: &[u8; 6]| {
        let mut f = [0u8; 300];
        f[6..12].copy_from_slice(m);
        let req = hal::dhcpwire::ClientReq { mt: 1, cmac: *m, ..hal::dhcpwire::REQ0 };
        chaddr_ok(&f, &req, &mut dh)
    };
    let lease = dhcp(&good) && bad.iter().all(|m| !dhcp(m)) && dh.chaddr_spoof == bad.len() as u32;
    // IPv6: the same packet from each sender
    let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
    let mut nic = FakeNic { t: 9000, wan_up: true, wan, nexthop: None, mgmt: None, wan_ok: true, wan_n: 0, mgmt_n: 0, last: [0; 1600], last_len: 0 };
    let (mut pol, mut c, mut nst) = (Policy::new(), FwdCounters::default(), NatStats::default());
    let cfg = FwdCfg { our_ip: [10, 99, 0, 1], me: [0x02, 0, 0, 0, 0, 0x01], inside_net: [10, 99, 0] };
    crate::shield::load_text(b"", b"");
    crate::devpolicy::load_text(b"");
    let pd = [0x20, 0x01, 0x0d, 0xb8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut v6 = arch_aarch64::ip6lan::V6Lan::new();
    v6.configure(&pd, 56, u32::MAX, &cfg.me, None);
    let (mut v6buf, mut nbuf) = ([0u8; 1600], [0u8; 2048]);
    let mut six = |m: &[u8; 6], host: u8| {
        let mut f = [0u8; 74];
        f[0..6].copy_from_slice(&cfg.me);
        f[6..12].copy_from_slice(m);
        f[12..15].copy_from_slice(&[0x86, 0xdd, 0x60]);
        f[18..22].copy_from_slice(&[0, 20, 6, 64]);
        let mut src = pd;
        src[15] = host;
        f[22..38].copy_from_slice(&src);
        f[38..54].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0xee, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        f[54..58].copy_from_slice(&[0x9c, 0x40, 0x01, 0xbb]);
        f[66..68].copy_from_slice(&[0x50, 0x02]);
        let r = client6(&f, &mut v6, 5000, true, &cfg.me, &mut pol, &mut c, &mut v6buf, &mut nic, &|_: &[u8; 6]| 0u32, &mut |_| true);
        (matches!(r, Client6::Forwarded(true)), v6.mac_of(&src).is_some())
    };
    let v6_ok = six(&good, 0x31) == (true, true) && bad.iter().enumerate().all(|(i, m)| six(m, 0x40 + i as u8) == (false, false));
    let v6_ok = v6_ok && v6.stats.drop_src == bad.len() as u32;
    // IPv4: even with a lease in the table under that sender
    let mut dh = ApDhcp::new();
    let mut four = |m: &[u8; 6], host: u8| {
        let ip = [10, 99, 0, host];
        let _ = dh.alloc_for(m, &ip);
        dh.commit(m);
        let mut f = [0u8; 60];
        f[0..6].copy_from_slice(&cfg.me);
        f[6..12].copy_from_slice(m);
        f[12..15].copy_from_slice(&[0x08, 0x00, 0x45]);
        f[16..18].copy_from_slice(&40u16.to_be_bytes());
        f[22..24].copy_from_slice(&[64, 6]);
        f[26..30].copy_from_slice(&ip);
        f[30..34].copy_from_slice(&[93, 184, 216, 34]);
        f[34..38].copy_from_slice(&[0x9c, 0x40, 0x01, 0xbb]);
        f[46..48].copy_from_slice(&[0x50, 0x02]);
        let r = client4(&f, WIFI_PORT, 100, &mut dh, &cfg, &mut pol, &mut nst, &mut c, &mut nbuf, &mut nic, &mut |_: &[u8]| true);
        (dh.binding_ok(m, &ip), matches!(r, Client4::Forwarded(true)), matches!(r, Client4::BindDrop))
    };
    let v4_good = four(&good, 0x31) == (true, true, false);
    let v4_ok = v4_good && bad.iter().enumerate().all(|(i, m)| matches!(four(m, 0x40 + i as u8), (_, false, true)));
    let pass = table && lease && v6_ok && v4_ok;
    arch_aarch64::_print(format_args!(" [P-lan-src] {} — the sender of a frame must be an address a device can have (not all zero, not a group address): rule={} no DHCP lease, counted={} IPv6 not learned, not forwarded, counted={} IPv4 not forwarded, even with a lease in the table={}; the same frames from a normal address pass\n",
        if pass { "PASS" } else { "FAIL" }, table, lease, v6_ok, v4_ok));
    pass
}
