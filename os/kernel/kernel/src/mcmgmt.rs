// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Mission Control on the management sub-interface (parity G12-M, ADR 0054 D4).
//!
//! The Mission Control node (smoltcp, `mcserve::McNode`) owns static buffers, so there is exactly one.
//! In the AP image it lives on the Wi-Fi side. To serve it on the management VLAN too, the node is
//! multi-homed (a second address) and these pure helpers move frames across:
//!
//! * ingress — only IPv4 TCP to the management address on port 80/443 (already admitted by the signed
//!   `mgmt in` policy) is handed to the node, re-addressed to the node's MAC;
//! * egress — a node frame whose destination is on the management subnet leaves through the
//!   management VLAN with the management MAC (never on Wi-Fi);
//! * ARP — smoltcp learns neighbours only from ARP; its who-has for a management-subnet address is
//!   answered locally with a placeholder MAC, which egress replaces with the uplink's resolved next hop.

/// Placeholder neighbour MAC handed to the node for management-subnet peers (never put on a wire).
pub const PEER_PLACEHOLDER: [u8; 6] = [0x02, 0, 0, 0, 0, 0xfe];

fn in_net(ip: [u8; 4], net: [u8; 4], prefix: u8) -> bool {
    let m = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32)) };
    (u32::from_be_bytes(ip) & m) == (u32::from_be_bytes(net) & m)
}

/// A management frame for Mission Control? (IPv4 TCP to `mgmt_ip`, destination port 80 or 443.)
/// On yes, copies it into `out` addressed to `node_mac` and returns its length.
pub fn ingress(frame: &[u8], mgmt_ip: [u8; 4], node_mac: [u8; 6], out: &mut [u8]) -> Option<usize> {
    if frame.len() < 54 || frame.len() > out.len() || frame[12] != 0x08 || frame[13] != 0x00 || frame[23] != 6 {
        return None;
    }
    if frame[30..34] != mgmt_ip {
        return None;
    }
    let l4 = 14 + ((frame[14] & 0x0f) as usize) * 4;
    if l4 + 4 > frame.len() {
        return None;
    }
    let dport = u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]);
    if dport != 80 && dport != 443 && !is_out_flow(frame, mgmt_ip) {
        return None;
    }
    out[..frame.len()].copy_from_slice(frame);
    out[0..6].copy_from_slice(&node_mac);
    Some(frame.len())
}

/// DET-03: the one outbound connection the node itself opened (the owner's alert hook): (peer, peer port, local
/// port). Its replies reach the node on the management side — the shared management address otherwise hands the node
/// only TCP to 80 / 443, and `mgmt in` is stateless. Set by the alert sender while it connects / waits, cleared after.
pub static mut OUT_FLOW: Option<([u8; 4], u16, u16)> = None;

/// Is `frame` (IPv4 TCP, to `mgmt_ip`) a reply on the node's own outbound flow?
pub fn is_out_flow(frame: &[u8], mgmt_ip: [u8; 4]) -> bool {
    let Some((peer, pport, lport)) = (unsafe { OUT_FLOW }) else { return false };
    if frame.len() < 54 || frame[12] != 0x08 || frame[13] != 0x00 || frame[23] != 6 || frame[30..34] != mgmt_ip || frame[26..30] != peer {
        return false;
    }
    let l4 = 14 + ((frame[14] & 0x0f) as usize) * 4;
    l4 + 4 <= frame.len() && u16::from_be_bytes([frame[l4], frame[l4 + 1]]) == pport && u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]) == lport
}

/// DET-03 diagnostics: node egress frames by route (Wi-Fi, management, local ARP) and the last SYN the node sent
/// (destination, port, route 0 Wi-Fi / 1 management / 2 local).
#[cfg_attr(not(feature = "apmc"), allow(dead_code))] // the AP loop (apmc) counts and reports these
pub static mut EGRESS: [u32; 3] = [0; 3];
#[cfg_attr(not(feature = "apmc"), allow(dead_code))] // the AP loop (apmc) counts and reports these
pub static mut LAST_SYN: ([u8; 4], u16, u8) = ([0; 4], 0, 0);
#[cfg_attr(not(feature = "apmc"), allow(dead_code))] // the AP loop (apmc) counts and reports these
pub fn note_egress(frame: &[u8], r: &Route) {
    let k = match r {
        Route::Wifi => 0,
        Route::Mgmt(_) => 1,
        Route::ArpLocal => 2,
    };
    unsafe { EGRESS[k] += 1 };
    if frame.len() >= 54 && frame[12] == 0x08 && frame[13] == 0x00 && frame[23] == 6 {
        let l4 = 14 + ((frame[14] & 0x0f) as usize) * 4;
        if l4 + 14 <= frame.len() && frame[l4 + 13] & 0x12 == 0x02 {
            unsafe { LAST_SYN = ([frame[30], frame[31], frame[32], frame[33]], u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]), k as u8) };
        }
    }
}

/// Where a frame the node emitted must go.
#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    /// The Wi-Fi side (unchanged).
    Wifi,
    /// The management VLAN, to this next-hop IPv4 address.
    Mgmt([u8; 4]),
    /// An ARP request for a management-subnet peer: answered locally (see `arp_reply`), never sent.
    ArpLocal,
}

/// Classify one node egress frame. `mgmt` = (management address, prefix), when configured.
pub fn route(frame: &[u8], mgmt: Option<([u8; 4], u8)>) -> Route {
    // A-03 (LAN assessment 2026-11-14): the node's default gateway is its OWN AP address (a stand-in: the host
    // re-addresses every node frame), so a reply to any off-subnet source — a SYN NATed to the device's WAN address and
    // routed back by the upstream router, or simply a spoofed one — makes smoltcp ask "who-has <own address> tell
    // <own address>". Nobody on Wi-Fi answers that; the never-resolving gateway then held the neighbour cache's shared
    // ARP rate limit, the real peers' entries expired behind it, and every connection stalled until reboot. The host
    // answers it like any management neighbour.
    if frame.len() >= 42 && frame[12] == 0x08 && frame[13] == 0x06 && frame[28..32] == frame[38..42] {
        return Route::ArpLocal;
    }
    let Some((mip, prefix)) = mgmt else { return Route::Wifi };
    if frame.len() >= 42 && frame[12] == 0x08 && frame[13] == 0x06 {
        let tip = [frame[38], frame[39], frame[40], frame[41]];
        let sip = [frame[28], frame[29], frame[30], frame[31]];
        if (sip == mip || in_net(tip, mip, prefix)) && tip != mip {
            return Route::ArpLocal;
        }
        return Route::Wifi;
    }
    if frame.len() >= 34 && frame[12] == 0x08 && frame[13] == 0x00 {
        let src = [frame[26], frame[27], frame[28], frame[29]];
        let dst = [frame[30], frame[31], frame[32], frame[33]];
        if src == mip || in_net(dst, mip, prefix) {
            return Route::Mgmt(dst);
        }
    }
    Route::Wifi
}

/// G12-M: is Mission Control served to Wi-Fi clients? On the setup AP (the default credential: onboarding happens
/// there) always; on the client AP only while no management sub-interface exists (then it moves to management).
/// Evaluated at boot AND after every live Wi-Fi / WAN apply (live-apply follow-up: never stale boot state).
#[cfg_attr(not(any(feature = "mcserve", feature = "netsvc")), allow(dead_code))]
pub fn serve_on_wifi(default_credential: bool, mgmt_configured: bool) -> bool {
    default_credential || !mgmt_configured
}

/// The local answer to the node's ARP who-has (a `Route::ArpLocal` frame): "<target> is at
/// PEER_PLACEHOLDER", addressed back to the node. Returns its length.
pub fn arp_reply(req: &[u8], node_mac: [u8; 6], out: &mut [u8; 64]) -> Option<usize> {
    if req.len() < 42 || req[12] != 0x08 || req[13] != 0x06 || req[20..22] != [0, 1] {
        return None;
    }
    let sip = [req[28], req[29], req[30], req[31]];
    let tip = [req[38], req[39], req[40], req[41]];
    Some(arch_aarch64::mgmtproto::arp_frame(out, 2, &PEER_PLACEHOLDER, &tip, &node_mac, &sip, &node_mac))
}

/// May this station ARP frame (addressed to the AP's address) teach the Mission Control node a neighbour? Only
/// when it speaks for its own sender: the frame's source MAC is the ARP sender MAC, and the ARP sender address is
/// that MAC's lease (`lease`). Otherwise one station could bind another's address to its own MAC in the node's
/// small neighbour cache (the node's replies for that address would go to it), or push real entries out.
pub fn arp_teaches_node(f: &[u8], lease: Option<[u8; 4]>) -> bool {
    f.len() >= 42 && f[12] == 0x08 && f[13] == 0x06 && f[6..12] == f[22..28] && lease.is_some_and(|ip| f[28..32] == ip)
}

/// Re-address a `Route::Mgmt` frame for the management wire.
pub fn to_wire(frame: &mut [u8], mgmt_mac: [u8; 6], next_hop_mac: [u8; 6]) {
    frame[0..6].copy_from_slice(&next_hop_mac);
    frame[6..12].copy_from_slice(&mgmt_mac);
}

/// `[P-mcmgmt]`: the four helpers on hand-built frames.
pub fn selftest() -> bool {
    let node = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
    let mgmt_ip = [192, 168, 200, 146];
    let admin = [192, 168, 200, 1];
    // TCP SYN admin:50000 -> mgmt:443
    let mut syn = [0u8; 60];
    syn[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x02]);
    syn[6..12].copy_from_slice(&[0x00, 0xd0, 0xb4, 0x03, 0xb7, 0x11]);
    syn[12] = 0x08;
    syn[14] = 0x45;
    syn[23] = 6;
    syn[26..30].copy_from_slice(&admin);
    syn[30..34].copy_from_slice(&mgmt_ip);
    syn[34..36].copy_from_slice(&50000u16.to_be_bytes());
    syn[36..38].copy_from_slice(&443u16.to_be_bytes());
    let mut out = [0u8; 128];
    let in_ok = ingress(&syn, mgmt_ip, node, &mut out).is_some_and(|n| n == 60 && out[0..6] == node && out[30..34] == mgmt_ip);
    let mut ssh = syn;
    ssh[36..38].copy_from_slice(&22u16.to_be_bytes());
    let other_port_refused = ingress(&ssh, mgmt_ip, node, &mut out).is_none();
    let mut elsewhere = syn;
    elsewhere[30..34].copy_from_slice(&[192, 168, 200, 9]);
    let other_dst_refused = ingress(&elsewhere, mgmt_ip, node, &mut out).is_none();
    // node reply mgmt:443 -> admin
    let mut reply = syn;
    reply[26..30].copy_from_slice(&mgmt_ip);
    reply[30..34].copy_from_slice(&admin);
    let to_mgmt = route(&reply, Some((mgmt_ip, 24))) == Route::Mgmt(admin);
    // a Wi-Fi client reply stays on Wi-Fi; no management configured = Wi-Fi
    let mut wifi = reply;
    wifi[26..30].copy_from_slice(&[10, 99, 0, 1]);
    wifi[30..34].copy_from_slice(&[10, 99, 0, 12]);
    let stays_wifi = route(&wifi, Some((mgmt_ip, 24))) == Route::Wifi && route(&reply, None) == Route::Wifi;
    // node ARP who-has admin (sender = mgmt ip) -> local answer
    let mut req = [0u8; 64];
    let n = arch_aarch64::mgmtproto::arp_frame(&mut req, 1, &node, &mgmt_ip, &[0; 6], &admin, &[0xff; 6]);
    let arp_local = route(&req[..n], Some((mgmt_ip, 24))) == Route::ArpLocal;
    let mut rep = [0u8; 64];
    let arp_ok = arp_reply(&req[..n], node, &mut rep).is_some_and(|k| {
        k >= 42 && rep[0..6] == node && rep[20..22] == [0, 2] && rep[22..28] == PEER_PLACEHOLDER && rep[28..32] == admin && rep[38..42] == mgmt_ip
    });
    // a Wi-Fi-side who-has (10.99.0.12) is not intercepted
    let n2 = arch_aarch64::mgmtproto::arp_frame(&mut req, 1, &node, &[10, 99, 0, 1], &[0; 6], &[10, 99, 0, 12], &[0xff; 6]);
    let arp_wifi = route(&req[..n2], Some((mgmt_ip, 24))) == Route::Wifi;
    // A-03: the node's who-has for its OWN address (its stand-in default gateway, asked when replying to an off-subnet
    // source) is answered locally — with and without a management interface
    let n3 = arch_aarch64::mgmtproto::arp_frame(&mut req, 1, &node, &[10, 99, 0, 1], &[0; 6], &[10, 99, 0, 1], &[0xff; 6]);
    let self_gw = route(&req[..n3], Some((mgmt_ip, 24))) == Route::ArpLocal && route(&req[..n3], None) == Route::ArpLocal
        && arp_reply(&req[..n3], node, &mut rep).is_some_and(|k| k >= 42 && rep[28..32] == [10, 99, 0, 1]);
    to_wire(&mut reply, [0x02, 0, 0, 0, 0, 0x02], [0x00, 0xd0, 0xb4, 0x03, 0xb7, 0x11]);
    let wire_ok = reply[0..6] == [0x00, 0xd0, 0xb4, 0x03, 0xb7, 0x11] && reply[6..12] == [0x02, 0, 0, 0, 0, 0x02];
    // DET-03: the reply on the node's own outbound flow (alert hook: mgmt:51533 -> admin:8099) reaches the node; a
    // different peer port, or no flow open, does not
    let mut synack = syn;
    synack[34..36].copy_from_slice(&8099u16.to_be_bytes());
    synack[36..38].copy_from_slice(&51533u16.to_be_bytes());
    let saved = unsafe { OUT_FLOW };
    unsafe { OUT_FLOW = Some((admin, 8099, 51533)) };
    let flow_in = ingress(&synack, mgmt_ip, node, &mut out).is_some();
    let mut wrong = synack;
    wrong[34..36].copy_from_slice(&8100u16.to_be_bytes());
    let wrong_refused = ingress(&wrong, mgmt_ip, node, &mut out).is_none();
    unsafe { OUT_FLOW = None };
    let closed_refused = ingress(&synack, mgmt_ip, node, &mut out).is_none();
    unsafe { OUT_FLOW = saved };
    let own_flow = flow_in && wrong_refused && closed_refused;
    // F-12: what a station's ARP may teach the node. A who-has for the AP from its own lease teaches; a forged sender
    // address, a sender MAC that is not the frame's source, a station without a lease and a short frame do not.
    let arp_teach = {
        let sta = [0x02, 0, 0, 0, 0, 0x2a];
        let mut q = [0u8; 42];
        q[0..6].copy_from_slice(&[0xff; 6]);
        q[6..12].copy_from_slice(&sta);
        q[12] = 0x08;
        q[13] = 0x06;
        q[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        q[22..28].copy_from_slice(&sta);
        q[28..32].copy_from_slice(&[10, 99, 0, 20]);
        q[38..42].copy_from_slice(&[10, 99, 0, 1]);
        let own = arp_teaches_node(&q, Some([10, 99, 0, 20]));
        let mut forged_ip = q;
        forged_ip[28..32].copy_from_slice(&[10, 99, 0, 21]);
        let mut forged_mac = q;
        forged_mac[22..28].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x2b]);
        own && !arp_teaches_node(&forged_ip, Some([10, 99, 0, 20])) && !arp_teaches_node(&forged_mac, Some([10, 99, 0, 20]))
            && !arp_teaches_node(&q, None) && !arp_teaches_node(&q[..41], Some([10, 99, 0, 20]))
    };
    let pass = arp_teach && in_ok && other_port_refused && other_dst_refused && to_mgmt && stays_wifi && arp_local && arp_ok && arp_wifi && self_gw && wire_ok && own_flow;
    arch_aarch64::_print(format_args!(
        " [P-mcmgmt] {} — G12-M Mission Control on the management VLAN: ingress only TCP 80/443 to the mgmt address={} (other port refused={} other host refused={}) | egress to the mgmt subnet leaves on mgmt={} Wi-Fi traffic stays on Wi-Fi={} | node ARP for mgmt peers answered locally={}/{} (Wi-Fi ARP untouched={}; a station's ARP teaches the node only its own lease={}) | A-03 who-has its own address (off-subnet reply gateway) answered locally={} | re-addressed for the wire={} | DET-03 own outbound flow's reply admitted / other port / flow closed refused={}/{}/{}\n",
        if pass { "PASS" } else { "FAIL" }, in_ok, other_port_refused, other_dst_refused, to_mgmt, stays_wifi, arp_local, arp_ok, arp_wifi, arp_teach, self_gw, wire_ok, flow_in, wrong_refused, closed_refused
    ));
    pass
}
