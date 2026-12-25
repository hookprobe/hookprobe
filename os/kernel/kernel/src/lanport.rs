// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Audit F5 (2026-12-10) — which LAN port a client is on, so Wi-Fi and the wired port (eth1) reach each other.
//!
//! Both ports share one subnet and one lease table, but heqk only routed each of them to the internet: a wired
//! printer and a Wi-Fi laptop could not talk. This table is the missing piece of a two-port bridge: the source
//! MACs heard on eth1. Everything else is on the radio. The relay rules stay in `lanrelay` (lease binding, IDS
//! verdict, both devices' policies); this module only answers "out of which port".
//!
//!   * learned from every eth1 ingress frame with a unicast source;
//!   * never for a MAC that is an associated Wi-Fi station (a wired host claiming a station's MAC would
//!     pull that station's traffic onto the wire) — refused and counted;
//!   * forgotten when the MAC is heard on the radio (the device moved);
//!   * 32 entries; a full table replaces the entry heard longest ago.
//!
//! Two devices on eth1 sit behind the same switch and talk directly: heqk neither proxies ARP nor relays
//! between them (`same_wire`).

const N: usize = 32;

#[derive(Clone, Copy)]
struct Ent {
    mac: [u8; 6],
    seen: u64,
}
const E0: Ent = Ent { mac: [0; 6], seen: 0 };

struct Tab {
    e: [Ent; N],
    n: usize,
    clock: u64,
    /// learned, refused (an associated station's MAC on the wire), moved to the radio, replaced (table full)
    stats: [u32; 4],
    not_ours: u32,
}
// SAFETY: one writer and reader, the AP loop on core 0 (as the lease table).
static mut TAB: Tab = Tab { e: [E0; N], n: 0, clock: 0, stats: [0; 4], not_ours: 0 };
fn tab() -> &'static mut Tab {
    unsafe { &mut *core::ptr::addr_of_mut!(TAB) }
}

/// (learned, refused: a station's MAC on the wire, moved to the radio, replaced: table full, entries now)
pub fn stats() -> [u32; 5] {
    let t = tab();
    [t.stats[0], t.stats[1], t.stats[2], t.stats[3], t.n as u32]
}

/// A frame arrived on eth1 from `mac`. `is_station`: the MAC is an associated Wi-Fi station right now.
/// Returns false when the frame's source must not be trusted as wired (the caller drops the frame).
pub fn heard_wired(mac: &[u8; 6], is_station: bool) -> bool {
    if mac[0] & 1 != 0 || *mac == [0; 6] {
        return true; // a group or null source: nothing to learn
    }
    let t = tab();
    if is_station {
        t.stats[1] += 1;
        return false;
    }
    t.clock += 1;
    let now = t.clock;
    if let Some(e) = t.e[..t.n].iter_mut().find(|e| e.mac == *mac) {
        e.seen = now;
        return true;
    }
    let i = if t.n < N {
        t.n += 1;
        t.n - 1
    } else {
        t.stats[3] += 1;
        (0..N).min_by_key(|&i| t.e[i].seen).unwrap_or(0)
    };
    t.e[i] = Ent { mac: *mac, seen: now };
    t.stats[0] += 1;
    true
}

/// The refusal of `heard_wired` alone, for a wired port that is not a bridge port (nothing is learned): a wired
/// frame whose source is an associated station's MAC is not served. Counted with the bridge's refusals.
pub fn wire_src_ok(mac: &[u8; 6], is_station: bool) -> bool {
    if is_station && mac[0] & 1 == 0 && *mac != [0; 6] {
        tab().stats[1] += 1;
        return false;
    }
    true
}

/// A frame arrived on the radio from `mac`: it is not wired (any more).
#[inline]
pub fn heard_wifi(mac: &[u8; 6]) {
    let t = tab();
    if t.n == 0 {
        return;
    }
    if let Some(i) = t.e[..t.n].iter().position(|e| e.mac == *mac) {
        t.n -= 1;
        t.e[i] = t.e[t.n];
        t.stats[2] += 1;
    }
}

/// Is `mac` (the first 6 bytes of the slice) a client on the wired port?
#[inline]
pub fn is_wired(mac: &[u8]) -> bool {
    let t = tab();
    t.n != 0 && mac.len() >= 6 && t.e[..t.n].iter().any(|e| e.mac[..] == mac[..6])
}

/// The wired NIC accepts every unicast destination (bridge port). What heqk handles from the wire: group
/// frames, frames to the wired port's own MAC (`wire_mac`: IPv4 gateway, DHCP), to the radio's MAC (`radio_mac`:
/// the router's IPv6 side uses it on both ports) and to a leased client on the radio (the relay). Anything else
/// was flooded by the switch for somebody else (another gateway, an unknown wired host): never served or routed.
pub fn wire_dst_ok(frame: &[u8], wire_mac: &[u8; 6], radio_mac: &[u8; 6], dh: &arch_aarch64::dhcpd::ApDhcp) -> bool {
    if frame.len() < 14 {
        return false;
    }
    if frame[0] & 1 != 0 || frame[0..6] == wire_mac[..] || frame[0..6] == radio_mac[..] {
        return true;
    }
    let d = [frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]];
    let ok = dh.lease_for(&d).is_some() && !is_wired(&d);
    if !ok {
        tab().not_ours += 1;
    }
    ok
}

/// Wired frames dropped by `wire_dst_ok`.
pub fn not_ours() -> u32 {
    tab().not_ours
}

/// Both on the wired port: they reach each other through the switch, not through heqk.
pub fn same_wire(a: &[u8; 6], b: &[u8; 6]) -> bool {
    is_wired(a) && is_wired(b)
}

fn reset() {
    let t = tab();
    t.n = 0;
    t.clock = 0;
    t.stats = [0; 4];
    t.not_ours = 0;
}

/// `[P-lanport]`
pub fn selftest() -> bool {
    use arch_aarch64::dhcpd::ApDhcp;
    reset();
    let w = [0x02, 0, 0, 0, 0, 0x1a]; // wired
    let w2 = [0x02, 0, 0, 0, 0, 0x1b]; // wired, same switch
    let s = [0x02, 0, 0, 0, 0, 0x2a]; // Wi-Fi station
    let s2 = [0x02, 0, 0, 0, 0, 0x2b]; // Wi-Fi station
    let learned = heard_wired(&w, false) && heard_wired(&w2, false) && is_wired(&w) && is_wired(&w2) && !is_wired(&s);
    let group = heard_wired(&[0x01, 0, 0x5e, 0, 0, 1], false) && tab().n == 2;
    // a wired host claiming an associated station's MAC: refused, the station stays on the radio
    let poison = !heard_wired(&s, true) && !is_wired(&s) && stats()[1] == 1;
    // the same refusal on a wired port that is not a bridge port: counted, nothing learned; other sources pass
    let n_before = stats()[4];
    let poison = poison && !wire_src_ok(&s, true) && stats()[1] == 2 && wire_src_ok(&s, false) && wire_src_ok(&[0xff; 6], true) && wire_src_ok(&[0; 6], true) && stats()[4] == n_before && !is_wired(&s);
    // the relay rules with ports (leases for all four; no device policy)
    let mut dh = ApDhcp::new();
    for (i, (m, last)) in [(w, 10u8), (w2, 11), (s, 20), (s2, 21)].iter().enumerate() {
        dh.leases[i].used = true;
        dh.leases[i].mac = *m;
        dh.leases[i].ip = [10, 99, 0, *last];
    }
    dh.nleases = 4;
    crate::devpolicy::load_text(b"");
    let arp = |smac: [u8; 6], sip: u8, tip: u8| -> [u8; 42] {
        let mut f = [0u8; 42];
        f[0..6].copy_from_slice(&[0xff; 6]);
        f[6..12].copy_from_slice(&smac);
        f[12] = 0x08;
        f[13] = 0x06;
        f[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        f[22..28].copy_from_slice(&smac);
        f[28..32].copy_from_slice(&[10, 99, 0, sip]);
        f[38..42].copy_from_slice(&[10, 99, 0, tip]);
        f
    };
    let mut out = [0u8; 64];
    // wired asks for a station, a station asks for wired: proxied with the real MAC, and the answer leaves by the asker's port
    let k = crate::lanrelay::proxy_arp(&arp(w, 10, 20), &dh, &mut out);
    let arp_w2s = k >= 42 && out[22..28] == s && is_wired(&out[0..6]);
    let k = crate::lanrelay::proxy_arp(&arp(s, 20, 10), &dh, &mut out);
    let arp_s2w = k >= 42 && out[22..28] == w && !is_wired(&out[0..6]);
    // wired asks for wired: silent (the switch carries the real answer)
    let arp_w2w = crate::lanrelay::proxy_arp(&arp(w, 10, 11), &dh, &mut out) == 0;
    let ip4 = |smac: [u8; 6], dmac: [u8; 6], sip: u8, dip: u8| -> [u8; 60] {
        let mut f = [0u8; 60];
        f[0..6].copy_from_slice(&dmac);
        f[6..12].copy_from_slice(&smac);
        f[12] = 0x08;
        f[14] = 0x45;
        f[26..30].copy_from_slice(&[10, 99, 0, sip]);
        f[30..34].copy_from_slice(&[10, 99, 0, dip]);
        f
    };
    let f_w2s = ip4(w, s, 10, 20);
    let f_s2w = ip4(s, w, 20, 10);
    let uni_w2s = crate::lanrelay::relay_target(&f_w2s, &dh) && !is_wired(&f_w2s[0..6]); // out the radio
    let uni_s2w = crate::lanrelay::relay_target(&f_s2w, &dh) && is_wired(&f_s2w[0..6]); // out eth1
    let uni_w2w = !crate::lanrelay::relay_target(&ip4(w, w2, 10, 11), &dh);
    let uni_s2s = crate::lanrelay::relay_target(&ip4(s, s2, 20, 21), &dh); // unchanged (G10)
    // discovery multicast from a wired device: copies to the two stations only; from a station: to all three others
    let mdns = |smac: [u8; 6], sip: u8| -> [u8; 60] {
        let mut m = [0u8; 60];
        m[0..6].copy_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
        m[6..12].copy_from_slice(&smac);
        m[12] = 0x08;
        m[14] = 0x45;
        m[26..30].copy_from_slice(&[10, 99, 0, sip]);
        m[30..34].copy_from_slice(&[224, 0, 0, 251]);
        m
    };
    let (mut to_wire, mut to_air) = (0u32, 0u32);
    let n_w = crate::lanrelay::relay_discovery(&mdns(w, 10), &dh, 200, &mut |f: &[u8]| {
        if is_wired(&f[0..6]) { to_wire += 1 } else { to_air += 1 }
        true
    });
    let mc_from_wire = n_w == 2 && to_wire == 0 && to_air == 2;
    let (mut to_wire, mut to_air) = (0u32, 0u32);
    let n_s = crate::lanrelay::relay_discovery(&mdns(s, 20), &dh, 201, &mut |f: &[u8]| {
        if is_wired(&f[0..6]) { to_wire += 1 } else { to_air += 1 }
        true
    });
    let mc_from_air = n_s == 3 && to_wire == 2 && to_air == 1;
    // the wire's destination filter (the NIC accepts every unicast destination)
    let (wm, rm) = ([0x02, 0x43, 0x45, 0x48, 0x51, 0x4c], [0x02, 0xaa, 0, 0, 0, 0x01]);
    let dst = |d: [u8; 6]| -> [u8; 60] {
        let mut f = [0u8; 60];
        f[0..6].copy_from_slice(&d);
        f[6..12].copy_from_slice(&w);
        f
    };
    let dst_ok = wire_dst_ok(&dst([0xff; 6]), &wm, &rm, &dh) && wire_dst_ok(&dst([0x33, 0x33, 0, 0, 0, 2]), &wm, &rm, &dh)
        && wire_dst_ok(&dst(wm), &wm, &rm, &dh) && wire_dst_ok(&dst(rm), &wm, &rm, &dh) && wire_dst_ok(&dst(s), &wm, &rm, &dh) && not_ours() == 0;
    // to another wired host, to an unknown MAC (another gateway), a runt: not ours
    let dst_no = !wire_dst_ok(&dst(w2), &wm, &rm, &dh) && !wire_dst_ok(&dst([0x02, 9, 9, 9, 9, 9]), &wm, &rm, &dh) && !wire_dst_ok(&[0u8; 10], &wm, &rm, &dh) && not_ours() == 2;
    // the wired device joins the Wi-Fi: forgotten on the wire
    heard_wifi(&w);
    let moved = !is_wired(&w) && is_wired(&w2) && stats()[2] == 1;
    // a full table replaces the entry heard longest ago (w2 is the oldest now)
    for i in 0..N as u8 {
        let _ = heard_wired(&[0x02, 0, 0, 0, 1, i], false);
    }
    let full = tab().n == N && !is_wired(&w2) && is_wired(&[0x02, 0, 0, 0, 1, 0]) && stats()[3] == 1;
    reset();
    unsafe { crate::lanrelay::reset_stats() };
    let pass = learned && group && poison && arp_w2s && arp_s2w && arp_w2w && uni_w2s && uni_s2w && uni_w2w && uni_s2s && mc_from_wire && mc_from_air && dst_ok && dst_no && moved && full;
    arch_aarch64::_print(format_args!(
        " [P-lanport] {} — audit F5: wired (eth1) <-> Wi-Fi through heqk: wired MACs learned={} group source ignored={} a station's MAC on the wire refused={} | proxy-ARP wired->station={} station->wired={} wired->wired silent={} | unicast wired->station (radio)={} station->wired (eth1)={} wired->wired not relayed={} station->station unchanged={} | discovery from the wire to stations only={} from a station to all={} | wire destinations handled (group, port MAC, radio MAC, a station)={} dropped (another wired host, unknown MAC, runt)={} | moved to the radio={} full table replaces the oldest={}\n",
        if pass { "PASS" } else { "FAIL" }, learned, group, poison, arp_w2s, arp_s2w, arp_w2w, uni_w2s, uni_s2w, uni_w2w, uni_s2s, mc_from_wire, mc_from_air, dst_ok, dst_no, moved, full
    ));
    pass
}
