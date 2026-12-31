// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! M-NAT0 — the wired UPLINK: lease an IP over DHCP, resolve + ping the gateway,
//! then ping an internet host, over a raw-frame NIC. Operator topology (2026-09-11):
//! **end0 (RP1 GEM) is ALWAYS the WAN; eth1 (RTL8111H) is the LAN.** So the uplink
//! runs over the GEM — whose datapath is metal-proven (M4 bridge) — and the WiFi-AP
//! + eth1-LAN clients are what M-NAT1+ forward through it. The RTL path is kept as
//! a second `Nic` so the same code can prove `rtl8111::tx_frame` when eth1 has a
//! link partner (it has NEVER transmitted on metal; P9 proved RX only).
//!
//! Every builder/parser is the WiFi STA's (`cyw43.rs`, metal-proven twice) — only
//! the link layer differs: both NICs are polled DMA rings with no dry-read cost, so
//! waits are wall-clock (cntpct) deadlines.
//!
//! Review-driven hardening (2026-09-11, uplink/NAT deep review): the GEM is
//! PROMISCUOUS, so `parse_dhcp_reply` matches xid + chaddr + L2 dst (a stale or
//! foreign OFFER/ACK must never be adopted — that would squat a customer's IP on
//! the fortress LAN); the ring is drained and RSR.BNA recovered before the DISCOVER
//! (nobody polled it since P8); a gratuitous ARP announces the lease and
//! `wan_poll` answers the gateway's ARP probes so the neighbour entry never goes
//! FAILED and blackholes the return traffic.

use crate::cyw43::{build_arp, build_dhcp, build_icmp_echo, parse_ping_reply, DhcpResult};
use crate::{gem, rtl8111};

/// Which raw-frame NIC carries the uplink.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Nic {
    /// RP1 GEM `end0` — the WAN. Promiscuous (NCFGR CAF), so the station address
    /// is only what we PUT in our frames; rings are armed by the P8 GEM phase.
    End0,
    /// RTL8111H `eth1` — the LAN port. `set_mac` programs IDR so RXCFG MyPhys
    /// accepts unicast replies.
    Eth1,
}

/// end0's identity — the same LAA the M4 MetalBridge answers ARP for on this wire.
pub const END0_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
/// eth1's identity (the 8111H eFuse MAC reads all-zero on this carrier).
pub const ETH1_MAC: [u8; 6] = [0x02, 0x43, 0x45, 0x48, 0x51, 0x4c];

/// Per-stage wait (dnsmasq / ARP / 8.8.8.8 answer in ms; this bounds the failure case).
const WAIT_MS: u64 = 5_000;
/// Retransmit the lossy request every second of dry polling.
const RETX_MS: u64 = 1_000;

/// Step 0 (finding F-d): a hook the kernel installs to pet the runtime watchdog from inside long blocking steps (the
/// PPPoE bring-up waits up to 30 s; the watchdog's hardware maximum is ~16 s). The kernel's `pet` rate-limits itself.
pub static mut LONG_STEP_PET: Option<fn()> = None;
#[inline]
fn long_step_pet() {
    if let Some(f) = unsafe { LONG_STEP_PET } {
        f();
    }
}

#[inline]
fn cntpct() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack)) };
    v
}
#[inline]
fn ticks_ms(ms: u64) -> u64 {
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    f.max(1).saturating_mul(ms) / 1000
}

fn nic_ready(nic: Nic) -> bool {
    match nic {
        Nic::End0 => true, // rings armed by cm5_gem_rx_demo (P8) before any P10/P11 work
        Nic::Eth1 => rtl8111::started(),
    }
}
fn nic_link(nic: Nic) -> bool {
    match nic {
        Nic::End0 => gem::phy_link_up(0),
        Nic::Eth1 => rtl8111::link_up(),
    }
}
// ---------------------------------------------------------------- WAN link layer (task #26)
// end0 carries up to two sub-interfaces: the INTERNET one (every WAN mode — DHCP, static, PPPoE — rides
// it, tagged per WAN.TXT `vlan=` / `vlan_outer=`) and an optional MANAGEMENT one (`mgmt_vlan=`). All
// end0 TX/RX goes through nic_tx / nic_rx, so tagging lives here: TX pushes the internet tag stack; RX
// demultiplexes by VLAN — internet frames are untagged and returned, management frames are queued for the
// management stack, anything else (another VLAN, or untagged when the internet is tagged) is DROPPED and
// counted. A frame of the wrong VLAN never reaches a stack.

/// The internet sub-interface's encapsulation (tags only; `pppoe` is informational here).
pub static mut LINK: hal::policy::Encap = hal::policy::Encap { vlan: 0, outer: 0, pcp: 0, pppoe: false };
/// Management sub-interface VLAN (0 = none). Single 802.1Q tag.
pub static mut MGMT_VLAN: u16 = 0;
/// Last time (ms) any frame arrived on the INTERNET sub-interface — WAN liveness for metric failover.
pub static mut WAN_LAST_RX_MS: u64 = 0;
/// [internet rx, mgmt rx, other-VLAN dropped, untagged dropped (internet is tagged), tagged tx, mgmt queue full]
pub static mut LINK_DIAG: [u32; 6] = [0; 6];
const MQ_N: usize = 16;
static mut MGMT_Q: [[u8; 1600]; MQ_N] = [[0; 1600]; MQ_N];
static mut MGMT_QL: [usize; MQ_N] = [0; MQ_N];
static mut MGMT_QH: usize = 0;
static mut MGMT_QN: usize = 0;
static mut TAG_SCRATCH: [u8; 1600] = [0; 1600];

/// Configure the WAN link from WAN.TXT (before any WAN mode comes up). Tags => jumbo gate opened
/// (a tagged full-size frame is 1522/1526 B on the wire).
pub fn link_configure(l: &hal::WanLink) {
    unsafe {
        LINK = hal::policy::Encap { vlan: l.vlan, outer: l.outer, pcp: l.pcp, pppoe: false };
        MGMT_VLAN = l.mgmt.map(|m| m.vlan).unwrap_or(0);
    }
    if l.vlan != 0 || l.mgmt.is_some() {
        gem::enable_vlan_frames();
    }
}

/// Transmit `f` (an untagged Ethernet frame) on end0 with the tag stack `e`.
fn tagged_tx(e: &hal::policy::Encap, f: &[u8]) -> bool {
    if e.tag_len() == 0 {
        return gem::tx_frame(f).is_some();
    }
    if f.len() < 14 || f.len() + e.tag_len() > 1600 {
        return false;
    }
    let sc = unsafe { &mut *core::ptr::addr_of_mut!(TAG_SCRATCH) };
    sc[..12].copy_from_slice(&f[..12]);
    let o = e.push_tags(sc, u16::from_be_bytes([f[12], f[13]]));
    let n = o + f.len() - 14;
    sc[o..n].copy_from_slice(&f[14..]);
    unsafe { LINK_DIAG[4] += 1 };
    gem::tx_frame(&sc[..n]).is_some()
}

/// WAN liveness probe (DHCP / static): an ARP request for the gateway on the internet sub-interface, so a
/// quiet but healthy link still shows traffic (its reply stamps WAN_LAST_RX_MS). PPPoE needs none — its
/// LCP echo does the same.
pub fn wan_probe(up: &UplinkResult) {
    if up.mode == 2 || !up.usable() || up.dhcp.router == [0; 4] {
        return;
    }
    let mut o = [0u8; 64];
    let n = arp_frame(&mut o, 1, &up.mac, &up.dhcp.yiaddr, &[0; 6], &up.dhcp.router, &[0xff; 6]);
    let _ = nic_tx(up.nic, &o[..n]);
}

/// Is the internet sub-interface alive: a usable lease AND a frame received within `window_ms`.
pub fn wan_alive(up: &UplinkResult, window_ms: u64) -> bool {
    up.usable() && ms_now().wrapping_sub(unsafe { WAN_LAST_RX_MS }) < window_ms
}

/// Transmit an untagged Ethernet frame on the MANAGEMENT sub-interface (802.1Q `mgmt_vlan`).
pub fn mgmt_tx(f: &[u8]) -> bool {
    let (v, pcp) = unsafe { (MGMT_VLAN, LINK.pcp) };
    if v == 0 {
        return false;
    }
    tagged_tx(&hal::policy::Encap { vlan: v, outer: 0, pcp, pppoe: false }, f)
}

/// Next queued management-sub-interface frame (untagged), if any.
pub fn mgmt_rx(out: &mut [u8]) -> Option<usize> {
    unsafe {
        if MGMT_QN == 0 {
            return None;
        }
        let i = MGMT_QH;
        let n = MGMT_QL[i].min(out.len());
        out[..n].copy_from_slice(&MGMT_Q[i][..n]);
        MGMT_QH = (MGMT_QH + 1) % MQ_N;
        MGMT_QN -= 1;
        Some(n)
    }
}

pub use crate::mgmtproto::{arp_frame, Mgmt, MgmtDhcp, MgmtEvent};
pub static mut MGMT: Option<Mgmt> = None;

pub fn mgmt_configure(m: &hal::MgmtIf) -> bool {
    match m.stat {
        Some((ip, prefix, gw)) => {
            unsafe { MGMT = Some(Mgmt { ip, prefix, gw, gw_mac: None, mac: END0_MAC, last_arp: 0, nh: [([0; 4], [0; 6]); 4], nh_last_arp: 0, dhcp: None, stats: [0; 7] }) };
            true
        }
        None => {
            // `mgmt=dhcp`: no address until the DORA on the management VLAN completes (mgmt_poll).
            let xid = (cntpct() as u32 ^ 0x6d67_6d74).to_be_bytes();
            unsafe {
                MGMT = Some(Mgmt {
                    ip: [0; 4], prefix: 0, gw: [0; 4], gw_mac: None, mac: END0_MAC, last_arp: 0,
                    nh: [([0; 4], [0; 6]); 4], nh_last_arp: 0,
                    dhcp: Some(MgmtDhcp { phase: 0, xid, offer: [0; 4], server: [0; 4], last_tx: 0, bound_at: 0, lease_s: 0, acks: 0, naks: 0 }),
                    stats: [0; 7],
                })
            };
            true
        }
    }
}


/// Non-blocking DHCP client step for the management sub-interface: (re)transmit DISCOVER/REQUEST every
/// 2 s; renew (REQUEST the bound address) at T1 = lease/2. `rx` = a received management frame, if any.
/// Returns true if `rx` was a DHCP reply consumed here.
fn mgmt_dhcp_step(m: &mut Mgmt, rx: Option<&[u8]>, now: u64) -> bool {
    let Some(mut d) = m.dhcp else { return false };
    let mut consumed = false;
    let mut restart = false;
    if let Some(f) = rx {
        // Re-review M3: carry the pinned server into the parser (its own server-id guard), and check it
        // again here for every message type.
        let mut r = DhcpResult::new();
        r.server = d.server;
        let mt = crate::wanparse::dhcp_reply(f, &d.xid, &m.mac, &mut r);
        if mt != 0 {
            consumed = true;
            let from_pinned = d.server == [0; 4] || r.server == d.server;
            match mt {
                2 if d.phase == 0 => {
                    d.offer = r.yiaddr;
                    d.server = r.server; // pin
                    d.phase = 1;
                    d.last_tx = 0; // REQUEST now
                }
                5 if d.phase >= 1 && from_pinned => {
                    let mask = u32::from_be_bytes(r.mask);
                    m.ip = r.yiaddr;
                    m.prefix = if mask == 0 { 24 } else { mask.count_ones() as u8 };
                    if r.router != [0; 4] && r.router != m.gw {
                        m.gw = r.router; // keep the old gateway when the ACK carries no router option
                        m.gw_mac = None;
                    }
                    d.lease_s = r.lease.max(60); // a 1-s lease must not become a renewal storm
                    d.bound_at = now;
                    d.phase = 2;
                    d.acks += 1;
                    // L3: resolve the gateway right away (the first routed packets used to be dropped)
                    if m.gw != [0; 4] && m.gw_mac.is_none() {
                        let mut o = [0u8; 64];
                        let k = arp_frame(&mut o, 1, &m.mac, &m.ip, &[0; 6], &m.gw, &[0xff; 6]);
                        let _ = mgmt_tx(&o[..k]);
                        m.last_arp = now;
                    }
                }
                // A NAK counts only while REQUESTING and only from the pinned server: a forged NAK must not
                // take a bound management address down.
                6 if d.phase == 1 && from_pinned => {
                    d.naks += 1;
                    restart = true;
                }
                _ => {}
            }
        }
    }
    // Lease bookkeeping: renew at T1 (lease/2); if still unrenewed at expiry, give the address up (RFC 2131).
    if d.phase == 2 && now.wrapping_sub(d.bound_at) >= (d.lease_s as u64 / 2) * 1000 {
        d.phase = 1;
        d.offer = m.ip;
        d.last_tx = 0;
    }
    if d.phase == 1 && m.ip != [0; 4] && now.wrapping_sub(d.bound_at) >= d.lease_s as u64 * 1000 {
        restart = true;
    }
    if restart {
        d.phase = 0;
        d.server = [0; 4];
        d.last_tx = 0;
        d.xid = ((cntpct() as u32) ^ u32::from_be_bytes(d.xid).rotate_left(7)).to_be_bytes(); // fresh xid per DORA
        m.ip = [0; 4];
        m.gw_mac = None;
    }
    if d.phase < 2 && (d.last_tx == 0 || now.wrapping_sub(d.last_tx) >= 2000) {
        let mut o = [0u8; 600];
        let none = [0u8; 4];
        let n = if d.phase == 0 { build_dhcp(&mut o, &m.mac, &d.xid, 1, &none, &none) } else { build_dhcp(&mut o, &m.mac, &d.xid, 3, &d.offer, &d.server) };
        let _ = mgmt_tx(&o[..n]);
        d.last_tx = now.max(1);
    }
    m.dhcp = Some(d);
    consumed
}

/// MAC of next hop `ip` on the management sub-interface: the default gateway or a cached one; on a
/// miss an ARP request goes out (at most once a second) and None is returned — the caller drops this
/// packet (TCP retries) rather than queueing.
pub fn mgmt_nexthop(ip: [u8; 4]) -> Option<[u8; 6]> {
    let m = unsafe { (*core::ptr::addr_of_mut!(MGMT)).as_mut()? };
    if ip == m.gw {
        if let Some(g) = m.gw_mac {
            return Some(g);
        }
    }
    if let Some(e) = m.nh.iter().find(|e| e.0 == ip && e.1 != [0; 6]) {
        return Some(e.1);
    }
    let now = ms_now();
    if now.wrapping_sub(m.nh_last_arp) >= 1000 {
        m.nh_last_arp = now;
        let mut o = [0u8; 64];
        let n = arp_frame(&mut o, 1, &m.mac, &m.ip, &[0; 6], &ip, &[0xff; 6]);
        let _ = mgmt_tx(&o[..n]);
        m.stats[1] += 1;
    }
    None
}



/// Service the management sub-interface: ARP, gateway resolution, ping (policy-checked by `decide`).
/// `decide` returns the policy action for a packet arriving on mgmt (Allow / Block / Drop).
// G34: scratch for mgmt_poll / eth6_tx. Both used to zero a 1.6 KB stack array on EVERY call — mgmt_poll runs
// up to 8x per AP-loop iteration even when idle, eth6_tx once per forwarded IPv6 packet. Single datapath context.
static mut MGMT_O: [u8; 1600] = [0; 1600];
static mut ETH6_F: [u8; 1600] = [0; 1600];

pub fn mgmt_poll(buf: &mut [u8], decide: &mut dyn FnMut(&[u8]) -> hal::policy::Act) -> MgmtEvent {
    use hal::policy::Act;
    let Some(m) = (unsafe { (*core::ptr::addr_of_mut!(MGMT)).as_mut() }) else { return MgmtEvent::Idle };
    let o = unsafe { &mut *core::ptr::addr_of_mut!(MGMT_O) };
    let now = ms_now();
    // `mgmt=dhcp`: no address yet (or renewing) — run the client; replies are consumed there.
    if m.dhcp.is_some() {
        let got = mgmt_rx(buf);
        let consumed = mgmt_dhcp_step(m, got.map(|n| &buf[..n]), now);
        if m.ip == [0; 4] {
            return MgmtEvent::Idle; // nothing else is served without an address
        }
        if consumed || got.is_none() {
            return MgmtEvent::Idle;
        }
        // a non-DHCP frame while bound: fall through with it
        return crate::mgmtproto::mgmt_frame(m, buf, got.unwrap(), now, decide, o, &mut |f| mgmt_tx(f));
    }
    if m.gw_mac.is_none() && m.ip != [0; 4] && now.wrapping_sub(m.last_arp) >= 2000 {
        m.last_arp = now;
        let n = arp_frame(o, 1, &m.mac, &m.ip, &[0; 6], &m.gw, &[0xff; 6]);
        let _ = mgmt_tx(&o[..n]);
        m.stats[1] += 1;
    }
    let Some(n) = mgmt_rx(buf) else { return MgmtEvent::Idle };
    crate::mgmtproto::mgmt_frame(m, buf, n, now, decide, o, &mut |f| mgmt_tx(f))
}


fn end0_rx(out: &mut [u8]) -> Option<usize> {
    let (e, mv) = unsafe { (LINK, MGMT_VLAN) };
    // Bounded: a burst of other-VLAN frames must not starve the caller — but large enough that a few
    // management / foreign-VLAN frames do not end the WAN drain early (peer review COR-L2).
    for _ in 0..64 {
        // A GEM descriptor with no length is "no valid frame" (L-13), not a frame.
        let len = gem::poll_rx(out).and_then(|(len, _, _, _, _)| if len > 0 { Some(len) } else { None })?;
        let len = len.min(out.len());
        if e.tag_len() == 0 && mv == 0 {
            unsafe { WAN_LAST_RX_MS = ms_now() };
            return Some(len); // untagged link: the pre-#26 path (+ the liveness stamp)
        }
        let Some((outer, vid, off)) = hal::policy::rx_tags(&out[..len]) else { continue };
        let strip = |out: &mut [u8]| -> usize {
            out.copy_within(off..len, 12);
            len - (off - 12)
        };
        if outer == e.outer && vid == e.vlan {
            unsafe {
                LINK_DIAG[0] += 1;
                WAN_LAST_RX_MS = ms_now();
            }
            return Some(if off == 12 { len } else { strip(out) });
        }
        // Management = a single 802.1Q tag (TPID 0x8100) only — a lone 802.1ad S-tag carrying the same VID is a
        // different (provider) identity and is never management (peer review SEC-L6).
        if mv != 0 && outer == 0 && vid == mv && off == 16 && out[12] == 0x81 && out[13] == 0x00 {
            let n = strip(out);
            unsafe { LINK_DIAG[1] += 1 };
            // Only what the management stack can act on: ARP, or unicast to our MAC. Multicast / IPv6 ND /
            // other hosts' unicast on the management VLAN never occupy the queue (it filled at boot, metal
            // 2026-11-05: mgmtq full=18).
            // ARP: a reply, or a request for OUR management address — other hosts' who-has broadcasts
            // on the management VLAN never take a slot (they starved DHCP/ping at boot).
            let my_ip = unsafe { (*core::ptr::addr_of!(MGMT)).as_ref().map(|m| m.ip).unwrap_or([0; 4]) };
            let is_arp = n >= 42 && out[12] == 0x08 && out[13] == 0x06 && {
                let op = u16::from_be_bytes([out[20], out[21]]);
                op == 2 || (op == 1 && my_ip != [0; 4] && out[38..42] == my_ip)
            };
            // DHCP replies may be broadcast (bootp broadcast flag): UDP to port 68.
            let is_dhcp = n >= 42 && out[12] == 0x08 && out[13] == 0x00 && out[23] == 17 && {
                let l4 = 14 + ((out[14] & 0x0f) as usize) * 4;
                l4 + 4 <= n && out[l4 + 2] == 0 && out[l4 + 3] == 68
            };
            // L-02: an mDNS query (224.0.0.251:5353) may ask for the device's own names (mgmtproto / mdnsresp decide)
            let is_mdns = n >= 42 && out[0..6] == [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb] && out[12] == 0x08 && out[13] == 0x00 && out[23] == 17 && {
                let l4 = 14 + ((out[14] & 0x0f) as usize) * 4;
                l4 + 4 <= n && out[l4 + 2] == 0x14 && out[l4 + 3] == 0xe9
            };
            if !(is_arp || is_dhcp || is_mdns || out[0..6] == END0_MAC) {
                continue;
            }
            unsafe {
                if MGMT_QN == MQ_N {
                    LINK_DIAG[5] += 1;
                } else {
                    let j = (MGMT_QH + MGMT_QN) % MQ_N;
                    let k = n.min(1600);
                    MGMT_Q[j][..k].copy_from_slice(&out[..k]);
                    MGMT_QL[j] = k;
                    MGMT_QN += 1;
                }
            }
            continue;
        }
        unsafe { LINK_DIAG[if off == 12 { 3 } else { 2 }] += 1 };
    }
    None
}

fn nic_tx(nic: Nic, f: &[u8]) -> bool {
    match nic {
        Nic::End0 => tagged_tx(&unsafe { LINK }, f),
        Nic::Eth1 => rtl8111::tx_frame(f),
    }
}
fn nic_rx(nic: Nic, out: &mut [u8]) -> Option<usize> {
    crate::bringup::point();
    long_step_pet(); // every bring-up wait polls through here (DHCP / ARP / probe stages can sum past 16 s)
    match nic {
        Nic::End0 => end0_rx(out),
        Nic::Eth1 => rtl8111::rx_next(out),
    }
}

pub struct UplinkResult {
    pub nic: Nic,
    /// WAN mode in use: 0 DHCP, 1 static, 2 PPPoE.
    pub mode: u8,
    /// PPPoE configured but this build has no PPPoE client yet (stage 2).
    pub pppoe_unsupported: bool,
    pub started: bool,
    pub link: bool,
    pub mac: [u8; 6], // the station address in use (IDR read-back on eth1)
    pub mac_ok: bool,
    pub stale_drained: u32, // frames drained off the ring before the DISCOVER
    pub bna_recovered: bool, // RSR.BNA was latched (ring full) and RE was bounced
    pub rsr_before: u32,
    pub tx_err: u32,        // GEM LAST_TX_ERR (TSR at timeout; TGO alone = "timeout, TSR clean")
    pub tx_retried: bool,   // the first DISCOVER timed out and a second tx_frame was attempted
    pub dhcp: DhcpResult,
    pub rx_frames: u32, // every frame drained off the ring during the waits
    pub garp_tx: bool,  // gratuitous ARP announcing the lease
    pub gw_mac: [u8; 6],
    pub arp_tx: bool,
    pub arp_reply: bool,
    pub gw_ping_tx: bool,
    pub gw_ping_reply: bool,
    pub gw_ttl: u8,
    pub inet_ip: [u8; 4],
    pub inet_ping_tx: bool,
    pub inet_ping_reply: bool,
    pub inet_ttl: u8,
}

impl UplinkResult {
    pub fn new(nic: Nic) -> Self {
        UplinkResult {
            nic, mode: 0, pppoe_unsupported: false, started: false, link: false, mac: [0; 6], mac_ok: false,
            stale_drained: 0, bna_recovered: false, rsr_before: 0, tx_err: 0, tx_retried: false,
            dhcp: DhcpResult::new(),
            rx_frames: 0, garp_tx: false, gw_mac: [0; 6], arp_tx: false, arp_reply: false,
            gw_ping_tx: false, gw_ping_reply: false, gw_ttl: 0,
            inet_ip: [0; 4], inet_ping_tx: false, inet_ping_reply: false, inet_ttl: 0,
        }
    }
    /// A usable uplink: leased + gateway resolved (internet reach is reported, not required).
    pub fn usable(&self) -> bool {
        self.dhcp.ack_rx && self.arp_reply
    }
}

/// Drain the NIC's RX ring for up to `wait_ms`, handing every frame to `f` until it
/// returns true. `retx` is re-sent every `RETX_MS` of waiting.
fn rx_wait(out: &mut UplinkResult, retx: &[u8], wait_ms: u64, mut f: impl FnMut(&[u8], &mut UplinkResult) -> bool) -> bool {
    let nic = out.nic;
    let mut buf = [0u8; 2048];
    let start = cntpct();
    let deadline = start + ticks_ms(wait_ms);
    let mut next_retx = start + ticks_ms(RETX_MS);
    loop {
        let now = cntpct();
        if now >= deadline {
            return false;
        }
        if now >= next_retx {
            let _ = nic_tx(nic, retx);
            next_retx = now + ticks_ms(RETX_MS);
        }
        match nic_rx(nic, &mut buf) {
            Some(len) => {
                let n = len.min(buf.len());
                if n < 14 {
                    continue;
                }
                out.rx_frames += 1;
                if f(&buf[..n], out) {
                    return true;
                }
            }
            None => core::hint::spin_loop(),
        }
    }
}

/// Establish the NIC's station address. eth1 programs IDR; end0 is promiscuous so
/// the identity is simply the MAC we source from.
fn establish_mac(nic: Nic, out: &mut UplinkResult) {
    match nic {
        Nic::End0 => {
            out.mac = END0_MAC;
            out.mac_ok = true;
        }
        Nic::Eth1 => {
            out.mac = rtl8111::set_mac(&ETH1_MAC);
            out.mac_ok = out.mac == ETH1_MAC;
        }
    }
}

/// Drain everything sitting in the RX ring (stale broadcast noise since the ring was
/// armed) and, on the GEM, recover a latched buffer-not-available condition.
fn drain_ring(nic: Nic, out: &mut UplinkResult) {
    let mut buf = [0u8; 2048];
    let mut n = 0u32;
    while n < 512 && nic_rx(nic, &mut buf).is_some() {
        n += 1;
    }
    out.stale_drained = n;
    if nic == Nic::End0 {
        let (bna, rsr) = gem::rx_bna_recover();
        out.bna_recovered = bna;
        out.rsr_before = rsr;
    }
}

/// M-NAT0: bring `nic` to a leased, gateway-resolved state and prove internet
/// reach with an ICMP echo to `inet_ip`. Never blocks past the fixed deadlines;
/// every stage's outcome is in `out`.
/// Bring the WAN up in the operator-configured mode (WAN.TXT): DHCP (the default), a static
/// address, or PPPoE (stage 2 — reported as unsupported until it lands).
pub fn bringup_with(nic: Nic, inet_ip: &[u8; 4], mode: &hal::WanMode, out: &mut UplinkResult) {
    match *mode {
        hal::WanMode::Dhcp => bringup(nic, inet_ip, out),
        hal::WanMode::Static { ip, prefix, gw, dns } => {
            out.mode = 1;
            if !prelude(nic, inet_ip, out) {
                return;
            }
            // No DORA: the configured address IS the lease (lease = 0 => never renewed).
            let mask: u32 = u32::MAX << (32 - prefix as u32);
            out.dhcp.yiaddr = ip;
            out.dhcp.router = gw;
            out.dhcp.dns = dns;
            out.dhcp.mask = mask.to_be_bytes();
            out.dhcp.lease = 0;
            out.dhcp.ack_rx = true;
            post_lease(nic, inet_ip, out);
        }
        hal::WanMode::Pppoe { user, user_len, pass, pass_len } => {
            out.mode = 2;
            pppoe_bringup(nic, inet_ip, &user[..user_len as usize], &pass[..pass_len as usize], out);
        }
    }
    // G17: IPv6 on an Ethernet WAN (PPPoE runs its own probe inside the session).
    if out.mode != 2 && out.usable() {
        eth_v6_probe(nic, out);
    }
}

/// Send one bare IPv6 packet on the Ethernet WAN to `dmac`.
fn eth6_tx(nic: Nic, src: &[u8; 6], dmac: &[u8; 6], ip: &[u8]) -> bool {
    let f = unsafe { &mut *core::ptr::addr_of_mut!(ETH6_F) };
    let k = crate::wan6eth::eth6(dmac, src, ip, f);
    k > 0 && nic_tx(nic, &f[..k])
}

/// IPv6 over an Ethernet WAN — PROBE ONLY (12-s cap, never fatal, IPv4 already works): RS -> RA (the
/// router and its MAC), then DHCPv6 Solicit with IA_PD -> Advertise -> Request -> Reply (the delegated
/// prefix for the LAN, DNS). Neighbor Solicitations for our link-local are answered meanwhile, so the
/// server's unicast replies reach us. Same exchange as `pppoe_v6_probe`, Ethernet-framed.
fn eth_v6_probe(nic: Nic, out: &UplinkResult) {
    use crate::{ip6, wan6eth};
    let w = unsafe { &mut *core::ptr::addr_of_mut!(WAN6) };
    let e = unsafe { &mut *core::ptr::addr_of_mut!(WAN6_ETH) };
    let iid = ip6::eui64(&out.mac);
    *w = Wan6 { ran: true, ip6cp_up: false, ip6cp_off: false, my_iid: iid, peer_iid: [0; 8], rs_tx: 0, ra: None, dhcp_tx: 0, dhcp_rx: 0, advertise: false, reply: false, status: 0, pd: None, dns: None, na: None, v6_frames_rx: 0, t1: 0, sid: [0; 64], sid_len: 0, xid: 0, got_ms: 0, renew_tx: 0, renew_ok: 0, last_renew_ms: 0 };
    *e = Wan6Eth { up: false, iid, ll: ip6::link_local(&iid), router_mac: [0; 6], router_ll: [0; 16], na_tx: 0, echo_tx: 0 };
    // 5 s budget; a router that answers extends it to 12 s (a WAN without IPv6 never costs more than 5 s).
    let mut cap = cntpct() + ticks_ms(5_000);
    let mut buf = [0u8; 2048];
    let mut pkt = [0u8; 400];
    let mut ans = [0u8; 1600];
    let xid = (cntpct() as u32) & 0x00ff_ffff | 0x0200_0000;
    let iaid = u32::from_be_bytes([out.mac[2], out.mac[3], out.mac[4], out.mac[5]]);
    let (mut next_rs, mut next_dhcp) = (0u64, 0u64);
    let mut sid = [0u8; 64];
    let mut sid_len = 0usize;
    let mut adv_pd: Option<([u8; 16], u8)> = None;
    while cntpct() < cap && !w.reply {
        let now = cntpct();
        if w.ra.is_none() && w.rs_tx < 3 && now >= next_rs {
            let n = ip6::build_rs(&iid, &mut pkt);
            if eth6_tx(nic, &out.mac, &wan6eth::MAC_ALL_ROUTERS, &pkt[..n]) {
                w.rs_tx += 1;
            }
            next_rs = now + ticks_ms(1_500);
        }
        if w.dhcp_tx < 6 && now >= next_dhcp && (w.ra.is_some() || w.rs_tx >= 3) {
            let (msg, pd) = if w.advertise { (ip6::DHCP6_REQUEST, adv_pd) } else { (ip6::DHCP6_SOLICIT, None) };
            let n = ip6::build_dhcp6(msg, xid, &out.mac, &iid, iaid, &sid[..sid_len], pd.as_ref().map(|(p, l)| (p, *l)), !w.advertise, &mut pkt);
            if eth6_tx(nic, &out.mac, &wan6eth::MAC_ALL_DHCP, &pkt[..n]) {
                w.dhcp_tx += 1;
            }
            next_dhcp = now + ticks_ms(2_000);
        }
        let Some(n) = nic_rx(nic, &mut buf) else { continue };
        let n = n.min(buf.len());
        if n < 14 + 40 || buf[12] != 0x86 || buf[13] != 0xdd {
            continue; // IPv4 during the probe: the lease is already up, nothing pending on it
        }
        let mut smac = [0u8; 6];
        smac.copy_from_slice(&buf[6..12]);
        let ip = &buf[14..n];
        w.v6_frames_rx += 1;
        if let wan6eth::Answer::Reply(k, d) = wan6eth::answer(ip, &smac, &e.ll, &out.mac, &mut ans) {
            if eth6_tx(nic, &out.mac, &d, &ans[..k]) {
                e.na_tx += 1;
            }
            continue;
        }
        if let Some(ra) = crate::wanparse::ra(ip) {
            if w.ra.is_none() {
                w.ra = Some(ra);
                e.router_mac = smac;
                e.router_ll = ra.router;
                e.up = true;
                cap = cntpct() + ticks_ms(12_000);
                next_dhcp = 0; // DHCPv6 right away
            }
            continue;
        }
        if let Some(d) = crate::wanparse::dhcp6(ip, xid) {
            w.dhcp_rx += 1;
            if d.status != 0 {
                w.status = d.status;
            }
            if d.has_dns {
                w.dns = Some(d.dns);
            }
            if d.msg == ip6::DHCP6_ADVERTISE && !w.advertise {
                w.advertise = true;
                sid_len = d.sid_len;
                sid[..sid_len].copy_from_slice(&d.server_id[..sid_len]);
                if d.has_pd {
                    adv_pd = Some((d.prefix, d.plen));
                }
                next_dhcp = 0; // Request now
            } else if d.msg == ip6::DHCP6_REPLY {
                w.reply = true;
                w.t1 = d.t1;
                if d.sid_len > 0 {
                    w.sid[..d.sid_len].copy_from_slice(&d.server_id[..d.sid_len]);
                    w.sid_len = d.sid_len;
                } else {
                    w.sid[..sid_len].copy_from_slice(&sid[..sid_len]);
                    w.sid_len = sid_len;
                }
                w.xid = xid;
                w.got_ms = ms_now();
                if d.has_pd {
                    w.pd = Some((d.prefix, d.plen, d.valid));
                }
                if d.has_na {
                    w.na = Some(d.na);
                }
            }
        }
    }
}

/// The live PPPoE session (engine state: session id, AC, negotiated addresses, LCP state).
static mut PPP: Option<crate::pppoe::Pppoe> = None;
/// Scratch for PPPoE encap/decap (one frame at a time; the WAN path is single-threaded).
static mut PPP_SCRATCH: [u8; 2048] = [0; 2048];

fn ms_now() -> u64 {
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    cntpct().saturating_mul(1000) / f.max(1)
}

/// Snapshot of the PPPoE session for the operator's log:
/// (phase, why, sid, ac_mac, my_ip, peer_ip, dns1, dns2, auth protocol, stats).
pub fn pppoe_info() -> Option<(crate::pppoe::Phase, crate::pppoe::DownWhy, u16, [u8; 6], [u8; 4], [u8; 4], [u8; 4], [u8; 4], u16, crate::pppoe::Stats)> {
    unsafe {
        (*core::ptr::addr_of!(PPP)).as_ref().map(|e| (e.phase, e.why, e.sid, e.ac_mac, e.my_ip, e.peer_ip, e.dns1, e.dns2, e.auth, e.stats))
    }
}

/// The dial in progress (sealed-config live-apply follow-up: the PPPoE dial is a bounded state machine stepped from
/// the AP loop — the engine lives in PPP throughout, so `pppoe_info` / `pppoe_auth_failed` see it while it dials).
static mut DIAL: Option<crate::pppoe::Dial> = None;
static mut DIAL_BUF: [u8; 1600] = [0; 1600];
/// Frames read per `pppoe_dial_poll` (the loop's other work keeps running between polls).
const DIAL_RX_BURST: usize = 8;
/// The overall bound of a dial started from the loop (a live WAN apply, the in-loop retry).
pub const DIAL_LOOP_MS: u64 = 60_000;

fn tx_flush(nic: Nic, tx: &mut crate::pppoe::Tx) {
    for i in 0..tx.n {
        let _ = nic_tx(nic, tx.frame(i));
    }
    tx.clear();
}

/// What one `pppoe_dial_poll` concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialEvent {
    /// No dial in progress.
    Idle,
    Pending,
    /// The session opened: `up` holds the negotiated address (usable now).
    Up,
    /// The dial ended: `auth` = a DEFINITIVE authentication failure (Q5), else out of attempts / budget.
    Failed { auth: bool },
}

/// A dial in progress?
pub fn pppoe_dialing() -> bool {
    unsafe { (*core::ptr::addr_of!(DIAL)).is_some() }
}

/// Start a PPPoE dial WITHOUT waiting: NIC prelude, a fresh engine, PADI out. `out` is reset (not usable until
/// `pppoe_dial_poll` returns `Up`). False = no NIC / no link (the in-loop retry tries again later).
pub fn pppoe_dial_begin(nic: Nic, inet_ip: &[u8; 4], user: &[u8], pass: &[u8], budget_ms: u64, out: &mut UplinkResult) -> bool {
    use crate::pppoe::{Dial, Pppoe, Tx};
    unsafe {
        DIAL = None;
        V6ACQ.on = false;
    }
    *out = UplinkResult::new(nic);
    out.mode = 2;
    if !prelude(nic, inet_ip, out) {
        return false;
    }
    let seed = cntpct();
    let mut eng = Pppoe::new(out.mac, user, pass, seed as u32, (seed >> 11) as u32 ^ 0x5eed_c0de);
    let mut tx = Tx::new();
    let d = Dial::begin(&mut eng, ms_now(), budget_ms, &mut tx);
    tx_flush(nic, &mut tx);
    unsafe {
        PPP = Some(eng);
        DIAL = Some(d);
    }
    true
}

/// A frame read elsewhere (wan_poll while the uplink is down) belongs to the dial in progress.
fn dial_feed(nic: Nic, f: &[u8]) {
    unsafe {
        if let (Some(_), Some(e)) = ((*core::ptr::addr_of!(DIAL)).as_ref(), (*core::ptr::addr_of_mut!(PPP)).as_mut()) {
            let mut tx = crate::pppoe::Tx::new();
            e.rx(f, ms_now(), &mut tx);
            tx_flush(nic, &mut tx);
        }
    }
}

/// Step the dial in progress: at most DIAL_RX_BURST frames into the engine, then its clocks (retransmits, stage
/// budgets, re-dials). Never waits. On `Up` the negotiated address IS the lease (gateway = the PPP peer, next hop =
/// the AC, MSS 1452); IPv6 then follows in the loop (IPV6CP in the engine, RS / DHCPv6-PD by `pppoe_poll`).
pub fn pppoe_dial_poll(up: &mut UplinkResult) -> DialEvent {
    use crate::pppoe::{DialStep, Tx};
    let nic = up.nic;
    unsafe {
        let Some(d) = (*core::ptr::addr_of_mut!(DIAL)).as_mut() else { return DialEvent::Idle };
        let Some(e) = (*core::ptr::addr_of_mut!(PPP)).as_mut() else {
            DIAL = None;
            return DialEvent::Idle;
        };
        let buf = &mut *core::ptr::addr_of_mut!(DIAL_BUF);
        let mut tx = Tx::new();
        for _ in 0..DIAL_RX_BURST {
            let Some(n) = nic_rx(nic, buf) else { break };
            if n >= 14 {
                up.rx_frames += 1;
                e.rx(&buf[..n.min(buf.len())], ms_now(), &mut tx);
                tx_flush(nic, &mut tx);
            }
        }
        let st = d.step(e, ms_now(), &mut tx);
        tx_flush(nic, &mut tx);
        match st {
            DialStep::Pending => DialEvent::Pending,
            DialStep::Open => {
                DIAL = None;
                pppoe_opened(e, up);
                v6acq_arm(30_000);
                DialEvent::Up
            }
            DialStep::AuthFailed => {
                DIAL = None;
                DialEvent::Failed { auth: true }
            }
            DialStep::GaveUp(_) => {
                DIAL = None;
                DialEvent::Failed { auth: false }
            }
        }
    }
}

/// The session is open: its negotiated address is the lease.
fn pppoe_opened(eng: &crate::pppoe::Pppoe, out: &mut UplinkResult) {
    out.dhcp.yiaddr = eng.my_ip;
    out.dhcp.router = eng.peer_ip;
    out.dhcp.dns = if eng.dns1 != [0; 4] { eng.dns1 } else { eng.dns2 };
    out.dhcp.mask = [255; 4];
    out.dhcp.lease = 0;
    out.dhcp.ack_rx = true;
    out.gw_mac = eng.ac_mac;
    out.arp_reply = true; // no ARP on a point-to-point link: the AC is the next hop
    crate::nat::set_mss_limit(crate::pppoe::PPPOE_MSS);
}

/// PPPoE bring-up at BOOT: the same bounded dial (30 s), stepped here with the watchdog petted, then the peer + the
/// internet probe are pinged THROUGH the session and the bounded IPv6 probe runs.
fn pppoe_bringup(nic: Nic, inet_ip: &[u8; 4], user: &[u8], pass: &[u8], out: &mut UplinkResult) {
    use crate::pppoe::Tx;
    if !pppoe_dial_begin(nic, inet_ip, user, pass, 30_000, out) {
        return;
    }
    loop {
        long_step_pet();
        match pppoe_dial_poll(out) {
            DialEvent::Pending => core::hint::spin_loop(),
            DialEvent::Up => break,
            _ => return,
        }
    }
    let Some(eng) = (unsafe { (*core::ptr::addr_of_mut!(PPP)).as_mut() }) else { return };
    let mut tx = Tx::new();
    let mut buf = [0u8; 2048];
    // Ping the PPP peer, then the internet probe, through the session.
    let none = [0u8; 4];
    let mut small = [0u8; 128];
    let mut enc = [0u8; 160];
    for (k, dst) in [(1u16, eng.peer_ip), (2u16, *inet_ip)] {
        let id = 0x4e31u16;
        let n = build_icmp_echo(&mut small, &out.mac, &eng.ac_mac, &eng.my_ip, &dst, id, k);
        let Some(en) = eng.encap_ipv4(&small[..n], &mut enc) else { continue };
        let sent = nic_tx(nic, &enc[..en]);
        if k == 1 { out.gw_ping_tx = sent } else { out.inet_ping_tx = sent }
        let dl = cntpct() + ticks_ms(if k == 1 { WAIT_MS } else { WAIT_MS * 2 });
        let mut next_retx = cntpct() + ticks_ms(RETX_MS);
        let mut dec = [0u8; 2048];
        while cntpct() < dl {
            // Retransmit every second: the AC may still be configuring its side of the link.
            if cntpct() >= next_retx {
                let _ = nic_tx(nic, &enc[..en]);
                next_retx = cntpct() + ticks_ms(RETX_MS);
            }
            let Some(n) = nic_rx(nic, &mut buf) else { continue };
            let n = n.min(buf.len());
            if let Some(dn) = eng.decap_ipv4(&buf[..n], &mut dec) {
                let mut m = [0u8; 6];
                let (mut ttl, mut src) = (0u8, [0u8; 4]);
                if parse_ping_reply(&dec[..dn], &none, id, &mut m, &mut ttl, &mut src) == 2 && src == dst {
                    if k == 1 { out.gw_ping_reply = true; out.gw_ttl = ttl } else { out.inet_ping_reply = true; out.inet_ttl = ttl }
                    break;
                }
            } else {
                eng.rx(&buf[..n], ms_now(), &mut tx); // LCP echo etc. while we wait
                for i in 0..tx.n {
                    let _ = nic_tx(nic, tx.frame(i));
                }
                tx.clear();
            }
        }
    }
    pppoe_v6_probe(nic, eng, out);
}

/// What the WAN v6 probe learned from the ISP (logged by the caller; nothing is configured from it
/// yet — the LAN side follows once we know what the ISP delegates).
#[derive(Clone, Copy, Debug)]
pub struct Wan6 {
    pub ran: bool,
    pub ip6cp_up: bool,
    pub ip6cp_off: bool,
    pub my_iid: [u8; 8],
    pub peer_iid: [u8; 8],
    pub rs_tx: u32,
    pub ra: Option<crate::ip6::Ra>,
    pub dhcp_tx: u32,
    pub dhcp_rx: u32,
    pub advertise: bool,
    pub reply: bool,
    pub status: u16,
    pub pd: Option<([u8; 16], u8, u32)>,
    pub dns: Option<[u8; 16]>,
    pub na: Option<[u8; 16]>,
    pub v6_frames_rx: u32,
    /// Renewal (RFC 8415 §18.2.4): IA_PD T1 (s), the server that delegated, the transaction, when the
    /// last Reply arrived (ms), Renews sent / Replies to them.
    pub t1: u32,
    pub sid: [u8; 64],
    pub sid_len: usize,
    pub xid: u32,
    pub got_ms: u64,
    pub renew_tx: u32,
    pub renew_ok: u32,
    pub last_renew_ms: u64,
}
const WAN6_NONE: Wan6 = Wan6 { ran: false, ip6cp_up: false, ip6cp_off: false, my_iid: [0; 8], peer_iid: [0; 8], rs_tx: 0, ra: None, dhcp_tx: 0, dhcp_rx: 0, advertise: false, reply: false, status: 0, pd: None, dns: None, na: None, v6_frames_rx: 0, t1: 0, sid: [0; 64], sid_len: 0, xid: 0, got_ms: 0, renew_tx: 0, renew_ok: 0, last_renew_ms: 0 };
pub static mut WAN6: Wan6 = WAN6_NONE;

/// IPv6 seen on the LIVE session (whole uptime, not just the 12-s probe): every v6 datagram and every
/// Router Advertisement from the ISP — answers "does Digi ever send an RA?" — plus WAN v6 TX outcomes.
/// [v6 rx, RAs rx, v6 tx ok, v6 tx fail]
pub static mut WAN6_LIVE: [u32; 4] = [0; 4];

/// G17: IPv6 on an Ethernet WAN (DHCP / static) — our link-local and the router learned from its RA.
#[derive(Clone, Copy)]
pub struct Wan6Eth {
    /// A router answered (RA seen): IPv6 egress + ND answering are live.
    pub up: bool,
    pub iid: [u8; 8],
    pub ll: [u8; 16],
    pub router_mac: [u8; 6],
    pub router_ll: [u8; 16],
    /// Neighbor Advertisements / echo replies sent for our link-local.
    pub na_tx: u32,
    pub echo_tx: u32,
}
const WAN6_ETH_NONE: Wan6Eth = Wan6Eth { up: false, iid: [0; 8], ll: [0; 16], router_mac: [0; 6], router_ll: [0; 16], na_tx: 0, echo_tx: 0 };
pub static mut WAN6_ETH: Wan6Eth = WAN6_ETH_NONE;
pub static mut WAN6_FIRST_RA: Option<crate::ip6::Ra> = None;

/// IPv6 over the open PPPoE session — PROBE ONLY (12-s cap, never fatal, IPv4 already works):
/// wait for IPV6CP, Router Solicitation -> Router Advertisement (the WAN /64, M/O flags), then
/// DHCPv6 Solicit with IA_PD (+ Rapid Commit) -> Advertise -> Request -> Reply (the delegated prefix
/// for the LAN, DNS). Results in WAN6 for the [WAN6] log line.
fn pppoe_v6_probe(nic: Nic, eng: &mut crate::pppoe::Pppoe, out: &UplinkResult) {
    use crate::pppoe::Tx;
    v6acq_arm(12_000);
    let cap = ms_now() + 12_000;
    let mut buf = [0u8; 2048];
    let mut tx = Tx::new();
    // Service the engine (LCP echo, IPV6CP) on anything that is not session IPv6; return v6 packets.
    // 1. IPV6CP (it started with IPCP; give it up to 5 s more).
    let dl = ms_now() + 5_000;
    while !eng.ip6_up && !eng.ip6_off && ms_now() < dl.min(cap) {
        match nic_rx(nic, &mut buf) {
            Some(n) if n >= 14 => eng.rx(&buf[..n.min(buf.len())], ms_now(), &mut tx),
            _ => eng.tick(ms_now(), &mut tx),
        }
        tx_flush(nic, &mut tx);
    }
    if !eng.ip6_up {
        let _ = v6acq_tick(nic, eng, out.mac); // records the IPV6CP outcome
        unsafe { V6ACQ.on = false };
        return;
    }
    // 2. RS (every 1.5 s, up to 3) until an RA; 3. DHCPv6 (every 2 s, up to 3 rounds).
    while v6acq_tick(nic, eng, out.mac) && ms_now() < cap {
        let Some(n) = nic_rx(nic, &mut buf) else {
            eng.tick(ms_now(), &mut tx);
            tx_flush(nic, &mut tx);
            continue;
        };
        let n = n.min(buf.len());
        let Some(ip) = eng.decap_ipv6(&buf[..n]) else {
            eng.rx(&buf[..n], ms_now(), &mut tx);
            tx_flush(nic, &mut tx);
            continue;
        };
        let _ = v6acq_rx(ip);
    }
    unsafe { V6ACQ.on = false };
}

/// IPv6 acquisition over an open session (RS -> RA, DHCPv6 Solicit / Request -> Reply with IA_PD), shared by the
/// bounded boot probe and the loop: a dial opened from the AP loop arms it and `pppoe_poll` steps it (sends when due,
/// replies consumed as they arrive) — the loop never waits for IPv6.
struct V6Acq {
    on: bool,
    xid: u32,
    until: u64,
    next_rs: u64,
    next_dhcp: u64,
    sid: [u8; 64],
    sid_len: usize,
    adv_pd: Option<([u8; 16], u8)>,
}
static mut V6ACQ: V6Acq = V6Acq { on: false, xid: 0, until: 0, next_rs: 0, next_dhcp: 0, sid: [0; 64], sid_len: 0, adv_pd: None };

/// Fresh state per dial (peer review COR-M3): a re-dial used to find reply=true from the last session, skip RS /
/// DHCPv6 entirely, and keep advertising the OLD delegated prefix on the LAN.
fn v6acq_arm(for_ms: u64) {
    unsafe {
        WAN6 = WAN6_NONE;
        WAN6.ran = true;
        let now = ms_now();
        V6ACQ = V6Acq { on: true, xid: (cntpct() as u32) & 0x00ff_ffff | 0x0100_0000, until: now + for_ms, next_rs: 0, next_dhcp: 0, sid: [0; 64], sid_len: 0, adv_pd: None };
    }
}

/// Send what is due (RS until an RA, then DHCPv6). False once the acquisition is over (a Reply, IPv6 refused by the
/// peer, or past its time) — it then stays off until the next dial.
fn v6acq_tick(nic: Nic, eng: &crate::pppoe::Pppoe, mac: [u8; 6]) -> bool {
    use crate::ip6;
    let (w, a) = unsafe { (&mut *core::ptr::addr_of_mut!(WAN6), &mut *core::ptr::addr_of_mut!(V6ACQ)) };
    if !a.on {
        return false;
    }
    w.ip6cp_up = eng.ip6_up;
    w.ip6cp_off = eng.ip6_off;
    w.my_iid = eng.my_iid;
    w.peer_iid = eng.peer_iid;
    let now = ms_now();
    if w.reply || eng.ip6_off || now >= a.until {
        a.on = false;
        return false;
    }
    if !eng.ip6_up {
        return true; // IPV6CP still negotiating (the engine's clock runs it)
    }
    let mut pkt = [0u8; 400];
    let mut enc = [0u8; 480];
    if w.ra.is_none() && w.rs_tx < 3 && now >= a.next_rs {
        let n = ip6::build_rs(&eng.my_iid, &mut pkt);
        if let Some(en) = eng.encap_ipv6(&pkt[..n], &mut enc) {
            let _ = nic_tx(nic, &enc[..en]);
            w.rs_tx += 1;
        }
        a.next_rs = now + 1_500;
    }
    if w.dhcp_tx < 6 && now >= a.next_dhcp && (w.ra.is_some() || w.rs_tx >= 3) {
        // Solicit (+Rapid Commit) until an Advertise; then Request for the advertised prefix.
        let iaid = u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]);
        let (msg, pd) = if w.advertise { (ip6::DHCP6_REQUEST, a.adv_pd) } else { (ip6::DHCP6_SOLICIT, None) };
        let n = ip6::build_dhcp6(msg, a.xid, &mac, &eng.my_iid, iaid, &a.sid[..a.sid_len], pd.as_ref().map(|(p, l)| (p, *l)), !w.advertise, &mut pkt);
        if let Some(en) = eng.encap_ipv6(&pkt[..n], &mut enc) {
            let _ = nic_tx(nic, &enc[..en]);
            w.dhcp_tx += 1;
        }
        a.next_dhcp = now + 2_000;
    }
    true
}

/// A session IPv6 packet while acquiring: an RA (recorded; DHCPv6 starts at once) or a DHCPv6 answer to our
/// transaction. True = it was a DHCPv6 answer (consumed).
fn v6acq_rx(ip: &[u8]) -> bool {
    let (w, a) = unsafe { (&mut *core::ptr::addr_of_mut!(WAN6), &mut *core::ptr::addr_of_mut!(V6ACQ)) };
    if !a.on {
        return false;
    }
    w.v6_frames_rx += 1;
    if let Some(ra) = crate::wanparse::ra(ip) {
        if w.ra.is_none() {
            w.ra = Some(ra);
            a.next_dhcp = 0; // DHCPv6 right away
        }
        return false;
    }
    let Some(d) = crate::wanparse::dhcp6(ip, a.xid) else { return false };
    w.dhcp_rx += 1;
    if d.status != 0 {
        w.status = d.status;
    }
    if d.has_dns {
        w.dns = Some(d.dns);
    }
    if d.msg == crate::ip6::DHCP6_ADVERTISE && !w.advertise {
        w.advertise = true;
        a.sid_len = d.sid_len;
        a.sid[..a.sid_len].copy_from_slice(&d.server_id[..a.sid_len]);
        if d.has_pd {
            a.adv_pd = Some((d.prefix, d.plen));
        }
        a.next_dhcp = 0; // Request now
    } else if d.msg == crate::ip6::DHCP6_REPLY {
        w.reply = true;
        w.t1 = d.t1;
        w.sid_len = a.sid_len.max(d.sid_len);
        if d.sid_len > 0 {
            w.sid[..d.sid_len].copy_from_slice(&d.server_id[..d.sid_len]);
            w.sid_len = d.sid_len;
        } else {
            w.sid[..a.sid_len].copy_from_slice(&a.sid[..a.sid_len]);
        }
        w.xid = a.xid;
        w.got_ms = ms_now();
        if d.has_pd {
            w.pd = Some((d.prefix, d.plen, d.valid));
        }
        if d.has_na {
            w.na = Some(d.na);
        }
        a.on = false;
    }
    true
}

/// DHCPv6 prefix-delegation RENEWAL (RFC 8415 §18.2.4; peer review COR-M3): at T1 after the last Reply,
/// send a Renew for the delegated prefix to the server that granted it, repeated at most every 10 s until
/// a Reply refreshes it (pppoe_poll). T1 = 0 (server's choice) -> renew at half the valid lifetime;
/// T1 = infinite (Digi) -> never. Call from the serve loop; cheap when nothing is due.
static mut WAN6_RA_SEEN: bool = false;
static mut WAN6_REPROBE_MS: u64 = 0;
/// Re-probes run after boot (for the heartbeat): (runs, the last one brought IPv6 up).
pub static mut WAN6_REPROBES: (u32, bool) = (0, false);

/// Field self-heal (production phase 3): an Ethernet WAN whose IPv6 did not come up at boot gets the same
/// bounded probe again — but only after a Router Advertisement was SEEN on the WAN (never on a timer: the
/// probe owns WAN RX for 5–12 s, an IPv4-only ISP would see a periodic stall) and at most every 10 min.
/// Returns true when a probe ran. The AP loop renumbers the LAN on its own once `WAN6.pd` appears.
pub fn wan6_reprobe(up: &UplinkResult) -> bool {
    if up.mode == 2 || !up.usable() || unsafe { WAN6_ETH.up } || !unsafe { WAN6_RA_SEEN } {
        return false;
    }
    let now = ms_now();
    let last = unsafe { WAN6_REPROBE_MS };
    if last != 0 && now.wrapping_sub(last) < 600_000 {
        return false;
    }
    unsafe {
        WAN6_REPROBE_MS = now.max(1);
        WAN6_RA_SEEN = false;
    }
    eth_v6_probe(up.nic, up);
    unsafe { WAN6_REPROBES = (WAN6_REPROBES.0 + 1, WAN6_ETH.up) };
    true
}

/// WAN DHCP ACQUISITION without leaving the serve loop (production phase 3, audit 2026-11-10): while the WAN
/// has no lease (ISP outage, cable plugged after boot) the old retry re-ran the whole blocking bring-up every
/// 10 s — DISCOVER + a 5-s wait — so every Wi-Fi client and Mission Control stalled half the time. Now the loop
/// sends DISCOVER / REQUEST / the gateway ARP (re-sent every 4 s / 1 s), `wan_poll` consumes OFFER / ACK / NAK
/// and the gateway's ARP reply; IPv6 then follows the RA-gated `wan6_reprobe`. DHCP mode only.
/// State: 0 idle, 1 discovering, 2 requesting, 3 resolving the gateway.
static mut DORA: (u8, [u8; 4], u64) = (0, [0; 4], 0);
/// (DISCOVERs sent, OFFERs, ACKs, NAKs)
pub static mut DORA_STATS: (u32, u32, u32, u32) = (0, 0, 0, 0);

/// Drive the in-loop DORA one step (cheap when nothing is due). True when the lease just became usable.
pub fn wan_dora_tick(up: &mut UplinkResult) -> bool {
    // sealed-config step 9: a STATIC address is held already — only its gateway is resolved here (state 3)
    if up.mode == 1 && up.dhcp.ack_rx && !up.usable() && unsafe { DORA.0 } != 3 {
        unsafe { DORA = (3, [0; 4], 0) };
    }
    if up.mode > 1 || up.mac == [0; 6] || (up.mode == 1 && unsafe { DORA.0 } != 3) {
        return false;
    }
    if up.usable() {
        unsafe { DORA.0 = 0 };
        return false;
    }
    let now = ms_now();
    let (st, xid, last) = unsafe { DORA };
    let mut pkt = [0u8; 400];
    let none = [0u8; 4];
    match st {
        0 => {
            let x = ((cntpct() as u32) | 1).to_be_bytes();
            up.dhcp.ack_rx = false;
            let n = build_dhcp(&mut pkt, &up.mac, &x, 1, &none, &none);
            let _ = nic_tx(up.nic, &pkt[..n]);
            unsafe {
                DORA = (1, x, now.max(1));
                DORA_STATS.0 += 1;
            }
        }
        1 if now.wrapping_sub(last) >= 4_000 => {
            let n = build_dhcp(&mut pkt, &up.mac, &xid, 1, &none, &none);
            let _ = nic_tx(up.nic, &pkt[..n]);
            unsafe {
                DORA.2 = now;
                DORA_STATS.0 += 1;
            }
        }
        2 if now.wrapping_sub(last) >= 4_000 => unsafe { DORA = (0, [0; 4], now) }, // no ACK: start over
        3 => {
            if up.gw_mac != [0; 6] {
                up.arp_reply = true;
                unsafe { DORA.0 = 0 };
                return true;
            }
            if now.wrapping_sub(last) >= 1_000 {
                let mut small = [0u8; 128];
                let n = build_arp(&mut small, &up.mac, &up.dhcp.yiaddr, &up.dhcp.router);
                let _ = nic_tx(up.nic, &small[..n]);
                unsafe { DORA.2 = now };
            }
        }
        _ => {}
    }
    false
}

/// `wan_poll` (no lease yet): an OFFER / ACK / NAK for the in-loop DORA. Consumed (never handed to the NAT).
fn dora_reply(up: &mut UplinkResult, eth: &[u8]) {
    let (st, xid, _) = unsafe { DORA };
    if st != 1 && st != 2 {
        return;
    }
    let mut d = DhcpResult::new();
    let mt = crate::wanparse::dhcp_reply(eth, &xid, &up.mac, &mut d);
    let now = ms_now();
    match (st, mt) {
        (1, 2) => {
            let mut pkt = [0u8; 400];
            let n = build_dhcp(&mut pkt, &up.mac, &xid, 3, &d.yiaddr, &d.server);
            let _ = nic_tx(up.nic, &pkt[..n]);
            unsafe {
                DORA = (2, xid, now);
                DORA_STATS.1 += 1;
            }
        }
        (2, 5) => {
            up.dhcp.yiaddr = d.yiaddr;
            up.dhcp.server = d.server;
            up.dhcp.router = d.router;
            up.dhcp.mask = d.mask;
            up.dhcp.dns = d.dns;
            up.dhcp.lease = d.lease;
            up.dhcp.ack_rx = true;
            up.gw_mac = [0; 6];
            // announce the lease, then resolve the gateway (its reply refreshes gw_mac in wan_poll)
            let mut small = [0u8; 128];
            let n = build_arp(&mut small, &up.mac, &d.yiaddr, &d.yiaddr);
            let _ = nic_tx(up.nic, &small[..n]);
            let n = build_arp(&mut small, &up.mac, &d.yiaddr, &d.router);
            let _ = nic_tx(up.nic, &small[..n]);
            unsafe {
                DORA = (3, xid, now);
                DORA_STATS.2 += 1;
            }
        }
        (_, 6) => unsafe {
            DORA = (0, [0; 4], now);
            DORA_STATS.3 += 1;
        },
        _ => {}
    }
}

/// WAN IPv4 lease RENEWAL without leaving the serve loop (production phase 3d, audit 2026-11-10). The old
/// renewal re-ran the whole bring-up (DORA + gateway ARP + ping probes + the up-to-12-s IPv6 probe), stalling
/// every Wi-Fi client for seconds at each T1. Now: a REQUEST for the held address is sent from the loop (and
/// re-sent every 5 s), the ACK / NAK is consumed by `wan_poll`, and only a NAK or an unanswered renewal past
/// T2 falls back to the full bring-up (the caller's choice).
static mut RENEW_XID: [u8; 4] = [0; 4];
static mut RENEW_LAST_MS: u64 = 0;
/// (requests sent, ACKs, NAKs)
pub static mut RENEW_STATS: (u32, u32, u32) = (0, 0, 0);
/// Outcome the AP loop collects: 0 = nothing new, 5 = ACK (lease refreshed), 6 = NAK.
static mut RENEW_RESULT: u8 = 0;

/// Send (or re-send, at most every 5 s) a DHCPREQUEST for the address we hold. Cheap when not due.
pub fn wan_renew_tick(up: &UplinkResult) {
    if up.mode != 0 || !up.dhcp.ack_rx {
        return; // static / PPPoE, or no lease to renew
    }
    let now = ms_now();
    unsafe {
        if RENEW_LAST_MS != 0 && now.wrapping_sub(RENEW_LAST_MS) < 5_000 {
            return;
        }
        if RENEW_XID == [0; 4] {
            RENEW_XID = ((cntpct() as u32) | 1).to_be_bytes();
        }
        let mut pkt = [0u8; 400];
        let n = build_dhcp(&mut pkt, &up.mac, &RENEW_XID, 3, &up.dhcp.yiaddr, &up.dhcp.server);
        if nic_tx(up.nic, &pkt[..n]) {
            RENEW_STATS.0 += 1;
        }
        RENEW_LAST_MS = now.max(1);
    }
}

/// The renewal outcome since the last call (0 none, 5 ACK, 6 NAK); resets the renewal state when final.
pub fn wan_renew_take() -> u8 {
    unsafe {
        let r = core::mem::replace(&mut *core::ptr::addr_of_mut!(RENEW_RESULT), 0);
        if r != 0 {
            RENEW_XID = [0; 4];
            RENEW_LAST_MS = 0;
        }
        r
    }
}

/// `wan_poll` hook: a reply to our renewal REQUEST (xid + chaddr matched) updates the lease in place.
fn renew_reply(up: &mut UplinkResult, eth: &[u8]) -> bool {
    let xid = unsafe { RENEW_XID };
    if xid == [0; 4] {
        return false;
    }
    let mut d = DhcpResult::new();
    match crate::wanparse::dhcp_reply(eth, &xid, &up.mac, &mut d) {
        5 if d.yiaddr == up.dhcp.yiaddr => {
            if d.lease > 0 {
                up.dhcp.lease = d.lease;
            }
            if d.router != [0; 4] {
                up.dhcp.router = d.router;
            }
            if d.dns != [0; 4] {
                up.dhcp.dns = d.dns;
            }
            unsafe {
                RENEW_STATS.1 += 1;
                RENEW_RESULT = 5;
            }
            true
        }
        5 | 6 => {
            // a NAK, or an ACK for a different address: the lease is gone — the caller re-runs the bring-up
            unsafe {
                RENEW_STATS.2 += 1;
                RENEW_RESULT = 6;
            }
            true
        }
        _ => false,
    }
}

pub fn wan6_tick(up: &UplinkResult) {
    let eth = up.mode != 2;
    if eth && !unsafe { WAN6_ETH.up } {
        return;
    }
    let w = unsafe { &mut *core::ptr::addr_of_mut!(WAN6) };
    let Some((pfx, plen, valid)) = w.pd else { return };
    // L-01b: a delegation the ISP did not renew ends at its valid lifetime — the LAN must stop advertising it
    if crate::ip6lan::pd_lapsed(ms_now(), w.got_ms, valid) {
        w.pd = None;
        return;
    }
    let t1 = if w.t1 == 0 { valid / 2 } else { w.t1 };
    if t1 == u32::MAX || valid == u32::MAX && w.t1 == 0 || w.sid_len == 0 {
        return;
    }
    let now = ms_now();
    if now.wrapping_sub(w.got_ms) < t1 as u64 * 1000 || (w.last_renew_ms != 0 && now.wrapping_sub(w.last_renew_ms) < 10_000) {
        return;
    }
    if eth {
        let e = unsafe { WAN6_ETH };
        let iaid = u32::from_be_bytes([up.mac[2], up.mac[3], up.mac[4], up.mac[5]]);
        let mut pkt = [0u8; 400];
        let n = crate::ip6::build_dhcp6(crate::ip6::DHCP6_RENEW, w.xid, &up.mac, &e.iid, iaid, &w.sid[..w.sid_len], Some((&pfx, plen)), false, &mut pkt);
        if eth6_tx(up.nic, &up.mac, &crate::wan6eth::MAC_ALL_DHCP, &pkt[..n]) {
            w.renew_tx += 1;
        }
        w.last_renew_ms = now.max(1);
        return;
    }
    unsafe {
        let Some(e) = (*core::ptr::addr_of!(PPP)).as_ref() else { return };
        if !e.ip6_up {
            return;
        }
        let iaid = u32::from_be_bytes([up.mac[2], up.mac[3], up.mac[4], up.mac[5]]);
        let mut pkt = [0u8; 400];
        let n = crate::ip6::build_dhcp6(crate::ip6::DHCP6_RENEW, w.xid, &up.mac, &e.my_iid, iaid, &w.sid[..w.sid_len], Some((&pfx, plen)), false, &mut pkt);
        let sc = &mut *core::ptr::addr_of_mut!(PPP_SCRATCH);
        if let Some(en) = e.encap_ipv6(&pkt[..n], sc) {
            let _ = nic_tx(up.nic, &sc[..en]);
            w.renew_tx += 1;
        }
        w.last_renew_ms = now.max(1);
    }
}

/// Send a bare IPv6 packet into the PPPoE session (the LAN v6 router's forward path). PPPoE only.
pub fn wan_tx6(up: &UplinkResult, ip6: &[u8]) -> bool {
    if up.mode != 2 {
        // G17: Ethernet WAN — to the router learned from its RA.
        let e = unsafe { WAN6_ETH };
        return e.up && eth6_tx(up.nic, &up.mac, &e.router_mac, ip6);
    }
    unsafe {
        let Some(e) = (*core::ptr::addr_of!(PPP)).as_ref() else { return false };
        let sc = &mut *core::ptr::addr_of_mut!(PPP_SCRATCH);
        let ok = match e.encap_ipv6(ip6, sc) {
            Some(n) => nic_tx(up.nic, &sc[..n]),
            None => false,
        };
        WAN6_LIVE[if ok { 2 } else { 3 }] += 1;
        ok
    }
}

/// Send a WAN frame: as-is (DHCP/static), or wrapped in the PPPoE session (PPPoE).
/// WAN transmit failures split by cause: [0] IPv4 packet larger than the PPPoE MTU (1492) — never
/// reached the GEM; [1] the GEM itself did not complete the transmit; [2] IP length of the last
/// too-big packet; [3] last GEM TSR on failure.
pub static mut WAN_TX_DIAG: [u32; 4] = [0; 4];

pub fn wan_tx(up: &UplinkResult, f: &[u8]) -> bool {
    let ok = if up.mode == 2 {
        unsafe {
            let Some(e) = (*core::ptr::addr_of!(PPP)).as_ref() else { return false };
            let sc = &mut *core::ptr::addr_of_mut!(PPP_SCRATCH);
            match e.encap_ipv4(f, sc) {
                Some(n) => {
                    let r = nic_tx(up.nic, &sc[..n]);
                    if !r {
                        WAN_TX_DIAG[1] += 1;
                        WAN_TX_DIAG[3] = gem::tx_err_take();
                    }
                    return r;
                }
                None => {
                    WAN_TX_DIAG[0] += 1;
                    if f.len() >= 18 {
                        WAN_TX_DIAG[2] = u16::from_be_bytes([f[16], f[17]]) as u32;
                    }
                    false
                }
            }
        }
    } else {
        let r = nic_tx(up.nic, f);
        if !r {
            unsafe {
                WAN_TX_DIAG[1] += 1;
                WAN_TX_DIAG[3] = gem::tx_err_take();
            }
        }
        r
    };
    ok
}

/// PPPoE leg of wan_poll: session IPv4 is unwrapped into an Ethernet/IPv4 frame for the NAT;
/// LCP/discovery frames go to the engine (Echo-Reply, PADT/Terminate). A dropped session makes
/// the uplink unusable so the caller's retry path re-dials.
fn pppoe_poll(up: &mut UplinkResult, buf: &mut [u8]) -> WanEvent {
    use crate::pppoe::{Phase, Tx};
    let nic = up.nic;
    let n = match nic_rx(nic, buf) {
        Some(n) if n >= 14 => n.min(buf.len()),
        _ => {
            // Idle: run the keepalive clock (Echo-Request every 10 s, 3 misses => down => re-dial).
            unsafe {
                if let Some(e) = (*core::ptr::addr_of_mut!(PPP)).as_mut() {
                    let mut tx = Tx::new();
                    e.tick(ms_now(), &mut tx);
                    for i in 0..tx.n {
                        let _ = nic_tx(nic, tx.frame(i));
                    }
                    if e.phase == Phase::Down {
                        up.dhcp.ack_rx = false;
                    } else {
                        let _ = v6acq_tick(nic, e, up.mac); // IPv6 after a dial from the loop (cheap when off)
                    }
                }
            }
            return WanEvent::Idle;
        }
    };
    unsafe {
        let Some(e) = (*core::ptr::addr_of_mut!(PPP)).as_mut() else { return WanEvent::Idle };
        let sc = &mut *core::ptr::addr_of_mut!(PPP_SCRATCH);
        if let Some(dn) = e.decap_ipv4(&buf[..n], sc) {
            let k = dn.min(buf.len());
            buf[..k].copy_from_slice(&sc[..k]);
            return WanEvent::Frame(k);
        }
        // Session IPv6 -> an Ethernet/IPv6 frame (dst = us, src = the AC) for the LAN v6 router.
        if let Some(ip6) = e.decap_ipv6(&buf[..n]) {
            WAN6_LIVE[0] += 1;
            if v6acq_rx(ip6) {
                return WanEvent::Idle; // the answer to the in-loop DHCPv6 acquisition
            }
            // A Reply to our Renew: refresh the delegation (and the T1 clock).
            let w = &mut *core::ptr::addr_of_mut!(WAN6);
            if w.pd.is_some() && w.renew_tx > 0 {
                if let Some(d) = crate::wanparse::dhcp6(ip6, w.xid) {
                    if d.msg == crate::ip6::DHCP6_REPLY && d.has_pd && d.status == 0 {
                        w.pd = Some((d.prefix, d.plen, d.valid));
                        w.t1 = d.t1;
                        w.got_ms = ms_now();
                        w.renew_ok += 1;
                        return WanEvent::Idle;
                    }
                }
            }
            if let Some(ra) = crate::wanparse::ra(ip6) {
                WAN6_LIVE[1] += 1;
                if WAN6_FIRST_RA.is_none() {
                    WAN6_FIRST_RA = Some(ra);
                }
            }
            let k = (14 + ip6.len()).min(sc.len());
            sc[0..6].copy_from_slice(&e.mac);
            sc[6..12].copy_from_slice(&e.ac_mac);
            sc[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
            sc[14..k].copy_from_slice(&ip6[..k - 14]);
            let k = k.min(buf.len());
            buf[..k].copy_from_slice(&sc[..k]);
            return WanEvent::Frame(k);
        }
        let mut tx = Tx::new();
        e.rx(&buf[..n], ms_now(), &mut tx);
        for i in 0..tx.n {
            let _ = nic_tx(nic, tx.frame(i));
        }
        if e.phase == Phase::Down {
            up.dhcp.ack_rx = false; // usable() false -> the AP loop re-dials
        }
    }
    WanEvent::Idle
}

/// The management sub-interface as configured now (sealed-config step 9: re-configured live only when it changes).
pub fn mgmt_current() -> Option<hal::MgmtIf> {
    let m = unsafe { (*core::ptr::addr_of!(MGMT)).as_ref()? };
    Some(hal::MgmtIf { vlan: unsafe { MGMT_VLAN }, stat: if m.dhcp.is_some() { None } else { Some((m.ip, m.prefix, m.gw)) } })
}

/// Sealed-config step 9, live WAN change — tear the WAN in force down: an orderly PADT for a PPPoE session (sent
/// with the OLD tags, before the link is re-configured), then the PPP engine, the in-loop DORA / renewal, the IPv6
/// (WAN6 / WAN6_ETH / RA re-probe) and next-hop state are reset. Counters are kept (uptime stats). Never touches the
/// Wi-Fi AP, eth1 or the management sub-interface. Returns the old WAN address (0 = none held), for `nat::flush_wan`.
pub fn wan_teardown(up: &mut UplinkResult) -> [u8; 4] {
    unsafe {
        if let Some(e) = (*core::ptr::addr_of!(PPP)).as_ref() {
            if e.sid != 0 && up.started {
                let mut tx = crate::pppoe::Tx::new();
                e.padt(&mut tx);
                for i in 0..tx.n {
                    let _ = nic_tx(up.nic, tx.frame(i));
                }
            }
        }
        PPP = None;
        DIAL = None;
        V6ACQ.on = false;
        DORA = (0, [0; 4], 0);
        RENEW_XID = [0; 4];
        RENEW_LAST_MS = 0;
        RENEW_RESULT = 0;
        WAN6 = WAN6_NONE;
        WAN6_ETH = WAN6_ETH_NONE;
        WAN6_FIRST_RA = None;
        WAN6_RA_SEEN = false;
        WAN6_REPROBE_MS = 0;
        WAN_NH = [([0; 4], [0; 6], 0); 4];
        WAN_NH_ASKED = [0; 4];
    }
    let old = if up.dhcp.ack_rx { up.dhcp.yiaddr } else { [0; 4] };
    *up = UplinkResult::new(up.nic);
    old
}

/// Sealed-config step 9: start the WAN in `mode` from the AP loop. Nothing blocks: the address is acquired (DHCP) /
/// the gateway resolved (static) by `wan_dora_tick` + `wan_poll` in the loop, and a PPPoE dial is begun here and
/// stepped by the loop (`pppoe_dial_poll`; live-apply follow-up — it used to be the blocking 30-s dial). `up` is the
/// new result.
pub fn wan_start(nic: Nic, inet_ip: &[u8; 4], mode: &hal::WanMode, up: &mut UplinkResult) {
    *up = UplinkResult::new(nic);
    match *mode {
        hal::WanMode::Pppoe { user, user_len, pass, pass_len } => {
            let _ = pppoe_dial_begin(nic, inet_ip, &user[..user_len as usize], &pass[..pass_len as usize], DIAL_LOOP_MS, up);
        }
        hal::WanMode::Dhcp => {
            let _ = prelude(nic, inet_ip, up);
        }
        hal::WanMode::Static { ip, prefix, gw, dns } => {
            up.mode = 1;
            let link = prelude(nic, inet_ip, up);
            up.dhcp.yiaddr = ip;
            up.dhcp.router = gw;
            up.dhcp.dns = dns;
            up.dhcp.mask = (u32::MAX << (32 - prefix as u32)).to_be_bytes();
            up.dhcp.ack_rx = true;
            if link {
                let mut small = [0u8; 128];
                let n = build_arp(&mut small, &up.mac, &ip, &ip);
                up.garp_tx = nic_tx(nic, &small[..n]);
            }
            unsafe { DORA = (3, [0; 4], 0) };
        }
    }
}

/// The PPPoE dial ended on a DEFINITIVE authentication failure (PAP / CHAP rejected, or no protocol in common) —
/// sealed-config Q5: a live apply reverts at once instead of waiting out the trial window.
pub fn pppoe_auth_failed() -> bool {
    unsafe { (*core::ptr::addr_of!(PPP)).as_ref().is_some_and(|e| e.auth_failed()) }
}

/// Common start of every WAN mode: NIC up, link, our MAC, stale ring drained, TX re-armed.
fn prelude(nic: Nic, inet_ip: &[u8; 4], out: &mut UplinkResult) -> bool {
    out.nic = nic;
    out.inet_ip = *inet_ip;
    out.started = nic_ready(nic);
    if !out.started {
        return false;
    }
    out.link = nic_link(nic);
    establish_mac(nic, out);
    out.dhcp.mac = out.mac;
    if !out.link || !out.mac_ok {
        return false;
    }
    drain_ring(nic, out);
    if nic == Nic::End0 {
        // Re-arm the TX ring right before our first frame — exactly what cm5_prod_service
        // does before ITS first transmit (the metal-proven M4 bridge path). Metal 2026-09-11:
        // the P8 diag frames went out fine straight after P8's tx_init, but the first frame
        // sent ~40 s later (after P9/P10) timed out; prod never hit that because it re-inits.
        gem::tx_init();
        let _ = gem::tx_err_take(); // clear any stale latched error
    }
    true
}

pub fn bringup(nic: Nic, inet_ip: &[u8; 4], out: &mut UplinkResult) {
    if !prelude(nic, inet_ip, out) {
        return;
    }
    let mac = out.mac;

    // Per-boot xid from the cycle counter (as wifi_dhcp).
    let xid = (cntpct() as u32).to_be_bytes();
    let none = [0u8; 4];
    let mut pkt = [0u8; 400];

    // --- DISCOVER → OFFER (ours: xid + chaddr + L2 dst matched inside parse_dhcp_reply)
    let n = build_dhcp(&mut pkt, &mac, &xid, 1, &none, &none);
    out.dhcp.discover_tx = nic_tx(nic, &pkt[..n]);
    if !out.dhcp.discover_tx && nic == Nic::End0 {
        // One more try after the timeout path's own TE recovery, with the TSR captured.
        out.tx_err = gem::tx_err_take();
        out.dhcp.discover_tx = nic_tx(nic, &pkt[..n]);
        out.tx_retried = true;
    }
    if !out.dhcp.discover_tx {
        if nic == Nic::End0 && out.tx_err == 0 {
            out.tx_err = gem::tx_err_take();
        }
        return; // the TX primitive never completed
    }
    let disc = pkt;
    out.dhcp.offer_rx = rx_wait(out, &disc[..n], WAIT_MS, |eth, o| crate::wanparse::dhcp_reply(eth, &xid, &mac, &mut o.dhcp) == 2);
    if !out.dhcp.offer_rx {
        return;
    }

    // --- REQUEST → ACK (a NAK ends this round; the caller may retry the whole DORA)
    let yi = out.dhcp.yiaddr;
    let sv = out.dhcp.server;
    let n = build_dhcp(&mut pkt, &mac, &xid, 3, &yi, &sv);
    out.dhcp.request_tx = nic_tx(nic, &pkt[..n]);
    let req = pkt;
    out.dhcp.ack_rx = rx_wait(out, &req[..n], WAIT_MS, |eth, o| {
        let mt = crate::wanparse::dhcp_reply(eth, &xid, &mac, &mut o.dhcp);
        mt == 5 || mt == 6
    }) && !out.dhcp.nak_rx;
    if !out.dhcp.ack_rx {
        return;
    }
    post_lease(nic, inet_ip, out);
}

/// After an address is held (DHCP ACK, or a static configuration): announce it, resolve the
/// gateway, ping the gateway and the internet probe host.
fn post_lease(nic: Nic, inet_ip: &[u8; 4], out: &mut UplinkResult) {
    let mac = out.mac;
    let none = [0u8; 4];

    // Announce the lease (gratuitous ARP request: sender IP == target IP == ours) so the
    // segment's neighbour caches learn END0_MAC before any return traffic.
    let ip = out.dhcp.yiaddr;
    let mut small = [0u8; 128];
    let n = build_arp(&mut small, &mac, &ip, &ip);
    out.garp_tx = nic_tx(nic, &small[..n]);

    // --- ARP the gateway
    let gw = out.dhcp.router;
    if gw == [0; 4] {
        return; // no router option — nothing to route through
    }
    let n = build_arp(&mut small, &mac, &ip, &gw);
    out.arp_tx = nic_tx(nic, &small[..n]);
    let arp = small;
    out.arp_reply = rx_wait(out, &arp[..n], WAIT_MS, |eth, o| {
        let mut m = [0u8; 6];
        let (mut ttl, mut src) = (0u8, [0u8; 4]);
        if parse_ping_reply(eth, &gw, 0, &mut m, &mut ttl, &mut src) == 1 {
            o.gw_mac = m;
            true
        } else {
            false
        }
    });
    if !out.arp_reply {
        return;
    }

    // --- ICMP echo the gateway (on-link L3), then the internet host through it.
    let id = 0x4e30u16; // "N0"
    let gw_mac = out.gw_mac;
    let n = build_icmp_echo(&mut small, &mac, &gw_mac, &ip, &gw, id, 1);
    out.gw_ping_tx = nic_tx(nic, &small[..n]);
    let echo = small;
    out.gw_ping_reply = rx_wait(out, &echo[..n], WAIT_MS, |eth, o| {
        let mut m = [0u8; 6];
        let (mut ttl, mut src) = (0u8, [0u8; 4]);
        if parse_ping_reply(eth, &none, id, &mut m, &mut ttl, &mut src) == 2 && src == gw {
            o.gw_ttl = ttl;
            true
        } else {
            false
        }
    });

    let n = build_icmp_echo(&mut small, &mac, &gw_mac, &ip, inet_ip, id, 2);
    out.inet_ping_tx = nic_tx(nic, &small[..n]);
    let echo = small;
    let want = *inet_ip;
    out.inet_ping_reply = rx_wait(out, &echo[..n], WAIT_MS * 2, |eth, o| {
        let mut m = [0u8; 6];
        let (mut ttl, mut src) = (0u8, [0u8; 4]);
        if parse_ping_reply(eth, &none, id, &mut m, &mut ttl, &mut src) == 2 && src == want {
            o.inet_ttl = ttl;
            true
        } else {
            false
        }
    });
}

/// What one WAN poll produced.
pub enum WanEvent {
    Idle,
    ArpReplied,
    GwRefreshed,
    /// A non-ARP frame of `len` bytes is in the buffer (the NAT inbound path decides).
    Frame(usize),
}

/// WAN service for a leased uplink: read at most one frame off the NIC. Answers an ARP
/// request for our leased IP (the gateway's neighbour-cache probe — unanswered, the
/// fortress marks us FAILED within a minute or two and blackholes the return traffic),
/// refreshes `gw_mac` from any ARP the gateway sends, and hands every other frame back
/// for the NAT inbound path.
pub fn wan_poll(up: &mut UplinkResult, buf: &mut [u8]) -> WanEvent {
    #[cfg(feature = "gem-async-tx")]
    gem::txa::service(); // ADR 0067 E2: reap transmit completions, re-kick an idle transmitter
    if !up.dhcp.ack_rx {
        // Peer review COR-M2: the internet sub-interface is down, but end0 must still be read — the
        // management VLAN (its ARP / ping / replies of `route … via mgmt`, i.e. the failover path)
        // only receives through end0_rx. Internet frames are discarded here (no lease to own them) —
        // except the replies of the in-loop DHCP acquisition.
        let dora = unsafe { DORA.0 } == 1 || unsafe { DORA.0 } == 2;
        let dialing = pppoe_dialing();
        if up.nic == Nic::End0 && (unsafe { MGMT_VLAN } != 0 || dora || dialing) {
            if let Some(n) = nic_rx(up.nic, buf) {
                let n = n.min(buf.len());
                if dora && n >= 42 + 240 && buf[12] == 0x08 && buf[13] == 0x00 {
                    dora_reply(up, &buf[..n]);
                } else if dialing && n >= 14 {
                    dial_feed(up.nic, &buf[..n]); // a PPPoE discovery / session frame of the dial in progress
                }
            }
        }
        return WanEvent::Idle;
    }
    if up.mode == 2 {
        return pppoe_poll(up, buf);
    }
    let nic = up.nic;
    let n = match nic_rx(nic, buf) {
        Some(n) => n.min(buf.len()),
        None => return WanEvent::Idle,
    };
    if n < 14 {
        return WanEvent::Idle;
    }
    // A reply to our in-loop lease renewal (phase 3d) — consumed here, never handed to the NAT.
    if buf[12] == 0x08 && buf[13] == 0x00 && n >= 42 + 240 && buf[23] == 17 && renew_reply(up, &buf[..n]) {
        return WanEvent::Idle;
    }
    // Field self-heal: IPv6 was not up after the boot probe, but a router now advertises on the WAN (an ISP
    // whose RA / DHCPv6 came up late) — note it; the AP loop re-runs the probe (`wan6_reprobe`). Passive on
    // purpose: an ISP without IPv6 never sends an RA, so it never pays for a probe.
    if buf[12] == 0x86 && buf[13] == 0xdd && n >= 14 + 40 && up.mode != 2 && !unsafe { WAN6_ETH.up }
        && buf[20] == 58 && n > 54 && buf[54] == 134 && crate::wanparse::ra(&buf[14..n]).is_some()
    {
        unsafe { WAN6_RA_SEEN = true };
    }
    // G17: IPv6 for us on an Ethernet WAN — ND/echo for our link-local, RA (router move), renew replies.
    if buf[12] == 0x86 && buf[13] == 0xdd && n >= 14 + 40 && unsafe { WAN6_ETH.up } {
        let e = unsafe { &mut *core::ptr::addr_of_mut!(WAN6_ETH) };
        let mut smac = [0u8; 6];
        smac.copy_from_slice(&buf[6..12]);
        // only an ICMPv6 NS (135) or echo request (128) can need an answer: no 1.6 KB buffer for every other frame
        let icmp_ask = buf[20] == 58 && n > 54 && (buf[54] == 135 || buf[54] == 128);
        if icmp_ask {
            let mut ans = [0u8; 1600];
            if let crate::wan6eth::Answer::Reply(k, d) = crate::wan6eth::answer(&buf[14..n], &smac, &e.ll, &up.mac, &mut ans) {
                if eth6_tx(nic, &up.mac, &d, &ans[..k]) {
                    if ans[40] == 136 { e.na_tx += 1 } else { e.echo_tx += 1 }
                }
                return WanEvent::Idle;
            }
        }
        // As the IPv4 gateway (audit A2): an RA from another MAC never moves the router by itself. It only makes
        // us ask who holds the router's address; the solicited answer to our question, within GW_VERIFY_MS, moves it.
        let asked = unsafe { GW6_ASKED_MS };
        if asked != 0 && buf[0..6] == up.mac && ms_now().wrapping_sub(asked) < GW_VERIFY_MS {
            if let Some(m) = router_na_mac(&buf[14..n], &e.router_ll, &e.ll) {
                e.router_mac = m; // confirmed: the known MAC, or a new one after a failover
                unsafe { GW6_ASKED_MS = 0 };
                return WanEvent::Idle;
            }
        }
        if let Some(ra) = crate::wanparse::ra(&buf[14..n]) {
            if ra.router == e.router_ll && smac != e.router_mac {
                unsafe { GW_UNSOLICITED = GW_UNSOLICITED.wrapping_add(1) };
                let now = ms_now();
                if asked == 0 || now.wrapping_sub(asked) >= GW_VERIFY_MS {
                    let mut ns = [0u8; 72];
                    let dmac = router_ns(&e.router_ll, &e.ll, &up.mac, &mut ns);
                    if eth6_tx(nic, &up.mac, &dmac, &ns) {
                        unsafe { GW6_ASKED_MS = now.max(1) };
                    }
                }
            }
            unsafe { WAN6_LIVE[1] += 1 };
            return WanEvent::Idle;
        }
        let w = unsafe { &mut *core::ptr::addr_of_mut!(WAN6) };
        if w.pd.is_some() && w.renew_tx > 0 {
            if let Some(d) = crate::wanparse::dhcp6(&buf[14..n], w.xid) {
                if d.msg == crate::ip6::DHCP6_REPLY && d.has_pd && d.status == 0 {
                    w.pd = Some((d.prefix, d.plen, d.valid));
                    w.t1 = d.t1;
                    w.got_ms = ms_now();
                    w.renew_ok += 1;
                    return WanEvent::Idle;
                }
            }
        }
        unsafe { WAN6_LIVE[0] += 1 };
    }
    if buf[12] != 0x08 || buf[13] != 0x06 {
        return WanEvent::Frame(n);
    }
    if n < 42 {
        return WanEvent::Idle;
    }
    let mac = up.mac;
    let ip = up.dhcp.yiaddr;
    let op = u16::from_be_bytes([buf[20], buf[21]]);
    let mut spa = [0u8; 4];
    spa.copy_from_slice(&buf[28..32]);
    if op == 1 && &buf[38..42] == &ip[..] {
        let mut rmac = [0u8; 6];
        rmac.copy_from_slice(&buf[22..28]);
        let mut reply = [0u8; 64];
        reply[0..6].copy_from_slice(&rmac);
        reply[6..12].copy_from_slice(&mac);
        reply[12] = 0x08;
        reply[13] = 0x06;
        reply[14] = 0x00; reply[15] = 0x01; reply[16] = 0x08; reply[17] = 0x00;
        reply[18] = 6; reply[19] = 4; reply[20] = 0x00; reply[21] = 0x02;
        reply[22..28].copy_from_slice(&mac);
        reply[28..32].copy_from_slice(&ip);
        reply[32..38].copy_from_slice(&rmac);
        reply[38..42].copy_from_slice(&spa);
        if nic_tx(nic, &reply[..60]) {
            return WanEvent::ArpReplied;
        }
        return WanEvent::Idle;
    }
    // Audit A2 (2026-12-09): the gateway MAC used to follow ANY ARP frame naming the router's address (any opcode,
    // any target, promiscuous GEM) - one gratuitous ARP on a shared WAN segment redirected every NATed packet. A
    // different MAC now only triggers our own who-has for the router; the first reply to it, unicast to us, within
    // GW_VERIFY_MS, moves the gateway (a real VRRP/failover answers it). Unsolicited claims are counted, never used.
    if spa == up.dhcp.router && buf[22..28] != up.gw_mac {
        let now = ms_now();
        let asked = unsafe { GW_ASKED_MS };
        if op == 2 && buf[0..6] == mac && asked != 0 && now.wrapping_sub(asked) < GW_VERIFY_MS {
            up.gw_mac.copy_from_slice(&buf[22..28]); // gateway moved (VRRP/failover), confirmed by our own request
            unsafe { GW_ASKED_MS = 0 };
            return WanEvent::GwRefreshed;
        }
        unsafe { GW_UNSOLICITED = GW_UNSOLICITED.wrapping_add(1) };
        if asked == 0 || now.wrapping_sub(asked) >= GW_VERIFY_MS {
            let mut o = [0u8; 64];
            let k = arp_frame(&mut o, 1, &mac, &ip, &[0; 6], &up.dhcp.router, &[0xff; 6]);
            if nic_tx(nic, &o[..k]) {
                unsafe { GW_ASKED_MS = now.max(1) };
            }
        }
        return WanEvent::Idle;
    }
    if spa == up.dhcp.router && op == 2 && buf[0..6] == mac {
        unsafe { GW_ASKED_MS = 0 }; // the gateway confirmed its known MAC
    }
    // A reply to OUR outstanding request for a configured next hop (routes `via wan gw X`, COR-L5).
    // Re-review L2: unsolicited replies are never cached (poisoning), entries age out after 5 min.
    if op == 2 && buf[0..6] == mac && spa != up.dhcp.router && unsafe { WAN_NH_ASKED } == spa {
        let c = unsafe { &mut *core::ptr::addr_of_mut!(WAN_NH) };
        let now = ms_now();
        let k = c.iter().position(|e| e.0 == spa)
            .or_else(|| c.iter().position(|e| e.1 == [0; 6] || now.wrapping_sub(e.2) >= WAN_NH_TTL_MS))
            .unwrap_or_else(|| c.iter().enumerate().min_by_key(|(_, e)| e.2).map(|(i, _)| i).unwrap_or(0));
        let mut g = [0u8; 6];
        g.copy_from_slice(&buf[22..28]);
        c[k] = (spa, g, now.max(1));
        unsafe { WAN_NH_ASKED = [0; 4] };
    }
    WanEvent::Idle
}

/// Audit A2: when we asked the router for its MAC after a frame claimed another one (0 = no question open).
static mut GW_ASKED_MS: u64 = 0;
/// Audit A2: how long the answer to that question is accepted, ms.
const GW_VERIFY_MS: u64 = 3000;
/// Audit A2: ARP frames (and IPv6 RAs) that claimed the gateway's address with another MAC, unsolicited
/// (counted, never used).
static mut GW_UNSOLICITED: u32 = 0;

/// When we asked for the IPv6 router's MAC after an RA came from another one (0 = no question open).
static mut GW6_ASKED_MS: u64 = 0;

/// A Neighbor Solicitation (RFC 4861 §4.3) for the router's link-local, as a bare IPv6 packet. Returns the
/// solicited-node multicast MAC to send it to.
fn router_ns(router: &[u8; 16], ours: &[u8; 16], our_mac: &[u8; 6], out: &mut [u8; 72]) -> [u8; 6] {
    let dst: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, router[13], router[14], router[15]];
    out.fill(0);
    out[0] = 0x60;
    out[5] = 32;
    out[6] = 58;
    out[7] = 255;
    out[8..24].copy_from_slice(ours);
    out[24..40].copy_from_slice(&dst);
    out[40] = 135;
    out[48..64].copy_from_slice(router);
    out[64] = 1; // source link-layer address
    out[65] = 1;
    out[66..72].copy_from_slice(our_mac);
    let c = crate::ip6::l4_csum(ours, &dst, 58, &out[40..72]);
    out[42..44].copy_from_slice(&c.to_be_bytes());
    [0x33, 0x33, 0xff, router[13], router[14], router[15]]
}

/// The router's MAC from a solicited Neighbor Advertisement for its link-local, addressed to ours (hop limit 255 =
/// on-link, checksum checked, target link-layer address option).
fn router_na_mac(ip: &[u8], router: &[u8; 16], ours: &[u8; 16]) -> Option<[u8; 6]> {
    if ip.len() < 72 || ip[0] >> 4 != 6 || ip[6] != 58 || ip[7] != 255 || ip[24..40] != ours[..] {
        return None;
    }
    let plen = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let icmp = ip.get(40..40 + plen).filter(|i| i.len() >= 32)?;
    if icmp[0] != 136 || icmp[1] != 0 || icmp[4] & 0x40 == 0 || icmp[8..24] != router[..] {
        return None;
    }
    let mut src = [0u8; 16];
    src.copy_from_slice(&ip[8..24]);
    if crate::ip6::l4_csum(&src, ours, 58, icmp) != 0 {
        return None;
    }
    let mut o = &icmp[24..];
    while o.len() >= 8 {
        let l = o[1] as usize * 8;
        if l == 0 || l > o.len() {
            return None;
        }
        if o[0] == 2 {
            let mut m = [0u8; 6];
            m.copy_from_slice(&o[2..8]);
            return Some(m);
        }
        o = &o[l..];
    }
    None
}

/// Audit A2: unsolicited gateway-MAC claims seen on the WAN (the console beat's `gw_claims`).
pub fn gw_unsolicited() -> u32 {
    unsafe { GW_UNSOLICITED }
}

/// Next hops on the internet sub-interface other than the default gateway (routes `via wan gw X`).
static mut WAN_NH: [([u8; 4], [u8; 6], u64); 4] = [([0; 4], [0; 6], 0); 4];
static mut WAN_NH_LAST_ARP: u64 = 0;
/// The next hop we last ARPed for (only its reply is cached).
static mut WAN_NH_ASKED: [u8; 4] = [0; 4];
const WAN_NH_TTL_MS: u64 = 300_000;

/// MAC of next hop `gw` on the internet sub-interface (peer review COR-L5: `route … via wan gw X` used to
/// silently ignore X). The default gateway is answered directly; another one from the ARP cache, else an
/// ARP request goes out (at most 1/s) and None is returned (the packet is dropped; TCP retries). PPPoE:
/// point-to-point, every packet goes to the AC — the gateway is meaningless, the AC is returned.
pub fn wan_nexthop(up: &UplinkResult, gw: [u8; 4]) -> Option<[u8; 6]> {
    if up.mode == 2 || gw == up.dhcp.router || gw == [0; 4] {
        return Some(up.gw_mac);
    }
    let c = unsafe { &*core::ptr::addr_of!(WAN_NH) };
    let now = ms_now();
    if let Some(e) = c.iter().find(|e| e.0 == gw && e.1 != [0; 6] && now.wrapping_sub(e.2) < WAN_NH_TTL_MS) {
        return Some(e.1);
    }
    if now.wrapping_sub(unsafe { WAN_NH_LAST_ARP }) >= 1000 {
        unsafe {
            WAN_NH_LAST_ARP = now;
            WAN_NH_ASKED = gw;
        }
        let mut o = [0u8; 64];
        let n = arp_frame(&mut o, 1, &up.mac, &up.dhcp.yiaddr, &[0; 6], &gw, &[0xff; 6]);
        let _ = nic_tx(up.nic, &o[..n]);
    }
    None
}

/// LAN-port status for eth1: program its station address and report the link.
/// heqk is the DHCP SERVER on this port (M-NAT1+), never a client.
pub fn eth1_lan_status() -> (bool, bool, [u8; 6]) {
    if !rtl8111::started() {
        return (false, false, [0; 6]);
    }
    let mac = rtl8111::set_mac(&ETH1_MAC);
    (true, rtl8111::link_up(), mac)
}
