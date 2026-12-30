// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! IPv6 LAN router for the heqk AP — pure (no MMIO), built on every target so QEMU tests it.
//!
//! The LAN /64 is the first subnet of the prefix the ISP delegated over DHCPv6 (IA_PD). This module:
//! - answers Router Solicitations and sends periodic Router Advertisements (RFC 4861 §6.2): the /64
//!   (on-link + autonomous -> SLAAC), MTU 1492 (the PPPoE path), RDNSS (RFC 8106), our link-layer addr;
//! - answers Neighbor Solicitations for the router's own addresses (link-local and prefix::1);
//! - learns client neighbors (IPv6 -> MAC) from the frames they send — inbound packets are only
//!   delivered to a learned neighbor, and every inbound flow must be a reply to one the LAN started;
//! - FORWARDS without NAT, so it is also the FIREWALL: outbound records the flow; inbound passes only
//!   replies to a recorded flow, plus ICMPv6 errors (RFC 4890 §4.3.1: Destination Unreachable, Packet
//!   Too Big, Time Exceeded, Parameter Problem — PMTU discovery breaks without Packet Too Big). Default
//!   deny for everything else inbound. Hop limit is decremented both ways (<= 1 -> drop).
//!   The kernel loop only plumbs frames: Wi-Fi -> on_lan -> IDS verdict -> PPPoE; PPPoE -> on_wan -> Wi-Fi.

use crate::ip6::{l4_csum, link_local};

pub const NEIGH_N: usize = 64;
/// At most this many live address bindings per station MAC (link-local + stable + temporaries fit).
pub const NEIGH_PER_MAC: usize = 8;
/// A binding seen within this window is ACTIVE and is never evicted for another station.
const NEIGH_ACTIVE_MS: u64 = 300_000; // a phone holds link-local + stable + temporary addresses (peer review SEC-M5)
pub const FLOW_N: usize = 256;
/// Idle timeouts (ms): established flows, and anything else.
const FLOW_IDLE_MS: u64 = 600_000;
/// The idle time by protocol: UDP 5 minutes and ICMPv6 1 minute (RFC 6092 REC-14, REC-19), so that finished DNS and QUIC
/// exchanges do not fill the table.
fn flow_idle_ms(proto: u8) -> u64 {
    match proto {
        17 => 300_000,
        58 => 60_000,
        _ => FLOW_IDLE_MS,
    }
}
const NEIGH_IDLE_MS: u64 = 1_800_000;
pub const LAN_MTU: u32 = 1492;

#[derive(Clone, Copy, Default)]
struct Neigh {
    ip: [u8; 16],
    mac: [u8; 6],
    seen: u64,
}

/// One LAN-initiated flow: (local, remote, proto, local port/id, remote port).
#[derive(Clone, Copy, Default)]
struct Flow {
    local: [u8; 16],
    remote: [u8; 16],
    proto: u8,
    lport: u16,
    rport: u16,
    seen: u64,
    used: bool,
    /// The station that started it: a full table is shared out by station, not by address (it holds several).
    mac: [u8; 6],
}

/// A flow not yet recorded: local, remote, protocol, local port / id, remote port, the station's MAC.
type Pending = ([u8; 16], [u8; 16], u8, u16, u16, [u8; 6]);

/// Largest Echo Request body the router answers (an IPv6 minimum-MTU packet's ICMPv6 payload).
pub const ECHO_MAX: usize = 1280 - 40;

#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub ra_tx: u32,
    pub rs_rx: u32,
    pub na_tx: u32,
    pub out_fwd: u32,
    pub in_fwd: u32,
    pub in_icmp_err: u32,
    pub drop_no_flow: u32,
    pub drop_no_neigh: u32,
    pub drop_hop: u32,
    pub drop_src: u32,
    pub drop_bad: u32,
    pub flow_evict: u32,
    /// Sources refused by SAVI first-come-first-served (another station's address).
    pub savi_refused: u32,
    /// Neighbor Solicitations sent on a cache miss.
    pub ns_tx: u32,
    /// Echo Replies the router sent (ping6 to its link-local or global address).
    pub echo_tx: u32,
    /// F1 (MVP gap plan 2026-12-09): ICMPv6 Time Exceeded / Packet Too Big sent to a LAN client (counted by the
    /// caller once policy and the IDS let the packet through: `LanAction::Error`).
    pub err_tx: u32,
    /// F1: an ICMPv6 error not sent: 20 had gone out in the last second (RFC 4443 §2.4 f).
    pub err_limited: u32,
}

/// PS-38: the largest fixed-size frame `on_lan` / `on_wan` write into the caller's buffer: an RA with prefix, MTU,
/// source link-layer and RDNSS options (Ethernet 14 + IPv6 40 + ICMPv6 16 + 8 + 32 + 8 + 24). NA and NS are smaller.
pub const REPLY_MAX: usize = 14 + 40 + 16 + 8 + 32 + 8 + 24;

pub enum LanAction {
    /// Send this Ethernet frame back on the LAN (RA / NA).
    Reply(usize),
    /// Forward this bare IPv6 packet to the WAN (hop limit already decremented).
    Forward(usize),
    /// F1: an ICMPv6 error (Time Exceeded / Packet Too Big) for the client, built in `out`. The caller sends it (as a
    /// `Reply`) only if the packet's policy and IDS would have let it out, as for IPv4 (review 2026-12-09), and then
    /// counts it in `stats.err_tx`.
    Error(usize),
    Drop,
    /// Not IPv6 for us (caller keeps its other paths).
    Ignore,
}

pub enum WanAction {
    /// Deliver this Ethernet frame to a LAN client.
    Deliver(usize),
    Drop,
    /// Neighbor-cache miss for an admitted packet: `out[..n]` holds a Neighbor Solicitation to send on
    /// the LAN (the packet itself is dropped; its retransmission is delivered once the client answers).
    Solicit(usize),
}

/// Whether a delegated prefix obtained (or last renewed) at `got_ms` with `valid` seconds of lifetime has run out at
/// `now_ms` (L-01b). An infinite lifetime (u32::MAX) never lapses.
pub fn pd_lapsed(now_ms: u64, got_ms: u64, valid: u32) -> bool {
    valid != u32::MAX && now_ms.wrapping_sub(got_ms) >= valid as u64 * 1000
}

pub struct V6Lan {
    pub up: bool,
    /// LAN /64 (only the first 8 bytes matter).
    pub prefix: [u8; 16],
    pub mac: [u8; 6],
    pub ll: [u8; 16],
    pub gua: [u8; 16],
    pub dns: [u8; 16],
    pub has_dns: bool,
    /// MTU advertised to clients: 1492 under PPPoE (the default), the router's RA MTU or 1500 on an
    /// Ethernet WAN (G17.2) — set by the caller before `configure`.
    pub mtu: u32,
    /// Prefix lifetimes advertised to clients (bounded by the delegation).
    valid: u32,
    preferred: u32,
    /// Router lifetime in RAs (s): 1800 while serving; 0 in the final RA that withdraws the prefix (L-01b).
    router_lifetime: u16,
    neigh: [Neigh; NEIGH_N],
    flows: [Flow; FLOW_N],
    pub stats: Stats,
    last_ra_ms: u64,
    ra_burst: u32,
    /// The flow of the last `Forward` — recorded only when the caller `commit`s it (after policy, the
    /// IDS and a successful send). Peer review SEC-M4: recording it inside on_lan let a BLOCKED
    /// outbound SYN open a 10-minute inbound pinhole.
    pending: Option<Pending>,
    /// NS throttle (re-review L1): last NS per target (8 slots) + a global per-second budget.
    ns_last: [([u8; 16], u64); 8],
    ns_win: (u64, u32),
    /// F1: ICMPv6 error budget (second, count).
    err_win: (u64, u32),
}

fn addr(b: &[u8], o: usize) -> [u8; 16] {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[o..o + 16]);
    a
}

fn is_ll(a: &[u8; 16]) -> bool {
    a[0] == 0xfe && a[1] & 0xc0 == 0x80
}

fn is_mc(a: &[u8; 16]) -> bool {
    a[0] == 0xff
}

/// Transport ports of a bare IPv6 packet whose next header is TCP/UDP (no extension headers), or the
/// ICMPv6 echo identifier as both. None for anything else.
fn ports(ip: &[u8]) -> Option<(u8, u16, u16)> {
    let nh = ip[6];
    let l4 = &ip[40..];
    match nh {
        6 | 17 if l4.len() >= 4 => Some((nh, u16::from_be_bytes([l4[0], l4[1]]), u16::from_be_bytes([l4[2], l4[3]]))),
        58 if l4.len() >= 8 && (l4[0] == 128 || l4[0] == 129) => {
            let id = u16::from_be_bytes([l4[4], l4[5]]);
            Some((58, id, id))
        }
        _ => None,
    }
}

impl V6Lan {
    pub const fn new() -> Self {
        V6Lan {
            up: false,
            prefix: [0; 16],
            mac: [0; 6],
            ll: [0; 16],
            gua: [0; 16],
            dns: [0; 16],
            has_dns: false,
            mtu: LAN_MTU,
            valid: 0,
            preferred: 0,
            router_lifetime: 1800,
            neigh: [Neigh { ip: [0; 16], mac: [0; 6], seen: 0 }; NEIGH_N],
            flows: [Flow { local: [0; 16], remote: [0; 16], proto: 0, lport: 0, rport: 0, seen: 0, used: false, mac: [0; 6] }; FLOW_N],
            stats: Stats {
                ra_tx: 0, rs_rx: 0, na_tx: 0, out_fwd: 0, in_fwd: 0, in_icmp_err: 0, drop_no_flow: 0,
                drop_no_neigh: 0, drop_hop: 0, drop_src: 0, drop_bad: 0, flow_evict: 0, savi_refused: 0, ns_tx: 0, echo_tx: 0,
                err_tx: 0, err_limited: 0,
            },
            last_ra_ms: 0,
            ra_burst: 0,
            pending: None,
            ns_last: [([0; 16], 0); 8],
            ns_win: (0, 0),
            err_win: (0, 0),
        }
    }

    /// Number the LAN from a delegated prefix: the first /64 of it (subnet id 0), router = prefix::1.
    pub fn configure(&mut self, pd: &[u8; 16], pd_len: u8, valid: u32, mac: &[u8; 6], dns: Option<&[u8; 16]>) {
        if pd_len > 64 {
            self.up = false;
            return;
        }
        let mut p = [0u8; 16];
        p[..8].copy_from_slice(&pd[..8]);
        self.prefix = p;
        self.mac = *mac;
        self.ll = link_local(&crate::ip6::eui64(mac));
        self.gua = p;
        self.gua[15] = 1;
        if let Some(d) = dns {
            self.dns = *d;
            self.has_dns = true;
        }
        // Advertise bounded lifetimes; an "infinite" delegation still gets refreshed RAs.
        self.valid = valid.min(86_400);
        self.preferred = (valid / 2).min(14_400);
        self.router_lifetime = 1800;
        self.up = true;
        self.ra_burst = 0;
        self.last_ra_ms = 0;
    }

    fn on_link(&self, a: &[u8; 16]) -> bool {
        a[..8] == self.prefix[..8]
    }

    /// Learn / refresh `ip -> mac`. SAVI first-come-first-served (RFC 6620): an address belongs to the
    /// first MAC seen using it while that owner stays active; another MAC sourcing it is a SPOOF
    /// (returns false) — IPv4 has `binding_ok`, IPv6 had nothing (peer review SEC-M5: a Wi-Fi client could
    /// claim a victim's address and steal its return traffic). An idle owner's binding expires.
    fn learn(&mut self, ip: &[u8; 16], mac: &[u8], now: u64) -> bool {
        if !(self.on_link(ip) || is_ll(ip)) {
            return true; // not ours to bind (the forward path refuses off-link sources anyway)
        }
        let live = |n: &Neigh| n.seen != 0 && now.wrapping_sub(n.seen) < NEIGH_IDLE_MS;
        // existing binding for this address
        if let Some(i) = self.neigh.iter().position(|n| n.seen != 0 && n.ip == *ip) {
            let n = self.neigh[i];
            if n.mac[..] != mac[..6] && live(&n) {
                self.stats.savi_refused += 1;
                return false;
            }
            let e = &mut self.neigh[i];
            e.mac.copy_from_slice(&mac[..6]);
            e.seen = now.max(1);
            return true;
        }
        // A NEW binding. Re-review 2026-11-06 H1: one station flooding sources must not evict other
        // stations' live bindings (that let it then CLAIM a victim's address, and SAVI locked the victim out).
        // (1) at most NEIGH_PER_MAC bindings per MAC — over the cap it recycles its OWN oldest;
        // (2) else a free / expired slot; (3) else the oldest binding idle > NEIGH_ACTIVE_MS;
        // (4) else REFUSE the new binding (the table is full of active stations) — never evict them.
        let mine = self.neigh.iter().filter(|n| live(n) && n.mac[..] == mac[..6]).count();
        let slot = if mine >= NEIGH_PER_MAC {
            self.neigh.iter().enumerate().filter(|(_, n)| live(n) && n.mac[..] == mac[..6]).min_by_key(|(_, n)| n.seen).map(|(i, _)| i)
        } else if let Some(i) = self.neigh.iter().position(|n| !live(n)) {
            Some(i)
        } else {
            self.neigh.iter().enumerate().filter(|(_, n)| now.wrapping_sub(n.seen) >= NEIGH_ACTIVE_MS).min_by_key(|(_, n)| n.seen).map(|(i, _)| i)
        };
        let Some(i) = slot else {
            self.stats.savi_refused += 1;
            return false;
        };
        let e = &mut self.neigh[i];
        e.ip = *ip;
        e.mac.copy_from_slice(&mac[..6]);
        e.seen = now.max(1);
        true
    }

    /// A station left (deauth / disassoc): release its address bindings (re-review M1 — a client that
    /// re-joins with a new private MAC must not be refused its own address for 30 min).
    /// The MAC of the LAN station that holds `ip` (SAVI binding table), if known — ADR 0049 D2 device key.
    pub fn mac_of(&self, ip: &[u8; 16]) -> Option<[u8; 6]> {
        self.neigh.iter().find(|n| n.ip == *ip && n.mac != [0; 6]).map(|n| n.mac)
    }

    pub fn forget_mac(&mut self, mac: &[u8; 6]) {
        for n in self.neigh.iter_mut() {
            if n.mac == *mac {
                n.seen = 0;
            }
        }
    }

    /// The AP was restarted (BSS bounce): EVERY station re-associates, so every SAVI binding, neighbour entry and
    /// pinhole is stale — a binding left behind would refuse a re-joining station its own address (or keep a departed
    /// station's address claimed), a pinhole would admit inbound traffic to an address nobody holds. The LAN
    /// numbering is kept; the RA burst restarts so re-joining stations configure at once.
    pub fn forget_all_stations(&mut self) {
        for n in self.neigh.iter_mut() {
            *n = Neigh { ip: [0; 16], mac: [0; 6], seen: 0 };
        }
        for f in self.flows.iter_mut() {
            f.used = false;
        }
        self.pending = None;
        self.ns_last = [([0; 16], 0); 8];
        self.ra_burst = 0;
        self.last_ra_ms = 0;
    }

    /// A Neighbor Solicitation for `target` from the router (to its solicited-node multicast) — sent on a
    /// neighbor-cache miss so an evicted client is re-learned and the next retransmission is delivered.
    pub fn build_ns(&self, target: &[u8; 16], out: &mut [u8]) -> usize {
        let snm: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, target[13], target[14], target[15]];
        let dmac = [0x33, 0x33, 0xff, target[13], target[14], target[15]];
        let il = 32;
        let o = self.icmp_frame(out, &dmac, &self.ll, &snm, il);
        let r = &mut out[o..o + il];
        r.fill(0);
        r[0] = 135;
        r[8..24].copy_from_slice(target);
        r[24] = 1; // source link-layer address
        r[25] = 1;
        r[26..32].copy_from_slice(&self.mac);
        let ll = self.ll;
        Self::finish_icmp(out, &ll, &snm, il)
    }

    fn lookup(&self, ip: &[u8; 16], now: u64) -> Option<[u8; 6]> {
        self.neigh.iter().find(|n| n.seen != 0 && n.ip == *ip && now.wrapping_sub(n.seen) < NEIGH_IDLE_MS).map(|n| n.mac)
    }

    /// The entry to reuse in a full table: the least recently used. While one station holds more than three quarters of
    /// the table it is the least recently used of that station, so no station can push the others out.
    fn flow_victim(&self) -> usize {
        // the only station that can hold more than half (majority vote), then its real count
        let (mut hog, mut votes) = ([0u8; 6], 0usize);
        for f in self.flows.iter() {
            match (votes, f.mac == hog) {
                (0, _) => (hog, votes) = (f.mac, 1),
                (_, true) => votes += 1,
                _ => votes -= 1,
            }
        }
        let over = self.flows.iter().filter(|f| f.mac == hog).count() > FLOW_N * 3 / 4;
        self.flows.iter().enumerate().filter(|(_, f)| !over || f.mac == hog).min_by_key(|(_, f)| f.seen).map_or(0, |(i, _)| i)
    }

    #[allow(clippy::too_many_arguments)]
    fn flow_note(&mut self, local: &[u8; 16], remote: &[u8; 16], proto: u8, lport: u16, rport: u16, mac: &[u8; 6], now: u64) {
        let same = |f: &Flow| f.used && f.local == *local && f.remote == *remote && f.proto == proto && f.lport == lport && f.rport == rport;
        let live = |f: &Flow| f.used && now.wrapping_sub(f.seen) < flow_idle_ms(f.proto);
        // 1. refresh the existing entry; 2. a free or expired slot; 3. `flow_victim`.
        let i = if let Some(i) = self.flows.iter().position(|f| same(f)) {
            i
        } else if let Some(i) = self.flows.iter().position(|f| !live(f)) {
            i
        } else {
            self.stats.flow_evict += 1;
            self.flow_victim()
        };
        self.flows[i] = Flow { local: *local, remote: *remote, proto, lport, rport, seen: now.max(1), used: true, mac: *mac };
    }

    fn flow_match(&mut self, local: &[u8; 16], remote: &[u8; 16], proto: u8, lport: u16, rport: u16, now: u64) -> bool {
        for f in self.flows.iter_mut() {
            if f.used && f.local == *local && f.remote == *remote && f.proto == proto && f.lport == lport && f.rport == rport
                && now.wrapping_sub(f.seen) < flow_idle_ms(proto)
            {
                f.seen = now.max(1);
                return true;
            }
        }
        false
    }

    /// Ethernet + IPv6 header for an ICMPv6 message from `src` to `dst`; returns the ICMPv6 offset.
    fn icmp_frame(&self, out: &mut [u8], dmac: &[u8; 6], src: &[u8; 16], dst: &[u8; 16], icmp_len: usize) -> usize {
        out[0..6].copy_from_slice(dmac);
        out[6..12].copy_from_slice(&self.mac);
        out[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        let ip = &mut out[14..];
        ip[0] = 0x60;
        ip[1..4].copy_from_slice(&[0, 0, 0]);
        ip[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
        ip[6] = 58;
        ip[7] = 255;
        ip[8..24].copy_from_slice(src);
        ip[24..40].copy_from_slice(dst);
        54
    }

    /// F1: an ICMPv6 error (`head` = type, code, checksum placeholder, 4 type-specific bytes) back to the sender of the
    /// LAN packet `ip` (Ethernet frame `f`), from the router's global address (link-local before one is
    /// delegated), quoting as much of the packet as fits in 1280 bytes (RFC 4443 §2.4 c). Never for an ICMPv6 error,
    /// at most 20 a second (§2.4 e, f). The packet itself is dropped either way.
    fn icmp_error(&mut self, f: &[u8], ip: &[u8], head: [u8; 8], now_ms: u64, out: &mut [u8]) -> LanAction {
        if ip[6] == 58 && ip.len() > 40 && ip[40] < 128 {
            return LanAction::Drop;
        }
        let sec = now_ms / 1000;
        if self.err_win.0 != sec {
            self.err_win = (sec, 0);
        }
        if self.err_win.1 >= 20 {
            self.stats.err_limited += 1;
            return LanAction::Drop;
        }
        let q = ip.len().min(1280 - 48).min(out.len().saturating_sub(62));
        if q < 40 {
            return LanAction::Drop;
        }
        self.err_win.1 += 1;
        let from = if self.gua != [0; 16] { self.gua } else { self.ll };
        let to = addr(ip, 8);
        let mut dmac = [0u8; 6];
        dmac.copy_from_slice(&f[6..12]);
        let o = self.icmp_frame(out, &dmac, &from, &to, 8 + q);
        out[o..o + 8].copy_from_slice(&head);
        out[o + 8..o + 8 + q].copy_from_slice(&ip[..q]);
        LanAction::Error(Self::finish_icmp(out, &from, &to, 8 + q))
    }

    fn finish_icmp(out: &mut [u8], src: &[u8; 16], dst: &[u8; 16], icmp_len: usize) -> usize {
        out[56..58].copy_from_slice(&[0, 0]);
        let c = l4_csum(src, dst, 58, &out[54..54 + icmp_len]);
        out[56..58].copy_from_slice(&c.to_be_bytes());
        54 + icmp_len
    }

    /// A Router Advertisement to `dst` (ff02::1 when unsolicited) as an Ethernet frame.
    pub fn build_ra(&mut self, dmac: &[u8; 6], dst: &[u8; 16], out: &mut [u8]) -> usize {
        let has_dns = self.has_dns;
        let il = 16 + 8 + 32 + 8 + if has_dns { 24 } else { 0 };
        let (ll, valid, preferred, prefix, mac, dns) = (self.ll, self.valid, self.preferred, self.prefix, self.mac, self.dns);
        let o = self.icmp_frame(out, dmac, &ll, dst, il);
        let r = &mut out[o..o + il];
        r.fill(0);
        r[0] = 134;
        r[4] = 64; // cur hop limit for clients
        r[5] = 0; // M=0 O=0: SLAAC; DNS via RDNSS
        r[6..8].copy_from_slice(&self.router_lifetime.to_be_bytes()); // router lifetime (0 = withdrawing)
        let mut k = 16;
        // Source link-layer address
        r[k] = 1;
        r[k + 1] = 1;
        r[k + 2..k + 8].copy_from_slice(&mac);
        k += 8;
        // Prefix Information: on-link + autonomous
        r[k] = 3;
        r[k + 1] = 4;
        r[k + 2] = 64;
        r[k + 3] = 0xc0;
        r[k + 4..k + 8].copy_from_slice(&valid.to_be_bytes());
        r[k + 8..k + 12].copy_from_slice(&preferred.to_be_bytes());
        r[k + 16..k + 32].copy_from_slice(&prefix);
        k += 32;
        // MTU
        r[k] = 5;
        r[k + 1] = 1;
        r[k + 4..k + 8].copy_from_slice(&self.mtu.to_be_bytes());
        k += 8;
        if has_dns {
            r[k] = 25; // RDNSS
            r[k + 1] = 3;
            r[k + 4..k + 8].copy_from_slice(&1800u32.to_be_bytes());
            r[k + 8..k + 24].copy_from_slice(&dns);
        }
        self.stats.ra_tx += 1;
        Self::finish_icmp(out, &ll, dst, il)
    }

    /// The delegated prefix is gone (the ISP stopped renewing it, or the WAN went down): one last RA that tells the
    /// clients so — router lifetime 0, prefix valid / preferred 0 (RFC 7084 L-13) — then the LAN stops advertising.
    /// Without it the clients kept a dead prefix (and the AP as default router) until its old lifetime ran out
    /// (LAN assessment L-01b, 2026-11-14). Returns the frame length (0 when nothing was being advertised).
    pub fn withdraw(&mut self, dmac: &[u8; 6], dst: &[u8; 16], out: &mut [u8]) -> usize {
        if !self.up {
            return 0;
        }
        self.valid = 0;
        self.preferred = 0;
        self.router_lifetime = 0;
        let n = self.build_ra(dmac, dst, out);
        self.up = false;
        n
    }

    /// Periodic unsolicited RA: 3 fast ones (4 s apart) after configure, then every 60 s.
    pub fn ra_due(&mut self, now: u64) -> bool {
        if !self.up {
            return false;
        }
        let iv = if self.ra_burst < 3 { 4_000 } else { 60_000 };
        if self.last_ra_ms == 0 || now.wrapping_sub(self.last_ra_ms) >= iv {
            self.last_ra_ms = now.max(1);
            self.ra_burst += 1;
            return true;
        }
        false
    }

    /// One Ethernet frame from a LAN client. `out` receives a reply frame or the IPv6 packet to forward.
    pub fn on_lan(&mut self, f: &[u8], now: u64, out: &mut [u8]) -> LanAction {
        if !self.up || f.len() < 54 || f[12] != 0x86 || f[13] != 0xdd || f[14] >> 4 != 6 {
            return LanAction::Ignore;
        }
        if !hal::dhcpwire::src_ok(&f[6..12]) {
            self.stats.drop_src += 1; // not an address a device can have: nothing learned, answered or forwarded
            return LanAction::Drop;
        }
        let ip = &f[14..];
        let plen = u16::from_be_bytes([ip[4], ip[5]]) as usize;
        // Peer review P1: bound by the caller's output buffer too (an 802.11 MSDU may exceed it). PS-38: and never
        // below the largest fixed-size answer (an RA with RDNSS), which a 16-byte RS would otherwise overrun.
        if 40 + plen > ip.len() || 14 + 40 + plen > out.len() || out.len() < REPLY_MAX {
            self.stats.drop_bad += 1;
            return LanAction::Drop;
        }
        let ip = &ip[..40 + plen];
        let (src, dst) = (addr(ip, 8), addr(ip, 24));
        if src != [0; 16] && !is_mc(&src) && !self.learn(&src, &f[6..12], now) {
            self.stats.drop_src += 1;
            return LanAction::Drop; // SAVI: another station's address
        }
        // ICMPv6 addressed to us / to the link: RS, NS (hop limit 255 = on-link, RFC 4861).
        if ip[6] == 58 && plen >= 8 && (is_mc(&dst) || dst == self.ll || dst == self.gua) {
            if l4_csum(&src, &dst, 58, &ip[40..]) != 0 {
                self.stats.drop_bad += 1;
                return LanAction::Drop;
            }
            let t = ip[40];
            if t == 133 && ip[7] == 255 {
                self.stats.rs_rx += 1;
                let mut dmac = [0u8; 6];
                dmac.copy_from_slice(&f[6..12]);
                let d = if src == [0; 16] { [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] } else { src };
                return LanAction::Reply(self.build_ra(&dmac, &d, out));
            }
            if t == 135 && ip[7] == 255 && plen >= 24 {
                let target = addr(ip, 48);
                if (target == self.ll || target == self.gua) && src != [0; 16] {
                    let mut dmac = [0u8; 6];
                    dmac.copy_from_slice(&f[6..12]);
                    let il = 32;
                    let o = self.icmp_frame(out, &dmac, &target, &src, il);
                    let r = &mut out[o..o + il];
                    r.fill(0);
                    r[0] = 136;
                    r[4] = 0xe0; // Router, Solicited, Override
                    r[8..24].copy_from_slice(&target);
                    r[24] = 2; // Target link-layer address
                    r[25] = 1;
                    r[26..32].copy_from_slice(&self.mac);
                    self.stats.na_tx += 1;
                    return LanAction::Reply(Self::finish_icmp(out, &target, &src, il));
                }
                return LanAction::Drop; // DAD / someone else's address: not ours to answer
            }
            // Echo Request to the router's own unicast address (link-local or global): answered, like IPv4 ping to the
            // AP (Pi LAN assessment 2026-11-14: ping6 to the gateway got nothing). Never to multicast (no amplification).
            if t == 128 && (dst == self.ll || dst == self.gua) && plen <= ECHO_MAX {
                let mut dmac = [0u8; 6];
                dmac.copy_from_slice(&f[6..12]);
                let o = self.icmp_frame(out, &dmac, &dst, &src, plen);
                out[o..o + plen].copy_from_slice(&ip[40..40 + plen]);
                out[o] = 129;
                self.stats.echo_tx += 1;
                return LanAction::Reply(Self::finish_icmp(out, &dst, &src, plen));
            }
            if is_mc(&dst) || dst == self.ll || dst == self.gua {
                return LanAction::Drop; // other ND / oversized echo to the router: not routed
            }
        }
        let special = dst == [0; 16] || dst == { let mut l = [0u8; 16]; l[15] = 1; l } || (dst[..10] == [0u8; 10] && dst[10] == 0xff && dst[11] == 0xff);
        if is_mc(&dst) || is_ll(&dst) || dst == self.gua || self.on_link(&dst) || special {
            return LanAction::Drop; // link-scope / our own /64 / unspecified / loopback / v4-mapped: never to the ISP
        }
        // Forward: only sources from our /64 (anti-spoof), hop limit > 1.
        if !self.on_link(&src) {
            self.stats.drop_src += 1;
            return LanAction::Drop;
        }
        if ip[7] <= 1 {
            self.stats.drop_hop += 1;
            // F1: Time Exceeded, hop limit exceeded in transit (RFC 4443 §3.3): traceroute6's first hop
            return self.icmp_error(f, ip, [3, 0, 0, 0, 0, 0, 0, 0], now, out);
        }
        if 40 + plen > self.mtu as usize {
            // F1: larger than the MTU this router advertises (RFC 4443 §3.2): Packet Too Big, never dropped silently
            self.stats.drop_bad += 1;
            let m = self.mtu.to_be_bytes();
            return self.icmp_error(f, ip, [2, 0, 0, 0, m[0], m[1], m[2], m[3]], now, out);
        }
        self.pending = None;
        if let Some((proto, sp, dp)) = ports(ip) {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&f[6..12]);
            self.pending = Some((src, dst, proto, sp, dp, mac));
        } else if !(ip[6] == 58) {
            // Extension headers / other protocols: no stateful entry possible -> outbound refused
            // (fail-closed; IPv6 TCP/UDP/ICMPv6 cover the client traffic we serve).
            self.stats.drop_bad += 1;
            return LanAction::Drop;
        }
        let n = ip.len();
        out[..n].copy_from_slice(ip);
        out[7] -= 1;
        self.stats.out_fwd += 1;
        LanAction::Forward(n)
    }

    /// Record the flow of the last `Forward` — call only once it was allowed by policy, passed the IDS
    /// and was sent. A no-op otherwise.
    pub fn commit(&mut self, now: u64) {
        if let Some((l, r, p, sp, dp, mac)) = self.pending.take() {
            self.flow_note(&l, &r, p, sp, dp, &mac, now);
        }
    }

    /// One bare IPv6 packet from the WAN. `out` receives the Ethernet frame for the LAN client.
    pub fn on_wan(&mut self, ip: &[u8], now: u64, out: &mut [u8]) -> WanAction {
        if !self.up || ip.len() < 40 || ip[0] >> 4 != 6 {
            return WanAction::Drop;
        }
        let plen = u16::from_be_bytes([ip[4], ip[5]]) as usize;
        // PS-38: `out` also takes the Neighbor Solicitation of a cache miss (fixed size), whatever `plen` is
        if 40 + plen > ip.len() || 14 + 40 + plen > out.len() || out.len() < REPLY_MAX {
            self.stats.drop_bad += 1;
            return WanAction::Drop;
        }
        let ip = &ip[..40 + plen];
        let (src, dst) = (addr(ip, 8), addr(ip, 24));
        if !self.on_link(&dst) || dst == self.gua {
            self.stats.drop_bad += 1;
            return WanAction::Drop;
        }
        if ip[7] <= 1 {
            self.stats.drop_hop += 1;
            return WanAction::Drop;
        }
        // Firewall: a reply to a LAN-initiated flow, or an ICMPv6 error (RFC 4890 §4.3.1).
        let allowed = match ports(ip) {
            Some((proto, sp, dp)) => self.flow_match(&dst, &src, proto, dp, sp, now),
            None => {
                // ICMPv6 error (RFC 4890 §4.3.1) — admitted only when the packet it quotes is one of OUR
                // LAN host's live flows (peer review SEC-M3: any internet host could push type 1-4 to any
                // learned LAN address). Quoted packet = an IPv6 header at ip[48..] whose SOURCE is the LAN
                // host this error is addressed to.
                let q = 48;
                if ip[6] == 58 && plen >= 8 + 40 + 4 && (1..=4).contains(&ip[40]) && ip.len() >= q + 44 && ip[q] >> 4 == 6 {
                    let (qs, qd) = (addr(ip, q + 8), addr(ip, q + 24));
                    let qnh = ip[q + 6];
                    let ql4 = q + 40;
                    let ok = qs == dst && match qnh {
                        6 | 17 => {
                            let (sp, dp) = (u16::from_be_bytes([ip[ql4], ip[ql4 + 1]]), u16::from_be_bytes([ip[ql4 + 2], ip[ql4 + 3]]));
                            self.flow_match(&qs, &qd, qnh, sp, dp, now)
                        }
                        58 if ip.len() >= ql4 + 8 && ip[ql4] == 128 => {
                            let id = u16::from_be_bytes([ip[ql4 + 4], ip[ql4 + 5]]);
                            self.flow_match(&qs, &qd, 58, id, id, now)
                        }
                        _ => false,
                    };
                    if ok {
                        self.stats.in_icmp_err += 1;
                    }
                    ok
                } else {
                    false
                }
            }
        };
        if !allowed {
            self.stats.drop_no_flow += 1;
            return WanAction::Drop;
        }
        let Some(mac) = self.lookup(&dst, now) else {
            self.stats.drop_no_neigh += 1;
            // At most 1 NS per target per second and 20/s in total (multicast at basic rate costs the
            // whole BSS airtime; a download to an evicted client must not become an NS storm).
            if now.wrapping_sub(self.ns_win.0) >= 1000 {
                self.ns_win = (now, 0);
            }
            let recent = self.ns_last.iter().any(|(t, at)| *t == dst && *at != 0 && now.wrapping_sub(*at) < 1000);
            if recent || self.ns_win.1 >= 20 {
                return WanAction::Drop;
            }
            let k = self.ns_last.iter().enumerate().min_by_key(|(_, e)| e.1).map(|(i, _)| i).unwrap_or(0);
            self.ns_last[k] = (dst, now.max(1));
            self.ns_win.1 += 1;
            self.stats.ns_tx += 1;
            return WanAction::Solicit(self.build_ns(&dst, out));
        };
        out[0..6].copy_from_slice(&mac);
        out[6..12].copy_from_slice(&self.mac);
        out[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        out[14..14 + ip.len()].copy_from_slice(ip);
        out[14 + 7] -= 1;
        self.stats.in_fwd += 1;
        WanAction::Deliver(14 + ip.len())
    }
}
