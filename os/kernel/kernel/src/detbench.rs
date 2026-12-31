// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Detection-accuracy benchmark (readiness checklist 4.1): replay a LABELLED frame corpus through the real
//! detection pipeline (`packet::verdict` → the signed rule plane, rate / scan / behavioural tiers, JA4, IOC)
//! with the detectors' clock pinned to each frame's recorded time, and count every alert per rule and per
//! label. Benign-labelled alerts are false positives; per-attack-label alerts give the detection coverage.
//!
//! QEMU only (`--features detbench`): the corpus is a raw virtio disk built on the host by
//! `tools/detbench/pcap2hqdb.py` from pcaps + label rules. Format `HQDB1`:
//!   LBA 0: "HQDB1\0\0\0" | nrec u64 | nlabels u8 | … | label names at byte 64 (16 bytes each, ≤ 28)
//!   LBA 1…: a byte stream of records  ts_us u64 | label u8 | 0 | len u16 | frame[len]
//! Output: `[DETBENCH] …` lines on the console, parsed by `tools/detbench/run.sh` into a report.

use arch_aarch64::virtio_blk::VirtioBlk;
use hal::BlockDev;

const MAX_LABELS: usize = 28; // label names at byte 64, 16 bytes each: 64 + 28 * 16 = 512 (the whole first block)
const MAX_RULES: usize = 64;

struct Reader<'a> {
    dev: &'a VirtioBlk,
    lba: u64,
    sec: [u8; 512],
    off: usize,
    end: u64,
}
impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        if self.off == 512 {
            if self.lba >= self.end {
                return None;
            }
            self.dev.read_block(self.lba, &mut self.sec).ok()?;
            self.lba += 1;
            self.off = 0;
        }
        let b = self.sec[self.off];
        self.off += 1;
        Some(b)
    }
    fn fill(&mut self, out: &mut [u8]) -> Option<()> {
        for b in out.iter_mut() {
            *b = self.byte()?;
        }
        Some(())
    }
}

/// Run the benchmark if a corpus disk is attached. Returns false when there is none.
///
/// Two passes over the same corpus. The first (`[DETBENCH]`, the CI gate) hands every frame to
/// `packet::verdict_lan` / `verdict_wan` directly. The second (`[DETBENCH-AP]`, audit D10) replays through the AP's
/// own entry points, the ones the shipping loop calls: a LAN IPv4 frame goes through `apcore::client4` (lease
/// binding, parse, IDS, Mission Control, station relay, `forward4` with SNAT, exfil accounting and Shield); a LAN
/// ARP or VLAN frame through `lan_ids_first` + `verdict_lan`; a reply from the internet is first rewritten to the
/// WAN address and the port SNAT gave its flow, then goes through `apcore::wan4`; a WAN ARP is consumed by the
/// uplink before any IDS, as on the board. IPv6 goes through `client6` / `wan6` (D10 step 3).
pub fn run() -> bool {
    let Some(dev) = VirtioBlk::open() else { return false };
    let mut h = [0u8; 512];
    if dev.read_block(0, &mut h).is_err() || &h[..8] != b"HQDB1\0\0\0" {
        return false;
    }
    pass(&dev, &h, None);
    let mut ap = ApReplay::new();
    pass(&dev, &h, Some(&mut ap));
    true
}

fn pass(dev: &VirtioBlk, h: &[u8; 512], mut ap: Option<&mut ApReplay>) {
    let sfx = if ap.is_some() { "-AP" } else { "" };
    let nrec = u64::from_le_bytes(h[8..16].try_into().unwrap());
    let nlab = (h[16] as usize).min(MAX_LABELS);
    let label = |i: usize| -> &str {
        let n = &h[64 + i * 16..64 + i * 16 + 16];
        core::str::from_utf8(&n[..n.iter().position(|&c| c == 0).unwrap_or(16)]).unwrap_or("?")
    };
    let mut frames = [0u64; MAX_LABELS];
    let mut drops = [0u64; MAX_LABELS];
    // (rule id, alerts per label)
    let mut rules: [(u16, [u64; MAX_LABELS]); MAX_RULES] = [(0, [0; MAX_LABELS]); MAX_RULES];
    let mut nrules = 0usize;
    // R-M2: DROPPED frames per (rule, verdict class) and label; rule 0 / class 0 = unattributed (no detector fired a
    // DROP for that frame: malformed / segmentation / VM-fault paths)
    let mut dropcls: [(u16, u8, [u64; MAX_LABELS]); MAX_RULES] = [(0, 0, [0; MAX_LABELS]); MAX_RULES];
    let mut ndrop = 0usize;
    // D10: what the AP's own path did with each frame, per label (AP pass only)
    let mut pathc = [[0u64; MAX_LABELS]; NPATH];
    let freq = crate::clock::freq().max(1);
    let mut rd = Reader { dev, lba: 1, sec: [0; 512], off: 512, end: dev.block_count() };
    let mut f = [0u8; 2048];
    let mut evs = [crate::events::Event { ts: 0, src: 0, rule_id: 0, severity: 0, verdict: 0, class: 0, dport: 0, dst: 0, proto: 0, sport: 0 }; 32];
    let mut done = 0u64;
    let mut t0 = 0u64;
    crate::rules::refire_reset();
    crate::behavioral::brute_reset();
    crate::behavioral::exfil_reset();
    crate::behavioral::beacon_reset_for_test();
    crate::rules::arp_binding_reset();
    crate::rules::ra_router_reset();
    crate::ratelimit::VICTIM_SYN.reset();
    crate::ratelimit::REFLECT.reset();
    crate::ratelimit::udp_flood_reset();
    crate::ratelimit::sweep_reset();
    // every pass starts from the same detector state (audit D10: the AP pass runs after the gate pass)
    crate::ratelimit::scan_reset();
    crate::rules::wan_event_reset();
    crate::ratelimit::vflood_reset();
    crate::devbase::reset();
    crate::pairbase::reset();
    for _ in 0..nrec {
        let mut hd = [0u8; 12];
        if rd.fill(&mut hd).is_none() {
            break;
        }
        let ts_us = u64::from_le_bytes(hd[0..8].try_into().unwrap());
        let lab = (hd[8] as usize).min(MAX_LABELS - 1);
        let len = u16::from_le_bytes([hd[10], hd[11]]) as usize;
        if len > f.len() || rd.fill(&mut f[..len]).is_none() {
            break;
        }
        if t0 == 0 {
            t0 = ts_us;
        }
        // replay clock: the corpus starts 1 s after boot-time zero, real spacing preserved
        let rel = ts_us.saturating_sub(t0) + 1_000_000;
        crate::clock::replay_set((rel as u128 * freq as u128 / 1_000_000) as u64);
        frames[lab] += 1;
        crate::rules::LAST_DROP.store(0, core::sync::atomic::Ordering::Relaxed);
        // the corpus carries no ingress port: a frame from a LAN (RFC 1918 / CGNAT) source was captured on the LAN
        // side, so it replays as LAN ingress (rules 1/2/3 observe it); everything else replays as WAN
        let dropped = match ap.as_deref_mut() {
            None => {
                let s4 = crate::net::eth_ipv4_src(&f[..len]);
                let lan_in = s4 != 0 && crate::net::is_lan_v4(s4);
                let v = if lan_in { crate::packet::verdict_lan(&f[..len]) } else { crate::packet::verdict_wan(&f[..len]) };
                v.1 == crate::packet::DROP
            }
            Some(a) => {
                let (path, d) = a.feed(&f[..len], rel / 1000);
                pathc[path][lab] += 1;
                d
            }
        };
        if dropped {
            drops[lab] += 1;
            let ld = crate::rules::LAST_DROP.load(core::sync::atomic::Ordering::Relaxed);
            let key = ((ld >> 8) as u16, (ld & 0xff) as u8);
            let i = match dropcls[..ndrop].iter().position(|d| (d.0, d.1) == key) {
                Some(i) => Some(i),
                None if ndrop < MAX_RULES => {
                    dropcls[ndrop].0 = key.0;
                    dropcls[ndrop].1 = key.1;
                    ndrop += 1;
                    Some(ndrop - 1)
                }
                None => None,
            };
            if let Some(i) = i {
                dropcls[i].2[lab] += 1;
            }
        }
        // the AP's forwarding path: outbound bytes per inside source (exfil, parity G3), LAN -> internet only. The AP
        // pass gets both from `forward4` itself.
        if ap.is_none() && len >= 34 && f[12] == 0x08 && f[13] == 0x00 && f[26..29] == [10, 99, 0] && f[30..33] != [10, 99, 0] {
            let src = u32::from_be_bytes([f[26], f[27], f[28], f[29]]);
            let dst = u32::from_be_bytes([f[30], f[31], f[32], f[33]]);
            let _ = crate::rules::exfil_verdict(src, dst, u16::from_be_bytes([f[16], f[17]]) as u64);
        }
        // the AP's DNS path too (Shield decisions, DGA scoring, IOC domains) — it reports through the same events
        if ap.is_none() {
            let mut dr = [0u8; 600];
            let _ = crate::shield::on_client_frame(&f[..len], &[0x02, 0, 0, 0, 0, 0x01], &mut dr, crate::clock::ticks());
        }
        let n = crate::events::drain(&mut evs);
        for e in &evs[..n] {
            let i = match rules[..nrules].iter().position(|r| r.0 == e.rule_id) {
                Some(i) => i,
                None if nrules < MAX_RULES => {
                    rules[nrules].0 = e.rule_id;
                    nrules += 1;
                    nrules - 1
                }
                None => continue,
            };
            rules[i].1[lab] += 1;
            // DET-01 review: the first 3 hits per rule and label, with the flow that fired (local corpus only)
            if rules[i].1[lab] <= 3 {
                // The frame's own kind decides what identifies it: IPv4 -> the event's tuple; ARP (rule 127 / 102,
                // no IPv4 header) -> sender IP + MAC and target IP; IPv6 (rule 121 rogue RA ...) -> the source MAC.
                // MB 2026-11-13: ARP hits were printed as "IPv6 frame", which hid the proxy-ARP router behind 127.
                let et = if len >= 14 { [f[12], f[13]] } else { [0, 0] };
                let sm = if len >= 12 { [f[6], f[7], f[8], f[9], f[10], f[11]] } else { [0u8; 6] };
                let (a, b) = (e.src.to_be_bytes(), e.dst.to_be_bytes());
                let head = format_args!(" [DETBENCH{}] hit rule={} label={} t={}s ", sfx, e.rule_id, label(lab), rel / 1_000_000);
                match et {
                    [0x08, 0x06] if len >= 42 => arch_aarch64::_print(format_args!(
                        "{}ARP op={} sender={}.{}.{}.{} is-at {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} target={}.{}.{}.{} (eth src {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})\n",
                        head, u16::from_be_bytes([f[20], f[21]]), f[28], f[29], f[30], f[31], f[22], f[23], f[24], f[25], f[26], f[27],
                        f[38], f[39], f[40], f[41], sm[0], sm[1], sm[2], sm[3], sm[4], sm[5])),
                    [0x08, 0x00] => arch_aarch64::_print(format_args!(
                        "{}src={}.{}.{}.{} dst={}.{}.{}.{} dport={}\n", head, a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3], e.dport)),
                    _ => arch_aarch64::_print(format_args!(
                        "{}ethertype={:02x}{:02x} (no IPv4 tuple) eth src {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
                        head, et[0], et[1], sm[0], sm[1], sm[2], sm[3], sm[4], sm[5])),
                }
            }
        }
        done += 1;
    }
    crate::clock::replay_set(0);
    arch_aarch64::_print(format_args!(" [DETBENCH{}] corpus: {} of {} records replayed, {} labels\n", sfx, done, nrec, nlab));
    for l in 0..nlab {
        arch_aarch64::_print(format_args!(" [DETBENCH{}] label={} frames={} drops={}\n", sfx, label(l), frames[l], drops[l]));
    }
    rules[..nrules].sort_unstable_by_key(|r| r.0);
    for r in &rules[..nrules] {
        let info = crate::rulecat::lookup_or_generic(r.0);
        arch_aarch64::_print(format_args!(" [DETBENCH{}] rule={} msg=\"{}\"", sfx, r.0, info.msg));
        for l in 0..nlab {
            arch_aarch64::_print(format_args!(" {}={}", label(l), r.1[l]));
        }
        arch_aarch64::_print(format_args!("\n"));
    }
    // R-M2: what dropped the frames. class: 3/4 rate-limit (under / over), 5 frame drop (signature / L2), 6 confirmed
    // (quarantine); rule=0 class=0 = no detector fired a DROP for the frame (malformed / segmentation / VM fault)
    dropcls[..ndrop].sort_unstable_by_key(|d| (d.0, d.1));
    for d in &dropcls[..ndrop] {
        arch_aarch64::_print(format_args!(" [DETBENCH{}] drop rule={} class={}", sfx, d.0, d.1));
        for l in 0..nlab {
            arch_aarch64::_print(format_args!(" {}={}", label(l), d.2[l]));
        }
        arch_aarch64::_print(format_args!("\n"));
    }
    if ap.is_some() {
        for (pi, name) in PATH_NAMES.iter().enumerate() {
            arch_aarch64::_print(format_args!(" [DETBENCH-AP] path={}", name));
            for l in 0..nlab {
                arch_aarch64::_print(format_args!(" {}={}", label(l), pathc[pi][l]));
            }
            arch_aarch64::_print(format_args!("\n"));
        }
    }
    arch_aarch64::_print(format_args!(" [DETBENCH{}] DONE\n", sfx));
}

// ---- audit D10: the AP's own entry points ----------------------------------------------------------------------

use crate::apcore::{self, Client4, FakeNic, FwdCfg, FwdCounters, RejWin, V6Us, Wan4, WanView};
use arch_aarch64::dhcpd::{ApDhcp, LEASES};
use arch_aarch64::nat::NatStats;
use hal::policy::Policy;

/// What the AP pass did with a frame (one counter per label each).
const PATH_NAMES: [&str; NPATH] = [
    "lan4-bind-drop", "lan4-trunc", "lan4-ids-drop", "lan4-relay", "lan4-forwarded", "lan4-not-sent", "lan4-mc", "lan4-echo",
    "lan-l2-ids", "wan4-ids-drop", "wan4-new", "wan4-deliver", "wan4-other", "wan-arp-consumed", "ap-own-frame", "direct",
    "lan6-ids-drop", "lan6-forwarded", "lan6-other", "wan6-ids-drop", "wan6-new", "wan6-deliver", "wan6-other",
];
const NPATH: usize = 23;
const P_BIND: usize = 0;
const P_TRUNC: usize = 1;
const P_IDS: usize = 2;
const P_RELAY: usize = 3;
const P_FWD: usize = 4;
const P_NOTSENT: usize = 5;
const P_MC: usize = 6;
const P_ECHO: usize = 7;
const P_L2: usize = 8;
const P_WAN_IDS: usize = 9;
const P_WAN_NEW: usize = 10;
const P_WAN_DELIVER: usize = 11;
const P_WAN_OTHER: usize = 12;
const P_WAN_ARP: usize = 13;
const P_OWN: usize = 14;
const P_DIRECT: usize = 15;
const P_LAN6_IDS: usize = 16;
const P_LAN6_FWD: usize = 17;
const P_LAN6_OTHER: usize = 18;
const P_WAN6_IDS: usize = 19;
const P_WAN6_NEW: usize = 20;
const P_WAN6_DELIVER: usize = 21;
const P_WAN6_OTHER: usize = 22;
/// The LAN /64 the replay's IPv6 router serves (prefix delegation 2001:db8:ff00::/56, as `gen-attacks.py` uses).
const PD6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// One SNAT mapping `forward4` made: inside (ip, port) to remote (ip, port) went out from WAN port `w`.
#[derive(Clone, Copy)]
struct Snat {
    ip: u32,
    port: u16,
    rip: u32,
    rport: u16,
    proto: u8,
    w: u16,
}
const SNAT_SLOTS: usize = 4096;

/// The AP's state for the replay: its DHCP leases, policy, NAT counters, a recording NIC, and the SNAT ports the
/// outbound frames got (so a reply can be addressed to the WAN as it would arrive on the board).
struct ApReplay {
    dh: ApDhcp,
    cfg: FwdCfg,
    nic: FakeNic,
    pol: Policy,
    nst: NatStats,
    c: FwdCounters,
    rej: RejWin,
    v6: V6Us,
    /// D10 step 3: the AP's IPv6 router (`client6` / `wan6` entry points).
    v6l: arch_aarch64::ip6lan::V6Lan,
    nbuf: [u8; 2048],
    snat: [Option<Snat>; SNAT_SLOTS],
    rw: [u8; 2048],
}

const AP_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const ETH1_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0xe1];

impl ApReplay {
    fn new() -> Self {
        crate::shield::load_text(b"", b"");
        crate::devpolicy::load_text(b"");
        let wan = WanView { ip: [100, 64, 7, 9], mac: [0x02, 0x77, 0, 0, 0, 0x09], gw_mac: [0x02, 0x77, 0, 0, 0, 0x01], dns: [1, 1, 1, 1] };
        // as the AP does at start-up: its own address and hardware addresses (rule 127, Neuro doc 119)
        crate::ratelimit::set_local_ip(0, u32::from_be_bytes([10, 99, 0, 1]));
        crate::ratelimit::set_local_mac(0, Some(&AP_MAC));
        crate::ratelimit::set_local_mac(1, Some(&ETH1_MAC));
        ApReplay {
            dh: ApDhcp::new(),
            cfg: FwdCfg { our_ip: [10, 99, 0, 1], me: AP_MAC, inside_net: [10, 99, 0] },
            nic: FakeNic { t: 0, wan_up: true, wan, nexthop: None, mgmt: None, wan_ok: true, wan_n: 0, mgmt_n: 0, last: [0; 1600], last_len: 0 },
            pol: Policy::new(),
            nst: NatStats::default(),
            c: FwdCounters::default(),
            rej: RejWin::default(),
            v6: V6Us::default(),
            v6l: {
                let mut l = arch_aarch64::ip6lan::V6Lan::new();
                l.configure(&PD6, 56, u32::MAX, &AP_MAC, None);
                l
            },
            nbuf: [0; 2048],
            snat: [None; SNAT_SLOTS],
            rw: [0; 2048],
        }
    }

    /// A device on the LAN holds a DHCP lease before it sends IPv4 through the AP: give its MAC the address it uses
    /// the first time it is seen. A MAC that later claims another address is not re-leased (the AP's anti-hijack
    /// binding drops that frame, as on the board).
    fn lease(&mut self, mac: &[u8; 6], ip: &[u8; 4], now_s: u64) {
        if self.dh.leases[..self.dh.nleases].iter().any(|l| l.used && l.mac == *mac) || self.dh.nleases >= LEASES {
            return;
        }
        let l = &mut self.dh.leases[self.dh.nleases];
        l.used = true;
        l.mac = *mac;
        l.ip = *ip;
        l.expires = now_s.saturating_add(1 << 40);
        l.first = now_s;
        l.last = now_s;
        self.dh.nleases += 1;
    }

    fn slot(ip: u32, port: u16, rip: u32, rport: u16, proto: u8) -> usize {
        let h = (ip as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (rip as u64).rotate_left(17) ^ ((port as u64) << 32) ^ ((rport as u64) << 48) ^ proto as u64;
        (h.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 52) as usize % SNAT_SLOTS
    }

    /// Remember the WAN port `forward4` gave an outbound TCP/UDP frame (read back from the fake NIC's last send).
    fn note_snat(&mut self, f: &[u8]) {
        let n = &self.nic.last[..self.nic.last_len];
        if f.len() < 38 || n.len() < 38 || !matches!(f[23], 6 | 17) || n[23] != f[23] {
            return;
        }
        let (li, ln) = (14 + ((f[14] & 0x0f) as usize) * 4, 14 + ((n[14] & 0x0f) as usize) * 4);
        if f.len() < li + 4 || n.len() < ln + 4 {
            return;
        }
        let ip = u32::from_be_bytes([f[26], f[27], f[28], f[29]]);
        let rip = u32::from_be_bytes([f[30], f[31], f[32], f[33]]);
        let (port, rport) = (u16::from_be_bytes([f[li], f[li + 1]]), u16::from_be_bytes([f[li + 2], f[li + 3]]));
        let w = u16::from_be_bytes([n[ln], n[ln + 1]]);
        self.snat[Self::slot(ip, port, rip, rport, f[23])] = Some(Snat { ip, port, rip, rport, proto: f[23], w });
    }

    /// A reply from the internet as the LAN capture shows it (to the inside address) becomes the frame the WAN port
    /// receives: to the WAN address and MAC, and to the port SNAT gave the flow (an unsolicited frame keeps its
    /// port). The IPv4 header checksum is recomputed; the L4 checksum is left as captured (no detector checks it).
    fn to_wan(&mut self, f: &[u8]) -> usize {
        let n = f.len().min(self.rw.len());
        self.rw[..n].copy_from_slice(&f[..n]);
        let w = self.nic.wan;
        self.rw[0..6].copy_from_slice(&w.mac);
        self.rw[30..34].copy_from_slice(&w.ip);
        let l4 = 14 + ((f[14] & 0x0f) as usize) * 4;
        if matches!(f[23], 6 | 17) && n >= l4 + 4 {
            let rip = u32::from_be_bytes([f[26], f[27], f[28], f[29]]);
            let ip = u32::from_be_bytes([f[30], f[31], f[32], f[33]]);
            let (rport, port) = (u16::from_be_bytes([f[l4], f[l4 + 1]]), u16::from_be_bytes([f[l4 + 2], f[l4 + 3]]));
            if let Some(m) = self.snat[Self::slot(ip, port, rip, rport, f[23])] {
                if (m.ip, m.port, m.rip, m.rport, m.proto) == (ip, port, rip, rport, f[23]) {
                    self.rw[l4 + 2..l4 + 4].copy_from_slice(&m.w.to_be_bytes());
                }
            }
        }
        self.rw[24] = 0;
        self.rw[25] = 0;
        let ck = hal::inet_csum(&self.rw[14..l4.min(n)], 0);
        self.rw[24..26].copy_from_slice(&ck.to_be_bytes());
        n
    }

    /// One corpus frame through the entry point the AP would use. Returns (path, dropped by a detector or a gate).
    fn feed(&mut self, f: &[u8], now_ms: u64) -> (usize, bool) {
        let now_s = now_ms / 1000;
        self.nic.t = now_ms;
        if f.len() < 14 {
            return (P_DIRECT, crate::packet::verdict_wan(f).1 == crate::packet::DROP);
        }
        match [f[12], f[13]] {
            [0x08, 0x06] if f[6..12] == AP_MAC => (P_OWN, false), // the AP's own ARP: sent by it, not inspected
            // ARP: a station's goes to the AP's L2 gate (PS-13: rules 101/102/110/127 judge it before the responder);
            // the WAN's is consumed by the uplink (gateway MAC learning, audit A2) and never reaches the IDS
            [0x08, 0x06] => {
                // which side sent it, from the sender address; an ARP whose lengths are not Ethernet/IPv4 has no sender
                // address at the usual offset: a station's (malformed ARP is a station attack; the uplink only parses
                // well-formed replies)
                let lan = f.len() < 42 || f[18] != 6 || f[19] != 4 || crate::net::is_lan_v4(u32::from_be_bytes([f[28], f[29], f[30], f[31]]));
                if lan {
                    (P_L2, apcore::lan_l2_ids(f, &self.dh))
                } else {
                    (P_WAN_ARP, false)
                }
            }
            [0x81, 0x00] | [0x88, 0xa8] => (P_L2, apcore::lan_l2_ids(f, &self.dh)),
            [0x08, 0x00] if f.len() >= 34 => {
                let s = [f[26], f[27], f[28], f[29]];
                let d = [f[30], f[31], f[32], f[33]];
                if s == self.cfg.our_ip {
                    return (P_OWN, false); // the AP's own replies (DNS answers, ...) are sent by it, not inspected
                }
                if crate::net::is_lan_v4(u32::from_be_bytes(s)) {
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&f[6..12]);
                    self.lease(&mac, &s, now_s);
                    let r = apcore::client4(f, apcore::WIFI_PORT, now_s, &mut self.dh, &self.cfg, &mut self.pol, &mut self.nst, &mut self.c, &mut self.nbuf, &mut self.nic, &mut |_| true);
                    return match r {
                        Client4::BindDrop => (P_BIND, true),
                        Client4::Trunc => (P_TRUNC, true),
                        Client4::IdsDrop => (P_IDS, true),
                        Client4::Relay => (P_RELAY, false),
                        Client4::ToMc | Client4::McDenied => (P_MC, false),
                        Client4::Echo => (P_ECHO, false),
                        Client4::Forwarded(true) => {
                            self.note_snat(f);
                            (P_FWD, false)
                        }
                        Client4::Forwarded(false) => (P_NOTSENT, false),
                    };
                }
                // from the internet: as the WAN port receives it when it is for the LAN (or the AP), else as captured
                let for_us = crate::net::is_lan_v4(u32::from_be_bytes(d)) || d == self.cfg.our_ip;
                let n = if for_us { self.to_wan(f) } else { 0 };
                let fr: &[u8] = if for_us { &self.rw[..n] } else { f };
                let fr_copy = &mut [0u8; 2048];
                let k = fr.len();
                fr_copy[..k].copy_from_slice(fr);
                match apcore::wan4(&fr_copy[..k], [&AP_MAC, &ETH1_MAC], &self.v6, &mut self.pol, &mut self.rej, &mut self.nst, &mut self.c, &mut self.nbuf, &mut self.nic) {
                    Wan4::IdsDrop => (P_WAN_IDS, true),
                    Wan4::New => (if for_us { P_WAN_NEW } else { P_WAN_OTHER }, false),
                    Wan4::Deliver { .. } => (P_WAN_DELIVER, false),
                    Wan4::Held | Wan4::OutDenied | Wan4::TooBig => (P_WAN_OTHER, false),
                }
            }
            // D10 step 3: IPv6 through the AP's IPv6 entry points: a source in the LAN /64 is a station (`client6`),
            // anything else arrived on the WAN (`wan6`)
            [0x86, 0xdd] if f.len() >= 54 => {
                let dh = &self.dh;
                let lease_of = |m: &[u8; 6]| dh.lease_for(m).map_or(0, u32::from_be_bytes);
                if f[22..30] == PD6[..8] {
                    let r = apcore::client6(f, &mut self.v6l, now_ms, true, &AP_MAC, &mut self.pol, &mut self.c, &mut self.nbuf, &mut self.nic, &lease_of, &mut |_| true);
                    match r {
                        apcore::Client6::IdsDrop => (P_LAN6_IDS, true),
                        apcore::Client6::Forwarded(_) => (P_LAN6_FWD, false),
                        _ => (P_LAN6_OTHER, false),
                    }
                } else {
                    match apcore::wan6(f, &mut self.v6l, now_ms, &mut self.pol, &mut self.c, &mut self.nbuf, &lease_of) {
                        apcore::Wan6::IdsDrop => (P_WAN6_IDS, true),
                        apcore::Wan6::NewInbound => (P_WAN6_NEW, false),
                        apcore::Wan6::Deliver(_) => (P_WAN6_DELIVER, false),
                        _ => (P_WAN6_OTHER, false),
                    }
                }
            }
            // anything else: the direct path
            _ => {
                let s4 = crate::net::eth_ipv4_src(f);
                let lan_in = s4 != 0 && crate::net::is_lan_v4(s4);
                let v = if lan_in { crate::packet::verdict_lan(f) } else { crate::packet::verdict_wan(f) };
                (P_DIRECT, v.1 == crate::packet::DROP)
            }
        }
    }
}
