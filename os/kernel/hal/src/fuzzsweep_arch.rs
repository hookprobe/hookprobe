// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! PS-38, part 3: the arch crate's WAN- and LAN-facing IPv6 router (`ip6lan`: SLAAC / ND / RS on the LAN, the
//! stateful inbound filter on the WAN) and the ICMP / TCP reject builder (`reject`), compiled here from their own
//! source files (they need only `hal`). `ip6lan` is driven STATEFULLY: mutated LAN and WAN frames interleave on one
//! router, so neighbour and flow tables fill, evict and are looked up by attacker-shaped bytes.

#![cfg(test)]

#[path = "../../arch-aarch64/src/ip6lan.rs"]
#[allow(dead_code)]
mod ip6lan;
#[path = "../../arch-aarch64/src/reject.rs"]
#[allow(dead_code)]
mod reject;

extern crate std;
use std::vec::Vec;

use super::fuzzsweep::{seal6, sweep, sweep_fix};

const AP_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const STA_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x10];
const PD: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const STA_GUA: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
const REMOTE: [u8; 16] = [0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88];

fn ip6(src: &[u8; 16], dst: &[u8; 16], nh: u8, hop: u8, body: &[u8]) -> Vec<u8> {
    let mut v = std::vec![0x60, 0, 0, 0, (body.len() >> 8) as u8, body.len() as u8, nh, hop];
    v.extend_from_slice(src);
    v.extend_from_slice(dst);
    v.extend_from_slice(body);
    seal6(&mut v);
    v
}

fn eth6(dst: &[u8; 6], src: &[u8; 6], ip: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(dst);
    v.extend_from_slice(src);
    v.extend_from_slice(&[0x86, 0xdd]);
    v.extend_from_slice(ip);
    v
}

/// Re-seal the checksum of an Ethernet-framed IPv6 packet.
fn seal_eth6(b: &mut Vec<u8>) {
    if b.len() > 14 {
        let mut ip = b[14..].to_vec();
        seal6(&mut ip);
        b.truncate(14);
        b.extend_from_slice(&ip);
    }
}

fn tcp(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
    let mut t = std::vec![0u8; 20];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[12] = 5 << 4;
    t[13] = flags;
    t[14] = 0xff;
    t
}

fn lan_seeds() -> Vec<Vec<u8>> {
    let ll: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe, 0, 0, 0x10];
    let all_routers: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let sn: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 0x10];
    let mut ns = std::vec![135u8, 0, 0, 0, 0, 0, 0, 0];
    ns.extend_from_slice(&STA_GUA);
    let mut ns_router = std::vec![135u8, 0, 0, 0, 0, 0, 0, 0];
    ns_router.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    ns_router.extend_from_slice(&[1, 1, 0x02, 0, 0, 0, 0, 0x10]);
    let rs = std::vec![133u8, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0x02, 0, 0, 0, 0, 0x10];
    let mut echo = std::vec![128u8, 0, 0, 0, 0, 1, 0, 1];
    echo.extend_from_slice(&[0xab; 24]);
    std::vec![
        eth6(&AP_MAC, &STA_MAC, &ip6(&STA_GUA, &REMOTE, 6, 64, &tcp(40000, 443, 0x02))),
        eth6(&AP_MAC, &STA_MAC, &ip6(&STA_GUA, &REMOTE, 17, 64, &[0x9c, 0x40, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4])),
        eth6(&[0x33, 0x33, 0, 0, 0, 2], &STA_MAC, &ip6(&ll, &all_routers, 58, 255, &rs)),
        eth6(&[0x33, 0x33, 0xff, 0, 0, 0x10], &STA_MAC, &ip6(&[0; 16], &sn, 58, 255, &ns)),
        eth6(&AP_MAC, &STA_MAC, &ip6(&ll, &[0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 58, 255, &ns_router)),
        eth6(&AP_MAC, &STA_MAC, &ip6(&STA_GUA, &[0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 58, 64, &echo)),
        eth6(&AP_MAC, &STA_MAC, &ip6(&STA_GUA, &REMOTE, 0, 64, &[6, 0, 1, 4, 0, 0, 0, 0, 0x9c, 0x40, 1, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 0xff, 0xff, 0, 0, 0, 0])),
    ]
}

fn wan_seeds() -> Vec<Vec<u8>> {
    let mut too_big = std::vec![2u8, 0, 0, 0, 0, 0, 0x05, 0x00];
    too_big.extend_from_slice(&ip6(&STA_GUA, &REMOTE, 6, 64, &tcp(40000, 443, 0x10)));
    let mut echo = std::vec![128u8, 0, 0, 0, 0, 1, 0, 1];
    echo.extend_from_slice(&[0xcd; 16]);
    std::vec![
        ip6(&REMOTE, &STA_GUA, 6, 57, &tcp(443, 40000, 0x12)),
        ip6(&REMOTE, &STA_GUA, 17, 57, &[0, 53, 0x9c, 0x40, 0, 12, 0, 0, 5, 6, 7, 8]),
        ip6(&REMOTE, &STA_GUA, 58, 57, &too_big),
        ip6(&REMOTE, &[0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 58, 57, &echo),
        ip6(&REMOTE, &STA_GUA, 6, 57, &tcp(443, 40001, 0x02)),
    ]
}

#[test]
fn ps38_arch_ip6lan_stateful() {
    let mut lan = ip6lan::V6Lan::new();
    lan.configure(&PD, 56, 3600, &AP_MAC, Some(&REMOTE));
    // the good path first (positive control): the station's outbound SYN is forwarded, the SYN-ACK comes back to it
    let mut out = std::vec![0u8; 1600];
    let syn = &lan_seeds()[0];
    let fwd = lan.on_lan(syn, 1_000, &mut out);
    lan.commit(1_000); // the loop commits the pending flow after a successful WAN transmit
    let ack = lan.on_wan(&wan_seeds()[0], 1_001, &mut out);
    assert!(matches!(fwd, ip6lan::LanAction::Forward(_)), "control: the station's SYN is forwarded to the WAN");
    assert!(matches!(ack, ip6lan::WanAction::Deliver(_) | ip6lan::WanAction::Solicit(_)), "control: the SYN-ACK is admitted (flow found)");
    let lan_seeds = lan_seeds();
    let wan_seeds = wan_seeds();
    let mut t = 2_000u64;
    let mut small = [0u8; 80];
    let mut big = std::vec![0u8; 1600];
    // one router across both sweeps (state carries over); a long-run time step so flow / neighbour ageing runs too
    sweep_fix("arch ip6lan::on_lan (stateful)", &lan_seeds, seal_eth6, |b| {
        t += 37;
        if matches!(lan.on_lan(b, t, &mut big), ip6lan::LanAction::Forward(_)) {
            lan.commit(t);
        }
        let _ = lan.on_lan(b, t, &mut small);
        let _ = lan.ra_due(t);
    });
    sweep_fix("arch ip6lan::on_wan (stateful)", &wan_seeds, seal6, |b| {
        t += 41;
        let _ = lan.on_wan(b, t, &mut big);
        let _ = lan.on_wan(b, t, &mut small);
        if t % 997 == 0 {
            if matches!(lan.on_lan(&lan_seeds[(t as usize) % lan_seeds.len()], t, &mut big), ip6lan::LanAction::Forward(_)) {
                lan.commit(t);
            }
        }
    });
}

#[test]
fn ps38_arch_reject() {
    let mut v4 = std::vec![0x02, 0, 0, 0, 0, 0x01, 0x02, 0, 0, 0, 0, 0x10, 0x08, 0x00];
    v4.extend_from_slice(&[0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 99, 0, 10, 192, 168, 1, 1]);
    v4.extend_from_slice(&tcp(40000, 22, 0x02));
    let mut v4u = v4.clone();
    v4u[23] = 17;
    let seeds = std::vec![v4, v4u, eth6(&AP_MAC, &STA_MAC, &ip6(&STA_GUA, &[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 6, 64, &tcp(40000, 22, 0x02)))];
    sweep("arch reject::reject4/reject6", &seeds, |b| {
        let mut out = [0u8; 1514];
        let _ = reject::reject4(b, &[10, 99, 0, 1], &AP_MAC, &mut out);
        let _ = reject::reject6(b, &PD, &AP_MAC, &mut out);
        let mut tiny = [0u8; 60];
        let _ = reject::reject4(b, &[10, 99, 0, 1], &AP_MAC, &mut tiny);
        let _ = reject::reject6(b, &PD, &AP_MAC, &mut tiny);
    });
}
