// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! PS-38: the index-panic sweep over every hal parser that reads bytes a peer controls (a station, the WAN, the
//! Wi-Fi firmware, an upload). The kernel builds `panic = "abort"`: one out-of-range index in one of these is a
//! remote reboot. Each parser gets random frames of every length 0..=1600 and, more usefully, mutated copies of a
//! well-formed frame of its own kind (bit flips, byte overwrites, truncation, length fields set to extremes), from a
//! fixed-seed generator so a failure reproduces. A panic fails the test and names the parser, seed and iteration.
//! Host-only (`cargo test`), run by CI g1 with the other hal tests.

#![cfg(test)]

extern crate std;
use std::vec::Vec;

/// The sweep itself must catch a panic (a canary parser that indexes past a length byte).
#[test]
fn ps38_canary_is_caught() {
    let r = std::panic::catch_unwind(|| {
        sweep("canary", &[std::vec![4u8, 1, 2, 3, 4]], |b| {
            if let Some(&n) = b.first() {
                let _ = b[n as usize];
            }
        })
    });
    assert!(r.is_err(), "the sweep did not surface an out-of-range index");
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

/// Mutations per parser group: 40,000 in CI; `PS38_ITERS=2000000 cargo test ps38` for a long local run.
fn iters() -> usize {
    std::env::var("PS38_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(40_000)
}

/// Mutate `seed` into `out`: random truncation or extension, then a few edits; edits favour the extremes
/// (0x00, 0xff, 0x80, small lengths) that break length arithmetic.
fn mutate(r: &mut Rng, seed: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(seed);
    match r.below(6) {
        0 => out.truncate(r.below(seed.len() + 1)),
        1 => {
            for _ in 0..r.below(64) {
                out.push(r.byte());
            }
        }
        _ => {}
    }
    let edits = 1 + r.below(8);
    for _ in 0..edits {
        if out.is_empty() {
            break;
        }
        let i = r.below(out.len());
        out[i] = match r.below(6) {
            0 => 0,
            1 => 0xff,
            2 => 0x80,
            3 => r.below(8) as u8,
            4 => out[i] ^ (1 << r.below(8)),
            _ => r.byte(),
        };
    }
}

/// Drive `f` over random frames and mutated seeds. A panic inside `f` names the case.
pub(crate) fn sweep(name: &str, seeds: &[Vec<u8>], f: impl FnMut(&[u8])) {
    sweep_fix(name, seeds, |_| {}, f)
}

/// As `sweep`, with `fix` applied after every mutation (re-sealing a checksum, so the mutated frame reaches the
/// option walk behind it instead of stopping at the checksum test).
pub(crate) fn sweep_fix(name: &str, seeds: &[Vec<u8>], mut fix: impl FnMut(&mut Vec<u8>), mut f: impl FnMut(&[u8])) {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15 ^ name.len() as u64 ^ (name.as_bytes()[0] as u64) << 32);
    let mut buf = Vec::with_capacity(2048);
    for len in 0..=1600usize {
        buf.clear();
        for _ in 0..len {
            buf.push(r.byte());
        }
        f(&buf);
    }
    if seeds.is_empty() {
        return;
    }
    for it in 0..iters() {
        let s = &seeds[it % seeds.len()];
        mutate(&mut r, s, &mut buf);
        if it % 8 != 0 {
            fix(&mut buf); // every 8th frame keeps its broken checksum
        }
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&buf)));
        if res.is_err() {
            panic!("PS-38: {} panicked at iteration {} on {} bytes: {:02x?}", name, it, buf.len(), &buf[..buf.len().min(96)]);
        }
    }
}

// ---- seed frames ----

/// Re-seal the upper-layer checksum of a bare IPv6 packet (`nh` 58 at offset 2, 17 at offset 6 of the L4 header),
/// over the payload length the parsers use (`min(plen, len - 40)`). Frames too short to carry it are left alone.
pub(crate) fn seal6(b: &mut Vec<u8>) {
    if b.len() < 48 {
        return;
    }
    let off = match b[6] {
        58 => 2,
        17 => 6,
        _ => return,
    };
    let plen = (u16::from_be_bytes([b[4], b[5]]) as usize).min(b.len() - 40);
    if plen < off + 2 {
        return;
    }
    b[40 + off] = 0;
    b[40 + off + 1] = 0;
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&b[8..24]);
    dst.copy_from_slice(&b[24..40]);
    let c = crate::ip6::l4_csum(&src, &dst, b[6], &b[40..40 + plen]);
    let c = if c == 0 { 0xffff } else { c };
    b[40 + off..40 + off + 2].copy_from_slice(&c.to_be_bytes());
}

pub(crate) fn eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&[0xff; 6]);
    v.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x10]);
    v.extend_from_slice(&ethertype.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

pub(crate) fn ipv4_udp(sport: u16, dport: u16, body: &[u8]) -> Vec<u8> {
    let tot = 20 + 8 + body.len();
    let mut v = std::vec![0x45, 0, (tot >> 8) as u8, tot as u8, 0, 0, 0, 0, 64, 17, 0, 0, 10, 99, 0, 10, 10, 99, 0, 1];
    let ul = 8 + body.len();
    v.extend_from_slice(&sport.to_be_bytes());
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&[(ul >> 8) as u8, ul as u8, 0, 0]);
    v.extend_from_slice(body);
    v
}

pub(crate) fn ipv6(nh: u8, body: &[u8]) -> Vec<u8> {
    let mut v = std::vec![0x60, 0, 0, 0, (body.len() >> 8) as u8, body.len() as u8, nh, 255];
    v.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe, 0, 0, 1]);
    v.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    v.extend_from_slice(body);
    v
}

fn dhcp4(op: u8, msgtype: u8) -> Vec<u8> {
    let mut b = std::vec![0u8; 236];
    b[0] = op;
    b[1] = 1;
    b[2] = 6;
    b[4..8].copy_from_slice(&[1, 2, 3, 4]);
    b[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x10]);
    b.extend_from_slice(&[99, 130, 83, 99]);
    b.extend_from_slice(&[53, 1, msgtype, 61, 7, 1, 2, 0, 0, 0, 0, 0x10, 12, 4, b'h', b'o', b's', b't', 50, 4, 10, 99, 0, 10]);
    b.extend_from_slice(&[54, 4, 10, 99, 0, 1, 51, 4, 0, 0, 0x0e, 0x10, 1, 4, 255, 255, 255, 0, 3, 4, 10, 99, 0, 1, 6, 8, 1, 1, 1, 1, 8, 8, 8, 8, 255]);
    b
}

pub(crate) fn ra() -> Vec<u8> {
    let mut b = std::vec![134, 0, 0, 0, 64, 0xc0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0];
    b.extend_from_slice(&[3, 4, 64, 0xc0, 0, 0, 0x0e, 0x10, 0, 0, 0x07, 0x08, 0, 0, 0, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b.extend_from_slice(&[5, 1, 0, 0, 0, 0, 0x05, 0xdc, 1, 1, 0x02, 0, 0, 0, 0, 1, 25, 3, 0, 0, 0, 0, 0x0e, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let mut v = ipv6(58, &b);
    seal6(&mut v);
    v
}

fn dhcp6(msg: u8, xid: u32) -> Vec<u8> {
    let mut b = std::vec![msg, (xid >> 16) as u8, (xid >> 8) as u8, xid as u8];
    b.extend_from_slice(&[0, 2, 0, 10, 0, 3, 0, 1, 0x02, 0, 0, 0, 0, 1]); // server id
    b.extend_from_slice(&[0, 1, 0, 10, 0, 3, 0, 1, 0x02, 0, 0, 0, 0, 0x10]); // client id
    // IA_PD with one IA prefix
    b.extend_from_slice(&[0, 25, 0, 41, 0, 0, 0, 1, 0, 0, 0x0e, 0x10, 0, 0, 0x15, 0x18]);
    b.extend_from_slice(&[0, 26, 0, 25, 0, 0, 0x1c, 0x20, 0, 0, 0x1c, 0x20, 56, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b.extend_from_slice(&[0, 23, 0, 16, 0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88]);
    let mut udp = std::vec![2, 35, 2, 34, ((8 + b.len()) >> 8) as u8, (8 + b.len()) as u8, 0, 0];
    udp.extend_from_slice(&b);
    let mut v = ipv6(17, &udp);
    seal6(&mut v);
    v
}

fn eapol_key_frame() -> Vec<u8> {
    // EAPOL v2 key, RSN descriptor, key info M2 shape, key data with an RSNE
    let rsne = [48u8, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0x80, 0];
    let mut k = std::vec![2u8, 0x01, 0x0a, 0, 16, 0, 0, 0, 0, 0, 0, 0, 1];
    k.extend_from_slice(&[0x11; 32]); // nonce
    k.extend_from_slice(&[0; 16]); // IV
    k.extend_from_slice(&[0; 8]); // RSC
    k.extend_from_slice(&[0; 8]); // reserved
    k.extend_from_slice(&[0x22; 16]); // MIC
    k.extend_from_slice(&(rsne.len() as u16).to_be_bytes());
    k.extend_from_slice(&rsne);
    let mut e = std::vec![2u8, 3, (k.len() >> 8) as u8, k.len() as u8];
    e.extend_from_slice(&k);
    e
}

fn assoc_req() -> Vec<u8> {
    // capability, listen interval, SSID, rates, RSNE (SAE + PMKID list), extended caps
    let mut b = std::vec![0x31, 0x04, 0x0a, 0x00, 0, 4, b't', b'e', b's', b't', 1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24];
    b.extend_from_slice(&[48, 38, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0, 1, 0]);
    b.extend_from_slice(&[0x33; 16]);
    b.extend_from_slice(&[0, 0x0f, 0xac, 6, 127, 8, 0, 0, 0, 0, 0, 0, 0, 0x40]);
    b
}

fn sae_commit() -> Vec<u8> {
    // auth algo 3, seq 1, status 0, group 19, scalar (32), element (64)
    let mut b = std::vec![3u8, 0, 1, 0, 0, 0, 19, 0];
    b.extend_from_slice(&[0x44; 32]);
    b.extend_from_slice(&[0x55; 64]);
    b
}

fn sae_confirm() -> Vec<u8> {
    let mut b = std::vec![3u8, 0, 2, 0, 0, 0, 1, 0];
    b.extend_from_slice(&[0x66; 32]);
    b
}

fn pppoe_disc() -> Vec<u8> {
    let tags: &[u8] = &[0x01, 0x01, 0, 0, 0x01, 0x02, 0, 4, b'a', b'c', b'-', b'1', 0x01, 0x04, 0, 4, 1, 2, 3, 4, 0x01, 0x03, 0, 2, 9, 9];
    let mut p = std::vec![0x11, 0x07, 0, 0, 0, tags.len() as u8];
    p.extend_from_slice(tags);
    eth(0x8863, &p)
}

fn lcp(code: u8) -> Vec<u8> {
    // code, id, len, options: MRU, auth CHAP-MD5, magic
    let opts: &[u8] = &[1, 4, 0x05, 0xd4, 3, 5, 0xc2, 0x23, 5, 5, 6, 0x12, 0x34, 0x56, 0x78];
    let mut v = std::vec![code, 1, 0, (4 + opts.len()) as u8];
    v.extend_from_slice(opts);
    v
}

fn ipcp(code: u8) -> Vec<u8> {
    let opts: &[u8] = &[3, 6, 10, 0, 0, 1, 129, 6, 1, 1, 1, 1, 131, 6, 8, 8, 8, 8];
    let mut v = std::vec![code, 1, 0, (4 + opts.len()) as u8];
    v.extend_from_slice(opts);
    v
}

fn chap() -> Vec<u8> {
    let mut v = std::vec![1u8, 7, 0, 25, 16];
    v.extend_from_slice(&[0x77; 16]);
    v.extend_from_slice(b"isp1");
    v
}

fn ip6cp() -> Vec<u8> {
    std::vec![1u8, 1, 0, 14, 1, 10, 0x02, 0, 0, 0xff, 0xfe, 0, 0, 1]
}

fn mdns_q() -> Vec<u8> {
    let mut q = std::vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(&[4, b'h', b'e', b'q', b'k', 5, b'l', b'o', b'c', b'a', b'l', 0, 0, 1, 0x80, 1]);
    // a compressed second question pointing at the first name
    q[5] = 2;
    q.extend_from_slice(&[0xc0, 12, 0, 255, 0, 1]);
    q
}

fn der_cert() -> Vec<u8> {
    // A minimal nested DER shape: SEQUENCE { SEQUENCE { [0] INTEGER, INTEGER, SEQUENCE OID, SEQUENCE names, SEQUENCE validity } }
    let oid: &[u8] = &[0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let name: &[u8] = &[0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, b'h', b'e', b'q', b'k'];
    let validity: &[u8] = &[0x30, 0x1e, 0x17, 0x0d, b'2', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z', 0x17, 0x0d, b'3', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z'];
    let mut tbs = std::vec![0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01];
    tbs.extend_from_slice(oid);
    tbs.extend_from_slice(name);
    tbs.extend_from_slice(validity);
    tbs.extend_from_slice(name);
    let mut t = std::vec![0x30, tbs.len() as u8];
    t.extend_from_slice(&tbs);
    let mut c = std::vec![0x30, 0x81, (t.len() + oid.len() + 4) as u8];
    c.extend_from_slice(&t);
    c.extend_from_slice(oid);
    c.extend_from_slice(&[0x03, 0x02, 0x00, 0x00]);
    c
}

fn bcdc_reply(reqid: u16) -> Vec<u8> {
    // SDPCM header (12) + BCDC cdc header (16) + payload; chan/doff are passed separately
    let mut f = std::vec![0u8; 12];
    let mut h = std::vec![0u8; 16];
    h[0..4].copy_from_slice(&263u32.to_le_bytes());
    h[4..8].copy_from_slice(&8u32.to_le_bytes());
    h[8..12].copy_from_slice(&((reqid as u32) << 16).to_le_bytes());
    f.extend_from_slice(&h);
    f.extend_from_slice(&[1, 0, 0, 0, 2, 0, 0, 0]);
    f
}

#[test]
fn ps38_dhcp4() {
    let seeds = std::vec![
        eth(0x0800, &ipv4_udp(68, 67, &dhcp4(1, 1))),
        eth(0x0800, &ipv4_udp(68, 67, &dhcp4(1, 3))),
        eth(0x0800, &ipv4_udp(67, 68, &dhcp4(2, 2))),
        eth(0x0800, &ipv4_udp(67, 68, &dhcp4(2, 5))),
    ];
    use crate::dhcpwire as d;
    sweep("dhcpwire::parse_client", &seeds, |b| {
        let _ = d::parse_client(b);
    });
    sweep("dhcpwire::client_identity", &seeds, |b| {
        let _ = d::client_identity(b);
    });
    sweep("dhcpwire::parse_client_dhcp", &seeds, |b| {
        let (mut m, mut x, mut ip) = ([0u8; 6], [0u8; 4], [0u8; 4]);
        let _ = d::parse_client_dhcp(b, &mut m, &mut x, &mut ip);
    });
    sweep("dhcpwire::dhcp_reply_facts", &seeds, |b| {
        let _ = d::dhcp_reply_facts(b, &[1, 2, 3, 4], &[0x02, 0, 0, 0, 0, 0x10]);
    });
    sweep("dhcpwire::parse_dhcp_reply", &seeds, |b| {
        let mut out = d::DhcpResult::default();
        let _ = d::parse_dhcp_reply(b, &[1, 2, 3, 4], &[0x02, 0, 0, 0, 0, 0x10], &mut out);
    });
    sweep("dhcpwire::clean", &seeds, |b| {
        let mut dst = [0u8; 64];
        let _ = d::clean(b, &mut dst);
        let _ = d::clean(b, &mut []);
    });
}

#[test]
fn ps38_ip6() {
    let seeds = std::vec![ra(), dhcp6(2, 0x00ab_cdef), dhcp6(7, 0x00ab_cdef)];
    sweep_fix("ip6::parse_ra", &seeds, seal6, |b| {
        let _ = crate::ip6::parse_ra(b);
    });
    sweep_fix("ip6::parse_dhcp6", &seeds, seal6, |b| {
        let _ = crate::ip6::parse_dhcp6(b, 0x00ab_cdef);
    });
    sweep("ip6::l4_csum", &seeds, |b| {
        let _ = crate::ip6::l4_csum(&[0; 16], &[1; 16], 17, b);
    });
}

#[test]
fn ps38_policy_frames() {
    let seeds = std::vec![
        eth(0x0800, &ipv4_udp(5353, 53, &[0; 12])),
        eth(0x86dd, &dhcp6(1, 1)[..]),
        {
            let mut v = std::vec![0xff; 12];
            v.extend_from_slice(&[0x88, 0xa8, 0, 100, 0x81, 0, 0, 10, 0x08, 0]);
            v.extend_from_slice(&ipv4_udp(1, 2, &[0; 8]));
            v
        },
    ];
    sweep("policy::facts", &seeds, |b| {
        let _ = crate::policy::facts(b);
    });
    sweep("policy::rx_tags", &seeds, |b| {
        let _ = crate::policy::rx_tags(b);
    });
    let txt = std::vec![b"10.99.0.0/24".to_vec(), b"2001:db8::1".to_vec(), b"fe80::1%3".to_vec(), b"::ffff:1.2.3.4".to_vec()];
    sweep("policy::parse_addr/prefix/v6", &txt, |b| {
        let _ = crate::policy::parse_addr(b);
        let _ = crate::policy::parse_prefix(b);
        let _ = crate::policy::parse_v6(b);
    });
}

#[test]
fn ps38_wpa_eapol() {
    // the Ethernet frame (eapol_key) and the bare 802.1X frame (m2_mfpc, the authenticator)
    let seeds = std::vec![eth(0x888e, &eapol_key_frame()), eapol_key_frame()];
    sweep("eapolwire::eapol_key", &seeds, |b| {
        let _ = crate::eapolwire::eapol_key(b, &[0x02, 0, 0, 0, 0, 0x10], false, 1);
        let _ = crate::eapolwire::eapol_key(b, &[0x02, 0, 0, 0, 0, 0x10], true, 1);
    });
    sweep("eapolwire::m2_mfpc", &seeds, |b| {
        for off in [0usize, 4, 95, 99, usize::MAX / 2] {
            let _ = crate::eapolwire::m2_mfpc(b, off);
        }
    });
    sweep("wpaauth::on_m2/on_m4/mic_ok", &seeds, |b| {
        let _ = crate::wpaauth::on_m2(&[1; 32], &[2; 6], &[3; 6], &[4; 32], false, b);
        let _ = crate::wpaauth::on_m2(&[1; 32], &[2; 6], &[3; 6], &[4; 32], true, b);
        let _ = crate::wpaauth::on_m4(&[5; 16], false, b);
        let _ = crate::wpaauth::mic_ok(&[5; 16], b, true);
    });
}

#[test]
fn ps38_wifi_mgmt() {
    let seeds = std::vec![assoc_req()];
    sweep("rsnassoc::assoc_rsn/find_rsne/rsne_body", &seeds, |b| {
        let _ = crate::rsnassoc::assoc_rsn(b);
        let _ = crate::rsnassoc::find_rsne(b);
        let _ = crate::rsnassoc::rsne_body(b);
    });
    let sae = std::vec![sae_commit(), sae_confirm()];
    sweep("saewire::parse", &sae, |b| {
        let _ = crate::saewire::parse(b, true);
        let _ = crate::saewire::parse(b, false);
    });
    sweep("stainfo::decode", &[std::vec![0u8; 64]], |b| {
        let _ = crate::stainfo::decode(b);
    });
}

#[test]
fn ps38_firmware_replies() {
    let seeds = std::vec![bcdc_reply(7)];
    sweep("bcdc::reply", &seeds, |b| {
        for (len, doff) in [(b.len(), 12usize), (b.len() + 8, 12), (b.len(), 255), (0, 0), (b.len().saturating_sub(1), 28)] {
            let _ = crate::bcdc::reply(b, len, 0, doff, 7);
        }
    });
    sweep("ari::bss_info_chanspec", &[std::vec![0u8; 160]], |b| {
        let _ = crate::ari::bss_info_chanspec(b);
    });
    sweep("ari::fw_version", &[b"wl0: Nov 14 2025 version 7.45.265 (28bca26 CY) FWID 01-b677b91b".to_vec()], |b| {
        let _ = crate::ari::fw_version(b);
    });
}

#[test]
fn ps38_ppp() {
    let disc = std::vec![pppoe_disc()];
    sweep("pppwire::disc_tags", &disc, |b| {
        for plen in [b.len().saturating_sub(20), b.len(), 0, 0xffff] {
            let _ = crate::pppwire::disc_tags(b, plen);
        }
    });
    let cp = std::vec![lcp(1), lcp(2), lcp(3), lcp(4), ipcp(1), ipcp(3), chap(), ip6cp()];
    sweep("pppwire::lcp/ipcp/chap/ip6cp", &cp, |b| {
        let _ = crate::pppwire::lcp_classify(b);
        for code in [1u8, 2, 3, 4] {
            let _ = crate::pppwire::ipcp_facts(code, b);
            let _ = crate::pppwire::lcp_peer(code, b);
        }
        let _ = crate::pppwire::chap_challenge(b);
        let _ = crate::pppwire::ip6cp_req(b);
    });
}

#[test]
fn ps38_lan_services() {
    let q = std::vec![mdns_q()];
    sweep("mdns::answer", &q, |b| {
        let mut out = [0u8; 512];
        let _ = crate::mdns::answer(b, 5353, &[b"heqk.local"], [10, 99, 0, 1], &mut out);
        let _ = crate::mdns::answer(b, 1234, &[b"heqk.local", b"x.local"], [10, 99, 0, 1], &mut out[..16]);
    });
    sweep("x509lite::facts", &[der_cert()], |b| {
        let _ = crate::x509lite::facts(b);
    });
    sweep("lanaccess::decode", &[std::vec![0u8; 32]], |b| {
        let _ = crate::lanaccess::decode(b);
    });
}

#[test]
fn ps38_uploads() {
    sweep("modelsig::parse/parse_header/container_prefix", &[std::vec![0u8; 512]], |b| {
        let _ = crate::modelsig::parse(b);
        let _ = crate::modelsig::parse_header(b);
        for len in [0u64, b.len() as u64, u64::MAX] {
            let _ = crate::modelsig::container_prefix(b, len);
        }
    });
}

/// Positive controls: every seed is a frame its parser accepts, so the mutations start from the deep paths.
#[test]
fn ps38_seeds_parse() {
    assert!(crate::ip6::parse_ra(&ra()).is_some(), "RA seed");
    assert!(crate::ip6::parse_dhcp6(&dhcp6(7, 0x00ab_cdef), 0x00ab_cdef).is_some(), "DHCPv6 reply seed");
    assert!(crate::rsnassoc::assoc_rsn(&assoc_req()).is_some(), "assoc RSNE seed");
    assert!(crate::x509lite::facts(&der_cert()).is_some(), "DER seed");
    let mut out = [0u8; 512];
    assert!(crate::mdns::answer(&mdns_q(), 5353, &[b"heqk.local"], [10, 99, 0, 1], &mut out).is_some(), "mDNS seed");
    assert!(crate::policy::facts(&eth(0x0800, &ipv4_udp(5353, 53, &[0; 12]))).is_some(), "policy frame seed");
    assert!(crate::eapolwire::eapol_key(&eth(0x888e, &eapol_key_frame()), &[0x02, 0, 0, 0, 0, 0x10], false, 1).is_some(), "EAPOL seed");
    assert!(crate::eapolwire::m2_mfpc(&eapol_key_frame(), 4), "M2 RSNE seed (MFP capable)");
}
