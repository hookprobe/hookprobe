// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! PS-38, part 2: the kernel crate's self-contained EL1 parsers (no `crate::` dependencies), compiled here from their
//! own source files so the host can sweep them: DNS (query, answers with compression and CNAME chains, the sinkhole
//! qname), the TLS ClientHello walk under JA4, the Mission Control HTTP request line and form / query decoding, and
//! the frame classifiers of `net.rs`. These run in EL1 on bytes from any LAN or WAN host, where a panic is a reboot.
//! The kernel crate itself is a no_std binary and has no host test target; the files are included verbatim.

#![cfg(test)]

#[path = "../../kernel/src/dnswire.rs"]
#[allow(dead_code)]
mod dnswire;
#[path = "../../kernel/src/dnssink.rs"]
#[allow(dead_code)]
mod dnssink;
#[path = "../../kernel/src/tlshello.rs"]
#[allow(dead_code)]
mod tlshello;
#[path = "../../kernel/src/httpreq.rs"]
#[allow(dead_code)]
mod httpreq;
#[path = "../../kernel/src/net.rs"]
#[allow(dead_code)]
mod net;

extern crate std;
use std::vec::Vec;

use super::fuzzsweep::{eth, ipv4_udp, ipv6, ra, sweep};

fn dns_query(name: &[&[u8]], qtype: u16) -> Vec<u8> {
    let mut q = std::vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name {
        q.push(l.len() as u8);
        q.extend_from_slice(l);
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    q
}

fn dns_answer() -> Vec<u8> {
    // query www.example.com A; answers: CNAME -> cdn.example.net (partly compressed), A, plus a pointer loop record
    let mut m = dns_query(&[b"www", b"example", b"com"], 1);
    m[2] = 0x81;
    m[3] = 0x80;
    m[7] = 3;
    m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 9, 3, b'c', b'd', b'n', 0xc0, 16]);
    let cn = m.len() - 6;
    m.extend_from_slice(&[0xc0, cn as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
    let here = m.len();
    m.extend_from_slice(&[0xc0, here as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]); // a pointer to itself
    m
}

fn client_hello() -> Vec<u8> {
    let mut ext = Vec::new();
    // SNI
    let host = b"example.com";
    ext.extend_from_slice(&[0, 0]);
    ext.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
    ext.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    ext.extend_from_slice(host);
    // ALPN h2
    ext.extend_from_slice(&[0, 16, 0, 5, 0, 3, 2, b'h', b'2']);
    // supported_versions 1.3, 1.2 + a GREASE
    ext.extend_from_slice(&[0, 43, 0, 7, 6, 0x0a, 0x0a, 3, 4, 3, 3]);
    // signature_algorithms
    ext.extend_from_slice(&[0, 13, 0, 8, 0, 6, 4, 3, 8, 4, 4, 1]);
    // supported_groups
    ext.extend_from_slice(&[0, 10, 0, 6, 0, 4, 0, 29, 0, 23]);
    let mut hs = std::vec![3, 3];
    hs.extend_from_slice(&[0x5a; 32]);
    hs.push(0); // session id
    hs.extend_from_slice(&[0, 6, 0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f]);
    hs.extend_from_slice(&[1, 0]);
    hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    hs.extend_from_slice(&ext);
    let mut h = std::vec![1, 0, (hs.len() >> 8) as u8, hs.len() as u8];
    h.extend_from_slice(&hs);
    let mut r = std::vec![22, 3, 1, (h.len() >> 8) as u8, h.len() as u8];
    r.extend_from_slice(&h);
    r
}

#[test]
fn ps38_kernel_dns() {
    let seeds = std::vec![dns_query(&[b"ads", b"tracker", b"example"], 1), dns_query(&[&b"a"[..]], 28), dns_answer()];
    sweep("kernel dnswire::parse_query/walk_answers/read_name", &seeds, |b| {
        let _ = dnswire::parse_query(b);
        let mut w = dnswire::WALK0;
        let _ = dnswire::walk_answers(b, &mut w);
        let mut out = [0u8; 256];
        for o in [0usize, 12, b.len().saturating_sub(1), b.len(), usize::MAX / 2] {
            let _ = dnswire::read_name(b, o, &mut out, true);
            let _ = dnswire::read_name(b, o, &mut out, false);
        }
    });
    sweep("kernel dnssink::parse_qname/build_sinkhole_response", &seeds, |b| {
        let mut out = [0u8; 256];
        let _ = dnssink::parse_qname(b, &mut out);
        let mut r = [0u8; 600];
        let _ = dnssink::build_sinkhole_response(b, dnssink::SINKHOLE_IP, &mut r);
        let _ = dnssink::build_sinkhole_response(b, dnssink::SINKHOLE_IP, &mut r[..b.len().min(600)]);
        let _ = dnssink::rpz_blocked(b);
    });
}

#[test]
fn ps38_kernel_tls_hello() {
    sweep("kernel tlshello::client_hello", &[client_hello()], |b| {
        let _ = tlshello::client_hello(b);
    });
}

#[test]
fn ps38_kernel_http() {
    let seeds = std::vec![
        b"GET /api/health?x=1&since=42 HTTP/1.1\r\nHost: 10.99.0.1\r\n\r\n".to_vec(),
        b"POST /api/login HTTP/1.1\r\nContent-Length: 11\r\n\r\ntoken=abc%2F".to_vec(),
    ];
    sweep("kernel httpreq::parse/query/form", &seeds, |b| {
        let _ = httpreq::parse(b);
        let mut fb = [0u8; 192];
        let _ = httpreq::form_get(b, "token", &mut fb);
        if let Ok(s) = core::str::from_utf8(b) {
            let mut qb = [0u8; 96];
            let _ = httpreq::query_u32(s, "since");
            let _ = httpreq::query_str(s, "x", &mut qb);
        }
    });
}

#[test]
fn ps38_kernel_net() {
    let seeds = std::vec![
        eth(0x0800, &ipv4_udp(1234, 53, &[0; 20])),
        eth(0x86dd, &ra()),
        eth(0x86dd, &ipv6(6, &[0x04, 0xd2, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0])),
        eth(0x86dd, &ipv6(0, &[17, 0, 1, 4, 0, 0, 0, 0])), // hop-by-hop first
        eth(0x0806, &[0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 0x10, 10, 99, 0, 10, 0, 0, 0, 0, 0, 0, 10, 99, 0, 1]),
    ];
    sweep("kernel net::parse and classifiers", &seeds, |b| {
        let _ = net::parse(b);
        let _ = net::eth_ipv4_src(b);
        let _ = net::eth_ipv4_dst(b);
        let _ = net::frame_is_ipv6(b);
        let _ = net::eth_ipv6_dst(b);
        let _ = net::is_icmpv6_ra(b);
        let _ = net::icmpv6_ra_lifetime(b);
        let _ = net::ipv6_unparseable(b);
        let _ = net::structural_anomaly(b);
        let _ = net::dst_is_bcast_or_mcast(b);
    });
}

/// Positive controls: every seed is a frame its parser accepts, so the mutations start from the deep paths.
#[test]
fn ps38_kernel_seeds_parse() {
    assert!(dnswire::parse_query(&dns_query(&[b"ads", b"tracker", b"example"], 1)).is_some(), "dns query seed");
    let mut w = dnswire::WALK0;
    assert!(dnswire::walk_answers(&dns_answer(), &mut w).is_some() || w.ncname > 0 || w.qnl > 0, "dns answer seed");
    let mut out = [0u8; 256];
    assert!(dnssink::parse_qname(&dns_query(&[b"ads", b"tracker", b"example"], 1), &mut out).is_some(), "sinkhole qname seed");
    assert!(tlshello::client_hello(&client_hello()).is_some(), "ClientHello seed");
    assert!(httpreq::parse(b"GET /api/health?x=1 HTTP/1.1\r\nHost: a\r\n\r\n").is_ok(), "http seed");
    assert!(net::parse(&eth(0x0800, &ipv4_udp(1234, 53, &[0; 20]))).is_some(), "ipv4 frame seed");
    assert!(net::is_icmpv6_ra(&eth(0x86dd, &ra())), "RA frame seed");
}
