// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One made-up day of a busy home as a pcap on stdout, for the load test of the doc 116 runner. Usage: genday <frames> > pipe
//! 20 devices (192.168.77.11 to .30), 50,000 outside addresses, a quarter of the frames IPv6. Nothing in it is real.
use std::io::{stdout, BufWriter, Write};
fn main() {
    let n: u64 = std::env::args().nth(1).and_then(|x| x.parse().ok()).expect("frames");
    let mut o = BufWriter::with_capacity(1 << 20, stdout().lock());
    o.write_all(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 1, 0, 0, 0]).unwrap();
    let mut r = 0x9E37_79B9_7F4A_7C15u64;
    let body = [0x5au8; 1500];
    for i in 0..n {
        r ^= r << 13; r ^= r >> 7; r ^= r << 17;
        let us = 1_767_585_600_000_000u64 + i * 86_399_000_000 / n;
        let (d, far, up, six, syn) = (11 + (r % 20) as u8, (r >> 8) as u32 % 50_000, r >> 40 & 3 == 0, r >> 42 & 3 == 0, r >> 44 & 63 == 0);
        let len = if syn { 0 } else if up { 40 } else { 1400 };
        let (me, gw) = ([10, 0x11, 0x22, 0x33, 0x44, d], [10, 0x11, 0x22, 0x33, 0x44, 1]);
        let mut p = Vec::with_capacity(80);
        for m in if up { [gw, me] } else { [me, gw] } { p.extend_from_slice(&m); }
        let f = [93, 1 + (far >> 16) as u8, (far >> 8) as u8, far as u8];
        if six {
            p.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
            p.extend_from_slice(&(20 + len as u16).to_be_bytes());
            p.extend_from_slice(&[6, 64]);
            let a = [0x2a, 0x0d, 0x12, 0x34, 0x56, 0x78, 0x9a, 0, 0, 0, 0, 0, 0, 0, 0, d];
            let b = [0x26, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, f[0], f[1], f[2], f[3]];
            for x in if up { [a, b] } else { [b, a] } { p.extend_from_slice(&x); }
        } else {
            p.extend_from_slice(&[8, 0, 0x45, 0]);
            p.extend_from_slice(&(40 + len as u16).to_be_bytes());
            p.extend_from_slice(&[(i >> 8) as u8, i as u8, 0, 0, 64, 6, 0, 0]);
            let a = [192, 168, 77, d];
            for x in if up { [a, f] } else { [f, a] } { p.extend_from_slice(&x); }
        }
        let port = 40000 + (r >> 50) as u16 % 8000;
        for q in if up { [port, 443] } else { [443, port] } { p.extend_from_slice(&q.to_be_bytes()); }
        p.extend_from_slice(&[(i >> 24) as u8, (i >> 16) as u8, (i >> 8) as u8, i as u8, 0, 0, 0, 1, 0x50, if syn { if up { 2 } else { 0x12 } } else { 0x10 }, 1, 0, 0, 0, 0, 0]);
        let cap = (p.len() + len) as u32;
        for v in [(us / 1_000_000) as u32, (us % 1_000_000) as u32, cap, cap] { o.write_all(&v.to_le_bytes()).unwrap(); }
        o.write_all(&p).unwrap();
        o.write_all(&body[..len]).unwrap();
    }
}
