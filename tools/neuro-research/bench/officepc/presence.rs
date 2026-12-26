// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 112: which machines were on the network, and when. Reads one pcap or pcapng (Ethernet) on stdin and prints, for
//! each 192.168.10.x address, the IPv4 frames it sent and the number of 10-minute slots with at least one of them.
//! Build: rustc --edition 2021 -O presence.rs. Usage: presence <label> < capture
use std::collections::{BTreeMap, HashSet};
use std::io::{BufReader, Read};

fn main() {
    let label = std::env::args().nth(1).unwrap();
    let mut r = BufReader::with_capacity(1 << 22, std::io::stdin());
    let (mut frames, mut other) = (0u64, 0u64);
    let mut seen: BTreeMap<u8, (u64, HashSet<u64>)> = BTreeMap::new();
    let mut each = |f: &[u8], ts: f64| {
        frames += 1;
        let o = if f.get(12..14) == Some(&[0x81, 0]) { 18 } else { 14 };
        if f.get(o - 2..o) == Some(&[8, 0]) && f.get(o + 12..o + 15) == Some(&[192, 168, 10]) && f.len() > o + 15 {
            let e = seen.entry(f[o + 15]).or_default();
            e.0 += 1;
            e.1.insert((ts / 600.0) as u64);
        }
    };
    let mut m = [0u8; 4];
    r.read_exact(&mut m).expect("empty input");
    let mut buf = vec![];
    if m == [0x0a, 0x0d, 0x0d, 0x0a] {
        let mut l = [0u8; 4];
        r.read_exact(&mut l).unwrap();
        buf.resize(u32::from_le_bytes(l) as usize - 8, 0);
        r.read_exact(&mut buf).unwrap();
        assert_eq!(buf[..4], [0x4d, 0x3c, 0x2b, 0x1a], "big-endian pcapng not handled");
        let (mut res, mut h) = (vec![], [0u8; 8]);
        while r.read_exact(&mut h).is_ok() {
            let (t, len) = (u32::from_le_bytes(h[..4].try_into().unwrap()), u32::from_le_bytes(h[4..].try_into().unwrap()) as usize);
            buf.resize(len - 8, 0);
            r.read_exact(&mut buf).expect("cut block");
            let u = |i: usize| u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
            if t == 1 {
                assert_eq!(u(0) & 0xffff, 1, "Ethernet only");
                let (mut i, mut x) = (8, 1e-6);
                while i + 4 <= buf.len() - 4 {
                    let (c, n) = (u16::from_le_bytes([buf[i], buf[i + 1]]), u16::from_le_bytes([buf[i + 2], buf[i + 3]]) as usize);
                    if c == 0 { break; }
                    if c == 9 { x = if buf[i + 4] & 0x80 == 0 { 10f64.powi(-(buf[i + 4] as i32)) } else { 2f64.powi(-((buf[i + 4] & 0x7f) as i32)) }; }
                    i += 4 + n.div_ceil(4) * 4;
                }
                res.push(x);
            } else if t == 6 {
                each(&buf[20..20 + u(12) as usize], (((u(4) as u64) << 32) | u(8) as u64) as f64 * res[u(0) as usize]);
            } else if t == 2 || t == 3 {
                other += 1; // packet blocks of the other two kinds: none of the three tools reads them
            }
        }
    } else {
        assert_eq!(m, [0xd4, 0xc3, 0xb2, 0xa1], "not a pcap");
        let mut h = [0u8; 20];
        r.read_exact(&mut h).unwrap();
        assert_eq!(h[16], 1, "Ethernet only");
        let mut h = [0u8; 16];
        while r.read_exact(&mut h).is_ok() {
            let u = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().unwrap());
            buf.resize(u(8) as usize, 0);
            r.read_exact(&mut buf).expect("cut frame");
            each(&buf, u(0) as f64 + u(4) as f64 / 1e6);
        }
    }
    for (h, (n, s)) in &seen {
        println!("P\t{label}\t192.168.10.{h}\t{n}\t{}", s.len());
    }
    println!("S\t{label}\tframes={frames} unread_packet_blocks={other}");
}
