// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 114: which addresses in a capture are the phone's, when it was there, and how much of its traffic the three frozen
//! scanners cannot see. Reads one pcap or pcapng on stdin. Refuses any link type the scanners do not read.
//!   The phone: every hardware address that sends from the publisher's IPv4 address, and every address those send from.
//!   If one of them also sends from another private IPv4 address in the same 10 minutes, more than once (a router, say;
//!   one shared slot is a phone changing its address), or if there are no hardware addresses, only the publisher's
//!   address counts (mode `ip`), and all IPv6 in the capture counts as hidden, since nobody can say whose it is.
//!   Hidden payload frames, to and from public servers: a public IPv6 client (ctlscan and dropscan take only private
//!   clients as local), an IP length of 0 (segments joined by the network card), more than one VLAN tag or a tag other
//!   than 8100, a frame cut short by the capture. Hidden connection attempts: IPv6 (the `slow` rule reads IPv4 only), tags.
//!   Unread: frames of the phone that are neither IPv4, IPv6 nor ARP, and IPv6 with an extension header before TCP.
//! Build: rustc --edition 2021 -O phone.rs. Usage: phone <label> <publisher's IPv4 address> < capture
//! Lines: A address | T 10-minute slot with traffic from the phone | S summary. Addresses stay in the local output.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{BufReader, Read};

fn private(a: &[u8]) -> bool {
    if a.len() == 16 { return a[0] & 0xfe == 0xfc || a[0] == 0xfe && a[1] & 0xc0 == 0x80; }
    a[0] == 10 || a[0] == 172 && a[1] & 0xf0 == 16 || a[0] == 192 && a[1] == 168
}
fn public(a: &[u8]) -> bool {
    if a.len() == 16 { return a[0] & 0xe0 == 0x20; }
    !(private(a) || a[0] == 0 || a[0] == 127 || a[0] >= 224 || a[0] == 169 && a[1] == 254)
}
fn show(a: &[u8]) -> String {
    if a.len() == 4 { format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]) } else { a.chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect::<Vec<_>>().join(":") }
}
/// One end of the traffic: a hardware and an IP address. `out`, `inn`: TCP payload frames to and from public servers.
#[derive(Default)]
struct End { frames: u64, slots: BTreeSet<u64>, out: [u64; 2], inn: [u64; 2], syn: [u64; 2] } // [all, hidden]
type Key = (Vec<u8>, Vec<u8>); // hardware address (empty if none), IP address
#[derive(Default)]
struct All { ends: HashMap<Key, End>, unread: HashMap<Vec<u8>, u64> }

fn add(c: &mut [u64; 2], hidden: bool) { c[0] += 1; c[1] += hidden as u64; }

/// `cut`: the capture kept fewer bytes than the frame had.
fn frame(f: &[u8], cut: bool, link: u32, ts: f64, all: &mut All) -> Option<()> {
    let (mut et, mut p, smac, dmac): (u16, &[u8], &[u8], &[u8]) = match link {
        1 => (u16::from_be_bytes([*f.get(12)?, *f.get(13)?]), f.get(14..)?, f.get(6..12)?, f.get(..6)?),
        113 => (u16::from_be_bytes([*f.get(14)?, *f.get(15)?]), f.get(16..)?, f.get(6..6 + (*f.get(5)? as usize).min(8))?, &[]),
        _ => (0, f, &[], &[]),
    };
    let (mut tags, mut odd) = (0, false);
    while matches!(et, 0x8100 | 0x88a8 | 0x9100) {
        tags += 1;
        odd |= et != 0x8100 || tags > 1;
        et = u16::from_be_bytes([*p.get(2)?, *p.get(3)?]);
        p = p.get(4..)?;
    }
    if link != 101 && et != 0x0800 && et != 0x86dd {
        if et != 0x0806 { *all.unread.entry(smac.to_vec()).or_default() += 1; }
        return None;
    }
    let mut joined = false;
    let (src, dst, tcp) = match p.first()? >> 4 {
        4 => {
            let hl = (p[0] & 15) as usize * 4;
            let mut tot = u16::from_be_bytes([*p.get(2)?, *p.get(3)?]) as usize;
            if tot == 0 { joined = true; tot = p.len(); }
            let t = *p.get(9)? == 6 && u16::from_be_bytes([p[6], p[7]]) & 0x1fff == 0;
            (p.get(12..16)?, p.get(16..20)?, if t { p.get(hl..tot.min(p.len()).max(hl)) } else { None })
        }
        6 => {
            let mut l = u16::from_be_bytes([*p.get(4)?, *p.get(5)?]) as usize;
            if l == 0 { joined = true; l = p.len(); }
            let next = *p.get(6)?;
            if [0, 43, 44, 60].contains(&next) { *all.unread.entry(smac.to_vec()).or_default() += 1; }
            (p.get(8..24)?, p.get(24..40)?, if next == 6 { p.get(40..(40 + l).min(p.len())) } else { None })
        }
        _ => return None,
    };
    let six = src.len() == 16;
    let (data, syn) = match tcp.and_then(|t| Some((t, *t.get(13)?))) {
        // a cut frame may have lost its payload: it counts as a payload frame, and as hidden
        Some((t, fl)) => (t.len() > (t[12] >> 4) as usize * 4 || cut, fl & 0x12 == 2),
        None => (false, false),
    };
    let hidden = |own: &[u8]| odd || joined || cut || six && !private(own);
    if six || private(src) {
        // the phone's IPv4 address is private; its IPv6 address may be public
        let e = all.ends.entry((smac.to_vec(), src.to_vec())).or_default();
        e.frames += 1;
        e.slots.insert((ts / 600.0) as u64);
        if public(dst) {
            if data { add(&mut e.out, hidden(src)); }
            if syn { add(&mut e.syn, odd || six); }
        }
    }
    if data && public(src) && (six || private(dst)) {
        add(&mut all.ends.entry((dmac.to_vec(), dst.to_vec())).or_default().inn, hidden(dst));
    }
    Some(())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let label = &a[1];
    let ip: Vec<u8> = a[2].split('.').map(|x| x.parse().unwrap()).collect();
    assert!(ip.len() == 4 && private(&ip), "the phone's address must be a private IPv4 address");
    let mut r = BufReader::with_capacity(1 << 22, std::io::stdin());
    let mut all = All::default();
    let (mut frames, mut links) = (0u64, BTreeSet::new());
    let mut each = |f: &[u8], full: u32, link: u32, ts: f64| {
        if ![1, 101, 113].contains(&link) { eprintln!("STOP: link type {link} is not read by the scanners"); std::process::exit(3); }
        frames += 1;
        links.insert(link);
        frame(f, full as usize > f.len(), link, ts, &mut all);
    };
    let mut h4 = [0u8; 4];
    r.read_exact(&mut h4).expect("empty input");
    let mut buf = vec![];
    let mut cut = 0;
    if h4 == [0x0a, 0x0d, 0x0d, 0x0a] {
        let mut l = [0u8; 4];
        r.read_exact(&mut l).unwrap();
        buf.resize(u32::from_le_bytes(l) as usize - 8, 0);
        r.read_exact(&mut buf).unwrap();
        assert_eq!(buf[..4], [0x4d, 0x3c, 0x2b, 0x1a], "big-endian pcapng not handled");
        let mut ifs: Vec<(u32, f64)> = vec![];
        let mut h = [0u8; 8];
        while r.read_exact(&mut h).is_ok() {
            let (t, len) = (u32::from_le_bytes(h[..4].try_into().unwrap()), u32::from_le_bytes(h[4..].try_into().unwrap()) as usize);
            buf.resize(len - 8, 0);
            if r.read_exact(&mut buf).is_err() { cut = 1; break; }
            let u = |i: usize| u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
            if t == 1 {
                let (mut i, mut res) = (8, 1e-6);
                while i + 4 <= buf.len() - 4 {
                    let (c, n) = (u16::from_le_bytes([buf[i], buf[i + 1]]), u16::from_le_bytes([buf[i + 2], buf[i + 3]]) as usize);
                    if c == 0 { break; }
                    if c == 9 { res = if buf[i + 4] & 0x80 == 0 { 10f64.powi(-(buf[i + 4] as i32)) } else { 2f64.powi(-((buf[i + 4] & 0x7f) as i32)) }; }
                    i += 4 + n.div_ceil(4) * 4;
                }
                ifs.push((u(0) & 0xffff, res));
            } else if t == 6 {
                let (link, res) = ifs[u(0) as usize];
                let n = u(12) as usize;
                each(&buf[20..20 + n], u(16), link, (((u(4) as u64) << 32) | u(8) as u64) as f64 * res);
            } else if t == 2 || t == 3 || t == 0x0a0d0d0a { eprintln!("STOP: a pcapng block the scanners do not read"); std::process::exit(3); }
        }
    } else {
        let (big, nano) = match h4 { [0xd4, 0xc3, 0xb2, 0xa1] => (false, false), [0xa1, 0xb2, 0xc3, 0xd4] => (true, false), [0x4d, 0x3c, 0xb2, 0xa1] => (false, true), [0xa1, 0xb2, 0x3c, 0x4d] => (true, true), _ => panic!("not a pcap") };
        let u = |b: &[u8]| if big { u32::from_be_bytes(b.try_into().unwrap()) } else { u32::from_le_bytes(b.try_into().unwrap()) };
        let mut h = [0u8; 20];
        r.read_exact(&mut h).unwrap();
        let link = u(&h[16..20]) & 0xffff;
        let mut h = [0u8; 16];
        while r.read_exact(&mut h).is_ok() {
            let n = u(&h[8..12]) as usize;
            assert!(n < 1 << 20, "damaged record header after {frames} frames");
            buf.resize(n, 0);
            if r.read_exact(&mut buf).is_err() { cut = 1; break; }
            each(&buf, u(&h[12..16]), link, u(&h[..4]) as f64 + u(&h[4..8]) as f64 / if nano { 1e9 } else { 1e6 });
        }
    }
    let m = &all.ends;
    // every hardware address that sent from the publisher's address
    let hws: BTreeSet<&Vec<u8>> = m.iter().filter(|(k, e)| k.1 == ip && e.frames > 0).map(|(k, _)| &k.0).collect();
    let shared = hws.iter().any(|hw| {
        let home = &m[&((*hw).clone(), ip.clone())].slots;
        m.iter().any(|(k, e)| k.0 == **hw && k.1 != ip && k.1.len() == 4 && e.slots.intersection(home).count() > 1)
    });
    let mode = if hws.is_empty() { "absent" } else if shared || hws.iter().any(|h| h.is_empty()) { "ip" } else { "hw" };
    let mut own: HashSet<&Vec<u8>> = HashSet::new();
    match mode {
        "hw" => own.extend(m.iter().filter(|(k, e)| hws.contains(&k.0) && e.frames > 0).map(|(k, _)| &k.1)),
        "ip" => { own.insert(&ip); }
        _ => {}
    }
    let (mut out, mut inn, mut syn, mut slots) = ([0u64; 2], [0u64; 2], [0u64; 2], BTreeSet::<u64>::new());
    for (k, e) in m {
        let six = k.1.len() == 16;
        let sent = match mode { "hw" => hws.contains(&k.0), "ip" => own.contains(&k.1) || six, _ => false };
        // frames to the phone: by its hardware address, or by its IP address where the capture does not name the receiver
        let got = sent || mode == "hw" && own.contains(&k.1);
        let whose = mode == "ip" && six; // hidden, whoever it is
        for (t, c, use_it) in [(&mut out, e.out, sent), (&mut inn, e.inn, got), (&mut syn, e.syn, sent)] {
            if use_it { t[0] += c[0]; t[1] += if whose { c[0] } else { c[1] }; }
        }
        if sent && own.contains(&k.1) { slots.extend(&e.slots); }
    }
    let unread: u64 = all.unread.iter().filter(|(k, _)| mode != "absent" && (hws.contains(k) || k.is_empty())).map(|(_, n)| n).sum();
    for x in &own { println!("A\t{label}\t{}", show(x)); }
    for x in &slots { println!("T\t{label}\t{x}"); }
    println!("S\t{label}\tframes={frames} link={} mode={mode} hw_senders={} addresses={} out={} out_hidden={} in={} in_hidden={} syn={} syn_hidden={} unread={unread} cut={cut}",
        links.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("+"), hws.len(), own.len(), out[0], out[1], inn[0], inn[1], syn[0], syn[1]);
}
