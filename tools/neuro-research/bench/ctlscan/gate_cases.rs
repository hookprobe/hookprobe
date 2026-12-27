// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Synthetic frames for a kernel self-test of the "Mirai control channel" rule (doc 113 section 2, kinds `mirai_hello`
//! and `mirai_ping`), with the ones that must stay silent. Every address is made up; checksums are valid. Each case runs
//! through a small reference model and is asserted against figures written by hand. The payload is what the IP length
//! says: Ethernet pads short frames with zeros, and the ping is two zero bytes.
//! Not fixed here, the kernel owner's choice: how long "the client sent 00 00" is kept, and how many connections.
//! Build: rustc --edition 2021 -O gate_cases.rs. Usage: gate_cases [new folder: one pcap per case, for ctlscan]
use std::collections::HashSet;
use std::net::IpAddr;

const DEV: &str = "10.99.0.66"; // a LAN device
const PC: &str = "10.99.0.67"; // another one
const C2: &str = "45.0.0.9"; // a public server
const DEV6: &str = "fd00::66";
const C26: &str = "2a00:1::9";
const HELLO: &[u8] = &[0, 0, 0, 1];
const PING: &[u8] = &[0, 0];

#[derive(Clone, Copy)]
struct F<'a> { src: &'a str, sp: u16, dst: &'a str, dp: u16, data: &'a [u8], proto: u8, opts: usize, frag: u16, vlan: bool, pad: bool }
/// A client's segment to the control server.
fn c(data: &[u8]) -> F<'_> { F { src: DEV, sp: 40000, dst: C2, dp: 23, data, proto: 6, opts: 0, frag: 0, vlan: false, pad: true } }
/// The same connection, from the server.
fn s(data: &[u8]) -> F<'_> { back(c(data)) }
fn back(f: F<'_>) -> F<'_> { F { src: f.dst, sp: f.dp, dst: f.src, dp: f.sp, ..f } }

fn sum(b: &[u8], start: u32) -> u16 {
    let mut x = start + b.chunks(2).map(|c| (c[0] as u32) << 8 | *c.get(1).unwrap_or(&0) as u32).sum::<u32>();
    while x >> 16 != 0 { x = (x & 0xffff) + (x >> 16) }
    !(x as u16)
}
fn bytes(a: &str) -> Vec<u8> { match a.parse().unwrap() { IpAddr::V4(x) => x.octets().to_vec(), IpAddr::V6(x) => x.octets().to_vec() } }
fn build(f: &F, seq: u32) -> Vec<u8> {
    let (a, b) = (bytes(f.src), bytes(f.dst));
    let mut l4 = [f.sp.to_be_bytes(), f.dp.to_be_bytes()].concat();
    let at = if f.proto == 6 {
        l4.extend(seq.to_be_bytes());
        l4.extend(1u32.to_be_bytes());
        l4.extend([((20 + f.opts) / 4 << 4) as u8, 0x18, 4, 0, 0, 0, 0, 0]);
        l4.extend(vec![1; f.opts]); // NOPs
        16
    } else {
        l4.extend(((8 + f.data.len()) as u16).to_be_bytes());
        l4.extend([0, 0]);
        6
    };
    l4.extend(f.data);
    let pseudo = [&a[..], &b[..], &[0, f.proto], &(l4.len() as u16).to_be_bytes()].concat();
    let x = sum(&l4, !sum(&pseudo, 0) as u32);
    l4[at..at + 2].copy_from_slice(&x.to_be_bytes());
    let mut e = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2];
    if f.vlan { e.extend([0x81, 0, 0, 5]) }
    if a.len() == 4 {
        let mut h = [&[0x45, 0][..], &((20 + l4.len()) as u16).to_be_bytes(), &[0, 7], &f.frag.to_be_bytes(), &[64, f.proto, 0, 0], &a, &b].concat();
        let x = sum(&h, 0);
        h[10..12].copy_from_slice(&x.to_be_bytes());
        e.extend([8, 0]);
        e.extend(h);
    } else {
        e.extend([0x86, 0xdd, 0x60, 0, 0, 0]);
        e.extend((l4.len() as u16).to_be_bytes());
        e.extend([f.proto, 64]);
        e.extend(a);
        e.extend(b);
    }
    e.extend(l4);
    if f.pad && e.len() < 60 { e.resize(60, 0) }
    e
}

fn lan(a: IpAddr) -> bool { match a { IpAddr::V4(x) => x.is_private(), IpAddr::V6(x) => x.octets()[0] & 0xfe == 0xfc || x.segments()[0] & 0xffc0 == 0xfe80 } }
fn public(a: IpAddr) -> bool { !lan(a) && match a { IpAddr::V4(x) => !(x.is_loopback() || x.is_link_local() || x.octets()[0] == 0 || x.octets()[0] >= 224), IpAddr::V6(x) => !(x.is_multicast() || x.is_unspecified() || x.is_loopback()) } }
/// The reference model: (hello events, ping events).
fn model(fr: &[F]) -> (usize, usize) {
    let (mut asked, mut hello, mut ping) = (HashSet::new(), HashSet::new(), HashSet::new());
    for f in fr {
        let (a, b): (IpAddr, IpAddr) = (f.src.parse().unwrap(), f.dst.parse().unwrap());
        if f.proto != 6 || f.frag & 0x1fff != 0 { continue }
        if lan(a) && public(b) {
            let k = (a, f.sp, b, f.dp);
            if f.data == HELLO { hello.insert(k); }
            if f.data == PING { asked.insert(k); }
        } else if public(a) && lan(b) && f.data == PING && asked.contains(&(b, f.dp, a, f.sp)) { ping.insert((b, f.dp, a, f.sp)); }
    }
    (hello.len(), ping.len())
}

fn main() {
    let other = |f| F { sp: 40001, ..f };
    let v6 = |data| F { src: DEV6, dst: C26, ..c(data) };
    let lan_only = |data| F { dst: PC, ..c(data) };
    let from_wan = |data| F { src: C2, dst: DEV, sp: 40000, dp: 23, ..c(data) };
    let cases: Vec<(&str, Vec<F>, (usize, usize))> = vec![
        // must alert
        ("hello", vec![c(HELLO)], (1, 0)),
        ("hello, frame not padded", vec![F { pad: false, ..c(HELLO) }], (1, 0)),
        ("hello, port 443", vec![F { dp: 443, ..c(HELLO) }], (1, 0)),
        ("hello, 12 bytes of TCP options", vec![F { opts: 12, ..c(HELLO) }], (1, 0)),
        ("hello, VLAN tag", vec![F { vlan: true, ..c(HELLO) }], (1, 0)),
        ("hello, IPv6", vec![v6(HELLO)], (1, 0)),
        ("ping without a hello", vec![c(PING), s(PING)], (0, 1)),
        ("ping, IPv6", vec![v6(PING), back(v6(PING))], (0, 1)),
        ("ping, other data in between", vec![c(PING), s(b"abc"), c(b"x"), s(PING)], (0, 1)),
        ("hello, name length and name, then ping", vec![c(HELLO), c(&[4]), c(b"mips"), c(PING), s(PING)], (1, 1)),
        // one event per connection and kind
        ("hello sent twice", vec![c(HELLO), c(HELLO)], (1, 0)),
        ("hello on two connections", vec![c(HELLO), other(c(HELLO))], (2, 0)),
        ("five pings", vec![c(PING), s(PING), c(PING), s(PING), c(PING), s(PING), c(PING), s(PING), c(PING), s(PING)], (0, 1)),
        // must stay silent
        ("bare ACKs, padded with zeros", vec![c(&[]), s(&[]), c(&[]), s(&[])], (0, 0)),
        ("one zero byte each way, padded with zeros", vec![c(&[0]), s(&[0])], (0, 0)),
        ("client 00 00, then the server's bare ACK, padded", vec![c(PING), s(&[])], (0, 0)),
        ("client 00 00, never answered", vec![c(PING), c(PING), c(PING)], (0, 0)),
        ("server 00 00, client never sent it", vec![s(PING), s(PING)], (0, 0)),
        ("server 00 00 first, then the client", vec![s(PING), c(PING)], (0, 0)),
        ("answer on another connection", vec![c(PING), other(s(PING)), back(other(c(PING)))], (0, 0)),
        ("answer from another server", vec![c(PING), F { src: "45.0.0.10", ..s(PING) }], (0, 0)),
        ("server answers 00 00 00", vec![c(PING), s(&[0, 0, 0])], (0, 0)),
        ("server answers 00 01", vec![c(PING), s(&[0, 1])], (0, 0)),
        ("hello and one byte more", vec![c(&[0, 0, 0, 1, 0])], (0, 0)),
        ("hello at the start of a long payload", vec![c(&[&[0, 0, 0, 1][..], &[7; 200]].concat().leak()[..])], (0, 0)),
        ("00 00 00", vec![c(&[0, 0, 0])], (0, 0)),
        ("00 00 00 02", vec![c(&[0, 0, 0, 2])], (0, 0)),
        ("01 00 00 00", vec![c(&[1, 0, 0, 0])], (0, 0)),
        ("hello in two segments", vec![c(&[0, 0, 0]), c(&[1])], (0, 0)),
        ("hello from the server", vec![s(HELLO)], (0, 0)),
        ("LAN to LAN, both signs", vec![lan_only(HELLO), lan_only(PING), back(lan_only(PING))], (0, 0)),
        ("a client on the internet, both signs", vec![from_wan(HELLO), from_wan(PING), back(from_wan(PING))], (0, 0)),
        ("to 169.254.1.1", vec![F { dst: "169.254.1.1", ..c(HELLO) }], (0, 0)),
        ("UDP, both signs", vec![F { proto: 17, ..c(HELLO) }, F { proto: 17, ..c(PING) }, F { proto: 17, ..s(PING) }], (0, 0)),
        ("a later IP fragment", vec![F { frag: 185, ..c(HELLO) }], (0, 0)),
    ];
    let dir = std::env::args().nth(1);
    if let Some(d) = &dir { std::fs::create_dir(d).expect("the folder must be new") }
    println!("case\tframes\thello events\tping events");
    for (i, (name, fr, want)) in cases.iter().enumerate() {
        assert_eq!(model(fr), *want, "{name}");
        println!("{} {name}\t{}\t{}\t{}", i + 1, fr.len(), want.0, want.1);
        if let Some(d) = &dir {
            let mut o = [&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0][..], &[0; 8], &[0xff, 0xff, 0, 0, 1, 0, 0, 0]].concat();
            for (t, f) in fr.iter().enumerate() {
                let b = build(f, 1000 * (t as u32 + 1));
                for x in [2_000_000 + t as u32, 0, b.len() as u32, b.len() as u32] { o.extend(x.to_le_bytes()) }
                o.extend(b);
            }
            std::fs::write(format!("{d}/{:02}-{}-{}.pcap", i + 1, want.0, want.1), o).unwrap();
        }
    }
    println!("# {} cases, {} must alert; device {DEV} and {DEV6}, server {C2} and {C26}", cases.len(), cases.iter().filter(|x| x.2 != (0, 0)).count());
}
