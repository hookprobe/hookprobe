// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! intel-data's second count of the doc 116 runner's filter, written from the list format and the rule in words, not from
//! the runner. Raw classic pcap (Ethernet) on stdin, the device list as the one argument. Prints KEPT<tab>n and
//! DROPPED<tab>n, nothing else; error texts name a line number, never its content. Build: rustc --edition 2021 -O keepcheck.rs
use std::collections::{HashMap, HashSet};
use std::io::{stdin, BufReader, Read};
use std::net::Ipv4Addr;
type Mac = [u8; 6];

fn mac(s: &str) -> Option<Mac> {
    let v: Option<Vec<u8>> = s.split(':').map(|x| if x.len() == 2 { u8::from_str_radix(x, 16).ok() } else { None }).collect();
    v?.try_into().ok()
}
struct List { routers: HashSet<Mac>, by_ip: HashMap<[u8; 4], Mac>, own: HashSet<Mac> }

fn list(text: &str) -> Result<List, usize> {
    let mut l = List { routers: HashSet::new(), by_ip: HashMap::new(), own: HashSet::new() };
    let mut numbers = HashSet::new();
    for (i, line) in text.lines().enumerate() {
        let w: Vec<&str> = line.split('#').next().unwrap().split_whitespace().collect();
        let ok = match w[..] {
            [] => true,
            ["router", m] => mac(m).is_some_and(|m| l.routers.insert(m)),
            ["prefix", p] => p.split_once('/').is_some_and(|(a, n)| a.parse::<std::net::Ipv6Addr>().is_ok() && n.parse::<u8>().is_ok_and(|n| (16..=128).contains(&n))),
            ["device", n, kind, ip, m] => match (n.parse::<u8>(), ip.parse::<Ipv4Addr>(), mac(m)) {
                (Ok(n), Ok(ip), Some(m)) => (1..=200).contains(&n) && ip.is_private() && ["phone", "computer", "console", "camera", "tv", "other"].contains(&kind)
                    && numbers.insert(n) && l.by_ip.insert(ip.octets(), m).is_none() && l.own.insert(m),
                _ => false,
            },
            _ => false,
        };
        if !ok { return Err(i + 1); }
    }
    if l.routers.is_empty() || l.own.is_empty() || l.own.iter().any(|m| l.routers.contains(m)) { return Err(0); }
    Ok(l)
}

/// None: an address of the list with a strange hardware address. Some(true): a listed device.
fn side4(l: &List, ip: [u8; 4], hw: Mac) -> Option<bool> {
    match l.by_ip.get(&ip) { None => Some(false), Some(own) if *own == hw || l.routers.contains(&hw) => Some(true), _ => None }
}
fn keep(l: &List, f: &[u8]) -> bool {
    if f.len() < 14 { return false; }
    let (to, from): (Mac, Mac) = (f[..6].try_into().unwrap(), f[6..12].try_into().unwrap());
    let mut p = &f[12..];
    while p.len() >= 6 && matches!(p[..2], [0x81, 0] | [0x88, 0xa8] | [0x91, 0]) { p = &p[4..]; }
    match p {
        [8, 0, i @ ..] if i.len() >= 20 && i[0] >> 4 == 4 => {
            let at = |k: usize| -> [u8; 4] { i[k..k + 4].try_into().unwrap() };
            matches!((side4(l, at(12), from), side4(l, at(16), to)), (Some(a), Some(b)) if a || b)
        }
        [0x86, 0xdd, i @ ..] if i.len() >= 40 && i[0] >> 4 == 6 => l.own.contains(&from) && i[8] != 0xff || l.own.contains(&to) && i[24] != 0xff,
        _ => false,
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("the device list as argument");
    let l = match std::fs::read_to_string(path).map(|t| list(&t)) {
        Ok(Ok(l)) => l,
        Ok(Err(0)) => { eprintln!("list: no router, no device, or one hardware address used for both"); std::process::exit(2) }
        Ok(Err(n)) => { eprintln!("list: line {n} is wrong or repeats an entry"); std::process::exit(2) }
        Err(_) => { eprintln!("list: cannot be read"); std::process::exit(2) }
    };
    let mut r = BufReader::with_capacity(1 << 20, stdin().lock());
    let (mut h, mut q, mut b, mut n) = ([0u8; 24], [0u8; 16], vec![], [0u64; 2]);
    r.read_exact(&mut h).expect("no capture header");
    assert!(matches!(h[..4], [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1]) && h[20..22] == [1, 0], "a classic little-endian pcap, Ethernet");
    while r.read_exact(&mut q).is_ok() {
        b.resize(u32::from_le_bytes(q[8..12].try_into().unwrap()) as usize, 0);
        if r.read_exact(&mut b).is_err() { break; }
        n[keep(&l, &b) as usize] += 1;
    }
    println!("KEPT\t{}\nDROPPED\t{}", n[1], n[0]);
}
