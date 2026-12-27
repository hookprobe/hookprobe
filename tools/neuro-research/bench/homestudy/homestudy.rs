// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 116: counts what five rules would alert on in one home, live, and stores no traffic.
//! It reads frames from a capture command, keeps those with a listed device at either end, REPLACES every home address by a
//! number, and pipes the result to the unchanged counters (bulk, slowscan, dropscan, ctlscan). Their output stays in memory.
//!
//! Build: rustc --edition 2021 -O homestudy.rs
//! Usage: homestudy check <list> <seconds> -- <capture command>       identity check: numbers on the screen, no file
//!        homestudy run <list> <counter folder> <new output folder> [--days 14] [--segments N] [--offset <hours from UTC>] [--resume] [--without-loss-figure] [--swap-is-encrypted] [--patience <seconds>]
//!                  [--second <program>] [--filter-check <program>] -- <capture command>
//! The capture command writes a classic pcap (Ethernet) to its output; `{n}` in it becomes the segment number (for tests).
//! A segment ends at 04:00 local time, or when the capture ends; the next one starts at once.
//! List, one per line:   router <mac>   |   prefix <IPv6 prefix>/<bits>   |   device <1..200> <type> <IPv4> <mac>
//!
//! After the change of addresses: device n is 10.99.0.n and fd99::n, hardware address 02:99:00:00:00:n; another inside address
//! is 10.99.0.0 + k, fd99:1::k and 02:99:00 + the last three bytes of k, with k from 256 up; an outside address has the
//! hardware address 02:99:ff:00:00:01; outside addresses stay as they are, in memory only.
//! Files: health.tsv (no alerts in it); closed/counts.tsv; closed/questions.tsv.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{channel, Receiver};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

type Mac = [u8; 6];
const TYPES: [&str; 6] = ["phone", "computer", "console", "camera", "tv", "other"];
const RULES: [&str; 5] = ["117", "118", "slow", "elf_http", "mirai"];
const TEST: u8 = 250; // over IPv4
const TEST6: u8 = 251; // the rules that also work over IPv6
const PORTS: [u16; 6] = [22, 445, 3389, 5900, 5985, 5986];
const HEAD: usize = 134; // enough for the counters that read headers only
const START: usize = 200; // and for those that read how a payload starts; an HTTP reply goes to dropscan in full

extern "C" {
    fn setrlimit(what: i32, lim: *const [u64; 2]) -> i32;
    fn umask(m: u32) -> u32;
    fn kill(pid: i32, sig: i32) -> i32;
}

static STEP: AtomicU64 = AtomicU64::new(0);
/// Marks a step that must end soon; 0 means waiting for frames, which may take long.
fn step(on: bool) { static N: AtomicU64 = AtomicU64::new(0); STEP.store(if on { N.fetch_add(1, Relaxed) + 1 } else { 0 }, Relaxed); }
/// Stops the program aloud when one step takes longer than `secs`: a hung counter must not end the study in silence.
fn watch(secs: u64) {
    std::thread::spawn(move || {
        let (mut was, mut since) = (0, Instant::now());
        loop {
            std::thread::sleep(Duration::from_millis(200));
            let s = STEP.load(Relaxed);
            if s == 0 || s != was { (was, since) = (s, Instant::now()); } else if since.elapsed().as_secs() >= secs { stop("a counter does not answer") }
        }
    });
}
/// A crash or swapping would write memory, and so addresses and payload, to disk. This also holds for every program started from here.
fn safe_host(core_pattern: &str, swaps: &str, encrypted: bool) -> Result<(), &'static str> {
    // core(5): a limit of 0 does not hold when the kernel hands the dump to a program
    if core_pattern.trim_start().starts_with('|') { return Err("this host gives crash dumps to a program; set kernel.core_pattern to a plain name first"); }
    if !encrypted && swaps.lines().skip(1).any(|l| !l.trim().is_empty() && !l.starts_with("/dev/zram")) { return Err("this host swaps to disk; turn swap off, or say --swap-is-encrypted if it is"); }
    Ok(())
}

/// Ends the program without naming what it was working on: an address could be in the message.
fn stop(why: &str) -> ! { eprintln!("STOP, {why}"); std::process::exit(1) }

#[derive(Clone, Default)]
struct List { router: Vec<Mac>, prefix: Vec<(u128, u32)>, dev: BTreeMap<u8, (String, u32, Mac)>, by_ip: HashMap<u32, u8>, by_mac: HashMap<Mac, u8> }

fn mac(s: &str) -> Option<Mac> {
    let v: Vec<u8> = s.split(':').map(|x| u8::from_str_radix(x, 16).ok().filter(|_| x.len() == 2)).collect::<Option<_>>()?;
    v.try_into().ok()
}
impl List {
    fn add(&mut self, n: u8, kind: &str, ip: u32, m: Mac) -> Option<()> {
        if self.dev.contains_key(&n) || self.by_ip.contains_key(&ip) || self.by_mac.contains_key(&m) || m[0] & 1 == 1 || !private4(ip) { return None; }
        self.dev.insert(n, (kind.into(), ip, m));
        self.by_ip.insert(ip, n);
        self.by_mac.insert(m, n);
        Some(())
    }
    fn line(&mut self, l: &str) -> Option<()> {
        let w: Vec<&str> = l.split_whitespace().collect();
        match w[..] {
            [] => Some(()),
            [c, ..] if c.starts_with('#') => Some(()),
            ["router", m] => { let m = mac(m)?; if self.router.contains(&m) { return None; } self.router.push(m); Some(()) }
            ["prefix", p] => {
                let (a, b) = p.split_once('/')?;
                let b: u32 = b.parse().ok().filter(|b| (16..=128).contains(b))?;
                self.prefix.push((u128::from(a.parse::<Ipv6Addr>().ok()?) >> (128 - b), b));
                Some(())
            }
            ["device", n, kind, ip, m] => {
                let n = n.parse().ok().filter(|n| (1..=200).contains(n))?;
                if !TYPES.contains(&kind) { return None; }
                self.add(n, kind, ip.parse::<Ipv4Addr>().ok()?.into(), mac(m)?)
            }
            _ => None,
        }
    }
    fn read(path: &str) -> List {
        let mut l = List::default();
        let t = std::fs::read_to_string(path).unwrap_or_else(|_| stop("the list cannot be read"));
        for (i, x) in t.lines().enumerate() { if l.line(x).is_none() { stop(&format!("line {} of the list is wrong", i + 1)) } }
        if l.router.is_empty() || l.dev.is_empty() { stop("the list needs a router and a device") }
        if l.router.iter().any(|m| l.by_mac.contains_key(m)) { stop("a device has the router's hardware address") }
        l
    }
}

fn private4(a: u32) -> bool {
    let o = a.to_be_bytes();
    o[0] == 10 || o[0] == 172 && (16..=31).contains(&o[1]) || o[0] == 192 && o[1] == 168
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum End { Dev(u8), Near(u32), Far, Wrong } // Wrong: a listed address with a hardware address that is not its own

#[derive(Default, Clone)]
struct PerDev { own: u64, routed: u64, wrong: u64, v6: u64, v6_up: u64, syn_out: u64 }

#[derive(Default)]
struct Filter {
    list: List, near: HashMap<(u8, u128), u32>, name: HashMap<Mac, u32>, far6: HashMap<u128, u32>,
    seen: u64, kept: u64, wrong: u64, v6_unplaced: u64, v6_unnamed: u64, v6_foreign: u64, dev: BTreeMap<u8, PerDev>, pairs: BTreeMap<(u8, u8), u64>,
}

/// What the counters get. `v4`: always IPv4 (IPv6 turned into it with the same length); `far6`: it stands for IPv6 to or from outside.
struct Out { native: Vec<u8>, v4: Vec<u8>, far6: bool, tcp: bool, http: bool, carrier: bool, src: End }

impl Filter {
    fn new(list: List) -> Filter { Filter { list, ..Default::default() } }
    fn near(&mut self, k: (u8, u128)) -> u32 { let n = self.near.len() as u32; *self.near.entry(k).or_insert(256 + n % 0xfe00) }
    fn end4(&mut self, ip: u32, m: &[u8]) -> End {
        if let Some(&n) = self.list.by_ip.get(&ip) {
            return if self.list.dev[&n].2 == m || self.list.router.iter().any(|r| r == m) { End::Dev(n) } else { End::Wrong };
        }
        if private4(ip) { End::Near(self.near((4, ip as u128))) } else { End::Far }
    }
    fn end6(&mut self, ip: u128, m: &[u8]) -> End {
        let m: Mac = m.try_into().unwrap();
        if ip >> 120 == 0xff { return End::Far; }
        if let Some(&n) = self.list.by_mac.get(&m) { return End::Dev(n); }
        if self.list.router.contains(&m) {
            let home = ip >> 121 == 0xfc >> 1 || ip >> 118 == 0xfe80 >> 6 || self.list.prefix.iter().any(|(p, b)| ip >> (128 - b) == *p);
            return if home { End::Near(self.near((6, ip))) } else { End::Far };
        }
        match self.name.get(&m).copied() { // as the kernel: by its IPv4 address when that is known
            Some(a) => End::Near(self.near((4, a as u128))),
            None => { self.v6_unnamed += 1; let mut b = [0; 16]; b[10..].copy_from_slice(&m); End::Near(self.near((0, u128::from_be_bytes(b)))) }
        }
    }
    /// None: dropped.
    fn take(&mut self, f: &[u8]) -> Option<Out> {
        self.seen += 1;
        let mut at = 12;
        let mut et = u16::from_be_bytes([*f.get(12)?, *f.get(13)?]);
        while matches!(et, 0x8100 | 0x88a8 | 0x9100) { at += 4; et = u16::from_be_bytes([*f.get(at)?, *f.get(at + 1)?]); }
        let p = f.get(at + 2..)?;
        let (sm, dm) = (&f[6..12], &f[..6]);
        let (src, dst, six, plen, proto, l4) = match (et, p.first()? >> 4) {
            (0x800, 4) if p.len() >= 20 => {
                let (s, d) = (u32::from_be_bytes(p[12..16].try_into().unwrap()), u32::from_be_bytes(p[16..20].try_into().unwrap()));
                if private4(s) && !self.list.router.iter().any(|r| r == sm) { self.name.insert(sm.try_into().unwrap(), s); }
                let first = u16::from_be_bytes([p[6], p[7]]) & 0x1fff == 0;
                (self.end4(s, sm), self.end4(d, dm), false, u16::from_be_bytes([p[2], p[3]]) as u64, p[9], if first { p.get((p[0] & 15) as usize * 4..).unwrap_or(&[]) } else { &[] })
            }
            (0x86dd, 6) if p.len() >= 40 => {
                let (s, d) = (u128::from_be_bytes(p[8..24].try_into().unwrap()), u128::from_be_bytes(p[24..40].try_into().unwrap()));
                (self.end6(s, sm), self.end6(d, dm), true, 40 + u16::from_be_bytes([p[4], p[5]]) as u64, p[6], &p[40..])
            }
            _ => return None,
        };
        if src == End::Wrong || dst == End::Wrong {
            self.wrong += 1;
            for (ip, e) in [(12, src), (16, dst)] { if e == End::Wrong { let n = self.list.by_ip[&u32::from_be_bytes(p[ip..ip + 4].try_into().unwrap())]; self.dev.entry(n).or_default().wrong += 1; } }
            return None;
        }
        if !matches!(src, End::Dev(_)) && !matches!(dst, End::Dev(_)) {
            if six && matches!(src, End::Near(_)) && dst == End::Far && p[24] != 0xff && self.list.router.iter().any(|r| r == sm) { self.v6_unplaced += plen; }
            return None;
        }
        self.kept += 1;
        let syn = proto == 6 && l4.len() >= 14 && l4[13] & 0x12 == 0x02;
        if let End::Dev(n) = src {
            let d = self.dev.entry(n).or_default();
            if six && p[8] & 0xfe != 0xfc && !(p[8] == 0xfe && p[9] & 0xc0 == 0x80) && p[8..24] != [0; 16] {
                let a = u128::from_be_bytes(p[8..24].try_into().unwrap());
                if !self.list.prefix.iter().any(|(q, b)| a >> (128 - b) == *q) { self.v6_foreign += 1; }
            }
            if six { d.v6 += 1 } else if self.list.dev[&n].2 == sm { d.own += 1 } else { d.routed += 1 }
            if dst == End::Far {
                if six && p[24] != 0xff { d.v6_up += plen }
                d.syn_out += syn as u64;
            }
            if let (End::Dev(m), true) = (dst, syn && PORTS.contains(&u16::from_be_bytes([l4[2], l4[3]]))) { *self.pairs.entry((n, m)).or_default() += 1; }
        }
        let id = |e: End| match e { End::Dev(n) => Some(n as u32), End::Near(k) => Some(k), _ => None };
        let hw = |e: End| match id(e) { Some(k) => { let b = k.to_be_bytes(); [2, 0x99, 0, b[1], b[2], b[3]] } None => [2, 0x99, 0xff, 0, 0, 1] };
        let mut native = Vec::with_capacity(14 + p.len());
        native.extend_from_slice(&hw(dst));
        native.extend_from_slice(&hw(src));
        native.extend_from_slice(&et.to_be_bytes());
        native.extend_from_slice(p);
        let a4 = |k: u32| (0x0a63_0000 | k).to_be_bytes();
        for (e, s) in [(src, true), (dst, false)] {
            let Some(k) = id(e) else { continue };
            if six {
                let i = 14 + if s { 8 } else { 24 };
                let mut a = [0u8; 16];
                a[0] = 0xfd; a[1] = 0x99; a[3] = (k > 255) as u8; a[12..].copy_from_slice(&k.to_be_bytes());
                native[i..i + 16].copy_from_slice(&a);
            } else {
                let i = 14 + if s { 12 } else { 16 };
                native[i..i + 4].copy_from_slice(&a4(k));
            }
        }
        let mut v4 = vec![];
        if six {
            // the same bytes as an IPv4 packet: 20 bytes of header and 20 of options, so that the length stays equal
            let mut as4 = |e: End, i: usize| match id(e) {
                Some(k) => a4(k),
                None if p[i] == 0xff => [239, 1, 1, 1],
                None => { let n = self.far6.len() as u32 + 1; (*self.far6.entry(u128::from_be_bytes(p[i..i + 16].try_into().unwrap())).or_insert(n) & 0xff_ffff).to_be_bytes() } // 0.x.x.x: no real server has it
            };
            v4.extend_from_slice(&native[..12]);
            v4.extend_from_slice(&[8, 0, 0x4a, 0]);
            v4.extend_from_slice(&(plen.min(65535) as u16).to_be_bytes());
            v4.extend_from_slice(&[0, 0, 0, 0, 64, proto, 0, 0]);
            v4.extend_from_slice(&as4(src, 8));
            v4.extend_from_slice(&as4(dst, 24));
            v4.extend_from_slice(&[1; 20]);
            v4.extend_from_slice(&l4[..l4.len().min(60)]);
        }
        Some(Out { far6: six && (src == End::Far || dst == End::Far), tcp: proto == 6, carrier: !six && [12, 16].iter().any(|&i| p[i] == 100 && p[i + 1] & 0xc0 == 64), http: proto == 6 && l4.len() > 20 && l4.get((l4[12] >> 4) as usize * 4..).is_some_and(|b| b.starts_with(b"HTTP/1.")), native, v4, src })
    }
}

/// A counter: gets a pcap, and its lines are collected in memory.
struct Tool { name: &'static str, child: Child, pipe: Option<BufWriter<ChildStdin>>, lines: Option<JoinHandle<Vec<String>>>, dead: bool }
fn collect(r: impl Read + Send + 'static) -> JoinHandle<Vec<String>> {
    std::thread::spawn(move || { let mut s = vec![]; let _ = BufReader::new(r).read_to_end(&mut s); String::from_utf8_lossy(&s).lines().map(str::to_string).collect() })
}
impl Tool {
    fn start(name: &'static str, path: &str, args: &[&str]) -> Tool {
        let mut child = Command::new(path).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap_or_else(|_| stop(&format!("{name} does not start")));
        let lines = Some(collect(child.stdout.take().unwrap()));
        let pipe = Some(BufWriter::with_capacity(1 << 20, child.stdin.take().unwrap()));
        let mut t = Tool { name, child, pipe, lines, dead: false };
        let mut h = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0];
        h.extend_from_slice(&1u32.to_le_bytes());
        t.write(&h);
        t
    }
    fn write(&mut self, b: &[u8]) { if !self.dead && self.pipe.as_mut().unwrap().write_all(b).is_err() { self.dead = true } }
    fn frame(&mut self, ts: (u32, u32), f: &[u8], keep: usize, full: u32) {
        let n = f.len().min(keep);
        let mut h = [0u8; 16];
        for (i, v) in [ts.0, ts.1, n as u32, full.max(n as u32)].iter().enumerate() { h[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes()); }
        self.write(&h);
        self.write(&f[..n]);
    }
    fn end(mut self) -> (&'static str, bool, Vec<String>) {
        if self.pipe.as_mut().unwrap().flush().is_err() { self.dead = true }
        drop(self.pipe.take());
        let l = self.lines.take().unwrap().join().unwrap_or_default();
        let ok = self.child.wait().is_ok_and(|s| s.success());
        (self.name, ok && !self.dead, l)
    }
}

#[derive(Default)]
struct Got { dead: Vec<&'static str>, alerts: BTreeMap<(&'static str, u8), Vec<(f64, u16)>>, shadow: HashSet<u8>, second: Option<HashSet<(String, u8)>>, top: BTreeMap<u8, [u64; 5]>, elf_lan: u64, http: u64 }

struct Tools { main: Tool, shadow: Tool, slow: Tool, drop: Tool, ctl: Tool, second: Option<Tool> }
impl Tools {
    fn start(dir: &str, second: &Option<String>) -> Tools {
        let t = |n: &'static str, f: &str| Tool::start(n, &format!("{dir}/{f}"), &["x"]);
        Tools { main: t("bulk", "bulk"), shadow: t("shadow", "bulk"), slow: t("slowscan", "slowscan"), drop: t("dropscan", "dropscan"), ctl: t("ctlscan", "ctlscan"), second: second.as_ref().map(|p| Tool::start("second", p, &[])) }
    }
    fn frame(&mut self, ts: (u32, u32), o: &Out, full: u32) {
        let b = if o.v4.is_empty() { &o.native } else { &o.v4 };
        if !o.far6 { self.main.frame(ts, b, HEAD, full); }
        self.shadow.frame(ts, b, HEAD, full);
        if o.tcp {
            if !o.carrier { self.slow.frame(ts, &o.native, HEAD, full); } // the kernel's rule 150 does not take 100.64.0.0/10 for the internet, slowscan does
            self.drop.frame(ts, &o.native, if o.http { usize::MAX } else { START }, full);
            self.ctl.frame(ts, &o.native, START, full);
        }
        if let Some(s) = &mut self.second { s.frame(ts, &o.native, usize::MAX, full); }
    }
    fn end(self) -> Got {
        let mut g = Got::default();
        let all = [Some(self.main), Some(self.shadow), Some(self.slow), Some(self.drop), Some(self.ctl), self.second];
        for (name, ok, lines) in all.into_iter().flatten().map(Tool::end) {
            if !ok { g.dead.push(name); }
            if name == "second" { g.second = Some(HashSet::new()); }
            for l in &lines {
                let c: Vec<&str> = l.split('\t').collect();
                let num = |i: usize| c.get(i).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
                let dev = |i: usize| c.get(i).and_then(|a| device(a));
                match (name, c[0]) {
                    ("bulk", "A") => if let (Some(n), Some(r)) = (dev(3), RULES.iter().find(|r| c[2].starts_with(**r))) { g.alerts.entry((r, n)).or_default().push((num(4), num(5) as u16)); },
                    ("shadow", "A") => if let (Some(n), true) = (dev(3), c[2].starts_with("118")) { g.shadow.insert(n); },
                    ("bulk", "D") => if let Some(n) = dev(3) { let t = g.top.entry(n).or_default(); for (k, i) in [7, 8, 9].into_iter().enumerate() { t[k] = t[k].max(num(i) as u64); } t[3] += num(10) as u64; },
                    ("slowscan", "R") if c.get(2) == Some(&"slow") => if let Some(n) = dev(3) { g.alerts.entry(("slow", n)).or_default().push((num(6), num(4) as u16)); },
                    ("slowscan", "M") if c.get(4) == Some(&"sweep600") => if let Some(n) = dev(3) { let t = g.top.entry(n).or_default(); t[4] = t[4].max(num(6) as u64); },
                    ("dropscan", "E") if c.get(3) == Some(&"elf_http") => if let Some(n) = dev(4) {
                        if c.last().is_some_and(|d| d.starts_with("out")) { g.alerts.entry(("elf_http", n)).or_default().push((num(2), num(7) as u16)); } else { g.elf_lan += 1; }
                    },
                    ("dropscan", "S") => g.http = l.split_whitespace().find_map(|x| x.strip_prefix("http_responses=")?.parse().ok()).unwrap_or(0),
                    ("ctlscan", "E") if c.get(3).is_some_and(|k| k.starts_with("mirai")) => if let Some(n) = dev(4) { g.alerts.entry(("mirai", n)).or_default().push((num(2), num(7) as u16)); },
                    ("second", "ALERT") => if let (Some(r), Some(n)) = (c.get(1), c.get(2).and_then(|x| x.parse().ok())) { g.second.as_mut().unwrap().insert((r.to_string(), n)); },
                    _ => {}
                }
            }
        }
        g
    }
}
/// The number of a listed device from its new address, None for any other.
fn device(a: &str) -> Option<u8> {
    if let Some(n) = a.strip_prefix("10.99.0.") { return n.parse().ok(); }
    if a.starts_with("fd99:0000:") { return u8::from_str_radix(a.rsplit(':').next()?, 16).ok(); }
    None
}

/// The live test: one known alert for each rule, from the test device, through the same filter and new counters.
fn live_test(dir: &str, second: &Option<String>) -> (usize, Option<usize>) {
    let (me, him, gw): (Mac, Mac, Mac) = ([2, 0, 0, 0, 0, 9], [2, 0, 0, 0, 0, 8], [2, 0, 0, 0, 0, 1]);
    let mut list = List { router: vec![gw], ..Default::default() };
    list.add(TEST, "other", 0xc0a8_fa09, me).unwrap();
    let six: Mac = [2, 0, 0, 0, 0, 7];
    list.add(TEST6, "other", 0xc0a8_fa0a, six).unwrap();
    let mut f = Filter::new(list);
    let mut t = Tools::start(dir, second);
    let (mut now, mut id) = (1_700_000_000.0f64, 0u16);
    // over IPv6 a sixth neighbour and a Mirai hello, from the second test device; its first five neighbours are seen over IPv4
    for k in 0..7u8 {
        now += 0.02;
        let (v6, hello) = (k > 4, k == 6);
        let mut p = if hello { gw.to_vec() } else { vec![2, 0, 0, 0, 1, k] };
        p.extend_from_slice(&six);
        let pay: &[u8] = if hello { &[0, 0, 0, 1] } else { b"" };
        if v6 {
            p.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, 20 + pay.len() as u8, 6, 64, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
            p.extend_from_slice(&if hello { [0x26, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9] } else { [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9] });
        } else {
            p.extend_from_slice(&[8, 0, 0x45, 0, 0, 40, 9, k, 0, 0, 64, 6, 0, 0, 192, 168, 250, 10, 192, 168, 250, 30 + k]);
        }
        p.extend_from_slice(&[0xa0, k, if hello { 0 } else { 1 }, if hello { 23 } else { 0xbd }, 0, 0, 0, k, 0, 0, 0, 0, 0x50, if hello { 0x18 } else { 2 }, 1, 0, 0, 0, 0, 0]);
        p.extend_from_slice(pay);
        if let Some(o) = f.take(&p) { t.frame((now as u32, (now.fract() * 1e6) as u32), &o, p.len() as u32); }
    }
    let mut send = |out: bool, near: u32, far: [u8; 4], ports: (u16, u16), flags: u8, len: u16, pay: &[u8]| {
        id += 1;
        now += 0.02;
        let (my, other) = (0xc0a8_fa09u32.to_be_bytes(), if near > 0 { (0xc0a8_fa00 + near).to_be_bytes() } else { far });
        let om = if near > 0 { him } else { gw };
        let mut p = vec![];
        for m in if out { [om, me] } else { [me, om] } { p.extend_from_slice(&m); }
        p.extend_from_slice(&[8, 0, 0x45, 0]);
        p.extend_from_slice(&len.max(40 + pay.len() as u16).to_be_bytes());
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&[0, 0, 64, 6, 0, 0]);
        for a in if out { [my, other] } else { [other, my] } { p.extend_from_slice(&a); }
        for q in if out { [ports.0, ports.1] } else { [ports.1, ports.0] } { p.extend_from_slice(&q.to_be_bytes()); }
        p.extend_from_slice(&[0, 0, id.to_be_bytes()[0], id.to_be_bytes()[1], 0, 0, 0, 0, 0x50, flags, 1, 0, 0, 0, 0, 0]);
        p.extend_from_slice(pay);
        if let Some(o) = f.take(&p) { t.frame((now as u32, (now.fract() * 1e6) as u32), &o, 14 + len as u32); }
    };
    for k in 1..=6 { send(true, 20 + k, [0; 4], (40000, 445), 2, 0, b""); }
    for k in 1..=33 { send(true, 0, [198, 51, 100, k], (41000 + k as u16, 23), 2, 0, b""); }
    send(false, 0, [203, 0, 113, 5], (42000, 80), 0x18, 0, b"HTTP/1.1 200 OK\r\n\r\n\x7fELF\x01\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x28\0");
    send(true, 0, [203, 0, 113, 6], (43000, 23), 0x18, 0, &[0, 0, 0, 1]);
    for _ in 0..840 { send(true, 0, [203, 0, 113, 7], (44000, 443), 0x10, 60000, b""); }
    let g = t.end();
    let all = |r: &str, has: &dyn Fn(u8) -> bool| has(TEST) && (!matches!(r, "117" | "mirai") || has(TEST6));
    let n = if g.dead.is_empty() { RULES.iter().filter(|r| all(r, &|d| g.alerts.contains_key(&(**r, d)))).count() } else { 0 };
    (n, g.second.map(|s| RULES.iter().filter(|r| all(r, &|d| s.contains(&(r.to_string(), d)))).count()))
}

struct Capture { child: Child, r: BufReader<std::process::ChildStdout>, err: Receiver<Option<u64>>, buf: Vec<u8> }
impl Capture {
    fn start(cmd: &[String], seg: u32) -> Capture {
        let c: Vec<String> = cmd.iter().map(|x| x.replace("{n}", &seg.to_string())).collect();
        let mut child = Command::new(&c[0]).args(&c[1..]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap_or_else(|_| stop("the capture does not start"));
        let (tx, err) = channel();
        let e = BufReader::new(child.stderr.take().unwrap());
        std::thread::spawn(move || {
            let mut lost = None;
            for l in e.split(b'\n').map_while(Result::ok) {
                let l = String::from_utf8_lossy(&l);
                if l.contains("dropped by") { if let Some(n) = l.split_whitespace().next().and_then(|x| x.parse::<u64>().ok()) { lost = Some(lost.unwrap_or(0) + n); } }
            }
            let _ = tx.send(lost);
        });
        let mut r = BufReader::with_capacity(1 << 22, child.stdout.take().unwrap());
        let mut h = [0u8; 24];
        if r.read_exact(&mut h).is_ok() && (h[..4] != [0xd4, 0xc3, 0xb2, 0xa1] || h[20..22] != [1, 0]) { stop("the capture is not a classic pcap of Ethernet frames") }
        Capture { child, r, err, buf: vec![] }
    }
    /// Seconds, microseconds, length on the wire; the frame is in `buf`.
    fn next(&mut self) -> Option<((u32, u32), u32)> {
        let mut h = [0u8; 16];
        self.r.read_exact(&mut h).ok()?;
        let u = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().unwrap());
        if u(8) > 1 << 20 { stop("the capture is damaged") }
        self.buf.resize(u(8) as usize, 0);
        self.r.read_exact(&mut self.buf).ok()?;
        Some(((u(0), u(4)), u(12)))
    }
    /// Frames lost, by the capture program's own closing line; None if it gives none.
    /// The second value: it has ended. One that ignores the signal, or may not be signalled, loses its pipe and is then left behind.
    fn end(mut self) -> (Option<u64>, bool) {
        unsafe { kill(self.child.id() as i32, 2); }
        let until = Instant::now() + Duration::from_secs(10);
        let mut r = self.r;
        std::thread::spawn(move || { let mut b = vec![0; 1 << 16]; while Instant::now() < until && r.read(&mut b).is_ok_and(|n| n > 0) {} });
        while Instant::now() < until + Duration::from_secs(3) {
            if matches!(self.child.try_wait(), Ok(Some(_))) { return (self.err.recv_timeout(Duration::from_secs(3)).unwrap_or(None), true); }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        std::thread::sleep(Duration::from_millis(500));
        (None, matches!(self.child.try_wait(), Ok(Some(_))))
    }
}

fn check(list: List, secs: f64, cmd: &[String]) {
    let mut f = Filter::new(list);
    let mut c = Capture::start(cmd, 1);
    let mut from = None;
    while let Some((ts, _)) = c.next() {
        let t = ts.0 as f64 + ts.1 as f64 / 1e6;
        if t - *from.get_or_insert(t) >= secs { break; }
        let b = std::mem::take(&mut c.buf);
        f.take(&b);
        c.buf = b;
    }
    let (lost, _) = c.end();
    println!("frames {} kept {} dropped {} lost {}", f.seen, f.kept, f.seen - f.kept, lost.map_or("unknown".into(), |n| n.to_string()));
    for (n, (kind, ..)) in &f.list.dev {
        let d = f.dev.get(n).cloned().unwrap_or_default();
        let v = if d.wrong > 0 { "NOT ITS OWN HARDWARE ADDRESS" } else if d.own + d.routed == 0 { "NOT SEEN" } else if d.own == 0 { "placed, behind the router: IPv6 not measured" } else { "placed" };
        println!("device {n} {kind}: own {} router {} wrong {} ipv6 {}: {v}", d.own, d.routed, d.wrong, d.v6);
    }
    if lost.is_none() { println!("loss figure: NOT READABLE, do not start"); }
    println!("ipv6 bytes that cannot be placed: {}", f.v6_unplaced);
    for ((a, b), n) in &f.pairs { println!("connection seen on a port of rule 117: device {a} to device {b}, {n}"); }
}

fn main() {
    std::panic::set_hook(Box::new(|i| eprintln!("STOP, a fault in the runner at line {}", i.location().map_or(0, |l| l.line()))));
    unsafe { umask(0o077); if setrlimit(4, &[0, 0]) != 0 { stop("core dumps cannot be turned off") } }
    let a: Vec<String> = std::env::args().skip(1).collect();
    let host = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    #[cfg(target_os = "linux")]
    if host("/proc/sys/kernel/core_pattern").is_empty() || host("/proc/swaps").is_empty() { stop("/proc cannot be read, so the host cannot be checked") }
    if let Err(e) = safe_host(&host("/proc/sys/kernel/core_pattern"), &host("/proc/swaps"), a.iter().any(|x| x == "--swap-is-encrypted")) { stop(e) }
    let cut = a.iter().position(|x| x == "--").unwrap_or_else(|| stop("no capture command"));
    let (a, cmd) = (&a[..cut], &a[cut + 1..]);
    if cmd.is_empty() { stop("no capture command") }
    if (a.len() == 3 || a.len() == 4 && a[3] == "--swap-is-encrypted") && a[0] == "check" { return check(List::read(&a[1]), a[2].parse().unwrap_or_else(|_| stop("seconds?")), cmd); }
    if a.len() < 4 || a[0] != "run" { stop("see the usage at the top of the source") }
    let opt = |n: &str| a.iter().position(|x| x == n).and_then(|i| a.get(i + 1).cloned());
    let num = |n: &str, d: f64| opt(n).map_or(d, |v| v.parse().unwrap_or_else(|_| stop("a number is wrong")));
    let (mut days, segments, mut offset) = (num("--days", 14.0) as i64, num("--segments", 1e9) as u32, num("--offset", 0.0));
    let resume = a.iter().any(|x| x == "--resume");
    if !(1..=14).contains(&days) || offset.abs() > 14.0 { stop("at most 14 days, and a real time zone") }
    watch(num("--patience", 120.0) as u64);
    let (second, fcheck) = (opt("--second"), opt("--filter-check"));
    let (dir, out) = (&a[2], &a[3]);
    let list = List::read(&a[1]);
    if resume { if !std::path::Path::new(&format!("{out}/closed")).is_dir() { stop("there is nothing to resume") } }
    else if std::fs::create_dir(out).is_err() || std::fs::create_dir(format!("{out}/closed")).is_err() { stop("the output folder must be new, or say --resume") }
    let file = |n: &str| {
        let torn = std::fs::read(format!("{out}/{n}")).is_ok_and(|b| b.last().is_some_and(|c| *c != b'\n')); // a line that a power cut left unfinished
        let mut f = std::fs::OpenOptions::new().append(true).create(true).open(format!("{out}/{n}")).unwrap_or_else(|_| stop("a file cannot be written"));
        if torn && f.write_all(b"\n").is_err() { stop("a file cannot be written") }
        f
    };
    let (mut health, mut counts, mut asks) = (file("health.tsv"), file("closed/counts.tsv"), file("closed/questions.tsv"));
    let (mut first, mut slots, mut empty): (Option<i64>, HashSet<(u8, u64)>, u32) = (None, HashSet::new(), 0);
    // what a resumed run must know: the first day, the days agreed, the time zone, and which device numbers there were
    let (mut from, mut asked) = (1, HashSet::<String>::new());
    if resume {
        let t = host(&format!("{out}/start.tsv"));
        let c: Vec<&str> = t.lines().next().unwrap_or("").split('\t').collect();
        if let [a, b, z] = c[..] {
            let (Ok(a), Ok(b), Ok(z)) = (a.parse(), b.parse(), z.parse()) else { stop("the start file is damaged") };
            (first, days, offset) = (Some(a), b, z);
            let had: Vec<&str> = t.lines().skip(1).collect();
            if list.dev.iter().any(|(n, d)| !had.contains(&format!("{n}\t{}", d.0).as_str())) { stop("the list has a new device; devices may only be taken out") }
        } else if !t.is_empty() || !host(&format!("{out}/health.tsv")).trim().is_empty() { stop("the start file is damaged or gone, so the agreed end is not known; this study cannot go on") }
        from = 1 + host(&format!("{out}/health.tsv")).lines().filter_map(|l| l.split('\t').find_map(|x| x.strip_prefix("segment=")?.parse::<u32>().ok())).max().unwrap_or(0);
        asked = host(&format!("{out}/closed/questions.tsv")).lines().filter_map(|l| Some(l.split("\tfirst=").next()?.to_string())).collect();
    }
    let local_day = |t: f64| ((t + offset * 3600.0 - 4.0 * 3600.0) / 86400.0).floor() as i64;
    let w = |f: &mut std::fs::File, l: String| if writeln!(f, "{l}").is_err() { stop("a file cannot be written") };
    let mut skip = None; // the first 10 minutes after a resume may have been counted before it
    for seg in from..from.saturating_add(segments) {
        step(true);
        let (test, test2) = live_test(dir, &second);
        let mut f = Filter::new(list.clone());
        let mut tools = Tools::start(dir, &second);
        let mut fc = fcheck.as_ref().map(|p| Tool::start("filter-check", p, &[&a[1]]));
        let mut c = Capture::start(cmd, seg);
        let (mut day, mut t0, mut t1) = (None, 0.0, 0.0);
        let mut new: BTreeMap<u8, u32> = BTreeMap::new();
        let mut last = false;
        loop {
            step(false);
            let Some((ts, full)) = c.next() else { break };
            step(true);
            let t = ts.0 as f64 + ts.1 as f64 / 1e6;
            let d = local_day(t);
            // nothing is counted past the days that were agreed, however the segments fall
            if first.is_some_and(|f| d - f >= days) { last = true; break; }
            if first.is_some_and(|f| d < f) { stop("the clock is before the first day") }
            if day.is_none() {
                (day, t0) = (Some(d), t);
                if first.is_none() {
                    first = Some(d);
                    // whole or not at all, and on disk before anything is counted
                    let s: String = std::iter::once(format!("{d}\t{days}\t{offset}\n")).chain(list.dev.iter().map(|(n, x)| format!("{n}\t{}\n", x.0))).collect();
                    let (new, name) = (format!("{out}/start.new"), format!("{out}/start.tsv"));
                    let done = || -> std::io::Result<()> {
                        let mut f = std::fs::File::create(&new)?;
                        f.write_all(s.as_bytes())?;
                        f.sync_all()?;
                        std::fs::rename(&new, &name)?;
                        std::fs::File::open(out)?.sync_all()
                    };
                    if done().is_err() { stop("a file cannot be written") }
                }
                if resume && skip.is_none() { skip = Some((t / 600.0) as u64); }
                w(&mut health, format!("B\tday={}\tsegment={seg}", d - first.unwrap() + 1)); // without its H row this segment was lost
                if health.sync_all().is_err() { stop("a file cannot be written") }
            }
            if Some(d) != day { break; }
            t1 = t;
            let b = std::mem::take(&mut c.buf);
            if let Some(x) = &mut fc { x.frame(ts, &b, usize::MAX, full); }
            if let Some(o) = f.take(&b) {
                if let End::Dev(n) = o.src { if skip != Some((t / 600.0) as u64) && slots.insert((n, (t / 600.0) as u64)) { *new.entry(n).or_default() += 1; } }
                tools.frame(ts, &o, full);
            }
            c.buf = b;
        }
        step(true);
        let (lost, ended) = c.end();
        step(true);
        let g = tools.end();
        step(true);
        let filter = fc.map(|x| { let (_, ok, l) = x.end(); let want = [format!("KEPT\t{}", f.kept), format!("DROPPED\t{}", f.seen - f.kept)]; ok && l == want });
        let Some(day) = day else { if last { break; } empty += 1; if empty >= 5 { stop("the capture gave nothing five times") } if seg < segments { std::thread::sleep(std::time::Duration::from_secs(1)); } continue };
        empty = 0;
        let n = day - *first.get_or_insert(day) + 1;
        let yes = |b: Option<bool>| b.map_or("-", |b| if b { "yes" } else { "NO" });
        for (d, (kind, ..)) in &list.dev {
            let (p, t) = (f.dev.get(d).cloned().unwrap_or_default(), g.top.get(d).copied().unwrap_or_default());
            w(&mut counts, format!("C\t{n}\t{seg}\t{d}\t{kind}\tslots={}\tm60={}\tm900={}\tpeers={}\tadmin={}\tslow={}\tsyn_out={}\tv6_up={}\tv6={}", new.get(d).unwrap_or(&0), t[0], t[1], t[2], t[3], t[4], p.syn_out, p.v6_up, if p.own > 0 { "placed" } else { "not_measured" }));
        }
        for ((rule, d), v) in &g.alerts {
            if !list.dev.contains_key(d) { continue; }
            w(&mut counts, format!("A\t{n}\t{seg}\t{rule}\t{d}\t{}", v.len()));
            if !asked.insert(format!("Q\tday={n}\trule={rule}\tdevice={d}")) { continue; } // one question for one alert of the day
            let t = g.top.get(d).copied().unwrap_or_default();
            let x = v.iter().map(|x| x.0).fold(f64::MAX, f64::min);
            let s = ((x + offset * 3600.0).rem_euclid(86400.0) / 600.0) as u32;
            w(&mut asks, format!("Q\tday={n}\trule={rule}\tdevice={d}\tfirst={:02}:{}0\ttimes={}\tport={}\tMB_in_a_minute={:.0}\tMB_in_15_minutes_to_one_place={:.0}", s / 6, s % 6, v.len(), v[0].1, t[0] as f64 / 1e6, t[1] as f64 / 1e6));
        }
        for d in &g.shadow { w(&mut counts, format!("V\t{n}\t{seg}\t{d}\talso_without_ipv6={}", g.alerts.contains_key(&("118", *d)) as u8)); }
        if let Some(s) = &g.second {
            let mine: HashSet<(String, u8)> = g.alerts.keys().map(|(r, d)| (r.to_string(), *d)).collect();
            for r in RULES { w(&mut counts, format!("X\t{n}\t{seg}\t{r}\tdiffer={}", mine.symmetric_difference(s).filter(|x| x.0 == r).count())); }
        }
        // T closes the counts of a segment and H the segment, each on disk before the next: a power cut leaves no H without its counts
        w(&mut counts, format!("T\t{n}\t{seg}\thttp_responses={}\telf_lan={}\tv6_unplaced={}\tv6_unnamed={}\tv6_foreign={}\tend=1", g.http, g.elf_lan, f.v6_unplaced, f.v6_unnamed, f.v6_foreign));
        if counts.sync_all().is_err() || asks.sync_all().is_err() { stop("a file cannot be written") }
        w(&mut health, format!("H\tday={n}\tsegment={seg}\thours={:.2}\ttest={test}/5\ttest_second={}\tfilter_agrees={}\tframes={}\tkept={}\tdropped={}\twrong_address={}\tlost={}\tdead={}\tend=1",
            (t1 - t0) / 3600.0, test2.map_or("-".into(), |x| format!("{x}/5")), yes(filter), f.seen, f.kept, f.seen - f.kept, f.wrong, lost.map_or("unknown".into(), |x| x.to_string()), g.dead.join(",")));
        if health.sync_all().is_err() { stop("a file cannot be written") }
        if last { break; }
        if !ended { stop("the capture does not end; the day so far is written, use --resume when it is gone") }
        if seg == from && lost.is_none() && !a.iter().any(|x| x == "--without-loss-figure") { stop("the capture gives no figure for lost frames, so rule 118 can get no verdict; the day so far is written") }
    }
}
