// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 111: two slow-traffic meters, one frame at a time. Reads one pcap or pcapng on stdin.
//!   sweep: distinct public destinations one local source sent a TCP SYN to on ONE port without an answer,
//!          sliding over 60 s, 10 min and 1 h (read once a minute).
//!   dial:  connection attempts from one local source to ONE public address and port that got no SYN-ACK within
//!          10 s, sliding over 1 h. Retransmitted SYNs of one attempt count once.
//!   rules: the kernel's own rule-133 counter (ratelimit.rs `sweep_syn_at`: a 256-bit map per source and port, answered
//!          targets cleared, fixed windows, one alert a window, IPv4), as shipped (60 s, 64) and as proposed (600 s,
//!          32). Not modelled: the kernel's 64-slot table, where two busy keys can share a slot.
//! Prints each rule's alerts per source and port, and the highest reading per source, UTC day, meter and port. Addresses stay in the local output.
//! Build: rustc --edition 2021 -O slowscan.rs. Usage: slowscan <label> [--before-day N] [--from-day N] [--local A.B.C.] < capture
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufReader, BufWriter, Read, Write};

type A = [u8; 16];
const CAP: usize = 20_000; // destinations kept per source and port: far above any threshold studied
const KEYS: usize = 3_000_000;
const WIN: [(&str, f64); 3] = [("sweep60", 60.0), ("sweep600", 600.0), ("sweep3600", 3600.0)];

const RULES: [(&str, f64, u32); 2] = [("r133", 60.0, 64), ("slow", 600.0, 32)];

#[derive(Default, Clone, Copy)]
struct Sw { start: f64, probed: [u64; 4], answered: [u64; 4], fired: bool }
fn bit(d: &[u8]) -> (usize, u64) {
    let h = (u32::from_be_bytes(d.try_into().unwrap()).wrapping_mul(0x9E37_79B1) >> 24) as usize;
    (h >> 6, 1 << (h & 63))
}

fn addr(b: &[u8]) -> A {
    let mut a = [0; 16];
    if b.len() == 4 { a[10] = 0xff; a[11] = 0xff; a[12..].copy_from_slice(b) } else { a.copy_from_slice(b) }
    a
}
fn v4(a: &A) -> Option<&[u8]> { (a[..10] == [0; 10] && a[10..12] == [0xff, 0xff]).then(|| &a[12..]) }
fn show(a: &A) -> String {
    v4(a).map(|b| b.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(".")).unwrap_or_else(|| a.chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect::<Vec<_>>().join(":"))
}

#[derive(Default)]
struct St {
    local: Vec<u8>,
    n: BTreeMap<&'static str, u64>,
    last: f64,
    tick: f64,
    sweep: HashMap<(A, u16), HashMap<A, f64>>,
    /// one attempt: first SYN time, answered, already counted as failed
    calls: HashMap<(A, A, u16, u16), (f64, bool, bool)>,
    dial: HashMap<(A, A, u16), VecDeque<f64>>,
    rule: [HashMap<(A, u16), Sw>; 2],
    /// alerts, first alert, days with an alert
    alerts: BTreeMap<(&'static str, A, u16), (u64, f64, HashSet<u32>)>,
    max: BTreeMap<(A, u32, &'static str, u16), (usize, f64)>,
}
impl St {
    fn is_local(&self, a: &A) -> bool {
        if let Some(b) = v4(a) {
            return b[0] == 10 || b[0] == 172 && b[1] & 0xf0 == 16 || b[0] == 192 && b[1] == 168 || !self.local.is_empty() && b.starts_with(&self.local);
        }
        a[0] & 0xfe == 0xfc || a[0] == 0xfe && a[1] & 0xc0 == 0x80
    }
    fn is_public(&self, a: &A) -> bool {
        let special = v4(a).is_some_and(|b| b[0] == 0 || b[0] == 127 || b[0] >= 224 || b[0] == 169 && b[1] == 254) || v4(a).is_none() && a[0] == 0xff;
        !self.is_local(a) && !special
    }
    fn rule_syn(&mut self, src: A, dst: A, port: u16, t: f64) {
        let Some(d) = v4(&dst) else { return };
        let (w, b) = bit(d);
        for (i, (name, win, need)) in RULES.iter().enumerate() {
            let e = self.rule[i].entry((src, port)).or_insert(Sw { start: t, ..Default::default() });
            if t - e.start >= *win { *e = Sw { start: t, ..Default::default() } }
            e.probed[w] |= b;
            if !e.fired && (0..4).map(|k| (e.probed[k] & !e.answered[k]).count_ones()).sum::<u32>() >= *need {
                e.fired = true;
                let a = self.alerts.entry((name, src, port)).or_insert((0, t, HashSet::new()));
                a.0 += 1;
                a.2.insert((t / 86400.0) as u32);
            }
        }
    }
    fn note(&mut self, src: A, t: f64, m: &'static str, port: u16, v: usize) {
        let e = self.max.entry((src, (t / 86400.0) as u32, m, port)).or_insert((0, t));
        if v > e.0 { *e = (v, t) }
    }
    fn read(&mut self, t: f64) {
        let mut got = vec![];
        for ((s, p), d) in self.sweep.iter_mut() {
            d.retain(|_, x| t - *x <= 3600.0);
            let mut c = [0usize; 3];
            for x in d.values() {
                let age = t - *x;
                for i in 0..3 { if age >= 3.0 && age <= WIN[i].1 { c[i] += 1 } }
            }
            for i in 0..3 { if c[i] > 0 { got.push((*s, WIN[i].0, *p, c[i])) } }
        }
        self.sweep.retain(|_, d| !d.is_empty());
        let mut failed = vec![];
        self.calls.retain(|k, c| {
            if !c.1 && !c.2 && t - c.0 >= 10.0 { c.2 = true; failed.push((*k, c.0)) }
            t - c.0 < 120.0
        });
        for ((s, d, _, dp), x) in failed {
            *self.n.entry("failed_calls").or_default() += 1;
            if self.dial.len() < KEYS || self.dial.contains_key(&(s, d, dp)) { self.dial.entry((s, d, dp)).or_default().push_back(x) } else { *self.n.entry("dial_overflow").or_default() += 1 }
        }
        for ((s, _, p), q) in self.dial.iter_mut() {
            while q.front().is_some_and(|x| t - x > 3600.0) { q.pop_front(); }
            if q.len() > 1 { got.push((*s, "dial3600", *p, q.len())) }
        }
        self.dial.retain(|_, q| !q.is_empty());
        for (s, m, p, v) in got { self.note(s, t, m, p, v) }
    }
    fn time(&mut self, t: f64) {
        if self.last > 0.0 && t < self.last - 60.0 {
            // the file jumps back in time: no window may span the jump (doc 101 section 8)
            self.read(self.last);
            self.sweep.clear(); self.rule = Default::default(); self.calls.clear(); self.dial.clear();
            *self.n.entry("time_jumps").or_default() += 1;
            self.tick = t;
        } else if t - self.tick >= 60.0 {
            self.read(t);
            self.tick = t;
        }
        self.last = t;
    }
}

fn frame(f: &[u8], link: u32, ts: f64, st: &mut St) -> Option<()> {
    let mut et = 0;
    let mut p = match link {
        1 => { et = u16::from_be_bytes([*f.get(12)?, *f.get(13)?]); f.get(14..)? }
        101 => f,
        113 => { et = u16::from_be_bytes([*f.get(14)?, *f.get(15)?]); f.get(16..)? }
        _ => return None,
    };
    if et == 0x8100 { p = p.get(4..)?; }
    let (src, dst, tcp) = match p.first()? >> 4 {
        4 => {
            if *p.get(9)? != 6 || u16::from_be_bytes([p[6], p[7]]) & 0x1fff != 0 { return None; }
            (addr(p.get(12..16)?), addr(p.get(16..20)?), p.get((p[0] & 15) as usize * 4..)?)
        }
        6 => { if *p.get(6)? != 6 { return None; } (addr(p.get(8..24)?), addr(p.get(24..40)?), p.get(40..)?) }
        _ => return None,
    };
    let (sp, dp) = (u16::from_be_bytes([*tcp.first()?, *tcp.get(1)?]), u16::from_be_bytes([*tcp.get(2)?, *tcp.get(3)?]));
    let fl = *tcp.get(13)? & 0x17;
    if fl == 0x02 && st.is_local(&src) && st.is_public(&dst) {
        *st.n.entry("syn_out").or_default() += 1;
        let d = st.sweep.entry((src, dp)).or_default();
        if d.len() < CAP || d.contains_key(&dst) { d.insert(dst, ts); }
        st.rule_syn(src, dst, dp, ts);
        st.calls.entry((src, dst, sp, dp)).or_insert((ts, false, false));
    } else if fl == 0x12 && st.is_local(&dst) && st.is_public(&src) {
        *st.n.entry("synack_in").or_default() += 1;
        if let Some(d) = st.sweep.get_mut(&(dst, sp)) { d.remove(&src); }
        if let Some(s) = v4(&src) {
            let (w, b) = bit(s);
            for m in &mut st.rule { if let Some(e) = m.get_mut(&(dst, sp)) { e.answered[w] |= b } }
        }
        if let Some(c) = st.calls.get_mut(&(dst, src, dp, sp)) { c.1 = true }
    }
    Some(())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let label = &a[1];
    let before = a.iter().position(|x| x == "--before-day").map(|i| a[i + 1].parse::<f64>().unwrap() * 86400.0);
    let from = a.iter().position(|x| x == "--from-day").map(|i| a[i + 1].parse::<f64>().unwrap() * 86400.0);
    let mut r = BufReader::with_capacity(1 << 22, std::io::stdin());
    let mut out = BufWriter::new(std::io::stdout());
    let mut st = St::default();
    if let Some(i) = a.iter().position(|x| x == "--local") {
        st.local = a[i + 1].split('.').filter(|x| !x.is_empty()).map(|x| x.parse().unwrap()).collect();
    }
    let mut active = HashSet::new();
    let (mut frames, mut kept, mut lo, mut hi) = (0u64, 0u64, f64::MAX, 0f64);
    let mut m = [0u8; 4];
    r.read_exact(&mut m).expect("empty input");
    let mut buf = vec![];
    let mut each = |f: &[u8], link: u32, ts: f64| {
        frames += 1;
        if before.is_some_and(|b| ts >= b) || from.is_some_and(|b| ts < b) {
            return;
        }
        kept += 1;
        active.insert((ts / 86400.0) as u32);
        lo = lo.min(ts);
        hi = hi.max(ts);
        st.time(ts);
        frame(f, link, ts, &mut st);
    };
    if m == [0x0a, 0x0d, 0x0d, 0x0a] {
        // pcapng, little-endian, microseconds unless if_tsresol says otherwise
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
            if r.read_exact(&mut buf).is_err() {
                break;
            }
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
                each(&buf[20..20 + n], link, (((u(4) as u64) << 32) | u(8) as u64) as f64 * res);
            }
        }
    } else {
        let (big, nano) = match m { [0xd4, 0xc3, 0xb2, 0xa1] => (false, false), [0xa1, 0xb2, 0xc3, 0xd4] => (true, false), [0x4d, 0x3c, 0xb2, 0xa1] => (false, true), [0xa1, 0xb2, 0x3c, 0x4d] => (true, true), _ => panic!("not a pcap") };
        let u = |b: &[u8]| if big { u32::from_be_bytes(b.try_into().unwrap()) } else { u32::from_le_bytes(b.try_into().unwrap()) };
        let mut h = [0u8; 20];
        r.read_exact(&mut h).unwrap();
        let link = u(&h[16..20]) & 0xffff;
        let mut h = [0u8; 16];
        while r.read_exact(&mut h).is_ok() {
            let n = u(&h[8..12]) as usize;
            assert!(n < 1 << 20, "damaged record header after {frames} frames");
            buf.resize(n, 0);
            if r.read_exact(&mut buf).is_err() {
                break;
            }
            each(&buf, link, u(&h[..4]) as f64 + u(&h[4..8]) as f64 / if nano { 1e9 } else { 1e6 });
        }
    }
    let end = st.last + 11.0;
    st.read(end);
    for ((m, s, p), (n, t, d)) in &st.alerts {
        writeln!(out, "R\t{label}\t{m}\t{}\t{p}\t{n}\t{t:.0}\t{}", show(s), d.len()).unwrap();
    }
    for ((s, d, m, p), (v, t)) in &st.max {
        if *v >= 3 {
            writeln!(out, "M\t{label}\t{d}\t{}\t{m}\t{p}\t{v}\t{t:.0}", show(s)).unwrap();
        }
    }
    let n = st.n.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ");
    let days = if kept > 0 { (hi - lo) / 86400.0 } else { 0.0 };
    writeln!(out, "S\t{label}\tframes={frames} kept={kept} span_days={days:.2} active_days={} {n}", active.len()).unwrap();
}
