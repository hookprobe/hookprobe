// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 113: a bot talking to its control server in one of a few well-known plain-text or fixed-byte protocols. Looks at
//! the START of each TCP payload, one frame at a time, no reassembly. Reads one pcap or pcapng on stdin.
//!   irc:         a local client's payload starts with `NICK ` and a name, or with IRC's `USER ` line, which has four
//!                parameters, the last after ` :` (RFC 1459); an FTP or POP3 login, `USER name`, has one. Any port
//!   mirai_hello: a local client sends exactly the 4 bytes 00 00 00 01
//!   mirai_ping:  a local client sends exactly 00 00 and the server answers exactly 00 00 on the same connection
//!   gafgyt:      the server's payload starts with `!* `
//!   text_ping:   the server's whole payload is `PING`, with or without a line end (a real IRC server sends `PING :name`)
//! "Starts" means the start of ANY segment of the connection, not only of the first one.
//! Only a local client and a public server count. One event per connection and kind.
//! Build: rustc --edition 2021 -O ctlscan.rs. Usage: ctlscan <label> [--before-day N] [--from-day N] [--local A.B.C.] < capture
//!
//! Event: label, epoch seconds, kind, client, client port, server, server port. Addresses stay in the local output.
use std::collections::{BTreeMap, HashSet};
use std::io::{BufReader, BufWriter, Read, Write};

fn private(a: &[u8]) -> bool {
    if a.len() == 16 {
        return a[0] & 0xfe == 0xfc || a[0] == 0xfe && a[1] & 0xc0 == 0x80;
    }
    a[0] == 10 || a[0] == 172 && a[1] & 0xf0 == 16 || a[0] == 192 && a[1] == 168
}
fn show(a: &[u8]) -> String {
    if a.len() == 4 { format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]) } else { a.chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect::<Vec<_>>().join(":") }
}
type Flow = (Vec<u8>, Vec<u8>, u16, u16); // client, server, client port, server port
/// The first line of an IRC registration: `NICK name`, or `USER user mode unused :real name`.
fn irc(b: &[u8]) -> bool {
    let line = b.split(|c| *c == b'\r' || *c == b'\n').next().unwrap_or(b"");
    let w: Vec<&[u8]> = line.splitn(5, |c| *c == b' ').collect();
    match w[0] {
        b"NICK" => w.len() > 1 && w[1].first().is_some_and(|c| c.is_ascii_graphic()),
        b"USER" => w.len() == 5 && w[1..4].iter().all(|x| !x.is_empty()) && w[4].starts_with(b":"),
        _ => false,
    }
}
struct St {
    local: Vec<u8>, // an address prefix that also counts as local (a lab with public addresses)
    n: BTreeMap<&'static str, u64>,
    flows: HashSet<(Flow, &'static str)>,
    /// the client sent 00 00: its server's answer completes the ping
    asked: HashSet<Flow>,
    days: HashSet<(Vec<u8>, u32)>, // local clients that sent TCP payload to a public server, per day
}
impl St {
    fn local(&self, a: &[u8]) -> bool { private(a) || !self.local.is_empty() && a.starts_with(&self.local) }
    fn public(&self, a: &[u8]) -> bool { !(self.local(a) || a.len() == 4 && (a[0] == 0 || a[0] == 127 || a[0] >= 224 || a[0] == 169 && a[1] == 254) || a.len() == 16 && (a[0] == 0xff || a[..15].iter().all(|x| *x == 0))) }
}

fn frame(f: &[u8], link: u32, ts: f64, label: &str, st: &mut St, out: &mut impl Write) -> Option<()> {
    let mut et = 0;
    let mut p = match link {
        1 => {
            et = u16::from_be_bytes([*f.get(12)?, *f.get(13)?]);
            f.get(14..)?
        }
        101 => f,
        113 => { et = u16::from_be_bytes([*f.get(14)?, *f.get(15)?]); f.get(16..)? }
        _ => return None,
    };
    if et == 0x8100 {
        p = p.get(4..)?;
    }
    let (src, dst, tcp) = match p.first()? >> 4 {
        4 => {
            let hl = (p[0] & 15) as usize * 4;
            let tot = u16::from_be_bytes([*p.get(2)?, *p.get(3)?]) as usize;
            if *p.get(9)? != 6 || u16::from_be_bytes([p[6], p[7]]) & 0x1fff != 0 {
                return None;
            }
            (p.get(12..16)?, p.get(16..20)?, p.get(hl..tot.min(p.len()).max(hl))?)
        }
        6 => {
            let l = u16::from_be_bytes([*p.get(4)?, *p.get(5)?]) as usize;
            if *p.get(6)? != 6 {
                return None;
            }
            (p.get(8..24)?, p.get(24..40)?, p.get(40..(40 + l).min(p.len()))?)
        }
        _ => return None,
    };
    let (sp, dp) = (u16::from_be_bytes([*tcp.first()?, *tcp.get(1)?]), u16::from_be_bytes([*tcp.get(2)?, *tcp.get(3)?]));
    let b = tcp.get((*tcp.get(12)? >> 4) as usize * 4..)?;
    if b.is_empty() {
        return None;
    }
    *st.n.entry("tcp_payload_frames").or_default() += 1;
    let out_ = st.local(src) && st.public(dst);
    if !out_ && !(st.public(src) && st.local(dst)) { return None }
    let k: Flow = if out_ { (src.to_vec(), dst.to_vec(), sp, dp) } else { (dst.to_vec(), src.to_vec(), dp, sp) };
    let kind = if out_ {
        *st.n.entry("to_public").or_default() += 1;
        st.days.insert((src.to_vec(), (ts / 86400.0) as u32));
        if b == [0, 0] { st.asked.insert(k); return None }
        if b.starts_with(b"USER ") && !irc(b) { *st.n.entry("user_login_not_irc").or_default() += 1 }
        if b == [0, 0, 0, 1] { "mirai_hello" } else if irc(b) { "irc" } else { return None }
    } else {
        *st.n.entry("from_public").or_default() += 1;
        if b == [0, 0] && st.asked.contains(&k) { "mirai_ping" } else if b.starts_with(b"!* ") { "gafgyt" } else if matches!(b, b"PING" | b"PING\n" | b"PING\r\n") { "text_ping" } else { return None }
    };
    if st.flows.insert((k.clone(), kind)) {
        *st.n.entry(kind).or_default() += 1;
        let _ = writeln!(out, "E\t{label}\t{ts:.6}\t{kind}\t{}\t{}\t{}\t{}", show(&k.0), k.2, show(&k.1), k.3);
    }
    Some(())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let label = &a[1];
    let opt = |n: &str| a.iter().position(|x| x == n).map(|i| a[i + 1].clone());
    let day = |n: &str| opt(n).map(|v| v.parse::<f64>().unwrap() * 86400.0);
    let (before, from) = (day("--before-day"), day("--from-day"));
    let local = opt("--local").map_or(vec![], |v| v.split('.').filter(|x| !x.is_empty()).map(|x| x.parse().unwrap()).collect());
    let mut r = BufReader::with_capacity(1 << 22, std::io::stdin());
    let mut out = BufWriter::new(std::io::stdout());
    let mut st = St { local, n: BTreeMap::new(), flows: HashSet::new(), asked: HashSet::new(), days: HashSet::new() };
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
        frame(f, link, ts, label, &mut st, &mut out);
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
    let n = st.n.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ");
    let days = if kept > 0 { (hi - lo) / 86400.0 } else { 0.0 };
    writeln!(out, "S\t{label}\tframes={frames} kept={kept} span_days={days:.2} active_days={} client_days={} {n}", active.len(), st.days.len()).unwrap();
}
