// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Doc 110: signs of a program being downloaded over plain TCP/HTTP, one frame at a time (no reassembly, as a
//! fixed-memory lens would see it). Reads one pcap or pcapng on stdin. Writes one line per event and a final summary.
//! Build: rustc --edition 2021 -O dropscan.rs. Usage: dropscan <label> [--before-day N] < capture > events.tsv
//!
//! Event: label, epoch seconds, kind, client, client port, server, server port, detail. Addresses stay in the local output.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufReader, BufWriter, Read, Write};

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}
fn private(a: &[u8]) -> bool {
    if a.len() == 16 {
        return a[0] & 0xfe == 0xfc || a[0] == 0xfe && a[1] & 0xc0 == 0x80;
    }
    a[0] == 10 || a[0] == 172 && a[1] & 0xf0 == 16 || a[0] == 192 && a[1] == 168
}
fn show(a: &[u8]) -> String {
    if a.len() == 4 { format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]) } else { a.chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect::<Vec<_>>().join(":") }
}
/// "\x7fELF", class 1|2, byte order 1|2, version 1; returns the machine number.
fn elf(b: &[u8]) -> Option<u16> {
    if b.len() < 20 || b[..4] != *b"\x7fELF" || !(1..=2).contains(&b[4]) || !(1..=2).contains(&b[5]) || b[6] != 1 {
        return None;
    }
    Some(if b[5] == 1 { u16::from_le_bytes([b[18], b[19]]) } else { u16::from_be_bytes([b[18], b[19]]) })
}
/// The last path part names a processor, as malware file names do: `bot.arm7`, `mips`, `x86_64`.
fn arch_name(path: &[u8]) -> bool {
    const A: [&str; 24] = ["arm", "arm4", "arm5", "arm6", "arm7", "armv4l", "armv5l", "armv6l", "armv7l", "arm4l", "arm5n", "mips", "mipsel", "mpsl", "mips64", "x86", "x86_64", "x64", "i586", "i686", "sh4", "ppc", "powerpc", "m68k"];
    let p = path.split(|&c| c == b'?').next().unwrap_or(b"");
    let last = p.rsplit(|&c| c == b'/').next().unwrap_or(b"");
    let l = String::from_utf8_lossy(last).to_ascii_lowercase();
    l.rsplit(|c| c == '.' || c == '-' || c == '_').next().is_some_and(|t| A.contains(&t) || t == "spc") || A.contains(&l.as_str())
}
fn header<'a>(h: &'a [u8], name: &[u8]) -> &'a [u8] {
    for l in h.split(|&c| c == b'\n') {
        if l.len() > name.len() && l[..name.len()].eq_ignore_ascii_case(name) {
            let v = &l[name.len()..];
            let v = v.strip_suffix(b"\r").unwrap_or(v);
            return v.strip_prefix(b" ").unwrap_or(v);
        }
    }
    b""
}

struct St {
    n: BTreeMap<&'static str, u64>,
    flows: HashSet<(Vec<u8>, Vec<u8>, u16, u16, &'static str)>,
    /// a client's flow whose response header ended a segment: the next segment starts the body
    body_next: HashMap<(Vec<u8>, Vec<u8>, u16, u16), bool>,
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
    let mut hits: Vec<(&'static str, bool, String)> = vec![]; // kind, sender is the server, detail
    let from_server = (dst.to_vec(), src.to_vec(), dp, sp);
    let was_header = st.body_next.remove(&from_server).is_some();
    if b.starts_with(b"HTTP/1.") {
        *st.n.entry("http_responses").or_default() += 1;
        if let Some(i) = find(b, b"\r\n\r\n") {
            let body = &b[i + 4..];
            if body.is_empty() {
                st.body_next.insert(from_server, true);
            } else if let Some(m) = elf(body) {
                hits.push(("elf_http", true, format!("machine={m}")));
            } else if body.starts_with(b"#!") {
                hits.push(("script_http", true, String::new()));
            }
        }
    } else if let Some(m) = elf(b) {
        hits.push((if was_header { "elf_http" } else { "elf_raw" }, true, format!("machine={m}")));
    } else if was_header && b.starts_with(b"#!") {
        hits.push(("script_http", true, String::new()));
    } else if b.starts_with(b"GET ") || b.starts_with(b"POST ") {
        *st.n.entry("http_requests").or_default() += 1;
        let path = b.split(|&c| c == b' ').nth(1).unwrap_or(b"");
        let host = header(b, b"host:");
        let bare = !host.is_empty() && host.iter().all(|c| c.is_ascii_digit() || *c == b'.' || *c == b':') && host.contains(&b'.');
        let ua = String::from_utf8_lossy(header(b, b"user-agent:")).to_ascii_lowercase();
        if !private(dst) {
            if bare {
                *st.n.entry("requests_to_bare_public_ip").or_default() += 1;
            }
            if arch_name(path) {
                hits.push(("arch_name", false, format!("bare={}", bare as u8)));
            }
            if path.split(|&c| c == b'?').next().unwrap_or(b"").ends_with(b".sh") {
                hits.push(("sh_name", false, format!("bare={}", bare as u8)));
            }
            if ua.starts_with("wget") || ua.starts_with("curl") || ua.contains("busybox") {
                hits.push(("fetch_tool", false, format!("bare={}", bare as u8)));
            }
        }
    }
    // a download order inside any stream (exploit text, telnet, a fetched script)
    if b.len() < 60000 && (find(b, b"wget http").is_some() || find(b, b"busybox wget").is_some() || find(b, b"tftp -g").is_some() || find(b, b"curl -O").is_some()) {
        hits.push(("fetch_order", !private(src), String::new()));
    }
    for (k, server_sends, d) in hits {
        let (c, s, cp, spt) = if server_sends { (dst, src, dp, sp) } else { (src, dst, sp, dp) };
        if st.flows.insert((c.to_vec(), s.to_vec(), cp, spt, k)) {
            *st.n.entry(k).or_default() += 1;
            let dir = match (private(c), private(s)) { (true, false) => "out", (true, true) => "lan", (false, true) => "in", _ => "pub" };
            let _ = writeln!(out, "E\t{label}\t{ts:.6}\t{k}\t{}\t{cp}\t{}\t{spt}\t{dir} {d}", show(c), show(s));
        }
    }
    Some(())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let label = &a[1];
    let before = a.iter().position(|x| x == "--before-day").map(|i| a[i + 1].parse::<f64>().unwrap() * 86400.0);
    let mut r = BufReader::with_capacity(1 << 22, std::io::stdin());
    let mut out = BufWriter::new(std::io::stdout());
    let mut st = St { n: BTreeMap::new(), flows: HashSet::new(), body_next: HashMap::new() };
    let mut active = HashSet::new();
    let (mut frames, mut kept, mut lo, mut hi) = (0u64, 0u64, f64::MAX, 0f64);
    let mut m = [0u8; 4];
    r.read_exact(&mut m).expect("empty input");
    let mut buf = vec![];
    let mut each = |f: &[u8], link: u32, ts: f64| {
        frames += 1;
        if before.is_some_and(|b| ts >= b) {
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
    writeln!(out, "S\t{label}\tframes={frames} kept={kept} span_days={days:.2} active_days={} {n}", active.len()).unwrap();
}
