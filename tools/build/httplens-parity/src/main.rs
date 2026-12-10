// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! httplens-parity: `hal::httplens` over pcaps, printing `http_rules_v5.py`'s JSON line (Neuro doc 97 parity).
//!
//! Usage:
//!   httplens-parity <label> [--before-day D] <pcap|pcapng> ...   one JSON line, as http_rules_v5.py prints
//!   httplens-parity --bounded <label> ...                        the same line from `hal::httplens::agg` (the
//!                                                                device's fixed-memory windows), not from maps
//!   httplens-parity --req-vectors <file>                          per request: "<sigs> <ua> <sens> <ncreds> <path hex>"
//!
//! The pcap reader and the frame parser follow `tools/neuro-research/unsw_to_d1.py` (`packets`, `_pcapng`, `parse`),
//! including its quirks: the TCP payload runs to the end of the captured frame (Ethernet padding included), and only
//! linktype 1 (Ethernet, with any number of 802.1Q / 802.1ad tags) is read. The windows, thresholds and incidents
//! follow `analyse_frames` in http_rules_v5.py.

use hal::httplens::agg::{Addr, Agg};
use hal::httplens::{self as hl, Lens, Scratch};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, Read};

type Ip = Vec<u8>;
type K1 = (Ip, Ip, i64); // (src, dst, minute)

/// CPython's float floor division (`float_floor_div`), so window numbers match Python's `ts // 60` exactly.
fn py_floordiv(vx: f64, wx: f64) -> f64 {
    let mut m = vx % wx; // C fmod
    let mut div = (vx - m) / wx;
    if m != 0.0 && ((wx < 0.0) != (m < 0.0)) {
        m += wx;
        div -= 1.0;
    }
    let _ = m;
    if div != 0.0 {
        let mut f = div.floor();
        if div - f > 0.5 {
            f += 1.0;
        }
        f
    } else {
        0.0f64.copysign(vx / wx)
    }
}

struct Frame {
    ts: f64,
    data: Vec<u8>,
    linktype: u32,
}

fn rd<R: Read>(f: &mut R, n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(n);
    let _ = f.take(n as u64).read_to_end(&mut v);
    v
}

fn u32e(b: &[u8], le: bool) -> u32 {
    let a = [b[0], b[1], b[2], b[3]];
    if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
}

fn u16e(b: &[u8], le: bool) -> u16 {
    if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) }
}

/// `unsw_to_d1.packets`.
fn packets<R: Read>(f: &mut R, out: &mut dyn FnMut(Frame)) -> Result<(), String> {
    let head = rd(f, 4);
    if head.len() < 4 {
        return Ok(());
    }
    if head == [0x0a, 0x0d, 0x0d, 0x0a] {
        return pcapng(f, head, out);
    }
    let magic = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let le = match magic {
        0xA1B2C3D4 | 0xA1B23C4D => true,
        0xD4C3B2A1 | 0x4D3CB2A1 => false,
        _ => return Err("not a pcap/pcapng file".into()),
    };
    let ns = magic == 0xA1B23C4D || magic == 0x4D3CB2A1;
    let rest = rd(f, 20);
    if rest.len() < 20 {
        return Ok(());
    }
    let linktype = u32e(&rest[16..20], le) & 0x0FFF_FFFF;
    let div = if ns { 1e9 } else { 1e6 };
    loop {
        let h = rd(f, 16);
        if h.len() < 16 {
            return Ok(());
        }
        let (sec, frac, incl) = (u32e(&h[0..4], le), u32e(&h[4..8], le), u32e(&h[8..12], le));
        let data = rd(f, incl as usize);
        if data.len() < incl as usize {
            return Ok(());
        }
        out(Frame { ts: sec as f64 + frac as f64 / div, data, linktype });
    }
}

/// `unsw_to_d1._pcapng`.
fn pcapng<R: Read>(f: &mut R, first: Vec<u8>, out: &mut dyn FnMut(Frame)) -> Result<(), String> {
    let mut le = true;
    let mut links: Vec<u32> = Vec::new();
    let mut res: Vec<f64> = Vec::new();
    let mut buf = first;
    loop {
        let h = if !buf.is_empty() {
            let mut h = std::mem::take(&mut buf);
            let more = rd(f, 8 - h.len());
            h.extend(more);
            h
        } else {
            rd(f, 8)
        };
        if h.len() < 8 {
            return Ok(());
        }
        let btype = u32e(&h[0..4], le);
        if btype == 0x0A0D0D0A {
            let bom = rd(f, 4);
            le = bom == [0x4d, 0x3c, 0x2b, 0x1a];
            let blen = u32e(&h[4..8], le) as usize;
            let _ = rd(f, blen.saturating_sub(12));
            links.clear();
            res.clear();
            continue;
        }
        let blen = u32e(&h[4..8], le) as usize;
        let need = blen.saturating_sub(8);
        let body = rd(f, need);
        if body.len() < need {
            return Ok(());
        }
        match btype {
            1 => {
                links.push(u16e(&body[..2], le) as u32);
                let mut tsres: u8 = 6;
                let opts = if body.len() >= 12 { &body[8..body.len() - 4] } else { &[][..] };
                let mut i = 0usize;
                while i + 4 <= opts.len() {
                    let code = u16e(&opts[i..i + 2], le);
                    let ln = u16e(&opts[i + 2..i + 4], le) as usize;
                    if code == 0 {
                        break;
                    }
                    if code == 9 && ln >= 1 {
                        tsres = opts[i + 4];
                    }
                    i += 4 + ((ln + 3) & !3);
                }
                res.push(if tsres & 0x80 == 0 { 10f64.powi((tsres & 0x7F) as i32) } else { 2f64.powi((tsres & 0x7F) as i32) });
            }
            6 => {
                let iface = u32e(&body[0..4], le) as usize;
                let (th, tl, cap) = (u32e(&body[4..8], le) as u64, u32e(&body[8..12], le) as u64, u32e(&body[12..16], le) as usize);
                let r = res.get(iface).copied().unwrap_or(1e6);
                let ts = ((th << 32) | tl) as f64 / r;
                let end = (20 + cap).min(body.len());
                let data = body[20.min(body.len())..end].to_vec();
                out(Frame { ts, data, linktype: links.get(iface).copied().unwrap_or(1) });
            }
            3 => {
                let orig = u32e(&body[0..4], le) as usize;
                let end = (4 + orig).min(body.len());
                out(Frame { ts: 0.0, data: body[4..end].to_vec(), linktype: links.first().copied().unwrap_or(1) });
            }
            _ => {}
        }
    }
}

/// `unsw_to_d1.parse`, TCP only: linktype 1, then the device's own parser (`hal::httplens::agg::parse_frame`).
fn parse(fr: &[u8], linktype: u32) -> Option<hal::httplens::agg::Seg<'_>> {
    if linktype != 1 {
        return None;
    }
    hal::httplens::agg::parse_frame(fr)
}

/// v5 `private`.
fn private(ip: &[u8]) -> bool {
    if ip.len() == 4 {
        return ip[0] == 10 || (ip[0] == 172 && (16..=31).contains(&ip[1])) || (ip[0] == 192 && ip[1] == 168);
    }
    ip.len() == 16 && (ip[0] & 0xFE) == 0xFC
}

#[derive(Default)]
struct W1 {
    req: u32,
    paths: HashSet<Vec<u8>>,
    ans: u32,
    c4: u32,
}

#[derive(Default)]
struct W10 {
    paths: HashSet<Vec<u8>>,
    sens: HashSet<Vec<u8>>,
    req: u32,
    ans: u32,
    err: u32,
}

const RULES: [&str; 6] = ["H1", "H2", "H3", "H4", "H5", "H6"];

#[derive(Default)]
struct State {
    n: BTreeMap<&'static str, u64>,
    sig_hits: BTreeMap<&'static str, u64>,
    alerts: [HashSet<K1>; 6], // H1-H3 keyed by minute, H4-H6 by 10-minute window
    w1: HashMap<K1, W1>,
    w10: HashMap<K1, W10>,
    bf: HashMap<(Ip, Ip, i64, Vec<u8>), HashSet<u64>>,
    srcs: HashSet<Ip>,
    pend: HashMap<(Ip, Ip, u16), (K1, K1)>,
    creds_overflow: u64,
    /// `--bounded`: the device's aggregator, fed beside the maps.
    agg: Option<Box<Agg>>,
    /// `--export-frames FILE` (doc 100 §3.2): every frame the lens parses with a payload, for the device-path replay
    /// (`el0-httplens` in QEMU, feature `httplens-replay`): minute i64, day i64, ms u64, len u32 (LE), the frame.
    export: Option<std::io::BufWriter<std::fs::File>>,
}

fn feed(st: &mut State, lens: &Lens, sc: &mut Scratch, fr: &Frame, before_day: Option<i64>) {
    if let Some(d) = before_day {
        if py_floordiv(fr.ts, 86400.0) >= d as f64 {
            return;
        }
    }
    let Some(q) = parse(&fr.data, fr.linktype) else { return };
    if q.pl.is_empty() {
        return;
    }
    let ip = |a: &Addr| a.b[..if a.v6 { 16 } else { 4 }].to_vec();
    let (src, dst) = (ip(&q.src), ip(&q.dst));
    let m = py_floordiv(fr.ts, 60.0) as i64;
    let w = py_floordiv(fr.ts, 600.0) as i64;
    if let Some(x) = st.export.as_mut() {
        use std::io::Write;
        let day = py_floordiv(fr.ts, 86400.0) as i64;
        let ms = (fr.ts * 1000.0).max(0.0) as u64;
        let mut h = [0u8; 28];
        h[..8].copy_from_slice(&m.to_le_bytes());
        h[8..16].copy_from_slice(&day.to_le_bytes());
        h[16..24].copy_from_slice(&ms.to_le_bytes());
        h[24..].copy_from_slice(&(fr.data.len() as u32).to_le_bytes());
        x.write_all(&h).and_then(|_| x.write_all(&fr.data)).expect("--export-frames write");
    }
    let (k1, k10) = ((src.clone(), dst.clone(), m), (src.clone(), dst.clone(), w));
    if hl::is_request(q.pl) {
        *st.n.entry("requests").or_default() += 1;
        st.srcs.insert(src.clone());
        let r = lens.request(q.pl, sc);
        for (k, name) in hl::SIG_NAMES.iter().enumerate() {
            if r.sigs & (1 << k) != 0 {
                *st.sig_hits.entry(name).or_default() += 1;
                st.alerts[0].insert(k1.clone());
            }
        }
        if r.tool_ua {
            st.alerts[2].insert(k1.clone());
        }
        let a = st.w1.entry(k1.clone()).or_default();
        a.req += 1;
        a.paths.insert(r.path.to_vec());
        let b = st.w10.entry(k10.clone()).or_default();
        b.paths.insert(r.path.to_vec());
        b.req += 1;
        if r.sensitive {
            b.sens.insert(r.path.to_ascii_lowercase());
        }
        if r.ncreds > 0 {
            *st.n.entry("cred_requests").or_default() += 1;
            st.bf.entry((src.clone(), dst.clone(), w, r.path.to_vec())).or_default().extend(&r.creds[..r.ncreds]);
        }
        if r.creds_overflow {
            st.creds_overflow += 1;
        }
        if let Some(g) = st.agg.as_mut() {
            // the device's own record (hal::httplensabi::analyse, what el0-httplens returns), re-analysed here
            let rq = hal::httplensabi::analyse(lens, q.pl, sc);
            g.request(q.src, q.dst, q.sp, m, py_floordiv(fr.ts, 86400.0) as i64, &rq);
        }
        st.pend.insert((src, dst, q.sp), (k1, k10));
    } else if let Some(c) = hl::response_class(q.pl) {
        if let Some(g) = st.agg.as_mut() {
            g.response(q.src, q.dst, q.dp, m, c);
        }
        if let Some((a1, a10)) = st.pend.remove(&(dst, src, q.dp)) {
            *st.n.entry("responses").or_default() += 1;
            if let Some(x) = st.w1.get_mut(&a1) {
                x.ans += 1;
                x.c4 += (c == b'4') as u32;
            }
            if let Some(x) = st.w10.get_mut(&a10) {
                x.ans += 1;
                x.err += (c == b'4' || c == b'5') as u32;
            }
        }
    }
}

/// `--bounded`: v5's JSON line from the device's aggregator.
fn finish_bounded(g: &mut Agg, label: &str, files: usize, before_day: Option<i64>) -> String {
    g.flush();
    let (s, a) = (g.stats, g.alerts());
    let mut o = format!("{{\"label\": \"{}\", \"files\": {}, \"before_day\": {}", label, files, before_day.map_or("null".into(), |d| d.to_string()));
    for (k, v) in [("cred_requests", s.cred_requests), ("requests", s.requests), ("responses", s.responses)] {
        if v > 0 {
            o += &format!(", \"{k}\": {v}");
        }
    }
    o += &format!(", \"request_sources\": {}, \"private_request_sources\": {}, \"incidents_private_src\": {}, \"pairs10\": {}", s.sources, s.private_sources, a.incidents_private_src, s.pairs10);
    let aw: Vec<String> = RULES.iter().enumerate().map(|(i, r)| format!("\"{r}\": {}", a.windows[i])).collect();
    o += &format!(", \"alert_windows\": {{{}}}, \"incidents\": {}", aw.join(", "), a.incidents);
    let br: Vec<String> = RULES.iter().enumerate().map(|(i, r)| format!("\"{r}\": {}", a.incidents_by_rule[i])).collect();
    o += &format!(", \"incidents_by_rule\": {{{}}}", br.join(", "));
    let sh: Vec<String> = hl::SIG_NAMES.iter().enumerate().filter(|(i, _)| a.sig_hits[*i] > 0).map(|(i, n)| format!("\"{n}\": {}", a.sig_hits[i])).collect();
    o += &format!(", \"sig_hits\": {{{}}}}}", sh.join(", "));
    if s.dropped > 0 {
        eprintln!("httplens-parity --bounded: {} entries did not fit the device's tables (the line is not exact)", s.dropped);
    }
    o
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or(0)).collect()
}

fn finish(st: &mut State, label: &str, files: usize, before_day: Option<i64>) -> String {
    for (k, w) in &st.w1 {
        if w.req >= hl::BURST_REQ && w.paths.len() >= hl::BURST_PATHS && w.ans > 0 && 2 * w.c4 >= w.ans {
            st.alerts[1].insert(k.clone());
        }
    }
    for (k, w) in &st.w10 {
        if w.sens.len() >= hl::SENS_MIN {
            st.alerts[3].insert(k.clone());
        }
        // (e + r - a) / r >= 0.5
        if w.paths.len() >= hl::SLOW_PATHS && w.req > 0 && 2 * (w.err as i64 + w.req as i64 - w.ans as i64) >= w.req as i64 {
            st.alerts[4].insert(k.clone());
        }
    }
    for ((s, d, w, _), vals) in &st.bf {
        if vals.len() >= hl::BF_MIN {
            st.alerts[5].insert((s.clone(), d.clone(), *w));
        }
    }
    let ten = |k: &K1| (k.0.clone(), k.1.clone(), k.2.div_euclid(10));
    let mut inc: HashSet<K1> = HashSet::new();
    for r in 0..3 {
        inc.extend(st.alerts[r].iter().map(ten));
    }
    for r in 3..6 {
        inc.extend(st.alerts[r].iter().cloned());
    }
    let by_rule: Vec<usize> = (0..6)
        .map(|r| if r < 3 { st.alerts[r].iter().map(ten).collect::<HashSet<_>>().len() } else { st.alerts[r].len() })
        .collect();
    let psrc = st.srcs.iter().filter(|x| private(x)).count();
    let inc_priv = inc.iter().filter(|k| private(&k.0)).count();
    let mut o = format!("{{\"label\": \"{}\", \"files\": {}, \"before_day\": {}", label, files, before_day.map_or("null".into(), |d| d.to_string()));
    for (k, v) in &st.n {
        o += &format!(", \"{k}\": {v}");
    }
    o += &format!(", \"request_sources\": {}, \"private_request_sources\": {}, \"incidents_private_src\": {}, \"pairs10\": {}", st.srcs.len(), psrc, inc_priv, st.w10.len());
    let aw: Vec<String> = RULES.iter().enumerate().map(|(i, r)| format!("\"{r}\": {}", st.alerts[i].len())).collect();
    o += &format!(", \"alert_windows\": {{{}}}, \"incidents\": {}", aw.join(", "), inc.len());
    let br: Vec<String> = RULES.iter().zip(&by_rule).map(|(r, n)| format!("\"{r}\": {n}")).collect();
    o += &format!(", \"incidents_by_rule\": {{{}}}", br.join(", "));
    let sh: Vec<String> = hl::SIG_NAMES.iter().filter_map(|n| st.sig_hits.get(n).map(|v| format!("\"{n}\": {v}"))).collect();
    o += &format!(", \"sig_hits\": {{{}}}}}", sh.join(", "));
    if st.creds_overflow > 0 {
        eprintln!("httplens-parity: {} request(s) carried more than {} credential values (only the first are counted)", st.creds_overflow, hl::MAX_CREDS);
    }
    o
}

fn main() {
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    let lens = Lens::new().expect("v5 patterns compile");
    let mut sc = Box::new(Scratch::new());
    if a.first().map(String::as_str) == Some("--req-vectors") {
        let f = std::fs::File::open(&a[1]).expect("vectors file");
        for line in std::io::BufReader::new(f).lines() {
            let line = line.expect("line");
            let pl = unhex(line.trim());
            if !hl::is_request(&pl) {
                println!("-");
                continue;
            }
            let r = lens.request(&pl, &mut sc);
            println!("{} {} {} {} {}", r.sigs, r.tool_ua as u8, r.sensitive as u8, r.ncreds, hex(r.path));
        }
        return;
    }
    let bounded = a.first().map(String::as_str) == Some("--bounded");
    if bounded {
        a.remove(0);
    }
    let mut before_day = None;
    if let Some(i) = a.iter().position(|x| x == "--before-day") {
        before_day = Some(a[i + 1].parse::<i64>().expect("--before-day D"));
        a.drain(i..i + 2);
    }
    if a.is_empty() {
        eprintln!("usage: httplens-parity [--bounded] <label> [--before-day D] [--export-frames FILE] <pcap> ...");
        std::process::exit(2);
    }
    let mut export = None;
    if let Some(i) = a.iter().position(|x| x == "--export-frames") {
        export = Some(std::io::BufWriter::new(std::fs::File::create(&a[i + 1]).expect("--export-frames FILE")));
        a.drain(i..i + 2);
    }
    let label = a.remove(0);
    let mut st = State { export, ..State::default() };
    if bounded {
        st.agg = Some(Box::new(Agg::new()));
    }
    for p in &a {
        let mut f = std::io::BufReader::new(std::fs::File::open(p).unwrap_or_else(|e| panic!("{p}: {e}")));
        if let Err(e) = packets(&mut f, &mut |fr| feed(&mut st, &lens, &mut sc, &fr, before_day)) {
            eprintln!("{p}: {e}");
            std::process::exit(1);
        }
    }
    match st.agg.take() {
        Some(mut g) => println!("{}", finish_bounded(&mut g, &label, a.len(), before_day)),
        None => println!("{}", finish(&mut st, &label, a.len(), before_day)),
    }
}
