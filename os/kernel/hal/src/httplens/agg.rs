// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! v5's windows and incidents (`http_rules_v5.py` `analyse_frames` + the tail of `main`) in fixed memory, for the
//! device: the kernel feeds it one record per request (from the EL0 lens: signature bits, path hashes, credential
//! hashes; never request bytes) and one class per response.
//!
//! Exact against v5 when (a) frames arrive in time order, (b) a response comes within the minute after its request's
//! minute ends, and (c) no table overflows. Every overflow is counted (`Stats::dropped`), so a run that broke (c)
//! says so. Distinct sets keep 64-bit hashes (`super::hash64`) and stop at the rule's threshold: a decision needs no
//! more. `tools/build/httplens-parity --bounded` runs this over pcaps; CI compares it with v5 (`check/pcap_corpus.py`).

use super::{BF_MIN, BURST_PATHS, BURST_REQ, SENS_MIN, SLOW_PATHS};

/// An address as the parser sees it (IPv4 in the first 4 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Addr {
    pub b: [u8; 16],
    pub v6: bool,
}

impl Addr {
    pub fn v4(a: [u8; 4]) -> Addr {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&a);
        Addr { b, v6: false }
    }
    pub fn v6(b: [u8; 16]) -> Addr {
        Addr { b, v6: true }
    }
    pub fn from_slice(s: &[u8]) -> Addr {
        let mut b = [0u8; 16];
        let n = s.len().min(16);
        b[..n].copy_from_slice(&s[..n]);
        Addr { b, v6: s.len() == 16 }
    }
    /// v5 `private`: RFC 1918, or IPv6 ULA.
    pub fn private(&self) -> bool {
        if self.v6 {
            return self.b[0] & 0xFE == 0xFC;
        }
        self.b[0] == 10 || (self.b[0] == 172 && (16..=31).contains(&self.b[1])) || (self.b[0] == 192 && self.b[1] == 168)
    }
}

/// One TCP segment as v5's parser (`unsw_to_d1.parse`) sees an Ethernet frame.
pub struct Seg<'a> {
    pub src: Addr,
    pub dst: Addr,
    pub sp: u16,
    pub dp: u16,
    /// From the TCP header's end to the end of the frame (Ethernet padding included, as v5 reads it).
    pub pl: &'a [u8],
}

/// `unsw_to_d1.parse` for an Ethernet frame (any number of 802.1Q / 802.1ad tags), TCP only.
pub fn parse_frame(fr: &[u8]) -> Option<Seg<'_>> {
    if fr.len() < 14 {
        return None;
    }
    let mut et = u16::from_be_bytes([fr[12], fr[13]]);
    let mut off = 14;
    while (et == 0x8100 || et == 0x88A8) && fr.len() >= off + 4 {
        et = u16::from_be_bytes([fr[off + 2], fr[off + 3]]);
        off += 4;
    }
    let (proto, src, dst, l4) = if et == 0x0800 && fr.len() >= off + 20 {
        let ihl = (fr[off] & 0x0F) as usize * 4;
        (fr[off + 9], Addr::from_slice(&fr[off + 12..off + 16]), Addr::from_slice(&fr[off + 16..off + 20]), off + ihl)
    } else if et == 0x86DD && fr.len() >= off + 40 {
        (fr[off + 6], Addr::from_slice(&fr[off + 8..off + 24]), Addr::from_slice(&fr[off + 24..off + 40]), off + 40)
    } else {
        return None;
    };
    if proto != 6 || fr.len() < l4 + 14 {
        return None;
    }
    let sp = u16::from_be_bytes([fr[l4], fr[l4 + 1]]);
    let dp = u16::from_be_bytes([fr[l4 + 2], fr[l4 + 3]]);
    let doff = (fr[l4 + 12] >> 4) as usize * 4;
    let pl = if l4 + doff <= fr.len() { &fr[l4 + doff..] } else { &[][..] };
    Some(Seg { src, dst, sp, dp, pl })
}

/// What the kernel learns about one request (from the EL0 lens's record).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Req {
    pub sigs: u8,
    pub tool_ua: bool,
    /// `hash64(path)`.
    pub path: u64,
    /// `hash64(lower(path))` when the path is sensitive (H4), else None.
    pub sensitive: Option<u64>,
    pub creds: [u64; super::MAX_CREDS],
    pub ncreds: usize,
    pub creds_overflow: bool,
}

pub const N1: usize = 64;
pub const N10: usize = 64;
pub const NB: usize = 64;
pub const NP: usize = 256;
pub const NI: usize = 128;
pub const NS: usize = 256;
pub const ND: usize = 512;

/// A saturating set of hashes: stops growing at `CAP` (the rule's threshold).
#[derive(Clone, Copy)]
struct Set<const CAP: usize> {
    v: [u64; CAP],
    n: u8,
}
impl<const CAP: usize> Set<CAP> {
    const EMPTY: Self = Set { v: [0; CAP], n: 0 };
    fn add(&mut self, h: u64) {
        let n = self.n as usize;
        if n < CAP && !self.v[..n].contains(&h) {
            self.v[n] = h;
            self.n += 1;
        }
    }
    fn len(&self) -> usize {
        self.n as usize
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    s: Addr,
    d: Addr,
    t: i64,
}
const K0: Key = Key { s: Addr { b: [0; 16], v6: false }, d: Addr { b: [0; 16], v6: false }, t: 0 };

#[derive(Clone, Copy)]
struct W1 {
    k: Key,
    live: bool,
    req: u32,
    ans: u32,
    c4: u32,
    h1: bool,
    h3: bool,
    paths: Set<BURST_PATHS>,
}
#[derive(Clone, Copy)]
struct W10 {
    k: Key,
    live: bool,
    req: u32,
    ans: u32,
    err: u32,
    paths: Set<SLOW_PATHS>,
    sens: Set<SENS_MIN>,
}
#[derive(Clone, Copy)]
struct Bf {
    k: Key,
    path: u64,
    live: bool,
    vals: Set<BF_MIN>,
}
#[derive(Clone, Copy)]
struct Pend {
    s: Addr,
    d: Addr,
    sp: u16,
    m: i64,
    w: i64,
    seq: u64,
    live: bool,
}
#[derive(Clone, Copy)]
struct Inc {
    k: Key,
    rules: u8,
    live: bool,
}

/// What the device may show (the alert counts stay behind `Agg::alerts` until the operator's go).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Stats {
    pub requests: u64,
    pub responses: u64,
    pub cred_requests: u64,
    pub creds_overflow: u64,
    /// Distinct request sources (saturates at `NS`), and how many are private.
    pub sources: u32,
    pub private_sources: u32,
    /// Distinct (source, UTC day) pairs (saturates at `ND`).
    pub device_days: u32,
    /// Distinct (source, server, 10-minute window) keys with a request (v5 `pairs10`).
    pub pairs10: u64,
    /// Entries a full table could not take, or evicted before their time (any > 0: the run is not exact).
    pub dropped: u64,
}

/// v5's alert and incident counts (bench evidence; withheld from the API until the criterion-2 pre-registration and
/// the operator's go).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Alerts {
    /// Alert windows per rule H1..H6 (H1-H3 per minute, H4-H6 per 10 minutes).
    pub windows: [u64; 6],
    pub incidents: u64,
    pub incidents_by_rule: [u64; 6],
    pub incidents_private_src: u64,
    pub sig_hits: [u64; 8],
}

pub struct Agg {
    w1: [W1; N1],
    w10: [W10; N10],
    bf: [Bf; NB],
    pend: [Pend; NP],
    inc: [Inc; NI],
    srcs: [(Addr, bool); NS],
    days: [(Addr, i64, bool); ND],
    seq: u64,
    /// The newest minute seen (windows older than this by 2 close).
    now_m: i64,
    pub stats: Stats,
    alerts: Alerts,
}

impl Default for Agg {
    fn default() -> Self {
        Self::new()
    }
}

impl Agg {
    pub const fn new() -> Agg {
        const W1E: W1 = W1 { k: K0, live: false, req: 0, ans: 0, c4: 0, h1: false, h3: false, paths: Set::EMPTY };
        const W10E: W10 = W10 { k: K0, live: false, req: 0, ans: 0, err: 0, paths: Set::EMPTY, sens: Set::EMPTY };
        const BFE: Bf = Bf { k: K0, path: 0, live: false, vals: Set::EMPTY };
        const PE: Pend = Pend { s: K0.s, d: K0.s, sp: 0, m: 0, w: 0, seq: 0, live: false };
        const IE: Inc = Inc { k: K0, rules: 0, live: false };
        Agg {
            w1: [W1E; N1],
            w10: [W10E; N10],
            bf: [BFE; NB],
            pend: [PE; NP],
            inc: [IE; NI],
            srcs: [(K0.s, false); NS],
            days: [(K0.s, 0, false); ND],
            seq: 0,
            now_m: i64::MIN,
            stats: Stats { requests: 0, responses: 0, cred_requests: 0, creds_overflow: 0, sources: 0, private_sources: 0, device_days: 0, pairs10: 0, dropped: 0 },
            alerts: Alerts { windows: [0; 6], incidents: 0, incidents_by_rule: [0; 6], incidents_private_src: 0, sig_hits: [0; 8] },
        }
    }

    /// Forget everything (the bench self-test runs on the live aggregator, then clears it).
    pub fn reset(&mut self) {
        self.w1.iter_mut().for_each(|x| x.live = false);
        self.w10.iter_mut().for_each(|x| x.live = false);
        self.bf.iter_mut().for_each(|x| x.live = false);
        self.pend.iter_mut().for_each(|x| x.live = false);
        self.inc.iter_mut().for_each(|x| x.live = false);
        self.srcs.iter_mut().for_each(|x| x.1 = false);
        self.days.iter_mut().for_each(|x| x.2 = false);
        self.seq = 0;
        self.now_m = i64::MIN;
        self.stats = Stats::default();
        self.alerts = Alerts::default();
    }

    /// The alert counts (bench evidence only; see `Alerts`).
    pub fn alerts(&self) -> Alerts {
        self.alerts
    }

    /// Time moves to minute `m`: close every window that can no longer change.
    fn advance(&mut self, m: i64) {
        if m <= self.now_m {
            return;
        }
        self.now_m = m;
        for i in 0..N1 {
            if self.w1[i].live && self.w1[i].k.t + 2 <= m {
                self.close1(i);
            }
        }
        let w = m.div_euclid(10);
        for i in 0..N10 {
            if self.w10[i].live && self.w10[i].k.t + 2 <= w {
                self.close10(i);
            }
        }
        for i in 0..NB {
            if self.bf[i].live && self.bf[i].k.t + 2 <= w {
                self.closebf(i);
            }
        }
        for i in 0..NI {
            if self.inc[i].live && self.inc[i].k.t + 3 <= w {
                self.inc[i].live = false;
            }
        }
    }

    /// Close every window (end of a capture).
    pub fn flush(&mut self) {
        for i in 0..N1 {
            if self.w1[i].live {
                self.close1(i);
            }
        }
        for i in 0..N10 {
            if self.w10[i].live {
                self.close10(i);
            }
        }
        for i in 0..NB {
            if self.bf[i].live {
                self.closebf(i);
            }
        }
    }

    fn incident(&mut self, k: Key, rule: usize) {
        let bit = 1u8 << rule;
        let slot = match self.inc.iter().position(|x| x.live && x.k == k) {
            Some(i) => i,
            None => {
                let Some(i) = self.inc.iter().position(|x| !x.live) else {
                    self.stats.dropped += 1;
                    return;
                };
                self.inc[i] = Inc { k, rules: 0, live: true };
                self.alerts.incidents += 1;
                if k.s.private() {
                    self.alerts.incidents_private_src += 1;
                }
                i
            }
        };
        if self.inc[slot].rules & bit == 0 {
            self.inc[slot].rules |= bit;
            self.alerts.incidents_by_rule[rule] += 1;
        }
    }

    fn close1(&mut self, i: usize) {
        let x = self.w1[i];
        self.w1[i].live = false;
        let ten = Key { t: x.k.t.div_euclid(10), ..x.k };
        let h2 = x.req >= BURST_REQ && x.paths.len() >= BURST_PATHS && x.ans > 0 && 2 * x.c4 >= x.ans;
        for (r, on) in [(0, x.h1), (1, h2), (2, x.h3)] {
            if on {
                self.alerts.windows[r] += 1;
                self.incident(ten, r);
            }
        }
    }

    fn close10(&mut self, i: usize) {
        let x = self.w10[i];
        self.w10[i].live = false;
        if x.sens.len() >= SENS_MIN {
            self.alerts.windows[3] += 1;
            self.incident(x.k, 3);
        }
        if x.paths.len() >= SLOW_PATHS && x.req > 0 && 2 * (x.err as i64 + x.req as i64 - x.ans as i64) >= x.req as i64 {
            self.alerts.windows[4] += 1;
            self.incident(x.k, 4);
        }
    }

    fn closebf(&mut self, i: usize) {
        let x = self.bf[i];
        self.bf[i].live = false;
        if x.vals.len() >= BF_MIN {
            // v5 counts H6 per (src, dst, w): several paths alerting in one window are one alert window (they all
            // close in the same `advance`, and the first one marks the incident)
            if !self.inc.iter().any(|o| o.live && o.k == x.k && o.rules & (1 << 5) != 0) {
                self.alerts.windows[5] += 1;
            }
            self.incident(x.k, 5);
        }
    }

    fn w1_slot(&mut self, k: Key) -> Option<usize> {
        if let Some(i) = self.w1.iter().position(|x| x.live && x.k == k) {
            return Some(i);
        }
        let i = self.w1.iter().position(|x| !x.live)?;
        self.w1[i] = W1 { k, live: true, req: 0, ans: 0, c4: 0, h1: false, h3: false, paths: Set::EMPTY };
        Some(i)
    }
    fn w10_slot(&mut self, k: Key) -> Option<usize> {
        if let Some(i) = self.w10.iter().position(|x| x.live && x.k == k) {
            return Some(i);
        }
        let i = self.w10.iter().position(|x| !x.live)?;
        self.w10[i] = W10 { k, live: true, req: 0, ans: 0, err: 0, paths: Set::EMPTY, sens: Set::EMPTY };
        self.stats.pairs10 += 1;
        Some(i)
    }

    fn note_source(&mut self, s: Addr, day: i64) {
        if !self.srcs.iter().any(|x| x.1 && x.0 == s) {
            match self.srcs.iter().position(|x| !x.1) {
                Some(i) => {
                    self.srcs[i] = (s, true);
                    self.stats.sources += 1;
                    if s.private() {
                        self.stats.private_sources += 1;
                    }
                }
                None => self.stats.dropped += 1,
            }
        }
        if !self.days.iter().any(|x| x.2 && x.0 == s && x.1 == day) {
            match self.days.iter().position(|x| !x.2) {
                Some(i) => {
                    self.days[i] = (s, day, true);
                    self.stats.device_days += 1;
                }
                None => self.stats.dropped += 1,
            }
        }
    }

    /// One request from `s:sp` to `d` in minute `m` (`floor(ts / 60)`), UTC day `day`.
    pub fn request(&mut self, s: Addr, d: Addr, sp: u16, m: i64, day: i64, r: &Req) {
        self.advance(m);
        let w = m.div_euclid(10);
        self.stats.requests += 1;
        self.note_source(s, day);
        for k in 0..8 {
            if r.sigs & (1 << k) != 0 {
                self.alerts.sig_hits[k] += 1;
            }
        }
        let k1 = Key { s, d, t: m };
        let k10 = Key { s, d, t: w };
        match self.w1_slot(k1) {
            Some(i) => {
                let x = &mut self.w1[i];
                x.req += 1;
                x.paths.add(r.path);
                x.h1 |= r.sigs != 0;
                x.h3 |= r.tool_ua;
            }
            None => self.stats.dropped += 1,
        }
        match self.w10_slot(k10) {
            Some(i) => {
                let x = &mut self.w10[i];
                x.req += 1;
                x.paths.add(r.path);
                if let Some(h) = r.sensitive {
                    x.sens.add(h);
                }
            }
            None => self.stats.dropped += 1,
        }
        if r.ncreds > 0 {
            self.stats.cred_requests += 1;
            let slot = match self.bf.iter().position(|x| x.live && x.k == k10 && x.path == r.path) {
                Some(i) => Some(i),
                None => self.bf.iter().position(|x| !x.live).inspect(|&i| self.bf[i] = Bf { k: k10, path: r.path, live: true, vals: Set::EMPTY }),
            };
            match slot {
                Some(i) => {
                    for &c in &r.creds[..r.ncreds.min(super::MAX_CREDS)] {
                        self.bf[i].vals.add(c);
                    }
                }
                None => self.stats.dropped += 1,
            }
        }
        if r.creds_overflow {
            self.stats.creds_overflow += 1;
        }
        // v5 `pend[(src, dst, sport)] = ...`: a newer request on the same tuple replaces the older one
        self.seq += 1;
        let p = Pend { s, d, sp, m, w, seq: self.seq, live: true };
        if let Some(i) = self.pend.iter().position(|x| x.live && x.s == s && x.d == d && x.sp == sp) {
            self.pend[i] = p;
        } else if let Some(i) = self.pend.iter().position(|x| !x.live) {
            self.pend[i] = p;
        } else {
            // full: the oldest pending request loses its answer (counted)
            let i = (0..NP).min_by_key(|&i| self.pend[i].seq).unwrap_or(0);
            self.pend[i] = p;
            self.stats.dropped += 1;
        }
    }

    /// One response from `s` to `d:dp` (the request's client) of class `c` (`b'1'..=b'5'`), in minute `m`.
    pub fn response(&mut self, s: Addr, d: Addr, dp: u16, m: i64, c: u8) {
        self.advance(m);
        // v5 pops the request (dst, src, dport)
        let Some(i) = self.pend.iter().position(|x| x.live && x.s == d && x.d == s && x.sp == dp) else { return };
        let p = self.pend[i];
        self.pend[i].live = false;
        self.stats.responses += 1;
        let k1 = Key { s: p.s, d: p.d, t: p.m };
        if let Some(j) = self.w1.iter().position(|x| x.live && x.k == k1) {
            self.w1[j].ans += 1;
            self.w1[j].c4 += (c == b'4') as u32;
        } else {
            self.stats.dropped += 1; // its window was full, or closed before the answer came (v5 would count it)
        }
        let k10 = Key { s: p.s, d: p.d, t: p.w };
        if let Some(j) = self.w10.iter().position(|x| x.live && x.k == k10) {
            self.w10[j].ans += 1;
            self.w10[j].err += (c == b'4' || c == b'5') as u32;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(path: &[u8]) -> Req {
        Req { path: crate::httplens::hash64(&[path]), ..Default::default() }
    }

    #[test]
    fn h2_at_threshold_and_closing() {
        let mut a = Agg::new();
        let (s, d) = (Addr::v4([45, 33, 32, 156]), Addr::v4([93, 184, 216, 34]));
        for i in 0..50u32 {
            let p = [b'/', b'p', b'0' + (i % 40 / 10) as u8, b'0' + (i % 10) as u8];
            a.request(s, d, 40000, 100, 0, &req(&p));
            a.response(d, s, 40000, 100, if i < 25 { b'4' } else { b'2' });
        }
        assert_eq!(a.alerts().windows[1], 0, "the minute is still open");
        a.request(s, d, 40001, 102, 0, &req(b"/x")); // two minutes on: minute 100 closes
        assert_eq!(a.alerts().windows[1], 1);
        assert_eq!(a.alerts().incidents, 1);
        assert_eq!(a.stats.requests, 51);
        assert_eq!(a.stats.responses, 50);
        assert_eq!(a.stats.dropped, 0);
    }

    #[test]
    fn h6_counts_once_per_window() {
        let mut a = Agg::new();
        let (s, d) = (Addr::v4([10, 0, 0, 7]), Addr::v4([93, 184, 216, 34]));
        for i in 0..10u64 {
            let mut r = req(b"/login");
            r.creds[0] = i;
            r.ncreds = 1;
            a.request(s, d, 40000, 0, 0, &r);
            let mut r2 = req(b"/admin");
            r2.creds[0] = 100 + i;
            r2.ncreds = 1;
            a.request(s, d, 40001, 0, 0, &r2);
        }
        a.flush();
        assert_eq!(a.alerts().windows[5], 1);
        assert_eq!(a.alerts().incidents_by_rule[5], 1);
        assert_eq!(a.alerts().incidents_private_src, 1);
        assert_eq!(a.stats.cred_requests, 20);
    }

    #[test]
    fn full_tables_are_counted() {
        let mut a = Agg::new();
        let d = Addr::v4([1, 1, 1, 1]);
        for i in 0..(N1 as u32 + 5) {
            a.request(Addr::v4([10, 0, (i >> 8) as u8, i as u8]), d, 1, 0, 0, &req(b"/"));
        }
        assert!(a.stats.dropped >= 5);
        assert_eq!(a.stats.sources, N1 as u32 + 5);
    }
}
