// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Two counts per device (Neuro docs 123, 124 and 125; operator go 2026-12-28). BENCH ONLY (feature `devcounts`):
//! RAM only, report only: a console line and a count, no event, no alarm, no verdict.
//!
//! * **Missing names** (doc 123): different registered domains whose lookup was answered "no such name" (NXDOMAIN) by
//!   the upstream resolver. Report at 20 in 10 minutes, 20 in an hour or 26 in 24 hours. Shield's own blocked answers
//!   never pass the hook. Names of one label and names under [`OWN`] are left out.
//! * **Many places** (doc 124): different outside places that ANSWERED the device within 24 hours; a place is the
//!   registered domain of the name the device resolved for the address, else its /24 (/48). Report at 48.
//!
//! A window starts at the first count and lasts its whole time. A device is reported at most once per window and hour.
//! Reported are single-purpose smart-home devices only (the device baseline's class); smart TVs and streaming boxes are
//! left out of the places report (doc 125), not of the missing names. Every device is COUNTED, so that the highest
//! reading per device and day is known; the daily lines carry numbers, never a name or a place.
//!
//! The registered domain is the one the limits were measured with (`tools/neuro-research/unsw_to_d1.py`), not
//! `dga::registrable`: the two differ for names like `a.abc.com`.

use crate::newplace::{name_key, net_key4, net_key6};

pub const DEVS: usize = 64;
/// (seconds, limit) of the missing-names windows.
pub const NX: [(u64, usize); 3] = [(600, 20), (3600, 20), (86400, 26)];
const NX_KEEP: usize = 26;
pub const PLACES_LIMIT: usize = 48;
/// Places kept per device: above the limit, for the daily readings. A reading of 256 means "256 or more".
const PLACES_KEEP: usize = 256;
const DAY: u64 = 86400;
/// Last labels that never count as a missing name (doc 123 section 3).
const OWN: &[&[u8]] = &[b"arpa", b"local", b"lan", b"home", b"internal", b"localdomain", b"corp", b"intranet", b"workgroup", b"invalid", b"test", b"example", b"localhost"];

/// Different keys within a window that starts at its first key.
#[derive(Clone, Copy)]
struct Win<const N: usize> {
    start: u64,
    n: u16,
    said: bool,
    /// the highest reading of the current day
    top: u16,
    keys: [u64; N],
}
impl<const N: usize> Win<N> {
    const NEW: Self = Win { start: 0, n: 0, said: false, top: 0, keys: [0; N] };
    /// Count `key` at `t`; the reading (stops at N).
    fn add(&mut self, t: u64, span: u64, key: u64) -> usize {
        if self.n == 0 || t.wrapping_sub(self.start) >= span {
            (self.start, self.n, self.said) = (t, 0, false);
        }
        let n = self.n as usize;
        if n < N && !self.keys[..n].contains(&key) {
            self.keys[n] = key;
            self.n += 1;
        }
        self.top = self.top.max(self.n);
        self.n as usize
    }
}

#[derive(Clone, Copy)]
struct Dev {
    id: u32,
    last: u64,
    nx: [Win<NX_KEEP>; 3],
    /// The hour of the last report, plus one; 0 = none yet. All zero at the start, so the 177 KB table is not part of the image.
    nx_hour: u64,
    places: Win<PLACES_KEEP>,
}
const DEV0: Dev = Dev { id: 0, last: 0, nx: [Win::NEW; 3], nx_hour: 0, places: Win::NEW };

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Count {
    pub nx_reports: u32,
    pub place_reports: u32,
    /// a device that had to make room for a newer one
    pub devs_lost: u32,
}

pub struct Counts {
    dev: [Dev; DEVS],
    pub n: Count,
}

impl Counts {
    pub const fn new() -> Self {
        Counts { dev: [DEV0; DEVS], n: Count { nx_reports: 0, place_reports: 0, devs_lost: 0 } }
    }
    fn clear(&mut self) {
        self.dev.fill(DEV0);
        self.n = Count::default();
    }
    fn slot(&mut self, id: u32, t: u64) -> &mut Dev {
        let i = self.dev.iter().position(|d| d.id == id).or_else(|| self.dev.iter().position(|d| d.id == 0)).unwrap_or_else(|| {
            self.n.devs_lost += 1;
            (0..DEVS).min_by_key(|&i| self.dev[i].last).unwrap_or(0)
        });
        let d = &mut self.dev[i];
        if d.id != id {
            *d = DEV0;
            d.id = id;
        }
        d.last = t;
        d
    }

    /// `id` was told that the registered domain `key` does not exist. The (window, reading) to report, if any.
    fn missing(&mut self, t: u64, id: u32, key: u64, judged: bool) -> Option<(u64, usize)> {
        let d = self.slot(id, t);
        let mut hit = None;
        for (w, &(span, limit)) in d.nx.iter_mut().zip(&NX) {
            let n = w.add(t, span, key);
            // a device that is not classed yet is judged at its next missing name after it is
            if judged && n >= limit && !w.said {
                w.said = true;
                hit = hit.or(Some((span, n)));
            }
        }
        if hit.is_none() || d.nx_hour == t / 3600 + 1 {
            return None;
        }
        d.nx_hour = t / 3600 + 1;
        self.n.nx_reports += 1;
        hit
    }

    /// The outside place `key` answered `id`. The reading to report, if any.
    fn place(&mut self, t: u64, id: u32, key: u64, judged: bool) -> Option<usize> {
        let d = self.slot(id, t);
        let n = d.places.add(t, DAY, key);
        if !judged || n < PLACES_LIMIT || d.places.said {
            return None;
        }
        d.places.said = true;
        self.n.place_reports += 1;
        Some(n)
    }
}

/// The registered domain as Neuro's tools take it: the last two labels, or three when the last but one has at most
/// three letters. `name` has no trailing dot (`dnswire::read_name`).
pub fn registered(name: &[u8]) -> &[u8] {
    let mut dots = name.iter().enumerate().rev().filter(|(_, &c)| c == b'.').map(|(i, _)| i);
    let (Some(a), Some(b)) = (dots.next(), dots.next()) else { return name };
    if a - b - 1 > 3 {
        return &name[b + 1..];
    }
    dots.next().map_or(name, |c| &name[c + 1..])
}

/// The key of a missing name that counts: its registered domain; `None` for one label and for [`OWN`].
fn missing_key(name: &[u8]) -> Option<u64> {
    let last = name.iter().rposition(|&c| c == b'.')?;
    (!OWN.contains(&&name[last + 1..])).then(|| name_key(registered(name)))
}

// ---- the packet path's calls -------------------------------------------------------------------------------------

static mut C: Counts = Counts::new();
/// The day the daily readings belong to (time since the start / 24 h).
static mut TODAY: u64 = 0;

fn counts() -> &'static mut Counts {
    // SAFETY: the packet path and the self-tests run on one core, one call at a time; no caller keeps the reference.
    unsafe { &mut *core::ptr::addr_of_mut!(C) }
}

fn class(dev: u32) -> &'static str {
    match (crate::devbase::kind_of(dev), crate::devbase::is_tv(dev)) {
        (1, true) => "tv",
        (1, false) => "single-purpose",
        (2, _) => "general",
        _ => "not classed",
    }
}

/// At the first count of a new day: one line per device with yesterday's highest readings, and the totals.
fn day_turn(now: u64) {
    let day = now / DAY;
    if day == unsafe { TODAY } {
        return;
    }
    let c = counts();
    for d in c.dev.iter_mut().filter(|d| d.id != 0) {
        let (n, p) = ([d.nx[0].top, d.nx[1].top, d.nx[2].top], d.places.top);
        if n[2] > 0 || p > 0 {
            let a = d.id.to_be_bytes();
            arch_aarch64::_print(format_args!(
                " [DEVCOUNTS] day {} | device {}.{}.{}.{} ({}) | highest: missing names {} in 10 min, {} in 1 h, {} in 24 h | places that answered in 24 h {}{}\n",
                unsafe { TODAY }, a[0], a[1], a[2], a[3], class(d.id), n[0], n[1], n[2], p, if p as usize == PLACES_KEEP { " or more" } else { "" }
            ));
        }
        d.nx.iter_mut().for_each(|w| w.top = 0);
        d.places.top = 0;
    }
    arch_aarch64::_print(format_args!(
        " [DEVCOUNTS] day {} ended | reports since the start: missing names {} many places {} | devices pushed out {}\n",
        unsafe { TODAY }, c.n.nx_reports, c.n.place_reports, c.n.devs_lost
    ));
    unsafe { TODAY = day };
}

/// A DNS reply from the upstream resolver on its way to `client`, before Shield looks at it.
pub fn dns_reply(dns: &[u8], client: u32) {
    let Some(h) = dns.get(..12) else { return };
    if client == 0 || h[2] & 0x80 == 0 || h[3] & 0x0f != 3 || u16::from_be_bytes([h[4], h[5]]) != 1 {
        return; // only "no such name" to one question
    }
    let mut name = [0u8; 256];
    let Some((nl, _)) = crate::dnswire::read_name(dns, 12, &mut name, false) else { return };
    let Some(key) = missing_key(&name[..nl]) else { return };
    let now = crate::behavioral::now_secs();
    day_turn(now);
    if let Some((span, n)) = counts().missing(now, client, key, crate::devbase::kind_of(client) == 1) {
        let a = client.to_be_bytes();
        arch_aarch64::_print(format_args!(" [DEVCOUNTS] report | device {}.{}.{}.{} asked for {} different names that do not exist within {} s, or a filter on your network blocks these names\n", a[0], a[1], a[2], a[3], n, span));
    }
}

/// Does this L4 header mean "the other side answered"? A TCP segment that is neither a reset nor a first SYN, or UDP.
fn is_answer(proto: u8, l4: &[u8]) -> bool {
    match proto {
        6 => l4.get(13).is_some_and(|f| f & 0x04 == 0 && f & 0x12 != 0x02),
        17 => l4.len() >= 8,
        _ => false,
    }
}

fn answered(dev: u32, addr: u64, net: u64) {
    let now = crate::behavioral::now_secs();
    day_turn(now);
    let key = crate::newplace::domain_of(dev, addr).unwrap_or(net);
    let judged = crate::devbase::kind_of(dev) == 1 && !crate::devbase::is_tv(dev);
    if let Some(n) = counts().place(now, dev, key, judged) {
        let a = dev.to_be_bytes();
        arch_aarch64::_print(format_args!(" [DEVCOUNTS] report | device {}.{}.{}.{} talked to {} different places within 24 h\n", a[0], a[1], a[2], a[3], n));
    }
}

/// An inbound IPv4 frame after the address translation: source outside, destination the device.
pub fn inbound4(f: &[u8]) {
    let Some(ip) = f.get(14..34).filter(|_| f[12] == 0x08 && f[13] == 0) else { return };
    let (src, dst) = (u32::from_be_bytes([ip[12], ip[13], ip[14], ip[15]]), u32::from_be_bytes([ip[16], ip[17], ip[18], ip[19]]));
    let first = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff == 0;
    if dst == 0 || !first || crate::behavioral::is_internal(src) || !f.get(14 + (ip[0] & 15) as usize * 4..).is_some_and(|l4| is_answer(ip[9], l4)) {
        return;
    }
    answered(dst, crate::newplace::addr_key4(src), net_key4(src));
}

/// The same for IPv6 (no extension headers); `dev` is the device's behavioural identity.
pub fn inbound6(f: &[u8], dev: u32) {
    let Some(ip) = f.get(14..54).filter(|_| dev != 0 && f[12] == 0x86 && f[13] == 0xdd) else { return };
    if ip[8] & 0xe0 != 0x20 || !is_answer(ip[6], &f[54..]) {
        return;
    }
    let mut src = [0u8; 16];
    src.copy_from_slice(&ip[8..24]);
    answered(dev, crate::newplace::addr_key6(&src), net_key6(&src));
}

/// `[P-devcounts]`: the limits and their edges, the windows, what is left out, who is reported, and the frame readers.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    let c = counts();
    c.clear();
    // ---- the registered domain, as the limits were measured ----
    let dom = registered(b"a.b.example.com") == b"example.com" && registered(b"example.com") == b"example.com" && registered(b"x.y.example.co.uk") == b"example.co.uk"
        && registered(b"a.abc.com") == b"a.abc.com" && registered(b"z.a.abc.com") == b"a.abc.com" && registered(b"one") == b"one";
    // ---- names that never count ----
    let out = [&b"wpad"[..], b"printer.local", b"4.3.2.1.in-addr.arpa", b"nas.lan", b"a.home", b"x.example"].iter().all(|n| missing_key(n).is_none())
        && missing_key(b"a.b.example.com") == missing_key(b"c.example.com") && missing_key(b"example.com").is_some();
    // ---- missing names: (seconds, how many domains) in a row for one device -> the reports as (time, window, reading) ----
    let mut dev = 100u32;
    let mut run = |steps: &[(u64, u64, u64)], judged: bool, want: &[(u64, u64, usize)]| -> bool {
        dev += 1;
        let (mut got, mut ok) = (0, true);
        for &(t0, gap, n) in steps {
            for i in 0..n {
                let t = t0 + i * gap;
                if let Some((w, r)) = counts().missing(t, dev, 1 + t, judged) {
                    ok &= want.get(got) == Some(&(t, w, r));
                    got += 1;
                }
            }
        }
        ok && got == want.len()
    };
    let nx = [
        run(&[(1000, 1, 19)], true, &[]),
        run(&[(0, 1, 20)], true, &[(19, 600, 20)]),
        run(&[(1000, 1, 20)], true, &[(1019, 600, 20)]),
        // the lab's 300 invented names: one report, at the 20th; the 24 h window's own limit falls in the same hour
        run(&[(7200, 1, 300)], true, &[(7219, 600, 20)]),
        // too slow for 10 minutes, seen in the hour
        run(&[(7200, 100, 20)], true, &[(7200 + 1900, 3600, 20)]),
        // too slow for the hour, seen in the day; one every hour is never seen
        run(&[(0, 1800, 26)], true, &[(45000, 86400, 26)]),
        run(&[(0, 3600, 100)], true, &[]),
        // a second burst in another hour is reported again
        // (the 24 h window reaches 26 at the second burst's sixth name, before the 10-minute window's 20th)
        run(&[(1000, 1, 20), (5000, 1, 20)], true, &[(1019, 600, 20), (5005, 86400, 26)]),
        run(&[(1000, 1, 60)], false, &[]),
    ]
    .iter()
    .all(|&x| x);
    // one domain asked 500 times is one; a device classed later is judged at its next missing name
    c.clear();
    let mut once = (0..500u64).all(|i| c.missing(1000 + i, 1, 7, true).is_none()) && c.dev[0].nx[2].n == 1;
    once &= (0..22u64).all(|i| c.missing(1000 + i, 2, 50 + i, false).is_none()) && c.missing(1100, 2, 99, true) == Some((600, 23));
    // ---- many places: the 48th reports, once; the next window again; a device that is not judged is only counted ----
    c.clear();
    let mut pl = (0..47u64).all(|i| c.place(i, 1, 1 + i, true).is_none()) && c.place(50, 1, 47, true).is_none() && c.place(51, 1, 48, true) == Some(48);
    pl &= (0..100u64).all(|i| c.place(60 + i, 1, 100 + i, true).is_none()) && c.dev[0].places.top == 148;
    pl &= (0..48u64).filter(|&i| c.place(DAY + i, 1, 1 + i, true).is_some()).count() == 1 && c.n.place_reports == 2;
    pl &= (0..400u64).all(|i| c.place(i, 2, 1 + i, false).is_none()) && c.dev[1].places.top as usize == PLACES_KEEP && c.n.place_reports == 2;
    // more devices than slots: the one silent longest makes room, and that is counted
    for i in 0..DEVS as u32 {
        let _ = c.place(DAY + 1000 + i as u64, 1000 + i, 1, true);
    }
    pl &= c.n.devs_lost == 2 && !c.dev.iter().any(|d| d.id == 1 || d.id == 2);
    // ---- the frame readers: names under one registered domain are one place, /24s without a name one each ----
    c.clear();
    let id = u32::from_be_bytes([10, 99, 0, 78]);
    let mut f = [0u8; 74];
    (f[12], f[14], f[23]) = (8, 0x45, 6);
    f[30..34].copy_from_slice(&id.to_be_bytes());
    let mut go = |src: [u8; 4], proto: u8, flags: u8| -> u16 {
        f[26..30].copy_from_slice(&src);
        (f[23], f[47]) = (proto, flags);
        inbound4(&f);
        counts().dev[0].places.n
    };
    crate::newplace::learn(id, crate::newplace::addr_key4(u32::from_be_bytes([93, 184, 1, 1])), b"a.cdn.example.com");
    crate::newplace::learn(id, crate::newplace::addr_key4(u32::from_be_bytes([93, 185, 1, 1])), b"b.example.com");
    let r = [go([198, 51, 100, 1], 6, 0x14), go([198, 51, 100, 1], 6, 0x02), go([198, 51, 100, 1], 1, 0), go([10, 1, 1, 1], 17, 0), go([93, 184, 1, 1], 6, 0x12), go([93, 185, 1, 1], 6, 0x10), go([93, 186, 1, 1], 17, 0), go([93, 186, 1, 9], 17, 0), go([93, 186, 2, 1], 17, 0)];
    let v4 = r == [0, 0, 0, 0, 1, 1, 2, 2, 3];
    let mut g = [0u8; 74];
    (g[12], g[13], g[14], g[20], g[22], g[23], g[67]) = (0x86, 0xdd, 0x60, 6, 0x26, 0x06, 0x12);
    inbound6(&g, id);
    let one = counts().dev[0].places.n == 4;
    g[67] = 0x14; // a reset is no answer
    g[24] = 9;
    inbound6(&g, id);
    let v6 = one && counts().dev[0].places.n == 4;
    // an NXDOMAIN reply counts; "server failure", "refused" and a query do not
    let mut q = [0u8; 40];
    (q[2], q[5]) = (0x81, 1);
    q[12..31].copy_from_slice(b"\x01a\x07example\x03net\x00\x00\x01\x00\x01");
    let mut ask = |b2: u8, rc: u8| -> u16 {
        (q[2], q[3]) = (b2, 0x80 | rc);
        dns_reply(&q, id);
        counts().dev[0].nx[2].n
    };
    let dns = [ask(0x81, 2), ask(0x81, 5), ask(0x01, 3), ask(0x81, 0), ask(0x81, 3), ask(0x81, 3)] == [0, 0, 0, 0, 1, 1];
    // ---- the class: a TV or a streaming box is marked, and the mark goes when the address gets another device ----
    crate::devbase::note_class(id, "tv");
    let mut tv = crate::devbase::is_tv(id);
    crate::devbase::note_class(id, "camera");
    tv &= !crate::devbase::is_tv(id);
    crate::devbase::note_class(id, "media");
    tv &= crate::devbase::is_tv(id);
    crate::devbase::note_class(id, "");
    tv &= !crate::devbase::is_tv(id);
    counts().clear();
    crate::newplace::forget();
    unsafe { TODAY = crate::behavioral::now_secs() / DAY };
    let pass = dom && out && nx && once && pl && v4 && v6 && dns && tv;
    arch_aarch64::_print(format_args!(
        " [P-devcounts] {} — Neuro docs 123 to 125 (bench, RAM only, report only: a console line and a count, no event): registered domains as measured={} | one label, .arpa and local names never count={} | missing names: 19 quiet, the 20th in 10 min or 1 h and the 26th in 24 h reported once, one an hour never, a general device only counted={} one name asked 500 times is one, a device classed later is judged then={} | many places: 47 quiet, the 48th in 24 h reported once per window, others only counted, a full table counted={} | an answer counts, a reset, a first SYN, ICMP and an inside address do not, one registered domain or /24 is one place={} IPv6={} | only \"no such name\" counts={} | TVs and streaming boxes marked={}\n",
        if pass { "PASS" } else { "FAIL" }, dom, out, nx, once, pl, v4, v6, dns, tv
    ));
    pass
}
