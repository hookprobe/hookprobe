// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! "1 MB or more within 24 hours to a place this device never used" (Neuro doc 122 section 12; operator go
//! 2026-12-27). BENCH ONLY (feature `newplace`): RAM only, report only, single-purpose smart-home devices only.
//! Nothing is saved across a restart; a restart starts three learning days for every device.
//!
//! A *place* is the full name the device resolved for the address it sends to; where it has no name for the address,
//! the address's network (/24, or /48 for IPv6) stands in. A place is *new* when the device, past its learning time,
//! uses it for the first time, unless it has a name and the device used that network without a name before. The bytes
//! the device sends to a new place in the 24 hours after its first use are added up; at [`LIMIT`] the place is
//! reported, once.
//!
//! The core is Neuro's model (`tools/neuro-research/bench/newplace/newplace.rs`) with its bench settings: an answer is
//! never dropped by age, only when its set of four is full; names are kept until the restart; a full names table is
//! quiet and counted. The self-test runs the model's 17 sequences with the results written there.
//!
//! A report is a console line and a count: no event, no alarm, no verdict, and no caller reads a result. The line
//! carries the name (the last [`TEXT`] bytes of it), which is kept beside each answer for that purpose only.

pub const DEVS: usize = 64;
/// Places per device.
pub const NAMES: usize = 256;
/// Answers of all devices, in sets of four.
pub const ANS: usize = 4096;
/// New places being counted, all devices.
pub const FRESH: usize = 512;
/// Minutes.
pub const LEARN: u32 = 3 * 1440;
pub const NEW: u32 = 1440;
pub const LIMIT: u64 = 1_000_000;
/// Bytes of a name kept for the report (its end: the registered domain is there).
pub const TEXT: usize = 40;

#[derive(Clone, Copy)]
struct Name {
    key: u64,
}
#[derive(Clone, Copy)]
struct Ans {
    dev: u64,
    addr: u64,
    name: u64,
    last: u32,
    tl: u8,
    text: [u8; TEXT],
}
const ANS0: Ans = Ans { dev: 0, addr: 0, name: 0, last: 0, tl: 0, text: [0; TEXT] };
#[derive(Clone, Copy)]
struct Fresh {
    dev: u64,
    key: u64,
    first: u32,
    bytes: u64,
    said: bool,
}
const FRESH0: Fresh = Fresh { dev: 0, key: 0, first: 0, bytes: 0, said: false };
#[derive(Clone, Copy)]
struct Dev {
    id: u64,
    start: u32,
    /// the last day (minutes / 1440) counted as a day on guard, plus one
    guard_day: u32,
    names: [Name; NAMES],
}
const DEV0: Dev = Dev { id: 0, start: 0, guard_day: 0, names: [Name { key: 0 }; NAMES] };

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Count {
    /// places reported
    pub reports: u64,
    /// device-days past the learning time on which the device sent something
    pub guard_days: u64,
    pub full_names: u64,
    pub full_devs: u64,
    pub full_fresh: u64,
    /// answers pushed out of a full set
    pub ans_lost: u64,
    pub named: u64,
    pub unnamed: u64,
}

pub struct Model {
    ndev: usize,
    dev: [Dev; DEVS],
    ans: [Ans; ANS],
    fresh: [Fresh; FRESH],
    pub n: Count,
}

fn set_of(dev: u64, addr: u64) -> usize {
    let h = (dev ^ addr.rotate_left(17)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
    (h as usize % (ANS / 4)) * 4
}

impl Model {
    pub const fn new() -> Self {
        Model { ndev: 0, dev: [DEV0; DEVS], ans: [ANS0; ANS], fresh: [FRESH0; FRESH], n: Count { reports: 0, guard_days: 0, full_names: 0, full_devs: 0, full_fresh: 0, ans_lost: 0, named: 0, unnamed: 0 } }
    }

    /// Everything learnt is gone (what a restart of the unit does).
    pub fn restart(&mut self) {
        self.ndev = 0;
        for d in self.dev.iter_mut() {
            (d.id, d.start, d.guard_day) = (0, 0, 0);
            d.names.fill(Name { key: 0 });
        }
        self.ans.fill(ANS0);
        self.fresh.fill(FRESH0);
    }

    fn slot(&mut self, id: u64, t: u32) -> Option<usize> {
        if let Some(i) = self.dev[..self.ndev].iter().position(|d| d.id == id) {
            return Some(i);
        }
        if self.ndev == DEVS {
            self.n.full_devs += 1; // a device too many is not judged, and that is counted
            return None;
        }
        self.dev[self.ndev].id = id;
        self.dev[self.ndev].start = t;
        self.ndev += 1;
        Some(self.ndev - 1)
    }

    /// A DNS answer to `dev`: `addr` is `name` (`text` = the name, for the report).
    pub fn answer(&mut self, t: u32, dev: u64, addr: u64, name: u64, text: &[u8]) {
        let s = set_of(dev, addr);
        let w = &mut self.ans[s..s + 4];
        let i = match w.iter().position(|a| a.dev == dev && a.addr == addr).or_else(|| w.iter().position(|a| a.dev == 0)) {
            Some(i) => i,
            None => {
                self.n.ans_lost += 1;
                (0..4).min_by_key(|&i| w[i].last).unwrap_or(0)
            }
        };
        let tail = &text[text.len().saturating_sub(TEXT)..];
        let mut a = Ans { dev, addr, name, last: t, tl: tail.len() as u8, text: [0; TEXT] };
        a.text[..tail.len()].copy_from_slice(tail);
        w[i] = a;
    }

    fn name(&mut self, t: u32, dev: u64, addr: u64) -> Option<u64> {
        let s = set_of(dev, addr);
        let a = self.ans[s..s + 4].iter_mut().find(|a| a.dev == dev && a.addr == addr)?;
        a.last = t;
        Some(a.name)
    }

    /// The name text kept with the answer for (`dev`, `addr`), if there is one.
    pub fn text(&self, dev: u64, addr: u64) -> Option<&[u8]> {
        let s = set_of(dev, addr);
        self.ans[s..s + 4].iter().find(|a| a.dev == dev && a.addr == addr).map(|a| &a.text[..a.tl as usize])
    }

    /// `dev` sent `bytes` to `addr` (in the network `net`). Returns the place and its bytes when it is to be
    /// reported, once.
    pub fn sent(&mut self, t: u32, dev: u64, addr: u64, net: u64, bytes: u64) -> Option<(u64, u64)> {
        let d = self.slot(dev, t)?;
        let name = self.name(t, dev, addr);
        if name.is_some() {
            self.n.named += bytes
        } else {
            self.n.unnamed += bytes
        }
        let key = name.unwrap_or(net);
        let learning = t - self.dev[d].start < LEARN;
        if !learning && self.dev[d].guard_day != t / 1440 + 1 {
            self.dev[d].guard_day = t / 1440 + 1;
            self.n.guard_days += 1;
        }
        let names = &mut self.dev[d].names;
        let by_net = name.is_some() && names.iter().any(|n| n.key == net);
        let mut new = false;
        if !names.iter().any(|n| n.key == key) {
            match names.iter().position(|n| n.key == 0) {
                Some(i) => {
                    names[i] = Name { key };
                    new = !learning && !by_net;
                }
                None => {
                    self.n.full_names += 1; // no room: quiet, and counted
                    return None;
                }
            }
        }
        if new {
            for f in self.fresh.iter_mut() {
                if f.dev == dev && f.key == key {
                    f.dev = 0
                }
            }
            match self.fresh.iter().position(|f| f.dev == 0 || t - f.first >= NEW) {
                Some(i) => self.fresh[i] = Fresh { dev, key, first: t, bytes: 0, said: false },
                None => {
                    self.n.full_fresh += 1;
                    return None;
                }
            }
        }
        let f = self.fresh.iter_mut().find(|f| f.dev == dev && f.key == key && t - f.first < NEW)?;
        f.bytes += bytes;
        if f.bytes < LIMIT || f.said {
            return None;
        }
        f.said = true;
        self.n.reports += 1;
        Some((key, f.bytes))
    }
}

// ---- the keys ----------------------------------------------------------------------------------------------------
// Never zero, and the three kinds never equal one another: a name has bit 63, an IPv4 network bit 62, an IPv6
// network bit 61 (names and IPv6 networks are 60-bit hashes).

pub fn name_key(name: &[u8]) -> u64 {
    (crate::srckey::fnv(name) >> 4) | 1 << 63
}
pub fn addr_key4(a: u32) -> u64 {
    a as u64 | 1 << 40
}
pub fn net_key4(a: u32) -> u64 {
    (a >> 8) as u64 | 1 << 62
}
pub fn addr_key6(a: &[u8; 16]) -> u64 {
    (crate::srckey::fnv(a) >> 4) | 1 << 60
}
pub fn net_key6(a: &[u8; 16]) -> u64 {
    (crate::srckey::fnv(&a[..6]) >> 4) | 1 << 61
}

// ---- the forwarding paths' calls ---------------------------------------------------------------------------------

static mut M: Model = Model::new();
/// frames of devices that are not single-purpose (not judged)
static mut OTHER: u64 = 0;
static mut SAID_HOUR: u64 = 0;

fn minutes() -> u32 {
    (crate::behavioral::now_secs() / 60) as u32
}

/// A DNS reply on its way to `client` (Shield's reply path): every A and AAAA record of a successful one-question
/// answer is remembered as "this address is the name the client asked for". Answer names are stepped over, not
/// decoded. Anything malformed ends the look.
pub fn dns_reply(dns: &[u8], client: u32) -> Option<()> {
    let h = dns.get(..12)?;
    if client == 0 || h[2] & 0x80 == 0 || h[3] & 0x0f != 0 || u16::from_be_bytes([h[4], h[5]]) != 1 {
        return None;
    }
    let mut name = [0u8; 256];
    let (nl, qe) = crate::dnswire::read_name(dns, 12, &mut name, false)?;
    if nl == 0 {
        return None;
    }
    let (key, t) = (name_key(&name[..nl]), minutes());
    // SAFETY: the packet path runs on one core, one frame at a time.
    let m = unsafe { &mut *core::ptr::addr_of_mut!(M) };
    let mut p = qe + 4;
    for _ in 0..u16::from_be_bytes([h[6], h[7]]).min(16) {
        for _ in 0..128 {
            let l = *dns.get(p)? as usize;
            p += match l {
                0 => 1,
                0xc0..=0xff => 2,
                1..=63 => 1 + l,
                _ => return None,
            };
            if l == 0 || l >= 0xc0 {
                break;
            }
        }
        let r = dns.get(p..p + 10)?;
        let (ty, class, rdl) = (u16::from_be_bytes([r[0], r[1]]), u16::from_be_bytes([r[2], r[3]]), u16::from_be_bytes([r[8], r[9]]) as usize);
        let rd = dns.get(p + 10..p + 10 + rdl)?;
        if class == 1 && ty == 1 && rdl == 4 {
            m.answer(t, client as u64, addr_key4(u32::from_be_bytes([rd[0], rd[1], rd[2], rd[3]])), key, &name[..nl]);
        } else if class == 1 && ty == 28 && rdl == 16 {
            let mut a = [0u8; 16];
            a.copy_from_slice(rd);
            m.answer(t, client as u64, addr_key6(&a), key, &name[..nl]);
        }
        p += 10 + rdl;
    }
    Some(())
}

fn sent(dev: u32, addr: u64, net: u64, bytes: u64, show: core::fmt::Arguments) {
    // single-purpose devices only (the device baseline's class), without smart TVs and streaming boxes (doc 125);
    // the others are counted and left alone
    if dev == 0 || crate::devbase::kind_of(dev) != 1 || crate::devbase::is_tv(dev) {
        unsafe { OTHER += 1 };
        return;
    }
    let t = minutes();
    // SAFETY: as in `dns_reply`.
    let m = unsafe { &mut *core::ptr::addr_of_mut!(M) };
    if let Some((_, total)) = m.sent(t, dev as u64, addr, net, bytes) {
        let d = dev.to_be_bytes();
        let text = m.text(dev as u64, addr).and_then(|x| core::str::from_utf8(x).ok()).filter(|x| !x.is_empty());
        arch_aarch64::_print(format_args!(
            " [NEWPLACE] report | device {}.{}.{}.{} sent {} bytes within 24 h to a place it never used: {} (address {}) | reports {} device-days on guard {}\n",
            d[0], d[1], d[2], d[3], total, text.unwrap_or("no name: its network"), show, m.n.reports, m.n.guard_days
        ));
    }
    let hour = crate::behavioral::now_secs() / 3600;
    if hour != unsafe { SAID_HOUR } {
        unsafe { SAID_HOUR = hour };
        let n = &m.n;
        arch_aarch64::_print(format_args!(
            " [NEWPLACE] counters | reports {} device-days on guard {} | full: names {} devices {} new places {} answers pushed out {} | bytes with a name {} without {} | frames of other devices (not judged) {}\n",
            n.reports, n.guard_days, n.full_names, n.full_devs, n.full_fresh, n.ans_lost, n.named, n.unnamed, unsafe { OTHER }
        ));
    }
}

/// An IPv4 datagram of `bytes` that the LAN device `src` sends to the internet address `dst`.
pub fn sent4(src: u32, dst: u32, bytes: u64) {
    if crate::behavioral::is_internal(dst) {
        return;
    }
    let d = dst.to_be_bytes();
    sent(src, addr_key4(dst), net_key4(dst), bytes, format_args!("{}.{}.{}.{}", d[0], d[1], d[2], d[3]));
}

/// The same for IPv6; `dev` is the device's behavioural identity (its IPv4 lease).
pub fn sent6(dev: u32, dst: &[u8; 16], bytes: u64) {
    if dst[0] & 0xe0 != 0x20 {
        return;
    }
    sent(dev, addr_key6(dst), net_key6(dst), bytes, format_args!("{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}::/48", dst[0], dst[1], dst[2], dst[3], dst[4], dst[5]));
}

/// Bench `devcounts`: the key of the registered domain of the name `dev` resolved for `addr`, if it has one.
#[cfg(feature = "devcounts")]
pub fn domain_of(dev: u32, addr: u64) -> Option<u64> {
    // SAFETY: as in `dns_reply`.
    let m = unsafe { &*core::ptr::addr_of!(M) };
    m.text(dev as u64, addr).map(|x| name_key(crate::devcounts::registered(x)))
}
/// Self-test hooks of `devcounts`: one answer, and nothing left behind.
#[cfg(all(feature = "devcounts", not(feature = "cm5")))]
pub fn learn(dev: u32, addr: u64, name: &[u8]) {
    unsafe { &mut *core::ptr::addr_of_mut!(M) }.answer(0, dev as u64, addr, name_key(name), name)
}
#[cfg(all(feature = "devcounts", not(feature = "cm5")))]
pub fn forget() {
    let m = unsafe { &mut *core::ptr::addr_of_mut!(M) };
    m.restart();
    m.n = Count::default();
}

/// `[P-newplace]`: the model's 17 sequences (`newplace --cases`) with the results written there, the DNS reply
/// reader, and the keys.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    const D: u32 = 1440;
    // SAFETY: the self-tests run before the packet path, on one core.
    let m = unsafe { &mut *core::ptr::addr_of_mut!(M) };
    // A step: (kind, minute, device, address, name or network, bytes); kind b'A' answer, b'S' sent, b'R' restart.
    type Step = (u8, u32, u64, u64, u64, u64);
    let a = |t: u32, d: u64, addr: u64, name: u64| -> Step { (b'A', t, d, addr, name, 0) };
    let s = |t: u32, d: u64, addr: u64, net: u64, bytes: u64| -> Step { (b'S', t, d, addr, net, bytes) };
    const R: Step = (b'R', 0, 0, 0, 0, 0);
    // every case starts with the device's first frame
    fn run(m: &mut Model, steps: &mut dyn Iterator<Item = Step>, want: &[(u32, u64)]) -> bool {
        m.restart();
        let (mut got, mut ok) = (0usize, true);
        let _ = m.sent(0, 1, 90, 9000, 100);
        for (k, t, d, x, y, b) in steps {
            match k {
                b'A' => m.answer(t, d, x, y, b"n"),
                b'S' => {
                    if let Some((key, _)) = m.sent(t, d, x, y, b) {
                        ok &= want.get(got) == Some(&(t, key));
                        got += 1;
                    }
                }
                _ => m.restart(),
            }
        }
        ok && got == want.len()
    }
    let mut same = 0u32;
    let mut case = |steps: &[Step], want: &[(u32, u64)]| same += run(unsafe { &mut *core::ptr::addr_of_mut!(M) }, &mut steps.iter().copied(), want) as u32;
    case(&[a(4 * D, 1, 10, 501), s(4 * D, 1, 10, 1000, 8_000_000)], &[(4 * D, 501)]);
    case(&[a(4 * D, 1, 10, 501), s(4 * D, 1, 10, 1000, 999_999)], &[]);
    case(&[a(4 * D, 1, 10, 501), s(4 * D, 1, 10, 1000, 999_999), s(4 * D + 5, 1, 10, 1000, 1)], &[(4 * D + 5, 501)]);
    case(&[s(3 * D - 1, 1, 10, 1000, 8_000_000)], &[]);
    case(&[s(3 * D, 1, 10, 1000, 8_000_000)], &[(3 * D, 1000)]);
    case(&[a(9, 1, 10, 501), s(9, 1, 10, 1000, 100), a(5 * D, 1, 20, 501), s(5 * D, 1, 20, 2000, 8_000_000)], &[]);
    case(&[s(9, 1, 10, 1000, 100), a(5 * D, 1, 10, 501), s(5 * D, 1, 10, 1000, 8_000_000)], &[]);
    case(&[a(4 * D, 1, 10, 501), s(4 * D, 1, 10, 1000, 2_000_000), s(4 * D + 9, 1, 10, 1000, 2_000_000)], &[(4 * D, 501)]);
    case(&[a(4 * D, 1, 10, 501), a(4 * D, 1, 20, 502), s(4 * D, 1, 10, 1000, 2_000_000), s(4 * D, 1, 20, 2000, 2_000_000)], &[(4 * D, 501), (4 * D, 502)]);
    case(&[a(4 * D, 2, 10, 501), s(4 * D, 1, 10, 1000, 2_000_000)], &[(4 * D, 1000)]);
    case(&[a(9, 1, 10, 501), s(9, 1, 10, 1000, 100), s(5 * D, 1, 10, 1000, 8_000_000)], &[]);
    case(&[a(4 * D, 1, 10, 501), s(4 * D, 1, 10, 1000, 100), s(5 * D, 1, 10, 1000, 50_000_000)], &[]);
    // after a restart the device learns again (the restart also forgets the first frame: the next one is its start)
    case(&[R, s(5 * D, 1, 10, 1000, 8_000_000), s(8 * D, 1, 20, 2000, 8_000_000)], &[(8 * D, 2000)]);
    case(&[s(9, 1, 10, 1000, 100), s(40 * D, 1, 10, 1000, 8_000_000)], &[]);
    // the three made in a loop: 50 pieces over 23 hours; a stream of ten days on one answer; the names table full
    same += run(m, &mut core::iter::once(a(4 * D, 1, 10, 501)).chain((0..50).map(|i| s(4 * D + i * 28, 1, 10, 1000, 20_000))), &[(4 * D + 49 * 28, 501)]) as u32;
    same += run(m, &mut core::iter::once(a(60, 1, 10, 501)).chain((0..240).map(|i| s(60 + i * 60, 1, 10, 1000, 5_000_000))), &[]) as u32;
    let full_before = m.n.full_names;
    same += run(m, &mut (0..255u64).map(|i| s(10, 1, 3000 + i, 100_000 + i, 100)).chain(core::iter::once(s(4 * D, 1, 10, 1000, 9_000_000))), &[]) as u32;
    let full_counted = m.n.full_names == full_before + 1;
    let model = same == 17 && full_counted;
    // ---- days on guard: none while learning, one per device and day after ----
    m.restart();
    let g0 = m.n.guard_days;
    let _ = m.sent(0, 1, 90, 9000, 100);
    let _ = m.sent(2 * D, 1, 90, 9000, 100);
    let learning_none = m.n.guard_days == g0;
    let _ = m.sent(3 * D, 1, 90, 9000, 100);
    let _ = m.sent(3 * D + 5, 1, 90, 9000, 100);
    let _ = m.sent(4 * D, 1, 90, 9000, 100);
    let guard = learning_none && m.n.guard_days == g0 + 2;
    // ---- the DNS reply reader: an A and an AAAA record behind a CNAME give the asked name to both addresses ----
    m.restart();
    let mut b = [0u8; 160];
    let q = b"\x03www\x07example\x03com\x00";
    (b[2], b[3], b[5], b[7]) = (0x81, 0x80, 1, 3);
    b[12..12 + q.len()].copy_from_slice(q);
    let mut p = 12 + q.len();
    (b[p + 1], b[p + 3]) = (1, 1);
    p += 4;
    let v6 = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    for (ty, rd) in [(5u16, &b"\x03cdn\xc0\x10"[..]), (1, &[93, 184, 216, 34][..]), (28, &v6[..])] {
        (b[p], b[p + 1]) = (0xc0, 12);
        b[p + 2..p + 4].copy_from_slice(&ty.to_be_bytes());
        (b[p + 5], b[p + 11]) = (1, rd.len() as u8);
        b[p + 12..p + 12 + rd.len()].copy_from_slice(rd);
        p += 12 + rd.len();
    }
    let dev = u32::from_be_bytes([10, 99, 0, 77]);
    let read = dns_reply(&b[..p], dev).is_some();
    let (k4, k6) = (addr_key4(u32::from_be_bytes([93, 184, 216, 34])), addr_key6(&v6));
    let want = name_key(b"www.example.com");
    let reply = read && m.name(1, dev as u64, k4) == Some(want) && m.name(1, dev as u64, k6) == Some(want) && m.text(dev as u64, k4) == Some(&b"www.example.com"[..])
        && m.name(1, dev as u64 + 1, k4).is_none() && dns_reply(&b[..p - 3], dev + 2).is_none() && m.name(1, dev as u64 + 2, k6).is_none();
    // ---- the keys: a name, an IPv4 network and an IPv6 network never meet; one /24 is one network ----
    let keys = name_key(b"a") >> 63 == 1 && net_key4(0x5db8_d822) == net_key4(0x5db8_d8ff) && net_key4(0x5db8_d822) != net_key4(0x5db8_d922)
        && net_key4(u32::MAX) >> 61 == 2 && net_key6(&v6) >> 61 == 1 && addr_key4(0) != 0 && net_key6(&v6) == net_key6(&{ let mut o = v6; o[15] = 9; o[7] = 1; o });
    m.restart();
    m.n = Count::default();
    let pass = model && guard && reply && keys;
    arch_aarch64::_print(format_args!(
        " [P-newplace] {} — Neuro doc 122 section 12, uploads to a place a device never used (bench, RAM only, report only: a console line and a count, no event): the model's 17 sequences give its written results {}/17, the full names table is quiet and counted={} | device-days on guard: none while learning, one per device and day after={} | a DNS answer's A and AAAA records behind a CNAME give the asked name to both addresses, for that client only, and a cut answer gives what came before the cut={} | names, IPv4 networks and IPv6 networks have keys that never meet, a /24 and a /48 are one network each={}\n",
        if pass { "PASS" } else { "FAIL" }, same, full_counted, guard, reply, keys
    ));
    pass
}
