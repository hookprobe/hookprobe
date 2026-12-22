// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 D4 / KN-6 step 2 (bench feature `graphsrv`): the evidence graph's feed. It turns the frames that cross the
//! Wi-Fi boundary into `el0-graph` events (`graphhost::events`).
//!
//! The rules are the ones A2 was measured with (Neuro's `graph_budget3.py`, confirmed on #2664):
//! - **asked**: a DNS query (UDP 53) a device sends, one event per query. The name is its registered domain.
//! - **connected**: a TCP SYN without ACK, or the first packet of a UDP flow (device, source, destination, ports) and
//!   again after 120 s of silence. Broadcast and multicast are left out, and UDP to port 53 is `asked` only.
//! - **answered**: a reply's A/AAAA records go into a bounded memory, (device, address) -> name, for 24 h. The event is
//!   sent when that device connects to the address, **after** the connection's event (A2.2, written on use).
//!
//! What the boundary holds:
//! - **Ids only.** A name or an address leaves here as SipHash-2-4 of itself under the boot key (`srckey`). The table is
//!   volatile, so the ids only have to be stable for one boot.
//! - **Observe only** (ADR 0023, C9). Nothing here returns a decision to the caller, and a frame is never held for it.
//! - **Bounded.** Fixed tables; what does not fit is dropped and counted. After a failed delivery the feed stays quiet
//!   for a minute, so a server that keeps failing cannot take an excursion's budget out of every batch.
//!
//! A device slot is reused only after its device was silent for longer than the graph's window and a sweep has run since:
//! by then no edge of the old device is left to be read as the new one's.

use core::fmt::Write as _;
use neuro_core::graphsrv as gs;
use neuro_core::peerkey::Ip;

const DEVS: usize = neuro_core::graphtab::DEVS;
/// A2's answer memory: 4,096 entries in sets of 4; a full set loses its oldest.
const ANS_N: usize = 4096;
const ANS_WAYS: usize = 4;
const ANS_TTL_S: u32 = 86_400;
const UDP_N: usize = 1024;
const UDP_WAYS: usize = 4;
const UDP_IDLE_S: u32 = 120;
/// Events held before a delivery (the beat delivers fewer).
const BATCH: usize = 64;
const SWEEP_S: u32 = 3600;
/// The graph's window (7 days) and one sweep more.
const SLOT_IDLE_S: u32 = 7 * 86_400 + SWEEP_S;
const HOLD_S: u32 = 60;
/// `neuro_dp`'s name buffer (255 octets, a replaced byte takes three).
const NAME: usize = 3 * 255;

#[derive(Clone, Copy)]
struct Ans {
    key: u64, // 0 = free
    name: u64,
    ts: u32,
}
#[derive(Clone, Copy)]
struct Flow {
    key: u64, // 0 = free
    ts: u32,
}

/// Counted, for `/api/graph`.
#[derive(Clone, Copy, Default)]
pub struct Counts {
    pub asked: u64,
    pub answered: u64,
    pub tcp: u64,
    pub udp: u64,
    pub remembered: u64,
    /// An answer pushed out of the memory before its 24 h were over.
    pub answers_lost: u64,
    pub udp_evicted: u64,
    pub fragments: u64,
    /// Events of a device that got no slot (256 in use).
    pub no_slot: u64,
    pub delivered: u64,
    /// Events lost to a failed delivery or to the hold-off after one.
    pub dropped: u64,
}

struct Feed {
    macs: [[u8; 6]; DEVS],
    seen: [u32; DEVS],
    used: [bool; DEVS],
    /// The slot found last: most frames in a row belong to one device.
    hint: usize,
    ans: [Ans; ANS_N],
    udp: [Flow; UDP_N],
    batch: [u8; BATCH * gs::EV_SIZE],
    n: usize,
    swept: u32,
    hold_until: u32,
    c: Counts,
}

const C0: Counts = Counts { asked: 0, answered: 0, tcp: 0, udp: 0, remembered: 0, answers_lost: 0, udp_evicted: 0, fragments: 0, no_slot: 0, delivered: 0, dropped: 0 };
// All zero: .bss, not in the image.
static mut FEED: Feed = Feed {
    macs: [[0; 6]; DEVS],
    seen: [0; DEVS],
    used: [false; DEVS],
    hint: 0,
    ans: [Ans { key: 0, name: 0, ts: 0 }; ANS_N],
    udp: [Flow { key: 0, ts: 0 }; UDP_N],
    batch: [0; BATCH * gs::EV_SIZE],
    n: 0,
    swept: 0,
    hold_until: 0,
    c: C0,
};

fn feed() -> &'static mut Feed {
    // SAFETY: as `graphhost` and `neuro`: one caller at a time, on the AP loop's core (or the QEMU self-test at boot).
    unsafe { &mut *core::ptr::addr_of_mut!(FEED) }
}

fn now_s() -> u32 {
    (crate::clock::ticks() / crate::clock::freq().max(1)) as u32
}

/// A keyed id: `parts` after a tag byte. Never 0.
fn id(tag: u8, parts: &[&[u8]]) -> u64 {
    let mut b = [0u8; 1 + NAME];
    b[0] = tag;
    let mut n = 1;
    for p in parts {
        let k = p.len().min(b.len() - n);
        b[n..n + k].copy_from_slice(&p[..k]);
        n += k;
    }
    crate::srckey::fnv(&b[..n]).max(1)
}
fn ip_bytes(ip: &Ip) -> &[u8] {
    match ip {
        Ip::V4(a) => a,
        Ip::V6(a) => a,
    }
}
/// The whole address; IPv4 and IPv6 share one id space (the length keeps them apart).
fn addr_id(ip: &Ip) -> u64 {
    id(b'a', &[ip_bytes(ip)])
}
fn ans_key(slot: usize, addr: u64) -> u64 {
    id(b'm', &[&[slot as u8], &addr.to_le_bytes()])
}
fn group(ip: &Ip) -> bool {
    match ip {
        Ip::V4(a) => a[0] >= 224 && a[0] < 240 || *a == [255; 4],
        Ip::V6(a) => a[0] == 0xFF,
    }
}
/// An IPv4 fragment after the first: what follows its IP header is not a transport header.
fn later_fragment(f: &[u8]) -> bool {
    f.len() >= 22 && f[12..14] == [0x08, 0x00] && (f[20] & 0x1F != 0 || f[21] != 0)
}

impl Feed {
    fn find(&mut self, mac: &[u8; 6]) -> Option<usize> {
        if !(self.used[self.hint] && self.macs[self.hint] == *mac) {
            self.hint = (0..DEVS).find(|&i| self.used[i] && self.macs[i] == *mac)?;
        }
        Some(self.hint)
    }

    /// The slot of `mac`, taking a free one for a new device.
    fn slot(&mut self, mac: &[u8; 6], now: u32) -> Option<usize> {
        let i = match self.find(mac) {
            Some(i) => i,
            None => {
                let Some(i) = self.used.iter().position(|u| !u) else {
                    self.c.no_slot += 1;
                    return None;
                };
                self.used[i] = true;
                self.macs[i] = *mac;
                i
            }
        };
        self.seen[i] = now;
        Some(i)
    }

    fn push(&mut self, kind: u8, slot: usize, port: u16, now: u32, a: u64, b: u64) {
        if self.n == BATCH {
            self.flush(now);
        }
        if let Some(e) = gs::encode_event(kind, slot as u8, port, now, a, b) {
            self.batch[self.n * gs::EV_SIZE..(self.n + 1) * gs::EV_SIZE].copy_from_slice(&e);
            self.n += 1;
        }
    }

    fn flush(&mut self, now: u32) {
        let n = core::mem::take(&mut self.n);
        if n == 0 {
            return;
        }
        if now < self.hold_until {
            self.c.dropped += n as u64;
            return;
        }
        match crate::graphhost::events(&self.batch[..n * gs::EV_SIZE]) {
            Some(gs::ST_OK) => self.c.delivered += n as u64,
            // every record came from encode_event: a refusal is the server disagreeing with a valid batch
            Some(_) => self.c.dropped += n as u64,
            None => {
                self.c.dropped += n as u64;
                self.hold_until = now.saturating_add(HOLD_S);
            }
        }
    }

    fn remember(&mut self, slot: usize, addr: u64, name: u64, now: u32) {
        let key = ans_key(slot, addr);
        let base = key as usize % (ANS_N / ANS_WAYS) * ANS_WAYS;
        let set = &mut self.ans[base..base + ANS_WAYS];
        let j = match set.iter().position(|e| e.key == key).or_else(|| set.iter().position(|e| e.key == 0)) {
            Some(j) => j,
            None => {
                let j = (0..ANS_WAYS).min_by_key(|&i| set[i].ts).unwrap_or(0);
                if now.saturating_sub(set[j].ts) < ANS_TTL_S {
                    self.c.answers_lost += 1;
                }
                j
            }
        };
        set[j] = Ans { key, name, ts: now };
        self.c.remembered += 1;
    }

    fn recall(&self, slot: usize, addr: u64, now: u32) -> Option<u64> {
        let key = ans_key(slot, addr);
        let base = key as usize % (ANS_N / ANS_WAYS) * ANS_WAYS;
        self.ans[base..base + ANS_WAYS].iter().find(|e| e.key == key && now.saturating_sub(e.ts) < ANS_TTL_S).map(|e| e.name)
    }

    /// Is this packet the first of its UDP flow, or the first after 120 s of silence? Records it.
    fn udp_new(&mut self, slot: usize, p: &neuro_dp::Pkt, now: u32) -> bool {
        let key = id(b'u', &[&[slot as u8], ip_bytes(&p.src), ip_bytes(&p.dst), &p.sport.to_le_bytes(), &p.dport.to_le_bytes()]);
        let base = key as usize % (UDP_N / UDP_WAYS) * UDP_WAYS;
        let set = &mut self.udp[base..base + UDP_WAYS];
        if let Some(e) = set.iter_mut().find(|e| e.key == key) {
            let new = now.saturating_sub(e.ts) >= UDP_IDLE_S;
            e.ts = now;
            return new;
        }
        let j = set.iter().position(|e| e.key == 0).unwrap_or_else(|| {
            let j = (0..UDP_WAYS).min_by_key(|&i| set[i].ts).unwrap_or(0);
            if now.saturating_sub(set[j].ts) < UDP_IDLE_S {
                self.c.udp_evicted += 1;
            }
            j
        });
        set[j] = Flow { key, ts: now };
        true
    }

    /// One frame at the Wi-Fi boundary: sent by a client (`from_station`), or on its way to one.
    fn frame(&mut self, f: &[u8], from_station: bool, now: u32) {
        let Some(p) = neuro_dp::parse(f) else { return };
        let dns = p.proto == 17 && (if from_station { p.dport } else { p.sport }) == 53;
        let syn = p.proto == 6 && p.flags & 0x12 == 0x02;
        // most frames end here: data of an open TCP connection, or anything but a DNS reply towards a client
        if !(dns || from_station && (syn || p.proto == 17)) {
            return;
        }
        if later_fragment(f) {
            self.c.fragments += 1;
            return;
        }
        let mac = if from_station { p.src_mac } else { p.dst_mac };
        if mac[0] & 1 != 0 {
            return; // group-addressed: not a device
        }
        let mut name = [0u8; NAME];
        let mut rd = [0u8; NAME];
        if dns {
            let Some((_, _, reply, n)) = neuro_dp::dns_question(p.payload, &mut name) else { return };
            if reply == from_station {
                return;
            }
            // a reply names a device only if the device has asked before
            let Some(slot) = (if from_station { self.slot(&mac, now) } else { self.find(&mac) }) else { return };
            let rn = neuro_dp::registered_domain(&name[..n], &mut rd);
            let nid = id(b'n', &[&rd[..rn]]);
            if from_station {
                self.c.asked += 1;
                self.push(gs::EV_ASKED, slot, 0, now, nid, 0);
            } else {
                neuro_dp::dns_answers(p.payload, |a| self.remember(slot, addr_id(&a), nid, now));
            }
            return;
        }
        if group(&p.dst) || p.dst_mac[0] & 1 != 0 {
            return;
        }
        let Some(slot) = self.slot(&mac, now) else { return };
        if !syn && !self.udp_new(slot, &p, now) {
            return;
        }
        let aid = addr_id(&p.dst);
        if syn {
            self.c.tcp += 1;
        } else {
            self.c.udp += 1;
        }
        self.push(if syn { gs::EV_TCP } else { gs::EV_UDP }, slot, p.dport, now, aid, 0);
        if let Some(nid) = self.recall(slot, aid, now) {
            self.c.answered += 1;
            self.push(gs::EV_ANSWERED, slot, 0, now, nid, aid);
        }
    }

    /// Deliver what is pending; once an hour sweep the graph and free the slots of devices it no longer knows.
    fn beat(&mut self, now: u32) {
        self.flush(now);
        if now.saturating_sub(self.swept) < SWEEP_S || now < self.hold_until {
            return;
        }
        self.swept = now;
        if crate::graphhost::sweep(now) != Some(gs::ST_OK) {
            self.hold_until = now.saturating_add(HOLD_S);
            return;
        }
        for i in 0..DEVS {
            if self.used[i] && now.saturating_sub(self.seen[i]) > SLOT_IDLE_S {
                self.used[i] = false;
            }
        }
    }
}

/// The AP loop's tap: a frame a client sent (`from_station`), or one on its way to a client.
#[cfg_attr(not(feature = "apmode"), allow(dead_code))] // the AP loop (apmode) calls it; QEMU mcserve has no AP loop
pub fn tap(f: &[u8], from_station: bool) {
    let t0 = crate::clock::ticks();
    feed().frame(f, from_station, now_s());
    // the tap's own time, for the cost question of ADR 0089 A2.5: every frame of a station passes here first
    let d = crate::clock::ticks().wrapping_sub(t0);
    // SAFETY: core 0 only, the AP loop (as `feed`).
    let t = unsafe { &mut *core::ptr::addr_of_mut!(TAP_TIME) };
    let i = usize::from(from_station);
    t[i].0 += 1;
    t[i].1 += d;
    t[i].2 = t[i].2.max(d);
}
/// (calls, ticks in all, worst ticks) of `tap`: [frames to a station, frames from a station].
static mut TAP_TIME: [(u64, u64, u64); 2] = [(0, 0, 0); 2];

/// The AP loop's beat.
#[cfg_attr(not(feature = "apmode"), allow(dead_code))] // as `tap`
pub fn beat() {
    feed().beat(now_s());
}

/// The `feed` object of `GET /api/graph`. Counts only.
pub fn render(w: &mut crate::mcstate::JsonBuf) {
    let f = feed();
    let c = f.c;
    // SAFETY: core 0 only (as `feed`).
    let tt = unsafe { *core::ptr::addr_of!(TAP_TIME) };
    let freq = crate::clock::freq().max(1);
    let ns = |t: u64| t.saturating_mul(1_000_000_000) / freq;
    let _ = write!(w, "{{\"devices\":{},\"pending\":{},\"asked\":{},\"answered\":{},\"tcp\":{},\"udp\":{},\"remembered\":{},\"answers_lost\":{},\"udp_evicted\":{},\"fragments\":{},\"no_slot\":{},\"delivered\":{},\"dropped\":{},\"tap\":{{\"from_station\":{{\"calls\":{},\"avg_ns\":{},\"worst_ns\":{}}},\"to_station\":{{\"calls\":{},\"avg_ns\":{},\"worst_ns\":{}}}}}}}",
        f.used.iter().filter(|u| **u).count(), f.n, c.asked, c.answered, c.tcp, c.udp, c.remembered, c.answers_lost, c.udp_evicted, c.fragments, c.no_slot, c.delivered, c.dropped, tt[1].0, ns(tt[1].1 / tt[1].0.max(1)), ns(tt[1].2), tt[0].0, ns(tt[0].1 / tt[0].0.max(1)), ns(tt[0].2));
}

/// `[P-graphfeed]` (QEMU has no AP loop): built frames through the real feed into the real server.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    use neuro_core::graphtab::Hop;
    const D1: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const D2: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const AP: [u8; 6] = [2, 0, 0, 0, 0, 0xFE];
    const A1: [u8; 4] = [198, 51, 100, 1];
    const A2: [u8; 4] = [198, 51, 100, 2];
    const LAN: [u8; 4] = [192, 0, 2, 10];
    /// Ethernet + IPv4 + TCP (`flags`) or UDP (`flags` = None) + `body`. Returns the length.
    #[allow(clippy::too_many_arguments)] // a packet's fields, spelled out
    fn pkt(b: &mut [u8; 256], smac: [u8; 6], dmac: [u8; 6], s: [u8; 4], d: [u8; 4], sp: u16, dp: u16, flags: Option<u8>, body: &[u8]) -> usize {
        *b = [0; 256];
        b[..6].copy_from_slice(&dmac);
        b[6..12].copy_from_slice(&smac);
        b[12..16].copy_from_slice(&[0x08, 0, 0x45, 0]);
        b[23] = if flags.is_some() { 6 } else { 17 };
        b[26..30].copy_from_slice(&s);
        b[30..34].copy_from_slice(&d);
        b[34..36].copy_from_slice(&sp.to_be_bytes());
        b[36..38].copy_from_slice(&dp.to_be_bytes());
        let h = if let Some(fl) = flags {
            b[46] = 0x50;
            b[47] = fl;
            54
        } else {
            42
        };
        b[h..h + body.len()].copy_from_slice(body);
        let ip = (h - 14 + body.len()) as u16;
        b[16..18].copy_from_slice(&ip.to_be_bytes());
        h + body.len()
    }
    // the question www.example.com A, and its reply with two A records
    let mut q = [0u8; 33];
    q[2] = 1;
    q[5] = 1;
    q[12..].copy_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    let mut r = [0u8; 65];
    r[..33].copy_from_slice(&q);
    r[2] = 0x81;
    r[7] = 2;
    for (i, a) in [A1, A2].iter().enumerate() {
        let o = 33 + 16 * i;
        r[o..o + 12].copy_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        r[o + 12..o + 16].copy_from_slice(a);
    }
    let _ = crate::graphhost::forget();
    let ok0 = crate::graphhost::stats().map_or(0, |s| s.events_ok);
    let f = feed();
    let mut b = [0u8; 256];
    // 1. device 1 asks; the reply is remembered and sends nothing
    let n = pkt(&mut b, D1, AP, LAN, [192, 0, 2, 1], 40000, 53, None, &q);
    f.frame(&b[..n], true, 100);
    let n = pkt(&mut b, AP, D1, [192, 0, 2, 1], LAN, 53, 40000, None, &r);
    f.frame(&b[..n], false, 100);
    let asked = f.n == 1 && f.c.asked == 1 && f.c.remembered == 2;
    // 2. it connects to the first answer: the connection, then the answer. The rest of the connection adds nothing
    let n = pkt(&mut b, D1, AP, LAN, A1, 40001, 443, Some(0x02), &[]);
    f.frame(&b[..n], true, 101);
    let order = f.n == 3 && f.batch[gs::EV_SIZE] == gs::EV_TCP && f.batch[2 * gs::EV_SIZE] == gs::EV_ANSWERED;
    let n = pkt(&mut b, D1, AP, LAN, A1, 40001, 443, Some(0x10), b"data");
    f.frame(&b[..n], true, 101);
    let used = order && f.n == 3 && f.c.answered == 1;
    // 3. a UDP flow counts once, and again after 120 s of silence; multicast and a later fragment do not count
    let n = pkt(&mut b, D2, AP, LAN, A2, 5000, 443, None, b"x");
    f.frame(&b[..n], true, 200);
    f.frame(&b[..n], true, 319);
    f.frame(&b[..n], true, 438);
    let once = f.c.udp == 1;
    f.frame(&b[..n], true, 558);
    let again = f.c.udp == 2;
    b[21] = 1;
    b[34] ^= 1; // other bytes where the ports would be
    f.frame(&b[..n], true, 559);
    let n = pkt(&mut b, D2, [1, 0, 0x5E, 0, 0, 0xFB], LAN, [224, 0, 0, 251], 5353, 5353, None, b"x");
    f.frame(&b[..n], true, 559);
    // device 2 never asked: its connection to an address device 1 was answered with carries no name
    let udp = once && again && f.c.udp == 2 && f.c.fragments == 1 && f.c.answered == 1;
    // 4. an answer is good for 24 h
    let n = pkt(&mut b, D1, AP, LAN, A2, 40002, 443, Some(0x02), &[]);
    f.frame(&b[..n], true, 100 + ANS_TTL_S);
    let aged = f.c.tcp == 2 && f.c.answered == 1;
    // 5. delivered: the server has the graph, and used every answer. asked + tcp + answered + udp x 2 (one edge) + tcp
    f.flush(100 + ANS_TTL_S);
    let st = crate::graphhost::stats();
    let (mut own, mut named) = (0, 0);
    let total = crate::graphhost::walk(0, |w| match w.hop {
        Hop::Own => own += 1,
        Hop::Named { asked } => named += u32::from(asked),
    });
    let stored = f.c.delivered == 6 && f.c.dropped == 0 && st.is_some_and(|s| s.events_ok.wrapping_sub(ok0) == 6 && s.edges == 5 && s.answers_unused == 0) && total == Some(4) && own == 3 && named == 1;
    // 6. 256 devices at most; a slot is free again only once its device is older than the window and a sweep has run
    for i in 0..DEVS as u32 {
        let _ = f.slot(&[2, 1, 0, 0, (i >> 8) as u8, i as u8], 90_000);
    }
    let late = [2, 2, 0, 0, 0, 0];
    let full = f.c.no_slot == 2 && f.slot(&late, 90_001).is_none();
    f.beat(558 + SLOT_IDLE_S); // device 2, the longest silent, was last seen at 558: not past the window yet
    let kept = f.slot(&late, 558 + SLOT_IDLE_S).is_none();
    f.beat(90_001 + SLOT_IDLE_S + SWEEP_S);
    let freed = f.slot(&late, 90_002 + SLOT_IDLE_S + SWEEP_S).is_some() && crate::graphhost::stats().is_some_and(|s| s.edges == 0);
    let slots = full && kept && freed;
    // leave nothing behind (all zero is the initial state)
    unsafe { core::ptr::write_bytes(core::ptr::addr_of_mut!(FEED), 0, 1) };
    let _ = crate::graphhost::forget();
    let pass = asked && used && udp && aged && stored && slots;
    arch_aarch64::_print(format_args!(
        " [P-graphfeed] {} — ADR 0089 KN-6 frames to graph events (bench, ids only, observe-only): a query is asked, its reply only remembered={} | the connection first, then the answer it used={} | a UDP flow once and again after 120 s, no multicast, no later fragment, no other device's name={} | an answer ages out at 24 h={} | the server stored the graph and used every answer={} | 256 device slots, reused only past the window and a sweep={}\n",
        if pass { "PASS" } else { "FAIL" }, asked, used, udp, aged, stored, slots
    ));
    pass
}
