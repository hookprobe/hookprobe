// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 Amendment A8 (feature `srvgraph`, a test build only): what this server on the internet began by itself, and what allowed it.
//! `GET /api/graph/outgoing` (A8.7) shows it.
//!
//! - **One way out.** `mcserve::run` gives every frame to the card in `McNode::flush`, and `left` is asked there, after the card has
//!   taken it. Nobody waits for the graph: a start goes into a queue, and `beat` takes the queue to `el0-graph`.
//! - **What is allowed is told first** (`allow`, before the flush of the same pass): the address (DHCP), the time, the owner's alert hook.
//!   It is in the same queue, so the order holds.
//! - **After the server was reset** it hears what is in force and who is signed in before the next start.
//! - **Numbers only** go to the server. The address behind a number stays here, in `places`.
//! - It observes. Nothing here blocks or raises an alert, and nothing waits for an answer (ADR 0023).
//!
//! UDP always counts as a start, because a cloud machine as built today answers nobody over UDP (A8.4). A service that does may not come
//! into the same build before that rule changes: see the `compile_error` below.

use crate::graphbox as host;
use crate::mcstate::{JsonBuf, McState};
use core::fmt::Write as _;
use neuro_core::graphsrv as gs;
use neuro_core::outstart::Sent;
use neuro_core::outtab as ot;
use neuro_core::peerkey::Ip;
use neuro_core::srvgraph as sg;

#[cfg(any(feature = "graphsrv", feature = "cm5"))]
compile_error!("srvgraph is the graph of a server on the internet: not with the home's (graphsrv), and not on a CM5");
#[cfg(any(feature = "storsvc", feature = "htplive", feature = "sensorsvc", feature = "qemu-itest"))]
compile_error!("srvgraph: a service that answers over UDP, or sends past McNode::flush, would show whom it answers as a start of this machine (ADR 0089 A8.4)");

/// Something that this machine may begin.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Allowed {
    pub purpose: u8,
    pub proto: u8,
    pub ip: [u8; 4],
    pub port: u16,
}
pub const fn address(ip: [u8; 4]) -> Allowed {
    Allowed { purpose: ot::P_ADDRESS, proto: ot::UDP, ip, port: 67 }
}
pub const fn time(ip: [u8; 4]) -> Allowed {
    Allowed { purpose: ot::P_TIME, proto: ot::UDP, ip, port: 123 }
}
pub const fn alert(ip: [u8; 4], port: u16) -> Allowed {
    Allowed { purpose: ot::P_ALERT, proto: ot::TCP, ip, port }
}
#[cfg(feature = "accounts")]
pub const fn program(ip: [u8; 4], port: u16) -> Allowed {
    Allowed { purpose: ot::P_PROGRAM, proto: ot::TCP, ip, port }
}

/// A declaration as the server was told. `ends` 0: in force.
#[derive(Clone, Copy)]
struct Told {
    a: Allowed,
    by: (u64, u64),
    since: u32,
    ends: u32,
}

/// What was asked for before a setting ended can still leave after it (a connection that waits for the router's answer): it ends this much
/// later, and only then is a start there an odd one.
const LATE_S: u32 = 30;
const SWEEP_S: u32 = 3600;
const TOLD: usize = 24;
/// One pass puts at most 32 frames on the card (`mcserve::TXQ`) and seldom more than five declarations before them.
const QUEUE: usize = 64;
const _: () = assert!(QUEUE * sg::OUT_EV <= gs::IN_MAX && TOLD < ot::DECLS);
/// Everything the graph can name at once, and what one pass can add. Only what the graph has forgotten is forgotten here (`tidy`): it
/// keeps the older of two starts of one second, so a ring would throw away addresses that it still has.
const PLACES: usize = ot::ODD + 2 * (ot::EXPECTED + ot::DECLS) + 1 + QUEUE;

struct Feed {
    told: [Option<Told>; TOLD],
    sent: Sent,
    queue: [[u8; sg::OUT_EV]; QUEUE],
    n: usize,
    /// Starts or declarations the server never heard of, or refused.
    untold: u32,
    /// The server's resets this feed knows of.
    resets: u64,
    /// When the watching began: this start, or the server's last reset.
    since: u32,
    swept: u32,
    /// The alert hook's place, and who set it: the session, and where that one was used from.
    hook: Option<([u8; 4], u16, (u64, u64))>,
    places: [Option<(u64, Ip)>; PLACES],
}
const NEW: Feed = Feed { told: [None; TOLD], sent: Sent::new(), queue: [[0; sg::OUT_EV]; QUEUE], n: 0, untold: 0, resets: 0, since: 0, swept: 0, hook: None, places: [None; PLACES] };
static mut FEED: Feed = NEW;
fn feed() -> &'static mut Feed {
    // SAFETY: the serve loop and the requests it answers run on one core, one after the other; no reference is kept across a call.
    unsafe { &mut *core::ptr::addr_of_mut!(FEED) }
}

pub fn now_s() -> u32 {
    (crate::clock::ticks() / crate::clock::freq().max(1)) as u32
}

/// The number of an address, never 0 (that is "no address"). Under the key of this start: with one that everybody knows, somebody could look
/// for an address with the number of an allowed one, and a connection to it would count as expected.
pub fn addr_id(ip: &Ip) -> u64 {
    let mut b = [b'a'; 17];
    b[1..].copy_from_slice(&ip.as16());
    crate::srckey::fnv(&b).max(1)
}

/// A server has no devices of a home: what `graphaccess` asks for them.
pub fn slot_named(_: &[u8; 6]) -> Option<u8> {
    None
}
pub fn mac_of(_: u8) -> Option<[u8; 6]> {
    None
}

/// Wall-clock seconds when the clock is known, else seconds since the start.
pub fn label_time(epoch_ms: u64, uptime_s: u64) -> (u32, bool) {
    match u32::try_from(epoch_ms / 1000) {
        Ok(s) if s as u64 >= crate::mcstate::NTP_FLOOR_UNIX => (s, true),
        _ => (uptime_s as u32, false),
    }
}

impl Feed {
    fn place(&mut self, ip: Ip) -> u64 {
        let id = addr_id(&ip);
        if !self.places.iter().flatten().any(|p| p.0 == id) {
            // no room: the record is there, and its address is null
            if let Some(p) = self.places.iter_mut().find(|p| p.is_none()) {
                *p = Some((id, ip));
            }
        }
        id
    }

    fn push(&mut self, what: u8, a: Allowed, id: u64, ts: u32, by: (u64, u64)) {
        let e = sg::encode_out_event(what, a.purpose, a.proto, id, a.port, ts, by);
        match self.queue.get_mut(self.n) {
            Some(q) => {
                *q = e;
                self.n += 1;
            }
            None => self.untold = self.untold.saturating_add(1),
        }
    }

    fn allow(&mut self, now: u32, want: impl Iterator<Item = Allowed> + Clone) {
        for a in want.clone() {
            let by = self.hook.filter(|h| a.purpose == ot::P_ALERT && (h.0, h.1) == (a.ip, a.port)).map_or((0, 0), |h| h.2);
            let at = self.told.iter().position(|t| t.is_some_and(|t| t.a == a));
            if let Some(t) = at.and_then(|i| self.told[i].as_mut()) {
                t.ends = 0;
                if t.by == by {
                    continue;
                }
            }
            let id = self.place(Ip::V4(a.ip));
            if at.is_some() {
                // somebody else set the same place again
                self.push(sg::W_WITHDRAW, a, id, now, (0, 0));
            }
            match at.or_else(|| self.told.iter().position(|t| t.is_none())) {
                Some(i) => {
                    self.told[i] = Some(Told { a, by, since: now, ends: 0 });
                    self.push(sg::W_DECLARE, a, id, now, by);
                }
                None => self.untold = self.untold.saturating_add(1),
            }
        }
        for i in 0..TOLD {
            let Some(t) = self.told[i].as_mut().filter(|t| !want.clone().any(|a| a == t.a)) else { continue };
            if t.ends == 0 {
                t.ends = now.saturating_add(LATE_S);
            } else if now >= t.ends {
                let a = t.a;
                self.told[i] = None;
                self.push(sg::W_WITHDRAW, a, addr_id(&Ip::V4(a.ip)), now, (0, 0));
            }
        }
    }

    fn left(&mut self, frame: &[u8], now: u32) {
        let Some(s) = self.sent.sent(frame) else { return };
        let id = s.dst.map_or(0, |ip| self.place(ip));
        self.push(sg::W_STARTED, Allowed { purpose: 0, proto: s.proto, ip: [0; 4], port: s.port }, id, now, (0, 0));
    }

    fn beat(&mut self, now: u32) {
        let resets = host::resets();
        if self.resets != resets {
            self.resets = resets;
            self.since = now;
            let mut b = [[0u8; sg::OUT_EV]; TOLD];
            let mut n = 0;
            for t in self.told.iter().flatten() {
                b[n] = sg::encode_out_event(sg::W_DECLARE, t.a.purpose, t.a.proto, addr_id(&Ip::V4(t.a.ip)), t.a.port, t.since, t.by);
                n += 1;
            }
            if n > 0 && host::out_events(b[..n].as_flattened()) != Some(true) {
                self.untold = self.untold.saturating_add(1);
            }
            crate::graphaccess::again();
        }
        if self.n > 0 {
            if host::out_events(self.queue[..self.n].as_flattened()) != Some(true) {
                self.untold = self.untold.saturating_add(1);
            }
            self.n = 0;
        }
        let old = now.saturating_sub(self.swept) >= SWEEP_S;
        if old {
            self.swept = now;
            let _ = host::sweep(now);
        }
        if old || self.places[PLACES - QUEUE].is_some() {
            self.tidy();
        }
    }

    /// Forget the addresses of what the graph has forgotten.
    fn tidy(&mut self) {
        let mut held = [false; PLACES];
        let places = &self.places;
        let mut keep = |id: u64| {
            if let Some(i) = places.iter().position(|p| p.is_some_and(|p| p.0 == id)) {
                held[i] = true;
            }
        };
        let (a, b) = (host::out(0, |o, _| { keep(o.addr); keep(o.source) }), host::out(1, |o, _| { keep(o.addr); keep(o.source) }));
        if a.is_none() || b.is_none() {
            return; // what it holds is not known: nothing is thrown away
        }
        if let Some(h) = self.hook {
            keep(h.2.1);
        }
        for t in self.told.iter().flatten() {
            keep(addr_id(&Ip::V4(t.a.ip)));
        }
        // closed up, so the last ones are the free ones
        let mut n = 0;
        for i in 0..PLACES {
            if held[i] {
                self.places[n] = self.places[i];
                n += 1;
            }
        }
        self.places[n..].fill(None);
    }

    fn address(&self, w: &mut JsonBuf, id: u64) {
        match self.places.iter().flatten().find(|p| id != 0 && p.0 == id) {
            Some((_, Ip::V4(a))) => {
                let _ = write!(w, "\"{}.{}.{}.{}\"", a[0], a[1], a[2], a[3]);
            }
            Some((_, Ip::V6(a))) => {
                let _ = write!(w, "\"{}\"", core::net::Ipv6Addr::from(*a));
            }
            None => w.raw("null"),
        }
    }

    /// `wall`, `clock`: the time that `now` is.
    fn render(&self, wall: u32, clock: bool, now: u32, w: &mut JsonBuf) {
        let t = |ts: u32| wall.saturating_sub(now.saturating_sub(ts));
        // what follows the list always fits
        const TAIL: usize = 64;
        let (mut first, mut cut) = (true, false);
        let _ = write!(w, "{{\"since\":{},\"clock\":{},\"records\":[", t(self.since), clock);
        let head = host::out(0, |o, _| {
            if cut {
                return;
            }
            let m = w.mark();
            w.raw(if first { "{\"address\":" } else { ",{\"address\":" });
            self.address(w, o.addr);
            w.raw(",\"protocol\":");
            let _ = match o.proto {
                ot::TCP => write!(w, "\"tcp\""),
                ot::UDP => write!(w, "\"udp\""),
                1 | 58 => write!(w, "\"icmp\""),
                ot::UNREAD => write!(w, "\"unread\""),
                p => write!(w, "\"ip-{}\"", p),
            };
            let _ = if o.port == 0 { write!(w, ",\"port\":null") } else { write!(w, ",\"port\":{}", o.port) };
            let _ = match purpose_name(o.purpose) {
                Some(p) => write!(w, ",\"purpose\":\"{}\",\"expected\":true", p),
                None => write!(w, ",\"purpose\":null,\"expected\":false"),
            };
            let _ = write!(w, ",\"count\":{},\"first\":{},\"last\":{},\"clock\":{},\"session\":", o.count, t(o.first), t(o.last), clock);
            let _ = if o.session == 0 { write!(w, "null") } else { write!(w, "\"{:08x}\"", o.session) };
            w.raw(",\"source\":");
            self.address(w, o.source);
            w.raw("}");
            if w.overflow || w.len + TAIL > w.capacity() {
                w.rewind(m);
                cut = true;
            } else {
                first = false;
            }
        });
        // a reset in this very answer counts as well: `self.resets` is from before it
        let whole = head.is_some_and(|h| h.bad | h.refused | h.odd_out | h.expected_out == 0) && self.untold == 0 && host::resets() == 0 && !cut;
        let _ = write!(w, "],\"complete\":{}}}", whole);
    }
}

fn purpose_name(p: u8) -> Option<&'static str> {
    Some(match p {
        0 => return None,
        ot::P_TIME => "time",
        ot::P_ADDRESS => "address",
        ot::P_ALERT => "alert",
        ot::P_LOG => "log",
        ot::P_UPDATE => "update",
        _ => "program",
    })
}

/// Everything this machine may begin from now on. Every pass of the loop, before its frames leave; what is not in `want` any more ends.
pub fn allow(want: impl Iterator<Item = Allowed> + Clone) {
    feed().allow(now_s(), want);
}

/// The card has taken this frame.
pub fn left(frame: &[u8]) {
    feed().left(frame, now_s());
}

/// Once a pass, after the frames.
pub fn beat() {
    feed().beat(now_s());
}

/// A session changed the alert hook: who, and from where it was used (0: not known).
pub fn hook_set(session: u64, peer: u32) {
    let f = feed();
    let Some((ip, port)) = crate::alerthook::get().map(|h| (h.ip, h.port)) else {
        f.hook = None;
        return;
    };
    let source = if peer == 0 || session == 0 { 0 } else { f.place(Ip::V4(peer.to_be_bytes())) };
    f.hook = Some((ip, port, (session, source)));
}

/// `GET /api/graph/outgoing` (owner session).
pub fn render(st: &McState, now_ms: u64, w: &mut JsonBuf) {
    beat();
    let now = now_s();
    let (wall, clock) = label_time(st.epoch_at_ms(now_ms), now as u64);
    feed().render(wall, clock, now, w);
}

/// A test machine only (`vmgate`): one connection that nothing allows, asked for by `GET /api/graph/outgoing?begin-one`. The loop sends the
/// same SYN twice, as a stack does that hears no answer. It goes to the router's own port 9, so nothing leaves the emulator.
#[cfg(feature = "vmgate")]
pub static BEGIN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// A TCP segment without data, with right checksums: for the tests.
pub fn segment(from: [u8; 4], mac: [u8; 6], to: [u8; 4], ports: (u16, u16), seq: u32, flags: u8) -> [u8; 54] {
    let mut f = [0u8; 54];
    f[..6].fill(0xFF);
    f[6..12].copy_from_slice(&mac);
    f[12..14].copy_from_slice(&[8, 0]);
    f[14..24].copy_from_slice(&[0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, ot::TCP]);
    f[26..30].copy_from_slice(&from);
    f[30..34].copy_from_slice(&to);
    f[34..36].copy_from_slice(&ports.0.to_be_bytes());
    f[36..38].copy_from_slice(&ports.1.to_be_bytes());
    f[38..42].copy_from_slice(&seq.to_be_bytes());
    f[46..50].copy_from_slice(&[0x50, flags, 0x10, 0]);
    let sum = |b: &[u8], more: u32| {
        let mut s = more;
        for p in b.chunks(2) {
            s = s.wrapping_add((p[0] as u32) << 8 | p.get(1).copied().unwrap_or(0) as u32);
        }
        while s >> 16 != 0 {
            s = (s & 0xFFFF) + (s >> 16);
        }
        (!(s as u16)).to_be_bytes()
    };
    let c = sum(&f[14..34], 0);
    f[24..26].copy_from_slice(&c);
    let c = sum(&f[26..54], ot::TCP as u32 + 20);
    f[50..52].copy_from_slice(&c);
    f
}

/// `[P-srvgraph]`: frames as they leave, through the hosted server, and the answer the owner gets.
pub fn selftest() -> bool {
    static mut OUT: [u8; 48 * 1024] = [0; 48 * 1024];
    // SAFETY: the boot self-tests run one after the other on one core, and nothing else uses these.
    let (buf, f) = unsafe { (&mut *core::ptr::addr_of_mut!(OUT), &mut *core::ptr::addr_of_mut!(FEED)) };
    let mut ask = |f: &Feed, now: u32, look: &mut dyn FnMut(&str) -> bool| {
        let mut w = JsonBuf::new(&mut buf[..]);
        f.render(now, false, now, &mut w);
        !w.overflow && look(core::str::from_utf8(w.bytes()).unwrap_or(""))
    };
    let count = |t: &str, what: &str| t.matches(what).count();
    const ME: [u8; 4] = [198, 51, 100, 9];
    const HOOK: [u8; 4] = [203, 0, 113, 5];
    const ODD: [u8; 4] = [203, 0, 113, 66];
    let tcp = |to: [u8; 4], port: u16, seq: u32, flags: u8| segment(ME, [2; 6], to, (33_000, port), seq, flags);
    let udp = |to: [u8; 4], port: u16| {
        let mut u = tcp(to, port, 0, 0);
        u[23] = ot::UDP;
        u
    };
    let all = [address([255; 4]), time([192, 0, 2, 1]), alert(HOOK, 8443)];

    // 1. what is allowed, and told first, is expected; the hook has the session that set it
    f.hook = Some((HOOK, 8443, (0xA1B2, 0)));
    let src = f.place(Ip::V4([192, 0, 2, 77]));
    f.hook = Some((HOOK, 8443, (0xA1B2, src)));
    f.allow(10, all.into_iter());
    f.left(&udp([255; 4], 67), 10);
    f.left(&udp([192, 0, 2, 1], 123), 11);
    f.left(&tcp(HOOK, 8443, 7, 2), 12);
    f.left(&tcp(HOOK, 8443, 7, 2), 13); // nobody answered: the same one again
    f.beat(13);
    let allowed = ask(f, 13, &mut |t| {
        count(t, "\"expected\":true") == 3 && count(t, "\"expected\":false") == 0 && t.ends_with("\"complete\":true}") && t.contains("\"purpose\":\"time\"") && t.contains("\"address\":\"255.255.255.255\"")
            && t.contains("{\"address\":\"203.0.113.5\",\"protocol\":\"tcp\",\"port\":8443,\"purpose\":\"alert\",\"expected\":true,\"count\":1,\"first\":12,\"last\":12,\"clock\":false,\"session\":\"0000a1b2\",\"source\":\"192.0.2.77\"}")
    });
    // 2. an answer to a visitor, and the end of one, are no start
    for n in 0..200u32 {
        f.left(&tcp([198, 18, (n >> 8) as u8, n as u8], 50_000, n, if n % 2 == 0 { 0x12 } else { 0x04 }), 14);
    }
    let visitors = f.n == 0;
    // 3. a place that nothing named: at its first SYN, and one record
    f.left(&tcp(ODD, 4444, 9, 2), 20);
    f.left(&tcp(ODD, 4444, 9, 2), 21);
    f.beat(21);
    let odd = ask(f, 21, &mut |t| {
        t.contains("\"records\":[{\"address\":\"203.0.113.66\",\"protocol\":\"tcp\",\"port\":4444,\"purpose\":null,\"expected\":false,\"count\":1,\"first\":20,\"last\":20,\"clock\":false,\"session\":null,\"source\":null}")
            && count(t, "\"expected\":false") == 1 && t.ends_with("\"complete\":true}")
    });
    // 4. the hook is taken away: what was asked for before may still leave, later it is odd. Set again by another session: that one
    f.allow(30, all[..2].iter().copied());
    f.allow(31, all[..2].iter().copied());
    f.left(&tcp(HOOK, 8443, 8, 2), 31);
    f.allow(30 + LATE_S, all[..2].iter().copied());
    f.left(&tcp(HOOK, 8443, 9, 2), 61);
    f.hook = Some((HOOK, 8443, (0xC3, 0)));
    f.allow(70, all.into_iter());
    f.left(&tcp(HOOK, 8443, 10, 2), 70);
    f.beat(70);
    let ended = ask(f, 70, &mut |t| {
        count(t, "\"expected\":false") == 2 && t.contains("\"port\":8443,\"purpose\":null,\"expected\":false,\"count\":1,\"first\":61,") && t.contains("\"count\":2,\"first\":12,\"last\":31,\"clock\":false,\"session\":\"0000a1b2\"")
            && t.contains("\"count\":1,\"first\":70,\"last\":70,\"clock\":false,\"session\":\"000000c3\",\"source\":null") && t.ends_with("\"complete\":true}")
    });
    // 5. a flood of other places: the first odd one is still there with its address, and the answer says that something is missing
    for n in 0..400u32 {
        f.left(&tcp([198, 18, 1 + (n >> 8) as u8, n as u8], 80, n, 2), 80);
        if f.n == QUEUE {
            f.beat(80);
        }
    }
    f.beat(80);
    let flood = ask(f, 80, &mut |t| {
        t.contains("\"records\":[{\"address\":\"203.0.113.66\",") && count(t, "\"expected\":false") == ot::ODD && count(t, "\"address\":null") == 0 && t.ends_with("\"complete\":false}")
    });
    // 6. the server fails and begins empty: it hears what is in force before the next start, and the answer is not complete any more
    let failed = host::fail_once();
    f.left(&tcp(HOOK, 8443, 11, 2), 90);
    f.beat(90);
    let again = failed && ask(f, 90, &mut |t| {
        t.starts_with("{\"since\":90,") && count(t, "\"address\":") == 1 && t.contains("\"purpose\":\"alert\",\"expected\":true,\"count\":1,\"first\":90,") && t.ends_with("\"complete\":false}")
    });
    // 7. after the window everything is gone, here too; the hook's declaration stays
    f.beat(90 + sg::WINDOW_S);
    let swept = ask(f, 90 + sg::WINDOW_S, &mut |t| t.contains("\"records\":[]")) && f.places.iter().flatten().count() == all.len();
    // a frame that nobody can read is never passed over
    f.left(&[0; 20], 91 + sg::WINDOW_S);
    f.beat(91 + sg::WINDOW_S);
    let unread = ask(f, 91 + sg::WINDOW_S, &mut |t| t.contains("{\"address\":null,\"protocol\":\"unread\",\"port\":null,\"purpose\":null,\"expected\":false,"));
    // leave nothing behind
    *f = NEW;
    let _ = host::forget();
    *host::counts() = host::Counts::default();
    let pass = allowed && visitors && odd && ended && flood && again && swept && unread;
    arch_aarch64::_print(format_args!(
        " [P-srvgraph] {} — ADR 0089 A8 what a server began by itself, read from its frames: the address, the time and the owner's alert hook are expected, the hook with its session, a repeated SYN is one start={} | 200 answers to visitors are none={} | a place that nothing named is there at its first SYN={} | a hook that was taken away is odd 30 s later, and one set again has its new session={} | 400 other places do not push out the first odd one or its address, and the answer says it is not complete={} | a reset server hears what is in force before the next start={} | seven days later nothing is left={} | a frame nobody can read is shown={}\n",
        if pass { "PASS" } else { "FAIL" }, allowed, visitors, odd, ended, flood, again, swept, unread
    ));
    pass
}
