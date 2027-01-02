// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The kernel's half of the graph of a server (ADR 0089 Amendment A8), as safe code that is tested on the host: what the kernel
//! keeps beside the isolated server, in what order it tells it, and the answer of `GET /api/graph/outgoing` (A8.7).
//!
//! What is left for the kernel is `Host` (an id for an address, and one command to the server) and five calls:
//! - `declare` before the first frame that a setting or a part of heqk allows, `withdraw` when it ends;
//! - `took` for each frame **after** the card has taken it. It only fills a queue: it calls nobody and refuses nothing;
//! - `beat` from the loop, and `render` for the owner.
//!
//! Rules:
//! - **Times are seconds since the machine started,** also those of the sign-ins in the same server. The clock of a cloud machine jumps by
//!   decades when it is set for the first time, and a sweep after that would forget the first minute: the time in which a thief begins.
//!   `render` turns them into clock time.
//! - **The order is kept:** declarations and starts go through one queue.
//! - **After a reset of the server** the queue is dropped, and what is in force goes first. What was lost is not told as if it had not been:
//!   `complete` is false for a window.
//! - **Addresses stay here,** the server has ids. When there is no room, those go that the server no longer names.

use crate::graphsrv::{CMD_SWEEP, ST_OK};
use crate::graphtab::{CLASS_DECLARED, CLASS_OBSERVED};
use crate::outstart::Sent;
use crate::outtab::{self, Out, DECLS};
use crate::peerkey::Ip;
use crate::srvgraph::{decode_out, encode_out_event, CMD_OUT, CMD_OUT_EVENTS, OUT_ASK, OUT_EV, OUT_HDR, OUT_REC, WINDOW_S, W_DECLARE, W_STARTED, W_WITHDRAW};
use core::fmt::{self, Write};

pub trait Host {
    /// A number for an address, never 0, that says nothing about it (at home: SipHash under the boot key).
    fn id(&self, ip: &Ip) -> u64;
    /// One command. The status and the length of the answer. `None`: the server is off or was reset, so its table is empty.
    fn call(&mut self, cmd: u32, input: &[u8], out: &mut [u8]) -> Option<(u32, usize)>;
}

/// Events that wait for a beat.
pub const QUEUE: usize = 64;
const _: () = assert!(QUEUE > DECLS); // after a reset all that is in force waits there
/// Addresses: every one that the server can name (a declaration and a record have two each at most), and a queue more.
pub const ADDRS: usize = 2 * (DECLS + outtab::EXPECTED) + outtab::ODD + QUEUE;
const PAGE: usize = 20;
const SWEEP_S: u32 = 3600;
/// A setting that ends counts this much longer: a connection that was asked for before may still leave.
pub const GRACE_S: u32 = 30;

/// What is allowed: for what (`outtab::P_*`), and exactly where to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub purpose: u8,
    pub proto: u8,
    pub ip: Ip,
    pub port: u16,
}

#[derive(Clone, Copy)]
struct Allowed {
    place: Place,
    since: u32,
    /// The session that made the setting, and where it had signed in.
    who: Option<(u32, Ip)>,
    /// It was withdrawn, and ends then.
    ends: Option<u32>,
}

/// 15 KiB.
pub struct OutFeed {
    sent: Sent,
    allowed: [Option<Allowed>; DECLS],
    queue: [[u8; OUT_EV]; QUEUE],
    n: usize,
    addrs: [Option<(u64, Ip)>; ADDRS],
    /// Since when the server's table holds what it holds.
    began: u32,
    /// When something was last lost, and what the server had refused or pushed out by then.
    lost: Option<u32>,
    gone: u32,
    swept: u32,
}

const _: () = assert!(core::mem::size_of::<OutFeed>() <= 16 * 1024);

impl OutFeed {
    /// `now`: seconds since the machine started.
    pub const fn new(now: u32) -> Self {
        OutFeed { sent: Sent::new(), allowed: [None; DECLS], queue: [[0; OUT_EV]; QUEUE], n: 0, addrs: [None; ADDRS], began: now, lost: None, gone: 0, swept: now }
    }

    fn lose(&mut self, now: u32) {
        self.lost = Some(now);
    }

    fn push(&mut self, ev: [u8; OUT_EV], now: u32) {
        match self.queue.get_mut(self.n) {
            Some(q) => {
                *q = ev;
                self.n += 1;
            }
            None => self.lose(now),
        }
    }

    /// The id of an address, which is kept so that an answer can show it.
    fn known(&mut self, h: &impl Host, ip: &Ip) -> u64 {
        let id = h.id(ip);
        if !self.addrs.iter().flatten().any(|a| a.0 == id) {
            if let Some(a) = self.addrs.iter_mut().find(|a| a.is_none()) {
                *a = Some((id, *ip));
            }
        }
        id
    }

    fn told(&mut self, h: &impl Host, a: &Allowed) -> [u8; OUT_EV] {
        let who = a.who.map_or((0, 0), |(s, ip)| (s as u64, self.known(h, &ip)));
        encode_out_event(W_DECLARE, a.place.purpose, a.place.proto, self.known(h, &a.place.ip), a.place.port, a.since, who)
    }

    /// The place in `allowed[i]` is free, and the server hears that it ended at `at`.
    fn end(&mut self, h: &impl Host, i: usize, at: u32, now: u32) {
        if let Some(Allowed { place: p, .. }) = self.allowed[i].take() {
            self.push(encode_out_event(W_WITHDRAW, p.purpose, p.proto, h.id(&p.ip), p.port, at, (0, 0)), now);
        }
    }

    /// End what is due. Before anything else goes into the queue, so a start after the end comes after it there.
    fn due(&mut self, h: &impl Host, now: u32) {
        for i in 0..DECLS {
            if let Some(at) = self.ends(i).filter(|&at| at <= now) {
                self.end(h, i, at, now);
            }
        }
    }

    /// Something is allowed from now on. The same one again changes nothing. `who`: the session of the owner who set it, and its address.
    /// One place has one setting: the same place from another session takes over at once, and no moment lies between the two.
    pub fn declare(&mut self, h: &impl Host, place: Place, who: Option<(u32, Ip)>, now: u32) {
        self.due(h, now);
        let who = who.filter(|w| w.0 != 0);
        if let Some(i) = self.allowed.iter().position(|x| x.is_some_and(|x| x.place == place)) {
            if let Some(a) = self.allowed[i].as_mut().filter(|a| a.who == who) {
                a.ends = None;
                return;
            }
            self.end(h, i, now, now);
        }
        // no free place: the setting that is about to end goes first
        if self.allowed.iter().all(|x| x.is_some()) {
            if let Some(i) = (0..DECLS).filter(|&i| self.ends(i).is_some()).min_by_key(|&i| self.ends(i)) {
                self.end(h, i, now, now);
            }
        }
        let a = Allowed { place, since: now, who, ends: None };
        match self.allowed.iter_mut().find(|x| x.is_none()) {
            Some(x) => *x = Some(a),
            None => return self.lose(now),
        }
        let ev = self.told(h, &a);
        self.push(ev, now);
    }

    fn ends(&self, i: usize) -> Option<u32> {
        self.allowed[i].and_then(|a| a.ends)
    }

    /// It is not allowed any more, whoever had set it. It ends `GRACE_S` from now; `declare` takes that back.
    pub fn withdraw(&mut self, place: Place, now: u32) {
        for a in self.allowed.iter_mut().flatten().filter(|a| a.place == place) {
            a.ends = a.ends.or(Some(now.saturating_add(GRACE_S)));
        }
    }

    /// The card has taken `frame`.
    pub fn took(&mut self, h: &impl Host, frame: &[u8], now: u32) {
        if let Some(s) = self.sent.sent(frame) {
            self.due(h, now);
            let id = s.dst.map_or(0, |ip| self.known(h, &ip));
            self.push(encode_out_event(W_STARTED, 0, s.proto, id, s.port, now, (0, 0)), now);
        }
    }

    /// The server lost its table: what waited for it is dropped, and what is in force goes to it first. The kernel calls it when it reset the
    /// server for a command of its own (a sign-in, for example).
    pub fn was_reset(&mut self, h: &impl Host, now: u32) {
        (self.n, self.began, self.gone) = (0, now, 0);
        self.lose(now);
        let all = self.allowed;
        for a in all.iter().flatten() {
            let ev = self.told(h, a);
            self.push(ev, now);
        }
    }

    /// Tell the server what waits. `false`: it did not answer.
    pub fn beat(&mut self, h: &mut impl Host, now: u32) -> bool {
        self.due(h, now);
        if self.n > 0 {
            match h.call(CMD_OUT_EVENTS, self.queue[..self.n].as_flattened(), &mut []) {
                Some((ST_OK, _)) => {}
                Some(_) => self.lose(now), // one of them was refused; the others are in
                None => {
                    self.was_reset(h, now);
                    return false;
                }
            }
            self.n = 0;
        }
        if now.saturating_sub(self.swept) >= SWEEP_S {
            self.swept = now;
            if h.call(CMD_SWEEP, &now.to_le_bytes(), &mut []).is_none() {
                self.was_reset(h, now);
                return false;
            }
        }
        // room for the addresses of one more queue
        self.addrs.iter().filter(|a| a.is_none()).count() >= QUEUE || self.forget(h, now)
    }

    /// What `read` found.
    fn noted(&mut self, h: &impl Host, got: Result<u32, Broken>, now: u32) -> bool {
        match got {
            Ok(gone) => {
                if gone != self.gone {
                    self.gone = gone;
                    self.lose(now);
                }
                return true;
            }
            Err(Broken::Reset) => self.was_reset(h, now),
            Err(Broken::Format) => {}
        }
        false
    }

    /// Keep the addresses that the server still names. Nothing waits in the queue here.
    fn forget(&mut self, h: &mut impl Host, now: u32) -> bool {
        let mut named = [false; ADDRS];
        for which in [0, 1] {
            let got = read(h, which, |o| {
                for (a, n) in self.addrs.iter().zip(named.iter_mut()) {
                    *n |= a.is_some_and(|a| a.0 == o.addr || a.0 == o.source);
                }
            });
            if !self.noted(h, got, now) {
                return false;
            }
        }
        for (a, _) in self.addrs.iter_mut().zip(named).filter(|(_, n)| !n) {
            *a = None;
        }
        true
    }

    /// The answer of `GET /api/graph/outgoing` (A8.7). `clock`: the time of day in seconds, if the machine knows it. `Ok(false)`: the server
    /// did not answer, and what was written is no answer.
    pub fn render(&mut self, h: &mut impl Host, now: u32, clock: Option<u64>, w: &mut impl Write) -> Result<bool, fmt::Error> {
        if !self.beat(h, now) {
            return Ok(false);
        }
        let at = |t: u32| clock.map_or(t as u64, |c| c.saturating_sub(now.saturating_sub(t) as u64));
        let clocked = clock.is_some();
        let name = |id: u64| Name(self.addrs.iter().flatten().find(|a| a.0 == id).map(|a| a.1));
        let mut done: fmt::Result = w.write_str("{\"records\":[");
        let mut sep = "";
        let got = read(h, 0, |o| {
            if done.is_ok() {
                done = (|| {
                    write!(w, "{sep}{{\"address\":{},\"protocol\":\"", name(o.addr))?;
                    match o.proto {
                        outtab::TCP => w.write_str("tcp")?,
                        outtab::UDP => w.write_str("udp")?,
                        1 | 58 => w.write_str("icmp")?,
                        outtab::UNREAD => w.write_str("unread")?,
                        p => write!(w, "ip-{p}")?,
                    }
                    w.write_str("\",\"port\":")?;
                    if o.port == 0 { w.write_str("null")? } else { write!(w, "{}", o.port)? }
                    match purpose_name(o.purpose) {
                        Some(p) => write!(w, ",\"purpose\":\"{p}\",\"expected\":true")?,
                        None => w.write_str(",\"purpose\":null,\"expected\":false")?,
                    }
                    write!(w, ",\"count\":{},\"first\":{},\"last\":{},\"clock\":{clocked},\"session\":", o.count, at(o.first), at(o.last))?;
                    if o.session == 0 { w.write_str("null")? } else { write!(w, "\"{:08x}\"", o.session)? }
                    write!(w, ",\"source\":{}}}", name(o.source))
                })();
                sep = ",";
            }
        });
        done?;
        if !self.noted(h, got, now) {
            return Ok(false);
        }
        let complete = self.lost.is_none_or(|t| now.saturating_sub(t) >= WINDOW_S);
        write!(w, "],\"since\":{},\"clock\":{clocked},\"complete\":{complete}}}", at(self.began))?;
        Ok(true)
    }
}

enum Broken {
    /// The server did not answer: its table is empty.
    Reset,
    /// The answer breaks the format, or the server refused the question.
    Format,
}

/// Every record of one kind, in the server's order. Returns how much the server has refused or pushed out so far.
fn read(h: &mut impl Host, which: u8, mut f: impl FnMut(&Out)) -> Result<u32, Broken> {
    let mut skip = 0u32;
    loop {
        let (mut ask, mut out) = ([0u8; OUT_ASK], [0u8; OUT_HDR + PAGE * OUT_REC]);
        ask[0] = which;
        ask[4..].copy_from_slice(&skip.to_le_bytes());
        let (st, len) = h.call(CMD_OUT, &ask, &mut out).ok_or(Broken::Reset)?;
        let body = out.get(OUT_HDR..len).filter(|b| st == ST_OK && b.len().is_multiple_of(OUT_REC)).ok_or(Broken::Format)?;
        let w = |i: usize| u32::from_le_bytes([out[4 * i], out[4 * i + 1], out[4 * i + 2], out[4 * i + 3]]);
        let (total, next) = (w(0), w(1));
        if next != skip.saturating_add((body.len() / OUT_REC) as u32) || next > total || (next == skip && next != total) {
            return Err(Broken::Format);
        }
        for r in body.as_chunks::<OUT_REC>().0 {
            match decode_out(r) {
                Some((o, c)) if c == if which == 1 { CLASS_DECLARED } else { CLASS_OBSERVED } => f(&o),
                _ => return Err(Broken::Format),
            }
        }
        if next == total {
            // refused records and declarations, and records pushed out
            return Ok(w(2).saturating_add(w(3)).saturating_add(w(5)).saturating_add(w(6)));
        }
        skip = next;
    }
}

fn purpose_name(p: u8) -> Option<&'static str> {
    Some(match p {
        outtab::P_TIME => "time",
        outtab::P_ADDRESS => "address",
        outtab::P_ALERT => "alert",
        outtab::P_LOG => "log",
        outtab::P_UPDATE => "update",
        outtab::P_PROGRAM => "program",
        _ => return None,
    })
}

/// An address as JSON: in quotes, or `null`.
struct Name(Option<Ip>);
impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            None => f.write_str("null"),
            Some(Ip::V4(a)) => write!(f, "\"{}\"", core::net::Ipv4Addr::from(a)),
            Some(Ip::V6(a)) => {
                let a = core::net::Ipv6Addr::from(a);
                // an IPv4 address inside is written in groups like any other: no dots
                if a.to_ipv4().is_none() {
                    return write!(f, "\"{a}\"");
                }
                let s = a.segments();
                write!(f, "\"{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}\"", s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7])
            }
        }
    }
}
