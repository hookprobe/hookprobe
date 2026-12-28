// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 A5 step 3 (bench feature `graphsrv`): people in the evidence graph. What the access record
//! (`crate::access`) notes about a request goes to `el0-graph` as a relation: this session signed in, was used from
//! this device, did this. `GET /api/graph/access` asks the questions of A5.3, e.g. which sessions came from a device.
//!
//! - **The access record comes first.** `access::serve` has written its row before `saw` runs; the graph gets a copy of
//!   the relation, by number, and forgets it after its window.
//! - **It observes.** Nothing here allows, refuses or delays a request. With the server off, sign-in works as before.
//! - **Only this module sends `CMD_ACCESS_EVENTS`.** Numbers only: the session's digest, a device slot, an address id.
//! - **After the server was reset** the sessions that still live are sent again with their own times (`Feed::live`).

use crate::graphhost as host;
use crate::http::Req;
use crate::mcstate::{JsonBuf, McState};
use core::fmt::Write as _;
use hal::access::{Act, What};
use neuro_core::accesstab as at;
use neuro_core::graphsrv as gs;

/// A signed-in session, as the graph was told. `id` 0 = free.
#[derive(Clone, Copy)]
struct Live {
    id: u64,
    since: u32,
    last: u32,
    /// Its latest source; kind `O_NONE`: not known, so nothing was sent.
    src: (u8, u64),
}

#[derive(Clone, Copy)]
struct Counts {
    sent: u32,
    /// The server refused one of the events, or did not answer.
    refused: u32,
    lost: u32,
    /// Sign-ins from a leased device the graph's feed has no slot for.
    no_slot: u32,
    /// Changes that are not on the graph's list of actions (`at::D_*`).
    unlisted: u32,
    resent: u32,
}

const OUTSIDE: usize = 32;
struct Feed {
    live: [Live; hal::access::SESSIONS],
    /// The server's resets this feed knows of.
    resets: u64,
    /// Address ids sent, with their address, so an answer can show it: the graph holds the id only.
    outside: [(u64, u32); OUTSIDE],
    next: usize,
    c: Counts,
}
static mut FEED: Feed = Feed {
    live: [Live { id: 0, since: 0, last: 0, src: (0, 0) }; hal::access::SESSIONS],
    resets: 0,
    outside: [(0, 0); OUTSIDE],
    next: 0,
    c: Counts { sent: 0, refused: 0, lost: 0, no_slot: 0, unlisted: 0, resent: 0 },
};
fn feed() -> &'static mut Feed {
    // SAFETY: Mission Control answers one request at a time, on one core; no reference is kept across a request.
    unsafe { &mut *core::ptr::addr_of_mut!(FEED) }
}

/// The events of one request: at most every live session again (two each) and three of its own.
struct Batch {
    b: [u8; Batch::N * gs::ACCESS_EV],
    n: usize,
}
impl Batch {
    const N: usize = 2 * hal::access::SESSIONS + 4;
    fn push(&mut self, kind: u8, session: u64, to: (u8, u64), act: u8, res: u8, ts: u32) {
        if self.n < Self::N {
            self.b[self.n * gs::ACCESS_EV..][..gs::ACCESS_EV].copy_from_slice(&gs::encode_access(kind, session, to.0, to.1, act, res, ts));
            self.n += 1;
        }
    }
}

/// The graph's number of a session tag (`mcauth::session_tag`); 0 = no session.
fn number(tag: [u8; 4]) -> u64 {
    u32::from_be_bytes(tag) as u64
}

impl Feed {
    /// `find` for an event: what it names is remembered, or counted as not known.
    fn place(&mut self, st: &McState, ip: u32) -> (u8, u64) {
        if ip == 0 {
            return (at::O_NONE, 0);
        }
        let p = find(st, ip);
        match p {
            (at::O_OUTSIDE, id) if !self.outside.iter().any(|o| o.0 == id) => {
                self.outside[self.next % OUTSIDE] = (id, ip);
                self.next = self.next.wrapping_add(1);
            }
            (at::O_NONE, _) => self.c.no_slot = self.c.no_slot.saturating_add(1),
            _ => {}
        }
        p
    }

    /// The session's entry; a session not seen before is told to the graph first.
    fn session(&mut self, id: u64, src: (u8, u64), now: u32, out: &mut Batch) {
        let i = self.live.iter().position(|l| l.id == id).unwrap_or_else(|| {
            let i = (0..self.live.len()).min_by_key(|&k| if self.live[k].id == 0 { 0 } else { self.live[k].last.saturating_add(1) }).unwrap_or(0);
            self.live[i] = Live { id, since: now, last: now, src: (at::O_NONE, 0) };
            out.push(at::K_SIGNED_IN, id, (at::O_USER, OWNER), 0, 0, now);
            i
        });
        self.live[i].last = now;
        if src.0 != at::O_NONE && self.live[i].src != src {
            self.live[i].src = src;
            out.push(at::K_USED_FROM, id, src, 0, 0, now);
        }
    }
}

/// There is one user today (ADR 0092 step 4 brings more).
const OWNER: u64 = 0;

/// An address as the graph names it: the device that holds its lease now, else an address outside. `O_NONE` for a
/// leased device the graph's feed does not know.
fn find(st: &McState, ip: u32) -> (u8, u64) {
    let (leases, now) = st.lease_table();
    match leases.iter().find(|l| l.used && u32::from_be_bytes(l.ip) == ip && l.expires > now) {
        Some(l) => crate::graphfeed::slot_of(&l.mac).map_or((at::O_NONE, 0), |s| (at::O_DEVICE, s as u64)),
        None => (at::O_OUTSIDE, crate::graphfeed::addr_id(&neuro_core::peerkey::Ip::V4(ip.to_be_bytes()))),
    }
}

/// What a change is on the graph's list, and what it was done to. None = not on the list.
fn action(f: &mut Feed, st: &McState, req: &Req, op: &str) -> Option<(u8, (u8, u64))> {
    const SELF: (u8, u64) = (at::O_NONE, 0);
    let field = |k: &str, b: &mut [u8; 192]| crate::httpreq::form_get(req.body, k, b).map(|v| v.len()).unwrap_or(0);
    if let Some(cmd) = op.strip_prefix("hsh ") {
        return Some((match cmd.split(' ').next()? {
            "config" => at::D_SETTING,
            "upload" | "image" | "ota" => at::D_UPDATE,
            "anchor" => at::D_KEY,
            _ => return None,
        }, SELF));
    }
    Some(match req.path {
        "/api/actions" => {
            let (mut kb, mut tb) = ([0u8; 192], [0u8; 192]);
            let (k, t) = (field("kind", &mut kb), field("target", &mut tb));
            let t = core::str::from_utf8(&tb[..t]).unwrap_or("");
            let ip = crate::actionapi::ipv4(t).unwrap_or(0);
            match &kb[..k] {
                b"ack" => (at::D_ACK, match st.label_incident_seq(ip).and_then(|s| crate::graphlabel::target_id(crate::graphlabel::epoch(), s)) {
                    Some(id) if id != 0 => (at::O_INCIDENT, id),
                    _ => f.place(st, ip),
                }),
                b"hold_ip" => (at::D_BLOCK, f.place(st, ip)),
                b"shield_pause" => (at::D_PAUSE, f.place(st, ip)),
                b"isolate" => (at::D_ISOLATE, crate::actionapi::mac(t).and_then(|m| crate::graphfeed::slot_of(&m)).map_or(SELF, |s| (at::O_DEVICE, s as u64))),
                b"shield_allow" => (at::D_ALLOW, SELF),
                _ => return None,
            }
        }
        "/api/actions/revoke" => (at::D_REVOKE, SELF),
        "/api/owner-rules" | "/api/owner-rules/revoke-all" => (at::D_RULE, SELF),
        "/api/config/confirm" | "/api/config/rollback" | "/api/new-devices" | "/api/alert-hook" | "/api/wifi/calibrate" => (at::D_SETTING, SELF),
        // the steps before `activate` change nothing yet
        "/api/upload/activate" | "/api/upload/rollback" | "/api/upload/revert" => (at::D_UPDATE, SELF),
        "/api/owner-key" | "/api/anchor/enroll" | "/api/anchor/rotate" => (at::D_KEY, SELF),
        _ => return None,
    })
}

/// One answered request, after its row is in the access record. `what`: None = it only read.
pub fn saw(st: &McState, req: &Req, what: Option<What>, act: &Act) {
    let f = feed();
    let now = crate::graphfeed::now_s();
    let mut out = Batch { b: [0; Batch::N * gs::ACCESS_EV], n: 0 };
    let resets = host::resets();
    if f.resets != resets {
        f.resets = resets;
        for l in f.live.iter().filter(|l| l.id != 0) {
            out.push(at::K_SIGNED_IN, l.id, (at::O_USER, OWNER), 0, 0, l.since);
            if l.src.0 != at::O_NONE {
                out.push(at::K_USED_FROM, l.id, l.src, 0, 0, l.last);
            }
            f.c.resent = f.c.resent.saturating_add(1);
        }
    }
    let id = number(act.session);
    let src = f.place(st, act.peer);
    if id != 0 {
        f.session(id, src, now, &mut out);
    }
    match what {
        Some(What::KeyRefused | What::Slowed) if id == 0 || req.path == "/api/login" => out.push(at::K_REFUSED_AT, 0, src, 0, 0, now),
        Some(What::SignedOut) if id != 0 => {
            out.push(at::K_DID, id, (at::O_NONE, 0), at::D_END_SESSION, at::R_DONE, now);
            f.live.iter_mut().filter(|l| l.id == id).for_each(|l| l.id = 0);
        }
        // refused for lack of a right: the owner key was asked again and wrong, or a shell command had no signature.
        // Other refusals (a replay, a foreign page, too many writes) stay in the access record only
        Some(w @ (What::Changed | What::KeyRefused | What::Denied)) if id != 0 && (w != What::Denied || act.op.str().starts_with("hsh ")) => {
            match action(f, st, req, act.op.str()) {
                Some((a, to)) => out.push(at::K_DID, id, to, a, if w == What::Changed { at::R_DONE } else { at::R_NO_RIGHT }, now),
                None => f.c.unlisted = f.c.unlisted.saturating_add(1),
            }
        }
        _ => {}
    }
    if out.n == 0 {
        return;
    }
    match host::access_events(&out.b[..out.n * gs::ACCESS_EV]) {
        Some(true) => f.c.sent = f.c.sent.saturating_add(out.n as u32),
        Some(false) => f.c.refused = f.c.refused.saturating_add(1),
        // the living sessions go again with the next request: the server counts the reset
        None => f.c.lost = f.c.lost.saturating_add(out.n as u32),
    }
}

/// `GET /api/graph/access` (owner session): the relations the graph holds about people. No parameter = all of them; or
/// one of `session=<8 hex digits>`, `user=<number>`, `from=<IPv4>` (every session used from there, and its refused
/// sign-ins), `on=<IPv4>` (every session that acted on it). For `from`, `detections` lists what the detection ring
/// holds of that address, newest first. Err: 400 for a question that is none, 404 for a device the graph does not know.
pub fn render(st: &McState, query: &str, now_ms: u64, w: &mut JsonBuf) -> Result<(), (u16, &'static str)> {
    let f = &*feed();
    let (key, val) = query.split_once('=').unwrap_or((query, ""));
    let ip = || crate::actionapi::ipv4(val).filter(|&a| a != 0).ok_or((400, "from / on: an IPv4 address"));
    let mut from = 0u32;
    let (q, kind, id) = match key {
        "" => (at::Q_ALL, 0, 0),
        "session" => (at::Q_SESSION, 0, u32::from_str_radix(val, 16).ok().filter(|_| val.len() == 8).ok_or((400, "session: 8 hex digits"))? as u64),
        "user" => (at::Q_USER, 0, val.parse().map_err(|_| (400, "user: a number"))?),
        "from" | "on" => {
            let a = ip()?;
            if key == "from" {
                from = a;
            }
            let (k, n) = find(st, a);
            if k == at::O_NONE {
                return Err((404, "the graph does not know this device"));
            }
            (if key == "from" { at::Q_SOURCE } else { at::Q_TARGET }, k, n)
        }
        _ => return Err((400, "session=, user=, from= or on=")),
    };
    // seconds of the graph's clock to epoch seconds
    let (now, wall) = (crate::graphfeed::now_s(), st.epoch_at_ms(now_ms) / 1000);
    let t = |ts: u32| wall.saturating_sub(now.saturating_sub(ts) as u64);
    w.raw("{\"relations\":[");
    let mut served = 0u32;
    let got = host::access(q, kind, id, |r, class| {
        if w.len + 512 > w.capacity() {
            return;
        }
        w.raw(if served > 0 { ",{" } else { "{" });
        let _ = match r.kind {
            at::K_SIGNED_IN => write!(w, "\"relation\":\"signed_in_as\",\"session\":\"{:08x}\",\"user\":{}", r.session, r.target),
            at::K_USED_FROM => write!(w, "\"relation\":\"used_from\",\"session\":\"{:08x}\"", r.session),
            at::K_REFUSED_AT => write!(w, "\"relation\":\"refused_at\",\"session\":null"),
            _ => write!(w, "\"relation\":\"did\",\"session\":\"{:08x}\",\"action\":\"{}\",\"allowed\":{}", r.session, action_name(r.act), r.res == at::R_DONE),
        };
        if r.kind != at::K_SIGNED_IN {
            w.raw(",\"what\":");
            what_json(w, f, r.okind, r.target);
        }
        let _ = write!(w, ",\"first\":{},\"last\":{},\"count\":{},\"class\":\"{}\"}}", t(r.first), t(r.last), r.count, host::class_name(class));
        served += 1;
    });
    let _ = match got {
        Some(h) => write!(w, "],\"total\":{},\"served\":{},\"dropped\":{{\"malformed\":{},\"no_session\":{},\"sessions\":{},\"refused\":{},\"over_limit\":{}}}",
            h.total, served, h.bad, h.unknown, h.sessions_out, h.refused_out, h.over),
        None => write!(w, "],\"total\":null,\"served\":{}", served),
    };
    let c = f.c;
    let _ = write!(w, ",\"feed\":{{\"sent\":{},\"refused\":{},\"lost\":{},\"no_slot\":{},\"unlisted\":{},\"resent\":{}}}", c.sent, c.refused, c.lost, c.no_slot, c.unlisted, c.resent);
    if from != 0 {
        w.raw(",\"detections\":[");
        let mut first = true;
        st.access_detections(from, 16, |seq, rule, ts_ms| {
            let _ = write!(w, "{}{{\"id\":\"det:heqk:{}\",\"rule_id\":{},\"at\":{}}}", if first { "" } else { "," }, seq, crate::rulecat::HEQK_RULE_BAND + rule as u32, ts_ms / 1000);
            first = false;
        });
        w.raw("]");
    }
    w.raw("}");
    Ok(())
}

fn action_name(a: u8) -> &'static str {
    match a {
        at::D_ACK => "acknowledge",
        at::D_BLOCK => "block",
        at::D_ISOLATE => "isolate",
        at::D_ALLOW => "allow",
        at::D_PAUSE => "pause",
        at::D_REVOKE => "revoke",
        at::D_RULE => "rule",
        at::D_SETTING => "setting",
        at::D_UPDATE => "update",
        at::D_USER => "user",
        at::D_ROLE => "role",
        at::D_KEY => "key",
        at::D_END_SESSION => "end_session",
        _ => "other",
    }
}

/// The other end of a relation.
fn what_json(w: &mut JsonBuf, f: &Feed, kind: u8, id: u64) {
    let dotted = |a: u32| (a >> 24, a >> 16 & 255, a >> 8 & 255, a & 255);
    let _ = match kind {
        at::O_DEVICE => match crate::graphfeed::mac_of(id as u8) {
            Some(m) => write!(w, "{{\"kind\":\"device\",\"mac\":\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\"}}", m[0], m[1], m[2], m[3], m[4], m[5]),
            None => write!(w, "{{\"kind\":\"device\",\"mac\":null}}"),
        },
        at::O_OUTSIDE => match f.outside.iter().find(|o| o.0 == id).map(|o| dotted(o.1)) {
            Some((a, b, c, d)) => write!(w, "{{\"kind\":\"address\",\"ip\":\"{}.{}.{}.{}\"}}", a, b, c, d),
            None => write!(w, "{{\"kind\":\"address\",\"ip\":null}}"),
        },
        at::O_USER => write!(w, "{{\"kind\":\"user\",\"user\":{}}}", id),
        at::O_DETECTION | at::O_INCIDENT => write!(w, "{{\"kind\":\"{}\",\"sequence\":{}}}", if kind == at::O_INCIDENT { "incident" } else { "detection" }, id & ((1 << 48) - 1)),
        _ => write!(w, "null"),
    };
}

/// `[P-graphaccess]` (QEMU): real requests through `access::serve` into the hosted server, and the questions back.
#[cfg(not(feature = "cm5"))]
#[inline(never)]
pub fn selftest() -> bool {
    use crate::{http, mcauth};
    static mut ST: McState = McState::new();
    static mut SCR: [u8; 32 * 1024] = [0; 32 * 1024];
    // SAFETY: the boot self-tests run one after the other on one core.
    let (st, scr) = unsafe { (&mut *core::ptr::addr_of_mut!(ST), &mut *core::ptr::addr_of_mut!(SCR)) };
    let saved = crate::access::swap(hal::access::Log::new());
    let _ = host::forget();
    let f = feed();
    (f.live, f.resets) = ([Live { id: 0, since: 0, last: 0, src: (0, 0) }; hal::access::SESSIONS], host::resets());
    // a device with a lease that the graph's feed knows, and another it does not know; the first one scanned
    let (dev, new, out) = ([10, 99, 0, 50], [10, 99, 0, 51], [192, 0, 2, 7]);
    let mac = [2, 0x47, 0xac, 0, 0, 50];
    let mut dh = arch_aarch64::dhcpd::ApDhcp::new();
    (dh.now, dh.nleases) = (100, 2);
    for (i, (ip, m)) in [(dev, mac), (new, [2, 0x47, 0xac, 0, 0, 51])].into_iter().enumerate() {
        dh.leases[i] = arch_aarch64::dhcpd::Lease { used: true, mac: m, ip, expires: 1000, first: 1, last: 1, ..arch_aarch64::dhcpd::LEASE0 };
    }
    st.set_clock(0, 0, 1000);
    st.set_leases(&dh);
    crate::graphfeed::know(&mac);
    st.push_event(&crate::events::Event { ts: 0, src: u32::from_be_bytes(dev), rule_id: 113, severity: 5, verdict: 1, class: 0, dst: 0x0a63_0001, dport: 22 });

    let token = b"hq-owner-selftest-token";
    let salt = [9u8; 16];
    let mut auth = mcauth::Auth::new(Some(mcauth::Owner { salt, verifier: mcauth::verifier_for(&salt, token) }));
    const ID: &str = "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let mut csrf = [0u8; 32];
    let _ = mcauth::csrf_token(Some(ID), &mut csrf);
    let csrf = core::str::from_utf8(&csrf).unwrap_or("");
    let tag = number(mcauth::session_tag(Some(ID)));
    let mut now = 1000u64;
    // one request; `f` sees the status and the body
    let mut ask = |auth: &mut mcauth::Auth, st: &McState, line: &str, signed: bool, body: &str, peer: [u8; 4], f: &mut dyn FnMut(u16, &str)| {
        let mut b = [0u8; 640];
        let mut w = JsonBuf::new(&mut b);
        let _ = write!(w, "{} HTTP/1.1\r\nHost: t\r\nOrigin: https://t\r\n", line);
        if signed {
            let _ = write!(w, "Cookie: hq_session={}\r\nX-HQ-CSRF: {}\r\n", ID, csrf);
        }
        let _ = write!(w, "Content-Length: {}\r\n\r\n{}", body.len(), body);
        let n = w.len;
        now += 10;
        let Ok(mut r) = http::parse(&b[..n]) else { return f(0, "") };
        r.peer = peer;
        let a = crate::access::serve(&r, st, auth, now, || Some([0x6b; 16]), &mut scr[..]);
        let text = match a.body {
            http::Body::Scratch(n) => core::str::from_utf8(&scr[..n]).unwrap_or(""),
            _ => "",
        };
        f(a.status, text)
    };
    let mut done = false;
    let count = |t: &str, what: &str| t.matches(what).count();

    // 1. a wrong key from outside, then the owner signs in from the device that scanned: one question shows both
    ask(&mut auth, st, "POST /api/login", false, "token=wrong", out, &mut |s, _| done = s == 303);
    ask(&mut auth, st, "POST /api/login", false, "token=hq-owner-selftest-token", dev, &mut |s, _| done &= s == 303);
    let mut both = false;
    ask(&mut auth, st, "GET /api/graph/access?from=10.99.0.50", true, "", dev, &mut |s, t| {
        both = s == 200 && count(t, "\"signed_in_as\"") == 1 && t.contains("\"relation\":\"used_from\"") && t.contains("\"mac\":\"02:47:ac:00:00:32\"")
            && t.contains("\"class\":\"verified\"") && t.contains("\"rule_id\":1200113") && !t.contains("6b6b6b");
    });
    let mut refused = false;
    ask(&mut auth, st, "GET /api/graph/access?from=192.0.2.7", true, "", dev, &mut |s, t| {
        refused = s == 200 && count(t, "\"relation\"") == 1 && t.contains("\"relation\":\"refused_at\",\"session\":null,\"what\":{\"kind\":\"address\",\"ip\":\"192.0.2.7\"}") && t.contains("\"class\":\"observed\"");
    });
    // 2. it blocks an outside address and ends that; a replayed request is refused and is no relation
    let (mut act, mut id) = (false, 0u32);
    let hold = "kind=hold_ip&target=203.0.113.9&ttl=600&reason=selftest&seq=";
    let mut line = [0u8; 160];
    let mut form = |a: &str, n: u64| {
        let mut w = JsonBuf::new(&mut line);
        let _ = write!(w, "{}{}", a, n);
        let n = w.len;
        (line, n)
    };
    let s0 = crate::actions::last_seq(mcauth::session_tag(Some(ID)));
    let (b, n) = form(hold, s0 + 1);
    let b = core::str::from_utf8(&b[..n]).unwrap_or("");
    ask(&mut auth, st, "POST /api/actions", true, b, dev, &mut |s, t| {
        act = s == 200;
        id = t.split_once("\"id\":").and_then(|(_, v)| v.split(|c: char| !c.is_ascii_digit()).next()).and_then(|v| v.parse().ok()).unwrap_or(0);
    });
    ask(&mut auth, st, "POST /api/actions", true, b, dev, &mut |s, _| act &= s == 409);
    act &= crate::actions::revoke(id);
    ask(&mut auth, st, "GET /api/graph/access?on=203.0.113.9", true, "", dev, &mut |s, t| {
        act &= s == 200 && count(t, "\"relation\":\"did\"") == 1 && t.contains("\"action\":\"block\",\"allowed\":true,\"what\":{\"kind\":\"address\",\"ip\":\"203.0.113.9\"}") && count(t, "\"signed_in_as\"") == 1;
    });
    // 3. the same cookie from another address: two sources; a device the graph does not know is counted, not guessed
    let mut two = false;
    ask(&mut auth, st, "GET /api/graph", true, "", out, &mut |_, _| ());
    ask(&mut auth, st, "GET /api/graph/access?from=10.99.0.51", true, "", new, &mut |s, _| two = s == 404);
    two &= feed().c.no_slot >= 1;
    let mut q = [0u8; 64];
    let n = {
        let mut w = JsonBuf::new(&mut q);
        let _ = write!(w, "GET /api/graph/access?session={:08x}", tag);
        w.len
    };
    let q = core::str::from_utf8(&q[..n]).unwrap_or("");
    ask(&mut auth, st, q, true, "", out, &mut |s, t| two &= s == 200 && count(t, "\"used_from\"") == 2 && count(t, "\"signed_in_as\"") == 1);
    // 4. the server fails and starts empty: the next request tells it the living session again, with its own time
    let mut again = host::fail_once() && host::access(at::Q_ALL, 0, 0, |_, _| ()).is_some_and(|h| h.total == 0);
    ask(&mut auth, st, q, true, "", out, &mut |s, t| again &= s == 200 && count(t, "\"signed_in_as\"") == 1 && count(t, "\"used_from\"") == 1 && t.contains("\"resent\":1"));
    // 5. questions that are none, and one without a session
    let mut bad = true;
    for u in ["GET /api/graph/access?session=12", "GET /api/graph/access?user=x", "GET /api/graph/access?from=10.99", "GET /api/graph/access?of=1"] {
        ask(&mut auth, st, u, true, "", out, &mut |s, _| bad &= s == 400);
    }
    ask(&mut auth, st, "GET /api/graph/access", false, "", out, &mut |s, _| bad &= s == 401);
    // 6. signing out is the session's last relation
    let mut ended = false;
    ask(&mut auth, st, "POST /api/logout", true, "", out, &mut |s, _| ended = s == 200);
    let mut last = 0;
    ended &= host::access(at::Q_SESSION, 0, tag, |r, _| last += (r.kind == at::K_DID && r.act == at::D_END_SESSION && r.res == at::R_DONE) as u32).is_some() && last == 1
        && feed().live.iter().all(|l| l.id == 0);
    let clean = feed().c.refused == 0;
    let _ = host::forget();
    crate::access::swap(saved);
    let pass = done && both && refused && act && two && again && bad && ended && clean;
    arch_aarch64::_print(format_args!(
        " [P-graphaccess] {} — ADR 0089 A5 people in the graph (bench), real requests into the hosted server: sign-ins answered={} | a sign-in from a device that scanned: one question shows the session and the detection, no part of the cookie={} | a wrong key is a refused sign-in at its address={} | an action is a relation to what it was done to, a replayed one is none={} | one cookie at two addresses shows two sources, a device the graph does not know is counted and not guessed={} | a server that failed is told the living session again={} | wrong questions 400, no session 401={} | signing out ends the session={} | the server refused no event={}\n",
        if pass { "PASS" } else { "FAIL" }, done, both, refused, act, two, again, bad, ended, clean));
    pass
}
