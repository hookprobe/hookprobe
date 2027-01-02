// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0092 step 1: every Mission Control request is answered here, and what it was goes into the access record
//! (`hal::access`): who, what, from which address and device, when, and how many times. `GET /api/access` shows it.
//!
//! One place for all routes, so a new route is recorded without a line of its own. The outcome is read from the
//! finished answer; nothing here allows or refuses anything. Rule 152 (`rules::RULE_OWNER_KEY`) reports many wrong
//! owner keys. A shell command is recorded by its first two words, a privileged one with the shell's own verdict. Uploads
//! of the bench model route (`mcserve::model_conn`) do not pass here.

use crate::http::{self, Body, Req, Response};
use crate::mcauth::{self, Auth};
use crate::mcstate::{JsonBuf, McState};
use hal::access::{Act, Log, Text, What, WHAT_NAMES};

static mut LOG: Log = Log::new();

fn log() -> &'static mut Log {
    // SAFETY: Mission Control is served on one core, one request at a time.
    unsafe { &mut *core::ptr::addr_of_mut!(LOG) }
}

/// What the handlers of the owner's actions answer to a wrong owner key.
const WRONG_KEY: &str = "re-authentication failed";

/// Answer one request and record it.
#[optimize(size)]
pub fn serve(req: &Req, st: &McState, auth: &mut Auth, now_ms: u64, rand16: impl FnOnce() -> Option<[u8; 16]>, scratch: &mut [u8]) -> Response {
    // before the answer: a logout ends the session it came with
    let session = if auth.check(req.session, now_ms) { mcauth::session_tag(req.session) } else { [0; 4] };
    let privileged = crate::mgmtenv::journaled().0;
    #[cfg(feature = "actlog")] let ticket = crate::lastrec::before(req, st, session, now_ms); let r = http::handle(req, st, auth, now_ms, rand16, scratch);
    let peer = u32::from_be_bytes(req.peer);
    let (leases, lease_now) = st.lease_table();
    let mac = leases.iter().find(|l| l.used && peer != 0 && l.ip == req.peer && l.expires > lease_now).map_or([0; 6], |l| l.mac);
    let mut act = Act { what: What::Changed, peer, mac, session, op: Text::of(req.path), why: Text::EMPTY };
    #[cfg(feature = "hsh")]
    if req.post && req.path == "/api/hsh" && r.status == 200 {
        shell_op(req, &mut act);
    }
    let l = log(); let what = outcome(req, &r, scratch, privileged, &mut act);
    match what {
        Some(what) => { #[cfg(feature = "actlog")] crate::lastrec::after(ticket, req, Some(&Act { what, ..act }), st, now_ms); l.note(Act { what, ..act }, now_ms) }
        None => { #[cfg(feature = "actlog")] crate::lastrec::after(ticket, req, None, st, now_ms); l.read(&act, now_ms) }
    }
    if let Some(peer) = l.take_alert() {
        crate::rules::owner_key_event(peer);
    } #[cfg(any(feature = "graphsrv", feature = "srvgraph"))] crate::graphaccess::saw(st, req, what, &act); // ADR 0089 A5 (bench)
    r
}

/// A shell line by its first two words ("hsh config confirm"), never its arguments.
#[cfg(feature = "hsh")]
fn shell_op(req: &Req, act: &mut Act) {
    let line = req.body.split(|&b| b == b'\n' || b == b'\r').next().unwrap_or(b"");
    let (mut words, mut name) = ([0u8; 64], [0u8; 68]);
    let n = crate::hsh::journal_words(line, &mut words);
    name[..4].copy_from_slice(b"hsh ");
    name[4..4 + n].copy_from_slice(&words[..n]);
    act.op = Text::of(core::str::from_utf8(&name[..4 + n]).unwrap_or("hsh"));
}

/// What this request was; `None`: it only read, or it was a page anyone may open. `privileged`: how many privileged
/// operations were judged before it.
fn outcome(req: &Req, r: &Response, scratch: &[u8], privileged: u64, act: &mut Act) -> Option<What> {
    let body = match r.body {
        Body::Scratch(n) => scratch.get(..n).and_then(|b| core::str::from_utf8(b).ok()).unwrap_or(""),
        _ => "",
    };
    if req.post && req.path == "/api/login" {
        if let Some(id) = r.set_cookie {
            act.session = mcauth::session_tag(core::str::from_utf8(&id).ok());
            return Some(What::SignedIn);
        }
        match r.status {
            303 => return Some(What::KeyRefused),
            429 => return Some(What::Slowed),
            _ => {}
        }
    }
    let api = req.path.starts_with("/api/");
    if api && (matches!(r.status, 401 | 403 | 429) || body.starts_with("{\"ok\":false")) {
        let why = ["\"refused\":\"", "\"error\":\""].iter().find_map(|k| body.split_once(k)).and_then(|(_, t)| t.split('"').next()).unwrap_or("");
        act.why = Text::of(why);
        return Some(if why == WRONG_KEY { What::KeyRefused } else { What::Denied });
    }
    if req.post && req.path == "/api/hsh" && r.status == 200 {
        // a shell line that needs no envelope only reads; the others were judged by `mgmtenv`
        let (n, _, allowed) = crate::mgmtenv::journaled();
        if n == privileged {
            return None;
        }
        if !allowed {
            act.why = Text::of(body.split_once("refused: ").and_then(|(_, t)| t.split(['\n', '\r', ')']).next()).unwrap_or("refused"));
            return Some(What::Denied);
        }
        return Some(What::Changed);
    }
    // a plan (`dry_run=1`) only reads; taken from the answer, so a change can never pass for one
    if !api || !req.post || r.status >= 300 || body.starts_with("{\"ok\":true,\"seq\":0,\"dry_run\":true,") || body.starts_with("{\"ok\":true,\"dry_run\":true,") {
        return None;
    }
    Some(if req.path == "/api/logout" { What::SignedOut } else { What::Changed })
}

/// `GET /api/access`: totals, the live sessions' counts and the latest rows, newest first. Times are epoch seconds.
/// There is one user today, the owner; `user` is null where nobody was signed in.
pub fn render(st: &McState, w: &mut JsonBuf, limit: usize) {
    use core::fmt::Write;
    let l = log();
    let ip = |w: &mut JsonBuf, a: u32| match a {
        0 => w.raw("null"),
        a => {
            let _ = write!(w, "\"{}.{}.{}.{}\"", a >> 24, a >> 16 & 255, a >> 8 & 255, a & 255);
        }
    };
    let t = |ms: u64| st.epoch_at_ms(ms) / 1000;
    let tag = |s: [u8; 4]| u32::from_be_bytes(s);
    w.raw("{\"totals\":{");
    for (i, n) in WHAT_NAMES.iter().enumerate() {
        let _ = write!(w, "{}\"{}\":{}", if i > 0 { "," } else { "" }, n, l.totals[i]);
    }
    let _ = write!(w, "}},\"findings\":{},\"kept\":\"memory\",\"sessions\":[", l.alerts);
    for (i, u) in l.sessions().enumerate() {
        let _ = write!(w, "{}{{\"session\":\"{:08x}\",\"user\":\"owner\",\"src_ip\":", if i > 0 { "," } else { "" }, tag(u.session));
        ip(w, u.peer);
        let _ = write!(w, ",\"since\":{},\"last\":{},\"reads\":{},\"writes\":{},\"denied\":{}}}", t(u.since_ms), t(u.last_ms), u.reads, u.changes, u.denied);
    }
    w.raw("],\"rows\":[");
    for (i, r) in l.newest_first().take(limit).enumerate() {
        let a = &r.act;
        let _ = write!(w, "{}{{\"what\":\"{}\",\"user\":", if i > 0 { "," } else { "" }, WHAT_NAMES[a.what as usize]);
        if a.session == [0; 4] {
            w.raw("null,\"session\":null");
        } else {
            let _ = write!(w, "\"owner\",\"session\":\"{:08x}\"", tag(a.session));
        }
        w.raw(",\"src_ip\":");
        ip(w, a.peer);
        if a.mac == [0; 6] {
            w.raw(",\"src_mac\":null,\"op\":");
        } else {
            let m = a.mac;
            let _ = write!(w, ",\"src_mac\":\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\",\"op\":", m[0], m[1], m[2], m[3], m[4], m[5]);
        }
        w.string(a.op.str());
        w.raw(",\"why\":");
        w.string(a.why.str());
        let _ = write!(w, ",\"first\":{},\"last\":{},\"count\":{}}}", t(r.first_ms), t(r.last_ms), r.count);
    }
    w.raw("]}");
}

/// `[P-access]`: real requests through `serve`, on a scratch record.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    use crate::rules::RULE_OWNER_KEY;
    static mut SCR: [u8; 32 * 1024] = [0; 32 * 1024];
    static mut OUT: [u8; 48 * 1024] = [0; 48 * 1024];
    static mut ST: McState = McState::new(); // its own: this test also runs in builds without the server (`mcserve`)
    // SAFETY: the boot self-tests run one after the other on one core.
    let (scr, out, st) = unsafe { (&mut *core::ptr::addr_of_mut!(SCR), &mut *core::ptr::addr_of_mut!(OUT), &mut *core::ptr::addr_of_mut!(ST)) };
    let saved = core::mem::replace(log(), Log::new());
    let token = b"hq-owner-selftest-token";
    let salt = [9u8; 16];
    let owner = || Some(mcauth::Owner::plain(salt, mcauth::verifier_for(&salt, token)));
    let mut auth = Auth::new(owner());
    let score = (crate::telemetry::score(), crate::telemetry::rule_hits());
    let raised = || crate::events::peek_last().filter(|e| e.rule_id == RULE_OWNER_KEY).map_or(0, |e| e.src);
    const GOOD: &[u8] = b"POST /api/login HTTP/1.1\r\nContent-Length: 29\r\n\r\ntoken=hq-owner-selftest-token";
    const WRONG: &[u8] = b"POST /api/login HTTP/1.1\r\nContent-Length: 11\r\n\r\ntoken=wrong";
    let mut ask = |auth: &mut Auth, raw: &[u8], peer: [u8; 4], now: u64| -> (u16, bool) {
        let Ok(mut r) = http::parse(raw) else { return (0, false) };
        r.peer = peer;
        let a = serve(&r, st, auth, now, || Some([0x5a; 16]), &mut scr[..]);
        (a.status, a.set_cookie.is_some())
    };
    let count = |w: What| log().totals[w as usize];
    let tag = mcauth::session_tag(Some("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"));
    // the owner types the key wrongly three times, signs in, reads, is refused a write without the session's token, signs out
    let (me, before) = ([10, 99, 0, 7], raised());
    let mut use_ok = (0..3).all(|k| ask(&mut auth, WRONG, me, 1000 + k) == (303, false)) && ask(&mut auth, GOOD, me, 2000) == (303, true);
    const S: &str = "Cookie: hq_session=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\r\n";
    let mut line = [0u8; 512];
    let mut req = |head: &str, cookie: &str| {
        let mut w = JsonBuf::new(&mut line[..]);
        let _ = core::fmt::Write::write_fmt(&mut w, format_args!("{} HTTP/1.1\r\n{}Content-Length: 0\r\n\r\n", head, cookie));
        let n = w.len;
        (line, n)
    };
    for k in 0..5u64 {
        let (b, n) = req("GET /api/detections", S);
        use_ok &= ask(&mut auth, &b[..n], me, 2100 + k).0 == 200;
    }
    let (b, n) = req("GET /api/detections", "");
    let no_session = ask(&mut auth, &b[..n], [10, 99, 0, 8], 2200).0 == 401;
    let (b, n) = req("POST /api/actions", S);
    let no_token = ask(&mut auth, &b[..n], me, 2300).0 == 403;
    let u = log().sessions().next().copied();
    let accounted = u.is_some_and(|u| (u.reads, u.changes, u.denied, u.session) == (5, 0, 1, tag));
    // a plan is a look: no row, one more read
    let mut csrf = [0u8; 32];
    let had = crate::ownerapi::installed();
    let plan = mcauth::csrf_token(Some("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"), &mut csrf) && {
        let (rows, body) = (log().newest_first().count(), "value=quarantine&reason=new+devices+wait&dry_run=1&seq=1");
        let mut b = [0u8; 512];
        let n = {
            let mut w = JsonBuf::new(&mut b[..]);
            let _ = core::fmt::Write::write_fmt(&mut w, format_args!("POST /api/new-devices HTTP/1.1\r\n{}Host: a\r\nOrigin: http://a\r\nX-HQ-CSRF: {}\r\nContent-Length: {}\r\n\r\n{}", S, core::str::from_utf8(&csrf).unwrap_or(""), body.len(), body));
            w.len
        };
        ask(&mut auth, &b[..n], me, 2350).0 == 200 && count(What::Changed) == 0 && log().newest_first().count() == rows && log().sessions().next().is_some_and(|u| (u.reads, u.changes, u.denied) == (6, 0, 1))
    };
    if !had {
        crate::ownerapi::uninstall();
    }
    let reasons = log().newest_first().filter(|r| r.act.what == What::Denied && r.act.why != Text::EMPTY).count() == 2;
    let n = {
        let mut w = JsonBuf::new(&mut out[..]);
        render(st, &mut w, 64);
        if w.overflow { 0 } else { w.len }
    };
    let js = core::str::from_utf8(&out[..n]).unwrap_or("");
    let shown = js.starts_with("{\"totals\":{\"signed_in\":1,") && js.contains("\"what\":\"key_refused\",\"user\":null,\"session\":null,\"src_ip\":\"10.99.0.7\"")
        && js.contains("\"what\":\"denied\",\"user\":\"owner\",\"session\":\"") && js.contains("\"count\":3}") && !js.contains("selftest-token") && !js.contains("5a5a");
    let (b, n) = req("POST /api/logout", S);
    let out_ok = ask(&mut auth, &b[..n], me, 2400).0 == 200 && count(What::SignedOut) == 1 && log().sessions().next().is_none();
    let normal = use_ok && raised() == before && log().alerts == 0;
    // one address guesses for five minutes: one event, with its address
    let mut guess = true;
    for s in 0..300u64 {
        guess &= !ask(&mut auth, WRONG, [10, 99, 0, 66], 100_000 + s * 1000).1;
    }
    let one = guess && log().alerts == 1 && raised() == 0x0a63_0042 && count(What::Slowed) > 200;
    // the owner still gets in meanwhile, and that is no event
    let owner_in = ask(&mut auth, GOOD, me, 401_000).1 && log().alerts == 1;
    // four tries each from many addresses, on a new day: one event
    *log() = Log::new();
    let mut auth = Auth::new(owner());
    for k in 0..160u64 {
        ask(&mut auth, WRONG, [10, 99, 1, (k % 40) as u8], 90_000_000 + k * 1000);
    }
    let spread = log().alerts == 1 && raised() >> 8 == 0x000a_6301;
    let unscored = score == (crate::telemetry::score(), crate::telemetry::rule_hits());
    *log() = saved;
    let pass = plan && normal && no_session && no_token && accounted && reasons && shown && out_ok && one && owner_in && spread && unscored;
    arch_aarch64::_print(format_args!(
        " [P-access] {} — ADR 0092 step 1, the access record (who, what, from where, when, how many) and rule 152, report only: normal use, three wrong keys then a sign-in and reads, raises nothing={} | a request without a session is refused and recorded={} | a write without the session's token is refused and recorded={} | the session's reads, writes and refusals are counted={} | each refusal has its reason={} | GET /api/access shows address, session and count, never the key or a part of the cookie={} | signing out ends the session's line={} | one address guessing for 5 minutes = one event with its address={} | the owner signs in meanwhile={} | a few tries each from 40 addresses = one event={} | the security score is unchanged={} | a plan leaves no row={}\n",
        if pass { "PASS" } else { "FAIL" }, normal, no_session, no_token, accounted, reasons, shown, out_ok, one, owner_in, spread, unscored, plan));
    pass
}

/// Self-tests of others that send requests: their rows go into a record of their own.
#[cfg(all(feature = "graphsrv", not(feature = "cm5")))]
pub fn swap(l: Log) -> Log {
    core::mem::replace(log(), l)
}
