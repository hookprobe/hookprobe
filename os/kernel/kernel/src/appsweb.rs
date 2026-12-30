// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0095 D3 (bench `apps`): the web page of an installed program. What may be asked and said is in `hal::appweb`.
//!
//! - `POST /api/apps/open` (`name=`), from Mission Control's own page: the address of the program's page, with a ticket for
//!   this program and this sign-in.
//! - `/app/<name>/<ticket>/...`: only for the frame that Mission Control shows, and only while that sign-in goes on. The
//!   program sees the method, the path after the ticket and the body: no cookie, no address of the visitor.
//!
//! An answer is collected before its first byte leaves. So a program that breaks off never looks like a page that is whole,
//! and its right cannot be larger than the memory for one answer.

use crate::actionapi::Ctx;
use crate::apps::Answer as Said;
use crate::http::Req;
use hal::appabi as abi;
use hal::appweb::{self as web, Answer, Tickets};

/// The largest answer of a program: it has to fit into the 64 KiB of a connection.
pub const MOST_KIB: u32 = 60;
/// So long one answer may take, all its pieces together. Nothing else runs meanwhile.
const MOST_US: u64 = 40_000;
pub const NO_PAGE: &str = "this program does not run, or has no page";

/// One sign-in of the owner may have a page of each of the four programs open, and a second one too.
static mut TICKETS: Tickets<8> = Tickets::new();
fn tickets() -> &'static mut Tickets<8> {
    // SAFETY: core 0 only, never kept over a call
    unsafe { &mut *core::ptr::addr_of_mut!(TICKETS) }
}

/// The program was changed or taken away: its open pages end.
pub fn stopped(name: &[u8; 16]) {
    tickets().stopped(name);
}

/// `POST /api/apps/open`. The session was checked before.
pub fn open(c: &Ctx, body: &[u8], random: impl FnOnce() -> Option<[u8; 16]>) -> Result<([u8; 16], [u8; 16]), &'static str> {
    crate::appsapi::change(c)?;
    let who = c.session.and_then(|s| crate::mcauth::unhex::<16>(s.as_bytes())).ok_or("sign in first")?;
    let mut b = [0u8; 192];
    let asked = crate::httpreq::form_get(body, "name", &mut b).unwrap_or("");
    let mut name = [0u8; 16];
    name.get_mut(..asked.len()).filter(|n| (1..16).contains(&n.len())).ok_or("unknown program")?.copy_from_slice(asked.as_bytes());
    crate::appsapi::web_program(&name).ok_or(NO_PAGE)?;
    Ok((name, tickets().open(&name, &who, random().ok_or("no random numbers now: try again")?)))
}

/// What the kernel says itself. Nothing of the request is in it.
fn own(status: &str, text: &str, head: &mut [u8], body: &mut [u8]) -> (usize, usize) {
    use core::fmt::Write;
    let mut w = crate::mcstate::JsonBuf::new(head);
    let _ = write!(w, "HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nContent-Security-Policy: sandbox; default-src 'none'\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", status, text.len());
    let n = w.len;
    body[..text.len()].copy_from_slice(text.as_bytes());
    (n, text.len())
}
const CLOSED: (&str, &str) = ("404 Not Found", "This page is closed. Open the program in Mission Control again.");
const OUTSIDE: (&str, &str) = ("403 Forbidden", "This page opens only inside Mission Control.");
const METHOD: (&str, &str) = ("405 Method Not Allowed", "Only GET and POST.");
const LARGE: (&str, &str) = ("413 Content Too Large", "This is more than the program takes.");
const BUSY: (&str, &str) = ("503 Service Unavailable", "The program is busy. Try again in a moment.");
const BROKEN: (&str, &str) = ("502 Bad Gateway", "The program gave no usable answer.");

/// A request under `/app/`. `dest` is what the browser says about where it shows the answer. The head goes to `head`, the
/// body to `body`; how long both are.
pub fn page(r: &Req, dest: &str, auth: &crate::mcauth::Auth, now_ms: u64, head: &mut [u8], body: &mut [u8]) -> (usize, usize) {
    match answer(r, dest, auth, now_ms, head, body) {
        Ok(lengths) => lengths,
        Err((status, text)) => own(status, text, head, body),
    }
}

fn answer(r: &Req, dest: &str, auth: &crate::mcauth::Auth, now_ms: u64, head: &mut [u8], body: &mut [u8]) -> Result<(usize, usize), (&'static str, &'static str)> {
    // first where it comes from: a page outside the frame learns nothing about tickets
    if !web::in_the_frame(dest) {
        return Err(OUTSIDE);
    }
    let (name, ticket, path) = web::address(r.path).ok_or(CLOSED)?;
    let who = tickets().whose(&name, &ticket).ok_or(CLOSED)?;
    let mut hex = [0u8; 32];
    crate::mcauth::session_hex(&who, &mut hex);
    if !auth.check(core::str::from_utf8(&hex).ok(), now_ms) {
        tickets().signed_out(&who);
        return Err(CLOSED);
    }
    if !r.get && !r.post {
        return Err(METHOD);
    }
    let (p, kib) = crate::appsapi::web_program(&name).ok_or(CLOSED)?;
    let most = kib.min(MOST_KIB) as usize * 1024;
    let n = web::ask(r.post, path, r.query, r.body, body).filter(|n| *n <= p.in_max()).ok_or(LARGE)?;
    let t = crate::clock::ticks();
    let mut said = p.call(abi::CMD_WEB, &body[..n]);
    let (mut got, mut a) = (0, None::<Answer>);
    let a = loop {
        let (bytes, more) = match said {
            Said::Out { bytes, more } => (bytes, more),
            Said::NotNow => return Err(BUSY),
            _ => return Err(BROKEN),
        };
        let fits = p.output(0, &mut body[got..]) == bytes;
        // the first piece begins with what the program says about the whole
        let good = match &mut a {
            Some(a) => fits && a.piece(&body[got..got + bytes], more),
            None => {
                let first = Answer::read(&body[..bytes.min(body.len())], more, most).filter(|_| fits).map(|(first, _)| first);
                a = first;
                first.is_some()
            }
        };
        let Some(whole) = a.filter(|_| good) else {
            p.too_long();
            return Err(BROKEN);
        };
        got += bytes;
        if !more {
            break whole;
        }
        if crate::clock::ticks().wrapping_sub(t) * 1_000_000 / crate::clock::freq().max(1) > MOST_US * if cfg!(feature = "cm5") { 1 } else { 100 } {
            return Err(BUSY); // the next request ends this answer
        }
        said = p.call(abi::CMD_MORE, &[]);
    };
    body.copy_within(web::HEAD..got, 0);
    let h = web::head(&a, r.host, crate::appsapi::text(&name), &ticket, head).ok_or(BROKEN)?;
    Ok((h, a.len))
}

/// `[P-app-web]`: from the button in Mission Control to the page, and every way to misuse either.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    use crate::appsapi;
    use crate::apps::testdisk::{Disk, ROOM, SECTORS_KEPT, START};
    use crate::mcauth::{csrf_token, session_hex, verifier_for, Auth, Owner};
    use hal::appstore::{self as st, PLACES};
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }
    static WEB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/web.hqw"));
    static B: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/b.hqw"));
    static mut SECTORS: [[u8; 512]; SECTORS_KEPT] = [[0; 512]; SECTORS_KEPT];
    static mut ROOMS: [[u8; ROOM]; PLACES] = [[0; ROOM]; PLACES];
    static mut DESK: [u8; ROOM] = [0; ROOM];
    static mut DISK: Option<Disk> = None;
    static mut OUT: [u8; 65536] = [0; 65536];
    if WEB.is_empty() {
        kprint!(" [P-app-web] SKIP — no signed test packages in this build (HEQK_KEYDIR)\n");
        return true;
    }
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-app-web] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    // SAFETY: at boot, core 0, this function only; everything that uses them ends with it
    let (disk, rooms, desk, out) = unsafe {
        ((*core::ptr::addr_of_mut!(DISK)).insert(Disk::new(&mut *core::ptr::addr_of_mut!(SECTORS))), &mut *core::ptr::addr_of_mut!(ROOMS), &mut *core::ptr::addr_of_mut!(DESK), &mut *core::ptr::addr_of_mut!(OUT))
    };
    let used = || (arch_aarch64::framefree::stats().in_use, crate::apps::lost(), crate::apps::memory_used());
    let before = used();
    let name = |s: &[u8]| {
        let mut n = [0u8; 16];
        n[..s.len()].copy_from_slice(s);
        n
    };
    let (w, b) = (name(b"app-web"), name(b"app-b"));
    let mut ok = true;
    for (p, n) in [(WEB, &w), (B, &b)] {
        ok &= crate::apps::install(disk, START, p).is_ok() && st::accept(disk, START, n, &boot_abi::sha256::digest(p)).is_ok();
    }
    ok &= appsapi::install(disk, START, rooms.each_mut().map(|r| &mut r[..]), desk, |_| &[]).is_ok();

    crate::actions::reset();
    let token: &[u8] = b"owner-key-for-the-page-test";
    let mut auth = Auth::new(Some(Owner { salt: [9; 16], verifier: verifier_for(&[9; 16], token) }));
    let mut sign_in = |random: u8| {
        let (mut id, mut tok) = ([0u8; 32], [0u8; 32]);
        session_hex(&auth.login(token, 1_000, || Some([random; 16])).ok()?, &mut id);
        csrf_token(core::str::from_utf8(&id).ok(), &mut tok);
        Some((id, tok))
    };
    let (Some((id1, tok1)), Some((id2, tok2))) = (sign_in(0x51), sign_in(0x52)) else { return false };
    let [s1, c1, s2, c2] = [&id1, &tok1, &id2, &tok2].map(|b| core::str::from_utf8(b).unwrap_or(""));
    fn at<'a>(s: &'a str, c: &'a str) -> Ctx<'a> {
        Ctx { session: Some(s), origin: "https://10.99.0.1", host: "10.99.0.1", csrf: c, now_ms: 1_000 }
    }
    let ticket = |s: &str, c: &str, n: &str, random: u8| {
        let mut q = [0u8; 32];
        q[..5].copy_from_slice(b"name=");
        q[5..5 + n.len()].copy_from_slice(n.as_bytes());
        open(&at(s, c), &q[..5 + n.len()], || Some([random; 16])).map(|r| r.1)
    };
    ok &= ticket(s1, c1, "app-web", 0xa1) == Ok([0xa1; 16]) && ticket(s1, c1, "app-web", 0xa2) == Ok([0xa1; 16]) && ticket(s2, c2, "app-web", 0xb1) == Ok([0xb1; 16]);
    ok &= ticket(s1, c1, "app-b", 0xa3) == Err(NO_PAGE) && ticket(s1, c1, "app-x", 0xa3) == Err(NO_PAGE) && ticket(s1, c2, "app-web", 0xa3) == Err("csrf");
    ok &= open(&Ctx { origin: "null", ..at(s1, c1) }, b"name=app-web", || Some([0xa3; 16])) == Err("origin");
    row("Mission Control gets an address for a program with a page, one for each sign-in; no other page gets any", ok);

    // a request as it comes over the wire, and the answer: status, head, body
    struct Got<'a>(u16, &'a str, &'a [u8]);
    static mut HEAD: [u8; crate::http::HEAD_MAX] = [0; crate::http::HEAD_MAX];
    fn wire<'a>(auth: &Auth, out: &'a mut [u8], parts: &[&str]) -> Got<'a> {
        let (mut r, mut n) = ([0u8; 2048], 0);
        for p in parts {
            r[n..n + p.len()].copy_from_slice(p.as_bytes());
            n += p.len();
        }
        // SAFETY: core 0, and the answer before is gone
        let head = unsafe { &mut *core::ptr::addr_of_mut!(HEAD) };
        let Ok(q) = crate::http::parse(&r[..n]) else { return Got(0, "", &[]) };
        let (h, b) = page(&q, web::dest(&r[..n]), auth, 1_000, head, out);
        let h = core::str::from_utf8(&head[..h]).unwrap_or("");
        Got(h.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0), h, &out[..b])
    }
    const A1: &str = "/app/app-web/a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    const FRAME: &str = " HTTP/1.1\r\nHost: 10.99.0.1\r\nCookie: hq_session=00\r\nSec-Fetch-Dest: iframe\r\n\r\n";
    let g = wire(&auth, out, &["GET ", A1, "/", FRAME]);
    let mut ok = g.0 == 200 && g.2 == b"<h1>Hello</h1>" && g.1.contains("sandbox allow-scripts allow-forms; default-src https://10.99.0.1/app/app-web/a1a1") && !g.1.contains("Set-Cookie") && g.1.ends_with("\r\n\r\n");
    let g = wire(&auth, out, &["GET ", A1, "/echo/a?b=1", FRAME]);
    ok &= g.0 == 200 && g.2 == b"G/echo/a?b=1";
    let g = wire(&auth, out, &["POST ", A1, "/echo HTTP/1.1\r\nHost: 10.99.0.1\r\nOrigin: null\r\nX-HQ-CSRF: secret\r\nSec-Fetch-Dest: empty\r\nContent-Length: 7\r\n\r\nname=ab"]);
    ok &= g.0 == 200 && g.2 == b"P/echoname=ab";
    row("the page comes in the frame, and the program sees the method, its own path and the body, nothing else", ok);
    let g = wire(&auth, out, &["GET ", A1, "/big", FRAME]);
    let mut ok = g.0 == 200 && g.2.len() == 8192 && g.2.iter().all(|b| *b == b'x') && g.1.contains("Content-Length: 8192\r\n");
    let g = wire(&auth, out, &["GET ", A1, "/nothing", FRAME]);
    ok &= g.0 == 404 && g.2.is_empty() && g.1.contains("sandbox allow-scripts");
    row("an answer of 8 KiB comes in five pieces and leaves as one; the program may say that there is nothing", ok);

    let mut ok = true;
    for q in [
        ["GET ", A1, "/ HTTP/1.1\r\nHost: 10.99.0.1\r\nSec-Fetch-Dest: document\r\n\r\n"],
        ["GET ", A1, "/ HTTP/1.1\r\nHost: 10.99.0.1\r\n\r\n"],
        ["GET ", A1, "/ HTTP/1.1\r\nHost: 10.99.0.1\r\nSec-Fetch-Dest: iframe\r\nSec-Fetch-Dest: iframe\r\n\r\n"],
    ] {
        let g = wire(&auth, out, &q);
        ok &= g.0 == 403 && g.2 == OUTSIDE.1.as_bytes() && g.1.contains("sandbox; default-src 'none'");
    }
    row("opened as a page of its own, or by something that does not say what it is: refused", ok);
    let mut ok = true;
    for path in ["/app/app-web/a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2/", "/app/app-b/a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1/", "/app/app-web/", "/app/app-web/a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", "/app/"] {
        ok &= wire(&auth, out, &["GET ", path, FRAME]).0 == 404;
    }
    ok &= wire(&auth, out, &["PUT ", A1, "/", FRAME]).0 == 405;
    row("a ticket that was never given, one of another program, half an address, another method: refused", ok);

    // the program breaks the rules: nothing of it reaches the browser, and it starts again
    let journal = crate::superv::swap(hal::superv::Journal::new()); // the faults to come are the test's own
    let mut ok = true;
    for path in ["/over", "/status", "/short", "/long", "/panic"] {
        let g = wire(&auth, out, &["GET ", A1, path, FRAME]);
        ok &= g.0 == 502 && g.2 == BROKEN.1.as_bytes();
        if let Some((p, _)) = appsapi::web_program(&w) {
            p.no_wait(); // not the wait between two starts, which `[P-app-host]` shows
        }
    }
    let g = wire(&auth, out, &["GET ", A1, "/", FRAME]);
    ok &= g.0 == 200 && g.2.len() == 14;
    let _ = crate::superv::swap(journal);
    row("more than its right, a status nobody knows, a wrong length, a fault: no answer of the program leaves", ok);

    let over = appsapi::submit(&at(s2, c2), b"op=off&name=app-web", &mut auth).is_ok();
    let mut ok = over && wire(&auth, out, &["GET ", A1, "/", FRAME]).0 == 404 && tickets().whose(&w, &[0xa1; 16]).is_none();
    ok &= appsapi::submit(&at(s2, c2), b"op=on&name=app-web&owner_key=owner-key-for-the-page-test", &mut auth).is_ok() && wire(&auth, out, &["GET ", A1, "/", FRAME]).0 == 404;
    ok &= ticket(s1, c1, "app-web", 0xa1) == Ok([0xa1; 16]) && wire(&auth, out, &["GET ", A1, "/", FRAME]).0 == 200;
    let _ = auth.logout(Some(s1), false, 1_000);
    ok &= wire(&auth, out, &["GET ", A1, "/", FRAME]).0 == 404 && tickets().whose(&w, &[0xa1; 16]).is_none();
    row("the page ends when the owner stops the program or signs out", ok);
    good &= appsapi::over() && used() == before;
    crate::actions::reset();
    // SAFETY: as above
    unsafe { *core::ptr::addr_of_mut!(TICKETS) = Tickets::new() };
    kprint!(" [P-app-web] {} — ADR 0095 D3: a program shows its page inside Mission Control and is a stranger there; the kernel writes the head and takes out the session\n", if good { "PASS" } else { "FAIL" });
    good
}
