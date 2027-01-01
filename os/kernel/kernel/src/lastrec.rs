// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0092 D8 (bench feature `actlog`): who did what, kept across restarts. The rings are the crate `heqk-actlog`; this
//! module gives them a place on the data partition, a key of this device, and what `crate::access` sees.
//!
//! - **An act is on the record before it is done.** `before` runs ahead of the handler, `after` writes its outcome.
//! - **The record never stops the owner.** When the store does not take an entry, the act still runs and
//!   `GET /api/access/log` says `"state":"failing"`.
//! - **Two rings:** what signed-in people do, and what strangers are refused (written once a minute, so guessing neither wears
//!   out the store nor pushes out the first ring).
//! - **Numbers only.** `ACTIONS` keeps its meaning for as long as entries are kept: numbers are only added.
//! - **Nothing expires yet:** entries are deleted by age only with a clock two sources agree on, and there is none today.

use crate::http::Req;
use crate::mcstate::{JsonBuf, McState};
use core::fmt::Write as _;
use hal::access::{Act, What, WHAT_NAMES};
use hal::BlockDev;
use heqk_actlog::{self as al, Opened, Ring, Ticket, Time, BLOCK};
macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

/// ADR 0092: records of who did what are kept for one year.
const KEEP_SECS: u64 = 365 * 86_400;
/// A torn write may hurt this many blocks: 64 KiB.
const APART: u32 = 128;
/// The two rings' shares of `datavol::LASTING`.
const PEOPLE: (u64, u32) = (0, 2048);
const REFUSED: (u64, u32) = (2048, 1024);
const _: () = assert!(PEOPLE.1 as u64 + REFUSED.1 as u64 == crate::datavol::LASTING.1);
/// The only user there is today, by the graph's number too.
const OWNER: u64 = 0;

// The numbers of `What` are in the store: they may not move.
const _: () = assert!(What::SignedIn as u8 == 0 && What::SignedOut as u8 == 1 && What::KeyRefused as u8 == 3 && What::Slowed as u8 == 4 && What::Denied as u8 == 5 && What::Changed as u8 == 6);

/// What was done, by number. 1 to 15 are the evidence graph's (`neuro_core::accesstab::D_*`). Only add.
const ACTIONS: [(u16, &str); 20] = [
    (0, "none"), (1, "acknowledge"), (2, "block"), (3, "isolate"), (4, "allow"), (5, "pause"), (6, "revoke"), (7, "rule"), (8, "setting"), (9, "update"),
    (12, "key"), (13, "end_session"), (14, "restart"), (15, "factory_reset"), (64, "shell"), (65, "planner"), (66, "upload"), (67, "label"), (68, "erase_device"), (OTHER, "other"),
];
/// A change this table does not know: recorded all the same.
const OTHER: u16 = 255;
fn action_name(n: u16) -> &'static str {
    ACTIONS.iter().find(|a| a.0 == n).map_or("other", |a| a.1)
}

/// What this request is about to do; `None`: nothing worth an entry (it reads, or it is one of an upload's many pieces).
fn action(req: &Req) -> Option<(u16, u32)> {
    if !req.post || !req.path.starts_with("/api/") || matches!(req.path, "/api/login" | "/api/upload/chunk") || cfg!(feature = "apps") && req.path == "/api/apps/chunk" || cfg!(feature = "visitors") && req.path == "/api/site/chunk" {
        return None;
    }
    let (mut kb, mut tb) = ([0u8; 192], [0u8; 192]);
    // a plan only reads. If the answer says that something was changed all the same, `after` writes the entry
    if matches!(req.path, "/api/owner-rules" | "/api/owner-rules/revoke-all" | "/api/new-devices") && crate::httpreq::form_get(req.body, "dry_run", &mut kb) == Some("1") {
        return None;
    }
    Some(match req.path {
        "/api/logout" => (13, 0),
        "/api/actions" => {
            let target = crate::httpreq::form_get(req.body, "target", &mut tb).and_then(crate::actionapi::ipv4).unwrap_or(0);
            let kind = crate::httpreq::form_get(req.body, "kind", &mut kb).unwrap_or("");
            (match kind { "ack" => 1, "hold_ip" => 2, "isolate" => 3, "shield_allow" => 4, "shield_pause" => 5, _ => OTHER }, target)
        }
        "/api/actions/revoke" => (6, 0),
        "/api/owner-rules" | "/api/owner-rules/revoke-all" => (7, 0),
        "/api/config/confirm" | "/api/config/rollback" | "/api/new-devices" | "/api/alert-hook" | "/api/wifi/calibrate" => (8, 0),
        "/api/upload/activate" | "/api/upload/rollback" | "/api/upload/revert" => (9, 0),
        "/api/owner-key" | "/api/anchor/enroll" | "/api/anchor/rotate" => (12, 0),
        "/api/reboot" => (14, 0),
        "/api/factory-reset" => (15, 0),
        "/api/graph/label" => (67, 0),
        "/api/graph/forget" => (68, 0),
        #[cfg(feature = "hsh")]
        "/api/hsh" => (shell(req.body)?, 0),
        p if p.starts_with("/api/upload/") => (66, 0),
        p if p.starts_with("/api/planner/") => (65, 0),
        _ => (OTHER, 0),
    })
}
/// A shell line by its first word. Most lines only read; a privileged one that is not listed is recorded by `after`.
#[cfg(feature = "hsh")]
fn shell(body: &[u8]) -> Option<u16> {
    let line = body.split(|&b| b == b'\n' || b == b'\r').next().unwrap_or(b"");
    let mut words = [0u8; 64];
    let n = crate::hsh::journal_words(line, &mut words);
    match words[..n].split(|&b| b == b' ').next()? {
        b"config" => Some(8),
        b"upload" | b"image" | b"ota" => Some(9),
        b"anchor" => Some(12),
        _ => None,
    }
}

/// The store of one ring: `n` blocks from `lo` of the device in `DEV`.
struct Disk {
    lo: u64,
    n: u32,
}
/// The last write did not reach the store. Only a write that does clears it.
static mut FAILING: bool = false;
static mut DEV: Option<&'static mut dyn BlockDev> = None;
fn dev() -> Option<&'static mut dyn BlockDev> {
    // SAFETY: Mission Control runs on one core; the reference lives for one block.
    unsafe { (*core::ptr::addr_of_mut!(DEV)).as_deref_mut() }
}
impl al::Store for Disk {
    fn blocks(&self) -> u32 {
        self.n
    }
    fn read(&mut self, block: u32, out: &mut [u8; BLOCK]) -> bool {
        block < self.n && dev().is_some_and(|d| d.read_block(self.lo + block as u64, out).is_ok())
    }
    fn write(&mut self, block: u32, data: &[u8; BLOCK]) -> bool {
        let mut back = [0u8; BLOCK];
        let ok = block < self.n
            && dev().is_some_and(|d| d.write_block(self.lo + block as u64, data).is_ok() && d.read_block(self.lo + block as u64, &mut back).is_ok())
            && back == *data;
        // SAFETY: as for `DEV`.
        let failing = unsafe { &mut *core::ptr::addr_of_mut!(FAILING) };
        if *failing == ok {
            *failing = !ok;
            kprint!(" [ACTLOG] {}\n", if ok { "the store takes entries again" } else { "the store does NOT take entries: acts run without a lasting record" });
        }
        ok
    }
}

struct Rec {
    people: Ring<Disk>,
    refused: Ring<Disk>,
    /// The newest page of a ring was gone at the start, and it was no power cut.
    damaged: bool,
}
static mut REC: Option<Rec> = None;
fn rec() -> Option<&'static mut Rec> {
    // SAFETY: as for `DEV`; no reference is kept across a request.
    unsafe { (*core::ptr::addr_of_mut!(REC)).as_mut() }
}

/// Where the rings are and their key. Kept, because the store may answer only later.
struct Place {
    lo: u64,
    secret: [u8; 32],
    shares: ((u64, u32), (u64, u32)),
    /// Uptime in seconds of the next try, and the wait after that one.
    again: u64,
    wait: u64,
}
static mut PLACE: Option<Place> = None;
fn place() -> Option<&'static mut Place> {
    // SAFETY: as for `DEV`.
    unsafe { (*core::ptr::addr_of_mut!(PLACE)).as_mut() }
}

fn open(d: &'static mut dyn BlockDev, lo: u64, srk: &[u8; 32], shares: ((u64, u32), (u64, u32))) -> Option<(Opened, Opened)> {
    let prk = boot_abi::kdf::hkdf_extract(b"HQ-actlog-v1", srk);
    // SAFETY: at boot, before Mission Control answers.
    unsafe {
        DEV = Some(d);
        REC = None;
        PLACE = Some(Place { lo, secret: boot_abi::kdf::hkdf_expand32(&prk, b"actlog"), shares, again: 0, wait: 5 });
    }
    open_rings()
}
/// `None`: a block could not be read. Nothing was written, and nothing may be erased because of it: `flush` tries again.
fn open_rings() -> Option<(Opened, Opened)> {
    let p = place()?;
    let ring = |(at, n): (u64, u32), id| Ring::open(Disk { lo: p.lo + at, n }, &p.secret, id, APART);
    let (people, a) = ring(p.shares.0, *b"heqk-actlog-own1")?;
    let (refused, b) = ring(p.shares.1, *b"heqk-actlog-ref1")?;
    // SAFETY: as for `DEV`.
    unsafe { REC = Some(Rec { people, refused, damaged: a == Opened::Damaged || b == Opened::Damaged }) }
    Some((a, b))
}

/// At boot, on its own eMMC handle that may write `datavol::LASTING` only. No device key or no data partition: no record. It
/// reads the whole place once; the line says how long that took.
#[cfg(feature = "appersist")]
pub fn install() {
    static mut EMMC: Option<arch_aarch64::emmc::Emmc> = None;
    let from = crate::clock::ticks();
    let opened = (|| {
        let srk = crate::seal_srk()?;
        let mut d = arch_aarch64::emmc::Emmc::probe().ok()?;
        let mut mbr = [0u8; 512];
        d.read_block(0, &mut mbr).ok()?;
        let dv = crate::datavol::DataVol::from_mbr(&mbr)?;
        let ((lo, hi), (blo, bhi)) = (dv.lasting(), dv.bounds());
        d.set_data_volume(blo, bhi);
        if d.arm_write_window(lo, hi) != (lo, hi) {
            return None;
        }
        // SAFETY: called once, at boot.
        open(unsafe { (*core::ptr::addr_of_mut!(EMMC)).insert(d) }, lo, &srk, (PEOPLE, REFUSED))
    })();
    let ms = crate::clock::ticks().wrapping_sub(from) * 1000 / crate::clock::freq().max(1);
    match opened {
        Some((a, b)) => kprint!(" [ACTLOG] who did what: signed-in people {:?}, refused {:?} ({} ms)\n", a, b, ms),
        None if place().is_some() => kprint!(" [ACTLOG] who did what: a block could not be read, trying again; until then acts run without a lasting record\n"),
        None => kprint!(" [ACTLOG] who did what: not kept (no device key or no data partition)\n"),
    }
}

fn time(st: &McState, now_ms: u64) -> Time {
    let up = now_ms / 1000;
    let clock = st.epoch_at_ms(now_ms) / 1000;
    // one time server alone is not trusted: whoever forges it could make a year pass
    Time { up, clock: if clock == 0 { up } else { clock }, trusted: false }
}
fn entry(what: What, (action, target): (u16, u32), session: [u8; 4], peer: u32) -> al::Act {
    let mut address = [0u8; 16];
    if peer != 0 {
        address[10..12].copy_from_slice(&[0xff, 0xff]);
        address[12..].copy_from_slice(&peer.to_be_bytes());
    }
    al::Act { what: what as u8, action, target, reason: 0, user: (session != [0; 4]).then_some(OWNER), session, address }
}

impl Rec {
    fn begin(&mut self, a: al::Act, t: Time) -> Option<Ticket> {
        self.people.begin(a, t).map_or_else(|e| e.0, Some)
    }
    fn end(&mut self, k: Option<Ticket>, done: bool, t: Time) {
        if let Some(k) = k {
            let _ = self.people.end(k, done, t); // `false`: `tick` tries again
        }
    }
}

/// Ahead of the handler: a signed-in person is about to do this.
pub fn before(req: &Req, st: &McState, session: [u8; 4], now_ms: u64) -> Option<Ticket> {
    let a = action(req).filter(|_| session != [0; 4])?;
    let what = if a.0 == 13 { What::SignedOut } else { What::Changed };
    rec()?.begin(entry(what, a, session, u32::from_be_bytes(req.peer)), time(st, now_ms))
}

/// After it: what became of it. `act`: as the access record has it; `None`: it only read.
pub fn after(k: Option<Ticket>, req: &Req, act: Option<&Act>, st: &McState, now_ms: u64) {
    let (Some(r), t) = (rec(), time(st, now_ms)) else { return };
    let done = act.is_none_or(|a| matches!(a.what, What::Changed | What::SignedIn | What::SignedOut));
    if k.is_some() {
        return r.end(k, done, t);
    }
    let Some(a) = act else { return };
    let e = entry(a.what, action(req).unwrap_or((if req.path == "/api/hsh" { 64 } else { 0 }, 0)), a.session, a.peer);
    if a.session == [0; 4] {
        let _ = r.refused.note(e, t);
    } else if done && req.path != "/api/upload/chunk" && !(cfg!(feature = "apps") && req.path == "/api/apps/chunk") && !(cfg!(feature = "visitors") && req.path == "/api/site/chunk") {
        // a sign-in, or a privileged shell line `shell` does not list: known only now
        let k = r.begin(e, t);
        r.end(k, true, t);
    } else if !done {
        let _ = r.people.note(e, t);
    }
}

/// From the serving loop: writes what was noted, once a minute.
#[cfg_attr(not(feature = "mcserve"), allow(dead_code))]
pub fn tick(st: &McState, now_ms: u64) {
    static mut NEXT: u64 = 0;
    // SAFETY: as for `DEV`.
    let next = unsafe { &mut *core::ptr::addr_of_mut!(NEXT) };
    if now_ms >= *next {
        *next = now_ms + 5_000;
        flush(time(st, now_ms));
    }
}
fn flush(t: Time) {
    if let (None, Some(p)) = (rec(), place()) {
        if t.up < p.again {
            return;
        }
        (p.again, p.wait) = (t.up + p.wait, (p.wait * 2).min(320));
        if let Some((a, b)) = open_rings() {
            kprint!(" [ACTLOG] who did what: opened now, signed-in people {:?}, refused {:?}\n", a, b);
        }
    }
    if let Some(r) = rec() {
        let _ = (r.people.tick(t, Some(KEEP_SECS)), r.refused.tick(t, Some(KEEP_SECS)));
    }
}

/// `state`: `ok`; `failing`: the store takes no entries; `unreadable`: it could not be read yet; `off`: this device has no place
/// for it. Except for `ok`, acts run without a lasting record.
/// `GET /api/access/log?ring=refused&page=N&pages=1..8`: the newest page first, entries newest first. `older`: the next page to ask for.
pub fn render(w: &mut JsonBuf, query: &str) {
    let mut b = [0u8; 96];
    let refused = crate::httpreq::query_str(query, "ring", &mut b) == Some("refused");
    let Some(r) = rec() else {
        let state = if place().is_some() { "unreadable" } else { "off" };
        let _ = write!(w, "{{\"state\":\"{}\",\"entries\":[]}}", state);
        return;
    };
    let (state, damaged) = (if unsafe { FAILING } { "failing" } else { "ok" }, r.damaged);
    let ring = if refused { &mut r.refused } else { &mut r.people };
    let win = ring.window();
    let from = crate::httpreq::query_u32(query, "page").map_or(win.newest, |p| win.newest.min(p as u64));
    let pages = crate::httpreq::query_u32(query, "pages").unwrap_or(4).clamp(1, 8) as u64;
    let to = from.saturating_sub(pages - 1).max(win.oldest);
    let _ = write!(w, "{{\"state\":\"{}\",\"damaged_at_start\":{},\"pages\":{{\"oldest\":{},\"newest\":{},\"gone\":{}}},\"not_recorded\":{},\"entries\":[", state, damaged, win.oldest, win.newest, win.gone, win.lost);
    let (mut first, mut missing) = (true, 0);
    for n in (to..=from).rev() {
        let Some(p) = ring.page(n) else { missing += 1; continue };
        for (i, e) in p.entries().rev() {
            w.raw(if core::mem::take(&mut first) { "" } else { "," });
            one(w, i, e);
        }
    }
    let _ = write!(w, "],\"pages_missing\":{},\"older\":", missing);
    let _ = if to > win.oldest && from >= win.oldest { write!(w, "{}}}", to - 1) } else { write!(w, "null}}") };
}
fn one(w: &mut JsonBuf, n: u64, e: &al::Entry) {
    let (a, ip) = (&e.act, |w: &mut JsonBuf, b: [u8; 4]| {
        let _ = if b == [0; 4] { write!(w, "null") } else { write!(w, "\"{}.{}.{}.{}\"", b[0], b[1], b[2], b[3]) };
    });
    let _ = write!(w, "{{\"n\":{},", n);
    if a.what == al::OUTCOME {
        // the outcome of an entry whose page was already closed
        let _ = write!(w, "\"what\":\"outcome\",\"of\":{}", a.user.unwrap_or(0));
    } else {
        let _ = write!(w, "\"what\":\"{}\",\"action\":\"{}\",\"target\":", WHAT_NAMES.get(a.what as usize).unwrap_or(&"other"), action_name(a.action));
        ip(w, a.target.to_be_bytes());
        let _ = match a.user {
            Some(OWNER) => write!(w, ",\"user\":\"owner\""),
            Some(u) => write!(w, ",\"user\":{}", u),
            None => write!(w, ",\"user\":null"),
        };
        let _ = write!(w, ",\"session\":\"{:08x}\",\"src_ip\":", u32::from_be_bytes(a.session));
        ip(w, [a.address[12], a.address[13], a.address[14], a.address[15]]);
    }
    let _ = write!(w, ",\"first\":{},\"last\":{},\"clock_confirmed\":{},\"begun\":{},\"done\":{},\"failed\":{}}}", e.first, e.first.saturating_add(e.span as u64), e.trusted, e.begun, e.done, e.failed);
}

/// `[P-actlog]`: real requests through `access::serve` onto a store in memory.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    use crate::mcauth::{self, Auth};
    const N: usize = 2 * APART as usize + 8;
    static mut MEM: [[u8; 512]; 2 * N] = [[0; 512]; 2 * N];
    static mut FAIL: bool = false;
    static mut BLIND: bool = false;
    static mut WRITES: u32 = 0;
    struct Mem;
    impl BlockDev for Mem {
        fn block_count(&self) -> u64 {
            2 * N as u64
        }
        fn read_block(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
            if unsafe { BLIND } && lba == 2 * APART as u64 + 1 {
                return Err(hal::BlockErr::Io);
            }
            *out = *unsafe { &*core::ptr::addr_of!(MEM) }.get(lba as usize).ok_or(hal::BlockErr::OutOfRange)?;
            Ok(())
        }
        fn write_block(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), hal::BlockErr> {
            if unsafe { FAIL } {
                return Err(hal::BlockErr::Io);
            }
            *unsafe { &mut *core::ptr::addr_of_mut!(MEM) }.get_mut(lba as usize).ok_or(hal::BlockErr::OutOfRange)? = *data;
            unsafe { WRITES += 1 }
            Ok(())
        }
    }
    static mut DISK: Mem = Mem;
    static mut SCR: [u8; 32 * 1024] = [0; 32 * 1024];
    static mut OUT: [u8; 16 * 1024] = [0; 16 * 1024];
    static mut ST: McState = McState::new();
    // SAFETY: the boot self-tests run one after the other on one core.
    let (scr, out, st) = unsafe { (&mut *core::ptr::addr_of_mut!(SCR), &mut *core::ptr::addr_of_mut!(OUT), &mut *core::ptr::addr_of_mut!(ST)) };
    let start = || open(unsafe { &mut *core::ptr::addr_of_mut!(DISK) }, 0, &[0x5a; 32], ((0, N as u32), (N as u64, N as u32)));
    let writes = || unsafe { WRITES };
    let fresh = start() == Some((Opened::Empty, Opened::Empty));

    let (token, salt) = (b"hq-owner-selftest-token", [9u8; 16]);
    let mut auth = Auth::new(Some(mcauth::Owner::plain(salt, mcauth::verifier_for(&salt, token))));
    const ME: [u8; 4] = [10, 99, 0, 7];
    let mut ask = |raw: &[u8], peer: [u8; 4], now: u64| -> u16 {
        let Ok(mut r) = crate::http::parse(raw) else { return 0 };
        r.peer = peer;
        crate::access::serve(&r, st, &mut auth, now, || Some([0x5a; 16]), &mut scr[..]).status
    };
    const S: &str = "Cookie: hq_session=5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\r\n";
    let last = |refused: bool| {
        let r = rec().unwrap();
        let ring = if refused { &mut r.refused } else { &mut r.people };
        let p = ring.page(ring.window().newest);
        p.and_then(|p| p.entries().last().map(|(_, e)| *e))
    };
    let is = |e: Option<al::Entry>, what: What, action: u16, n: (u16, u16, u16)| e.is_some_and(|e| (e.act.what, e.act.action, (e.begun, e.done, e.failed)) == (what as u8, action, n));

    // the owner signs in: on the store at once
    let signed = ask(b"POST /api/login HTTP/1.1\r\nContent-Length: 29\r\n\r\ntoken=hq-owner-selftest-token", ME, 1000) == 303 && is(last(false), What::SignedIn, 0, (1, 1, 0)) && writes() == 2;
    // reading writes nothing
    let mut line = [0u8; 256];
    let mut req = |head: &str, body: &str| {
        let mut w = JsonBuf::new(&mut line[..]);
        let _ = write!(w, "{} HTTP/1.1\r\n{}Content-Length: {}\r\n\r\n{}", head, S, body.len(), body);
        let n = w.len;
        (line, n)
    };
    let (b, n) = req("GET /api/detections", "");
    let quiet = (0..5).all(|k| ask(&b[..n], ME, 1100 + k) == 200) && writes() == 2;
    // a change without the session's token is refused: begun, not done, with its target
    let (b, n) = req("POST /api/actions", "kind=hold_ip&target=10.99.0.66");
    let refused = ask(&b[..n], ME, 1200) == 403 && is(last(false), What::Changed, 2, (1, 0, 1)) && last(false).is_some_and(|e| e.act.target == 0x0a63_0042);
    // a plan gets no entry, the same request for real does
    let mut acts = |body: &str| {
        let (b, n) = req("POST /api/owner-rules", body);
        crate::http::parse(&b[..n]).ok().and_then(|r| action(&r))
    };
    let plan = acts("op=set&kind=shield_block&target=a.example&dry_run=1").is_none() && acts("op=set&kind=shield_block&target=a.example").is_some_and(|a| a.0 == 7);
    // the power goes while an act runs: after the restart it is there, and its outcome is not known
    let (b, n) = req("POST /api/reboot", "");
    let cut = crate::http::parse(&b[..n]).is_ok_and(|mut r| {
        r.peer = ME;
        before(&r, st, mcauth::session_tag(Some("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a")), 1300).is_some()
    }) && start() == Some((Opened::There, Opened::Empty)) && is(last(false), What::Changed, 14, (1, 0, 0));
    // a stranger's wrong keys: in the other ring, written once a minute
    let w0 = writes();
    let guesses = (0..3).all(|k| ask(b"POST /api/login HTTP/1.1\r\nContent-Length: 11\r\n\r\ntoken=wrong", [10, 99, 0, 8], 1400 + k) == 303) && writes() == w0;
    flush(time(st, 61_000));
    let strangers = guesses && writes() == w0 + 1 && start() == Some((Opened::There, Opened::There)) && is(last(true), What::KeyRefused, 0, (3, 3, 0)) && is(last(false), What::Changed, 14, (1, 0, 0));
    // the store fails: signing out still works, and the record says that it is failing until the store is back
    unsafe { FAIL = true }
    let (b, n) = req("POST /api/logout", "");
    let served = ask(&b[..n], ME, 62_000) == 200 && unsafe { FAILING };
    unsafe { FAIL = false }
    flush(time(st, 200_000));
    let failing = served && unsafe { !FAILING } && start().is_some() && is(last(false), What::SignedOut, 13, (1, 1, 0));
    // one block cannot be read at the start: nothing is written, acts run, and the record goes on when it can be read
    unsafe { BLIND = true }
    let w0 = writes();
    let (b, n) = req("GET /api/access/log", "");
    let mut blind = start().is_none() && ask(b"POST /api/login HTTP/1.1\r\nContent-Length: 29\r\n\r\ntoken=hq-owner-selftest-token", ME, 210_000) == 303 && ask(&b[..n], ME, 210_100) == 200;
    flush(time(st, 211_000));
    blind &= rec().is_none();
    unsafe { BLIND = false }
    flush(time(st, 212_000)); // too early
    blind &= rec().is_none() && writes() == w0;
    flush(time(st, 217_000));
    let blind = blind && is(last(false), What::SignedOut, 13, (1, 1, 0));
    // shown by name, with what cannot be known, and never a secret
    let n = {
        let mut w = JsonBuf::new(&mut out[..]);
        render(&mut w, "");
        if w.overflow { 0 } else { w.len }
    };
    let js = core::str::from_utf8(&out[..n]).unwrap_or("");
    let shown = js.starts_with("{\"state\":\"ok\",\"damaged_at_start\":false,") && js.contains("\"what\":\"changed\",\"action\":\"block\",\"target\":\"10.99.0.66\",\"user\":\"owner\"")
        && js.contains("\"action\":\"restart\"") && js.contains("\"begun\":1,\"done\":0,\"failed\":0}") && js.ends_with("\"pages_missing\":0,\"older\":null}") && !js.contains("selftest-token") && !js.contains("5a5a");
    // SAFETY: as above; nothing of the test stays.
    unsafe {
        REC = None;
        DEV = None;
        PLACE = None;
    }
    let pass = fresh && signed && quiet && refused && plan && cut && strangers && failing && blind && shown;
    arch_aarch64::_print(format_args!(
        " [P-actlog] {} — ADR 0092 D8 who did what, kept across restarts (bench), real requests onto a store in memory: a new store is empty={} | a sign-in is on the store at once={} | reading writes nothing={} | a refused change: begun, not done, with its target={} | the power goes while an act runs: it is there, outcome not known={} | a stranger's three wrong keys: in the other ring, one write a minute={} | the store fails: signing out works, the record says failing, and catches up={} | a block that cannot be read at the start: nothing written, acts run, it goes on later={} | shown by name, no key or cookie={} | a plan gets no entry={}\n",
        if pass { "PASS" } else { "FAIL" }, fresh, signed, quiet, refused, cut, strangers, failing, blind, shown, plan));
    pass
}
