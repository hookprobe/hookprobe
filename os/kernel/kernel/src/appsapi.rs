// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0095 D4 (bench `apps`): the owner's side of installed programs.
//!
//! - `GET /api/apps` shows every program: its state, and of each package the version and the rights. For one that waits it
//!   also gives the hash, which the owner's yes has to name: so nobody agrees to a package that came in after the page was
//!   read.
//! - `POST /api/apps/begin` (`size=<bytes>&sha256=<hex>&owner_key=`), then `POST /api/apps/chunk?id=&off=` with at most
//!   `chunk_max` raw bytes in order, then `POST /api/apps/finish` (`id=`) bring in a package. It stays in memory until both
//!   signatures are good; only then is the disk written. A new beginning takes the place of the one before, and one that
//!   nobody goes on with is forgotten. What comes in gives a program no rights: see `agree`.
//! - `POST /api/apps`, body `op=agree|off|on|remove&name=<program>`: `agree` with `package=<hash>`. What gives a program
//!   rights or deletes something (`agree`, `on`, `remove`) also asks for `owner_key`; stopping one does not. A page that a
//!   program shows can never send this: it has neither the session nor the page's own mark (ADR 0095 D3).
//!
//! Every change that was made is put into the owner journal, without which `recorded` is false.

pub use crate::actionapi::{change, own_page};
use crate::actionapi::Ctx;
use crate::applive::{Fronts, Live, State};
use crate::apps::{NotIn, Why};
use crate::mcstate::JsonBuf;
use hal::appstore::{self as st, Shown, PLACES};
use hal::apps::Refusal;
use hal::BlockDev;

pub const NOT_HERE: &str = "no room for programs on this device";
pub const DISK: &str = "the disk did not answer";
pub const NO_UPLOAD: &str = "no such upload: begin again";
/// So long an upload waits for its next piece.
const IDLE_MS: u64 = 10 * 60 * 1000;

struct Coming {
    id: u64,
    session: [u8; 4],
    size: usize,
    sha: [u8; 32],
    got: usize,
    at_ms: u64,
}

struct Host {
    dev: &'static mut dyn BlockDev,
    start: u64,
    live: Live,
    /// Where a package comes in.
    desk: &'static mut [u8],
    coming: Option<Coming>,
    /// How many uploads have begun: no two have the same number.
    begun: u64,
}
static mut HOST: Option<Host> = None;

/// A program that runs, with what it keeps.
pub struct Running {
    pub program: &'static mut crate::apps::Program,
    kept: &'static mut crate::appsdata::Kept,
    dev: &'static mut dyn BlockDev,
}
impl Running {
    pub fn call(&mut self, cmd: u32, input: &[u8]) -> crate::apps::Answer {
        crate::appsdata::call(self.program, self.kept, &mut *self.dev, cmd, input)
    }
}

/// The running program of this name, and how many KiB of web answer the owner agreed to.
pub fn web_program(name: &[u8; 16]) -> Option<(Running, u32)> {
    let h = host()?;
    let kib = h.live.seen().iter().find(|s| s.name == name && s.state == State::Runs)?.runs?.rights.web_kib;
    let (program, kept) = h.live.running(name).filter(|_| kib > 0)?;
    Some((Running { program, kept, dev: &mut *h.dev }, kib))
}

/// The program that runs and has the right to the one connection, and its package. With several: the first.
#[cfg(feature = "accounts")]
pub fn line_program() -> Option<(Running, [u8; 32])> {
    let h = host()?;
    let (name, hash) = h.live.seen().iter().filter(|s| s.state == State::Runs).find_map(|s| s.runs.filter(|p| p.rights.line > 0).map(|p| (*s.name, p.hash)))?;
    let (program, kept) = h.live.running(&name)?;
    Some((Running { program, kept, dev: &mut *h.dev }, hash))
}

fn host() -> Option<&'static mut Host> {
    // SAFETY: core 0 only, and no function here calls another one that takes it
    unsafe { (*core::ptr::addr_of_mut!(HOST)).as_mut() }
}

/// Start the installed programs from this disk on. The error is only told: the routes are there, and show nothing that runs.
pub fn install(dev: &'static mut dyn BlockDev, start: u64, rooms: [&'static mut [u8]; PLACES], desk: &'static mut [u8], fronts: Fronts, vault: Option<crate::appsdata::Vault>) -> Result<(), st::Refusal> {
    let (live, r) = Live::boot(&mut *dev, start, rooms, fronts, vault);
    // SAFETY: as in `host`
    unsafe { *core::ptr::addr_of_mut!(HOST) = Some(Host { dev, start, live, desk, coming: None, begun: 0 }) };
    r
}

/// How many are installed, and how many of them run.
#[cfg(any(feature = "appersist", feature = "cloud"))]
pub fn count() -> (usize, usize) {
    let of = |s: fn(&State) -> bool| host().map_or(0, |h| h.live.seen().iter().filter(|p| s(&p.state)).count());
    (of(|s| *s != State::Empty), of(|s| *s == State::Runs))
}

/// The device itself: the programs on its own disk, with a handle that writes nowhere else.
#[cfg(feature = "appersist")]
pub fn bring_up() {
    use arch_aarch64::emmc::Emmc;
    const ROOM: usize = hal::workload::MAX_PACKAGE;
    static mut DEV: Option<Emmc> = None;
    static mut ROOMS: [[u8; ROOM]; PLACES] = [[0; ROOM]; PLACES];
    static mut DESK: [u8; ROOM] = [0; ROOM];
    let t = crate::clock::ticks();
    let ready = || {
        let mut dev = Emmc::probe().ok()?;
        let mut mbr = [0u8; 512];
        dev.read_block(0, &mut mbr).ok()?;
        let dv = crate::datavol::DataVol::from_mbr(&mbr)?;
        let ((lo, hi), (from, to)) = (dv.programs()?, dv.bounds());
        // what they keep lies right before them; without room or a device secret, programs that keep something do not start
        let vault = dv.program_data().zip(crate::seal_srk()).map(|((at, _), srk)| crate::appsdata::Vault {
            start: at,
            root: boot_abi::kdf::hkdf_expand32(&boot_abi::kdf::hkdf_extract(b"HQ-app-data-v1", &srk), b"root"),
            random: crate::mcserve::rand16,
        });
        let from_here = vault.map_or(lo, |v| v.start);
        dev.set_data_volume(from, to);
        (dev.arm_write_window(from_here, hi) == (from_here, hi)).then_some((dev, lo, vault))
    };
    let Some((dev, start, vault)) = ready() else {
        arch_aarch64::_print(format_args!(" [APPS] no DataVolume, or no room behind the evidence log: no installed programs\n"));
        return;
    };
    // SAFETY: once, at boot, core 0; nothing else names these four
    let (dev, rooms, desk) = unsafe { ((*core::ptr::addr_of_mut!(DEV)).insert(dev), &mut *core::ptr::addr_of_mut!(ROOMS), &mut *core::ptr::addr_of_mut!(DESK)) };
    let r = install(dev, start, rooms.each_mut().map(|r| &mut r[..]), desk, |_| &[], vault);
    let (installed, running) = count();
    arch_aarch64::_print(format_args!(" [APPS] programs from LBA {}: {} installed, {} running{}, {} ms\n", start, installed, running,
        if r.is_err() { " (their table does not read)" } else { "" }, crate::clock::ticks().wrapping_sub(t) / (crate::clock::freq() / 1000).max(1)));
}

/// The emulator has no disk for programs: they live in memory until it ends. For tests with a real browser.
#[cfg(all(feature = "mcserve", not(any(feature = "appersist", feature = "cm5", feature = "cloud"))))]
pub fn bring_up() {
    use crate::apps::testdisk::{Disk, KEPT, ROOM, SECTORS_KEPT, START};
    static mut SECTORS: [[u8; 512]; SECTORS_KEPT] = [[0; 512]; SECTORS_KEPT];
    static mut DEV: Option<Disk> = None;
    static mut ROOMS: [[u8; ROOM]; PLACES] = [[0; ROOM]; PLACES];
    static mut DESK: [u8; ROOM] = [0; ROOM];
    let vault = crate::appsdata::Vault { start: KEPT, root: [0x5a; 32], random: crate::mcserve::rand16 };
    // on a device the time server sets this one; here the machine's own clock does
    crate::ioc::set_now_unix((crate::mcserve::state().epoch_ms(crate::clock::ticks()) / 1000) as u32);
    // SAFETY: once, at boot, core 0; nothing else names these four
    let (dev, rooms, desk) = unsafe {
        let disk = Disk::new(&mut *core::ptr::addr_of_mut!(SECTORS));
        ((*core::ptr::addr_of_mut!(DEV)).insert(disk), &mut *core::ptr::addr_of_mut!(ROOMS), &mut *core::ptr::addr_of_mut!(DESK))
    };
    let r = install(dev, START, rooms.each_mut().map(|r| &mut r[..]), desk, |_| &[], Some(vault));
    arch_aarch64::_print(format_args!(" [APPS] programs in memory, for tests: {}\n", if r.is_ok() { "ready" } else { "FAIL" }));
}

/// Look after one program.
#[cfg(any(feature = "appersist", all(feature = "mcserve", not(feature = "cm5"))))]
pub fn beat(now_ms: u64) {
    if let Some(h) = host() {
        h.live.beat(&mut *h.dev, now_ms);
    }
}

const NEWER: &str = "it was allowed something under a newer version of HookProbe OS: update the device, or remove the program";

/// Why a program does not run, for people.
fn why(n: NotIn) -> &'static str {
    match n {
        NotIn::Store(st::Refusal::Damaged) => "its package on the disk is damaged",
        NotIn::Store(st::Refusal::Old) => "it is older than a version that already worked here",
        NotIn::Store(st::Refusal::Newer) => NEWER,
        NotIn::Store(st::Refusal::Full) => "all places are taken: remove a program first",
        NotIn::Store(_) => DISK,
        NotIn::Program(Why::Package(Refusal::NotYet(_) | Refusal::TooMuch(_))) => "it asks for a right that this device cannot give",
        NotIn::Program(Why::Signature) => "its package is not signed by HookProbe",
        NotIn::Program(Why::Target | Why::Abi | Why::Window) => "it was made for another device or version",
        NotIn::Program(Why::NoStore) => "this device has no place for what it keeps",
        NotIn::Program(Why::NoFront) => "its data package is missing",
        NotIn::Program(Why::Memory | Why::AllTaken) => "not enough memory",
        NotIn::Program(_) => "its package is not a program for this device",
    }
}

pub fn state(w: &mut JsonBuf, s: State) {
    w.raw(match s {
        State::Empty => "\"gone\"",
        State::Runs => "\"runs\"",
        State::Waits => "\"waits\"",
        State::Off => "\"off\"",
        State::Not(_) => "\"failed\"",
    });
}

pub fn text(name: &[u8; 16]) -> &str {
    core::str::from_utf8(&name[..name.iter().position(|b| *b == 0).unwrap_or(16)]).unwrap_or("?")
}

fn package(w: &mut JsonBuf, p: Option<&Shown>, hash: bool) {
    use core::fmt::Write;
    let Some(p) = p else { return w.raw("null") };
    let _ = write!(w, "{{\"version\":{}", p.version);
    if hash {
        w.raw(",\"package\":\"");
        p.hash.iter().for_each(|b| {
            let _ = write!(w, "{:02x}", b);
        });
        w.raw("\"");
    }
    let r = &p.rights;
    let all = [("io_pages", r.io_pages), ("front_kib", r.front_kib), ("web_kib", r.web_kib), ("store_kib", r.store_kib), ("timer_s", r.timer_s), ("memory_kib", r.memory_kib), ("line", r.line)];
    w.raw(",\"rights\":{");
    for (i, (name, amount)) in all.into_iter().filter(|a| a.1 != 0).enumerate() {
        let _ = write!(w, "{}\"{}\":{}", if i == 0 { "" } else { "," }, name, amount);
    }
    w.raw("}}");
}

/// `GET /api/apps`.
pub fn render(w: &mut JsonBuf) {
    use core::fmt::Write;
    let h = host();
    let _ = write!(w, "{{\"available\":{},\"places\":{},\"apps\":[", h.is_some(), PLACES);
    let mut first = true;
    for s in h.iter().flat_map(|h| h.live.seen()).filter(|s| s.state != State::Empty) {
        w.raw(if first { "{\"name\":" } else { ",{\"name\":" });
        first = false;
        w.string(text(s.name));
        w.raw(",\"state\":");
        state(w, s.state);
        if let State::Not(n) = s.state {
            w.raw(",\"why\":");
            w.string(why(n));
        }
        w.raw(",\"now\":");
        package(w, s.runs, false);
        w.raw(",\"asks\":");
        package(w, s.waits, true);
        w.raw("}");
    }
    w.raw("]}");
}

#[derive(Debug, PartialEq, Eq)]
pub struct Done {
    pub state: State,
    /// It is in the owner journal, where a restart does not lose it.
    pub kept: bool,
}

fn refused(r: st::Refusal) -> &'static str {
    match r {
        st::Refusal::Unknown => "unknown program",
        st::Refusal::Damaged => "its package on the disk is damaged",
        st::Refusal::Newer => NEWER,
        _ => DISK,
    }
}

/// `<name>: <what>` in the owner journal. True: a restart does not lose it.
fn journal(name: &[u8; 16], what: &str, tag: [u8; 4], now_ms: u64) -> bool {
    let mut line = [0u8; 64];
    let (n, s) = (text(name).as_bytes(), what.as_bytes());
    line[..n.len()].copy_from_slice(n);
    line[n.len()..n.len() + 2].copy_from_slice(b": ");
    line[n.len() + 2..][..s.len()].copy_from_slice(s);
    arch_aarch64::_print(format_args!(" [APPS] owner: {}: {}\n", text(name), what));
    crate::ownerapi::audit_artifact("app", 1, &line[..n.len() + 2 + s.len()], tag, now_ms).is_some() && crate::ownerapi::persistent()
}

/// `POST /api/apps/begin`: the number that the pieces have to name.
pub fn begin(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth) -> Result<u64, &'static str> {
    use crate::httpreq::form_get;
    let session = change(c)?;
    let h = host().ok_or(NOT_HERE)?;
    let mut b = [[0u8; 192]; 3];
    let [b0, b1, b2] = &mut b;
    let size: usize = form_get(body, "size", b0).and_then(|v| v.parse().ok()).filter(|n| (1..=h.desk.len()).contains(n)).ok_or("this is too large for a program, or empty")?;
    let sha = crate::mcauth::unhex::<32>(form_get(body, "sha256", b1).unwrap_or("").as_bytes()).ok_or("sha256=<64 hex digits> required")?;
    if !auth.reauth_form(c.session, body, c.now_ms) {
        return Err("re-authentication failed");
    }
    h.begun += 1;
    let mut m = [0u8; 20];
    m[..4].copy_from_slice(&session);
    m[4..12].copy_from_slice(&c.now_ms.to_le_bytes());
    m[12..].copy_from_slice(&h.begun.to_le_bytes());
    let id = u64::from_le_bytes(*boot_abi::sha256::digest(&m).first_chunk().unwrap_or(&[0; 8]));
    h.coming = Some(Coming { id, session, size, sha, got: 0, at_ms: c.now_ms });
    Ok(id)
}

/// The upload with this number, if this session began it and it is not forgotten.
fn mine<'a>(coming: &'a mut Option<Coming>, id: &str, session: [u8; 4], now_ms: u64) -> Result<&'a mut Coming, &'static str> {
    if coming.as_ref().is_some_and(|u| now_ms.saturating_sub(u.at_ms) > IDLE_MS) {
        *coming = None;
    }
    let id = if id.len() == 16 { u64::from_str_radix(id, 16).ok() } else { None };
    coming.as_mut().filter(|u| Some(u.id) == id && u.session == session).ok_or(NO_UPLOAD)
}

/// `POST /api/apps/chunk`: how much is here now.
pub fn chunk(c: &Ctx, query: &str, body: &[u8]) -> Result<usize, &'static str> {
    let session = own_page(c)?;
    let h = host().ok_or(NOT_HERE)?;
    let given = |k: &str| query.split('&').find_map(|kv| kv.strip_prefix(k)).unwrap_or("");
    let u = mine(&mut h.coming, given("id="), session, c.now_ms)?;
    if given("off=").parse() != Ok(u.got) || body.is_empty() || body.len() > u.size - u.got {
        return Err("this piece is not the next one");
    }
    h.desk.get_mut(u.got..u.got + body.len()).ok_or(NO_UPLOAD)?.copy_from_slice(body);
    (u.got, u.at_ms) = (u.got + body.len(), c.now_ms);
    Ok(u.got)
}

/// `POST /api/apps/finish`: check the package and put it on the disk. Whatever comes out, this upload is over.
pub fn finish(c: &Ctx, body: &[u8]) -> Result<([u8; 16], Done), &'static str> {
    let session = change(c)?;
    let h = host().ok_or(NOT_HERE)?;
    let mut b = [0u8; 192];
    mine(&mut h.coming, crate::httpreq::form_get(body, "id", &mut b).unwrap_or(""), session, c.now_ms)?;
    let u = h.coming.take().ok_or(NO_UPLOAD)?;
    let p = h.desk.get(..u.size).filter(|_| u.got == u.size).ok_or("the package is not complete")?;
    if boot_abi::sha256::digest(p) != u.sha {
        return Err("the package did not arrive as it was sent");
    }
    let put = crate::apps::install(&mut *h.dev, h.start, p).map_err(why)?;
    let name = hal::apps::read(p, &crate::apps::MOST).map_err(|r| why(NotIn::Program(Why::Package(r))))?.package.manifest.name;
    let state = h.live.came(&mut *h.dev, &name, put).map_err(refused)?;
    Ok((name, Done { state, kept: journal(&name, if put == st::Put::Runs { "an update came in" } else { "came in, waits for a yes" }, session, c.now_ms) }))
}

/// `POST /api/apps`. The session was checked before; everything else an owner's change needs is checked here.
pub fn submit(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth) -> Result<Done, &'static str> {
    use crate::httpreq::form_get;
    let tag = change(c)?;
    let mut b = [[0u8; 192]; 4];
    let [b0, b1, b2, b3] = &mut b;
    let asked = form_get(body, "name", b1).unwrap_or("");
    let mut name = [0u8; 16];
    // the last byte stays zero, as in a package
    name.get_mut(..asked.len()).filter(|n| (1..16).contains(&n.len())).ok_or("unknown program")?.copy_from_slice(asked.as_bytes());
    let h = host().ok_or(NOT_HERE)?;
    let op = form_get(body, "op", b0).unwrap_or("");
    let said = match op {
        "agree" => "agreed to its rights",
        "on" => "switched on",
        "off" => "switched off",
        "remove" => "removed",
        _ => return Err("op=agree|off|on|remove required"),
    };
    if op != "off" && !auth.reauth_form(c.session, body, c.now_ms) {
        return Err("re-authentication failed");
    }
    match op {
        "agree" => {
            let hash = crate::mcauth::unhex::<32>(form_get(body, "package", b3).unwrap_or("").as_bytes()).ok_or("package=<64 hex digits> required")?;
            let now = h.live.seen().iter().find(|s| *s.name == name && s.state != State::Empty).ok_or("unknown program")?.waits.map(|p| p.hash);
            if now != Some(hash) {
                return Err("another package waits now");
            }
            st::accept(&mut *h.dev, h.start, &name, &hash)
        }
        "remove" => st::remove(&mut *h.dev, h.start, &name),
        _ => st::switch(&mut *h.dev, h.start, &name, op == "off"),
    }
    .map_err(refused)?;
    let state = h.live.again(&mut *h.dev, &name).map_err(refused)?;
    crate::appsweb::stopped(&name); // its page belongs to what ran before
    Ok(Done { state, kept: journal(&name, said, tag, c.now_ms) })
}

/// Tests only: end everything and forget the disk.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
pub fn over() -> bool {
    let ended = host().is_some_and(|h| h.live.end());
    // SAFETY: as in `host`; nothing of it runs any more
    unsafe { *core::ptr::addr_of_mut!(HOST) = None };
    ended
}

/// `[P-app-owner]`: an owner's requests, from the list to the last page given back, over a disk in memory.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
pub fn selftest() -> bool {
    use crate::apps::testdisk::{Disk, ROOM, SECTORS_KEPT, START};
    use crate::mcauth::{session_hex, verifier_for, Auth, Owner};
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }
    static B: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/b.hqw"));
    static B2: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/b2.hqw"));
    static LARGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/large.hqw"));
    static mut SECTORS: [[u8; 512]; SECTORS_KEPT] = [[0; 512]; SECTORS_KEPT];
    static mut ROOMS: [[u8; ROOM]; PLACES] = [[0; ROOM]; PLACES];
    static mut DESK: [u8; ROOM] = [0; ROOM];
    static mut DISK_IN_USE: Option<Disk> = None;
    if B.is_empty() {
        kprint!(" [P-app-owner] SKIP — no signed test packages in this build (HEQK_KEYDIR)\n");
        return true;
    }
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-app-owner] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    crate::actions::reset();
    let token: &[u8] = b"owner-key-for-the-programs-test";
    let mut auth = Auth::new(Some(Owner::plain([9; 16], verifier_for(&[9; 16], token))));
    let mut session = |random: u8| {
        let (mut id, mut tok) = ([0u8; 32], [0u8; 32]);
        session_hex(&auth.login(token, 1_000, || Some([random; 16])).ok()?, &mut id);
        crate::mcauth::csrf_token(core::str::from_utf8(&id).ok(), &mut tok);
        Some((id, tok))
    };
    let (Some((id1, tok1)), Some((id2, tok2))) = (session(0x43), session(0x44)) else { return false };
    let [sess, csrf, sess2, csrf2] = [&id1, &tok1, &id2, &tok2].map(|b| core::str::from_utf8(b).unwrap_or(""));
    let auth = core::cell::RefCell::new(auth);
    let at = |now_ms: u64| Ctx { session: Some(sess), origin: "https://10.99.0.1", host: "10.99.0.1", csrf, now_ms };
    const KEY: &str = "&owner_key=owner-key-for-the-programs-test";
    // a request put together from its parts
    fn join(parts: &[&str]) -> ([u8; 256], usize) {
        let (mut b, mut n) = ([0u8; 256], 0);
        for p in parts {
            b[n..n + p.len()].copy_from_slice(p.as_bytes());
            n += p.len();
        }
        (b, n)
    }
    let post = |c: &Ctx, parts: &[&str]| {
        let (b, n) = join(parts);
        submit(c, &b[..n], &mut auth.borrow_mut())
    };
    fn shows(want: &str) -> bool {
        let mut b = [0u8; 2048];
        let mut w = JsonBuf::new(&mut b);
        render(&mut w);
        let same = !w.overflow && w.bytes() == want.as_bytes();
        if !same {
            arch_aarch64::_print(format_args!("   [P-app-owner] shown: {}\n", core::str::from_utf8(w.bytes()).unwrap_or("?")));
        }
        same
    }
    let used = || (arch_aarch64::framefree::stats().in_use, crate::apps::lost(), crate::apps::memory_used());
    let before = used();
    const NONE: &str = "{\"available\":true,\"places\":4,\"apps\":[]}";

    let mut ok = shows("{\"available\":false,\"places\":4,\"apps\":[]}") && post(&at(1_000), &["op=off&name=app-b"]) == Err(NOT_HERE);
    // SAFETY: at boot, core 0, this function only
    let disk = unsafe { (*core::ptr::addr_of_mut!(DISK_IN_USE)).insert(Disk::new(&mut *core::ptr::addr_of_mut!(SECTORS))) };
    let rooms = unsafe { &mut *core::ptr::addr_of_mut!(ROOMS) }.each_mut().map(|r| &mut r[..]);
    let desk = unsafe { &mut *core::ptr::addr_of_mut!(DESK) };
    ok &= install(disk, START, rooms, desk, |_| &[], None).is_ok() && shows(NONE);
    row("without a place for programs the page says so; an empty one is an empty list", ok);

    let hash = |p: &[u8]| hex(&boot_abi::sha256::digest(p));
    let (hb, hl) = (hash(B), hash(LARGE));
    let (hb, hl) = (core::str::from_utf8(&hb).unwrap_or(""), core::str::from_utf8(&hl).unwrap_or(""));
    // an upload the way a browser does it: begin, the pieces, finish
    fn hex(b: &[u8]) -> [u8; 64] {
        let mut o = [0u8; 64];
        for (o, d) in o.chunks_exact_mut(2).zip(b) {
            (o[0], o[1]) = (b"0123456789abcdef"[*d as usize >> 4], b"0123456789abcdef"[*d as usize & 15]);
        }
        o
    }
    let start = |c: &Ctx, size: &str, sha: &str, key: &str| {
        let (b, n) = join(&["size=", size, "&sha256=", sha, key]);
        begin(c, &b[..n], &mut auth.borrow_mut())
    };
    let decimal = |n: usize, o: &mut [u8; 8]| {
        let (mut n, mut at) = (n, 8);
        while at == 8 || n > 0 {
            at -= 1;
            (o[at], n) = (b'0' + (n % 10) as u8, n / 10);
        }
        at
    };
    let piece = |c: &Ctx, id: u64, off: usize, bytes: &[u8]| {
        let (h, mut d) = (hex(&id.to_be_bytes()), [0u8; 8]);
        let at = decimal(off, &mut d);
        let (q, n) = join(&["id=", core::str::from_utf8(&h[..16]).unwrap_or(""), "&off=", core::str::from_utf8(&d[at..]).unwrap_or("")]);
        chunk(c, core::str::from_utf8(&q[..n]).unwrap_or(""), bytes)
    };
    let end = |c: &Ctx, id: u64| {
        let h = hex(&id.to_be_bytes());
        let (b, n) = join(&["id=", core::str::from_utf8(&h[..16]).unwrap_or("")]);
        finish(c, &b[..n])
    };
    let open = |c: &Ctx, p: &[u8]| {
        let (h, mut d) = (hash(p), [0u8; 8]);
        let at = decimal(p.len(), &mut d);
        start(c, core::str::from_utf8(&d[at..]).unwrap_or(""), core::str::from_utf8(&h).unwrap_or(""), KEY)
    };
    let send = |c: &Ctx, id: u64, p: &[u8]| p.chunks(crate::httpreq::UPLOAD_CHUNK_MAX).enumerate().all(|(k, b)| piece(c, id, k * crate::httpreq::UPLOAD_CHUNK_MAX, b) == Ok(k * crate::httpreq::UPLOAD_CHUNK_MAX + b.len()));
    let bring_at = |now: u64, p: &[u8], n: &[u8]| {
        let c = at(now);
        let id = open(&c, p).ok()?;
        let (name, done) = send(&c, id, p).then(|| end(&c, id).ok())??;
        (text(&name).as_bytes() == n).then_some(done.state)
    };

    let c = at(100_000);
    ok = start(&c, "2000", hb, "") == Err("re-authentication failed") && start(&c, "0", hb, KEY).is_err() && start(&c, "9999999", hb, KEY).is_err() && start(&c, "2000", "12", KEY).is_err();
    ok &= start(&Ctx { origin: "https://evil.example", ..at(100_000) }, "2000", hb, KEY) == Err("origin") && piece(&c, 1, 0, B) == Err(NO_UPLOAD);
    let old = open(&c, B).unwrap_or(0);
    let id = open(&c, B).unwrap_or(0);
    ok &= old != id && piece(&c, old, 0, &B[..100]) == Err(NO_UPLOAD) && piece(&c, id, 0, &B[..100]) == Ok(100);
    ok &= piece(&c, id, 0, &B[..100]).is_err() && piece(&c, id, 200, &B[..100]).is_err() && piece(&c, id, 100, &[]).is_err() && piece(&c, id, 100, B).is_err();
    let other = Ctx { session: Some(sess2), csrf: csrf2, ..at(100_000) };
    ok &= piece(&other, id, 100, &B[100..200]) == Err(NO_UPLOAD) && end(&other, id) == Err(NO_UPLOAD);
    ok &= piece(&Ctx { csrf: csrf2, ..at(100_000) }, id, 100, &B[100..200]) == Err("csrf") && piece(&c, id, 100, &B[100..200]) == Ok(200);
    ok &= end(&c, id) == Err("the package is not complete") && piece(&c, id, 200, &B[200..300]) == Err(NO_UPLOAD);
    let c = at(200_000);
    let id = open(&c, B).unwrap_or(0);
    ok &= send(&c, id, &B[..B.len() - 1]) && piece(&c, id, B.len() - 1, &[!B[B.len() - 1]]).is_ok() && end(&c, id) == Err("the package did not arrive as it was sent");
    // SAFETY: at boot, core 0; the desk has this package only while it is handed in
    static mut WRONG: [u8; ROOM] = [0; ROOM];
    let wrong = &mut unsafe { &mut *core::ptr::addr_of_mut!(WRONG) }[..B.len()];
    wrong.copy_from_slice(B);
    wrong[B.len() - 1] ^= 1;
    let id = open(&c, wrong).unwrap_or(0);
    ok &= send(&c, id, wrong) && end(&c, id) == Err("its package is not signed by HookProbe");
    let id = open(&c, B).unwrap_or(0);
    ok &= send(&c, id, &B[..4096]) && piece(&at(200_000 + IDLE_MS + 1), id, 4096, &B[4096..4100]) == Err(NO_UPLOAD) && shows(NONE);
    row("an upload that is broken, changed, unsigned, too old or somebody else's leaves nothing behind", ok);

    ok = bring_at(300_000, B, b"app-b") == Some(State::Waits) && {
        let mut b = [0u8; 2048];
        let mut w = JsonBuf::new(&mut b);
        w.raw("{\"available\":true,\"places\":4,\"apps\":[{\"name\":\"app-b\",\"state\":\"waits\",\"now\":null,\"asks\":{\"version\":1,\"package\":\"");
        w.raw(hb);
        w.raw("\",\"rights\":{\"io_pages\":1}}}]}");
        shows(core::str::from_utf8(w.bytes()).unwrap_or(""))
    };
    row("a new program is shown with its version, its rights and the package the yes has to name", ok);

    let c = at(300_000);
    ok = post(&Ctx { origin: "https://evil.example", ..at(300_000) }, &["op=agree&name=app-b&package=", hb, KEY]) == Err("origin");
    ok &= post(&Ctx { origin: "null", ..at(300_000) }, &["op=agree&name=app-b&package=", hb, KEY]) == Err("origin");
    ok &= post(&Ctx { csrf: "00000000000000000000000000000000", ..at(300_000) }, &["op=agree&name=app-b&package=", hb, KEY]) == Err("csrf");
    ok &= post(&c, &["op=agree&name=app-b&package=", hb]) == Err("re-authentication failed");
    ok &= post(&c, &["op=agree&name=app-b&package=", hl, KEY]) == Err("another package waits now");
    ok &= post(&c, &["op=agree&name=app-b&package=12", KEY]) == Err("package=<64 hex digits> required");
    ok &= post(&c, &["op=agree&name=app-x&package=", hb, KEY]) == Err("unknown program") && post(&c, &["op=remove&name=", KEY]) == Err("unknown program");
    ok &= post(&c, &["op=remove&name=a-name-of-sixteen", KEY]) == Err("unknown program") && post(&c, &["op=stop&name=app-b"]).is_err();
    ok &= host().is_some_and(|h| h.live.seen()[0].state == State::Waits) && used() == before;
    row("ten requests that must not work are refused, and nothing has started", ok);

    let t = 400_000; // another minute: at most 20 writes in one
    ok = post(&at(t), &["op=agree&name=app-b&package=", hb, KEY]).is_ok_and(|d| d.state == State::Runs) && used().0 > before.0;
    ok &= shows("{\"available\":true,\"places\":4,\"apps\":[{\"name\":\"app-b\",\"state\":\"runs\",\"now\":{\"version\":1,\"rights\":{\"io_pages\":1}},\"asks\":null}]}");
    ok &= post(&at(t), &["op=agree&name=app-b&package=", hb, KEY]) == Err("another package waits now");
    row("the owner's yes starts it, once", ok);

    ok = bring_at(t, B2, b"app-b") == Some(State::Runs) && bring_at(t, LARGE, b"app-large") == Some(State::Waits);
    ok &= host().is_some_and(|h| {
        let s = h.live.seen();
        s[0].runs.is_some_and(|p| p.version == 2) && s[1].waits.is_some_and(|p| p.rights.memory_kib == 2048) && s[1].runs.is_none()
    });
    row("an update without more rights starts by itself; one more program waits beside it", ok);

    ok = post(&at(t), &["op=off&name=app-b"]).is_ok_and(|d| d.state == State::Off) && used() == before;
    ok &= post(&at(t), &["op=on&name=app-b"]) == Err("re-authentication failed") && post(&at(t), &["op=on&name=app-b", KEY]).is_ok_and(|d| d.state == State::Runs);
    ok &= post(&at(t), &["op=remove&name=app-b"]) == Err("re-authentication failed") && post(&at(t), &["op=remove&name=app-b", KEY]).is_ok_and(|d| d.state == State::Empty);
    ok &= post(&at(t), &["op=remove&name=app-large", KEY]).is_ok_and(|d| d.state == State::Empty) && used() == before && shows(NONE);
    ok &= post(&at(t), &["op=on&name=app-b", KEY]) == Err("unknown program");
    row("stopping needs no owner key, starting and removing do; after that every page is back", ok);

    let t = 500_000;
    ok = bring_at(t, B, b"app-b") == Some(State::Waits) && post(&at(t), &["op=agree&name=app-b&package=", hb, KEY]).is_ok() && post(&at(t), &["op=off&name=app-b"]).is_ok();
    ok &= bring_at(t, B2, b"app-b") == Some(State::Off) && used() == before && post(&at(t), &["op=on&name=app-b", KEY]).is_ok_and(|d| d.state == State::Runs);
    ok &= host().is_some_and(|h| h.live.seen()[0].runs.is_some_and(|p| p.version == 2)) && post(&at(t), &["op=remove&name=app-b", KEY]).is_ok() && used() == before;
    row("an update does not start what the owner switched off", ok);
    good &= over();
    crate::actions::reset();
    kprint!(" [P-app-owner] {} — ADR 0095 D4: the owner sees what a program may do, agrees to exactly that package, stops it, starts it and removes it\n", if good { "PASS" } else { "FAIL" });
    good
}
