// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0092 D1 (bench feature `iamsrv`): heqk hosts `el0-iam`, the isolated sign-in server.
//!
//! All code that checks who somebody is runs in the server (`os/kernel/idsrv` around `heqk_idhost`), in an address space of
//! its own, with no network, disk, clock or random numbers. The kernel gives it those with each command, and:
//!
//! - **keeps a line for each open session** (`hal::iamabi::Lines`): digest of the token, person, role, start. It is written
//!   only after the sign-in is on record (`signed_in`). A token without a line is refused without asking the server; an
//!   answer that does not fit the line (another person, a higher role) is refused, counted and ends the session. So a server
//!   that was taken over cannot make somebody of a token, and nobody is signed in without a record. It could still sign
//!   somebody in who should not be, on record.
//! - **keeps the state of the last call that ended well** and puts it back after a crash, so that a crash gives nobody fresh
//!   tries at guessing. Then it asks a question that changes nothing. A crash there means that the kept bytes themselves are
//!   bad: the server starts empty and everybody signs in again. One bad request therefore signs nobody out, however often
//!   it is sent.
//! - checks the length of every answer against its command.
//!
//! A role that goes up ends that person's sessions: they sign in again and get a line with the new role.
//!
//! What is not here yet: the note, the store, the routes and the clock with a second source. Nobody signs in with this.
//! `[P-iamsrv]` gives the server the day the host tests wrote (`idsrv/tests/day.bin`) and wants the same answers, byte for
//! byte. It runs at every boot of a build with the feature, also on the CM5, where it says how long the calls take.

use hal::iamabi::*;

crate::packed::packed_elf!(fn iam_elf = "el0_iam.elf");

#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;
const IO_PAGES: usize = IO_SIZE / 0x1000;
const STACK_PAGES: usize = STACK_SIZE / 0x1000;
/// `.data` and `.bss`: one customer of 16 people, about 70 KiB.
const RW_MAX: usize = 40;
const STACK_FILL: u8 = 0xA5;
/// Per command. The longest checks two signatures of a passkey and one of the owner. QEMU is far slower.
#[cfg(feature = "cm5")]
const BUDGET_US: u64 = 100_000;
#[cfg(not(feature = "cm5"))]
const BUDGET_US: u64 = 20_000_000;
const SESSIONS: usize = 64;

struct Server {
    entry: usize,
    aspace: crate::el0as::El0As,
    io: [usize; IO_PAGES],
    stack: [usize; STACK_PAGES],
    /// (frame, offset in the ELF, bytes from the ELF)
    rw: [(usize, usize, usize); RW_MAX],
    /// The same pages after the last call that ended well. In no address space but the kernel's.
    kept: [usize; RW_MAX],
    nrw: usize,
}

#[derive(Clone, Copy, Default)]
pub struct Counts {
    pub calls: u64,
    pub crashes: u32,
    /// Times the server started empty because the kept state was bad.
    pub emptied: u32,
    /// Answers about a session that did not fit its line.
    pub misfits: u32,
    /// Answers with a length or a status that the command does not have.
    pub malformed: u32,
}

struct Host {
    srv: Option<Server>,
    tried: bool,
    lines: Lines<SESSIONS>,
    c: Counts,
    /// Self-test: the question after a crash crashes as well.
    probe_fault: bool,
    /// The longest call in ticks, by command.
    worst: [u64; 32],
    input: [u8; IN_MAX],
    output: [u8; OUT_MAX],
}
static mut HOST: Host =
    Host { srv: None, tried: false, lines: Lines::new(), c: Counts { calls: 0, crashes: 0, emptied: 0, misfits: 0, malformed: 0 }, probe_fault: false, worst: [0; 32], input: [0; IN_MAX], output: [0; OUT_MAX] };

fn host() -> &'static mut Host {
    // SAFETY: core 0 only (the serving loop and the boot self-tests); no reference is held across a call of this module.
    unsafe { &mut *core::ptr::addr_of_mut!(HOST) }
}

/// Why there is no answer. Nobody outside is told more than "refused".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fail {
    /// The server did not load.
    Down,
    /// It has to be started with the note first.
    NotStarted,
    /// It crashed, took too long or answered in a form there is not.
    Crash,
    /// The command was not understood.
    Input,
    No(No),
}

fn alloc() -> usize {
    #[cfg(feature = "cm5")]
    {
        arch_aarch64::mmu_cm5::alloc_frame()
    }
    #[cfg(not(feature = "cm5"))]
    {
        use hal::Mmu as _;
        arch_aarch64::Mmu.alloc_frame()
    }
}

fn load() -> Result<Server, &'static str> {
    use crate::el0as::Map;
    let img = iam_elf();
    let parsed = crate::elf::parse(img).map_err(|_| "ELF parse")?;
    let aspace = crate::el0as::El0As::new().ok_or("no address space")?;
    let mut s = Server { entry: parsed.entry, aspace, io: [0; IO_PAGES], stack: [0; STACK_PAGES], rw: [(0, 0, 0); RW_MAX], kept: [0; RW_MAX], nrw: 0 };
    let page = |fill: u8| {
        let f = alloc();
        if f != 0 {
            // the server never sees what the frame held before
            unsafe { core::ptr::write_bytes(f as *mut u8, fill, 0x1000) };
        }
        (f != 0).then_some(f).ok_or("out of frames")
    };
    for g in parsed.segs[..parsed.nsegs].iter() {
        if g.vaddr < BASE || g.vaddr + g.memsz > BASE + IMAGE_MAX {
            return Err("segment outside the window");
        }
        if g.executable() && g.writable() {
            return Err("a W+X segment");
        }
        for p in 0..(g.memsz + 0xFFF) >> 12 {
            let f = page(0)?;
            let voff = p * 0x1000;
            let n = g.filesz.saturating_sub(voff).min(0x1000);
            copy_elf(img, f, g.offset + voff, n);
            let kind = if g.executable() {
                arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
                Map::Code
            } else if g.writable() {
                if s.nrw == RW_MAX {
                    return Err("too many RW pages");
                }
                s.rw[s.nrw] = (f, g.offset + voff, n);
                s.kept[s.nrw] = page(0)?;
                s.nrw += 1;
                Map::Data
            } else {
                Map::DataRo
            };
            if !aspace.map(g.vaddr + voff, f, kind) {
                return Err("map image page refused");
            }
        }
    }
    for p in 0..STACK_PAGES {
        s.stack[p] = page(STACK_FILL)?;
        if !aspace.map(BASE + STACK_OFF + p * 0x1000, s.stack[p], Map::Data) {
            return Err("map stack refused");
        }
    }
    for p in 0..IO_PAGES {
        s.io[p] = page(0)?;
        if !aspace.map(BASE + IO_OFF + p * 0x1000, s.io[p], Map::Data) {
            return Err("map IO refused");
        }
    }
    s.keep();
    crate::el0as::register("el0-iam", s.entry, s.aspace);
    Ok(s)
}

fn copy_elf(img: &[u8], frame: usize, off: usize, n: usize) {
    if let Some(src) = img.get(off..off + n) {
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), frame as *mut u8, n) };
    }
}

impl Server {
    fn write(&self, mut off: usize, mut src: &[u8]) {
        while !src.is_empty() && off < IO_SIZE {
            let n = src.len().min(0x1000 - off % 0x1000);
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), (self.io[off / 0x1000] + off % 0x1000) as *mut u8, n) };
            off += n;
            src = &src[n..];
        }
    }
    fn read(&self, mut off: usize, mut out: &mut [u8]) {
        while !out.is_empty() && off < IO_SIZE {
            let n = out.len().min(0x1000 - off % 0x1000);
            unsafe { core::ptr::copy_nonoverlapping((self.io[off / 0x1000] + off % 0x1000) as *const u8, out.as_mut_ptr(), n) };
            off += n;
            out = &mut out[n..];
        }
    }
    fn r32(&self, off: usize) -> u32 {
        let mut b = [0u8; 4];
        self.read(off, &mut b);
        u32::from_le_bytes(b)
    }
    /// The state as it is now is good.
    fn keep(&mut self) {
        for (&(from, ..), &to) in self.rw[..self.nrw].iter().zip(&self.kept) {
            unsafe { core::ptr::copy_nonoverlapping(from as *const u8, to as *mut u8, 0x1000) };
        }
    }
    fn put_back(&mut self) {
        for (&(to, ..), &from) in self.rw[..self.nrw].iter().zip(&self.kept) {
            unsafe { core::ptr::copy_nonoverlapping(from as *const u8, to as *mut u8, 0x1000) };
        }
    }
    /// As it was loaded: nobody is signed in, and it has to be started again.
    fn empty(&mut self) {
        for &(f, off, n) in &self.rw[..self.nrw] {
            unsafe { core::ptr::write_bytes(f as *mut u8, 0, 0x1000) };
            copy_elf(iam_elf(), f, off, n);
        }
        self.keep();
    }
    /// Bytes of the stack that were ever used.
    fn stack_used(&self) -> usize {
        let clean = |&f: &usize| (0..0x1000).take_while(|i| unsafe { core::ptr::read((f + i) as *const u8) } == STACK_FILL).count();
        let mut free = 0;
        for f in &self.stack {
            let n = clean(f);
            free += n;
            if n < 0x1000 {
                break;
            }
        }
        STACK_SIZE - free
    }
    /// One excursion. None: a crash or a timeout. The input is wiped from the shared region: it can hold a key.
    fn once(&mut self, cmd: u32, input: &[u8]) -> Option<(u32, usize)> {
        for (off, v) in [(H_MAGIC, MAGIC), (H_CMD, cmd), (H_IN_LEN, input.len() as u32), (H_STATUS, ST_PANIC), (H_OUT_LEN, 0), (H_ABI, ABI)] {
            self.write(off, &v.to_le_bytes());
        }
        self.write(IN_OFF, input);
        let how = crate::el0as::excursion(&self.aspace, self.entry, BASE + STACK_OFF + STACK_SIZE, BUDGET_US);
        let (status, len) = (self.r32(H_STATUS), self.r32(H_OUT_LEN) as usize);
        let mut off = IN_OFF;
        while off < IN_OFF + input.len() {
            let n = (IN_OFF + input.len() - off).min(0x1000 - off % 0x1000);
            unsafe { core::ptr::write_bytes((self.io[off / 0x1000] + off % 0x1000) as *mut u8, 0, n) };
            off += n;
        }
        (how == crate::Excursion::Exited && status != ST_PANIC).then_some((status, len))
    }
}

/// One person in the answer to `CMD_PEOPLE`: `user:u64 role:u8 confirmed:u64`.
const PERSON_LEN: usize = 17;

/// Can an answer to this command be this long?
fn answer_len(cmd: u32, status: u32, n: usize) -> bool {
    match (status, cmd) {
        (ST_NO, _) => n == NO_LEN,
        (ST_BAD_INPUT | ST_BAD_CMD | ST_NOT_STARTED, _) => n == 0,
        (ST_OK, CMD_WHO | CMD_SIGN_IN | CMD_ENTER) => n == WHO_LEN,
        (ST_OK, CMD_OWNER) => n == 0 || n == 32,
        (ST_OK, CMD_CONFIRMED | CMD_WAY_BACK) => n == 0 || n == 8,
        (ST_OK, CMD_OWNER_ASKED) => n == 0 || n == 64,
        (ST_OK, CMD_PEOPLE) => n <= OUT_MAX && n % PERSON_LEN == 0,
        (ST_OK, CMD_KEYS) => n <= OUT_MAX,
        (ST_OK, CMD_ASK_SIGN_IN | CMD_ASK_ENROL | CMD_ASK_NEW_KEY | CMD_NEW_KEY | CMD_OWNER_CHANGE | CMD_ASK_CHANGE) => n == 32,
        (ST_OK, CMD_EVENT) => n == 0 || n == EV_LEN,
        (ST_OK, CMD_HEALTH) => n == HEALTH_LEN,
        (ST_OK, CMD_APPROVE) => n == 33,
        (ST_OK, CMD_REPLIED | CMD_WRITTEN | CMD_RESUME) => n == 1,
        (ST_OK, CMD_NEED) => (NEED_HEAD..=OUT_MAX).contains(&n),
        (ST_OK, CMD_ASKED | CMD_THE_END) => n <= OUT_MAX,
        (ST_OK, _) => n == 0,
        _ => false,
    }
}

/// One command with everything after the head already in `host().input[..n]`. The answer is in `host().output`.
fn call(cmd: u32, n: usize) -> Result<usize, Fail> {
    let h = host();
    if !h.tried {
        h.tried = true;
        match load() {
            Ok(s) => {
                arch_aarch64::_print(format_args!(" [IAM] EL0 sign-in server loaded at {:#x}: {} KiB of state, kept twice (bench, ADR 0092 D1)\n", BASE, s.nrw * 4));
                h.srv = Some(s);
            }
            Err(why) => arch_aarch64::_print(format_args!(" [IAM] EL0 sign-in server FAILED to load ({}): only the owner key signs in\n", why)),
        }
    }
    let Some(s) = h.srv.as_mut() else { return Err(Fail::Down) };
    h.c.calls += 1;
    let t0 = crate::clock::ticks();
    let r = s.once(cmd, &h.input[..n.min(IN_MAX)]);
    let cmd = cmd & !BY_ITSELF; // from here on it is the same question
    if let Some(w) = h.worst.get_mut(cmd as usize) {
        *w = (*w).max(crate::clock::ticks().wrapping_sub(t0));
    }
    h.input[..n.min(IN_MAX)].fill(0);
    match r {
        Some((status, len)) if answer_len(cmd, status, len) => {
            s.keep();
            s.read(OUT_OFF, &mut h.output[..len]);
            match status {
                ST_OK => Ok(len),
                ST_NO => Err(No::read(&h.output[..len]).map_or(Fail::Crash, Fail::No)),
                ST_NOT_STARTED => Err(Fail::NotStarted),
                _ => Err(Fail::Input),
            }
        }
        other => {
            if other.is_some() {
                h.c.malformed += 1;
            } else {
                h.c.crashes += 1;
            }
            s.put_back();
            // Are the kept bytes good? This question changes nothing.
            let quiet = [0u8; ASK_LEN];
            let probe = if h.probe_fault { CMD_SELFTEST_FAULT } else { CMD_ASKED };
            let good = matches!(s.once(probe, &quiet), Some((status, len)) if answer_len(CMD_ASKED, status, len));
            if !good {
                s.empty();
                h.c.emptied += 1;
                let n = h.lines.drop(|_| true);
                arch_aarch64::_print(format_args!(" [IAM] the sign-in server crashed twice on the same state: it starts empty, {} sessions have ended\n", n));
            }
            Err(Fail::Crash)
        }
    }
}

/// A command with its input.
pub fn ask(cmd: u32, a: &Ask, f: impl FnOnce(&mut W)) -> Result<&'static [u8], Fail> {
    let mut w = W::new(&mut host().input);
    w.ask(a);
    f(&mut w);
    let n = w.len().ok_or(Fail::Input)?;
    let n = call(cmd, n)?;
    Ok(&host().output[..n])
}

fn digest(token: &[u8; 32]) -> [u8; 32] {
    boot_abi::sha256::digest(token)
}

fn person(b: &[u8]) -> Option<(u64, u8)> {
    let mut r = R(b);
    let p = (r.u64()?, r.u8()?);
    (p.0 != 0 && (1..=ROLE_MAX).contains(&p.1)).then_some(p)
}

/// After `CMD_SIGN_IN` or `CMD_ENTER`: the server says that this token is now `answer`. First the record, then the line, and only with both does the browser get
/// the token. Without one of them the session ends again.
pub fn signed_in(a: &Ask, token: &[u8; 32], answer: &[u8], record: impl FnOnce(u64, u8) -> bool) -> Option<(u64, u8)> {
    let p = person(answer);
    if let Some((user, role)) = p {
        if record(user, role) && host().lines.add(Line { token: digest(token), user, role, began: a.up }) {
            return p;
        }
    }
    let _ = ask(CMD_SIGN_OUT, a, |w| {
        w.raw(token);
    });
    None
}

/// Who is this? None: nobody, for whatever reason. `by_itself`: a page asks, and nobody has done anything (`BY_ITSELF`).
pub fn who(a: &Ask, token: &[u8; 32], by_itself: bool) -> Option<(u64, u8)> {
    let d = digest(token);
    let line = host().lines.find(&d)?;
    let r = ask(if by_itself { CMD_WHO | BY_ITSELF } else { CMD_WHO }, a, |w| {
        w.raw(token);
    })
    .map(person);
    match r {
        Ok(Some((user, role))) if line.fits(user, role) => return Some((user, role)),
        // the server knows no such session, or says that it ended (only not for want of a clock, which may come back)
        Err(Fail::No(No { why: 4, .. })) => {}
        Err(Fail::No(No { why: 7, detail, .. })) if detail != 5 => {}
        // it could not say, but it did not say no: the session is not over
        Err(_) => return None,
        Ok(_) => {
            // The role may have gone up a moment ago, which the server has reported and nobody has read yet.
            events(a, |_| ());
            if host().lines.find(&d).is_some() {
                host().c.misfits += 1;
                arch_aarch64::_print(format_args!(" [IAM] an answer of the sign-in server did not fit the kernel's line for that session (person {}): the session has ended\n", line.user));
                let _ = ask(CMD_SIGN_OUT, a, |w| {
                    w.raw(token);
                });
            }
        }
    }
    host().lines.drop(|l| l.token == d);
    None
}

pub fn sign_out(a: &Ask, token: &[u8; 32]) {
    let d = digest(token);
    if host().lines.drop(|l| l.token == d) > 0 {
        let _ = ask(CMD_SIGN_OUT, a, |w| {
            w.raw(token);
        });
    }
}

/// The server's events, the oldest first, each to `f`. It has 32 places for them.
pub fn events(a: &Ask, mut f: impl FnMut(&Ev)) {
    for _ in 0..32 {
        let Ok(Some(e)) = ask(CMD_EVENT, a, |_| {}).map(Ev::read) else { return };
        noted(&e);
        f(&e);
    }
}

/// What an event means for the lines: a higher role needs a new sign-in, so that the line says it.
fn noted(e: &Ev) {
    host().lines.drop(|l| l.outgrown(e));
}

pub fn counts() -> Counts {
    host().c
}

// ---- [P-iamsrv] ----

/// Written by `idsrv/tests/day.rs`: command, input, status and answer of every call of a day at one customer.
static DAY: &[u8] = include_bytes!("../../idsrv/tests/day.bin");

struct Step {
    cmd: u32,
    input: &'static [u8],
    status: u32,
    answer: &'static [u8],
}

fn day() -> impl Iterator<Item = Step> {
    let mut r = R(DAY.strip_prefix(b"HQIDAY01").unwrap_or(&[]));
    core::iter::from_fn(move || {
        let (cmd, n, status, m) = (r.u32()?, r.u32()?, r.u32()?, r.u32()?);
        Some(Step { cmd, input: r.raw(n as usize)?, status, answer: r.raw(m as usize)? })
    })
}

/// Live a day. How many steps there were, and the first that had another answer. `on_record` answers for the sign-ins.
fn live(mut on_record: impl FnMut(u64) -> bool, only: Option<usize>) -> (usize, Option<usize>) {
    let (mut n, mut wrong) = (0, None);
    for s in day().take(only.unwrap_or(usize::MAX)) {
        host().input[..s.input.len()].copy_from_slice(s.input);
        let same = match call(s.cmd, s.input.len()) {
            Ok(len) => s.status == ST_OK && host().output[..len] == *s.answer,
            Err(Fail::No(no)) => s.status == ST_NO && No::read(s.answer) == Some(no),
            Err(Fail::NotStarted) => s.status == ST_NOT_STARTED,
            Err(_) => false,
        };
        if !same && wrong.is_none() {
            wrong = Some(n);
        }
        if let (true, CMD_SIGN_IN, ST_OK, Some((a, token))) = (same, s.cmd, s.status, who_asks(&s)) {
            signed_in(&a, &token, s.answer, |user, _| on_record(user));
        }
        if let (CMD_EVENT, Some(e)) = (s.cmd, Ev::read(s.answer)) {
            noted(&e);
        }
        n += 1;
    }
    (n, wrong)
}

/// Who signs in at this step, and the token.
fn who_asks(s: &Step) -> Option<(Ask, [u8; 32])> {
    let mut r = R(s.input);
    Some((r.ask()?, r.arr()?))
}

#[inline(never)]
pub fn selftest() -> bool {
    let steps = day().count();
    let bytes: usize = day().map(|s| 16 + s.input.len() + s.answer.len()).sum::<usize>() + 8;
    // the two who sign in: the admin (person 1) and the viewer (person 3)
    let mut sign_ins = day().filter(|s| s.cmd == CMD_SIGN_IN && s.status == ST_OK).filter_map(|s| who_asks(&s));
    let (Some((mut ana, ana_token)), Some((bob, bob_token))) = (sign_ins.next(), sign_ins.next()) else {
        arch_aarch64::_print(format_args!(" [P-iamsrv] FAIL — the day of the host tests cannot be read\n"));
        return false;
    };
    ana.up += 11;
    ana.clock += 11;
    let mut recorded = 0;
    let (n, wrong) = live(
        |_| {
            recorded += 1;
            true
        },
        None,
    );
    let same = n == steps && wrong.is_none() && bytes == DAY.len() && n > 50;
    let stack = host().srv.as_ref().map_or(0, |s| s.stack_used());
    // the admin's line is there; the viewer's went when the role went up, and nobody was made of it
    let lines = recorded == 2 && who(&ana, &ana_token, false) == Some((1, 4)) && host().lines.count() == 1 && who(&bob, &bob_token, false).is_none() && counts().misfits == 0;
    // a token that no line knows is not even asked about
    let calls = counts().calls;
    let unknown = who(&ana, &[0x5A; 32], false).is_none() && counts().calls == calls;
    // a page that asks by itself hears the same, and can do nothing else that way
    let page = who(&ana, &ana_token, true) == Some((1, 4))
        && ask(CMD_SIGN_OUT | BY_ITSELF, &ana, |w| { w.raw(&ana_token); }) == Err(Fail::Input)
        && who(&ana, &ana_token, false) == Some((1, 4)) && counts().malformed == 0;
    // one request crashes the server, again and again: the state is what it was, and everybody stays in
    let mut crash = true;
    for _ in 0..3 {
        crash &= ask(CMD_SELFTEST_FAULT, &ana, |_| {}) == Err(Fail::Crash) && who(&ana, &ana_token, false) == Some((1, 4));
    }
    crash &= counts().crashes == 3 && counts().emptied == 0;
    // an answer about somebody else than the line says, as a server that was taken over could give
    host().lines.drop(|_| true);
    let _ = host().lines.add(Line { token: digest(&ana_token), user: 3, role: 4, began: 0 });
    let other = who(&ana, &ana_token, false).is_none() && counts().misfits == 1 && host().lines.count() == 0;
    let out = ask(CMD_WHO, &ana, |w| {
        w.raw(&ana_token);
    });
    let other = other && matches!(out, Err(Fail::No(No { why: 4, .. })));
    // the kept state itself crashes it: it starts empty, and nobody is in
    let _ = host().lines.add(Line { token: digest(&ana_token), user: 1, role: 4, began: 0 });
    host().probe_fault = true;
    let _ = ask(CMD_SELFTEST_FAULT, &ana, |_| {});
    host().probe_fault = false;
    let empty = counts().emptied == 1 && host().lines.count() == 0 && ask(CMD_EVENT, &ana, |_| {}) == Err(Fail::NotStarted);
    // the same day again, but the admin's sign-in cannot be put on record: signed out, no line
    let until = day().position(|s| s.cmd == CMD_SIGN_IN).map(|i| i + 1);
    let again = live(|_| false, until).1.is_none();
    let unrecorded = again && host().lines.count() == 0
        && matches!(ask(CMD_WHO, &ana, |w| { w.raw(&ana_token); }), Err(Fail::No(No { why: 4, .. })));
    // leave nothing behind
    if let Some(s) = host().srv.as_mut() {
        s.empty();
    }
    host().lines.drop(|_| true);
    let us = |cmd: u32| host().worst[cmd as usize] * 1_000_000 / crate::clock::freq().max(1);
    let pass = same && lines && unknown && page && crash && other && empty && unrecorded && counts().malformed == 0;
    arch_aarch64::_print(format_args!(
        " [P-iamsrv] {} — signing in, in a process of its own (bench, ADR 0092 D1): a day of {} calls ({} B) has the answers of the host tests, byte for byte={} (first other: {:?}) | the kernel has a line for whom it has on record, and a higher role needs a new sign-in={} | a token without a line is not asked about={} | a page that asks by itself hears the same and can do nothing else={} | a request that crashes it, three times, signs nobody out={} | an answer about another person ends the session={} | a state that crashes it is thrown away, and nobody is in={} | without a record nobody is signed in={} | longest calls: sign-in {} us, change approved {} us, change read {} us, who {} us | stack {} B of {}\n",
        if pass { "PASS" } else { "FAIL" }, n, bytes, same, wrong, lines, unknown, page, crash, other, empty, unrecorded, us(CMD_SIGN_IN), us(CMD_APPROVE), us(CMD_REPLIED), us(CMD_WHO), stack, STACK_SIZE
    ));
    pass
}
