// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0095 D4/D5 (bench `apps`): the installed programs of a device, from its start on.
//!
//! [`Live::boot`] starts every program that is installed, agreed to and not switched off. [`Live::beat`] looks after one of
//! them at a time: a program that fails again and again goes back to the version before it, or stays off. After an install,
//! a yes, a switch or a removal the caller says [`Live::again`], and the program runs as the table then says.
//!
//! - **The device comes first.** A program that does not start, a table that does not read or a dead disk never stops the
//!   start: the reason is kept for the owner ([`State`]), and the other programs go on.
//! - **The table decides, the signature allows.** What runs is what `hal::appstore` names; `apps::load` checks it as if it
//!   had just come in.
//! - **One place, one room.** A package stays in its room for as long as its program runs. A room is used again only after
//!   the program in it has ended.
//!
//! A start reads up to 1 MiB from the disk and checks two signatures, all in one go. What that costs beside the network
//! is not measured yet, so nothing on a device calls this today.

use crate::apps::{self, NotIn, Program, Tended};
use crate::appsdata::{self, Kept, Vault};
use hal::appstore::{self as st, Entry, Shown, Table, PLACES};
use hal::BlockDev;

/// What the owner sees of one place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Nothing is installed here.
    Empty,
    Runs,
    /// A first version waits for the owner's yes.
    Waits,
    /// Switched off by the owner, or off after repeated failures.
    Off,
    /// It should run and does not: this is why. Asked again only by [`Live::again`] or the next start of the device.
    Not(NotIn),
}

/// The data package of a program, empty when it has none. It has no slot on the disk yet (ADR 0095 D6).
pub type Fronts = fn(&[u8; 16]) -> &'static [u8];

struct Place {
    name: [u8; 16],
    program: Option<Program>,
    room: *mut [u8],
    state: State,
    kept: Kept,
    /// The package that is meant to run, and the one that waits for the owner.
    shown: [Option<Shown>; 2],
}

/// One place as the owner sees it.
pub struct Seen<'a> {
    pub name: &'a [u8; 16],
    pub state: State,
    pub runs: Option<&'a Shown>,
    pub waits: Option<&'a Shown>,
}

pub struct Live {
    /// The first sector of the store.
    start: u64,
    fronts: Fronts,
    vault: Option<Vault>,
    places: [Place; PLACES],
    next: usize,
}

impl Live {
    /// Start everything that should run. An error means that the table did not read: then nothing runs.
    pub fn boot<D: BlockDev + ?Sized>(dev: &mut D, start: u64, rooms: [&'static mut [u8]; PLACES], fronts: Fronts, vault: Option<Vault>) -> (Live, Result<(), st::Refusal>) {
        let mut l = Live {
            start,
            fronts,
            vault,
            places: rooms.map(|r| Place { name: [0; 16], program: None, room: r as *mut [u8], state: State::Empty, kept: Kept::NONE, shown: [None; 2] }),
            next: 0,
        };
        let t = st::table(&*dev, start).map(|t| (0..PLACES).for_each(|i| l.place(dev, i, &t)));
        (l, t)
    }

    /// Bring place `i` to what the table says. The program that ran there ends first, whatever comes next.
    fn place<D: BlockDev + ?Sized>(&mut self, dev: &mut D, i: usize, t: &Table) {
        let e: &Entry = &t.programs[i];
        if !self.stop(i) {
            return; // its address space is in use: not from inside its own call
        }
        let p = &mut self.places[i];
        (p.name, p.shown) = (e.name, st::shown(&*dev, self.start, t, i));
        p.kept = Kept::NONE;
        // What a program kept goes with it (D4). Here and not at the removal, so that a power cut between the two only
        // moves it to the next start.
        if let (false, Some(v)) = (e.installed(), &self.vault) {
            if hal::appdata::erase(dev, v.start, i).is_err() {
                arch_aarch64::_print(format_args!(" [APPS] the data of a program that is gone could not be erased: tried again at the next start\n"));
            }
        }
        p.state = match (e.installed(), e.runs) {
            (false, _) => State::Empty,
            (true, 0) => State::Waits,
            _ if e.off => State::Off,
            _ => {
                // SAFETY: the room came as `&'static mut` and nobody else has it; the program that read from it is gone
                // (`stop` above dropped it), so this is the only reference
                let room = unsafe { &mut *p.room };
                match apps::start(&*dev, self.start, &e.name, room, (self.fronts)(&e.name)) {
                    Ok(mut program) if program.blocks() > 0 && self.vault.is_none() => {
                        program.end();
                        State::Not(NotIn::Program(apps::Why::NoStore))
                    }
                    Ok(program) => {
                        p.kept = Kept::new(self.vault, i, &e.name, program.blocks());
                        p.program = Some(program);
                        State::Runs
                    }
                    Err(why) => State::Not(why),
                }
            }
        };
    }

    /// False: it cannot end now, and nothing has changed.
    fn stop(&mut self, i: usize) -> bool {
        let p = &mut self.places[i];
        if p.program.as_mut().is_some_and(|q| !q.end()) {
            return false;
        }
        p.program = None;
        true
    }

    /// The table was changed for `name`: end what runs of it, and start what should run now. Another program goes on
    /// undisturbed. An error means that the table does not read; the program that runs then stays as it is.
    pub fn again<D: BlockDev + ?Sized>(&mut self, dev: &mut D, name: &[u8; 16]) -> Result<State, st::Refusal> {
        let t = st::table(&*dev, self.start)?;
        // a new program may have taken the place of one that is gone
        let i = t.programs.iter().position(|e| e.name == *name && *name != [0; 16]).ok_or(st::Refusal::Unknown)?;
        self.place(dev, i, &t);
        Ok(self.places[i].state)
    }

    /// A package came in for `name` ([`apps::install`]). One that runs starts now; one that waits is only shown, and what ran
    /// goes on.
    pub fn came<D: BlockDev + ?Sized>(&mut self, dev: &mut D, name: &[u8; 16], put: st::Put) -> Result<State, st::Refusal> {
        let i = match self.places.iter().position(|p| p.name == *name) {
            Some(i) if put == st::Put::Waits && self.places[i].program.is_some() => i,
            _ => return self.again(dev, name),
        };
        let t = st::table(&*dev, self.start)?;
        self.places[i].shown = st::shown(&*dev, self.start, &t, i);
        Ok(self.places[i].state)
    }

    /// Look after the next place. Reads or writes the disk only when there is something to do.
    pub fn beat<D: BlockDev + ?Sized>(&mut self, dev: &mut D, now_ms: u64) {
        let i = self.next;
        self.next = (i + 1) % PLACES;
        let p = &mut self.places[i];
        let Some(q) = p.program.as_mut() else { return };
        match apps::tend(dev, self.start, &p.name, q, now_ms) {
            Ok(Tended::GoesOn) => appsdata::clock(q, &mut p.kept, dev, now_ms),
            Ok(Tended::Older) => {
                let name = p.name;
                if let Err(e) = self.again(dev, &name) {
                    self.over(i, State::Not(NotIn::Store(e)));
                }
            }
            Ok(Tended::Off) => self.over(i, State::Off),
            // it has worked for a while and the table cannot be written: it goes on, and this is asked again
            Err(_) if !q.ended() => {}
            Err(e) => self.over(i, State::Not(NotIn::Store(e))),
        }
    }
    fn over(&mut self, i: usize, why: State) {
        if self.stop(i) {
            self.places[i].state = why;
        }
    }

    /// The running program of this name.
    #[cfg_attr(feature = "cm5", allow(dead_code))] // for the web host
    pub fn program(&mut self, name: &[u8; 16]) -> Option<&mut Program> {
        self.places.iter_mut().find(|p| p.name == *name && *name != [0; 16])?.program.as_mut()
    }

    /// The same, with what it keeps.
    pub fn running(&mut self, name: &[u8; 16]) -> Option<(&mut Program, &mut Kept)> {
        let p = self.places.iter_mut().find(|p| p.name == *name && *name != [0; 16])?;
        Some((p.program.as_mut()?, &mut p.kept))
    }

    /// Every place, for the owner.
    pub fn seen(&self) -> [Seen<'_>; PLACES] {
        self.places.each_ref().map(|p| Seen { name: &p.name, state: p.state, runs: p.shown[0].as_ref(), waits: p.shown[1].as_ref() })
    }

    /// End everything. False: one is in use right now.
    #[cfg_attr(feature = "cm5", allow(dead_code))]
    pub fn end(&mut self) -> bool {
        (0..PLACES).all(|i| self.stop(i))
    }
}

/// `[P-app-live]`: two programs on one disk, from the start of the device to an update that fails.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
pub fn selftest() -> bool {
    use crate::apps::testdisk::{Disk, ROOM, SECTORS_KEPT, START};
    use crate::apps::Answer;
    use hal::appabi as abi;
    use hal::appstore::Put;
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }
    macro_rules! pkg { ($n:literal) => { include_bytes!(concat!(env!("OUT_DIR"), "/app/", $n, ".hqw")) }; }
    static A: &[u8] = pkg!("a");
    static B: &[u8] = pkg!("b");
    static B2: &[u8] = pkg!("b2");
    static FRONT: [u8; 6000] = [7; 6000];
    static mut SECTORS: [[u8; 512]; SECTORS_KEPT] = [[0; 512]; SECTORS_KEPT];
    static mut ROOMS: [[u8; ROOM]; PLACES] = [[0; ROOM]; PLACES];
    if A.is_empty() {
        kprint!(" [P-app-live] SKIP — no signed test packages in this build (HEQK_KEYDIR)\n");
        return true;
    }
    fn front(name: &[u8; 16]) -> &'static [u8] {
        if name.starts_with(b"app-a\0") { &FRONT } else { &[] }
    }
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-app-live] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    // SAFETY: boot, core 0, this function only; the rooms are handed out again only after everything in them has ended
    let mut d = unsafe { Disk::new(&mut *core::ptr::addr_of_mut!(SECTORS)) };
    let rooms = || unsafe { &mut *core::ptr::addr_of_mut!(ROOMS) }.each_mut().map(|r| &mut r[..]);
    let used = || (arch_aarch64::framefree::stats().in_use, apps::lost(), apps::memory_used());
    let before = used();
    let name = |s: &[u8]| {
        let mut n = [0u8; 16];
        n[..s.len()].copy_from_slice(s);
        n
    };
    let (a, b) = (name(b"app-a"), name(b"app-b"));
    let ask = |l: &mut Live, n: &[u8; 16], what: u8, v: u64| -> Option<(Answer, u64)> {
        let p = l.program(n)?;
        p.no_wait(); // not the wait between two starts, which `[P-app-host]` shows
        let mut q = [what; 9];
        q[1..].copy_from_slice(&v.to_le_bytes());
        let r = p.call(abi::CMD_PAGE, &q);
        let mut o = [0u8; 8];
        p.output(0, &mut o);
        Some((r, u64::from_le_bytes(o)))
    };
    let set = |l: &mut Live, n: &[u8; 16], v: u64| ask(l, n, b'S', v).is_some_and(|r| r.0 == Answer::Out { bytes: 0, more: false });
    let get = |l: &mut Live, n: &[u8; 16]| ask(l, n, b'G', 0).map(|r| r.1);
    let shown = |l: &Live| l.seen().map(|s| s.state);
    let hash = |p: &[u8]| boot_abi::sha256::digest(p);

    let (l, r) = Live::boot(&mut d, START, rooms(), front, None);
    row("an empty disk starts nothing and costs nothing", r.is_ok() && shown(&l) == [State::Empty; PLACES] && used() == before && d.writes == 0);

    let mut ok = apps::install(&mut d, START, A) == Ok(Put::Waits) && apps::install(&mut d, START, B) == Ok(Put::Waits) && st::accept(&mut d, START, &a, &hash(A)).is_ok();
    let (mut l, r) = Live::boot(&mut d, START, rooms(), front, None);
    ok &= r.is_ok() && shown(&l) == [State::Runs, State::Waits, State::Empty, State::Empty] && set(&mut l, &a, 11) && l.program(&b).is_none();
    row("after a start the program with the owner's yes runs, the other one waits", ok);
    ok = st::accept(&mut d, START, &b, &hash(B)).is_ok() && l.again(&mut d, &b) == Ok(State::Runs) && set(&mut l, &b, 22) && get(&mut l, &a) == Some(11);
    row("a yes starts it without a restart, and the first one does not notice", ok);

    // an update that fails: the version before it comes back by itself
    ok = apps::install(&mut d, START, B2) == Ok(Put::Runs) && get(&mut l, &b) == Some(22);
    ok &= l.again(&mut d, &b) == Ok(State::Runs) && get(&mut l, &b) == Some(0) && set(&mut l, &b, 33);
    row("an update waits for its start, and begins with empty memory", ok);
    let journal = crate::superv::swap(hal::superv::Journal::new()); // the faults to come are the test's own
    let now = crate::superv::now_ms();
    let wreck = |l: &mut Live, d: &mut Disk| {
        for _ in 0..8 {
            let _ = ask(l, &b, b'r', 0);
        }
        (0..PLACES).for_each(|_| l.beat(d, now));
    };
    wreck(&mut l, &mut d);
    let t = st::table(&d, START).map(|t| (t.programs[1].runs, t.programs[1].off));
    ok = t == Ok((1, false)) && shown(&l)[1] == State::Runs && set(&mut l, &b, 44) && get(&mut l, &a) == Some(11);
    row("an update that fails eight times gives way to the version before it", ok);
    wreck(&mut l, &mut d);
    ok = shown(&l) == [State::Runs, State::Off, State::Empty, State::Empty] && l.program(&b).is_none() && get(&mut l, &a) == Some(11);
    let _ = crate::superv::swap(journal);
    row("when that one fails too it stays off, and the first program still has its memory", ok);

    // the owner: off, on, away
    ok = st::switch(&mut d, START, &a, true).is_ok() && l.again(&mut d, &a) == Ok(State::Off) && used() == before;
    ok &= st::switch(&mut d, START, &a, false).is_ok() && l.again(&mut d, &a) == Ok(State::Runs) && get(&mut l, &a) == Some(0);
    ok &= st::remove(&mut d, START, &a).is_ok() && l.again(&mut d, &a) == Ok(State::Empty) && l.program(&a).is_none() && used() == before;
    row("switched off, on again and taken away: every page comes back", ok);

    // a bad half and a dead disk: the device starts, and says why
    ok = st::switch(&mut d, START, &b, false).is_ok() && apps::install(&mut d, START, A) == Ok(Put::Waits) && st::accept(&mut d, START, &a, &hash(A)).is_ok();
    d.s[st::HEAD as usize + 8][3] ^= 1; // one bit of the first program
    let (mut l, r) = Live::boot(&mut d, START, rooms(), front, None);
    ok &= r.is_ok() && shown(&l)[..2] == [State::Not(NotIn::Store(st::Refusal::Damaged)), State::Runs] && set(&mut l, &b, 55);
    row("a damaged program does not start, its reason is kept, and the next one runs", ok);
    d.dead = true;
    ok = l.again(&mut d, &b).is_err() && get(&mut l, &b) == Some(55);
    (0..PLACES).for_each(|_| l.beat(&mut d, now));
    ok &= get(&mut l, &b) == Some(55) && l.end() && used() == before;
    let (l, r) = Live::boot(&mut d, START, rooms(), front, None);
    row("a disk that stops answering leaves a running program alone; a start with it starts nothing", ok && r.is_err() && shown(&l) == [State::Empty; PLACES] && used() == before);
    kprint!(" [P-app-live] {} — ADR 0095 D4/D5: installed programs start with the device, one after the other, and one that fails gives way to the version before it or stays off; {} writes in all\n",
        if good { "PASS" } else { "FAIL" }, d.writes);
    good
}
