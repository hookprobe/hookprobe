// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0095 (bench `apps`): the kernel runs a program that people installed.
//!
//! The package is read by `hal::apps`, the memory and the exchange are `hal::appabi`. This file puts the program into an
//! address space of its own with exactly the memory of its rights, calls it, and believes nothing it says:
//!
//! - **One way out.** The program can end its call and nothing else. Any other system call ends it like a fault
//!   (`handle_lower_sync`): during a call the current thread is the kernel's own, and its rights are not the program's.
//! - **Time.** Each call has a budget, and all calls together have one per second. Over the first, a fault, or a broken
//!   answer: the program starts again from its signed package, with empty memory, and waits longer each time.
//! - **Nothing is taken before everything is checked.** A refused package costs no memory.
//!
//! Only `Io` and `Front` are given so far; a package that asks for more is refused. Not here yet: giving memory back,
//! installing, the web and the clock, a line in the recovery journal.

use hal::appabi::{self as abi, Io, Said};
use hal::apps::{Refusal, Rights};
use hal::superv::{CpuWindow, Entry, Exhausted, StateClass, Sup};
use hal::workload as wl;

macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

const PAGE: usize = 4096;
#[cfg(feature = "cm5")]
pub const BASE: usize = abi::BASE_CM5;
#[cfg(not(feature = "cm5"))]
pub const BASE: usize = abi::BASE_QEMU;
#[cfg(feature = "cm5")]
const TARGET: u8 = wl::TARGET_CM5_A76;
#[cfg(not(feature = "cm5"))]
const TARGET: u8 = wl::TARGET_QEMU_VIRT;

/// The longest one call may take, whatever its manifest says.
#[cfg(feature = "cm5")]
const BUDGET_US: u32 = 20_000;
#[cfg(not(feature = "cm5"))]
const BUDGET_US: u32 = 2_000_000;
/// All calls of one program per second, in ms. 0 = measured only: emulated time says nothing about the device.
const CPU_MS: u32 = if cfg!(feature = "cm5") { 100 } else { 0 };

/// What this kernel gives one program at most.
pub const MOST: Rights = Rights { io_pages: abi::IO_PAGES_MAX as u32, front_kib: (abi::FRONT_MAX / 1024) as u32, web_kib: 0, store_kib: 0, timer_s: 0 };

static POLICY: Entry = Entry { name: "app", critical: false, exhausted: Exhausted::Degrade, grace: 1, backoff_ms: 50, backoff_max_ms: 5_000, stable_ms: 10_000, cpu_ms_per_window: CPU_MS, state: StateClass::Volatile };

/// Why a package does not run here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Package(Refusal),
    Signature,
    Target,
    /// Made for another format of the exchange, or for another place in memory.
    Abi,
    Window,
    /// Without exchange memory nobody can ask it anything.
    NoExchange,
    /// It has the right to a data package, and none is there.
    NoFront,
    /// Not a program: broken, outside its part, larger than it says, writable code, or a start that is no code.
    Program,
    Memory,
}

/// Is a program people installed running right now? Core 0 only, for `handle_lower_sync`.
static mut RUNNING: bool = false;
pub fn running() -> bool {
    unsafe { core::ptr::read_volatile(&raw const RUNNING) }
}

fn alloc() -> Option<usize> {
    #[cfg(feature = "cm5")]
    let f = arch_aarch64::mmu_cm5::alloc_frame();
    #[cfg(not(feature = "cm5"))]
    let f = {
        use hal::Mmu as _;
        arch_aarch64::Mmu.alloc_frame()
    };
    if f == 0 {
        return None;
    }
    unsafe { core::ptr::write_bytes(f as *mut u8, 0, PAGE) };
    Some(f)
}

/// The program inside a package, checked: what is mapped where.
fn program(elf: &[u8], mem_max: u64) -> Option<crate::elf::ParsedElf> {
    let p = crate::elf::parse(elf).ok()?;
    let mut pages = 0;
    for g in &p.segs[..p.nsegs] {
        let end = g.vaddr.checked_add(g.memsz)?;
        if g.vaddr < BASE || end > BASE + abi::IMAGE_MAX || g.vaddr % PAGE != 0 || g.executable() && g.writable() {
            return None;
        }
        pages += g.memsz.div_ceil(PAGE);
    }
    let start = p.segs[..p.nsegs].iter().any(|g| g.executable() && (g.vaddr..g.vaddr + g.filesz).contains(&p.entry));
    (start && (pages * PAGE) as u64 <= mem_max).then_some(p)
}

/// What came of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// So many bytes stand ready ([`Program::output`]), and whether there are more.
    Out { bytes: usize, more: bool },
    /// The program refused the input.
    BadInput,
    /// It broke, ran too long or broke the rules, and starts again.
    Failed,
    /// Not run: it waits after a failure, its time for this second is used, or this call makes no sense now.
    NotNow,
}

pub struct Program {
    elf: &'static [u8],
    entry: usize,
    budget_us: u32,
    space: crate::el0as::El0As,
    /// The page of the program at each place of its part, 0 for a gap.
    image: [usize; abi::IMAGE_MAX / PAGE],
    stack: [usize; abi::STACK / PAGE],
    memory: [usize; abi::IO_PAGES_MAX],
    io: Io,
    front: u32,
    /// It answered `CMD_START` since its last start.
    ready: bool,
    /// The bytes of its last answer, and whether it has more.
    have: usize,
    more: bool,
    sup: Sup,
    cpu: CpuWindow,
    pub calls: u64,
    /// Faults, calls that took too long, and system calls it does not have.
    pub faults: u64,
    pub wrong: u64,
}

/// Check a package and start nothing: what it is and may do. Ok also means that both signatures are good.
pub fn check(package: &[u8]) -> Result<hal::apps::App<'_>, Why> {
    let app = hal::apps::read(package, &MOST).map_err(Why::Package)?;
    let m = app.package.manifest;
    if m.target != TARGET {
        return Err(Why::Target);
    }
    if m.abi != abi::VERSION {
        return Err(Why::Abi);
    }
    if (m.window_lo, m.window_hi) != (BASE as u64, (BASE + abi::WINDOW) as u64) {
        return Err(Why::Window);
    }
    if app.rights.io_pages == 0 {
        return Err(Why::NoExchange);
    }
    // ADR 0095 D7: HookProbe only, with the key for workloads.
    if !crate::trustkeys::verify(crate::trustkeys::Use::Workload, &app.digest(), app.package.ed25519, app.package.slhdsa) {
        return Err(Why::Signature);
    }
    Ok(app)
}

/// Check `package` and put the program in its own memory. `front` is its data package; it sees as much of the beginning
/// as its right says. The package must stay where it is: each new start copies from it.
pub fn load(package: &'static [u8], front: &[u8]) -> Result<Program, Why> {
    let app = check(package)?;
    let m = app.package.manifest;
    let elf = app.package.elf;
    let parsed = program(elf, m.mem_max).ok_or(Why::Program)?;
    let io = Io::new(app.rights.io_pages as usize).ok_or(Why::NoExchange)?;
    let front = &front[..front.len().min(app.rights.front_kib as usize * 1024)];
    if app.rights.front_kib != 0 && front.is_empty() {
        return Err(Why::NoFront);
    }
    // from here on memory is taken
    let space = crate::el0as::El0As::new().ok_or(Why::Memory)?;
    use crate::el0as::Map;
    let page = |va: usize, kind: Map, bytes: &[u8]| -> Result<usize, Why> {
        let f = alloc().ok_or(Why::Memory)?;
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), f as *mut u8, bytes.len().min(PAGE)) };
        if kind == Map::Code {
            arch_aarch64::mmu::sync_instruction_cache(f, PAGE);
        }
        if space.map(BASE + va, f, kind) { Ok(f) } else { Err(Why::Memory) }
    };
    let mut p = Program {
        elf,
        entry: parsed.entry,
        budget_us: m.budget_us.min(BUDGET_US),
        space,
        image: [0; abi::IMAGE_MAX / PAGE],
        stack: [0; abi::STACK / PAGE],
        memory: [0; abi::IO_PAGES_MAX],
        io,
        front: front.len() as u32,
        ready: false,
        have: 0,
        more: false,
        sup: Sup::new(&POLICY),
        cpu: CpuWindow::new(),
        calls: 0,
        faults: 0,
        wrong: 0,
    };
    for g in &parsed.segs[..parsed.nsegs] {
        let kind = if g.executable() { Map::Code } else if g.writable() { Map::Data } else { Map::DataRo };
        let file = &elf[g.offset..g.offset + g.filesz];
        for k in 0..g.memsz.div_ceil(PAGE) {
            let at = g.vaddr - BASE + k * PAGE;
            p.image[at / PAGE] = page(at, kind, file.get(k * PAGE..).unwrap_or(&[]))?;
        }
    }
    for k in 0..p.stack.len() {
        p.stack[k] = page(abi::STACK_AT + k * PAGE, Map::Data, &[])?;
    }
    for k in 0..io.pages() {
        p.memory[k] = page(abi::IO_AT + k * PAGE, Map::Data, &[])?;
    }
    for (k, part) in front.chunks(PAGE).enumerate() {
        page(abi::FRONT_AT + k * PAGE, Map::DataRo, part)?;
    }
    Ok(p)
}

impl Program {
    /// Where byte `at` of the exchange memory lies, and how many follow it in the same page.
    fn place(&self, at: usize) -> (usize, usize) {
        (self.memory[at / PAGE] + at % PAGE, PAGE - at % PAGE)
    }
    fn write(&self, mut at: usize, mut from: &[u8]) {
        while !from.is_empty() && at < self.io.size() {
            let (to, room) = self.place(at);
            let n = from.len().min(room);
            unsafe { core::ptr::copy_nonoverlapping(from.as_ptr(), to as *mut u8, n) };
            at += n;
            from = &from[n..];
        }
    }
    fn read(&self, mut at: usize, mut to: &mut [u8]) {
        while !to.is_empty() && at < self.io.size() {
            let (from, room) = self.place(at);
            let n = to.len().min(room);
            unsafe { core::ptr::copy_nonoverlapping(from as *const u8, to.as_mut_ptr(), n) };
            at += n;
            to = &mut to[n..];
        }
    }
    fn word(&self, at: usize) -> u32 {
        let mut b = [0; 4];
        self.read(at, &mut b);
        u32::from_le_bytes(b)
    }

    /// The memory of the program as it was at its first start: its own pages from the signed package, the rest empty.
    fn restart(&mut self) {
        (self.ready, self.more, self.have) = (false, false, 0);
        if let Ok(parsed) = crate::elf::parse(self.elf) {
            for g in parsed.segs[..parsed.nsegs].iter().filter(|g| g.writable()) {
                let file = &self.elf[g.offset..g.offset + g.filesz];
                for k in 0..g.memsz.div_ceil(PAGE) {
                    let f = self.image[(g.vaddr - BASE) / PAGE + k];
                    let part = file.get(k * PAGE..).unwrap_or(&[]);
                    unsafe {
                        core::ptr::write_bytes(f as *mut u8, 0, PAGE);
                        core::ptr::copy_nonoverlapping(part.as_ptr(), f as *mut u8, part.len().min(PAGE));
                    }
                }
            }
        }
        for f in self.stack.iter().chain(&self.memory[..self.io.pages()]) {
            unsafe { core::ptr::write_bytes(*f as *mut u8, 0, PAGE) };
        }
    }

    fn failed(&mut self) -> Answer {
        if crate::superv::fault_counts() {
            let _ = self.sup.fault(crate::superv::now_ms());
        } else {
            self.sup.fault_uncounted();
        }
        self.restart();
        Answer::Failed
    }

    fn run(&mut self, cmd: u32, input: &[u8]) -> Answer {
        let head = [abi::MAGIC, cmd, input.len() as u32, abi::ST_NONE, 0, self.front, self.io.size() as u32, 0];
        for (k, w) in head.iter().enumerate() {
            self.write(k * 4, &w.to_le_bytes());
        }
        self.write(abi::HEAD, input);
        (self.more, self.have) = (false, 0);
        self.calls += 1;
        let t0 = crate::clock::ticks();
        unsafe { core::ptr::write_volatile(&raw mut RUNNING, true) };
        let how = crate::el0as::excursion(&self.space, self.entry, BASE + abi::STACK_AT + abi::STACK, self.budget_us as u64);
        unsafe { core::ptr::write_volatile(&raw mut RUNNING, false) };
        self.cpu.charge(crate::clock::ticks().saturating_sub(t0) / (crate::clock::freq() / 1_000_000).max(1));
        if how != crate::Excursion::Exited {
            self.faults += 1;
            return self.failed();
        }
        match self.io.said(cmd, self.word(abi::H_STATUS), self.word(abi::H_OUT)) {
            Said::Out { bytes, more } => {
                let _ = self.sup.ok();
                (self.have, self.more) = (bytes, more);
                Answer::Out { bytes, more }
            }
            Said::BadInput => {
                let _ = self.sup.ok();
                Answer::BadInput
            }
            Said::Wrong => {
                self.wrong += 1;
                self.failed()
            }
        }
    }

    /// One command. An input that does not fit is refused here, never cut. After a start the program gets `CMD_START`
    /// first. `CMD_MORE` is possible only after an answer that said there is more; any other command ends that answer.
    pub fn call(&mut self, cmd: u32, input: &[u8]) -> Answer {
        let now = crate::superv::now_ms();
        if input.len() > self.io.in_max() || cmd == abi::CMD_START || cmd == abi::CMD_MORE && !(self.more && input.is_empty()) {
            return Answer::NotNow;
        }
        if !self.sup.ready(now) || !self.cpu.admit(now, CPU_MS).0 {
            return Answer::NotNow;
        }
        if !self.ready {
            match self.run(abi::CMD_START, &[]) {
                Answer::Out { .. } => self.ready = true,
                other => return other,
            }
        }
        self.run(cmd, input)
    }

    /// Bytes of the last answer from `at` on; how many there were.
    pub fn output(&self, at: usize, to: &mut [u8]) -> usize {
        let n = self.have.saturating_sub(at).min(to.len());
        self.read(self.io.out_at() + at, &mut to[..n]);
        n
    }

    /// Stop an answer that is longer than the asker takes. The program starts again: it broke its right.
    pub fn too_long(&mut self) -> Answer {
        self.wrong += 1;
        self.failed()
    }
}

/// `[P-app-host]`: the test program (`el0-apptest`), twice, in the same place of two address spaces.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    macro_rules! pkg { ($n:literal) => { include_bytes!(concat!(env!("OUT_DIR"), "/app/", $n, ".hqw")) }; }
    static A: &[u8] = pkg!("a");
    static B: &[u8] = pkg!("b");
    static KEY: &[u8] = pkg!("key");
    static WEB: &[u8] = pkg!("web");
    static NONE: &[u8] = pkg!("none");
    static WIN: &[u8] = pkg!("win");
    static WX: &[u8] = pkg!("wx");
    static FRONT: [u8; 6000] = {
        let mut f = [0; 6000];
        let mut i = 0;
        while i < f.len() {
            f[i] = (i * 7 + i / 256) as u8;
            i += 1;
        }
        f
    };
    if A.is_empty() {
        kprint!(" [P-app-host] SKIP — no signed test packages in this build (HEQK_KEYDIR)\n");
        return true;
    }
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-app-host] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    // what does not run
    let why = |p: &'static [u8]| load(p, &FRONT).err();
    row("a package that asks for the web is refused: this kernel cannot give that yet", why(WEB) == Some(Why::Package(Refusal::NotYet(hal::apps::Kind::Web))));
    row("no exchange memory, another place in memory: refused", why(NONE) == Some(Why::NoExchange) && why(WIN) == Some(Why::Window));
    row("signed by another key: refused", why(KEY) == Some(Why::Signature));
    row("writable code: refused", why(WX) == Some(Why::Program));
    row("the right to a data package without one: refused", load(A, &[]).err() == Some(Why::NoFront));
    let (mut a, mut b) = match (load(A, &FRONT), load(B, &FRONT)) {
        (Ok(a), Ok(b)) => (a, b),
        (a, b) => {
            kprint!(" [P-app-host] FAIL — the test programs did not load: {:?} {:?}\n", a.err(), b.err());
            return false;
        }
    };
    static mut BUF: [u8; 65536] = [0; 65536];
    // SAFETY: boot, core 0, this function only
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(BUF) };
    let (big, small) = buf.split_at_mut(32768);
    fn ask<'o>(p: &mut Program, what: u8, n: u64, out: &'o mut [u8]) -> (Answer, &'o [u8]) {
        let mut q = [what; 9];
        q[1..].copy_from_slice(&n.to_le_bytes());
        let r = p.call(abi::CMD_PAGE, &q);
        let n = p.output(0, out);
        (r, &out[..n])
    }
    let two = |a: u32, b: u32| ((b as u64) << 32 | a as u64).to_le_bytes();

    // what they may do
    let mut ok = true;
    for p in [&mut a, &mut b] {
        let most = p.io.in_max();
        big[..most].iter_mut().enumerate().for_each(|(i, x)| *x = (i * 13 + i / 251) as u8);
        big[0] = b'E';
        ok &= p.call(abi::CMD_PAGE, &big[..most]) == Answer::Out { bytes: most - 1, more: false };
        ok &= p.output(0, small) == most - 1 && small[..most - 1] == big[1..most];
        let calls = p.calls;
        ok &= p.call(abi::CMD_PAGE, &big[..most + 1]) == Answer::NotNow && p.calls == calls;
    }
    row("the largest input comes back unchanged; one byte more is refused, not cut", ok);
    let mut o = [0u8; 16];
    ok = ask(&mut a, b'S', 0x1111, &mut o).0 == Answer::Out { bytes: 0, more: false } && ask(&mut b, b'S', 0x2222, &mut o).0 == Answer::Out { bytes: 0, more: false };
    ok &= ask(&mut a, b'G', 0, &mut o).1 == 0x1111u64.to_le_bytes() && ask(&mut b, b'G', 0, &mut o).1 == 0x2222u64.to_le_bytes();
    row("two programs at the same addresses each keep their own memory", ok);
    let sum = FRONT.iter().fold(0u32, |s, x| s.wrapping_mul(31).wrapping_add(*x as u32));
    ok = ask(&mut a, b'F', 0, &mut o).1 == two(6000, sum) && ask(&mut b, b'F', 0, &mut o).1 == two(0, 0);
    row("the program with the right reads the front of its data package, the other gets none", ok);
    let half = a.io.out_max();
    ok = ask(&mut a, b'P', 3, small).0 == Answer::Out { bytes: half, more: true } && small[..half].iter().all(|x| *x == 0);
    ok &= a.call(abi::CMD_MORE, &[]) == Answer::Out { bytes: half, more: true } && a.output(0, small) == half && small[..half].iter().all(|x| *x == 1);
    ok &= a.call(abi::CMD_MORE, &[]) == Answer::Out { bytes: half, more: false } && a.output(half - 1, small) == 1 && small[0] == 2;
    ok &= a.call(abi::CMD_MORE, &[]) == Answer::NotNow && a.call(abi::CMD_START, &[]) == Answer::NotNow;
    row("an answer in three pieces; no fourth piece, no second start", ok);

    // what they may not do: each ends the call, the memory is as new and the next call is answered
    let mut ends = |p: &mut Program, what: u8, n: u64| {
        let (f, w) = (p.faults, p.wrong);
        let r = crate::superv::deliberate(|| ask(p, what, n, &mut o).0);
        let counted = p.faults + p.wrong == f + w + 1;
        let fresh = ask(p, b'C', 0, &mut o) == (Answer::Out { bytes: 8, more: false }, &two(1, 0x5157_0002)[..]);
        let one = r == Answer::Failed && counted && fresh;
        if !one {
            kprint!("   [P-app-host]      {} {:#x}: {:?} counted={} fresh={}\n", what as char, n, r, counted, fresh);
        }
        one
    };
    let at = |x: usize| (BASE + x) as u64;
    let kernel = [selftest as *const () as u64, &raw const RUNNING as u64, a.stack[0] as u64, b.memory[0] as u64, a.space.root as u64];
    ok = kernel.iter().all(|k| ends(&mut b, b'r', *k)) && kernel.iter().all(|k| ends(&mut b, b'w', *k));
    row("the kernel's code and data, the other program's pages, a page table: no reading, no writing", ok);
    ok = [0u64, 0x0900_0000, 0x0800_0000, 0x0a00_0000].iter().all(|d| ends(&mut b, b'r', *d));
    row("address 0 and devices: no reading", ok);
    let (past_a, past_b, code) = (at(abi::IO_AT + a.io.size()), at(abi::IO_AT + b.io.size()), a.entry as u64);
    ok = ends(&mut a, b'r', past_a) && ends(&mut b, b'r', past_b) && ends(&mut b, b'r', at(abi::FRONT_AT));
    ok &= ends(&mut a, b'r', at(abi::FRONT_AT + 8192)) && ends(&mut a, b'r', at(abi::STACK_AT - 8)) && ends(&mut a, b'r', at(abi::STACK_AT + abi::STACK));
    row("one byte past the exchange memory, the front or the stack; the front without the right: no reading", ok);
    ok = ends(&mut a, b'w', code) && ends(&mut a, b'w', at(abi::FRONT_AT)) && ends(&mut a, b'x', at(abi::IO_AT)) && ends(&mut a, b'x', at(abi::STACK_AT)) && ends(&mut a, b'x', at(abi::FRONT_AT));
    row("no writing to code or the front, no running from the exchange memory, the stack or the front", ok);
    ok = (0..64u64).chain([u64::MAX, 1 << 32 | 6]).filter(|n| *n != 6).all(|n| ends(&mut b, b'v', n));
    row("every system call but the way out ends the program", ok);
    ok = ends(&mut b, b'h', 0);
    row("a program that never ends is ended", ok);
    ok = [b.io.out_max() as u64 + 1, u32::MAX as u64].iter().all(|n| ends(&mut b, b'l', *n)) && [3, 0xdead, u32::MAX as u64].iter().all(|s| ends(&mut b, b's', *s)) && ends(&mut b, b's', 2) && ends(&mut b, b'p', 0);
    row("a false length, an unknown status, an empty piece, a panic: not believed", ok);
    let _ = ask(&mut b, b'P', u32::MAX as u64, small);
    let mut pieces = 1;
    while pieces < 40 && b.call(abi::CMD_MORE, &[]) == (Answer::Out { bytes: b.io.out_max(), more: true }) {
        pieces += 1;
    }
    ok = pieces == 40 && crate::superv::deliberate(|| b.too_long()) == Answer::Failed && b.call(abi::CMD_MORE, &[]) == Answer::NotNow;
    ok &= ask(&mut b, b'C', 0, &mut o).1 == two(1, 0x5157_0002);
    row("an answer without an end is cut by the asker, and the program starts again", ok);
    ok = ask(&mut a, b'G', 0, &mut o).1 == [0; 8] && a.faults > 0;
    // failures that count: the second in a row makes it wait. The wait is made longer here, as this machine may be slow.
    ok &= ask(&mut a, b'p', 0, &mut o).0 == Answer::Failed && a.sup.next_ok_ms <= a.sup.last_fault_ms;
    ok &= ask(&mut a, b'p', 0, &mut o).0 == Answer::Failed && a.sup.next_ok_ms > a.sup.last_fault_ms;
    a.sup.next_ok_ms += 60_000;
    let calls = a.calls;
    ok &= ask(&mut a, b'C', 0, &mut o).0 == Answer::NotNow && a.calls == calls;
    ok &= ask(&mut b, b'C', 0, &mut o).1 == two(2, 0x5157_0003);
    row("after two failures in a row it waits, and the other program does not", ok);
    kprint!(" [P-app-host] {} — ADR 0095: a program that people install runs with exactly its rights, in its own memory; {} calls, {} faults and {} broken answers contained\n",
        if good { "PASS" } else { "FAIL" }, a.calls + b.calls, a.faults + b.faults, a.wrong + b.wrong);
    good
}

/// `[P-app-site]`: the page server (`el0-pages`), the first real program, with a small website as its data package. The
/// kernel sends the page itself, from the place the program names.
#[cfg(not(feature = "cm5"))]
pub fn site_selftest() -> bool {
    static PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/site.hqw"));
    static SITE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/site.pkg"));
    static HOME: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/www/index.html"));
    static PICTURE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/www/picture.png"));
    static MISSING: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/www/404.html"));
    if PROGRAM.is_empty() {
        kprint!(" [P-app-site] SKIP — no signed page server in this build (HEQK_KEYDIR)\n");
        return true;
    }
    // where the pages begin: the header says how many entries and how much text come before them (`heqk-site`)
    let word = |at: usize| u32::from_le_bytes([SITE[at], SITE[at + 1], SITE[at + 2], SITE[at + 3]]) as usize;
    let front = 64 + 64 * word(24) + word(28);
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-app-site] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    let mut p = match load(PROGRAM, &SITE[..front]) {
        Ok(p) => p,
        Err(why) => {
            kprint!(" [P-app-site] FAIL — the page server did not load: {:?}\n", why);
            return false;
        }
    };
    static mut OUT: [u8; 8192] = [0; 8192];
    static mut IN: [u8; 8200] = [b'a'; 8200];
    // SAFETY: boot, core 0, this function only
    let (out, long) = unsafe { (&mut *core::ptr::addr_of_mut!(OUT), &mut *core::ptr::addr_of_mut!(IN)) };
    // the answer to a request: what the program says, checked, and the page
    fn ask(p: &mut Program, request: &[u8], front: usize, out: &mut [u8; 8192]) -> Option<(u16, bool, usize, &'static [u8])> {
        let Answer::Out { more: false, .. } = p.call(abi::CMD_PAGE, request) else { return None };
        let n = p.output(0, out);
        let t = heqk_site::exchange::take(&out[..n], request.len(), front, SITE.len())?;
        Some((t.status, t.keep, t.used, SITE.get(t.from..t.from + t.bytes)?))
    }
    let mut is = |p: &mut Program, request: &[u8], status: u16, keep: bool, page: &[u8]| ask(p, request, front, out).is_some_and(|(s, k, used, b)| s == status && k == keep && b == page && (!keep || used == request.len()));
    let ok = is(&mut p, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", 200, true, HOME) && is(&mut p, b"GET /picture.png HTTP/1.1\r\nHost: a\r\n\r\n", 200, true, PICTURE);
    row("a page and a picture of 20,000 bytes, each its own bytes", ok);
    let ok = is(&mut p, b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n", 200, true, b"") && is(&mut p, b"GET /no HTTP/1.1\r\nHost: a\r\n\r\n", 404, true, MISSING);
    row("only the head; a page that is not there", ok);
    let ok = is(&mut p, b"POST / HTTP/1.1\r\nHost: a\r\n\r\n", 405, false, b"") && is(&mut p, b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400, false, b"") && is(&mut p, b"\0\xff\r\n\r\n", 400, false, b"");
    row("a request that changes something, one with two hosts, and noise end the connection", ok);
    let ok = p.call(abi::CMD_PAGE, b"GET / HTTP/1.1\r\nHos") == Answer::Out { bytes: 0, more: false } && p.call(abi::CMD_PAGE, b"") == Answer::Out { bytes: 0, more: false };
    row("half a request: no answer yet", ok);
    long[..6].copy_from_slice(b"GET /a");
    let ok = is(&mut p, &long[..8192], 431, false, b"") && is(&mut p, &long[..], 431, false, b"");
    row("a head that does not end", ok);
    let two = b"GET /picture.png HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let first = ask(&mut p, two, front, out).map(|(_, _, used, b)| (used, b == PICTURE));
    let ok = first.is_some_and(|(used, whole)| whole && ask(&mut p, &two[used..], front, out).is_some_and(|(_, _, n, b)| b == HOME && used + n == two.len()));
    row("two requests at once, one after the other", ok);
    let us = |t: u64| t * 1_000_000 / crate::clock::freq().max(1);
    let t0 = crate::clock::ticks();
    let ok = (0..100).all(|_| ask(&mut p, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", front, out).is_some());
    let each = us(crate::clock::ticks().saturating_sub(t0)) / 100;
    row("a hundred requests in a row", ok && p.faults + p.wrong == 0);
    // the front of something else: the program does not start, and nothing is asked of it
    let ok = load(PROGRAM, HOME).is_ok_and(|mut q| crate::superv::deliberate(|| q.call(abi::CMD_PAGE, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")) == Answer::Failed && q.wrong == 1);
    row("a data package that is no website: no answer", ok);
    kprint!(" [P-app-site] {} — ADR 0095: the page server runs as a program that people install; it sees the front of {} bytes, the kernel sends the pages; {} us a request in emulation\n",
        if good { "PASS" } else { "FAIL" }, front, each);
    good
}
