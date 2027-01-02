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
//! - **Everything is given back.** [`Program::end`] returns every page, emptied, and the address space (`framefree`, ADR
//!   0061 D3). A load that stops halfway does the same. A page that the pool refuses stays taken and is counted ([`lost`]).
//!
//! - **The owner sees it.** A failure and the first good answer after it are in the recovery journal
//!   (`/api/recoveries`), for now as `other`.
//!
//! With `programs` alone there is only [`page_server`], which is part of the image: nothing here then reads a package of a program, checks one or
//! starts one, and no key for programs is in that image. All that comes with `apps`.
//!
//! The web page is in `appsweb`, what a program keeps and the clock in `appsdata`.

use crate::el0as::Map;
use hal::appabi::{self as abi, Io, Said};
use hal::apps::{Refusal, Rights};
use hal::superv::{CpuWindow, Entry, Exhausted, StateClass, Sup};
#[cfg(feature = "apps")]
use hal::workload as wl;

macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

const PAGE: usize = 4096;
/// All programs together, for the recovery journal. It has no place of its own there yet, so the journal says `other`; it
/// gets one with its answers in `docs/security/component-watch.toml` when programs ship.
const NAME: &str = "app";
#[cfg(feature = "cm5")]
pub const BASE: usize = abi::BASE_CM5;
#[cfg(not(feature = "cm5"))]
pub const BASE: usize = abi::BASE_QEMU;
#[cfg(all(feature = "apps", feature = "cm5"))]
const TARGET: u8 = wl::TARGET_CM5_A76;
#[cfg(all(feature = "apps", not(feature = "cm5")))]
const TARGET: u8 = wl::TARGET_QEMU_VIRT;

/// A machine of its own, not the emulator of one: only there time says something.
pub const REAL: bool = cfg!(any(feature = "cm5", all(feature = "cloud", not(feature = "vmgate"))));
/// The longest one call of an installed program may take, whatever its manifest says.
#[cfg(feature = "apps")]
const BUDGET_US: u32 = if REAL { 20_000 } else { 2_000_000 };
/// All calls of one installed program per second, in ms. 0 = measured only. The value for a cloud machine is the one of the CM5, not measured there yet.
const CPU_MS: u32 = if REAL { 100 } else { 0 };
/// The same for a program that is part of this image (`visitors`): it serves everybody at once, so it has no share of a second.
#[cfg(feature = "visitors")]
const OWN: (u32, u32) = (2_000_000, 0);

/// The largest answer of a program: it has to fit into the 64 KiB of a connection.
pub const WEB_KIB: u32 = 60;
/// What this kernel gives one program at most.
pub const MOST: Rights = Rights { io_pages: abi::IO_PAGES_MAX as u32, front_kib: (abi::FRONT_MAX / 1024) as u32, web_kib: WEB_KIB, store_kib: hal::appdata::BLOCKS * 4, timer_s: 10, memory_kib: (abi::MEMORY_MAX / 1024) as u32, line: cfg!(feature = "accounts") as u32 };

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
    /// It has the right to keep something, and this device has no room or no key for that.
    NoStore,
    /// All programs together have as much data memory as this kernel gives them.
    AllTaken,
}

/// Is a program people installed running right now? Core 0 only, for `handle_lower_sync`.
static mut RUNNING: bool = false;
pub fn running() -> bool {
    unsafe { core::ptr::read_volatile(&raw const RUNNING) }
}

/// The gate lets the pages run out after so many.
#[cfg(not(feature = "cm5"))]
static mut LEFT: usize = usize::MAX;

fn alloc() -> Option<usize> {
    #[cfg(not(feature = "cm5"))]
    unsafe {
        LEFT = LEFT.checked_sub(1)?;
    }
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

/// Pages that could not be given back since the start. Not 0 is a fault of this kernel. Core 0 only.
static mut LOST: usize = 0;
pub fn lost() -> usize {
    unsafe { core::ptr::read_volatile(&raw const LOST) }
}

/// Data memory (`Memory`) of all programs together: so many pages at most, whatever each one's right says.
pub const MEMORY_ALL: usize = 16 << 20 >> 12;
/// So many of them are taken. Core 0 only.
static mut MEMORY_USED: usize = 0;
pub fn memory_used() -> usize {
    unsafe { core::ptr::read_volatile(&raw const MEMORY_USED) }
}
fn memory_add(more: usize, less: usize) {
    unsafe { core::ptr::write_volatile(&raw mut MEMORY_USED, memory_used() + more - less) };
}

fn free(pages: &[usize]) {
    #[cfg(feature = "cm5")]
    let done = arch_aarch64::mmu_cm5::free_frames(pages);
    #[cfg(not(feature = "cm5"))]
    let done = arch_aarch64::Mmu.free_frames(pages);
    unsafe { core::ptr::write_volatile(&raw mut LOST, lost() + pages.len() - done) };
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
    /// It wants this block of what it keeps, or wants it written (`appsdata`). The number is within its right.
    Block { write: bool, number: u32 },
    /// It broke, ran too long or broke the rules, and starts again.
    Failed,
    /// Not run: it waits after a failure, its time for this second is used, or this call makes no sense now.
    NotNow,
}

pub struct Program {
    elf: &'static [u8],
    entry: usize,
    budget_us: u32,
    cpu_ms: u32,
    space: crate::el0as::El0As,
    /// The page of the program at each place of its part, 0 for a gap.
    image: [usize; abi::IMAGE_MAX / PAGE],
    stack: [usize; abi::STACK / PAGE],
    memory: [usize; abi::IO_PAGES_MAX],
    front_pages: [usize; abi::FRONT_MAX / PAGE],
    data: [usize; abi::MEMORY_MAX / PAGE],
    /// So many pages of `data` are its right, and count in [`memory_used`] until it ends.
    data_n: usize,
    io: Io,
    front: u32,
    /// It answered `CMD_START` since its last start.
    ready: bool,
    /// The bytes of its last answer, and whether it has more.
    have: usize,
    more: bool,
    /// So many blocks it may keep, and whether it waits for one.
    blocks: u32,
    asked: bool,
    /// Its right `Timer`, 0 without it.
    pub timer_s: u32,
    sup: Sup,
    /// Its last failure stands open in the journal. Only its own good answer closes that, not another program's.
    open: bool,
    since_ms: u64,
    ran_ms: u64,
    /// It has answered a command, not only started.
    answered: bool,
    /// The store knows that this version works.
    settled: bool,
    cpu: CpuWindow,
    pub calls: u64,
    /// Faults, calls that took too long, and system calls it does not have.
    pub faults: u64,
    pub wrong: u64,
}

#[cfg(feature = "apps")]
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
    if app.rights.io_pages == 0 || app.rights.store_kib != 0 && !Io::new(app.rights.io_pages as usize).is_some_and(Io::holds_a_block) {
        return Err(Why::NoExchange);
    }
    // ADR 0095 D7: HookProbe only, with the key for workloads.
    if !crate::trustkeys::verify(crate::trustkeys::Use::Workload, &app.digest(), app.package.ed25519, app.package.slhdsa) {
        return Err(Why::Signature);
    }
    Ok(app)
}

#[cfg(feature = "apps")]
/// Check `package` and put the program in its own memory. `front` is its data package; it sees as much of the beginning
/// as its right says. The package must stay where it is: each new start copies from it.
pub fn load(package: &'static [u8], front: &[u8]) -> Result<Program, Why> {
    let app = check(package)?;
    let m = app.package.manifest;
    begin(app.package.elf, m.mem_max, (m.budget_us.min(BUDGET_US), CPU_MS), &app.rights, front)
}

/// Start the page server (`visitors`), the one program that is part of this kernel's own image: nobody installed it, so its package is the
/// image, which the boot has checked. It gets exchange memory and a data package, no other right, and is watched like any other.
#[cfg(feature = "visitors")]
pub fn page_server(front: &[u8]) -> Result<Program, Why> {
    static PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/el0_pages.elf"));
    /// Room for the longest request.
    const IO_PAGES: u32 = 5;
    if front.len() > abi::FRONT_MAX {
        return Err(Why::Memory);
    }
    begin(PROGRAM, abi::IMAGE_MAX as u64, OWN, &Rights { io_pages: IO_PAGES, front_kib: MOST.front_kib, web_kib: 0, store_kib: 0, timer_s: 0, memory_kib: 0, line: 0 }, front)
}

/// Start the reader of one form of a public website: as [`page_server`], with exchange memory and nothing else. Ended after that form.
#[cfg(all(feature = "visitors", feature = "mcserve"))]
pub fn form_reader() -> Result<Program, Why> {
    static PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/el0_form.elf"));
    /// Room for the longest form, and for what it says.
    const IO_PAGES: u32 = 13;
    begin(PROGRAM, abi::IMAGE_MAX as u64, OWN, &Rights { io_pages: IO_PAGES, front_kib: 0, web_kib: 0, store_kib: 0, timer_s: 0, memory_kib: 0, line: 0 }, &[])
}

/// `limits`: the longest one call may take, in us, and all calls of a second together, in ms (0: no limit).
fn begin(elf: &'static [u8], mem_max: u64, (budget_us, cpu_ms): (u32, u32), rights: &Rights, front: &[u8]) -> Result<Program, Why> {
    let data_n = (rights.memory_kib as usize * 1024).div_ceil(PAGE);
    let parsed = program(elf, mem_max).ok_or(Why::Program)?;
    let io = Io::new(rights.io_pages as usize).ok_or(Why::NoExchange)?;
    let front = &front[..front.len().min(rights.front_kib as usize * 1024)];
    if rights.front_kib != 0 && front.is_empty() {
        return Err(Why::NoFront);
    }
    if memory_used() + data_n > MEMORY_ALL {
        return Err(Why::AllTaken);
    }
    // from here on memory is taken
    arch_aarch64::framefree::set_root_busy(crate::framefree_root_busy);
    let space = crate::el0as::El0As::new().ok_or(Why::Memory)?;
    let mut p = Program {
        elf,
        entry: parsed.entry,
        budget_us,
        cpu_ms,
        space,
        image: [0; abi::IMAGE_MAX / PAGE],
        stack: [0; abi::STACK / PAGE],
        memory: [0; abi::IO_PAGES_MAX],
        front_pages: [0; abi::FRONT_MAX / PAGE],
        data: [0; abi::MEMORY_MAX / PAGE],
        data_n,
        io,
        front: front.len() as u32,
        ready: false,
        have: 0,
        more: false,
        blocks: hal::appdata::blocks(rights.store_kib),
        asked: false,
        timer_s: rights.timer_s,
        sup: Sup::new(&POLICY),
        open: false,
        since_ms: crate::superv::now_ms(),
        ran_ms: 0,
        answered: false,
        settled: false,
        cpu: CpuWindow::new(),
        calls: 0,
        faults: 0,
        wrong: 0,
    };
    memory_add(data_n, 0);
    if p.fill(&parsed, front).is_none() {
        p.end();
        return Err(Why::Memory);
    }
    Ok(p)
}

impl Program {
    /// One page for the program at `va` of its part, with `bytes` in front and the rest empty.
    fn page(&self, va: usize, kind: Map, bytes: &[u8]) -> Option<usize> {
        let f = alloc()?;
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), f as *mut u8, bytes.len().min(PAGE)) };
        if kind == Map::Code {
            arch_aarch64::mmu::sync_instruction_cache(f, PAGE);
        }
        if !self.space.map(BASE + va, f, kind) {
            free(&[f]);
            return None;
        }
        Some(f)
    }

    /// All its memory. `None`: there was not enough, and [`Program::end`] gives back what was taken.
    fn fill(&mut self, parsed: &crate::elf::ParsedElf, front: &[u8]) -> Option<()> {
        for g in &parsed.segs[..parsed.nsegs] {
            let kind = if g.executable() { Map::Code } else if g.writable() { Map::Data } else { Map::DataRo };
            let file = &self.elf[g.offset..g.offset + g.filesz];
            for k in 0..g.memsz.div_ceil(PAGE) {
                let at = g.vaddr - BASE + k * PAGE;
                self.image[at / PAGE] = self.page(at, kind, file.get(k * PAGE..).unwrap_or(&[]))?;
            }
        }
        for k in 0..self.stack.len() {
            self.stack[k] = self.page(abi::STACK_AT + k * PAGE, Map::Data, &[])?;
        }
        for k in 0..self.io.pages() {
            self.memory[k] = self.page(abi::IO_AT + k * PAGE, Map::Data, &[])?;
        }
        for (k, part) in front.chunks(PAGE).enumerate() {
            self.front_pages[k] = self.page(abi::FRONT_AT + k * PAGE, Map::DataRo, part)?;
        }
        for k in 0..self.data_n {
            self.data[k] = self.page(abi::MEMORY_AT + k * PAGE, Map::Data, &[])?;
        }
        Some(())
    }

    /// The program ends for good and all its memory goes back, emptied. False: its address space is in use, nothing has
    /// changed, ask again. After `true` it answers no call, and ending it once more does nothing.
    pub fn end(&mut self) -> bool {
        if self.ended() {
            return true;
        }
        if !self.space.end() {
            return false;
        }
        self.space = crate::el0as::El0As { root: 0, asid: 0 };
        (self.ready, self.more, self.have, self.asked) = (false, false, 0, false);
        // the pages of each part to its front, then away with them
        for part in [&mut self.image[..], &mut self.stack, &mut self.memory, &mut self.front_pages, &mut self.data] {
            let mut n = 0;
            for k in 0..part.len() {
                let f = core::mem::take(&mut part[k]);
                if f != 0 {
                    part[n] = f;
                    n += 1;
                }
            }
            free(&part[..n]);
            part[..n].fill(0);
        }
        memory_add(0, core::mem::take(&mut self.data_n));
        true
    }
    /// [`Program::end`] said no, and nobody will ask again: its pages are lost until the next start, and counted so.
    #[cfg(feature = "visitors")]
    pub fn give_up(self) {
        let n = [&self.image[..], &self.stack, &self.memory, &self.front_pages, &self.data].iter().flat_map(|part| part.iter()).filter(|f| **f != 0).count();
        unsafe { core::ptr::write_volatile(&raw mut LOST, lost() + n) };
    }
    pub fn ended(&self) -> bool {
        self.space.root == 0
    }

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
        (self.ready, self.more, self.have, self.asked) = (false, false, 0, false);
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
        for f in self.stack.iter().chain(&self.memory[..self.io.pages()]).chain(&self.data[..self.data_n]) {
            unsafe { core::ptr::write_bytes(*f as *mut u8, 0, PAGE) };
        }
    }

    /// `how` the call ended, or `None` for an answer that broke the rules.
    fn failed(&mut self, how: Option<crate::Excursion>) -> Answer {
        match how {
            Some(h) => crate::superv::server_fault(NAME, h == crate::Excursion::Timeout),
            None => crate::superv::server_complaint(NAME, crate::superv::WHY_BAD_LENGTH),
        };
        self.open = true;
        if crate::superv::fault_counts() {
            let _ = self.sup.fault(crate::superv::now_ms());
        } else {
            self.sup.fault_uncounted();
        }
        self.restart();
        Answer::Failed
    }

    /// A start that works closes nothing: a program that breaks at every request starts well each time.
    fn good(&mut self, cmd: u32) {
        let _ = self.sup.ok();
        self.answered |= cmd != abi::CMD_START;
        if cmd != abi::CMD_START && core::mem::take(&mut self.open) {
            crate::superv::server_ok(NAME);
        }
    }

    fn run(&mut self, cmd: u32, input: &[u8]) -> Answer {
        let head = [abi::MAGIC, cmd, input.len() as u32, abi::ST_NONE, 0, self.front, self.io.size() as u32, (self.data_n * PAGE) as u32];
        for (k, w) in head.iter().enumerate() {
            self.write(k * 4, &w.to_le_bytes());
        }
        self.write(abi::HEAD, input);
        (self.more, self.have, self.asked) = (false, 0, false);
        self.calls += 1;
        self.ran_ms = crate::superv::now_ms();
        let t0 = crate::clock::ticks();
        unsafe { core::ptr::write_volatile(&raw mut RUNNING, true) };
        let how = crate::el0as::excursion(&self.space, self.entry, BASE + abi::STACK_AT + abi::STACK, self.budget_us as u64);
        unsafe { core::ptr::write_volatile(&raw mut RUNNING, false) };
        self.cpu.charge(crate::clock::ticks().saturating_sub(t0) / (crate::clock::freq() / 1_000_000).max(1));
        if how != crate::Excursion::Exited {
            self.faults += 1;
            return self.failed(Some(how));
        }
        match self.io.said(cmd, self.word(abi::H_STATUS), self.word(abi::H_OUT), self.blocks > 0) {
            Said::Out { bytes, more } => {
                self.good(cmd);
                (self.have, self.more) = (bytes, more);
                Answer::Out { bytes, more }
            }
            Said::BadInput => {
                self.good(cmd);
                Answer::BadInput
            }
            Said::Block { write } if self.word(self.io.out_at()) < self.blocks => {
                let number = self.word(self.io.out_at());
                self.good(cmd);
                (self.have, self.asked) = (if write { abi::BLOCK_MAX } else { 0 }, true);
                Answer::Block { write, number }
            }
            Said::Wrong | Said::Block { .. } => {
                self.wrong += 1;
                self.failed(None)
            }
        }
    }

    /// One command. An input that does not fit is refused here, never cut. After a start the program gets `CMD_START`
    /// first. `CMD_MORE` is possible only after an answer that said there is more; any other command ends that answer.
    pub fn call(&mut self, cmd: u32, input: &[u8]) -> Answer {
        let now = crate::superv::now_ms();
        if self.ended() {
            return Answer::NotNow;
        }
        if input.len() > self.io.in_max() || cmd == abi::CMD_START || cmd == abi::CMD_MORE && !(self.more && input.is_empty()) || cmd == abi::CMD_BLOCK && !self.asked {
            return Answer::NotNow;
        }
        if !self.sup.ready(now) || !self.cpu.admit(now, self.cpu_ms).0 {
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

    /// When its last call began, in ms since the start.
    pub fn ran_ms(&self) -> u64 {
        self.ran_ms
    }

    /// The right `Store`, in blocks.
    pub fn blocks(&self) -> u32 {
        self.blocks
    }

    /// The most it takes at once.
    pub fn in_max(&self) -> usize {
        self.io.in_max()
    }

    /// Tests only: the wait after a failure is over.
    #[cfg(not(any(feature = "cm5", feature = "cloud")))]
    pub fn no_wait(&mut self) {
        self.sup.next_ok_ms = 0;
    }

    /// Stop an answer that is longer than the asker takes. The program starts again: it broke its right.
    pub fn too_long(&mut self) -> Answer {
        if self.ended() {
            return Answer::NotNow;
        }
        self.wrong += 1;
        self.failed(None)
    }
}

#[cfg(feature = "apps")]
/// `[P-app-host]`: the test program (`el0-apptest`), twice, in the same place of two address spaces.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
pub fn selftest() -> bool {
    macro_rules! pkg { ($n:literal) => { include_bytes!(concat!(env!("OUT_DIR"), "/app/", $n, ".hqw")) }; }
    static A: &[u8] = pkg!("a");
    static B: &[u8] = pkg!("b");
    static KEY: &[u8] = pkg!("key");
    static STORE: &[u8] = pkg!("store");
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
    row("a package that wants to keep something and has no room to exchange a block is refused", why(STORE) == Some(Why::NoExchange));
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
    let saved = crate::superv::swap(hal::superv::Journal::new());
    ok &= ask(&mut a, b'p', 0, &mut o).0 == Answer::Failed && a.sup.next_ok_ms <= a.sup.last_fault_ms;
    ok &= ask(&mut a, b'p', 0, &mut o).0 == Answer::Failed && a.sup.next_ok_ms > a.sup.last_fault_ms;
    a.sup.next_ok_ms += 60_000;
    let calls = a.calls;
    ok &= ask(&mut a, b'C', 0, &mut o).0 == Answer::NotNow && a.calls == calls;
    ok &= ask(&mut b, b'C', 0, &mut o).1 == two(2, 0x5157_0003);
    row("after two failures in a row it waits, and the other program does not", ok);
    use hal::superv::{Kind, Outcome};
    let entry = || crate::superv::journal().newest_first().next().map(|e| (hal::superv::component_name(e.component), e.kind, e.outcome, e.repeats));
    let is = |want: (Kind, Outcome, u16)| {
        let one = entry() == Some(("other", want.0, want.1, want.2));
        if !one {
            kprint!("   [P-app-host]      {:?}, not {:?}\n", entry(), want);
        }
        one
    };
    ok = is((Kind::Complaint, Outcome::Pending, 1)); // `b` answered in between, and closed nothing
    a.sup.next_ok_ms = 0;
    ok &= ask(&mut a, b'C', 0, &mut o).0 == Answer::Out { bytes: 8, more: false };
    ok &= is((Kind::Complaint, Outcome::Recovered, 1));
    ok &= ask(&mut b, b'r', 0, &mut o).0 == Answer::Failed;
    ok &= is((Kind::Exception, Outcome::Pending, 0));
    ok &= ask(&mut b, b'C', 0, &mut o).0 == Answer::Out { bytes: 8, more: false };
    ok &= is((Kind::Exception, Outcome::Recovered, 0));
    let _ = crate::superv::swap(saved);
    row("the recovery journal has its failures, open until this program answers again", ok);
    kprint!(" [P-app-host] {} — ADR 0095: a program that people install runs with exactly its rights, in its own memory; {} calls, {} faults and {} broken answers contained\n",
        if good { "PASS" } else { "FAIL" }, a.calls + b.calls, a.faults + b.faults, a.wrong + b.wrong);
    good
}

#[cfg(feature = "apps")]
/// `[P-app-memory]`: what a program took is free again after its end, wherever its load stopped.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
pub fn memory_selftest() -> bool {
    use arch_aarch64::framefree as ff;
    static A: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/a.hqw"));
    static B: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/b.hqw"));
    static LARGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/large.hqw"));
    static SMALL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/small.hqw"));
    static FRONT: [u8; 6000] = [7; 6000];
    if A.is_empty() {
        kprint!(" [P-app-memory] SKIP — no signed test packages in this build (HEQK_KEYDIR)\n");
        return true;
    }
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-app-memory] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    let used = || (ff::stats().in_use, ff::roots(), lost());
    let ask = |p: &mut Program, what: u8, n: u64| {
        let mut q = [what; 9];
        q[1..].copy_from_slice(&n.to_le_bytes());
        let r = p.call(abi::CMD_PAGE, &q);
        let mut o = [0u8; 8];
        let n = p.output(0, &mut o);
        (r, n, u64::from_le_bytes(o))
    };
    let Ok(mut stays) = load(B, &[]) else {
        kprint!(" [P-app-memory] FAIL — the test program did not load\n");
        return false;
    };
    let before = used();
    let mut ok = ask(&mut stays, b'S', 0x2222).0 == Answer::Out { bytes: 0, more: false };

    // one life
    let Ok(mut p) = load(A, &FRONT) else {
        kprint!(" [P-app-memory] FAIL — the test program did not load\n");
        return false;
    };
    let taken = used().0 - before.0;
    ok &= ask(&mut p, b'S', 0x5ec7_e75e_c7e7).0 == Answer::Out { bytes: 0, more: false };
    let mut own = [0usize; 64];
    let mut n = 0;
    for f in p.image.iter().chain(&p.stack).chain(&p.memory).chain(&p.front_pages).filter(|f| **f != 0) {
        own[n] = *f;
        n += 1;
    }
    let inside = crate::el0as::inside(&p.space, || p.space.end());
    ok &= !inside && !p.ended() && used().0 == before.0 + taken && ask(&mut p, b'G', 0).2 == 0x5ec7_e75e_c7e7;
    row("while its address space is in use it cannot be ended, and goes on", ok);
    let t = ff::cntpct();
    ok = p.end();
    let us = (ff::cntpct() - t) * 1_000_000 / ff::cntfrq().max(1);
    ok &= p.ended() && used() == before && n > 20 && taken as usize > n;
    row("after its end every page and its address space are free", ok);
    ok = own[..n].iter().all(|f| (0..PAGE / 8).all(|k| unsafe { core::ptr::read_volatile((*f as *const u64).add(k)) } == 0));
    row("and nothing of it is left in them", ok);
    ok = p.end() && ask(&mut p, b'G', 0).0 == Answer::NotNow && p.too_long() == Answer::NotNow && used() == before;
    row("it answers no call, and a second end does nothing", ok);

    // the pool's own check still holds when it looks at many pages at once: a page that another program has is kept
    let (kept, spare) = (stays.stack[0], alloc().unwrap_or(0));
    ok = spare != 0 && arch_aarch64::Mmu.free_frames(&[spare, kept, spare]) == 1 && ff::is_allocated(kept) && !ff::is_allocated(spare);
    row("of three pages, one in use and one given twice, exactly one goes back", ok && used() == before);

    // the memory runs out at every page of a load
    let mut stops = 0;
    ok = loop {
        unsafe { LEFT = stops };
        let r = load(A, &FRONT);
        unsafe { LEFT = usize::MAX };
        match r {
            Err(Why::Memory) if used() == before => stops += 1,
            Ok(mut p) => break stops == n && p.end() && used() == before,
            _ => break false,
        }
    };
    row("too little memory, at each page of a load: refused, and all of it is given back", ok);

    // many lives
    let top = ff::watermark_pa();
    ok = (0..40u64).all(|k| load(A, &FRONT).is_ok_and(|mut p| ask(&mut p, b'G', 0).2 == 0 && ask(&mut p, b'S', k).1 == 0 && p.end()));
    ok &= used() == before && ff::watermark_pa() == top;
    row("40 lives in a row, each with empty memory: no page more than for one", ok);

    // the right to more data memory
    let two = |a: u32, b: u32| (b as u64) << 32 | a as u64;
    let at = |x: usize| (BASE + x) as u64;
    let (Ok(mut large), Ok(mut small)) = (load(LARGE, &[]), load(SMALL, &[])) else {
        kprint!(" [P-app-memory] FAIL — a program with more memory did not load\n");
        return false;
    };
    let whole = abi::MEMORY_MAX as u32;
    ok = ask(&mut large, b'M', u64::MAX).2 == two(whole, 0) && ask(&mut large, b'M', 7).2 == two(whole, 0) && ask(&mut small, b'M', 9).2 == two(68 << 10, 0) && ask(&mut large, b'M', 8).2 == two(whole, 0);
    ok &= ask(&mut stays, b'M', 0).2 == 0 && ask(&mut stays, b'S', 0x2222).1 == 0;
    row("more memory: 2 MiB and 68 KiB, empty at the start, kept from call to call, each its own; without the right none", ok);
    let ends = |p: &mut Program, what: u8, n: u64| crate::superv::deliberate(|| ask(p, what, n).0) == Answer::Failed && ask(p, b'M', 5).2 >> 32 == 0;
    ok = ends(&mut large, b'r', at(abi::MEMORY_AT + abi::MEMORY_MAX)) && ends(&mut large, b'r', at(abi::MEMORY_AT - 1)) && ends(&mut large, b'x', at(abi::MEMORY_AT));
    ok &= ends(&mut small, b'r', at(abi::MEMORY_AT + (68 << 10))) && ends(&mut small, b'w', at(abi::MEMORY_AT + (68 << 10))) && ends(&mut small, b'r', large.data[0] as u64);
    row("one byte outside it or running from it ends the program, and the memory is empty again", ok);
    let mut more = alloc::vec::Vec::new();
    ok = small.end() && memory_used() == abi::MEMORY_MAX / PAGE;
    more.extend((1..MEMORY_ALL * PAGE / abi::MEMORY_MAX).map_while(|_| load(LARGE, &[]).ok()));
    ok &= memory_used() == MEMORY_ALL;
    let full = used();
    ok &= load(SMALL, &[]).err() == Some(Why::AllTaken) && used() == full && load(B, &[]).is_ok_and(|mut p| p.end());
    ok &= large.end() && load(LARGE, &[]).is_ok_and(|mut p| p.end());
    let n_more = more.len() + 1;
    ok &= more.iter_mut().all(|p| p.end()) && memory_used() == 0 && used() == before;
    row("16 MiB for all together: one more is refused, a program without the right still starts, and all of it comes back", ok);
    unsafe { LEFT = 300 };
    ok = load(LARGE, &[]).err() == Some(Why::Memory) && memory_used() == 0;
    unsafe { LEFT = usize::MAX };
    row("too little memory halfway: nothing stays taken or counted", ok && used() == before);
    ok = ask(&mut stays, b'G', 0).2 == 0x2222 && stays.faults == 0 && stays.end() && used().1 == before.1 - 1;
    row("the program beside them kept its memory", ok);
    kprint!(" [P-app-memory] {} — ADR 0095: a program that ends gives its memory back; {} pages of its own and {} for its tables, {} us; {} loads stopped halfway; {} programs with 2 MiB more each\n",
        if good { "PASS" } else { "FAIL" }, n, taken as usize - n, us, stops, n_more);
    good
}

#[cfg(feature = "apps")]
/// `[P-app-site]`: the page server (`el0-pages`), the first real program, with a small website as its data package. The
/// kernel sends the page itself, from the place the program names.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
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
        let mut said = [0; heqk_site::exchange::SAID + 1];
        let n = p.output(0, &mut said);
        let site = heqk_site::Site::open(&SITE[..front]).ok()?;
        let t = heqk_site::exchange::take(&said[..n], &site.into(), request, out.first_chunk_mut()?)?;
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

#[cfg(feature = "apps")]
/// Why a package did not go in, or an installed program did not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotIn {
    Program(Why),
    Store(hal::appstore::Refusal),
}

#[cfg(feature = "apps")]
/// Install a package or an update (ADR 0095 D4): everything is checked, with both signatures, before the first write.
pub fn install<D: hal::BlockDev + ?Sized>(dev: &mut D, start: u64, package: &[u8]) -> Result<hal::appstore::Put, NotIn> {
    check(package).map_err(NotIn::Program)?;
    hal::appstore::put(dev, start, package, &MOST).map_err(NotIn::Store)
}

#[cfg(feature = "apps")]
/// Start an installed program. What the disk gave is checked like a package that just came in: the signature decides, not
/// the table. `room` holds the package for as long as the program runs.
pub fn start<D: hal::BlockDev + ?Sized>(dev: &D, start: u64, name: &[u8; 16], room: &'static mut [u8], front: &[u8]) -> Result<Program, NotIn> {
    let package: &'static [u8] = hal::appstore::load(dev, start, name, room).map_err(NotIn::Store)?;
    load(package, front).map_err(NotIn::Program)
}

#[cfg(feature = "apps")]
/// Faults in a row, each less than ten seconds after the one before, after which a version does not go on.
const GIVE_UP: u32 = 8;
#[cfg(feature = "apps")]
/// So long a version has to answer without a fault before the one before it is no longer needed.
const SETTLED_MS: u64 = 10 * 60 * 1000;

#[cfg(feature = "apps")]
/// What became of a program that the kernel looked after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tended {
    GoesOn,
    /// It has ended, and the version before it is the one to start.
    Older,
    /// It has ended and stays off, until the owner or an update brings it back.
    Off,
}

#[cfg(feature = "apps")]
/// ADR 0095 D5: look after a running program now and then. One that fails again and again ends here, also when the store
/// cannot be written; the error then says so. A version that has worked for a while closes the way back to older ones.
pub fn tend<D: hal::BlockDev + ?Sized>(dev: &mut D, start: u64, name: &[u8; 16], p: &mut Program, now_ms: u64) -> Result<Tended, hal::appstore::Refusal> {
    if p.sup.streak >= GIVE_UP {
        p.end();
        return Ok(if hal::appstore::failed(dev, start, name)? { Tended::Older } else { Tended::Off });
    }
    if p.answered && !p.settled && now_ms.saturating_sub(p.since_ms.max(p.sup.last_fault_ms)) >= SETTLED_MS {
        hal::appstore::worked(dev, start, name)?;
        p.settled = true;
    }
    Ok(Tended::GoesOn)
}

#[cfg(feature = "apps")]
/// A disk in memory for the tests: the store's table, the beginning of each half of the first two places, and behind the
/// store the first blocks of what the first two programs keep.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
pub mod testdisk {
    use hal::appstore as st;
    use hal::{BlockDev, BlockErr};
    const PART: usize = 256;
    const HALVES: usize = 4;
    const PACKAGES: usize = st::HEAD as usize + HALVES * PART;
    const DATA: usize = hal::appdata::HEAD as usize + 16 * 16;
    pub const SECTORS_KEPT: usize = PACKAGES + 2 * DATA;
    /// Where what they keep begins.
    pub const KEPT: u64 = START + st::SECTORS;
    pub const START: u64 = 4096;
    pub const ROOM: usize = PART * 512;
    pub struct Disk {
        pub s: &'static mut [[u8; 512]; SECTORS_KEPT],
        pub writes: usize,
        /// It answers nothing any more.
        pub dead: bool,
    }
    impl Disk {
        pub fn new(s: &'static mut [[u8; 512]; SECTORS_KEPT]) -> Disk {
            Disk { s, writes: 0, dead: false }
        }
        fn at(&self, lba: u64) -> Result<usize, BlockErr> {
            let l = lba.checked_sub(START).filter(|_| !self.dead).ok_or(BlockErr::OutOfRange)?;
            if l < st::HEAD {
                return Ok(l as usize);
            }
            if let Some(l) = l.checked_sub(st::SECTORS) {
                let (place, k) = ((l / hal::appdata::AREA) as usize, (l % hal::appdata::AREA) as usize);
                // the other two places: only whose data it is, and that is nobody's
                return (place < 2 && k < DATA).then_some(PACKAGES + place * DATA + k).ok_or(BlockErr::OutOfRange);
            }
            let (half, k) = (((l - st::HEAD) / st::SLOT) as usize, ((l - st::HEAD) % st::SLOT) as usize);
            (half < HALVES && k < PART).then_some(st::HEAD as usize + half * PART + k).ok_or(BlockErr::OutOfRange)
        }
    }
    impl BlockDev for Disk {
        fn block_count(&self) -> u64 {
            KEPT + hal::appdata::SECTORS
        }
        fn read_block(&self, lba: u64, to: &mut [u8; 512]) -> Result<(), BlockErr> {
            if !self.dead && lba >= KEPT + 2 * hal::appdata::AREA && (lba - KEPT) % hal::appdata::AREA < 2 {
                *to = [0; 512];
                return Ok(());
            }
            *to = self.s[self.at(lba)?];
            Ok(())
        }
        fn write_block(&mut self, lba: u64, from: &[u8; 512]) -> Result<(), BlockErr> {
            let at = self.at(lba)?;
            self.s[at] = *from;
            self.writes += 1;
            Ok(())
        }
    }
}

#[cfg(feature = "apps")]
/// `[P-app-store]`: from a package to a running program and back, over a disk in memory.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
pub fn store_selftest() -> bool {
    use hal::appstore::{self as st, Put};
    static A: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/a.hqw"));
    static KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/key.hqw"));
    static FRONT: [u8; 6000] = [7; 6000];
    if A.is_empty() {
        kprint!(" [P-app-store] SKIP — no signed test packages in this build (HEQK_KEYDIR)\n");
        return true;
    }
    use testdisk::{Disk, ROOM, SECTORS_KEPT, START};
    static mut SECTORS: [[u8; 512]; SECTORS_KEPT] = [[0; 512]; SECTORS_KEPT];
    static mut ROOMS: [[u8; ROOM]; 2] = [[0; ROOM]; 2];
    // SAFETY: boot, core 0, this function only, each once
    let (mut d, [first, second]) = unsafe { (Disk::new(&mut *core::ptr::addr_of_mut!(SECTORS)), &mut *core::ptr::addr_of_mut!(ROOMS)) };
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-app-store] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    let Ok(app) = check(A) else {
        kprint!(" [P-app-store] FAIL — the test package is not good\n");
        return false;
    };
    let name = app.package.manifest.name;
    let hash = boot_abi::sha256::digest(A);
    let used = || (arch_aarch64::framefree::stats().in_use, lost());
    let before = used();

    let refused = install(&mut d, START, KEY).err() == Some(NotIn::Program(Why::Signature));
    row("a package signed by another key writes nothing", refused && d.writes == 0);
    let t0 = crate::clock::ticks();
    let put = install(&mut d, START, A);
    let us = (crate::clock::ticks() - t0) / (crate::clock::freq() / 1_000_000).max(1);
    let none = hal::appstore::load(&d, START, &name, &mut first[..]).err();
    row("a new program is on the disk and does not run before the owner agrees", put == Ok(Put::Waits) && none == Some(st::Refusal::Unknown));
    let other = st::accept(&mut d, START, &name, &[1; 32]).err() == Some(st::Refusal::Unknown);
    row("the owner agrees to the package that was shown, and to no other", other && st::accept(&mut d, START, &name, &hash).is_ok());
    let mut out = [0u8; 8];
    let mut ask = |p: &mut Program, what: u8| {
        let mut q = [0; 9];
        q[0] = what;
        p.no_wait(); // not the wait between two starts, which `[P-app-host]` shows
        p.call(abi::CMD_PAGE, &q) == Answer::Out { bytes: 8, more: false } && p.output(0, &mut out) == 8
    };
    let mut p = match start(&d, START, &name, first, &FRONT) {
        Ok(p) => p,
        Err(e) => {
            kprint!(" [P-app-store] FAIL — the installed program did not start: {:?}\n", e);
            return false;
        }
    };
    row("it starts from the disk and answers", ask(&mut p, b'C'));
    let floor = |d: &Disk| st::table(d, START).map(|t| (t.programs[0].floor, t.programs[0].runs, t.programs[0].off));
    let (svn, w, t) = (app.package.manifest.svn, d.writes, p.since_ms + SETTLED_MS);
    let mut ok = tend(&mut d, START, &name, &mut p, t - 1) == Ok(Tended::GoesOn) && d.writes == w;
    ok &= tend(&mut d, START, &name, &mut p, t) == Ok(Tended::GoesOn) && d.writes == w + 1 && floor(&d) == Ok((svn, 1, false));
    ok &= tend(&mut d, START, &name, &mut p, t + 1) == Ok(Tended::GoesOn) && d.writes == w + 1;
    row("after ten good minutes nothing older goes in, written once", ok && svn != 0);
    ok = install(&mut d, START, A) == Ok(Put::Runs) && d.writes == w + 1;
    row("the same package again changes nothing", ok);
    // faults that count, in a journal of their own; the real one comes back
    let journal = crate::superv::swap(hal::superv::Journal::new());
    ok = true;
    for n in 0..GIVE_UP {
        ok &= tend(&mut d, START, &name, &mut p, t + 2) == Ok(Tended::GoesOn) && !ask(&mut p, b'r') && p.sup.streak == n + 1;
    }
    let _ = crate::superv::swap(journal);
    ok &= tend(&mut d, START, &name, &mut p, t + 2) == Ok(Tended::Off) && floor(&d) == Ok((svn, 1, true)) && p.ended();
    ok &= st::load(&d, START, &name, &mut second[..]).err() == Some(st::Refusal::Unknown);
    row("a program that fails eight times in a row ends, stays off and leaves no memory behind", ok && used() == before);
    // someone who can write to the disk puts another package in, with a table that fits
    d.s[..2].fill([0; 512]);
    let bad = hal::apps::read(KEY, &MOST).is_ok_and(|k| {
        let name = k.package.manifest.name;
        st::put(&mut d, START, KEY, &MOST) == Ok(Put::Waits)
            && st::accept(&mut d, START, &name, &boot_abi::sha256::digest(KEY)).is_ok()
            && start(&d, START, &name, second, &FRONT).err() == Some(NotIn::Program(Why::Signature))
    });
    row("a package changed on the disk does not start, whatever the table says", bad && used() == before);
    let part = |sect: u32| {
        let mut m = [0u8; 512];
        (m[510], m[511], m[446 + 4]) = (0x55, 0xAA, 0xDA);
        m[446 + 8..446 + 12].copy_from_slice(&8192u32.to_le_bytes());
        m[446 + 12..446 + 16].copy_from_slice(&sect.to_le_bytes());
        let v = crate::datavol::DataVol::from_mbr(&m)?;
        let (p, e) = (v.programs()?, v.region(crate::datavol::Region::Evidence));
        Some(p.0 >= e.0 + crate::datavol::EVIDENCE_USED && p.1 <= v.bounds().1 && p.0 % 8 == 0)
    };
    let least = crate::datavol::MIN_SECT as u32;
    row("its place is behind the evidence log, on the smallest data partition too", part(15_000_001) == Some(true) && part(least) == Some(true) && part(least - 1).is_none());
    kprint!(" [P-app-store] {} — ADR 0095 D4: a package is checked, installed and started from the disk; {} bytes, {} us to check and install in emulation, {} writes in all\n",
        if good { "PASS" } else { "FAIL" }, A.len(), us, d.writes);
    good
}
