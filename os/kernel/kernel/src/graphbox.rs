// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 D4: the address space of `el0-graph`, the evidence graph server, and how it is called. Two graphs use it, never both in one
//! build: the home's (`graphsrv`: `graphhost`) and that of a server on the internet (`srvgraph`, Amendment A8). Both are the same program,
//! built with another feature and answering to another magic. What holds for both stands at the top of `graphhost`.

use neuro_core::graphsrv as gs;
#[cfg(feature = "srvgraph")]
use neuro_core::srvgraph as sg;

crate::packed::packed_elf!(fn graph_elf = "el0_graph.elf");

#[cfg(feature = "cm5")]
pub(crate) const BASE: usize = 0x1_4080_0000;
#[cfg(not(feature = "cm5"))]
pub(crate) const BASE: usize = 0xB600_0000;
#[cfg(feature = "graphsrv")]
const WHO: (u32, u32) = (gs::MAGIC, gs::ABI_WORD);
#[cfg(feature = "srvgraph")]
const WHO: (u32, u32) = (neuro_core::srvgraph::MAGIC, neuro_core::srvgraph::ABI_WORD);
const IO_PAGES: usize = gs::IO_SIZE / 0x1000;
const STACK_PAGES: usize = gs::STACK_SIZE / 0x1000;
/// The A2 table is 920 KB of `.bss`: 225 pages, plus the server's own data.
const RW_MAX: usize = 256;
/// Per excursion. On the CM5 a 512-event batch is about 85 µs, a walk 131 µs, a sweep 430 µs, the first call's
/// `init` 130 µs (#2696, #2715); 5 ms leaves room. QEMU is far slower.
#[cfg(feature = "cm5")]
pub(crate) const BUDGET_US: u64 = 5_000;
#[cfg(not(feature = "cm5"))]
pub(crate) const BUDGET_US: u64 = 4_000_000;
#[cfg(feature = "cm5")]
const _: () = assert!(BASE + gs::WINDOW_END <= arch_aarch64::mmu_cm5::USER_VA_BASE + arch_aarch64::mmu_cm5::AS_WINDOW);

pub(crate) struct Server {
    entry: usize,
    aspace: crate::el0as::El0As,
    sp_top: usize,
    io: [usize; IO_PAGES],
    rw: [(usize, usize, usize); RW_MAX],
    nrw: usize,
    /// Empty: just loaded, or reset since `take_fresh` was asked.
    fresh: bool,
}

/// What the host saw, for `/api/graph`.
#[derive(Clone, Copy, Default)]
pub struct Counts {
    pub calls: u64,
    pub faults: u64,
    pub timeouts: u64,
    pub complaints: u64,
    pub resets: u64,
    pub load_failed: bool,
    /// The worst excursion, in ticks.
    pub worst_ticks: u64,
    /// Times the server did not take the owner's kept answers back.
    #[cfg_attr(not(feature = "graphsrv"), allow(dead_code))]
    pub labels_not_loaded: u32,
}

static mut SRV: Option<Server> = None;
static mut TRIED: bool = false;
static mut COUNTS: Counts = Counts { calls: 0, faults: 0, timeouts: 0, complaints: 0, resets: 0, load_failed: false, worst_ticks: 0, labels_not_loaded: 0 };

pub(crate) fn counts() -> &'static mut Counts {
    unsafe { &mut *core::ptr::addr_of_mut!(COUNTS) }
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

/// The server, loaded at the first call.
pub(crate) fn server() -> Option<&'static mut Server> {
    unsafe {
        if !TRIED {
            TRIED = true;
            match load() {
                Ok(s) => {
                    SRV = Some(s);
                    arch_aarch64::_print(format_args!(" [GRAPH] EL0 evidence graph server loaded at {:#x} (ADR 0089 D4, ids only, observe-only)\n", BASE));
                }
                Err(why) => {
                    counts().load_failed = true;
                    arch_aarch64::_print(format_args!(" [GRAPH] EL0 graph server FAILED to load ({}): the graph is unavailable\n", why));
                }
            }
        }
        (*core::ptr::addr_of_mut!(SRV)).as_mut()
    }
}

/// The server if it is there already: this loads nothing.
#[cfg(feature = "graphsrv")]
pub(crate) fn loaded() -> Option<&'static mut Server> {
    // SAFETY: as `server()`: one core, and no other reference to SRV is live at the one place that asks.
    unsafe { (*core::ptr::addr_of_mut!(SRV)).as_mut() }
}

fn load() -> Result<Server, &'static str> {
    use crate::el0as::Map;
    let img = graph_elf();
    let parsed = crate::elf::parse(img).map_err(|_| "ELF parse")?;
    let aspace = crate::el0as::El0As::new().ok_or("no address space")?;
    let mut s = Server { entry: parsed.entry, aspace, sp_top: BASE + gs::STACK_OFF + gs::STACK_SIZE, io: [0; IO_PAGES], rw: [(0, 0, 0); RW_MAX], nrw: 0, fresh: true };
    for g in parsed.segs[..parsed.nsegs].iter() {
        if g.vaddr < BASE || g.vaddr + g.memsz > BASE + gs::IMAGE_MAX {
            return Err("segment outside the window");
        }
        if g.executable() && g.writable() {
            return Err("a W+X segment");
        }
        for p in 0..(g.memsz + 0xFFF) >> 12 {
            let f = alloc();
            if f == 0 {
                return Err("out of frames (image)");
            }
            let voff = p * 0x1000;
            let n = g.filesz.saturating_sub(voff).min(0x1000);
            unsafe { core::ptr::write_bytes(f as *mut u8, 0, 0x1000) };
            if n > 0 {
                unsafe { if let Some(src) = img.get(g.offset + voff..g.offset + voff + n) { core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n) } };
            }
            let kind = if g.executable() {
                arch_aarch64::mmu::sync_instruction_cache(f, 0x1000);
                Map::Code
            } else if g.writable() {
                if s.nrw == RW_MAX {
                    return Err("too many RW pages");
                }
                s.rw[s.nrw] = (f, g.offset + voff, n);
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
        let f = alloc();
        if f == 0 || !aspace.map(BASE + gs::STACK_OFF + p * 0x1000, f, Map::Data) {
            return Err("map stack refused");
        }
    }
    for p in 0..IO_PAGES {
        let f = alloc();
        if f == 0 || !aspace.map(BASE + gs::IO_OFF + p * 0x1000, f, Map::Data) {
            return Err("map IO refused");
        }
        s.io[p] = f;
    }
    crate::el0as::register("el0-graph", s.entry, s.aspace);
    Ok(s)
}

impl Server {
    /// Whether it began empty since this was asked last.
    #[cfg_attr(not(feature = "graphsrv"), allow(dead_code))]
    pub(crate) fn take_fresh(&mut self) -> bool {
        core::mem::take(&mut self.fresh)
    }

    fn write(&self, mut off: usize, mut src: &[u8]) {
        while !src.is_empty() && off < gs::IO_SIZE {
            let (pg, po) = (off / 0x1000, off % 0x1000);
            let n = src.len().min(0x1000 - po);
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), (self.io[pg] + po) as *mut u8, n) };
            off += n;
            src = &src[n..];
        }
    }
    pub(crate) fn read(&self, mut off: usize, mut out: &mut [u8]) {
        while !out.is_empty() && off < gs::IO_SIZE {
            let (pg, po) = (off / 0x1000, off % 0x1000);
            let n = out.len().min(0x1000 - po);
            unsafe { core::ptr::copy_nonoverlapping((self.io[pg] + po) as *const u8, out.as_mut_ptr(), n) };
            off += n;
            out = &mut out[n..];
        }
    }
    fn r32(&self, off: usize) -> u32 {
        let mut b = [0u8; 4];
        self.read(off, &mut b);
        u32::from_le_bytes(b)
    }

    /// One command. `Some((status, len))` with the output at `OUT_OFF`; None = fault, timeout or a reply that breaks
    /// the format (the server is reset). `expect`: the exact length an `ST_OK` reply must carry, if fixed.
    pub(crate) fn call(&mut self, cmd: u32, input: &[u8], expect: Option<usize>, budget_us: u64) -> Option<(u32, usize)> {
        let n = input.len().min(gs::IN_MAX);
        self.write(gs::H_MAGIC, &WHO.0.to_le_bytes());
        self.write(gs::H_CMD, &cmd.to_le_bytes());
        self.write(gs::H_IN_LEN, &(n as u32).to_le_bytes());
        self.write(gs::H_STATUS, &gs::ST_PANIC.to_le_bytes());
        self.write(gs::H_OUT_LEN, &0u32.to_le_bytes());
        self.write(gs::H_ABI, &WHO.1.to_le_bytes());
        self.write(gs::IN_OFF, &input[..n]);
        let c = counts();
        c.calls += 1;
        let t0 = crate::clock::ticks();
        let how = crate::el0as::excursion(&self.aspace, self.entry, self.sp_top, budget_us);
        c.worst_ticks = c.worst_ticks.max(crate::clock::ticks().wrapping_sub(t0));
        let st = if how == crate::Excursion::Exited { self.r32(gs::H_STATUS) } else { gs::ST_PANIC };
        if st == gs::ST_PANIC {
            if how == crate::Excursion::Timeout {
                c.timeouts += 1;
            } else {
                c.faults += 1;
            }
            self.reset();
            return None;
        }
        let len = self.r32(gs::H_OUT_LEN) as usize;
        let well_formed = match st {
            gs::ST_OK => len <= gs::OUT_MAX && expect.is_none_or(|e| e == len),
            gs::ST_BAD_INPUT | gs::ST_BAD_CMD | gs::ST_BAD_VERSION => len == 0,
            _ => false,
        };
        if !well_formed {
            counts().complaints += 1;
            self.reset();
            return None;
        }
        Some((st, len))
    }

    /// Back to the signed ELF: every writable page re-copied or zeroed (the table is empty again), the IO cleared.
    pub(crate) fn reset(&mut self) {
        counts().resets += 1;
        self.fresh = true;
        let img = graph_elf();
        for i in 0..self.nrw {
            let (f, off, n) = self.rw[i];
            unsafe {
                core::ptr::write_bytes(f as *mut u8, 0, 0x1000);
                if n > 0 {
                    if let Some(src) = img.get(off..off + n) { core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n) };
                }
            }
        }
        for &f in self.io.iter() {
            unsafe { core::ptr::write_bytes(f as *mut u8, 0, 0x1000) };
        }
    }
}

/// How often the server went back to its signed image (its tables are then empty). Loads nothing.
pub fn resets() -> u64 {
    counts().resets
}

/// `CMD_ACCESS_EVENTS` (called by `graphaccess::saw` and by nothing else): n x 24 bytes. Some(false) when the server
/// refused one of them, None when it is off or was reset.
pub fn access_events(evs: &[u8]) -> Option<bool> {
    let s = server()?;
    s.call(gs::CMD_ACCESS_EVENTS, evs, Some(0), BUDGET_US).map(|(st, _)| st == gs::ST_OK)
}

/// The head of a `CMD_ACCESS` answer.
pub struct AccessHead {
    #[cfg_attr(not(feature = "graphsrv"), allow(dead_code))]
    pub total: u32,
    pub bad: u32,
    pub unknown: u32,
    pub sessions_out: u32,
    pub refused_out: u32,
    pub over: u32,
}

/// `CMD_ACCESS`: every record the question asks for, with its class, each to `f`. One answer holds the whole table. None
/// when the server is off, or its answer breaks the format (then it is reset).
pub fn access(question: u8, okind: u8, id: u64, mut f: impl FnMut(neuro_core::accesstab::Acc, u8)) -> Option<AccessHead> {
    const { assert!((gs::OUT_MAX - gs::ACCESS_HDR) / gs::ACCESS_REC >= neuro_core::accesstab::SESSION_RECS + neuro_core::accesstab::REFUSED_RECS) };
    let s = server()?;
    let mut inp = [0u8; gs::ACCESS_IN];
    inp[..2].copy_from_slice(&[question, okind]);
    inp[8..].copy_from_slice(&id.to_le_bytes());
    let (st, len) = s.call(gs::CMD_ACCESS, &inp, None, BUDGET_US)?;
    if st != gs::ST_OK {
        return None;
    }
    let mut hdr = [0u8; gs::ACCESS_HDR];
    s.read(gs::OUT_OFF, &mut hdr);
    let u = |i: usize| u32::from_le_bytes([hdr[4 * i], hdr[4 * i + 1], hdr[4 * i + 2], hdr[4 * i + 3]]);
    let n = len.saturating_sub(gs::ACCESS_HDR) / gs::ACCESS_REC;
    let mut ok = len == gs::ACCESS_HDR + n * gs::ACCESS_REC && u(0) as usize == n && u(1) as usize == n;
    for i in 0..if ok { n } else { 0 } {
        let mut r = [0u8; gs::ACCESS_REC];
        s.read(gs::OUT_OFF + gs::ACCESS_HDR + i * gs::ACCESS_REC, &mut r);
        match gs::decode_access(&r) {
            Some((a, class)) => f(a, class),
            None => ok = false,
        }
    }
    if !ok {
        counts().complaints += 1;
        s.reset();
        return None;
    }
    Some(AccessHead { total: u(0), bad: u(2), unknown: u(3), sessions_out: u(4), refused_out: u(5), over: u(6) })
}

/// A self-test: the server fails (its own test command) and is reset.
#[cfg(not(feature = "cm5"))]
pub fn fail_once() -> bool {
    server().is_some_and(|s| s.call(gs::CMD_SELFTEST_FAULT, &[], None, BUDGET_US).is_none())
}

/// The commands of a server's own graph (`neuro_core::srvgraph`, ADR 0089 A8).
/// `CMD_OUT_EVENTS`: n x 40 bytes. Some(false) when the server refused one of them, None when it is off or was reset.
#[cfg(feature = "srvgraph")]
pub fn out_events(evs: &[u8]) -> Option<bool> {
    server()?.call(sg::CMD_OUT_EVENTS, evs, Some(0), BUDGET_US).map(|(st, _)| st == gs::ST_OK)
}

/// What the table says about itself: each number is something that the records do not show.
#[cfg(feature = "srvgraph")]
pub struct OutHead {
    pub bad: u32,
    pub refused: u32,
    pub odd_out: u32,
    pub expected_out: u32,
}

/// `CMD_OUT`, every page: the starts (`which` 0, the odd ones first) or the declarations (1), each to `f` with its class. None when the
/// server is off, or its answer breaks the format (then it is reset).
#[cfg(feature = "srvgraph")]
pub fn out(which: u8, mut f: impl FnMut(neuro_core::outtab::Out, u8)) -> Option<OutHead> {
    let mut skip = 0u32;
    loop {
        let s = server()?;
        let mut inp = [0u8; sg::OUT_ASK];
        inp[0] = which;
        inp[4..].copy_from_slice(&skip.to_le_bytes());
        let (st, len) = s.call(sg::CMD_OUT, &inp, None, BUDGET_US)?;
        if st != gs::ST_OK {
            return None;
        }
        let mut hdr = [0u8; sg::OUT_HDR];
        s.read(gs::OUT_OFF, &mut hdr);
        let u = |i: usize| u32::from_le_bytes([hdr[4 * i], hdr[4 * i + 1], hdr[4 * i + 2], hdr[4 * i + 3]]);
        let n = len.saturating_sub(sg::OUT_HDR) / sg::OUT_REC;
        let (total, next) = (u(0), u(1));
        let mut ok = len == sg::OUT_HDR + n * sg::OUT_REC && skip.checked_add(n as u32) == Some(next) && next <= total && (n > 0 || next == total);
        for i in 0..if ok { n } else { 0 } {
            let mut r = [0u8; sg::OUT_REC];
            s.read(gs::OUT_OFF + sg::OUT_HDR + i * sg::OUT_REC, &mut r);
            match sg::decode_out(&r) {
                Some((o, class)) => f(o, class),
                None => ok = false,
            }
        }
        if !ok {
            counts().complaints += 1;
            s.reset();
            return None;
        }
        if next == total {
            return Some(OutHead { bad: u(2), refused: u(3), odd_out: u(5), expected_out: u(6) });
        }
        skip = next;
    }
}

/// Remove what was not seen for the window.
#[cfg(feature = "srvgraph")]
pub fn sweep(now: u32) -> Option<u32> {
    server()?.call(gs::CMD_SWEEP, &now.to_le_bytes(), Some(0), BUDGET_US).map(|(st, _)| st)
}

/// Forget everything.
#[cfg(feature = "srvgraph")]
pub fn forget() -> Option<u32> {
    server()?.call(gs::CMD_RESET, &[], Some(0), BUDGET_US).map(|(st, _)| st)
}
