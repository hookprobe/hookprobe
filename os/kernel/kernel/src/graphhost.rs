// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 D4 / KN-6 step 1 (feature `graphsrv`): heqk hosts `el0-graph`, the evidence graph server.
//!
//! The server is Neuro's (`os/neuro/el0-graph`, `neuro_core::graphsrv`, #2719): the A2 table in its own `.bss`, one
//! command an excursion. The kernel owns the rest (D4): its address space and window (QEMU `0xB600_0000`, CM5 the
//! fifth per-AS block `0x1_4080_0000`, arch feature `graphwin`), the budget, the reply's validation and the reset.
//! The wire format is graphsrv's version 0, used here through its own encoders and decoders, so the two sides
//! cannot drift; it moves into `hal` when it stops changing.
//!
//! What the boundary holds:
//! - **Ids only.** The server sees 64-bit ids the kernel chooses, never a MAC, an address or a name.
//! - **Observe and remember.** No path from here to a verdict, an alert, a Shield action or a policy (ADR 0023,
//!   C9). Nothing in the reflex or the supervisor depends on it: if it is down, the graph is unavailable, nothing
//!   else changes.
//! - **A reply is untrusted.** Status and length are checked against the command; a fault, a timeout or a reply
//!   that breaks the format resets the server from its signed ELF (the graph is empty again).
//!
//! `graphfeed` feeds it from traffic (KN-6 step 2). The QEMU self-test `[P-graph]` drives it with known events.

use core::fmt::Write as _;
use neuro_core::graphsrv::{self as gs, Info, Stats};
use neuro_core::graphtab::{Hop, Kind, User};

crate::packed::packed_elf!(fn graph_elf = "el0_graph.elf");

#[cfg(feature = "cm5")]
const BASE: usize = 0x1_4080_0000;
#[cfg(not(feature = "cm5"))]
const BASE: usize = 0xB600_0000;
const IO_PAGES: usize = gs::IO_SIZE / 0x1000;
const STACK_PAGES: usize = gs::STACK_SIZE / 0x1000;
/// The A2 table is 920 KB of `.bss`: 225 pages, plus the server's own data.
const RW_MAX: usize = 256;
/// Per excursion. On the CM5 a 512-event batch is about 85 µs, a walk 131 µs, a sweep 430 µs, the first call's
/// `init` 130 µs (#2696, #2715); 5 ms leaves room. QEMU is far slower.
#[cfg(feature = "cm5")]
const BUDGET_US: u64 = 5_000;
#[cfg(not(feature = "cm5"))]
const BUDGET_US: u64 = 4_000_000;
#[cfg(feature = "cm5")]
const _: () = assert!(BASE + gs::WINDOW_END <= arch_aarch64::mmu_cm5::USER_VA_BASE + arch_aarch64::mmu_cm5::AS_WINDOW);

struct Server {
    entry: usize,
    aspace: crate::el0as::El0As,
    sp_top: usize,
    io: [usize; IO_PAGES],
    rw: [(usize, usize, usize); RW_MAX],
    nrw: usize,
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
    pub labels_not_loaded: u32,
}

static mut SRV: Option<Server> = None;
static mut TRIED: bool = false;
/// The server has taken no answer since it was loaded or reset: only then does it accept `CMD_LABELS_LOAD`.
static mut FRESH: bool = false;
static mut COUNTS: Counts = Counts { calls: 0, faults: 0, timeouts: 0, complaints: 0, resets: 0, load_failed: false, worst_ticks: 0, labels_not_loaded: 0 };

fn counts() -> &'static mut Counts {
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

fn server() -> Option<&'static mut Server> {
    unsafe {
        if !TRIED {
            TRIED = true;
            match load() {
                Ok(s) => {
                    SRV = Some(s);
                    FRESH = true;
                    arch_aarch64::_print(format_args!(" [GRAPH] EL0 evidence graph server loaded at {:#x} (ADR 0089 D4, ids only, observe-only)\n", BASE));
                }
                Err(why) => {
                    counts().load_failed = true;
                    arch_aarch64::_print(format_args!(" [GRAPH] EL0 graph server FAILED to load ({}): the graph is unavailable\n", why));
                }
            }
        }
        let s = (*core::ptr::addr_of_mut!(SRV)).as_mut()?;
        if FRESH && counts().labels_not_loaded < 3 && crate::graphlabel::take_due() {
            // the owner's answers from before a restart, or from before the server was reset
            let mut b = [0u8; crate::graphlabel::KEEP * gs::LABEL_IN];
            let n = crate::graphlabel::image(&mut b);
            if n > 0 && s.call(gs::CMD_LABELS_LOAD, &b[..n], Some(0), BUDGET_US).map(|(st, _)| st) != Some(gs::ST_OK) {
                counts().labels_not_loaded += 1;
            }
        }
        Some(s)
    }
}

fn load() -> Result<Server, &'static str> {
    use crate::el0as::Map;
    let img = graph_elf();
    let parsed = crate::elf::parse(img).map_err(|_| "ELF parse")?;
    let aspace = crate::el0as::El0As::new().ok_or("no address space")?;
    let mut s = Server { entry: parsed.entry, aspace, sp_top: BASE + gs::STACK_OFF + gs::STACK_SIZE, io: [0; IO_PAGES], rw: [(0, 0, 0); RW_MAX], nrw: 0 };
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
    fn write(&self, mut off: usize, mut src: &[u8]) {
        while !src.is_empty() && off < gs::IO_SIZE {
            let (pg, po) = (off / 0x1000, off % 0x1000);
            let n = src.len().min(0x1000 - po);
            unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), (self.io[pg] + po) as *mut u8, n) };
            off += n;
            src = &src[n..];
        }
    }
    fn read(&self, mut off: usize, mut out: &mut [u8]) {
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
    fn call(&mut self, cmd: u32, input: &[u8], expect: Option<usize>, budget_us: u64) -> Option<(u32, usize)> {
        let n = input.len().min(gs::IN_MAX);
        self.write(gs::H_MAGIC, &gs::MAGIC.to_le_bytes());
        self.write(gs::H_CMD, &cmd.to_le_bytes());
        self.write(gs::H_IN_LEN, &(n as u32).to_le_bytes());
        self.write(gs::H_STATUS, &gs::ST_PANIC.to_le_bytes());
        self.write(gs::H_OUT_LEN, &0u32.to_le_bytes());
        self.write(gs::H_ABI, &gs::ABI_WORD.to_le_bytes());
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
    fn reset(&mut self) {
        counts().resets += 1;
        // the next command puts the kept answers back
        unsafe { FRESH = true };
        crate::graphlabel::set_due();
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

/// The server's identity and its table's sizes.
pub fn info() -> Option<Info> {
    let s = server()?;
    match s.call(gs::CMD_INFO, &[], Some(gs::INFO_LEN), BUDGET_US)? {
        (gs::ST_OK, _) => {
            let mut b = [0u8; gs::INFO_LEN];
            s.read(gs::OUT_OFF, &mut b);
            gs::decode_info(&b)
        }
        _ => None,
    }
}

/// Totals and counters.
pub fn stats() -> Option<Stats> {
    let s = server()?;
    match s.call(gs::CMD_STATS, &[], Some(gs::STATS_LEN), BUDGET_US)? {
        (gs::ST_OK, _) => {
            let mut b = [0u8; gs::STATS_LEN];
            s.read(gs::OUT_OFF, &mut b);
            gs::decode_stats(&b)
        }
        _ => None,
    }
}

/// Deliver encoded events (n x 24 bytes, at most `IN_MAX`). The status: `ST_OK`, or `ST_BAD_INPUT` when some
/// records were skipped (the good ones are applied). None = the server is off or was reset.
pub fn events(evs: &[u8]) -> Option<u32> {
    let s = server()?;
    s.call(gs::CMD_EVENTS, evs, Some(0), BUDGET_US).map(|(st, _)| st)
}

/// Remove what was not seen for the window.
pub fn sweep(now: u32) -> Option<u32> {
    let s = server()?;
    s.call(gs::CMD_SWEEP, &now.to_le_bytes(), Some(0), BUDGET_US).map(|(st, _)| st)
}

/// The two-hop walk from `dev`, every page, each record to `f`. `Some(total)` when complete, None if a page failed
/// or a record did not decode (a broken record resets the server).
pub fn walk(dev: u8, mut f: impl FnMut(gs::WalkRec)) -> Option<u32> {
    let mut skip = 0u32;
    loop {
        let s = server()?;
        let mut inp = [0u8; 8];
        inp[0] = dev;
        inp[4..].copy_from_slice(&skip.to_le_bytes());
        let (st, len) = s.call(gs::CMD_WALK, &inp, None, BUDGET_US)?;
        if st != gs::ST_OK || len < gs::WALK_HDR || !(len - gs::WALK_HDR).is_multiple_of(gs::WALK_REC) {
            return None;
        }
        let mut hdr = [0u8; gs::WALK_HDR];
        s.read(gs::OUT_OFF, &mut hdr);
        let total = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let next = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let nrec = (len - gs::WALK_HDR) / gs::WALK_REC;
        if next != skip + nrec as u32 || next > total || (nrec == 0 && next != total) {
            counts().complaints += 1;
            s.reset();
            return None;
        }
        for i in 0..nrec {
            let mut r = [0u8; gs::WALK_REC];
            s.read(gs::OUT_OFF + gs::WALK_HDR + i * gs::WALK_REC, &mut r);
            match gs::decode_walk(&r, dev) {
                Some(w) => f(w),
                None => {
                    counts().complaints += 1;
                    s.reset();
                    return None;
                }
            }
        }
        if next == total {
            return Some(total);
        }
        skip = next;
    }
}

/// One device's counts: (edges, addresses, names, refused).
pub fn device(dev: u8) -> Option<(u16, u16, u16, u32)> {
    let s = server()?;
    match s.call(gs::CMD_DEVICE, &[dev], Some(gs::DEVICE_LEN), BUDGET_US)? {
        (gs::ST_OK, _) => {
            let mut b = [0u8; gs::DEVICE_LEN];
            s.read(gs::OUT_OFF, &mut b);
            let u16at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
            Some((u16at(0), u16at(2), u16at(4), u32::from_le_bytes([b[8], b[9], b[10], b[11]])))
        }
        _ => None,
    }
}

/// Forget one device (`GraphTab::forget`).
pub fn forget_device(dev: u8) -> Option<u32> {
    server()?.call(gs::CMD_FORGET, &[dev], Some(0), BUDGET_US).map(|(st, _)| st)
}

/// Forget everything (the server's own command; the kernel's reset is `Server::reset`).
pub fn forget() -> Option<u32> {
    let s = server()?;
    // the table is empty on purpose now: what was kept is not put back into it
    unsafe { FRESH = true };
    let _ = crate::graphlabel::take_due();
    s.call(gs::CMD_RESET, &[], Some(0), BUDGET_US).map(|(st, _)| st)
}

/// The server as a fault leaves it: back to its signed image, with an empty table.
#[cfg(not(feature = "cm5"))]
pub fn reset_for_test() {
    if let Some(s) = server() {
        s.reset();
    }
}

/// ADR 0089 D2 as decided 2026-12-22 (#2742): an edge's confidence is NOT stored (the 16-byte edge is full). It is
/// a fixed value for the edge's kind, added here where the edge is served. Per mille. PROPOSED values, by what
/// each kind rests on; only `answered` is measured:
/// - `asked`, `tcp`: one packet the data plane saw from a station bound to its lease (a DNS question, a SYN).
/// - `udp`: one datagram; no handshake stands behind it.
/// - `many-tcp`, `many-udp`: a fold of sightings of the kind above; no stronger and no weaker than one of them.
/// - `answered`: the weakest, and the one value that is MEASURED (K-NIR, 2026-12-22, pre-registered, on the 20-day
///   recording): it joins a name to an address through the answer memory, and 3,361 of 3,666 joins (device,
///   address, name) named the service the connection itself said (TLS server name or HTTP Host): 0.917. The
///   errors are shared addresses (a delivery network's own name, another name of the same owner). The
///   pre-registered rule gives 900. 850 is served: the recording is 2016 traffic, shared front ends are more
///   common now, and its one modern laptop measured 0.711. A judgement below the rule's figure, stated as one.
///   That is the JOINED name (class Inferred, format 0.4). An `answered` edge the connection SAID itself (its TLS or
///   QUIC server name; class Observed) is one packet the data plane saw from a bound station, as `asked` and `tcp`
///   are: 950. Proposed by Neuro on #2664 (2026-12-23 20:58Z), decided by the operator 2026-12-24.
pub const fn confidence(kind: Kind, class: u8) -> u16 {
    match kind {
        Kind::Asked | Kind::Tcp | Kind::ManyTcp => 950,
        Kind::Udp | Kind::ManyUdp => 900,
        Kind::Answered if class == neuro_core::graphtab::CLASS_OBSERVED => 950,
        Kind::Answered => 850,
    }
}

/// The class numbers of ADR 0089 D2 as the served JSON names them.
pub const fn class_name(class: u8) -> &'static str {
    match class {
        neuro_core::graphtab::CLASS_DECLARED => "declared",
        neuro_core::graphtab::CLASS_OBSERVED => "observed",
        neuro_core::graphtab::CLASS_VERIFIED => "verified",
        neuro_core::graphtab::CLASS_INFERRED => "inferred",
        _ => "unset",
    }
}

/// `,"name":"…"` when the feed holds the text of this name (KN-6). Returns whether it does.
fn name_json(w: &mut crate::mcstate::JsonBuf, nid: u64) -> bool {
    let Some((nm, cut)) = crate::graphfeed::name_of(nid) else { return false };
    if nm.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')) {
        let _ = write!(w, ",\"name\":\"{}\"{}", core::str::from_utf8(nm).unwrap_or(""), if cut { ",\"name_cut\":true" } else { "" });
    }
    true
}

/// One walk record as `/api/graph/walk` and `/api/graph/explain` serve it, without its closing brace: the caller
/// writes that, after any field of its own.
fn edge_json(w: &mut crate::mcstate::JsonBuf, first: bool, r: &gs::WalkRec) {
    let e = r.edge;
    let (hop, kind) = (
        match r.hop {
            Hop::Own => "own",
            Hop::Named { asked: true } => "named_asked",
            Hop::Named { asked: false } => "named",
        },
        match e.kind {
            Kind::Asked => "asked",
            Kind::Answered => "answered",
            Kind::Tcp => "tcp",
            Kind::Udp => "udp",
            Kind::ManyTcp => "many_tcp",
            Kind::ManyUdp => "many_udp",
        },
    );
    let _ = write!(w, "{}{{\"hop\":\"{}\",\"kind\":\"{}\",\"class\":\"{}\",\"confidence_permille\":{},\"from\":\"{:x}\",\"to\":\"{:x}\",\"port\":{},\"count\":{},\"last_s\":{}",
        if first { "" } else { "," }, hop, kind, class_name(e.class), confidence(e.kind, e.class), e.from, e.to, e.port, e.count, e.last);
    // the name of an `asked` or `answered` edge, from the feed's id-to-name record (KN-6), when it is held
    if matches!(e.kind, Kind::Asked | Kind::Answered) {
        if !name_json(w, e.to) {
            name_json(w, e.from);
        }
    }
}

/// `GET /api/graph/walk?dev=N` (owner session; ADR 0089 KN-5): the two-hop walk from one
/// device, each edge with its class (stored, D2) and its confidence (the table above). Ids only: a name or an
/// address is its id in hex, as the server holds it. Edges are written while the answer has room; `served` of
/// `total` says how many. `&from=K` starts at the walk's record K (0 first); `next` is the `from` of the part
/// after this one, null at the end. On the CM5 a phone's walk of 874 edges had room for 463 (2026-12-24), and
/// the `answered` edges come last. The table may change between two parts: a part is the walk as it then was.
pub fn render_walk(w: &mut crate::mcstate::JsonBuf, dev: u8, from: u32) {
    const ROOM: usize = 256; // one edge and the tail
    let _ = write!(w, "{{\"device\":{},\"now_s\":{},\"from\":{},\"edges\":[", dev, crate::graphfeed::now_s(), from);
    let (mut n, mut served) = (0u32, 0u32);
    let total = walk(dev, |r| {
        if n >= from && served == n - from && w.len + ROOM <= w.capacity() {
            served += 1;
            edge_json(w, served == 1, &r);
            let _ = write!(w, "}}");
        }
        n += 1;
    });
    match total {
        Some(t) if from.saturating_add(served) < t => { let _ = write!(w, "],\"total\":{},\"served\":{},\"next\":{},\"complete\":true}}", t, served, from + served); }
        Some(t) => { let _ = write!(w, "],\"total\":{},\"served\":{},\"next\":null,\"complete\":true}}", t, served); }
        None => { let _ = write!(w, "],\"total\":null,\"served\":{},\"next\":null,\"complete\":false}}", served); }
    }
}

/// The owner's label (`CMD_LABEL`; called by `graphlabel::submit` and by nothing else). Some(true) stored,
/// Some(false) refused by the server, None not available.
pub fn label(tkind: u8, target: u64, verdict: u8, reason: u8, ts: u32) -> Option<bool> {
    let s = server()?;
    unsafe { FRESH = false };
    s.call(gs::CMD_LABEL, &gs::encode_label(tkind, target, verdict, reason, ts), Some(0), BUDGET_US).map(|(st, _)| st == gs::ST_OK)
}

/// The label table's counts (`CMD_LABELS`' header).
#[derive(Clone, Copy)]
pub struct Labels {
    pub total: u32,
    pub replaced: u32,
    pub evicted: u32,
    pub refused: u32,
}

pub fn labels() -> Option<Labels> {
    let s = server()?;
    match s.call(gs::CMD_LABELS, &u32::MAX.to_le_bytes(), None, BUDGET_US)? {
        (gs::ST_OK, n) if n >= gs::LABELS_HDR => {
            let mut b = [0u8; gs::LABELS_HDR];
            s.read(gs::OUT_OFF, &mut b);
            let u = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
            Some(Labels { total: u(0), replaced: u(8), evicted: u(12), refused: u(16) })
        }
        _ => None,
    }
}

/// One answer of `CMD_LABELS` has room for the whole learning record, so `labels_each` needs one call.
const _: () = assert!(gs::LABELS_HDR + neuro_core::labeltab::LABELS * gs::LABEL_REC <= gs::OUT_MAX);

/// Every record the learning table holds (labels and outcomes), each to `f`, from ONE `CMD_LABELS` call (skip 0).
/// `Some(true)`: that was the whole table. `Some(false)`: the server says it holds more than it sent. None: the
/// server is not loaded, or the answer broke the format (then the server is reset, as for a walk).
///
/// This does not load the server: a server no command has loaded holds no label, and the callers are GET routes
/// that the Mission Control self-test also drives, before the graph's own self-test.
///
/// With kept answers it does go through `server()`: they are put back first, as after a restart.
pub fn labels_each(mut f: impl FnMut(neuro_core::labeltab::Rec)) -> Option<bool> {
    if crate::graphlabel::journal_count() > 0 {
        let _ = server();
    }
    // SAFETY: as `server()`: one core, and no other reference to SRV is live here.
    let s = unsafe { (*core::ptr::addr_of_mut!(SRV)).as_mut() }?;
    let (st, len) = s.call(gs::CMD_LABELS, &0u32.to_le_bytes(), None, BUDGET_US)?;
    if st != gs::ST_OK || len < gs::LABELS_HDR || !(len - gs::LABELS_HDR).is_multiple_of(gs::LABEL_REC) {
        return None;
    }
    let mut hdr = [0u8; gs::LABELS_HDR];
    s.read(gs::OUT_OFF, &mut hdr);
    let total = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let next = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let nrec = (len - gs::LABELS_HDR) / gs::LABEL_REC;
    if next != nrec as u32 || next > total {
        counts().complaints += 1;
        s.reset();
        return None;
    }
    for i in 0..nrec {
        let mut r = [0u8; gs::LABEL_REC];
        s.read(gs::OUT_OFF + gs::LABELS_HDR + i * gs::LABEL_REC, &mut r);
        match gs::decode_label(&r) {
            Some((rec, _class)) => f(rec),
            None => {
                counts().complaints += 1;
                s.reset();
                return None;
            }
        }
    }
    Some(next == total)
}

/// `GET /api/graph` (owner session): the server's state. Counts only; no id is shown.
pub fn render(w: &mut crate::mcstate::JsonBuf) {
    let c = *counts();
    let freq = crate::clock::freq().max(1);
    let _ = write!(w, "{{\"mode\":\"observe\",\"base\":\"{:#x}\",\"loaded\":{},\"calls\":{},\"faults\":{},\"timeouts\":{},\"complaints\":{},\"resets\":{},\"worst_us\":{},",
        BASE, !c.load_failed && server().is_some(), c.calls, c.faults, c.timeouts, c.complaints, c.resets, c.worst_ticks.saturating_mul(1_000_000) / freq);
    match info() {
        Some(i) => {
            let _ = write!(w, "\"info\":{{\"abi\":\"{}.{}\",\"engine_rev\":{},\"edge_slots\":{},\"node_slots\":{},\"table_bytes\":{}}},", i.abi_major, i.abi_minor, i.engine_rev, i.edge_slots, i.node_slots, i.table_bytes);
        }
        None => w.raw("\"info\":null,"),
    }
    match stats() {
        Some(s) => {
            let _ = write!(w, "\"stats\":{{\"edges\":{},\"addrs\":{},\"names\":{},\"devices\":{},\"events_ok\":{},\"events_bad\":{},\"answers_unused\":{},\"sweeps\":{},\"resets\":{}}},", s.edges, s.addrs, s.names, s.devices, s.events_ok, s.events_bad, s.answers_unused, s.sweeps, s.resets);
        }
        None => w.raw("\"stats\":null,"),
    }
    match labels() {
        Some(l) => {
            let _ = write!(w, "\"labels\":{{\"total\":{},\"replaced\":{},\"evicted\":{},\"refused\":{},\"epoch\":{},\"epoch_kept\":{},\"kept\":\"{}\",\"stored\":{},\"not_loaded\":{}}},", l.total, l.replaced, l.evicted, l.refused, crate::graphlabel::epoch(), crate::graphlabel::epoch() != crate::graphlabel::EPOCH_NOT_KEPT,
                crate::graphlabel::kept_text(crate::graphlabel::keeps()), crate::graphlabel::journal_count(), c.labels_not_loaded);
        }
        None => w.raw("\"labels\":null,"),
    }
    w.raw("\"feed\":");
    crate::graphfeed::render(w);
    w.raw("}");
}

/// `[P-graph]` (QEMU): the server loads in its own address space, answers `INFO` with A2's sizes, takes known events,
/// walks them back (paged when long), counts a bad record without losing the good ones, survives a fault and a
/// timeout by a reset to an empty table, empties on a sweep past the window, and forgets on `RESET`.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    let ev = |k: u8, dev: u8, port: u16, ts: u32, a: u64, b: u64| gs::encode_event(k, dev, port, ts, a, b).unwrap_or([0; gs::EV_SIZE]);
    let (name, addr, addr2) = (0x6e61_6d65_0000_0001u64, 0xadd7_0000_0000_0001u64, 0xadd7_0000_0000_0002u64);
    // 1. loaded, the right server, A2's table
    let inf = info();
    let identity = inf.is_some_and(|i| i.abi_major == gs::ABI_MAJOR && i.edge_slots == 40_960 && i.node_slots == 16_384);
    // 2. known events: device 1 asks a name and connects to the answer, and the connection says the name (format 0.4:
    // a said name, Observed; written after the connection, A2.2); device 2 connects to another address
    let mut b = [0u8; 4 * gs::EV_SIZE];
    for (i, e) in [ev(gs::EV_ASKED, 1, 0, 100, name, 0), ev(gs::EV_TCP, 1, 443, 101, addr, 0), ev(gs::EV_NAME_SAID, 1, 0, 101, name, addr), ev(gs::EV_UDP, 2, 53, 101, addr2, 0)].iter().enumerate() {
        b[i * gs::EV_SIZE..(i + 1) * gs::EV_SIZE].copy_from_slice(e);
    }
    let applied = events(&b) == Some(gs::ST_OK) && stats().is_some_and(|s| s.events_ok == 4 && s.edges == 4);
    // 3. the walk from device 1: its two own edges, and the name its address was reached under (asked by it)
    let (mut own, mut named_asked) = (0u32, 0u32);
    let total = walk(1, |r| match r.hop {
        neuro_core::graphtab::Hop::Own => own += 1,
        neuro_core::graphtab::Hop::Named { asked: true } => named_asked += 1,
        neuro_core::graphtab::Hop::Named { asked: false } => {}
    });
    let walked = total == Some(3) && own == 2 && named_asked == 1 && device(1).is_some_and(|d| d.0 >= 2);
    // 3b. KN-5: the same walk as served, every edge with the class the server stamped and its kind's confidence
    let mut wb = [0u8; 1024];
    let served = {
        let mut jw = crate::mcstate::JsonBuf::new(&mut wb);
        render_walk(&mut jw, 1, 0);
        let t = core::str::from_utf8(jw.bytes()).unwrap_or("");
        t.matches("\"class\":\"observed\"").count() == 3 && t.matches("\"confidence_permille\":").count() == 3 && t.contains("\"kind\":\"answered\",\"class\":\"observed\",\"confidence_permille\":950")
            && t.contains("\"hop\":\"named_asked\"") && t.ends_with("\"total\":3,\"served\":3,\"next\":null,\"complete\":true}")
    };
    // 3b'. in parts: an answer with room for one edge gives `next`; the parts together are the walk, each edge once
    let served = served && {
        let (mut from, mut got, mut parts, mut ok) = (0u32, 0usize, 0, true);
        let mut kinds = [0u8; 3];
        while parts < 5 {
            let mut pb = [0u8; 440]; // the head, one edge and ROOM
            let mut jw = crate::mcstate::JsonBuf::new(&mut pb);
            render_walk(&mut jw, 1, from);
            let t = core::str::from_utf8(jw.bytes()).unwrap_or("");
            parts += 1;
            let n = t.matches("\"hop\":").count();
            for (i, k) in ["\"kind\":\"asked\"", "\"kind\":\"tcp\"", "\"kind\":\"answered\""].iter().enumerate() {
                kinds[i] += t.matches(k).count() as u8;
            }
            got += n;
            ok &= t.contains("\"total\":3") && (n >= 1 || from >= 3);
            match t.split("\"next\":").nth(1).and_then(|r| r.split(',').next()).and_then(|v| v.parse::<u32>().ok()) {
                Some(nx) => { ok &= nx == from + n as u32; from = nx; }
                None => { ok &= t.contains("\"next\":null"); break; }
            }
        }
        let mut eb = [0u8; 440];
        let mut jw = crate::mcstate::JsonBuf::new(&mut eb);
        render_walk(&mut jw, 1, 99); // past the end: no edge, no next
        let t = core::str::from_utf8(jw.bytes()).unwrap_or("");
        ok && got == 3 && parts >= 2 && kinds == [1, 1, 1] && t.contains("\"edges\":[],\"total\":3,\"served\":0,\"next\":null")
    };
    // 3c. a joined name (format 0.4, the name from an answer only): stored Inferred, served with the join's confidence
    let joined = events(&ev(gs::EV_NAME_JOINED, 2, 0, 101, name, addr2)) == Some(gs::ST_OK) && stats().is_some_and(|s| s.edges == 5) && {
        let mut jb = [0u8; 1024];
        let mut jw = crate::mcstate::JsonBuf::new(&mut jb);
        render_walk(&mut jw, 2, 0);
        let t = core::str::from_utf8(jw.bytes()).unwrap_or("");
        t.contains("\"kind\":\"answered\",\"class\":\"inferred\",\"confidence_permille\":850") && t.matches("\"class\":\"observed\"").count() == 1
    };
    // 3d. reading an Inferred edge raises no alert (ADR 0089 C9): walked, explained and looked up, and the ring every
    // detection goes through gains no entry and loses none
    let raised = || (crate::events::pending(), crate::events::overruns());
    let before = raised();
    let (mut inferred, mut explained) = (0u32, 0u32);
    let read = walk(2, |r| inferred += (r.edge.class == neuro_core::graphtab::CLASS_INFERRED) as u32).is_some()
        && explain(2, addr2, |r| explained += (r.edge.class == neuro_core::graphtab::CLASS_INFERRED) as u32).is_some()
        && users(false, addr2, |_| ()).is_some();
    let silent = read && inferred == 1 && explained == 1 && raised() == before;
    let served = served && joined;
    // 4. a bad record among good ones: the good one applied, the bad one counted, ST_BAD_INPUT
    let mut bad = [0u8; 2 * gs::EV_SIZE];
    bad[..gs::EV_SIZE].copy_from_slice(&ev(gs::EV_TCP, 2, 80, 102, addr, 0));
    bad[gs::EV_SIZE] = 9; // a kind outside the format
    let skipped = events(&bad) == Some(gs::ST_BAD_INPUT) && stats().is_some_and(|s| s.events_bad == 1 && s.edges == 6);
    // 5. a long walk comes in pages: device 3 connects to 700 addresses (one page holds 637 records)
    let mut big = [0u8; gs::IN_MAX];
    let per = gs::IN_MAX / gs::EV_SIZE;
    let mut sent = 0u32;
    while sent < 700 {
        let k = (700 - sent).min(per as u32) as usize;
        for j in 0..k {
            big[j * gs::EV_SIZE..(j + 1) * gs::EV_SIZE].copy_from_slice(&ev(gs::EV_TCP, 3, 443, 110, 0xb16_0000 + (sent + j as u32) as u64, 0));
        }
        if events(&big[..k * gs::EV_SIZE]) != Some(gs::ST_OK) {
            break;
        }
        sent += k as u32;
    }
    let mut seen = 0u32;
    let paged = sent == 700 && walk(3, |_| seen += 1) == Some(700) && seen == 700;
    // 6. a fault: the server panics on request; the kernel resets it; it answers again, with an empty table
    let resets0 = counts().resets;
    let faulted = server().is_some_and(|s| s.call(gs::CMD_SELFTEST_FAULT, &[], None, BUDGET_US).is_none());
    let recovered = faulted && counts().resets == resets0 + 1 && info().is_some() && stats().is_some_and(|s| s.edges == 0);
    // 7. a timeout: a batch given 1 µs cannot finish; the watchdog stops it and the server is reset
    let timed_out = server().is_some_and(|s| s.call(gs::CMD_EVENTS, &big, Some(0), 1).is_none()) && counts().timeouts >= 1 && stats().is_some_and(|s| s.edges == 0);
    // 8. a sweep past the 7-day window removes what was not seen; RESET forgets
    let _ = events(&b);
    let swept = stats().is_some_and(|s| s.edges == 4) && sweep(101 + 7 * 86_400 + 1) == Some(gs::ST_OK) && stats().is_some_and(|s| s.edges == 0 && s.sweeps >= 1);
    let _ = events(&b);
    let forgot = forget() == Some(gs::ST_OK) && stats().is_some_and(|s| s.edges == 0);
    let pass = identity && applied && walked && served && silent && skipped && paged && recovered && timed_out && swept && forgot;
    arch_aarch64::_print(format_args!(
        " [P-graph] {} — ADR 0089 D4 el0-graph hosted (ids only, observe-only): INFO gives A2's table={} | four events applied={} | served with class and confidence, whole and in parts (KN-5), a said name observed at 950 and a joined one inferred at 850 (format 0.4)={} | an inferred edge walked, explained and looked up raises no alert={} | the walk from device 1: 2 own edges + 1 asked name={} | a bad record skipped and counted, the good one applied={} | a 700-edge walk in pages={} | a fault resets it to an empty table and it answers again={} | a timeout is stopped and reset={} | a sweep past the window empties it={} | RESET forgets={} | worst excursion {} us (QEMU)\n",
        if pass { "PASS" } else { "FAIL" }, identity, applied, served, silent, walked, skipped, paged, recovered, timed_out, swept, forgot, counts().worst_ticks.saturating_mul(1_000_000) / crate::clock::freq().max(1)
    ));
    pass
}

/// A detection's destination (`mcstate::Det::dst`) as the address the feed hashes. `dst` is the frame's IPv4
/// destination with the first octet in the top byte: `packet::classify` stamps `net::eth_ipv4_dst` on the hit, and
/// `mcstate::ipv4` prints it from the top byte down. So its big-endian bytes are the four address bytes of
/// `Ip::V4`, which is what `graphfeed::addr_id` takes from `neuro_dp::parse`. `[P-graphexplain]` checks it.
pub fn det_addr(dst: u32) -> neuro_core::peerkey::Ip {
    neuro_core::peerkey::Ip::V4(dst.to_be_bytes())
}

/// Pages of `CMD_EXPLAIN` read for one answer at most. One page holds 637 records (`gs::OUT_MAX`).
const EXPLAIN_PAGES: usize = 4;

/// `CMD_EXPLAIN`: what the table holds about device `dev` and the address with id `addr`, each record to `f`.
/// `Some((total, others, whole))`: the server's record count, how many other devices hold a connection to the
/// address, and whether every record was read (false: `EXPLAIN_PAGES` pages did not reach the end). None as for
/// `walk`: the server is not there, a page failed, or a record broke the format (then the server is reset). A
/// record is also refused when its edge does not end at `addr`, except the device's own `asked` edges, which end
/// at a name.
pub fn explain(dev: u8, addr: u64, mut f: impl FnMut(gs::WalkRec)) -> Option<(u32, u32, bool)> {
    let (mut skip, mut total, mut others) = (0u32, 0u32, 0u32);
    for _ in 0..EXPLAIN_PAGES {
        let s = server()?;
        let mut inp = [0u8; gs::EXPLAIN_IN];
        inp[0] = dev;
        inp[4..8].copy_from_slice(&skip.to_le_bytes());
        inp[8..].copy_from_slice(&addr.to_le_bytes());
        let (st, len) = s.call(gs::CMD_EXPLAIN, &inp, None, BUDGET_US)?;
        if st != gs::ST_OK || len < gs::EXPLAIN_HDR || !(len - gs::EXPLAIN_HDR).is_multiple_of(gs::WALK_REC) {
            return None;
        }
        let mut hdr = [0u8; gs::EXPLAIN_HDR];
        s.read(gs::OUT_OFF, &mut hdr);
        let u = |o: usize| u32::from_le_bytes([hdr[o], hdr[o + 1], hdr[o + 2], hdr[o + 3]]);
        let next = u(4);
        (total, others) = (u(0), u(8));
        let nrec = (len - gs::EXPLAIN_HDR) / gs::WALK_REC;
        if skip.checked_add(nrec as u32) != Some(next) || next > total || (nrec == 0 && next != total) {
            counts().complaints += 1;
            s.reset();
            return None;
        }
        for i in 0..nrec {
            let mut r = [0u8; gs::WALK_REC];
            s.read(gs::OUT_OFF + gs::EXPLAIN_HDR + i * gs::WALK_REC, &mut r);
            match gs::decode_walk(&r, dev).filter(|w| w.edge.to == addr || (w.hop == Hop::Own && w.edge.kind == Kind::Asked)) {
                Some(w) => f(w),
                None => {
                    counts().complaints += 1;
                    s.reset();
                    return None;
                }
            }
        }
        if next == total {
            return Some((total, others, true));
        }
        skip = next;
    }
    Some((total, others, false))
}

/// `CMD_USERS`: each device that connected to the address, or asked for the name, once, to `f`. None as for `walk`.
pub fn users(is_name: bool, id: u64, mut f: impl FnMut(User)) -> Option<u32> {
    let s = server()?;
    let mut inp = [0u8; gs::USERS_IN];
    inp[0] = is_name as u8;
    inp[8..].copy_from_slice(&id.to_le_bytes());
    let (st, len) = s.call(gs::CMD_USERS, &inp, None, BUDGET_US)?;
    if st != gs::ST_OK {
        return None;
    }
    let n = len / gs::USER_REC;
    let mut last = None;
    for i in 0..n {
        let mut r = [0u8; gs::USER_REC];
        s.read(gs::OUT_OFF + i * gs::USER_REC, &mut r);
        match gs::decode_user(&r, is_name).filter(|u| len.is_multiple_of(gs::USER_REC) && last.is_none_or(|l| u.dev > l)) {
            Some(u) => {
                last = Some(u.dev);
                f(u);
            }
            None => {
                counts().complaints += 1;
                s.reset();
                return None;
            }
        }
    }
    Some(n as u32)
}

/// One list of `render_users`, from its bracket on: `[{…},…],"users_total":N`. Returns whether every device is in it.
fn users_json(w: &mut crate::mcstate::JsonBuf, is_name: bool, id: u64) -> bool {
    const ROOM: usize = 1024; // one device, and four names without a device
    let (mut n, mut served) = (0u32, 0u32);
    w.raw("[");
    let total = users(is_name, id, |u| {
        n += 1;
        if w.len + ROOM > w.capacity() {
            return;
        }
        let _ = write!(w, "{}{{\"device\":{},\"mac\":", if served == 0 { "" } else { "," }, u.dev);
        let _ = match crate::graphfeed::mac_of(u.dev) {
            Some(m) => write!(w, "\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\"", m[0], m[1], m[2], m[3], m[4], m[5]),
            None => write!(w, "null"),
        };
        let how = match u.how {
            User::ASKED => "\"asked\"",
            User::TCP => "\"tcp\"",
            User::UDP => "\"udp\"",
            _ => "\"tcp\",\"udp\"",
        };
        let _ = write!(w, ",\"how\":[{}],\"first_h\":{},\"last_s\":{},\"count\":{}}}", how, u.first_h, u.last, u.count);
        served += 1;
    });
    let _ = match total {
        Some(t) => write!(w, "],\"users_total\":{}", t),
        None => write!(w, "],\"users_total\":null"),
    };
    total == Some(served)
}

/// `GET /api/graph/users?address=<IPv4 or IPv6>` (owner session): who else at home used this address, or a name it was
/// reached under. `users`: the devices that connected to it. `names`: the last `NAMES` names that a device said for the
/// address (`observed`) or that were joined to it (`inferred`), each with the devices that asked for the name. Two devices
/// of one service often have two addresses, so the first list alone would say "only this device" too often.
///
/// A device is the feed's number and its MAC, no address: a lease may be younger than the record. `last_s` counts on
/// `now_s`, `first_h` is its hours. `complete` is false when a list was cut, when there are more names, or when the server
/// did not answer (`users_total` is then null).
pub fn render_users(w: &mut crate::mcstate::JsonBuf, ip: &neuro_core::peerkey::Ip) {
    const NAMES: usize = 4;
    const NO_DEVICE: u8 = 255; // `CMD_EXPLAIN` lists the address's names whatever the device; its own edges are left out here
    let id = crate::graphfeed::addr_id(ip);
    let _ = write!(w, "{{\"now_s\":{},\"users\":", crate::graphfeed::now_s());
    let mut whole = users_json(w, false, id);
    let mut names = [(0u64, 0u32, 0u8); NAMES]; // id, last, class; newest first
    let mut n = 0u32;
    let got = explain(NO_DEVICE, id, |r| {
        if !matches!(r.hop, Hop::Named { .. }) {
            return;
        }
        n += 1;
        if let Some(i) = names.iter().position(|e| e.0 == 0 || r.edge.last > e.1) {
            names[i..].rotate_right(1);
            names[i] = (r.edge.from, r.edge.last, r.edge.class);
        }
    });
    whole &= got.is_some_and(|(_, _, all)| all) && n as usize <= NAMES;
    w.raw(",\"names\":[");
    for (i, (nid, last, class)) in names.iter().filter(|e| e.0 != 0).enumerate() {
        let _ = write!(w, "{}{{\"id\":\"{:x}\",\"class\":\"{}\",\"last_s\":{}", if i == 0 { "" } else { "," }, nid, class_name(*class), last);
        name_json(w, *nid);
        w.raw(",\"users\":");
        whole &= users_json(w, true, *nid);
        w.raw("}");
    }
    let _ = write!(w, "],\"names_total\":{},\"complete\":{}}}", n, whole);
}

/// `GET /api/graph/fullcost` (owner session; only in an image with both `graphsrv` and `graphtab`, never shipped):
/// K-NIR's row 2, what `CMD_EXPLAIN` costs on a FULL table. **It empties the live graph, labels included, before and
/// after.** It runs in the request, so it holds the AP loop while it fills the table.
///
/// 64 devices reach 900 addresses each of a pool of 8,000 (57,600 connections for 40,960 places: the table fills and
/// drops its oldest). Then all 64 reach one address on 4 ports, and device 0 asks 1,000 names that this address was
/// reached under: the largest answer this shape gives, 2,004 records in 4 pages. Every explain reads the edge table
/// three times, whatever it finds. `worst_us` is one call to the server (one page); `query_us` a whole answer.
///
/// Then K-NIR's row 4, the sweep past the 7-day window, on the same full table: one with nothing old enough, one that
/// removes a part, one that removes the rest. **The time is moved, not waited for** (`"time":"moved"`): `CMD_SWEEP` knows
/// only the time it is handed, so this runs the code a real week would. The feed's own clock is not touched.
/// On QEMU the times are a path check, not a measurement.
#[cfg(feature = "graphtab")]
pub fn render_fullcost(w: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write;
    const DEVS: u32 = 64;
    const PER: u32 = 900;
    const HOT: u64 = 0x5eed_0001_0000_0000;
    let us = |t: u64| t.saturating_mul(1_000_000) / crate::clock::freq().max(1);
    const PER_CALL: usize = 128; // 3 KiB on the request's stack, not the 12 KiB a call could take
    let (mut b, mut n, mut sent_ok) = ([0u8; PER_CALL * gs::EV_SIZE], 0usize, forget() == Some(gs::ST_OK));
    let t0 = crate::clock::ticks();
    {
        let mut put = |k: u8, dev: u8, port: u16, ts: u32, a: u64, x: u64, flush: bool| {
            if !flush {
                match gs::encode_event(k, dev, port, ts, a, x) {
                    Some(e) => { b[n * gs::EV_SIZE..(n + 1) * gs::EV_SIZE].copy_from_slice(&e); n += 1; }
                    None => sent_ok = false,
                }
            }
            if n == PER_CALL || (flush && n > 0) {
                sent_ok &= events(&b[..n * gs::EV_SIZE]) == Some(gs::ST_OK);
                n = 0;
            }
        };
        for i in 0..PER {
            for d in 0..DEVS {
                put(gs::EV_TCP, d as u8, 443, 1_000 + i, 0x5eed_0000_0000_0000 | ((d * 131 + i * 7_919) % 8_000) as u64, 0, false);
            }
        }
        for d in 0..DEVS {
            for p in 0..4 {
                put(gs::EV_TCP, d as u8, 8_000 + p, 5_000, HOT, 0, false);
            }
        }
        for i in 0..1_000u64 {
            let name = 0xa5a5_0000_0000_0000 | i;
            put(gs::EV_ASKED, 0, 0, 5_000, name, 0, false);
            put(gs::EV_NAME_SAID, 0, 0, 5_000, name, HOT, false);
        }
        put(0, 0, 0, 0, 0, 0, true);
    }
    let fill = crate::clock::ticks().saturating_sub(t0);
    let s = stats();
    // The host keeps one worst figure for all commands: set aside, so that this one is explain's alone.
    let kept = core::mem::take(&mut counts().worst_ticks);
    let one = |dev: u8, addr: u64| {
        let (mut ans, mut recs, mut worst, mut query) = (None, 0u32, 0u64, 0u64);
        for _ in 0..8 {
            recs = 0;
            counts().worst_ticks = 0;
            let t = crate::clock::ticks();
            ans = explain(dev, addr, |_| recs += 1);
            query = query.max(crate::clock::ticks().saturating_sub(t));
            worst = worst.max(counts().worst_ticks);
        }
        (ans, recs, worst, query)
    };
    let rows = [("largest", one(0, HOT)), ("other_device", one(9, HOT)), ("not_held", one(9, HOT + 1))];
    const WINDOW_S: u32 = 7 * 86_400;
    let sweeps = [("nothing_old", 5_000), ("part", 1_600 + WINDOW_S), ("rest", 5_000 + WINDOW_S + 1)].map(|(name, at)| {
        let t = crate::clock::ticks();
        let ok = sweep(at) == Some(gs::ST_OK);
        let took = crate::clock::ticks().saturating_sub(t);
        (name, ok, took, stats())
    });
    counts().worst_ticks = kept;
    let _ = write!(w, "{{\"places\":40960,\"filled\":{},\"edges\":{},\"addrs\":{},\"names\":{},\"fill_us\":{},\"budget_us\":{}",
        sent_ok, s.map_or(0, |s| s.edges), s.map_or(0, |s| s.addrs), s.map_or(0, |s| s.names), us(fill), BUDGET_US);
    for (name, (ans, recs, worst, query)) in rows {
        let (total, others, whole) = ans.unwrap_or((0, 0, false));
        let _ = write!(w, ",\"{}\":{{\"answered\":{},\"total\":{},\"served\":{},\"others\":{},\"complete\":{},\"runs\":8,\"worst_us\":{},\"query_us\":{}}}",
            name, ans.is_some(), total, recs, others, whole, us(worst), us(query));
    }
    let _ = write!(w, ",\"sweep\":{{\"time\":\"moved\"");
    for (name, ok, took, st) in sweeps {
        let _ = write!(w, ",\"{}\":{{\"ok\":{},\"us\":{},\"edges_left\":{}}}", name, ok, us(took), st.map_or(-1, |s| s.edges as i64));
    }
    let _ = write!(w, "}}");
    let _ = write!(w, ",\"emptied\":{}}}", forget() == Some(gs::ST_OK) && stats().is_some_and(|s| s.edges == 0));
}

/// `GET /api/graph/explain?det=<sequence>` (owner session): the incident view's join. For one
/// detection: what the graph holds about its device (`mac`, None when the source is no device of this network, or its
/// lease is newer than the detection) and its destination (`dst`, as `Det::dst`; 0 = the detection has none). `device` is
/// the graph's number of it, null when the graph has none; `mac` is said in that case too.
///
/// `connections`: the device's own edges to the address. `asked`: its questions for the names the address was
/// reached under. `names`: the `answered` edges to the address, each with `"asked"`: the device asked for that
/// name (`HOP_NAMED_ASKED`). A record is written as `/api/graph/walk` writes it. `total` and `others` are the
/// server's; `served` counts the records written here; `complete` is true when that is all of them. At most `KEEP`
/// records are held, and they are written while the answer has room.
///
/// No slot, no destination, or nothing held for the pair: `total` 0, empty lists and a `note`. The server is asked only
/// in the last case; in the other two nobody looked, so `others` is null.
/// The server not answering: `total` and `others` null, `complete` false, as the walk.
/// The slot is the device's as the feed and the lease table stand now, not as they stood at the detection.
pub fn render_explain(w: &mut crate::mcstate::JsonBuf, seq: u64, mac: Option<&[u8; 6]>, dst: u32) {
    let slot = mac.and_then(crate::graphfeed::slot_of);
    const KEEP: usize = 48;
    const ROOM: usize = 512; // one record, the two list heads and the tail
    // the clock of the edges' `last_s`
    let _ = write!(w, "{{\"det\":{},\"now_s\":{},\"device\":", seq, crate::graphfeed::now_s());
    let _ = match slot {
        Some(d) => write!(w, "{}", d),
        None => write!(w, "null"),
    };
    let _ = match mac {
        Some(m) => write!(w, ",\"mac\":\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\"", m[0], m[1], m[2], m[3], m[4], m[5]),
        None => write!(w, ",\"mac\":null"),
    };
    let ip = det_addr(dst);
    let _ = match ip {
        neuro_core::peerkey::Ip::V4([a, b, c, d]) if dst != 0 => write!(w, ",\"address\":\"{}.{}.{}.{}\"", a, b, c, d),
        _ => write!(w, ",\"address\":null"),
    };
    let mut recs = [None::<gs::WalkRec>; KEEP];
    let mut n = 0usize;
    let got = match slot {
        Some(dev) if dst != 0 => explain(dev, crate::graphfeed::addr_id(&ip), |r| {
            if n < KEEP {
                recs[n] = Some(r);
                n += 1;
            }
        }),
        _ => Some((0, 0, true)),
    };
    let _ = match got {
        Some(_) if slot.is_none() || dst == 0 => write!(w, ",\"total\":0,\"others\":null"),
        Some((t, o, _)) => write!(w, ",\"total\":{},\"others\":{}", t, o),
        None => write!(w, ",\"total\":null,\"others\":null"),
    };
    let mut served = 0u32;
    for (list, head) in [",\"connections\":[", "],\"asked\":[", "],\"names\":["].into_iter().enumerate() {
        w.raw(head);
        let mut first = true;
        for r in recs[..n].iter().flatten() {
            let its_list = match (r.hop, r.edge.kind) {
                (Hop::Own, Kind::Asked) => 1,
                (Hop::Own, _) => 0,
                (Hop::Named { .. }, _) => 2,
            };
            if list != its_list || w.len + ROOM > w.capacity() {
                continue;
            }
            edge_json(w, first, r);
            let _ = match r.hop {
                Hop::Named { asked } => write!(w, ",\"asked\":{}}}", asked),
                Hop::Own => write!(w, "}}"),
            };
            first = false;
            served += 1;
        }
    }
    let whole = got.is_some_and(|(t, _, whole)| whole && served == t);
    let _ = write!(w, "],\"served\":{},\"complete\":{}", served, whole);
    if matches!(got, Some((0, _, _))) {
        let _ = write!(w, ",\"note\":\"{}\"", if dst == 0 { "this detection has no IPv4 destination" } else if mac.is_none() { "this detection names no device of this network" } else { "no network history kept for this period" });
    }
    w.raw("}");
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

/// `[P-graphaccess]`: the server fails (its own test command) and is reset.
#[cfg(not(feature = "cm5"))]
pub fn fail_once() -> bool {
    server().is_some_and(|s| s.call(gs::CMD_SELFTEST_FAULT, &[], None, BUDGET_US).is_none())
}
