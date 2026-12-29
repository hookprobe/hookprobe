// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The kernel's side of the EL0 storage service (bench feature `storsvc`, never shipped; operator go 2026-12-11).
//! Step 1 of `docs/storage/kernel-interface-requirements.md` K6 / K7 / K8, on QEMU:
//!
//! - **K8, the event loop.** `poll` calls the service once when a datagram is waiting, a block request has
//!   completed, or its deadline has passed, and never otherwise. One call is one bounded EL0 excursion.
//! - **K7, datagrams.** `on_frame` takes an IPv4 UDP frame for the service's port, after the packet path's verdict
//!   (the caller's duty, as for Mission Control). The service may answer only a peer that wrote to it recently
//!   (`hal::storabi::PeerTable`): it cannot originate traffic.
//! - **K6, blocks.** The service holds ONE volume. A request names blocks inside it and buffers inside its own
//!   window; the kernel copies each request out of the shared page, checks the copy (`BlkReq::check`) and only then
//!   runs it. Nothing outside the volume can be read or written, whatever the service submits.
//!
//! A fault, an overrun of the call budget or a malformed answer resets the service: its writable pages are
//! restored from the signed image, its queues are dropped, and the next call carries `EV_START`. What it had
//! written and flushed is on the volume; recovering from that is the storage engine's property, not the kernel's.
//!
//! Not in this step: the real storage service (this step runs `el0-stor`, an exerciser), a live port in the AP or
//! Mission Control path, IPv6, a real block device (the gate uses a RAM volume), asynchronous completions, the CM5.

use hal::storabi::*;

crate::packed::packed_elf!(fn stor_elf = "el0_stor.elf");

/// The service's UDP port (HSP's default, requirements section 3).
pub const PORT: u16 = 7443;
#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;
const IO_PAGES: usize = IO_SIZE / 0x1000;
const STACK_PAGES: usize = STACK_SIZE / 0x1000;
const STACK_FILL: u8 = 0xA5;
const RW_MAX: usize = 224; // the engine cache, queue and ledger, and the command core with its bulk buffers, live in the service .bss (about 180 pages)
/// One call. QEMU runs much slower than the CM5; the real budget is set with the service (K8: 20 ms).
const BUDGET_US: u64 = 2_000_000;
/// A read or write the device fails in a way that may pass is tried this many times before it is reported.
const TRIES: u32 = 3;

/// Why a volume operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolErr {
    /// A condition that may pass (a bus error, a CRC error on the wire): the kernel retries it.
    Transient,
    /// The medium says this block cannot be read or written.
    Unreadable,
    Timeout,
    Removed,
    /// Read-only for this service, or the device cannot confirm a flush.
    Refused,
}

/// One volume, in blocks of `BLOCK` bytes, numbered from 0. The capability a service holds is one of these.
pub trait Volume {
    fn blocks(&self) -> u64;
    fn id(&self) -> u64;
    fn read(&mut self, n: u64, out: &mut [u8; BLOCK]) -> Result<(), VolErr>;
    fn write(&mut self, n: u64, data: &[u8; BLOCK]) -> Result<(), VolErr>;
    /// Returns Ok only when the device has confirmed every earlier write.
    fn flush(&mut self) -> Result<(), VolErr>;
}

#[derive(Clone, Copy, Default)]
pub struct Stats {
    pub calls: u32,
    pub restarts: u32,
    pub rx: u32,
    pub rx_dropped: u32,
    pub tx: u32,
    /// Datagrams the service asked to send to an address that had not written to it.
    pub tx_refused_peer: u32,
    pub tx_refused_other: u32,
    pub blk_ok: u32,
    pub blk_refused: u32,
    pub blk_failed: u32,
    pub blk_retries: u32,
    /// Seeds handed to the service, reseed requests refused as too frequent, and times the source gave nothing.
    /// The most block requests one call of the service handed over.
    pub req_max: u32,
    /// The most block reads one call of the service handed over.
    pub read_max: u32,
    pub seed_given: u32,
    pub seed_refused: u32,
    pub seed_failed: u32,
    /// Mass changes the service told (`NOTE_MASS`, rule 149), and the last one: device, different objects,
    /// replaced, deleted. The 16-byte event record has no room for the counts: they are here.
    pub mass_notes: u32,
    pub mass_last: (u64, u32, u32, u32),
    /// After the service's last call: uploads that have not committed, and the 4 KiB blocks they hold until they
    /// commit, are given up or go idle. An upload that was dropped is no longer counted, although its blocks are free
    /// only at the next reclaim.
    pub staged: (u32, u64),
}

struct Server {
    entry: usize,
    aspace: crate::el0as::El0As,
    sp_top: usize,
    io: [usize; IO_PAGES],
    rw: [(usize, usize, usize); RW_MAX],
    nrw: usize,
    /// The stack's frames, lowest address first. Filled with `STACK_FILL` at load and never again: what is no
    /// longer the fill was written by the service at some time since.
    stack: [usize; STACK_PAGES],
}

#[derive(Clone, Copy)]
struct RxPkt {
    d: Dgram,
    data: [u8; PKT_MAX],
}
const RX0: RxPkt = RxPkt { d: Dgram { addr: [0; 16], port: 0, len: 0, iface: 0, v6: false }, data: [0; PKT_MAX] };

struct Host {
    srv: Option<Server>,
    tried: bool,
    start: bool,
    rx: [RxPkt; RX_SLOTS],
    nrx: usize,
    /// Storage frames the service answered into HTP v2 sessions, for the caller's channel to seal (`take_session_frames`).
    sout: [RxPkt; TX_SLOTS],
    nsout: usize,
    done: [(u32, u32); REQ_MAX],
    ndone: usize,
    deadline: u64,
    peers: PeerTable,
    ident: u16,
    budget_us: u64,
    /// Different objects that make a mass change (`H_MASS_LEAST`; 0 = the core's default).
    mass_least: u32,
    /// The service asked for entropy and may have it (K9): the next call carries a seed.
    want_seed: bool,
    /// When the last seed was handed over (seconds); `None`: never.
    last_seed_s: Option<u64>,
    /// Seeds drawn so far (QEMU's test pattern derives from it).
    seeds: u32,
    /// Wall time: (epoch ms minus the loop's `now_ms`, `WALL_*` flags). None: the kernel does not know it.
    wall: Option<(u64, u32)>,
    /// Self-test only: the source refuses the next draw; and the XOR fold of the last seed handed over.
    seed_fail_next: bool,
    last_fold: u64,
    st: Stats,
}
static mut HOST: Host = Host {
    srv: None,
    tried: false,
    start: true,
    rx: [RX0; RX_SLOTS],
    nrx: 0,
    sout: [RX0; TX_SLOTS],
    nsout: 0,
    done: [(0, 0); REQ_MAX],
    ndone: 0,
    deadline: NO_DEADLINE,
    peers: PeerTable::new(),
    ident: 1,
    budget_us: BUDGET_US,
    mass_least: 0,
    want_seed: false,
    wall: None,
    last_seed_s: None,
    seeds: 0,
    seed_fail_next: false,
    last_fold: 0,
    st: Stats { calls: 0, restarts: 0, rx: 0, rx_dropped: 0, tx: 0, tx_refused_peer: 0, tx_refused_other: 0, blk_ok: 0, blk_refused: 0, blk_failed: 0, blk_retries: 0, req_max: 0, read_max: 0, seed_given: 0, seed_refused: 0, seed_failed: 0, mass_notes: 0, mass_last: (0, 0, 0, 0), staged: (0, 0) },
};
fn host() -> &'static mut Host {
    // SAFETY: core 0 only (the AP loop and the boot self-tests); no reference is held across a call.
    unsafe { &mut *core::ptr::addr_of_mut!(HOST) }
}

pub fn stats() -> Stats {
    host().st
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
    let img = stor_elf();
    let parsed = crate::elf::parse(img).map_err(|_| "ELF parse")?;
    let aspace = crate::el0as::El0As::new().ok_or("no address space")?;
    let mut s = Server { entry: parsed.entry, aspace, sp_top: BASE + STACK_OFF + STACK_SIZE, io: [0; IO_PAGES], rw: [(0, 0, 0); RW_MAX], nrw: 0, stack: [0; STACK_PAGES] };
    for g in parsed.segs[..parsed.nsegs].iter() {
        if g.vaddr < BASE || g.vaddr + g.memsz > BASE + IMAGE_MAX {
            return Err("segment outside the window");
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
                if let Some(src) = img.get(g.offset + voff..g.offset + voff + n) {
                    unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n) };
                }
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
        if f == 0 || !aspace.map(BASE + STACK_OFF + p * 0x1000, f, Map::Data) {
            return Err("map stack refused");
        }
        // also: the service never sees what the frame held before
        unsafe { core::ptr::write_bytes(f as *mut u8, STACK_FILL, 0x1000) };
        s.stack[p] = f;
    }
    for p in 0..IO_PAGES {
        let f = alloc();
        if f == 0 || !aspace.map(BASE + IO_OFF + p * 0x1000, f, Map::Data) {
            return Err("map IO refused");
        }
        unsafe { core::ptr::write_bytes(f as *mut u8, 0, 0x1000) };
        s.io[p] = f;
    }
    crate::el0as::register("el0-stor", s.entry, s.aspace);
    Ok(s)
}

impl Server {
    /// `len` bytes of the IO region at `off`, which must not cross a page (every table entry, packet slot half and
    /// block buffer the callers name lies inside one page, or is walked page by page with `copy_out` / `copy_in`).
    fn ptr(&self, off: usize) -> *mut u8 {
        (self.io[off / 0x1000] + off % 0x1000) as *mut u8
    }
    fn copy_out(&self, mut off: usize, out: &mut [u8]) {
        let mut done = 0;
        while done < out.len() {
            let n = (0x1000 - off % 0x1000).min(out.len() - done);
            unsafe { core::ptr::copy_nonoverlapping(self.ptr(off), out[done..].as_mut_ptr(), n) };
            done += n;
            off += n;
        }
    }
    fn copy_in(&self, mut off: usize, data: &[u8]) {
        let mut done = 0;
        while done < data.len() {
            let n = (0x1000 - off % 0x1000).min(data.len() - done);
            unsafe { core::ptr::copy_nonoverlapping(data[done..].as_ptr(), self.ptr(off), n) };
            done += n;
            off += n;
        }
    }
    fn w32(&self, off: usize, v: u32) {
        self.copy_in(off, &v.to_le_bytes());
    }
    fn w64(&self, off: usize, v: u64) {
        self.copy_in(off, &v.to_le_bytes());
    }
    fn r32(&self, off: usize) -> u32 {
        let mut b = [0u8; 4];
        self.copy_out(off, &mut b);
        u32::from_le_bytes(b)
    }
    fn r64(&self, off: usize) -> u64 {
        let mut b = [0u8; 8];
        self.copy_out(off, &mut b);
        u64::from_le_bytes(b)
    }
    /// Restore the writable pages from the signed image and clear the shared region.
    fn reset(&mut self) {
        let img = stor_elf();
        for i in 0..self.nrw {
            let (f, off, n) = self.rw[i];
            unsafe {
                core::ptr::write_bytes(f as *mut u8, 0, 0x1000);
                if n > 0 {
                    if let Some(src) = img.get(off..off + n) {
                        core::ptr::copy_nonoverlapping(src.as_ptr(), f as *mut u8, n);
                    }
                }
            }
        }
        for p in 0..IO_PAGES {
            unsafe { core::ptr::write_bytes(self.io[p] as *mut u8, 0, 0x1000) };
        }
    }
}

/// As [`on_frame`], for an IPv6 frame addressed to `our_ip6` (step 7). The service answers such a peer from
/// the address it wrote to, so nothing else has to know the device's IPv6 addresses.
pub fn on_frame6(frame: &[u8], our_ip6: &[u8; 16], iface: u8, now_ms: u64) -> bool {
    let Some((src, sport, payload)) = udp6_in(frame, our_ip6, PORT) else { return false };
    let h = host();
    if h.nrx == RX_SLOTS {
        h.st.rx_dropped = h.st.rx_dropped.wrapping_add(1);
        return true;
    }
    h.peers.note6(src, sport, iface, [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]], *our_ip6, now_ms / 1000);
    let p = &mut h.rx[h.nrx];
    p.d = Dgram { addr: src, port: sport, len: payload.len() as u16, iface, v6: true };
    p.data[..payload.len()].copy_from_slice(payload);
    h.nrx += 1;
    h.st.rx = h.st.rx.wrapping_add(1);
    true
}
fn server(h: &mut Host) -> Option<&mut Server> {
    if !h.tried {
        h.tried = true;
        match load() {
            Ok(s) => {
                h.srv = Some(s);
                arch_aarch64::_print(format_args!(" [STORSVC] EL0 storage service loaded at {:#x} (bench, ABI v{}, UDP port {})\n", BASE, ABI_VERSION, PORT));
            }
            Err(why) => arch_aarch64::_print(format_args!(" [STORSVC] EL0 storage service FAILED to load ({}): storage is off\n", why)),
        }
    }
    h.srv.as_mut()
}

/// A frame that already passed the packet path's verdict, received on `iface` where the device is `our_ip`.
/// True if it was a datagram for the service (queued, or counted as dropped when the queue is full).
pub fn on_frame(frame: &[u8], our_ip: &[u8; 4], iface: u8, now_ms: u64) -> bool {
    let Some((src, sport, payload)) = udp4_in(frame, our_ip, PORT) else { return false };
    let h = host();
    if h.nrx == RX_SLOTS {
        h.st.rx_dropped = h.st.rx_dropped.wrapping_add(1);
        return true;
    }
    h.peers.note(src, sport, iface, [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]], now_ms / 1000);
    let p = &mut h.rx[h.nrx];
    p.d = Dgram { addr: [0; 16], port: sport, len: payload.len() as u16, iface, v6: false };
    p.d.addr[..4].copy_from_slice(&src);
    p.data[..payload.len()].copy_from_slice(payload);
    h.nrx += 1;
    h.st.rx = h.st.rx.wrapping_add(1);
    true
}

/// A storage frame of an HTP v2 session (`htpnode`): the plaintext of a `0x03` record, from the device whose key
/// the session's handshake proved (`device`: the kernel's number for that key). True if it was queued. There is no
/// address and no peer table: the service's answer goes back into the same session, or nowhere.
pub fn on_session(device: u64, slot: u8, gen: u32, frame: &[u8]) -> bool {
    let h = host();
    if h.nrx == RX_SLOTS || frame.is_empty() || frame.len() > PKT_MAX {
        h.st.rx_dropped = h.st.rx_dropped.wrapping_add(1);
        return false;
    }
    let p = &mut h.rx[h.nrx];
    p.d = Dgram::session(device, slot, gen, frame.len() as u16);
    p.data[..frame.len()].copy_from_slice(frame);
    h.nrx += 1;
    h.st.rx = h.st.rx.wrapping_add(1);
    true
}

/// The storage frames the service answered into sessions since the last call: `f(slot, gen, frame)` for each, in
/// order. The caller seals each into its session (`htpnode::Node::send_storage`); one whose session ended is lost,
/// and the device's link layer sends its request again.
pub fn take_session_frames(f: &mut dyn FnMut(u8, u32, &[u8])) {
    let h = host();
    let n = core::mem::take(&mut h.nsout);
    for p in &h.sout[..n] {
        if let Some((_, slot, gen)) = p.d.as_session() {
            f(slot, gen, &p.data[..p.d.len as usize]);
        }
    }
}

/// Tell the service's host what the wall time is at loop time `now_ms`, and whether the network time source set
/// it (`synced`). The serving loop calls this when its clock is set or stepped.
pub fn set_wall(epoch_ms: u64, now_ms: u64, synced: bool) {
    host().wall = Some((epoch_ms.wrapping_sub(now_ms), if synced { WALL_SYNCED } else { 0 }));
}

/// The deepest the service's stack has been since it was loaded, in bytes: from the top down to the lowest byte
/// that is no longer the load-time fill. A floor, not a bound: a frame whose lowest bytes were never written, or
/// were written with the fill value, is counted short.
pub fn stack_high_water() -> usize {
    let Some(s) = host().srv.as_ref() else { return 0 };
    for (p, f) in s.stack.iter().enumerate() {
        let page = unsafe { core::slice::from_raw_parts(*f as *const u8, 0x1000) };
        if let Some(i) = page.iter().position(|b| *b != STACK_FILL) {
            return STACK_SIZE - (p * 0x1000 + i);
        }
    }
    0
}

/// True if `poll` would call the service now.
pub fn due(now_ms: u64) -> bool {
    let h = host();
    h.nrx > 0 || h.ndone > 0 || h.want_seed || (h.deadline != NO_DEADLINE && now_ms >= h.deadline)
}

/// One step of the event loop, if there is an event: at most one call of the service, then its datagrams are sent
/// (`send(iface, frame)`) and its block requests run on `vol`. `ident(iface)` is the device's address and MAC on
/// that port. Returns true if the service was called.
pub fn poll<V: Volume>(now_ms: u64, mut vol: Option<&mut V>, ident: &dyn Fn(u8) -> Option<([u8; 4], [u8; 6])>, send: &mut dyn FnMut(u8, &[u8]) -> bool) -> bool {
    if !due(now_ms) {
        return false;
    }
    let h = host();
    let (budget, start) = (h.budget_us, h.start);
    let (vol_blocks, vol_id) = vol.as_ref().map_or((0, 0), |v| (v.blocks(), v.id()));
    let mut events = if start { EV_START } else { 0 };
    if h.nrx > 0 {
        events |= EV_DATAGRAM;
    }
    if h.ndone > 0 {
        events |= EV_BLOCK;
    }
    if h.deadline != NO_DEADLINE && now_ms >= h.deadline {
        events |= EV_DEADLINE;
    }
    // K9: fresh entropy with every start, and when the service asked and may have it. No entropy, no EV_SEED.
    let mut seed = None;
    if start || h.want_seed {
        h.want_seed = false;
        seed = fresh_seed(h);
        match seed {
            Some(_) => {
                events |= EV_SEED;
                h.last_seed_s = Some(now_ms / 1000);
                h.st.seed_given = h.st.seed_given.wrapping_add(1);
            }
            None => {
                h.st.seed_failed = h.st.seed_failed.wrapping_add(1);
                if start {
                    h.last_seed_s = None; // this instance holds no seed: it may ask at once
                }
            }
        }
    }
    if events == 0 {
        return false; // it asked for a seed and the source gave none: nothing to tell it
    }
    let (nrx, ndone) = (h.nrx, h.ndone);
    let Some(s) = server(h) else {
        let h = host();
        (h.nrx, h.ndone, h.deadline) = (0, 0, NO_DEADLINE);
        return false;
    };
    // ---- the call's inputs ----
    unsafe { core::ptr::write_bytes(s.io[0] as *mut u8, 0, CTRL_SIZE) };
    s.w32(H_MAGIC, MAGIC);
    s.w32(H_VERSION, ABI_VERSION);
    s.w32(H_STATUS, ST_PANIC);
    s.w32(H_EVENTS, events);
    s.w64(H_NOW_MS, now_ms);
    s.w64(H_DEADLINE_MS, NO_DEADLINE);
    s.w64(H_VOL_BLOCKS, vol_blocks);
    s.w64(H_VOL_ID, vol_id);
    s.w32(H_MASS_LEAST, host().mass_least);
    if let Some((delta, flags)) = host().wall {
        s.w64(H_WALL_MS, now_ms.wrapping_add(delta));
        s.w32(H_WALL_FLAGS, flags | WALL_KNOWN);
    }
    s.w32(H_N_RX, nrx as u32);
    s.w32(H_N_DONE, ndone as u32);
    if let Some(mut e) = seed.take() {
        s.copy_in(H_SEED, &e);
        e.fill(0);
        let _ = core::hint::black_box(&e);
    }
    let h = host();
    for i in 0..nrx {
        let mut d = [0u8; DGRAM_LEN];
        h.rx[i].d.encode(&mut d);
        s.copy_in(RX_DESC + i * DGRAM_LEN, &d);
        s.copy_in(rx_slot(i), &h.rx[i].data[..h.rx[i].d.len as usize]);
    }
    for i in 0..ndone {
        let mut d = [0u8; DONE_LEN];
        done_encode(h.done[i].0, h.done[i].1, &mut d);
        s.copy_in(DONE + i * DONE_LEN, &d);
    }
    (h.nrx, h.ndone, h.start) = (0, 0, false);
    h.st.calls = h.st.calls.wrapping_add(1);
    // ---- the call ----
    let how = crate::el0as::excursion(&s.aspace, s.entry, s.sp_top, budget);
    // every count is read from the shared page ONCE; the checks and the loops below use these copies
    let (status, ntx, nreq, deadline) = (s.r32(H_STATUS), s.r32(H_N_TX) as usize, s.r32(H_N_REQ) as usize, s.r64(H_DEADLINE_MS));
    let want = s.r32(H_WANT);
    s.copy_in(H_SEED, &[0u8; SEED_LEN]); // the service has taken its seed: it does not stay in the shared page
    if how != crate::Excursion::Exited || status != ST_OK || ntx > TX_SLOTS || nreq > REQ_MAX {
        s.reset();
        let h = host();
        h.st.restarts = h.st.restarts.wrapping_add(1);
        (h.start, h.deadline) = (true, NO_DEADLINE);
        h.st.staged = (0, 0); // the new service knows no upload
        return true;
    }
    host().deadline = deadline;
    host().st.staged = (s.r32(H_STAGED_UPLOADS), s.r64(H_STAGED_BLOCKS).min(vol_blocks)); // the service's word, shown only
    // operator 2026-12-15: a device that replaced or deleted many DIFFERENT objects in this window is an event (rule 149,
    // observe only); the service tells each device once per window
    if s.r32(H_NOTES) & NOTE_MASS != 0 {
        let (dev, obj, rep, del) = (s.r64(H_MASS_DEVICE), s.r32(H_MASS_OBJECTS), s.r32(H_MASS_REPLACED), s.r32(H_MASS_DELETED));
        let h = host();
        h.st.mass_notes = h.st.mass_notes.wrapping_add(1);
        h.st.mass_last = (dev, obj, rep, del);
        crate::events::push_hit(crate::rules::RULE_STOR_MASS, crate::rules::SEV_HIGH as u8, crate::packet::PASS as u8, crate::verdict::CLASS_OBSERVE, dev as u32);
    }
    host().st.req_max = host().st.req_max.max(nreq as u32);
    if want & WANT_SEED != 0 {
        // at most one reseed per interval: a service is not a way to drain the hardware source
        let h = host();
        if h.last_seed_s.is_none_or(|t| (now_ms / 1000).saturating_sub(t) >= SEED_MIN_INTERVAL_S) {
            h.want_seed = true;
        } else {
            h.st.seed_refused = h.st.seed_refused.wrapping_add(1);
        }
    }
    // ---- datagrams out: only to a peer that wrote to the service, from the device's own address ----
    let mut frame = [0u8; 42 + PKT_MAX];
    let mut payload = [0u8; PKT_MAX];
    for i in 0..ntx {
        let mut d = [0u8; DGRAM_LEN];
        s.copy_out(TX_DESC + i * DGRAM_LEN, &mut d);
        let h = host();
        let Some(d) = Dgram::decode(&d) else {
            h.st.tx_refused_other = h.st.tx_refused_other.wrapping_add(1);
            continue;
        };
        if d.as_session().is_some() {
            // into an HTP v2 session: queued for the caller's channel, which seals it (or drops it if the session ended)
            if h.nsout == TX_SLOTS {
                h.st.tx_refused_other = h.st.tx_refused_other.wrapping_add(1);
                continue;
            }
            let p = &mut h.sout[h.nsout];
            p.d = d;
            s.copy_out(tx_slot(i), &mut p.data[..d.len as usize]);
            h.nsout += 1;
            h.st.tx = h.st.tx.wrapping_add(1);
            continue;
        }
        if d.v6 {
            // IPv6: the same rule (only a peer that wrote), answered from the address that peer wrote to
            let Some((mac, local)) = h.peers.lookup6(&d.addr, d.port, d.iface, now_ms / 1000) else {
                h.st.tx_refused_peer = h.st.tx_refused_peer.wrapping_add(1);
                continue;
            };
            let Some((_, our_mac)) = ident(d.iface) else {
                h.st.tx_refused_other = h.st.tx_refused_other.wrapping_add(1);
                continue;
            };
            let pl = &mut payload[..d.len as usize];
            s.copy_out(tx_slot(i), pl);
            let path = Udp6Path { dst_mac: &mac, src_mac: &our_mac, src_ip: &local, dst_ip: &d.addr, src_port: PORT, dst_port: d.port };
            match udp6_out(&path, pl, &mut frame) {
                Some(n) if send(d.iface, &frame[..n]) => h.st.tx = h.st.tx.wrapping_add(1),
                _ => h.st.tx_refused_other = h.st.tx_refused_other.wrapping_add(1), // also: longer than one IPv6 frame holds
            }
            continue;
        }
        let ip = [d.addr[0], d.addr[1], d.addr[2], d.addr[3]];
        let Some(mac) = h.peers.lookup(&ip, d.port, d.iface, now_ms / 1000) else {
            h.st.tx_refused_peer = h.st.tx_refused_peer.wrapping_add(1);
            continue;
        };
        let Some((our_ip, our_mac)) = ident(d.iface) else {
            h.st.tx_refused_other = h.st.tx_refused_other.wrapping_add(1);
            continue;
        };
        let pl = &mut payload[..d.len as usize];
        s.copy_out(tx_slot(i), pl);
        h.ident = h.ident.wrapping_add(1);
        let path = Udp4Path { dst_mac: &mac, src_mac: &our_mac, src_ip: &our_ip, dst_ip: &ip, src_port: PORT, dst_port: d.port, ident: h.ident };
        match udp4_out(&path, pl, &mut frame) {
            Some(n) if send(d.iface, &frame[..n]) => h.st.tx = h.st.tx.wrapping_add(1),
            _ => h.st.tx_refused_other = h.st.tx_refused_other.wrapping_add(1),
        }
    }
    // ---- block requests: copied, checked against the volume, then run; completions go to the next call ----
    let mut blk = [0u8; BLOCK];
    let mut nread = 0u32;
    for i in 0..nreq {
        let mut b = [0u8; REQ_LEN];
        s.copy_out(REQ + i * REQ_LEN, &mut b);
        let r = BlkReq::decode(&b);
        if r.op == OP_READ {
            nread += 1;
            host().st.read_max = host().st.read_max.max(nread);
        }
        let status = match (r.check(vol_blocks), vol.as_deref_mut()) {
            (Err(Refusal::Range), _) => BLK_RANGE,
            (Err(_), _) => BLK_BAD_REQUEST,
            (Ok(()), None) => BLK_REMOVED,
            (Ok(()), Some(v)) => run(s, v, &r, &mut blk),
        };
        let h = host();
        match status {
            BLK_OK => h.st.blk_ok = h.st.blk_ok.wrapping_add(1),
            BLK_RANGE | BLK_BAD_REQUEST => h.st.blk_refused = h.st.blk_refused.wrapping_add(1),
            _ => h.st.blk_failed = h.st.blk_failed.wrapping_add(1),
        }
        h.done[h.ndone] = (r.id, status);
        h.ndone += 1;
    }
    true
}

/// `SEED_LEN` bytes for the service's DRBG, or None (the service then has no entropy: fail closed). The same
/// source rule as el0-wpa's seed (operator decision D-c, 2026-11-16): the hardware TRNG, strict, on the CM5;
/// virtio-rng in the QEMU integration profile; otherwise (plain QEMU, which has no entropy source) a counter-derived
/// TEST pattern that no key may come from. That last branch is not compiled into a CM5 build.
fn fresh_seed(h: &mut Host) -> Option<[u8; SEED_LEN]> {
    if core::mem::take(&mut h.seed_fail_next) {
        return None;
    }
    let mut e = [0u8; SEED_LEN];
    #[cfg(feature = "cm5")]
    for c in e.chunks_exact_mut(8) {
        c.copy_from_slice(&arch_aarch64::rng200::next_word_strict()?.to_le_bytes());
    }
    #[cfg(all(any(feature = "cloud", feature = "qemu-itest"), not(feature = "cm5")))]
    for c in e.chunks_exact_mut(8) {
        c.copy_from_slice(&arch_aarch64::vm_word_strict()?.to_le_bytes());
    }
    #[cfg(not(any(feature = "cm5", feature = "cloud", feature = "qemu-itest")))]
    for (i, b) in e.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(29) ^ (h.seeds as u8).wrapping_mul(0x3d).wrapping_add(0x5c);
    }
    h.seeds = h.seeds.wrapping_add(1);
    h.last_fold = e.chunks_exact(8).fold(0u64, |a, c| a.rotate_left(7).wrapping_add(u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])));
    Some(e)
}

fn status_of(e: VolErr) -> u32 {
    match e {
        VolErr::Unreadable => BLK_DEVICE,
        // a condition that did not pass within the retries is still not damage (sync file 2026-12-11)
        VolErr::Transient | VolErr::Timeout => BLK_UNAVAILABLE,
        VolErr::Removed => BLK_REMOVED,
        VolErr::Refused => BLK_REFUSED,
    }
}

/// A condition that may pass is tried `TRIES` times. If it does not pass the request ends `BLK_UNAVAILABLE`, never
/// `BLK_DEVICE`: only the medium's own "cannot read this block" is damage to the storage engine's scrub and repair.
fn tried<T>(mut op: impl FnMut() -> Result<T, VolErr>) -> Result<T, VolErr> {
    let mut left = TRIES;
    loop {
        match op() {
            Err(VolErr::Transient) if left > 1 => {
                left -= 1;
                let h = host();
                h.st.blk_retries = h.st.blk_retries.wrapping_add(1);
            }
            r => return r,
        }
    }
}

/// Run one checked request. The first block that fails ends it with that block's status.
fn run<V: Volume>(s: &Server, v: &mut V, r: &BlkReq, blk: &mut [u8; BLOCK]) -> u32 {
    match r.op {
        OP_FLUSH => v.flush().map_or_else(status_of, |()| BLK_OK),
        OP_READ => {
            for k in 0..r.count as usize {
                if let Err(e) = tried(|| v.read(r.lba + k as u64, blk)) {
                    return status_of(e);
                }
                s.copy_in(blk_buf(r.buf as usize + k), blk);
            }
            BLK_OK
        }
        _ => {
            for k in 0..r.count as usize {
                s.copy_out(blk_buf(r.buf as usize + k), blk);
                if let Err(e) = tried(|| v.write(r.lba + k as u64, blk)) {
                    return status_of(e);
                }
            }
            BLK_OK
        }
    }
}

// ---- [P-stor-svc] ----------------------------------------------------------------------------------------------------

/// The gate's disk: 1056 blocks of RAM. The volume the service holds is blocks 16..1040 of it (4 MiB); the 16
/// blocks before and after are guards that must never change. (A put copies its whole tree path, about ten
/// blocks, and nothing is freed before a reclaim: 24 puts in one transaction do not fit 256 blocks.)
const DISK: usize = 1056;
const VOL_BASE: usize = 16;
const VOL_BLOCKS: usize = 1024;
const GUARD: u8 = 0xA5;
static mut DISK_MEM: [u8; DISK * BLOCK] = [0; DISK * BLOCK];

struct RamVol {
    flushes: u32,
    writes: u32,
    /// Blocks read from the volume.
    reads: u32,
    /// Writes and flushes fail (the device does not take them).
    stuck: bool,
    /// The next `n` reads fail with a condition that passes.
    transient: u32,
    /// Reads of this block always fail.
    bad_block: Option<u64>,
    /// After this many more writes, the next `fail_writes` write attempts fail (a fault in the middle of a batch).
    skip_writes: u32,
    fail_writes: u32,
}
impl RamVol {
    fn mem() -> &'static mut [u8; DISK * BLOCK] {
        // SAFETY: the self-test is the only user, on core 0.
        unsafe { &mut *core::ptr::addr_of_mut!(DISK_MEM) }
    }
    fn at(n: u64) -> core::ops::Range<usize> {
        (VOL_BASE + n as usize) * BLOCK..(VOL_BASE + n as usize + 1) * BLOCK
    }
}
impl Volume for RamVol {
    fn blocks(&self) -> u64 {
        VOL_BLOCKS as u64
    }
    fn id(&self) -> u64 {
        0x5354_4f52_5445_5354 // "STORTEST"
    }
    fn read(&mut self, n: u64, out: &mut [u8; BLOCK]) -> Result<(), VolErr> {
        if self.bad_block == Some(n) {
            return Err(VolErr::Unreadable);
        }
        if self.transient > 0 {
            self.transient -= 1;
            return Err(VolErr::Transient);
        }
        out.copy_from_slice(&Self::mem()[Self::at(n)]);
        self.reads += 1;
        Ok(())
    }
    fn write(&mut self, n: u64, data: &[u8; BLOCK]) -> Result<(), VolErr> {
        if self.stuck {
            return Err(VolErr::Timeout);
        }
        if self.fail_writes > 0 {
            if self.skip_writes == 0 {
                self.fail_writes -= 1;
                return Err(VolErr::Timeout);
            }
            self.skip_writes -= 1;
        }
        Self::mem()[Self::at(n)].copy_from_slice(data);
        self.writes += 1;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), VolErr> {
        if self.stuck {
            return Err(VolErr::Timeout);
        }
        self.flushes += 1;
        Ok(())
    }
}

fn pattern(lba: u64, buf: &mut [u8]) {
    for (i, w) in buf.chunks_exact_mut(8).enumerate() {
        w.copy_from_slice(&(lba ^ (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
    }
}

/// `[P-stor-svc]` — the storage call ABI end to end with the exerciser service.
pub fn selftest() -> bool {
    const US: ([u8; 4], [u8; 6]) = ([10, 99, 0, 1], [0x02, 0, 0, 0, 0, 0x01]);
    const PEER: ([u8; 4], [u8; 6], u16) = ([10, 99, 0, 0x53], [0x02, 0x53, 0, 0, 0, 0x53], 40_053);
    RamVol::mem().fill(GUARD);
    RamVol::mem()[VOL_BASE * BLOCK..(VOL_BASE + VOL_BLOCKS) * BLOCK].fill(0);
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    let ident = |iface: u8| (iface == 0).then_some(US);
    let mut now = 1_000u64;
    // replies of one exchange: (payload length, first 32 payload bytes), and frames to anyone but the peer
    let mut got = [(0usize, [0u8; 32]); 12];
    let mut ngot = 0usize;
    let mut stray = 0u32;
    let mut in_frame = [0u8; 42 + PKT_MAX];
    macro_rules! pump {
        // run the loop until it is idle (at most 12 calls); returns the number of calls
        () => {{
            let mut calls = 0;
            while calls < 12
                && poll(now, Some(&mut vol), &ident, &mut |iface, f: &[u8]| {
                    match udp4_in(f, &PEER.0, PEER.2) {
                        Some((src, sport, pl)) if iface == 0 && src == US.0 && sport == PORT && f[0..6] == PEER.1 && f[6..12] == US.1 && ngot < got.len() => {
                            got[ngot].0 = pl.len();
                            let n = pl.len().min(32);
                            got[ngot].1[..n].copy_from_slice(&pl[..n]);
                            ngot += 1;
                        }
                        _ => stray += 1,
                    }
                    true
                })
            {
                calls += 1;
            }
            calls
        }};
    }
    macro_rules! tell {
        // one datagram from the peer to the service; true if the kernel took it
        ($pl:expr) => {{
            let p = Udp4Path { dst_mac: &US.1, src_mac: &PEER.1, src_ip: &PEER.0, dst_ip: &US.0, src_port: PEER.2, dst_port: PORT, ident: 7 };
            let n = udp4_out(&p, $pl, &mut in_frame).unwrap_or(0);
            on_frame(&in_frame[..n], &US.0, 0, now)
        }};
    }
    macro_rules! ask {
        // one command, the loop run to idle: (calls, replies)
        ($pl:expr) => {{
            ngot = 0;
            let took = tell!($pl);
            let calls = if took { pump!() } else { 0 };
            (calls, ngot)
        }};
    }
    let is = |g: &(usize, [u8; 32]), want: &[u8]| g.0 == want.len() && g.1[..want.len().min(32)] == want[..want.len().min(32)];
    let status = |g: &(usize, [u8; 32]), tag: u8| if g.0 >= 5 && g.1[0] == tag { u32::from_le_bytes([g.1[1], g.1[2], g.1[3], g.1[4]]) } else { u32::MAX };
    let guards = || RamVol::mem()[..VOL_BASE * BLOCK].iter().all(|&b| b == GUARD) && RamVol::mem()[(VOL_BASE + VOL_BLOCKS) * BLOCK..].iter().all(|&b| b == GUARD);
    host().budget_us = BUDGET_US;

    // ---- K8: no event, no call ----
    let idle = !poll(now, Some(&mut vol), &ident, &mut |_, _| true) && stats().calls == 0;

    // ---- K7: a datagram in, the answer out; other traffic is not the service's ----
    let (c, n) = ask!(b"Ehello storage");
    let echo = c == 1 && n == 1 && is(&got[0], b"Ehello storage") && stray == 0;
    let mut other = [0u8; 80];
    let p = Udp4Path { dst_mac: &US.1, src_mac: &PEER.1, src_ip: &PEER.0, dst_ip: &US.0, src_port: PEER.2, dst_port: PORT + 1, ident: 7 };
    let k = udp4_out(&p, b"Enot ours", &mut other).unwrap_or(0);
    let not_port = !on_frame(&other[..k], &US.0, 0, now);
    let p = Udp4Path { dst_mac: &US.1, src_mac: &PEER.1, src_ip: &PEER.0, dst_ip: &US.0, src_port: PEER.2, dst_port: PORT, ident: 7 };
    let k = udp4_out(&p, b"Ecorrupt", &mut other).unwrap_or(0);
    other[k - 1] ^= 0x40;
    let bad_sum = !on_frame(&other[..k], &US.0, 0, now);
    let filtered = not_port && bad_sum && !due(now);
    // state lives across calls: the service has seen two calls since its one start
    let (_, n) = ask!(b"N");
    let persistent = n == 1 && got[0].0 == 9 && got[0].1[1..5] == 2u32.to_le_bytes() && got[0].1[5..9] == 1u32.to_le_bytes();
    // a batch: nine datagrams before the next call; eight are delivered in ONE call, the ninth is counted
    ngot = 0;
    let mut took = 0;
    for i in 0..9u8 {
        took += tell!(&[b'E', b'0' + i]) as u32;
    }
    let calls = pump!();
    let batch = took == 9 && calls == 1 && ngot == 8 && (0..8).all(|i| is(&got[i], &[b'E', b'0' + i as u8])) && stats().rx_dropped == 1;

    // ---- K6: write, flush, read back, across calls; the bytes are on the volume and nowhere else ----
    let mut cmd = [0u8; 10];
    cmd[0] = b'W';
    cmd[1..9].copy_from_slice(&3u64.to_le_bytes());
    cmd[9] = 4;
    let (c, n) = ask!(&cmd);
    let mut want = [0u8; BLOCK];
    let on_disk = (0..4u64).all(|k| {
        pattern(3 + k, &mut want);
        RamVol::mem()[RamVol::at(3 + k)] == want[..]
    });
    let write = c == 4 && n == 1 && status(&got[0], b'W') == BLK_OK && on_disk && vol.flushes == 1 && guards();
    // outside the volume: refused, whatever the number; the guards stay as they were
    let rd = |lba: u64, count: u8| {
        let mut c = [0u8; 10];
        c[0] = b'R';
        c[1..9].copy_from_slice(&lba.to_le_bytes());
        c[9] = count;
        c
    };
    let (_, n1) = ask!(&rd(VOL_BLOCKS as u64, 1));
    let s1 = status(&got[0], b'R');
    let (_, n2) = ask!(&rd(VOL_BLOCKS as u64 - 1, 2));
    let s2 = status(&got[0], b'R');
    let (_, n3) = ask!(&rd(u64::MAX, 1));
    let s3 = status(&got[0], b'R');
    let range = n1 == 1 && n2 == 1 && n3 == 1 && s1 == BLK_RANGE && s2 == BLK_RANGE && s3 == BLK_RANGE;
    // a forged request, submitted unchanged: a write past the end, buffers past the window, an unknown operation
    let raw = |op: u8, buf: u8, count: u16, lba: u64| {
        let mut c = [0u8; 1 + REQ_LEN];
        c[0] = b'X';
        BlkReq { id: 0, op, buf, count, lba }.encode(&mut c[1..]);
        c
    };
    let (_, _) = ask!(&raw(OP_WRITE, 0, 2, VOL_BLOCKS as u64 - 1));
    let f1 = status(&got[0], b'X');
    let (_, _) = ask!(&raw(OP_READ, 31, 2, 0));
    let f2 = status(&got[0], b'X');
    let (_, _) = ask!(&raw(OP_WRITE, 200, 65_535, 0));
    let f3 = status(&got[0], b'X');
    let (_, _) = ask!(&raw(9, 0, 1, 0));
    let f4 = status(&got[0], b'X');
    let forged = f1 == BLK_RANGE && f2 == BLK_BAD_REQUEST && f3 == BLK_BAD_REQUEST && f4 == BLK_BAD_REQUEST && guards() && stats().blk_refused == 7;
    // a read that fails twice in a way that passes is retried and succeeds; an unreadable block is reported as such
    vol.transient = 2;
    let (_, _) = ask!(&rd(3, 1));
    pattern(3, &mut want);
    let retried = status(&got[0], b'R') == BLK_OK && got[0].1[5..13] == want[..8] && stats().blk_retries == 2;
    vol.bad_block = Some(5);
    let (_, _) = ask!(&rd(5, 1));
    let unreadable = status(&got[0], b'R') == BLK_DEVICE;
    vol.bad_block = None;
    vol.transient = TRIES; // every attempt fails
    let (_, _) = ask!(&rd(3, 1));
    let gave_up = status(&got[0], b'R') == BLK_UNAVAILABLE && vol.transient == 0; // not damage: it may be asked again
    let device = retried && unreadable && gave_up;

    // ---- K8: the deadline ----
    let mut t = [b'T', 0, 0, 0, 0];
    t[1..5].copy_from_slice(&50u32.to_le_bytes());
    let (_, n) = ask!(&t);
    now += 20;
    let early = n == 0 && !poll(now, Some(&mut vol), &ident, &mut |_, _| true);
    now += 30;
    ngot = 0;
    let calls = pump!();
    let deadline = early && calls == 1 && ngot == 1 && is(&got[0], b"TICK") && !due(now + 1000);

    // ---- a service cannot originate traffic: only a peer that wrote to it is answered ----
    let (_, n) = ask!(&[b'S', 203, 0, 113, 9, 0x39, 0x30]);
    let reply_only = n == 1 && is(&got[0], b"S-SENT") && stray == 0 && stats().tx_refused_peer == 1;

    // ---- a fault and an overrun cost the service, not the kernel ----
    let r0 = stats().restarts;
    let (c, n) = ask!(b"P");
    let panicked = c == 1 && n == 0 && stats().restarts == r0 + 1;
    let (_, n) = ask!(b"N");
    let fresh = n == 1 && got[0].1[1..5] == 1u32.to_le_bytes() && got[0].1[5..9] == 1u32.to_le_bytes(); // its memory is the signed image again
    host().budget_us = 150_000;
    let (c, n) = ask!(b"L");
    host().budget_us = BUDGET_US;
    let overran = c == 1 && n == 0 && stats().restarts == r0 + 2;
    let (_, n) = ask!(b"Estill here");
    let isolated = panicked && fresh && overran && n == 1 && is(&got[0], b"Estill here") && guards();

    let st = stats();
    let pass = idle && echo && filtered && persistent && batch && write && range && forged && device && deadline && reply_only && isolated;
    arch_aarch64::_print(format_args!(
        " [P-stor-svc] {} — storage service ABI v1 with the exerciser in its own address space (K8 event loop): no event, no call={} | K7: a datagram for port {} is answered to its sender={} another port / a bad checksum is not taken={} state lives across calls={} eight datagrams in one call, the ninth counted={} a peer that never wrote gets nothing={} | K6: write + flush + read back on the volume across calls={} outside the volume refused={} forged requests refused, guard blocks untouched={} a passing read error retried, one that does not pass reported unavailable, an unreadable block reported as such={} | the deadline calls it once, on time={} | a panic and a budget overrun reset the service only={} ({} calls, {} restarts, {} block requests run, {} refused)\n",
        if pass { "PASS" } else { "FAIL" }, idle, PORT, echo, filtered, persistent, batch, reply_only, write, range, forged, device, deadline, isolated, st.calls, st.restarts, st.blk_ok, st.blk_refused
    ));
    pass
}

#[cfg(feature = "mcserve")]
/// Step 5, QEMU: the live loop's volume (the gate's RAM disk, zeroed inside its guards). Call once before
/// [`live_poll`].
pub fn live_init() {
    RamVol::mem().fill(GUARD);
    RamVol::mem()[VOL_BASE * BLOCK..(VOL_BASE + VOL_BLOCKS) * BLOCK].fill(0);
    host().budget_us = BUDGET_US;
}

#[cfg(feature = "mcserve")]
/// Step 5, QEMU: one turn of the service from a serving loop that owns a real NIC. Datagrams the loop handed to
/// [`on_frame`] are delivered, the service's block requests run on the RAM volume, its answers leave through `send`
/// (which applies the loop's own egress gate). At most `LIVE_CALLS` calls per turn, so the loop's other work is
/// never starved. Returns the number of calls made.
pub fn live_poll(now_ms: u64, ip: [u8; 4], mac: [u8; 6], send: &mut dyn FnMut(&[u8]) -> bool) -> u32 {
    const LIVE_CALLS: u32 = 16;
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    let ident = |iface: u8| (iface == 0).then_some((ip, mac));
    let mut calls = 0;
    while calls < LIVE_CALLS && poll(now_ms, Some(&mut vol), &ident, &mut |_, f: &[u8]| send(f)) {
        calls += 1;
    }
    calls
}

/// An answer of the engine exerciser: its tag, its status, its values, and the calls it took.
type Ans = (u8, u32, [u64; 4], u32);

/// One command from the gate's peer to the engine in the service, the loop run until it is idle.
fn engine_ask<V: Volume>(vol: &mut V, pl: &[u8], now: u64) -> Ans {
    const US: ([u8; 4], [u8; 6]) = ([10, 99, 0, 1], [0x02, 0, 0, 0, 0, 0x01]);
    const PEER: ([u8; 4], [u8; 6], u16) = ([10, 99, 0, 0x53], [0x02, 0x53, 0, 0, 0, 0x53], 40_053);
    let ident = |iface: u8| (iface == 0).then_some(US);
    let mut frame = [0u8; 42 + 64];
    let p = Udp4Path { dst_mac: &US.1, src_mac: &PEER.1, src_ip: &PEER.0, dst_ip: &US.0, src_port: PEER.2, dst_port: PORT, ident: 9 };
    let n = udp4_out(&p, pl, &mut frame).unwrap_or(0);
    let mut ans: Ans = (0u8, u32::MAX, [0u64; 4], 0u32);
    if !on_frame(&frame[..n], &US.0, 0, now) {
        return ans;
    }
    while ans.3 < 600
        && poll(now, Some(&mut *vol), &ident, &mut |_, f: &[u8]| {
            if let Some((_, _, pl)) = udp4_in(f, &PEER.0, PEER.2) {
                if pl.len() >= 5 {
                    ans.0 = pl[0];
                    ans.1 = u32::from_le_bytes([pl[1], pl[2], pl[3], pl[4]]);
                    for (v, c) in ans.2.iter_mut().zip(pl[5..].chunks_exact(8)) {
                        *v = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
                    }
                }
            }
            true
        })
    {
        ans.3 += 1;
    }
    ans
}

fn engine_key(tag: u8, k: u64, fill: u8) -> [u8; 10] {
    let mut c = [0u8; 10];
    c[0] = tag;
    c[1..9].copy_from_slice(&k.to_le_bytes());
    c[9] = fill;
    c
}

/// The label a storage disk carries in sector 0, written when the disk is made (the kernel never writes sector 0).
pub const DISK_LABEL: &[u8; 8] = b"HQSTORV1";

/// One named volume on a real block device: `blocks` blocks of 4096 bytes from sector `first`, as the label says.
/// The service addresses blocks of the volume; nothing here can reach a sector outside it.
struct DiskVol {
    dev: arch_aarch64::virtio_blk::VirtioBlk,
    first: u64,
    blocks: u64,
    id: u64,
    flushes: u32,
    writes: u32,
}
impl DiskVol {
    /// The first data disk with the label. Refused if the label does not fit the device, or the device cannot
    /// flush its write cache (a commit could never be confirmed: not a storage volume, ADR 0082).
    fn open() -> Result<Option<DiskVol>, &'static str> {
        use hal::BlockDev as _;
        let Some(dev) = arch_aarch64::virtio_blk::open_data_where(|s| &s[..8] == DISK_LABEL) else { return Ok(None) };
        let mut s = [0u8; 512];
        dev.read_block(0, &mut s).map_err(|_| "the label cannot be read")?;
        let le = |o: usize| u64::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3], s[o + 4], s[o + 5], s[o + 6], s[o + 7]]);
        let (id, first, blocks) = (le(8), le(24), le(32));
        let end = blocks.checked_mul(8).and_then(|n| n.checked_add(first));
        if first == 0 || blocks == 0 || end.is_none_or(|e| e > dev.block_count()) {
            return Err("the label names sectors the device does not have");
        }
        if !dev.can_flush() {
            return Err("the device cannot flush its write cache");
        }
        Ok(Some(DiskVol { dev, first, blocks, id, flushes: 0, writes: 0 }))
    }
    fn err(e: hal::BlockErr) -> VolErr {
        match e {
            // virtio says "I/O error" or nothing at all; it never names the medium. So it is never damage here.
            hal::BlockErr::Io => VolErr::Transient,
            hal::BlockErr::NotReady => VolErr::Removed,
            hal::BlockErr::OutOfRange | hal::BlockErr::WriteRefused => VolErr::Refused,
        }
    }
}
impl Volume for DiskVol {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn id(&self) -> u64 {
        self.id
    }
    fn read(&mut self, n: u64, out: &mut [u8; BLOCK]) -> Result<(), VolErr> {
        use hal::BlockDev as _;
        if n >= self.blocks {
            return Err(VolErr::Refused);
        }
        let mut sec = [0u8; 512];
        for (i, c) in out.chunks_exact_mut(512).enumerate() {
            self.dev.read_block(self.first + n * 8 + i as u64, &mut sec).map_err(Self::err)?;
            c.copy_from_slice(&sec);
        }
        Ok(())
    }
    fn write(&mut self, n: u64, data: &[u8; BLOCK]) -> Result<(), VolErr> {
        if n >= self.blocks {
            return Err(VolErr::Refused);
        }
        let mut sec = [0u8; 512];
        for (i, c) in data.chunks_exact(512).enumerate() {
            sec.copy_from_slice(c);
            self.dev.write_sector(self.first + n * 8 + i as u64, &sec).map_err(Self::err)?;
        }
        self.writes += 1;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), VolErr> {
        self.dev.flush().map_err(Self::err)?;
        self.flushes += 1;
        Ok(())
    }
}

/// What a gate reads off a volume after the fact.
trait Counted {
    /// (block writes, confirmed flushes, reads the medium refused)
    fn counts(&self) -> (u32, u32, u32);
}
impl Counted for DiskVol {
    fn counts(&self) -> (u32, u32, u32) {
        (self.writes, self.flushes, 0)
    }
}

/// `[P-stor-disk]` — step 3: the engine on a real block device with a write cache, across two boots of the kernel.
/// Runs only when a labelled storage disk is attached (the two-boot stage of validate.sh); silent otherwise.
pub fn disk_selftest() -> bool {
    match DiskVol::open() {
        Ok(Some(mut v)) => disk_gate(&mut v, "P-stor-disk", "virtio-blk, flush negotiated", true).0,
        Ok(None) => true,
        Err(why) => {
            arch_aarch64::_print(format_args!(" [P-stor-disk] FAIL — the storage disk is not a volume: {}\n", why));
            false
        }
    }
}

/// The gate of a real volume, told apart by what the volume holds:
/// - nothing (boot 1): format, two blocks, commit; a third block is left uncommitted. The kernel then ends without
///   any shutdown of the service: a power cut with a change in flight.
/// - generation 2 (boot 2): the commit is there, the uncommitted block is not; a further commit works.
/// - generation 3 (boot 3, only run where the host can make one block unreadable): the read of that block is an
///   error the medium itself gave, the other block is served.
///
/// - generation 3 on a medium where no block can be made unreadable (`medium_row` false, the CM5's eMMC): the two
///   boots are already proven; the row says so and passes without a third-boot verdict.
///
/// Returns (passed, the generation found at open).
fn disk_gate<V: Volume + Counted>(vol: &mut V, tag: &str, what: &str, medium_row: bool) -> (bool, u64) {
    let now = 900_000u64;
    host().budget_us = BUDGET_US;
    let _ = engine_ask(vol, b"P", now); // the service starts from its signed image: no store open
    let a = engine_ask(vol, b"a", now);
    let kept = a.1 != 0 || hold(vol, now); // an opened store holds changes from here (off with bench stornohold)
    if a.0 == b'a' && a.1 == 10 {
        // no root on the volume: the first boot
        let f = engine_ask(vol, b"f", now);
        let held = hold(vol, now);
        let p1 = engine_ask(vol, &engine_key(b'p', 5, 0x5A), now);
        let p2 = engine_ask(vol, &engine_key(b'p', 9, 0xC3), now);
        let fl0 = vol.counts().1;
        let c = engine_ask(vol, b"c", now);
        let p3 = engine_ask(vol, &engine_key(b'p', 7, 0x11), now);
        let (writes, flushes, _) = vol.counts();
        let ok = held && f.1 == 0 && p1.1 == 0 && p2.1 == 0 && c.0 == b'c' && c.1 == 0 && c.2[0] == 2 && c.2[1] == 2 && flushes == fl0 + 2 && p3.1 == 0;
        arch_aarch64::_print(format_args!(
            " [{}] boot 1 {} — volume {:#x}, {} blocks ({}): formatted, two blocks committed as generation {} ({} writes, {} flushes confirmed by the device), a third block left uncommitted\n",
            tag, if ok { "written" } else { "FAIL" }, vol.id(), vol.blocks(), what, c.2[0], writes, flushes
        ));
        return (ok, 0);
    }
    if a.0 == b'a' && a.1 == 0 && a.2[0] >= 3 && !medium_row {
        arch_aarch64::_print(format_args!(
            " [{}] already proven — the volume is at generation {} ({}): both boots ran before; a new label (add-storage-volume.py --relabel) runs them again\n",
            tag, a.2[0], what
        ));
        return (true, a.2[0]);
    }
    if a.0 == b'a' && a.1 == 0 && a.2[0] == 3 {
        // the third boot: the host made the block of key 5 unreadable
        let (d1, d2) = (engine_ask(vol, &engine_key(b'g', 5, 0), now), engine_ask(vol, &engine_key(b'g', 5, 0), now));
        let g9 = engine_ask(vol, &engine_key(b'g', 9, 0), now);
        let medium = vol.counts().2;
        let pass = d1.1 != 0 && d1.1 != u32::MAX && d2.1 == d1.1 && medium >= 1 && g9.2 == [1, 0xC3, 1, 0];
        arch_aarch64::_print(format_args!(
            " [{}] boot 3 {} — a block the medium cannot read ({}): the device's own verdict reached the kernel {} time(s) and the engine as BLK_DEVICE, the read is an error every time (answer {}), never data; the other block is served={}\n",
            tag, if pass { "PASS" } else { "FAIL" }, what, medium, d1.1, g9.2 == [1, 0xC3, 1, 0]
        ));
        return (pass, 3);
    }
    let (g5, g9, g7) = (engine_ask(vol, &engine_key(b'g', 5, 0), now), engine_ask(vol, &engine_key(b'g', 9, 0), now), engine_ask(vol, &engine_key(b'g', 7, 0), now));
    let held = a.0 == b'a' && a.1 == 0 && a.2[0] == 2 && g5.2 == [1, 0x5A, 1, 0] && g9.2 == [1, 0xC3, 1, 0] && g7.1 == 0 && g7.2[0] == 0;
    let p = engine_ask(vol, &engine_key(b'p', 7, 0x22), now);
    let c = engine_ask(vol, b"c", now);
    let g7b = engine_ask(vol, &engine_key(b'g', 7, 0), now);
    let (writes, flushes, _) = vol.counts();
    let onward = p.1 == 0 && c.1 == 0 && c.2[0] == 3 && c.2[1] == 3 && flushes == 2 && g7b.2 == [1, 0x22, 1, 0];
    let pass = kept && held && onward;
    arch_aarch64::_print(format_args!(
        " [{}] {} — the storage engine on a real block device with a write cache ({}), second boot of the kernel: the volume opens at generation {} with both committed blocks, the block that was never committed is absent={} | a further block commits as generation {} after 2 confirmed flushes={} (open answer {}, {} writes)\n",
        tag, if pass { "PASS" } else { "FAIL" }, what, a.2[0], held, c.2[0], onward, a.1, writes
    ));
    (pass, a.2[0])
}

/// The same label, on an NVMe namespace (step 4, K3 under QEMU). 4096-byte blocks are one command each.
#[cfg(feature = "smpboot")]
struct NvmeVol {
    dev: arch_aarch64::nvme::Nvme,
    first: u64,
    blocks: u64,
    id: u64,
    flushes: u32,
    writes: u32,
    /// Reads the controller failed with a media error status.
    medium: u32,
}
#[cfg(feature = "smpboot")]
impl NvmeVol {
    fn open() -> Result<Option<NvmeVol>, &'static str> {
        let Some(dev) = arch_aarch64::nvme::Nvme::open() else { return Ok(None) };
        let mut s = [0u8; 512];
        if dev.read_sector(0, &mut s).is_err() || &s[..8] != DISK_LABEL {
            return Ok(None); // a model disk, or no storage label: not ours
        }
        let le = |o: usize| u64::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3], s[o + 4], s[o + 5], s[o + 6], s[o + 7]]);
        let (id, first, blocks) = (le(8), le(24), le(32));
        let end = blocks.checked_mul(8).and_then(|n| n.checked_add(first));
        if first < 8 || blocks == 0 || end.is_none_or(|e| e > dev.sectors()) {
            return Err("the label names sectors the namespace does not have");
        }
        Ok(Some(NvmeVol { dev, first, blocks, id, flushes: 0, writes: 0, medium: 0 }))
    }
    fn err(&mut self, e: arch_aarch64::nvme::NvmeErr) -> VolErr {
        use arch_aarch64::nvme::NvmeErr;
        if arch_aarch64::nvme::Nvme::is_media_error(e) {
            self.medium += 1;
            return VolErr::Unreadable; // the one case that is damage
        }
        match e {
            NvmeErr::Timeout => VolErr::Timeout,
            NvmeErr::Refused => VolErr::Refused,
            NvmeErr::Status(_) | NvmeErr::WrongCid => VolErr::Transient,
        }
    }
}
#[cfg(feature = "smpboot")]
impl Volume for NvmeVol {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn id(&self) -> u64 {
        self.id
    }
    fn read(&mut self, n: u64, out: &mut [u8; BLOCK]) -> Result<(), VolErr> {
        if n >= self.blocks {
            return Err(VolErr::Refused);
        }
        self.dev.read_4k(self.first + n * 8, out).map_err(|e| self.err(e))
    }
    fn write(&mut self, n: u64, data: &[u8; BLOCK]) -> Result<(), VolErr> {
        if n >= self.blocks {
            return Err(VolErr::Refused);
        }
        self.dev.write_4k(self.first + n * 8, data).map_err(|e| self.err(e))?;
        self.writes += 1;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), VolErr> {
        self.dev.flush().map_err(|e| self.err(e))?;
        self.flushes += 1;
        Ok(())
    }
}
#[cfg(feature = "smpboot")]
impl Counted for NvmeVol {
    fn counts(&self) -> (u32, u32, u32) {
        (self.writes, self.flushes, self.medium)
    }
}

/// `[P-stor-nvme]` — step 4 (K3 under QEMU): the same gate on an NVMe namespace: block writes, the flush, the
/// health log, a clean shutdown of the controller, and (third boot) the medium's own verdict on a failed read.
/// Runs only when an NVMe namespace with the storage label is attached; silent otherwise.
#[cfg(feature = "smpboot")]
pub fn nvme_selftest() -> bool {
    let mut vol = match NvmeVol::open() {
        Ok(Some(v)) => v,
        Ok(None) => return true,
        Err(why) => {
            arch_aarch64::_print(format_args!(" [P-stor-nvme] FAIL — the NVMe namespace is not a volume: {}\n", why));
            return false;
        }
    };
    let cache = vol.dev.volatile_cache();
    let (pass, generation) = disk_gate(&mut vol, "P-stor-nvme", "NVMe namespace 1, one command per block", true);
    if generation != 2 {
        return pass; // boot 1 ends as a power cut; boot 3 only reads
    }
    // the second boot ends as a product would: the health log read, then a normal shutdown the controller confirms
    let health = vol.dev.health();
    let down = vol.dev.shutdown();
    let ok = pass && health.is_some() && down;
    let h = health.unwrap_or_default();
    arch_aarch64::_print(format_args!(
        " [P-stor-nvme] shutdown {} — volatile write cache reported={:?} | health log read={} (critical warning {:#x}, {} K, {} % used, {} unsafe shutdowns, {} media errors) | normal shutdown confirmed by the controller={}\n",
        if ok { "PASS" } else { "FAIL" }, cache, health.is_some(), h.warning, h.kelvin, h.used_pct, h.unsafe_shutdowns, h.media_errors, down
    ));
    ok
}

/// `[P-stor-engine]` — step 2: the storage engine itself (`hpsf`) in the service, run by the kernel's event loop.
/// Run after `[P-stor-svc]` (the service is loaded and the peer is known to it).
pub fn engine_selftest() -> bool {
    RamVol::mem().fill(GUARD);
    RamVol::mem()[VOL_BASE * BLOCK..(VOL_BASE + VOL_BLOCKS) * BLOCK].fill(0);
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    let now = 500_000u64;
    let s0 = stats();
    let mut max_calls = 0u32;
    let mut ask = |vol: &mut RamVol, pl: &[u8]| -> Ans {
        let a = engine_ask(vol, pl, now);
        max_calls = max_calls.max(a.3);
        a
    };
    let key = |tag: u8, k: u64, fill: u8| {
        let mut c = [0u8; 10];
        c[0] = tag;
        c[1..9].copy_from_slice(&k.to_le_bytes());
        c[9] = fill;
        c
    };
    let guards = || RamVol::mem()[..VOL_BASE * BLOCK].iter().all(|&b| b == GUARD) && RamVol::mem()[(VOL_BASE + VOL_BLOCKS) * BLOCK..].iter().all(|&b| b == GUARD);
    // the device block that holds one block of `fill` (the engine chose it; the gate finds it by its bytes)
    let find = |fill: u8| (0..VOL_BLOCKS as u64).find(|n| RamVol::mem()[RamVol::at(*n)].iter().all(|&b| b == fill));
    host().budget_us = BUDGET_US;

    // ---- format and open: the engine's own blocks reach the volume through block requests, flushed ----
    let f = ask(&mut vol, b"f");
    let formatted = f.0 == b'f' && f.1 == 0 && f.2[0] == 1 && vol.writes >= 9 && vol.flushes >= 2;
    // ---- store, read back, commit: the commit is answered when the device has confirmed it ----
    let p1 = ask(&mut vol, &key(b'p', 5, 0x5A));
    let p2 = ask(&mut vol, &key(b'p', 9, 0xC3));
    let g1 = ask(&mut vol, &key(b'g', 5, 0));
    let fl0 = vol.flushes;
    let c1 = ask(&mut vol, b"c");
    let stored = p1.1 == 0 && p2.1 == 0 && g1.1 == 0 && g1.2 == [1, 0x5A, 1, 0];
    let committed = c1.0 == b'c' && c1.1 == 0 && c1.2[0] == 2 && c1.2[1] == 2 && vol.flushes == fl0 + 2 && find(0x5A).is_some() && find(0xC3).is_some();
    // ---- the service dies with a change it had not committed: the volume holds the last commit, no more ----
    let p3 = ask(&mut vol, &key(b'p', 7, 0x11));
    let r0 = stats().restarts;
    let _ = ask(&mut vol, b"P");
    let q = ask(&mut vol, b"q");
    let lost_memory = p3.1 == 0 && stats().restarts == r0 + 1 && q.0 == b'q' && q.1 == 20;
    let a = ask(&mut vol, b"a");
    let (g5, g9, g7) = (ask(&mut vol, &key(b'g', 5, 0)), ask(&mut vol, &key(b'g', 9, 0)), ask(&mut vol, &key(b'g', 7, 0)));
    let recovered = lost_memory && a.0 == b'a' && a.1 == 0 && a.2[0] == 2 && g5.2 == [1, 0x5A, 1, 0] && g9.2 == [1, 0xC3, 1, 0] && g7.1 == 0 && g7.2[0] == 0;
    // ---- a device that does not answer is not damage: the same read asked again is served ----
    let _ = ask(&mut vol, b"P");
    let a2 = ask(&mut vol, b"a");
    vol.transient = TRIES; // the kernel's retries do not clear it: BLK_UNAVAILABLE
    let u1 = ask(&mut vol, &key(b'g', 9, 0));
    let u2 = ask(&mut vol, &key(b'g', 9, 0));
    let unavailable = a2.1 == 0 && u1.1 != 0 && u1.1 != u32::MAX && vol.transient == 0 && u2.1 == 0 && u2.2 == [1, 0xC3, 1, 0];
    // ---- a block the medium cannot read is answered as an error every time, and never as data ----
    let _ = ask(&mut vol, b"P");
    let a3 = ask(&mut vol, b"a");
    vol.bad_block = find(0x5A);
    let (d1, d2) = (ask(&mut vol, &key(b'g', 5, 0)), ask(&mut vol, &key(b'g', 5, 0)));
    let other = ask(&mut vol, &key(b'g', 9, 0));
    vol.bad_block = None;
    let unreadable = a3.1 == 0 && d1.1 != 0 && d1.1 != u32::MAX && d2.1 == d1.1 && other.2 == [1, 0xC3, 1, 0];
    // ---- a write fails with a flush behind it in the same batch: the commit still completes, in order ----
    let _ = ask(&mut vol, &key(b'p', 21, 0x21));
    let _ = ask(&mut vol, &key(b'p', 22, 0x22));
    let (f0, fl0) = (stats().blk_failed, vol.flushes);
    // the commit's first batch is a write and a flush: the write fails once, the flush behind it still runs
    // on the device, and must not count as the commit's confirmation
    (vol.skip_writes, vol.fail_writes) = (0, 1);
    let cm = ask(&mut vol, b"c");
    let failed_once = stats().blk_failed - f0;
    let _ = ask(&mut vol, b"P");
    let am = ask(&mut vol, b"a");
    let (m21, m22, m5) = (ask(&mut vol, &key(b'g', 21, 0)), ask(&mut vol, &key(b'g', 22, 0)), ask(&mut vol, &key(b'g', 5, 0)));
    let mid_batch = cm.0 == b'c' && cm.1 == 0 && failed_once == 1 && vol.fail_writes == 0 && vol.flushes == fl0 + 3 && am.1 == 0 && m21.2 == [1, 0x21, 1, 0] && m22.2 == [1, 0x22, 1, 0] && m5.2 == [1, 0x5A, 1, 0];
    // ---- a device that takes no writes: the commit is NOT answered as done; the store closes; the last commit stands ----
    let _ = ask(&mut vol, &key(b'p', 11, 0x77));
    vol.stuck = true;
    let c2 = ask(&mut vol, b"c");
    vol.stuck = false;
    let q2 = ask(&mut vol, b"q");
    let a4 = ask(&mut vol, b"a");
    let g11 = ask(&mut vol, &key(b'g', 11, 0));
    let g5b = ask(&mut vol, &key(b'g', 5, 0));
    let refused = c2.0 == b'!' && c2.1 == 3 && q2.1 == 20 && a4.1 == 0 && a4.2[0] == 3 && g11.1 == 0 && g11.2[0] == 0 && g5b.2 == [1, 0x5A, 1, 0];

    let st = stats();
    let pass = formatted && stored && committed && recovered && unavailable && unreadable && mid_batch && refused && guards();
    arch_aarch64::_print(format_args!(
        " [P-stor-engine] {} — the storage engine (hpsf, sans-IO) in the EL0 service under the kernel's event loop, queued writes up to 16 per call: format + open, its blocks on the volume and flushed={} | put / get={} a commit answered only after the device confirmed it (generation 2, 2 flushes)={} | the service reset with an uncommitted change: the volume holds the last commit and no more={} | a device that does not answer is not damage, the same read asked again is served (first answer {})={} | an unreadable block is an error every time, never data (answer {})={} | a write fails with a flush behind it in the same call: that flush is not taken as the confirmation, the write goes again, the commit completes and survives a reset ({} request failed, 3 flushes)={} | a device that takes no writes: the commit is not answered as done, the store closes, the last commit stands={} | guard blocks untouched={} ({} calls, at most {} for one command, {} block requests, {} restarts; at most {} block requests in one call)\n",
        if pass { "PASS" } else { "FAIL" }, formatted, stored, committed, recovered, u1.1, unavailable, d1.1, unreadable, failed_once, mid_batch, refused, guards(),
        st.calls - s0.calls, max_calls, st.blk_ok - s0.blk_ok, st.restarts - s0.restarts, st.req_max
    ));
    pass
}

/// `[P-stor-reclaim]` — the engine's reclaim under the event loop, with and without the allocation ledger
/// (`Fs::keep_ledger`, the storage track's ask of 2026-12-11): the same rounds of put, delete, commit, reclaim on
/// the RAM volume, first with the walk, then with the ledger. Checked: every operation completes within the cache
/// (32 slots), the used-block count does not grow from round to round, the data is intact, the ledger is still on
/// at the end. Reported: block reads and calls per reclaim, both ways.
pub fn reclaim_selftest() -> bool {
    const KEEP: u64 = 24;
    const ROUNDS: u64 = 16;
    let now = 700_000u64;
    host().budget_us = BUDGET_US;
    // one pass: (all ok, used blocks after each round, reads in reclaims, fewest and most calls for one reclaim, ledger valid at the end)
    let mut pass = |ledger: bool| -> (bool, [u64; ROUNDS as usize], u32, (u32, u32), bool) {
        let mut dbg = |what: &str, k: u64, a: &Ans, good: bool| if !good { arch_aarch64::_print(format_args!("   [stor-reclaim: not as expected] ledger={} {} {} -> tag {} status {} vals {:?} calls {}\n", ledger, what, k, a.0 as char, a.1, a.2, a.3)); };
        RamVol::mem().fill(GUARD);
        RamVol::mem()[VOL_BASE * BLOCK..(VOL_BASE + VOL_BLOCKS) * BLOCK].fill(0);
        let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
        let _ = engine_ask(&mut vol, b"P", now);
        let mut ok = engine_ask(&mut vol, b"f", now).1 == 0 && hold(&mut vol, now);
        for k in 0..KEEP {
            let x = engine_ask(&mut vol, &engine_key(b'p', k, k as u8 + 1), now);
            dbg("first put", k, &x, x.1 == 0);
            ok &= x.1 == 0;
        }
        ok &= engine_ask(&mut vol, b"c", now).1 == 0;
        if ledger {
            let l = engine_ask(&mut vol, b"l", now);
            ok &= l.1 == 0 && l.2[0] == 1;
            ok &= engine_ask(&mut vol, b"r", now).1 == 0; // the first reclaim after the call walks: it turns the ledger on
        }
        let mut used = [0u64; ROUNDS as usize];
        let (mut reads, mut calls, mut valid) = (0u32, (u32::MAX, 0u32), false);
        for r in 0..ROUNDS {
            // a new key in, the oldest out: the store keeps KEEP blocks
            let x = engine_ask(&mut vol, &engine_key(b'p', KEEP + r, (KEEP + r) as u8 + 1), now); dbg("put", r, &x, x.1 == 0); ok &= x.1 == 0;
            let x = engine_ask(&mut vol, &engine_key(b'd', r, 0), now); dbg("del", r, &x, x.1 == 0); ok &= x.1 == 0;
            let x = engine_ask(&mut vol, b"c", now); dbg("commit", r, &x, x.1 == 0); ok &= x.1 == 0;
            let r0 = vol.reads;
            let a = engine_ask(&mut vol, b"r", now);
            dbg("reclaim", r, &a, a.0 == b'r' && a.1 == 0);
            ok &= a.0 == b'r' && a.1 == 0;
            reads += vol.reads - r0;
            calls = (calls.0.min(a.3), calls.1.max(a.3));
            used[r as usize] = a.2[0];
            valid = a.2[1] == 1;
        }
        // the data: the oldest ROUNDS keys are gone, every other key holds its own block
        for k in 0..KEEP + ROUNDS {
            let g = engine_ask(&mut vol, &engine_key(b'g', k, 0), now);
            let good = if k < ROUNDS { g.1 == 0 && g.2[0] == 0 } else { g.2 == [1, k + 1, 1, 0] };
            dbg("get", k, &g, good);
            ok &= good;
        }
        (ok, used, reads, calls, valid)
    };
    let (ok_w, used_w, reads_w, calls_w, _) = pass(false);
    let (ok_l, used_l, reads_l, calls_l, valid_l) = pass(true);
    // steady: once the ring has turned (8 roots), the count no longer rises
    let steady = |u: &[u64; ROUNDS as usize]| u[ROUNDS as usize - 1] <= u[ROUNDS as usize - 2] && u[ROUNDS as usize - 1] > 0;
    // the ledger frees exactly what the walk frees
    let same = used_w[ROUNDS as usize - 1] == used_l[ROUNDS as usize - 1];
    let pass_all = ok_w && ok_l && steady(&used_w) && steady(&used_l) && valid_l && same;
    arch_aarch64::_print(format_args!(
        " [P-stor-reclaim] {} — reclaim under the event loop, {} rounds of put + delete + commit + reclaim on {} live blocks (cache 32 slots): with the walk every operation completes={} used blocks do not grow={} ({} -> {}) | with the allocation ledger every operation completes={} used blocks do not grow={} ({} -> {}) the ledger is still on={} | block reads in the {} reclaims: walk {}, ledger {} | calls for one reclaim, fewest to most: walk {} to {}, ledger {} to {}\n",
        if pass_all { "PASS" } else { "FAIL" }, ROUNDS, KEEP, ok_w, steady(&used_w), used_w[0], used_w[ROUNDS as usize - 1], ok_l, steady(&used_l), used_l[0], used_l[ROUNDS as usize - 1], valid_l, ROUNDS, reads_w, reads_l, calls_w.0, calls_w.1, calls_l.0, calls_l.1
    ));
    pass_all
}

/// `[P-stor-v6]` — step 7: the service's datagrams over IPv6. The same exerciser, the same rule (it answers only
/// a peer that wrote to it), and the answer leaves from the address the peer wrote to.
pub fn v6_selftest() -> bool {
    const US4: ([u8; 4], [u8; 6]) = ([10, 99, 0, 1], [0x02, 0, 0, 0, 0, 0x01]);
    const LL: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe, 0, 0, 1];
    const ULA: [u8; 16] = [0xfd, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const PEER: ([u8; 16], [u8; 6], u16) = ([0xfd, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53], [0x02, 0x53, 0, 0, 0, 0x53], 40_066);
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    let ident = |iface: u8| (iface == 0).then_some(US4);
    let now = 1_300_000u64;
    host().budget_us = BUDGET_US;
    let s0 = stats();
    // One datagram from the peer to `to`; the loop run to idle. Returns (taken, answers, the last answer's
    // source address, whether its payload equals `want`, frames that were not a well-formed answer to the peer).
    let mut ask = |vol: &mut RamVol, to: &[u8; 16], dport: u16, pl: &[u8], want: &[u8], spoil: bool| -> (bool, u32, [u8; 16], bool, u32) {
        let mut f = [0u8; 62 + PKT_MAX6];
        let p = Udp6Path { dst_mac: &US4.1, src_mac: &PEER.1, src_ip: &PEER.0, dst_ip: to, src_port: PEER.2, dst_port: dport };
        let n = udp6_out(&p, pl, &mut f).unwrap_or(0);
        if spoil && n > 0 {
            f[n - 1] ^= 0x40;
        }
        let taken = on_frame6(&f[..n], to, 0, now);
        let (mut answers, mut from, mut same, mut stray, mut calls) = (0u32, [0u8; 16], false, 0u32, 0);
        while taken
            && calls < 12
            && poll(now, Some(&mut *vol), &ident, &mut |iface, o: &[u8]| {
                match udp6_in(o, &PEER.0, PEER.2) {
                    Some((src, sport, got)) if iface == 0 && sport == PORT && o[0..6] == PEER.1 && o[6..12] == US4.1 => {
                        answers += 1;
                        from = src;
                        same = got == want;
                    }
                    _ => stray += 1,
                }
                true
            })
        {
            calls += 1;
        }
        (taken, answers, from, same, stray)
    };
    // echo, answered from the address written to: once to the unique-local address, once to the link-local one
    let a = ask(&mut vol, &ULA, PORT, b"Ev6 to the unique-local address", b"Ev6 to the unique-local address", false);
    let b = ask(&mut vol, &LL, PORT, b"Ev6 to the link-local address", b"Ev6 to the link-local address", false);
    let echo = a == (true, 1, ULA, true, 0) && b == (true, 1, LL, true, 0);
    // not the service's: another port, a bad checksum
    let c = ask(&mut vol, &ULA, PORT + 1, b"Enot ours", b"", false);
    let d = ask(&mut vol, &ULA, PORT, b"Ecorrupt", b"", true);
    let filtered = !c.0 && !d.0;
    // the largest payload one IPv6 frame holds comes back whole
    let mut big = [0x5Au8; PKT_MAX6];
    big[0] = b'E';
    let e = ask(&mut vol, &ULA, PORT, &big, &big, false);
    let full = e == (true, 1, ULA, true, 0);
    // the engine answers over IPv6 like over IPv4 (its status, no store open after the gates before)
    let q = ask(&mut vol, &ULA, PORT, b"q", b"", false);
    let engine = q.0 && q.1 == 1 && q.2 == ULA && q.4 == 0;
    let st = stats();
    let counted = st.rx - s0.rx == 4 && st.tx - s0.tx == 4 && st.tx_refused_peer == s0.tx_refused_peer;
    let pass = echo && filtered && full && engine && counted;
    arch_aarch64::_print(format_args!(
        " [P-stor-v6] {} — the storage service over IPv6 (UDP {}): a datagram is answered to its sender, from the address it was sent to (unique-local, then link-local)={} | another port / a bad checksum is not taken={} | the largest payload of one frame ({} B) comes back whole={} | the engine answers over IPv6={} | 4 datagrams in, 4 out, none refused={}\n",
        if pass { "PASS" } else { "FAIL" }, PORT, echo, filtered, PKT_MAX6, full, engine, counted
    ));
    pass
}

/// `[P-stor-seed]` — K9: entropy for the isolated service. The kernel hands the service a seed for its own DRBG
/// with every start and on request, never more often than once a minute, and nothing when the source refuses.
pub fn seed_selftest() -> bool {
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    let mut now = 2_000_000u64;
    host().budget_us = BUDGET_US;
    // what the exerciser says it holds: (seeds received since its start, the XOR fold of the last one)
    let held = |vol: &mut RamVol, now: u64| {
        let a = engine_ask(vol, b"Z", now);
        (a.1, a.2[0])
    };
    let s0 = stats();
    // a start carries a seed
    let _ = engine_ask(&mut vol, b"P", now);
    let h1 = held(&mut vol, now);
    let at_start = h1.0 == 1 && h1.1 == host().last_fold && h1.1 != 0;
    // asked for: a new, different seed arrives in a call of its own
    let _ = engine_ask(&mut vol, b"z", now + 61_000);
    now += 61_000;
    let h2 = held(&mut vol, now);
    let on_request = h2.0 == 2 && h2.1 == host().last_fold && h2.1 != h1.1;
    // asked again at once: refused, the service keeps the seed it has
    let _ = engine_ask(&mut vol, b"z", now + 1_000);
    let h3 = held(&mut vol, now + 2_000);
    let limited = h3 == h2 && stats().seed_refused == s0.seed_refused + 1;
    // a minute later it may ask again
    now += 62_000;
    let _ = engine_ask(&mut vol, b"z", now);
    let h4 = held(&mut vol, now);
    let again = h4.0 == 3 && h4.1 != h2.1;
    // the source refuses: the restarted service gets no seed and knows it (fail closed), the kernel survives
    host().seed_fail_next = true;
    let _ = engine_ask(&mut vol, b"P", now);
    let h5 = held(&mut vol, now);
    let closed = h5.0 == 0 && stats().seed_failed == s0.seed_failed + 1;
    // and it may ask for one later
    now += 1_000;
    let _ = engine_ask(&mut vol, b"z", now);
    let h6 = held(&mut vol, now);
    let recovered = h6.0 == 1 && h6.1 == host().last_fold;
    let st = stats();
    let pass = at_start && on_request && limited && again && closed && recovered;
    arch_aarch64::_print(format_args!(
        " [P-stor-seed] {} — K9, entropy for the isolated service ({} bytes for its own DRBG, in the call page, wiped when the call returns): a start carries a seed={} | asked for, a new one arrives={} | asked again within {} s: refused, the old one stays={} | a minute later: given={} | the source refuses: the restarted service has none and says so, the kernel goes on={} | it asks later and gets one={} ({} given, {} refused, {} failed; QEMU's seed is a test pattern, not entropy)\n",
        if pass { "PASS" } else { "FAIL" }, SEED_LEN, at_start, on_request, SEED_MIN_INTERVAL_S, limited, again, closed, recovered, st.seed_given - s0.seed_given, st.seed_refused - s0.seed_refused, st.seed_failed - s0.seed_failed
    ));
    pass
}

/// One datagram from the gate's peer to the service, the loop run until it is idle: the last answer's payload
/// into `ans`, its length returned (0: none).
fn raw_ask<V: Volume>(vol: &mut V, pl: &[u8], now: u64, ans: &mut [u8; PKT_MAX]) -> usize {
    const US: ([u8; 4], [u8; 6]) = ([10, 99, 0, 1], [0x02, 0, 0, 0, 0, 0x01]);
    const PEER: ([u8; 4], [u8; 6], u16) = ([10, 99, 0, 0x53], [0x02, 0x53, 0, 0, 0, 0x53], 40_053);
    let ident = |iface: u8| (iface == 0).then_some(US);
    let mut frame = [0u8; 42 + PKT_MAX];
    let p = Udp4Path { dst_mac: &US.1, src_mac: &PEER.1, src_ip: &PEER.0, dst_ip: &US.0, src_port: PEER.2, dst_port: PORT, ident: 9 };
    let n = udp4_out(&p, pl, &mut frame).unwrap_or(0);
    if !on_frame(&frame[..n], &US.0, 0, now) {
        return 0;
    }
    let (mut len, mut calls) = (0usize, 0);
    while calls < 600
        && poll(now, Some(&mut *vol), &ident, &mut |_, f: &[u8]| {
            if let Some((_, _, pl)) = udp4_in(f, &PEER.0, PEER.2) {
                ans[..pl.len()].copy_from_slice(pl);
                len = pl.len();
            }
            true
        })
    {
        calls += 1;
    }
    len
}

// The value under `key` in an HSP answer's map `top` (5: the payload, 7: the error).
fn field<'a>(ans: &'a [u8], top: u64, key: u64) -> Option<hsp_wire::Item<'a>> {
    let mut r = hsp_wire::Reader::new(ans, &hsp_wire::Limits::CONTROL).ok()?;
    let Some(hsp_wire::Item::Map(n)) = r.next_item() else { return None };
    for _ in 0..n {
        let Some(hsp_wire::Item::Uint(k)) = r.next_item() else { return None };
        if k != top {
            r.skip()?;
            continue;
        }
        let Some(hsp_wire::Item::Map(m)) = r.next_item() else { return None };
        for _ in 0..m {
            let Some(hsp_wire::Item::Uint(f)) = r.next_item() else { return None };
            if f == key {
                return r.next_item();
            }
            r.skip()?;
        }
        return None;
    }
    None
}

/// `[P-stor-hsp]` — the HSP command core (`os/conductor/hsp-core`) behind the service's datagrams: the whole
/// path, client datagram to disk, with a TEST identity (there is no session layer, so no authentication).
pub fn hsp_selftest() -> bool {
    use hsp_wire::{Item, Limits, Reader, Writer};
    const NS: u64 = 1;
    const OBJECT: u64 = 7;
    RamVol::mem().fill(GUARD);
    RamVol::mem()[VOL_BASE * BLOCK..(VOL_BASE + VOL_BLOCKS) * BLOCK].fill(0);
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    let clock = core::cell::Cell::new(3_000_000u64);
    host().budget_us = BUDGET_US;
    let _ = engine_ask(&mut vol, b"P", clock.get());
    let fmt = engine_ask(&mut vol, b"f", clock.get());
    // A request `{0: 1, 1: kind, 2: request, 3: ns, 5: {fields}}`, sent as `H` with `data_len` bytes of bulk.
    // Returns (the service's status, the length of the bulk answer, the core's answer).
    let mut request = 0u64;
    let mut call = |vol: &mut RamVol, kind: u64, ns: u64, data_len: u32, fields: &mut dyn FnMut(&mut Writer<'_>)| -> (u32, usize, [u8; PKT_MAX], usize) {
        request += 1;
        let mut m = [0u8; PKT_MAX];
        m[0] = b'H';
        m[1..5].copy_from_slice(&data_len.to_le_bytes());
        let n = {
            let mut w = Writer::new(&mut m[5..]);
            w.map(5);
            for (k, v) in [(0, 1), (1, kind), (2, request), (3, ns)] {
                w.uint(k);
                w.uint(v);
            }
            w.uint(5);
            fields(&mut w);
            w.finish().map_or(0, |b| b.len())
        };
        let mut a = [0u8; PKT_MAX];
        let got = raw_ask(vol, &m[..5 + n], clock.get(), &mut a);
        if got < 9 || a[0] != b'H' {
            return (u32::MAX, 0, a, 0);
        }
        let (st, dl) = (u32::from_le_bytes([a[1], a[2], a[3], a[4]]), u32::from_le_bytes([a[5], a[6], a[7], a[8]]) as usize);
        let mut r = [0u8; PKT_MAX];
        r[..got - 9].copy_from_slice(&a[9..got]);
        (st, dl, r, got - 9)
    };
    let uint = |a: &([u8; PKT_MAX], usize), top: u64, key: u64| match field(&a.0[..a.1], top, key) {
        Some(Item::Uint(v)) => Some(v),
        _ => None,
    };
    let bytes32 = |a: &([u8; PKT_MAX], usize), key: u64| -> [u8; 32] {
        let mut o = [0u8; 32];
        if let Some(Item::Bytes(b)) = field(&a.0[..a.1], 5, key) {
            if b.len() == 32 {
                o.copy_from_slice(b);
            }
        }
        o
    };
    // chunk bytes: a pattern of the chunk and the position
    let byte = |chunk: u8, i: usize| (i as u8).wrapping_mul(31) ^ (i >> 8) as u8 ^ chunk.wrapping_mul(0x5b);
    let mut upload = |vol: &mut RamVol, chunk: u8, len: usize| -> bool {
        let mut off = 0usize;
        while off < len {
            let n = (len - off).min(1024);
            let mut m = [0u8; 5 + 1024];
            m[0] = b'B';
            m[1..5].copy_from_slice(&(off as u32).to_le_bytes());
            for (k, b) in m[5..5 + n].iter_mut().enumerate() {
                *b = byte(chunk, off + k);
            }
            let mut a = [0u8; PKT_MAX];
            let got = raw_ask(vol, &m[..5 + n], clock.get(), &mut a);
            if got != 13 || a[0] != b'B' || a[1..5] != [0; 4] || a[5..13] != ((off + n) as u64).to_le_bytes() {
                return false;
            }
            off += n;
        }
        true
    };
    // ---- a put of two chunks (two blocks, one block), then the commit ----
    let b = call(&mut vol, 0x20, NS, 0, &mut |w| {
        w.map(3);
        for (k, v) in [(0, OBJECT), (1, 2), (2, 0)] {
            w.uint(k);
            w.uint(v);
        }
    });
    let br = (b.2, b.3);
    let transfer = uint(&br, 5, 0).unwrap_or(u64::MAX);
    let mut token = [0u8; 64];
    let tlen = match field(&br.0[..br.1], 5, 1) {
        Some(Item::Bytes(t)) if t.len() <= 64 => {
            token[..t.len()].copy_from_slice(t);
            t.len()
        }
        _ => 0,
    };
    let began = fmt.1 == 0 && b.0 == 0 && transfer != u64::MAX && tlen > 0;
    let mut hashes = [[0u8; 32]; 2];
    let mut staged = began;
    for (i, len) in [(0u8, 16 * BLOCK), (1u8, BLOCK)] {
        staged &= upload(&mut vol, i, len);
        let p = call(&mut vol, 0x21, NS, len as u32, &mut |w| {
            w.map(3);
            w.uint(0);
            w.uint(transfer);
            w.uint(1);
            w.bytes(&token[..tlen]);
            w.uint(2);
            w.uint(i as u64);
        });
        let pr = (p.2, p.3);
        hashes[i as usize] = bytes32(&pr, 1);
        staged &= p.0 == 0 && uint(&pr, 5, 0) == Some(i as u64) && hashes[i as usize] != [0; 32];
    }
    staged &= stats().staged == (1, 17); // what the status page shows: one unfinished upload, 16 + 1 blocks
    let fl0 = vol.flushes;
    let mut commit = |vol: &mut RamVol, base: u64| {
        call(vol, 0x22, NS, 0, &mut |w| {
            w.map(6);
            w.uint(0);
            w.uint(transfer);
            w.uint(1);
            w.bytes(&token[..tlen]);
            w.uint(2);
            w.array(2);
            w.bytes(&hashes[0]);
            w.bytes(&hashes[1]);
            w.uint(3);
            w.bytes(b"gate manifest");
            w.uint(4);
            w.uint(OBJECT);
            w.uint(5);
            w.uint(base);
        })
    };
    let c = commit(&mut vol, 0);
    let cr = (c.2, c.3);
    let generation = uint(&cr, 5, 1).unwrap_or(0);
    let committed = staged && c.0 == 0 && uint(&cr, 7, 0).is_none() && uint(&cr, 5, 0) == Some(OBJECT) && generation != 0 && vol.flushes > fl0 && stats().staged == (0, 0);
    // the same commit again (its answer was lost): the same generation, not a second object
    let c2 = commit(&mut vol, 0);
    let duplicate = c2.0 == 0 && uint(&(c2.2, c2.3), 5, 1) == Some(generation);
    // ---- the service restarts; the object is read back from the volume ----
    let _ = engine_ask(&mut vol, b"P", clock.get());
    let opened = engine_ask(&mut vol, b"a", clock.get());
    let info = call(&mut vol, 0x30, NS, 0, &mut |w| {
        w.map(1);
        w.uint(0);
        w.uint(OBJECT);
    });
    let ir = (info.2, info.3);
    let manifest_ok = matches!(field(&ir.0[..ir.1], 5, 2), Some(Item::Bytes(m)) if m == b"gate manifest");
    let listed = opened.1 == 0 && info.0 == 0 && uint(&ir, 5, 0) == Some(generation) && uint(&ir, 5, 1) == Some(2) && manifest_ok;
    let mut read_back = listed;
    let (mut chunk_calls, calls0) = (0u32, stats().calls);
    host().st.read_max = 0;
    for (i, len) in [(0u8, 16 * BLOCK), (1u8, BLOCK)] {
        let g = call(&mut vol, 0x30, NS, 0, &mut |w| {
            w.map(2);
            w.uint(0);
            w.uint(OBJECT);
            w.uint(1);
            w.uint(i as u64);
        });
        let gr = (g.2, g.3);
        if i == 0 {
            chunk_calls = stats().calls - calls0;
        }
        read_back &= g.0 == 0 && g.1 == len && bytes32(&gr, 2) == hashes[i as usize];
        let mut off = 0usize;
        while off < len {
            let n = (len - off).min(1024);
            let mut m = [0u8; 7];
            m[0] = b'D';
            m[1..5].copy_from_slice(&(off as u32).to_le_bytes());
            m[5..7].copy_from_slice(&(n as u16).to_le_bytes());
            let mut a = [0u8; PKT_MAX];
            let got = raw_ask(&mut vol, &m, clock.get(), &mut a);
            read_back &= got == 9 + n && a[0] == b'D' && a[9..9 + n].iter().enumerate().all(|(k, x)| *x == byte(i, off + k));
            off += n;
        }
    }
    let read_max1 = stats().read_max;
    // ---- one read of a batch is not answered by the device: not damage; asked again, the chunk is served ----
    let _ = engine_ask(&mut vol, b"P", clock.get());
    let _ = engine_ask(&mut vol, b"a", clock.get());
    let get0 = |w: &mut Writer<'_>| {
        w.map(2);
        w.uint(0);
        w.uint(OBJECT);
        w.uint(1);
        w.uint(0);
    };
    let warm = call(&mut vol, 0x30, NS, 0, &mut |w| {
        w.map(1);
        w.uint(0);
        w.uint(OBJECT);
    });
    host().st.read_max = 0;
    vol.transient = TRIES; // the first block of the next batch of reads fails every retry
    let u1 = call(&mut vol, 0x30, NS, 0, &mut |w| get0(w));
    let batch_reads = stats().read_max;
    let u2 = call(&mut vol, 0x30, NS, 0, &mut |w| get0(w));
    let unanswered = warm.0 == 0 && batch_reads > 1 && vol.transient == 0 && u1.0 == 0 && uint(&(u1.2, u1.3), 7, 0) == Some(15) && u1.1 == 0 && u2.0 == 0 && uint(&(u2.2, u2.3), 7, 0).is_none() && u2.1 == 16 * BLOCK && bytes32(&(u2.2, u2.3), 2) == hashes[0];
    // ---- what the core refuses ----
    // a put that names a generation the object is not at: an explicit conflict, with the one it is at
    let x = call(&mut vol, 0x20, NS, 0, &mut |w| {
        w.map(3);
        for (k, v) in [(0, OBJECT), (1, 1), (2, 0)] {
            w.uint(k);
            w.uint(v);
        }
    });
    let xr = (x.2, x.3);
    let conflict = x.0 == 0 && uint(&xr, 7, 0) == Some(7) && uint(&xr, 7, 1) == Some(generation);
    // another namespace: the test device has no right there
    let d = call(&mut vol, 0x30, 2, 0, &mut |w| {
        w.map(1);
        w.uint(0);
        w.uint(OBJECT);
    });
    let denied = d.0 == 0 && uint(&(d.2, d.3), 7, 0) == Some(5);
    // not a message at all
    let mut a = [0u8; PKT_MAX];
    let got = raw_ask(&mut vol, b"H\0\0\0\0not cbor", clock.get(), &mut a);
    let bad = got > 9 && a[0] == b'H' && uint(&({ let mut r = [0u8; PKT_MAX]; r[..got - 9].copy_from_slice(&a[9..got]); r }, got - 9), 7, 0) == Some(1);
    // ---- the list; a transfer left idle is dropped ----
    let ls = call(&mut vol, 0x10, NS, 0, &mut |w| w.map(0));
    let listed_one = ls.0 == 0 && matches!(field(&ls.2[..ls.3], 5, 0), Some(Item::Array(1)));
    let b2 = call(&mut vol, 0x20, NS, 0, &mut |w| {
        w.map(3);
        for (k, v) in [(0, OBJECT + 1), (1, 3), (2, 0)] {
            w.uint(k);
            w.uint(v);
        }
    });
    let t2 = uint(&(b2.2, b2.3), 5, 0).unwrap_or(u64::MAX);
    let mut token2 = [0u8; 64];
    let t2len = match field(&b2.2[..b2.3], 5, 1) {
        Some(Item::Bytes(t)) if t.len() <= 64 => {
            token2[..t.len()].copy_from_slice(t);
            t.len()
        }
        _ => 0,
    };
    let mut resume = |vol: &mut RamVol| {
        call(vol, 0x23, NS, 0, &mut |w| {
            w.map(2);
            w.uint(0);
            w.uint(t2);
            w.uint(1);
            w.bytes(&token2[..t2len]);
        })
    };
    let r1 = resume(&mut vol);
    // nothing staged: one missing range, all three chunks
    let known = r1.0 == 0 && uint(&(r1.2, r1.3), 7, 0).is_none() && matches!(field(&r1.2[..r1.3], 5, 0), Some(Item::Array(1)));
    // idle for 62 s: still known (the core's own 60 s would have dropped it; the service sets 15 minutes)
    clock.set(clock.get() + 62_000);
    let r1b = resume(&mut vol);
    let kept = r1b.0 == 0 && uint(&(r1b.2, r1b.3), 7, 0).is_none();
    clock.set(clock.get() + 902_000); // the core drops a transfer idle for more than 15 minutes (el0-stor `IDLE_S`), at the next command
    let r2 = resume(&mut vol);
    let idle = listed_one && t2 != u64::MAX && known && kept && r2.0 == 0 && uint(&(r2.2, r2.3), 7, 0) == Some(9);
    // ---- the device takes no writes during a command: no answer says it was done, the store closes, the object stands ----
    vol.stuck = true;
    let no = call(&mut vol, 0x31, NS, 0, &mut |w| {
        w.map(2);
        w.uint(0);
        w.uint(OBJECT);
        w.uint(1);
        w.uint(generation);
    });
    vol.stuck = false;
    let shut = call(&mut vol, 0x30, NS, 0, &mut |w| {
        w.map(1);
        w.uint(0);
        w.uint(OBJECT);
    });
    let reopened = engine_ask(&mut vol, b"a", clock.get());
    let still = call(&mut vol, 0x30, NS, 0, &mut |w| {
        w.map(1);
        w.uint(0);
        w.uint(OBJECT);
    });
    // `call` answers u32::MAX when what came back is not the core's answer (here: `!`, or the closed store's refusal)
    let refused = no.0 == u32::MAX && shut.0 == u32::MAX && reopened.1 == 0 && still.0 == 0 && uint(&(still.2, still.3), 5, 0) == Some(generation);
    // ---- with no datagram at all the service asks to be called once an hour, and ticks the command core then ----
    let k0 = engine_ask(&mut vol, b"k", clock.get());
    clock.set(clock.get() + 3_601_000);
    let (calls0, mut quiet) = (stats().calls, 0u32);
    {
        const US: ([u8; 4], [u8; 6]) = ([10, 99, 0, 1], [0x02, 0, 0, 0, 0, 0x01]);
        let ident = |iface: u8| (iface == 0).then_some(US);
        while quiet < 50 && poll(clock.get(), Some(&mut vol), &ident, &mut |_, _: &[u8]| true) {
            quiet += 1;
        }
    }
    let k1 = engine_ask(&mut vol, b"k", clock.get());
    let hourly = k0.0 == b'k' && k1.2[0] == k0.2[0] + 1 && quiet >= 1 && stats().calls > calls0 && k1.2[1] > k0.2[1];
    // ---- wall time reaches the service with what it is worth: unknown, known from the board clock, synced ----
    const EPOCH: u64 = 1_797_000_000_000;
    let w0 = engine_ask(&mut vol, b"w", clock.get());
    set_wall(EPOCH, clock.get(), false);
    let w1 = engine_ask(&mut vol, b"w", clock.get());
    set_wall(EPOCH, clock.get(), true);
    clock.set(clock.get() + 5_000);
    let w2 = engine_ask(&mut vol, b"w", clock.get());
    host().wall = None;
    let wall = w0.0 == b'w' && w0.1 == 0 && w0.2[0] == 0 && w1.1 == WALL_KNOWN && w1.2[0] == EPOCH && w2.1 == WALL_KNOWN | WALL_SYNCED && w2.2[0] == EPOCH + 5_000;
    // ---- a chunk larger than the 16-block window goes up and comes down in parts (hsp-core #2369) ----
    const PARTS: [(u64, usize); 3] = [(0, 16), (16, 16), (32, 8)];
    const OF: u64 = 40;
    let pb = call(&mut vol, 0x20, NS, 0, &mut |w| {
        w.map(3);
        for (k, v) in [(0, OBJECT + 2), (1, 1), (2, 0)] {
            w.uint(k);
            w.uint(v);
        }
    });
    let pbr = (pb.2, pb.3);
    let ptransfer = uint(&pbr, 5, 0).unwrap_or(u64::MAX);
    let mut ptoken = [0u8; 64];
    let ptlen = match field(&pbr.0[..pbr.1], 5, 1) {
        Some(Item::Bytes(t)) if t.len() <= 64 => {
            ptoken[..t.len()].copy_from_slice(t);
            t.len()
        }
        _ => 0,
    };
    // the bulk window filled with the chunk's bytes from block `at` on
    let fill = |vol: &mut RamVol, at: u64, blocks: usize| -> bool {
        let (base, len) = (at as usize * BLOCK, blocks * BLOCK);
        let mut off = 0usize;
        while off < len {
            let n = (len - off).min(1024);
            let mut m = [0u8; 5 + 1024];
            m[0] = b'B';
            m[1..5].copy_from_slice(&(off as u32).to_le_bytes());
            for (k, b) in m[5..5 + n].iter_mut().enumerate() {
                *b = byte(9, base + off + k);
            }
            let mut a = [0u8; PKT_MAX];
            if raw_ask(vol, &m[..5 + n], clock.get(), &mut a) != 13 || a[0] != b'B' || a[1..5] != [0; 4] {
                return false;
            }
            off += n;
        }
        true
    };
    let mut put_part = |vol: &mut RamVol, at: u64, blocks: usize| {
        call(vol, 0x21, NS, (blocks * BLOCK) as u32, &mut |w| {
            w.map(5);
            w.uint(0);
            w.uint(ptransfer);
            w.uint(1);
            w.bytes(&ptoken[..ptlen]);
            w.uint(2);
            w.uint(0);
            w.uint(3);
            w.uint(OF);
            w.uint(4);
            w.uint(at);
        })
    };
    let mut parts_up = pb.0 == 0 && ptransfer != u64::MAX && ptlen > 0;
    let mut phash = [0u8; 32];
    let mut out_of_order = false;
    for (i, (at, blocks)) in PARTS.into_iter().enumerate() {
        if i == 1 {
            // the third part before the second: refused, with the block the node takes next
            parts_up &= fill(&mut vol, 32, 8);
            let o = put_part(&mut vol, 32, 8);
            out_of_order = uint(&(o.2, o.3), 7, 0) == Some(20);
        }
        parts_up &= fill(&mut vol, at, blocks);
        let a = put_part(&mut vol, at, blocks);
        let ar = (a.2, a.3);
        parts_up &= a.0 == 0 && uint(&ar, 7, 0).is_none() && uint(&ar, 5, 0) == Some(0);
        if i + 1 < PARTS.len() {
            parts_up &= uint(&ar, 5, 2) == Some(at + blocks as u64);
        } else {
            phash = bytes32(&ar, 1);
            parts_up &= phash != [0; 32];
        }
    }
    let pc = call(&mut vol, 0x22, NS, 0, &mut |w| {
        w.map(6);
        w.uint(0);
        w.uint(ptransfer);
        w.uint(1);
        w.bytes(&ptoken[..ptlen]);
        w.uint(2);
        w.array(1);
        w.bytes(&phash);
        w.uint(3);
        w.bytes(b"parts");
        w.uint(4);
        w.uint(OBJECT + 2);
        w.uint(5);
        w.uint(0);
    });
    parts_up &= pc.0 == 0 && uint(&(pc.2, pc.3), 7, 0).is_none() && uint(&(pc.2, pc.3), 5, 0) == Some(OBJECT + 2);
    // down, in the same parts; every byte compared (the node does not check a part against the chunk's hash)
    let mut parts_down = parts_up;
    for (at, blocks) in PARTS {
        let g = call(&mut vol, 0x30, NS, 0, &mut |w| {
            w.map(4);
            w.uint(0);
            w.uint(OBJECT + 2);
            w.uint(1);
            w.uint(0);
            w.uint(2);
            w.uint(at);
            w.uint(3);
            w.uint(16);
        });
        let gr = (g.2, g.3);
        let len = blocks * BLOCK;
        parts_down &= g.0 == 0 && g.1 == len && bytes32(&gr, 2) == phash && uint(&gr, 5, 3) == Some(OF) && uint(&gr, 5, 4) == Some(at);
        let mut off = 0usize;
        while off < len {
            let n = (len - off).min(1024);
            let mut m = [0u8; 7];
            m[0] = b'D';
            m[1..5].copy_from_slice(&(off as u32).to_le_bytes());
            m[5..7].copy_from_slice(&(n as u16).to_le_bytes());
            let mut a = [0u8; PKT_MAX];
            let got = raw_ask(&mut vol, &m, clock.get(), &mut a);
            parts_down &= got == 9 + n && a[0] == b'D' && a[9..9 + n].iter().enumerate().all(|(k, x)| *x == byte(9, at as usize * BLOCK + off + k));
            off += n;
        }
    }
    // ---- the node's own snapshots (daily, 30 kept, locked 30 days): none while the clock is not synced; one for the
    //      day once it is, locked for 30 days; none twice for one day; the next day's on the next day ----
    // (number, lock, label is the schedule's) of the snapshots listed
    let snaps = |a: &(u32, usize, [u8; PKT_MAX], usize)| -> (u64, [(u64, u64, bool); 4]) {
        let mut out = [(0u64, 0u64, false); 4];
        let ans = &a.2[..a.3];
        let Some(Item::Array(n)) = field(ans, 5, 0) else { return (u64::MAX, out) };
        // walk again to the array's items
        let Ok(mut r) = Reader::new(ans, &Limits::CONTROL) else { return (u64::MAX, out) };
        let mut depth_ok = false;
        while let Some(it) = r.next_item() {
            if matches!(it, Item::Array(m) if m == n) {
                depth_ok = true;
                break;
            }
        }
        if !depth_ok {
            return (u64::MAX, out);
        }
        for o in out.iter_mut().take(n as usize) {
            let (Some(Item::Array(4)), Some(Item::Uint(num)), Some(Item::Uint(_)), Some(Item::Uint(lock)), Some(Item::Bytes(l))) = (r.next_item(), r.next_item(), r.next_item(), r.next_item(), r.next_item()) else { return (u64::MAX, out) };
            *o = (num, lock, l.len() == 16 && l[..8] == *b"hp-schd2");
        }
        (n, out)
    };
    const DAY_MS: u64 = 86_400_000;
    let hour = |vol: &mut RamVol| {
        // an hour with no datagram: the service is called on its own deadline
        clock.set(clock.get() + 3_601_000);
        const US: ([u8; 4], [u8; 6]) = ([10, 99, 0, 1], [0x02, 0, 0, 0, 0, 0x01]);
        let ident = |iface: u8| (iface == 0).then_some(US);
        let mut n = 0;
        while n < 400 && poll(clock.get(), Some(&mut *vol), &ident, &mut |_, _: &[u8]| true) {
            n += 1;
        }
    };
    let mut list = |vol: &mut RamVol| snaps(&call(vol, 0x52, NS, 0, &mut |w| w.map(0)));
    // not synced (the board clock only): an hour passes, nothing is taken
    set_wall(EPOCH, clock.get(), false);
    hour(&mut vol);
    let s0 = list(&mut vol);
    // synced: the next hourly call takes the day's snapshot
    set_wall(EPOCH, clock.get(), true);
    hour(&mut vol);
    let s1 = list(&mut vol);
    let period = (EPOCH + 3_601_000) / DAY_MS;
    let slot = 32 + period % 32;
    // the same day again: nothing new
    hour(&mut vol);
    let s2 = list(&mut vol);
    // the next day
    clock.set(clock.get() + DAY_MS);
    hour(&mut vol);
    let s3 = list(&mut vol);
    // a device cannot remove a scheduled snapshot (this test identity has no right over the volume at all)
    let del = call(&mut vol, 0x53, NS, 0, &mut |w| {
        w.map(1);
        w.uint(0);
        w.uint(slot);
    });
    host().wall = None;
    let lock_ok = |l: u64| l >= EPOCH / 1000 + 30 * 86_400 && l <= EPOCH / 1000 + 32 * 86_400 + 7_300;
    let sched = s0.0 == 0
        && s1.0 == 1 && s1.1[0].0 == slot && s1.1[0].2 && lock_ok(s1.1[0].1)
        && s2.0 == 1
        && s3.0 == 2 && s3.1[0].0 == slot && s3.1[1].0 == 32 + (period + 1) % 32 && s3.1[1].2 && s3.1[1].1 > s3.1[0].1
        && uint(&(del.2, del.3), 7, 0) == Some(5);
    // ---- no seed, no command core: started without one the service refuses control messages; seeded and reopened it serves ----
    host().seed_fail_next = true;
    let _ = engine_ask(&mut vol, b"P", clock.get());
    let _ = engine_ask(&mut vol, b"a", clock.get());
    let mut a = [0u8; PKT_MAX];
    let got = raw_ask(&mut vol, b"H\0\0\0\0\xa0", clock.get(), &mut a);
    let closed = got >= 5 && a[0] == b'H' && a[1..5] == 21u32.to_le_bytes();
    let _ = engine_ask(&mut vol, b"z", clock.get());
    let _ = engine_ask(&mut vol, b"a", clock.get());
    let seeded = call(&mut vol, 0x30, NS, 0, &mut |w| {
        w.map(1);
        w.uint(0);
        w.uint(OBJECT);
    });
    let no_seed = closed && seeded.0 == 0 && uint(&(seeded.2, seeded.3), 5, 0) == Some(generation);
    // a delete at the right generation; then the object is gone
    let del = call(&mut vol, 0x31, NS, 0, &mut |w| {
        w.map(2);
        w.uint(0);
        w.uint(OBJECT);
        w.uint(1);
        w.uint(generation);
    });
    let gone = call(&mut vol, 0x30, NS, 0, &mut |w| {
        w.map(1);
        w.uint(0);
        w.uint(OBJECT);
    });
    let deleted = del.0 == 0 && uint(&(del.2, del.3), 7, 0).is_none() && uint(&(gone.2, gone.3), 7, 0) == Some(6);
    // ---- operator 2026-12-15: a mass change reaches the kernel as ONE event (rule 149, observe only) ----
    // It counts DIFFERENT objects (`Activity::objects`, Conductor #2486). A new hour, so the core's count starts at
    // nothing. The bound is the kernel's (`H_MASS_LEAST`), 10 here so the gate stays short (the default, 100, is
    // the core's; its estimate is tested there). One object saved 16 times (a notes app, a sync client): no event.
    // Then 16 different objects made and each deleted (what ransomware does to a share): one event once the estimate
    // reaches 10, and no second one in the window.
    const MASS_OBJ: u64 = 9;
    const LEAST: u32 = 10;
    clock.set((clock.get() / 3_600_000 + 1) * 3_600_000 + 1_000);
    let notes0 = stats().mass_notes;
    host().mass_least = LEAST;
    // the object may already stand from an earlier part of this gate: its generation is the first base
    let cur = call(&mut vol, 0x30, NS, 0, &mut |w| {
        w.map(1);
        w.uint(0);
        w.uint(MASS_OBJ);
    });
    let base0 = if cur.0 == 0 { uint(&(cur.2, cur.3), 5, 0).unwrap_or(0) } else { 0 };
    let mut put = |vol: &mut RamVol, obj: u64, base: u64| -> Result<u64, (u8, u32)> {
        let b = call(vol, 0x20, NS, 0, &mut |w| {
            w.map(3);
            for (k, v) in [(0, obj), (1, 1), (2, base)] {
                w.uint(k);
                w.uint(v);
            }
        });
        let br = (b.2, b.3);
        let t = uint(&br, 5, 0).ok_or((1, uint(&br, 7, 0).map_or(0xffff, |c| c as u32) << 16 | uint(&br, 7, 1).map_or(0xffff, |g| g as u32 & 0xffff)))?;
        let mut tok = [0u8; 64];
        let tl = match field(&br.0[..br.1], 5, 1) {
            Some(Item::Bytes(x)) if x.len() <= 64 => {
                tok[..x.len()].copy_from_slice(x);
                x.len()
            }
            _ => return Err((2, b.0)),
        };
        if b.0 != 0 {
            return Err((3, b.0));
        }
        if !upload(vol, (base & 0x7f) as u8, BLOCK) {
            return Err((4, 0));
        }
        let p = call(vol, 0x21, NS, BLOCK as u32, &mut |w| {
            w.map(3);
            w.uint(0);
            w.uint(t);
            w.uint(1);
            w.bytes(&tok[..tl]);
            w.uint(2);
            w.uint(0);
        });
        let h = bytes32(&(p.2, p.3), 1);
        if p.0 != 0 || h == [0; 32] {
            return Err((5, p.0));
        }
        let c = call(vol, 0x22, NS, 0, &mut |w| {
            w.map(6);
            w.uint(0);
            w.uint(t);
            w.uint(1);
            w.bytes(&tok[..tl]);
            w.uint(2);
            w.array(1);
            w.bytes(&h);
            w.uint(3);
            w.bytes(b"mass");
            w.uint(4);
            w.uint(obj);
            w.uint(5);
            w.uint(base);
        });
        match (c.0, uint(&(c.2, c.3), 5, 1), uint(&(c.2, c.3), 7, 0)) {
            (0, Some(g), _) => Ok(g),
            (st, _, e) => Err((6, if st != 0 { st } else { e.unwrap_or(0xffff) as u32 })),
        }
    };
    let first = put(&mut vol, MASS_OBJ, base0);
    let mut why = first.err().unwrap_or((0, 0));
    let mut gen = first.unwrap_or(0);
    let (mut mass_ok, mut puts) = (gen != 0, u32::from(gen != 0));
    for _ in 1..=15u32 {
        match put(&mut vol, MASS_OBJ, gen) {
            Ok(g) => {
                gen = g;
                puts += 1;
            }
            Err(e) => {
                why = e;
                mass_ok = false;
                break;
            }
        }
    }
    // one object, saved all hour: no event
    let quiet = mass_ok && stats().mass_notes == notes0;
    const MANY: usize = 16;
    const FIRST_ID: u64 = 1000;
    let mut gens = [0u64; MANY];
    for (i, g) in gens.iter_mut().enumerate() {
        if !mass_ok {
            break;
        }
        match put(&mut vol, FIRST_ID + i as u64, 0) {
            Ok(n) => {
                *g = n;
                puts += 1;
            }
            Err(e) => {
                why = e;
                mass_ok = false;
            }
        }
    }
    let mut at = 0u32;
    for (i, g) in gens.iter().enumerate() {
        if !mass_ok {
            break;
        }
        let d = call(&mut vol, 0x31, NS, 0, &mut |w| {
            w.map(2);
            w.uint(0);
            w.uint(FIRST_ID + i as u64);
            w.uint(1);
            w.uint(*g);
        });
        if d.0 != 0 || uint(&(d.2, d.3), 7, 0).is_some() {
            why = (7, uint(&(d.2, d.3), 7, 0).map_or(d.0, |c| c as u32));
            mass_ok = false;
        }
        if at == 0 && stats().mass_notes != notes0 {
            at = i as u32 + 1;
        }
    }
    host().mass_least = 0;
    let told = stats().mass_notes.wrapping_sub(notes0);
    let last = stats().mass_last;
    let ev = crate::events::peek_last();
    // the one object saved all hour is one of the different objects, so the bound is met at the 9th delete when the
    // estimate is exact
    // (device, different objects, replaced, deleted) when it was told: the deletes so far, every save of the one object
    let mass = mass_ok && quiet && (LEAST - 1..=MANY as u32).contains(&at) && told == 1
        && last.0 == 1 && last.1 >= LEAST && last.2 >= 15 && last.3 == at
        && ev.is_some_and(|e| e.rule_id == crate::rules::RULE_STOR_MASS && e.src == 1);
    // the stack: measured, and held to three quarters of what the service has (64 KiB overflowed once, #2369)
    let stack = stack_high_water();
    let stack_ok = stack > 0 && stack <= STACK_SIZE * 3 / 4;
    let pass = stack_ok && parts_up && out_of_order && parts_down && began && staged && committed && duplicate && read_back && unanswered && idle && conflict && denied && bad && refused && hourly && wall && sched && no_seed && deleted && mass;
    arch_aarch64::_print(format_args!(
        " [P-stor-hsp] {} — the HSP command core (hsp-core) behind the service's datagrams, TEST identity (no session, no authentication), token secret from the kernel seed: BEGIN_PUT answers a transfer={} | two chunks (16 blocks, 1 block) sent in parts and staged, their hashes answered, one unfinished upload of 17 blocks shown until the commit={} | COMMIT_OBJECT answered after the device confirmed it (generation {})={} | the same commit again: the same generation={} | after a service restart the object, its manifest and both chunks read back byte for byte={} (the 16-block chunk read took {} service calls, at most {} block reads in one) | one read of a batch of {} is not answered: the command says unavailable and sends no data, asked again the chunk is served={} | the list names the object, a new transfer answers what is missing, and left idle for 62 s it is gone (bad transfer)={} | a put on a stale generation is a conflict={} | another namespace is denied={} | not a message is refused={} | the device takes no writes during a delete: it is not answered as done, the store closes, reopened the object stands={} | with no datagram for an hour the service is called on its own deadline and ticks the core={} | wall time reaches the service as unknown, then known, then synced and running={} | the node's own snapshots: none while the clock is not synced, one for the day once it is (locked 30 days), none twice, the next day's on the next day, a device's delete is denied={} ({} {} {} {}) | a 40-block chunk goes up in parts of 16, 16 and 8 blocks and is committed={} | a part out of order is refused (code 20)={} | it comes down in the same parts, every byte equal={} | the service's stack, deepest since load: {} of {} bytes, at most three quarters={} | started without a seed the service has no token secret and refuses control messages, seeded and reopened it serves={} | deleted, then not found={} | a mass change is DIFFERENT objects (Conductor #2486): the kernel's bound 10 (default 100, the core's): one object saved 16 times in a new hour tells nothing ({}), then 16 different objects made and deleted are told once ({}) at the {}th delete (9 to 16: the saved object is one of the 10), as rule 149 for (device, objects, replaced, deleted) {:?} ({} puts committed of 32, first refusal step/status {:?})={}\n",
        if pass { "PASS" } else { "FAIL" }, began, staged, generation, committed, duplicate, read_back, chunk_calls, read_max1, batch_reads, unanswered, idle, conflict, denied, bad, refused, hourly, wall, sched, s0.0, s1.0, s2.0, s3.0, parts_up, out_of_order, parts_down, stack, STACK_SIZE, stack_ok, no_seed, deleted, quiet, told, at, last, puts, why, mass
    ));
    pass
}

/// The CM5's storage volume (operator 2026-12-16): the eMMC partition of MBR type 0xDD and its HQSTORV1 label, both
/// read and admitted by the eMMC driver itself (`Emmc::admit_store`); this service's own eMMC handle. A block is 8
/// single-sector writes; reads use the driver's verified multi-block path.
#[cfg(feature = "cm5")]
struct EmmcVol {
    dev: arch_aarch64::emmc::Emmc,
    first: u64,
    blocks: u64,
    id: u64,
    flushes: u32,
    writes: u32,
    reads: u32,
}
#[cfg(feature = "cm5")]
impl EmmcVol {
    /// None when the medium has no storage volume (no 0xDD entry); an error when it has one this kernel may not use.
    fn open() -> Result<Option<EmmcVol>, &'static str> {
        let mut dev = arch_aarch64::emmc::Emmc::probe().map_err(|_| "the eMMC cannot be probed")?;
        let mut mbr = [0u8; 512];
        hal::BlockDev::read_block(&dev, 0, &mut mbr).map_err(|_| "the MBR cannot be read")?;
        if hal::storabi::find_store(&mbr, dev.sec_count()) == Err(boot_abi::modelvol::Refusal::NoVolume) {
            return Ok(None);
        }
        let (id, first, blocks) = dev.admit_store()?;
        Ok(Some(EmmcVol { dev, first, blocks, id, flushes: 0, writes: 0, reads: 0 }))
    }
    fn err(e: hal::BlockErr) -> VolErr {
        match e {
            hal::BlockErr::Io => VolErr::Transient,
            hal::BlockErr::NotReady => VolErr::Removed,
            hal::BlockErr::OutOfRange | hal::BlockErr::WriteRefused => VolErr::Refused,
        }
    }
}
#[cfg(feature = "cm5")]
impl Volume for EmmcVol {
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn id(&self) -> u64 {
        self.id
    }
    fn read(&mut self, n: u64, out: &mut [u8; BLOCK]) -> Result<(), VolErr> {
        if n >= self.blocks {
            return Err(VolErr::Refused);
        }
        hal::BlockDev::read_blocks(&self.dev, self.first + n * 8, &mut out[..]).map_err(Self::err)?;
        self.reads += 1;
        Ok(())
    }
    fn write(&mut self, n: u64, data: &[u8; BLOCK]) -> Result<(), VolErr> {
        if n >= self.blocks {
            return Err(VolErr::Refused);
        }
        #[cfg(feature = "stormulti")]
        self.dev.write_store_run(self.first + n * 8, &data[..]).map_err(Self::err)?;
        #[cfg(not(feature = "stormulti"))]
        {
            let mut sec = [0u8; 512];
            for (i, c) in data.chunks_exact(512).enumerate() {
                sec.copy_from_slice(c);
                hal::BlockDev::write_block(&mut self.dev, self.first + n * 8 + i as u64, &sec).map_err(Self::err)?;
            }
        }
        self.writes += 1;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), VolErr> {
        if !self.dev.store_settled() {
            return Err(VolErr::Transient);
        }
        self.flushes += 1;
        Ok(())
    }
}
#[cfg(feature = "cm5")]
impl Counted for EmmcVol {
    fn counts(&self) -> (u32, u32, u32) {
        (self.writes, self.flushes, 0)
    }
}

/// The device's and the answer's buffers of `session_selftest` (a request or answer is up to `STREAM_MAX`).
static mut SESSION_BUFS: ([u8; hsp_link::STREAM_MAX], [u8; hsp_link::STREAM_MAX]) = ([0; hsp_link::STREAM_MAX], [0; hsp_link::STREAM_MAX]);

/// `[P-stor-session]` — HSP inside HTP v2 sessions (spec section 11; K7 after ADR 0078 amendment 1). The kernel
/// hands the service each storage frame with its session and the device the session's handshake proved
/// (`on_session`); the service runs HSP's link layer, one `hsp_link::Server` for each session, and runs a whole
/// request as that device; its frames come back for the same session only (`take_session_frames`). Here a
/// device's own end of the link (`hsp_link::Call`) drives the real service: a put begun, two chunks sent in parts
/// (one with every fifth frame lost on the way), the commit, both chunks read back in parts byte for byte, from
/// a second session of another device and from a new session in the first one's slot.
pub fn session_selftest() -> bool {
    use hsp_link::{Call, Path, ACK, FRAME_MAX};
    use hsp_wire::{Item, Writer};
    const NS: u64 = 1;
    const OBJECT: u64 = 9;
    const DEV: u64 = 0xD1CE_0001;
    const DEV2: u64 = 0xD1CE_0002;
    RamVol::mem().fill(GUARD);
    RamVol::mem()[VOL_BASE * BLOCK..(VOL_BASE + VOL_BLOCKS) * BLOCK].fill(0);
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    let clock = core::cell::Cell::new(9_000_000u64);
    host().budget_us = BUDGET_US;
    let _ = engine_ask(&mut vol, b"P", clock.get());
    let fmt = engine_ask(&mut vol, b"f", clock.get());
    let none = |_: u8| None;
    let rx0 = stats().rx_dropped;
    // One command from `dev` in session `slot`/`gen` as exchange `exchange`: the message `{0: 1, 1: kind,
    // 2: request, 3: ns, 5: fields}` then `bulk` bytes of `bulk_byte(i)`, every `lose`th frame from the device
    // lost (0: none). The answer's (message length, total) in `ans`.
    let mut request = 0u64;
    let (sent_frames, lost) = (core::cell::Cell::new(0u32), core::cell::Cell::new(0u32));
    let mut run = |vol: &mut RamVol, dev: u64, slot: u8, gen: u32, exchange: u32, kind: u64, bulk: usize, bulk_byte: &dyn Fn(usize) -> u8, lose: u32, fields: &mut dyn FnMut(&mut Writer<'_>)| -> Option<(usize, usize)> {
        request += 1;
        // SAFETY: core 0, the boot self-tests; nothing else uses these buffers, and no reference outlives this call.
        let (req, ans) = unsafe { &mut *core::ptr::addr_of_mut!(SESSION_BUFS) };
        let m = {
            let mut w = Writer::new(&mut req[..]);
            w.map(5);
            for (k, v) in [(0, 1), (1, kind), (2, request), (3, NS)] {
                w.uint(k);
                w.uint(v);
            }
            w.uint(5);
            fields(&mut w);
            w.finish().map_or(0, |b| b.len())
        };
        for (i, b) in req[m..m + bulk].iter_mut().enumerate() {
            *b = bulk_byte(i);
        }
        let mut call = Call::new(exchange, m, m + bulk, Path::default()).ok()?;
        let mut f = [0u8; FRAME_MAX];
        let mut back = [[0u8; FRAME_MAX]; TX_SLOTS];
        let mut back_len = [0usize; TX_SLOTS];
        let mut reply = [0u8; ACK];
        let give = |vol: &mut RamVol, frame: &[u8]| {
            if !on_session(dev, slot, gen, frame) {
                let _ = poll(clock.get(), Some(&mut *vol), &none, &mut |_, _| true);
                let _ = on_session(dev, slot, gen, frame);
            }
        };
        for _ in 0..6000 {
            let now = clock.get() as i64;
            while let Ok(Some(n)) = call.poll(now, &req[..m + bulk], &mut f) {
                sent_frames.set(sent_frames.get() + 1);
                if lose != 0 && sent_frames.get() % lose == 0 {
                    lost.set(lost.get() + 1);
                    continue;
                }
                give(vol, &f[..n]);
            }
            let _ = poll(clock.get(), Some(&mut *vol), &none, &mut |_, _| true);
            let mut nb = 0usize;
            take_session_frames(&mut |s, g, fr| {
                if s == slot && g == gen && nb < TX_SLOTS {
                    back[nb][..fr.len()].copy_from_slice(fr);
                    back_len[nb] = fr.len();
                    nb += 1;
                }
            });
            let mut whole = None;
            for k in 0..nb {
                if let Ok(t) = call.receive(now, &back[k][..back_len[k]], &mut ans[..], &mut reply) {
                    if t.reply_len > 0 {
                        give(vol, &reply[..t.reply_len]);
                    }
                    whole = whole.or(t.whole);
                }
            }
            if let Some(w) = whole {
                // the last acknowledgement reaches the node, which frees its buffer
                let _ = poll(clock.get(), Some(&mut *vol), &none, &mut |_, _| true);
                take_session_frames(&mut |_, _, _| {});
                return Some(w);
            }
            clock.set(clock.get() + 10);
        }
        None
    };
    let uint = |w: Option<(usize, usize)>, top: u64, key: u64| match w.and_then(|(m, _)| field(&ans_view()[..m], top, key)) {
        Some(Item::Uint(v)) => Some(v),
        _ => None,
    };
    fn ans_view() -> &'static [u8] {
        // SAFETY: as above; read between commands only.
        unsafe { &(*core::ptr::addr_of!(SESSION_BUFS)).1 }
    }
    let byte = |chunk: u8, i: usize| (i as u8).wrapping_mul(37) ^ (i >> 8) as u8 ^ chunk.wrapping_mul(0x6d);
    // ---- a put begun in session (slot 2, gen 7) of DEV ----
    let b = run(&mut vol, DEV, 2, 7, 1, 0x20, 0, &|_| 0, 0, &mut |w| {
        w.map(3);
        for (k, v) in [(0, OBJECT), (1, 2), (2, 0)] {
            w.uint(k);
            w.uint(v);
        }
    });
    let transfer = uint(b, 5, 0).unwrap_or(u64::MAX);
    let mut token = [0u8; 64];
    let tlen = match b.and_then(|(m, _)| field(&ans_view()[..m], 5, 1)) {
        Some(Item::Bytes(t)) if t.len() <= 64 => {
            token[..t.len()].copy_from_slice(t);
            t.len()
        }
        _ => 0,
    };
    let began = fmt.1 == 0 && transfer != u64::MAX && tlen > 0;
    // ---- two chunks in parts (16 blocks: 49 parts, every fifth frame lost; 1 block) ----
    let mut hashes = [[0u8; 32]; 2];
    let mut staged = began;
    for (i, len, lose) in [(0u8, 16 * BLOCK, 5u32), (1u8, BLOCK, 0)] {
        let p = run(&mut vol, DEV, 2, 7, 2 + i as u32, 0x21, len, &|k| byte(i, k), lose, &mut |w| {
            w.map(3);
            w.uint(0);
            w.uint(transfer);
            w.uint(1);
            w.bytes(&token[..tlen]);
            w.uint(2);
            w.uint(i as u64);
        });
        if let Some(Item::Bytes(h)) = p.and_then(|(m, _)| field(&ans_view()[..m], 5, 1)) {
            if h.len() == 32 {
                hashes[i as usize].copy_from_slice(h);
            }
        }
        staged &= uint(p, 5, 0) == Some(i as u64) && uint(p, 7, 0).is_none() && hashes[i as usize] != [0; 32];
    }
    let lossy = lost.get() > 0;
    let c = run(&mut vol, DEV, 2, 7, 4, 0x22, 0, &|_| 0, 0, &mut |w| {
        w.map(6);
        w.uint(0);
        w.uint(transfer);
        w.uint(1);
        w.bytes(&token[..tlen]);
        w.uint(2);
        w.array(2);
        w.bytes(&hashes[0]);
        w.bytes(&hashes[1]);
        w.uint(3);
        w.bytes(b"session manifest");
        w.uint(4);
        w.uint(OBJECT);
        w.uint(5);
        w.uint(0);
    });
    let generation = uint(c, 5, 1).unwrap_or(0);
    let committed = staged && uint(c, 7, 0).is_none() && uint(c, 5, 0) == Some(OBJECT) && generation != 0;
    // ---- read back in parts: chunk 0 by DEV2 in session (slot 5, gen 1), chunk 1 by a new session in slot 2 ----
    let mut read_back = committed;
    for (dev, slot, gen, i, len) in [(DEV2, 5u8, 1u32, 0u8, 16 * BLOCK), (DEV, 2, 8, 1, BLOCK)] {
        let g = run(&mut vol, dev, slot, gen, 1, 0x30, 0, &|_| 0, 0, &mut |w| {
            w.map(2);
            w.uint(0);
            w.uint(OBJECT);
            w.uint(1);
            w.uint(i as u64);
        });
        let hash_ok = matches!(g.and_then(|(m, _)| field(&ans_view()[..m], 5, 2)), Some(Item::Bytes(h)) if h == hashes[i as usize]);
        read_back &= hash_ok && g.is_some_and(|(m, t)| t - m == len && ans_view()[m..t].iter().enumerate().all(|(k, x)| *x == byte(i, k)));
    }
    // ---- a device gone once its command is sent (DEV2, new session slot 5 gen 2: its read of chunk 0 goes out once,
    // then nothing, not even acknowledgements): its unacknowledged answer frees the buffer `desk::STALL_MS` after it was ready,
    // so DEV's next command waits, but well inside its `Call`'s ~20 s of resends (Conductor, #1815 2026-12-20) ----
    let gone_sent = {
        // SAFETY: as in `run`; no reference outlives this block.
        let (req, _) = unsafe { &mut *core::ptr::addr_of_mut!(SESSION_BUFS) };
        let m = {
            let mut w = Writer::new(&mut req[..]);
            w.map(5);
            for (k, v) in [(0, 1), (1, 0x30), (2, 900), (3, NS)] {
                w.uint(k);
                w.uint(v);
            }
            w.uint(5);
            w.map(2);
            w.uint(0);
            w.uint(OBJECT);
            w.uint(1);
            w.uint(0);
            w.finish().map_or(0, |b| b.len())
        };
        let mut f = [0u8; FRAME_MAX];
        let mut sent = 0u32;
        if let Ok(mut call) = Call::new(1, m, m, Path::default()) {
            while let Ok(Some(n)) = call.poll(clock.get() as i64, &req[..m], &mut f) {
                if !on_session(DEV2, 5, 2, &f[..n]) {
                    let _ = poll(clock.get(), Some(&mut vol), &none, &mut |_, _| true);
                    let _ = on_session(DEV2, 5, 2, &f[..n]);
                }
                sent += 1;
            }
        }
        // the node answers into the silence for a second
        for _ in 0..100 {
            let _ = poll(clock.get(), Some(&mut vol), &none, &mut |_, _| true);
            take_session_frames(&mut |_, _, _| {});
            clock.set(clock.get() + 10);
        }
        sent
    };
    let t0 = clock.get();
    let after = run(&mut vol, DEV, 2, 8, 2, 0x30, 0, &|_| 0, 0, &mut |w| {
        w.map(2);
        w.uint(0);
        w.uint(OBJECT);
        w.uint(1);
        w.uint(1);
    });
    let waited_ms = clock.get() - t0;
    let after_ok = after.is_some_and(|(m, t)| t - m == BLOCK && ans_view()[m..t].iter().enumerate().all(|(k, x)| *x == byte(1, k)));
    let gone_freed = gone_sent > 0 && after_ok && (500..10_000).contains(&waited_ms);
    // ---- a bench command in a session is not one: no answer, nothing sent back ----
    let _ = on_session(DEV, 2, 8, b"P");
    let _ = poll(clock.get(), Some(&mut vol), &none, &mut |_, _| true);
    let mut stray = 0;
    take_session_frames(&mut |_, _, _| stray += 1);
    let not_bench = stray == 0;
    let pass = began && staged && lossy && committed && read_back && not_bench && gone_freed;
    arch_aarch64::_print(format_args!(
        " [P-stor-session] {} — HSP inside HTP v2 sessions (K7): frames handed to the service with the session and the device the handshake proved, one hsp_link::Server per session, a whole request run as that device, frames back into the same session only; a device's hsp_link::Call against the service: BEGIN_PUT answers a transfer={} | two chunks (16 blocks, 1 block) sent in parts, {} of {} device frames lost on the way, staged with their hashes={} ({}) | COMMIT_OBJECT (generation {})={} | chunk 0 read back by another device's session, chunk 1 by a new session in the first one's slot, in parts, byte for byte={} | a bench command inside a session is no command (nothing sent back)={} | a device gone with its answer unacknowledged: the next device served after {} ms (under 10 s)={} | frames dropped at a full queue {}\n",
        if pass { "PASS" } else { "FAIL" },
        began, lost.get(), sent_frames.get(), staged, lossy, generation, committed, read_back, not_bench, waited_ms, gone_freed, stats().rx_dropped - rx0
    ));
    pass
}

/// One device of `turns_selftest`: its session, its end of the link and its buffers.
struct Phone {
    dev: u64,
    slot: u8,
    gen: u32,
    exchange: u32,
    /// The request id of the last request it made.
    request: u64,
    call: Option<hsp_link::Call>,
    message: usize,
    total: usize,
    req: &'static mut [u8; hsp_link::STREAM_MAX],
    ans: &'static mut [u8; hsp_link::STREAM_MAX],
    /// The answer to the last request: `(message, total)`.
    whole: Option<(usize, usize)>,
}

impl Phone {
    /// Begin a new request `{0: 1, 1: kind, 2: request, 3: 1, 5: fields}` with `bulk` bytes; an older one is given up.
    fn ask(&mut self, kind: u64, bulk: usize, fields: &mut dyn FnMut(&mut hsp_wire::Writer<'_>)) {
        self.exchange += 1;
        self.request += 1;
        self.message = {
            let mut w = hsp_wire::Writer::new(&mut self.req[..]);
            w.map(5);
            for (k, v) in [(0, 1), (1, kind), (2, self.request), (3, 1)] {
                w.uint(k);
                w.uint(v);
            }
            w.uint(5);
            fields(&mut w);
            w.finish().map_or(0, |b| b.len())
        };
        self.total = self.message + bulk;
        for (i, b) in self.req[self.message..self.total].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(29) ^ (i >> 8) as u8 ^ self.dev as u8;
        }
        self.whole = None;
        self.call = hsp_link::Call::new(self.exchange, self.message, self.total, hsp_link::Path::default()).ok();
    }
    /// Queue what the device's link has to send now for the service.
    fn send(&mut self, vol: &mut RamVol, now: u64) {
        let mut f = [0u8; hsp_link::FRAME_MAX];
        while let Some(Ok(Some(n))) = self.call.as_mut().map(|c| c.poll(now as i64, &self.req[..self.total], &mut f)) {
            self.give(vol, now, &f[..n]);
        }
    }
    fn give(&self, vol: &mut RamVol, now: u64, frame: &[u8]) {
        if !on_session(self.dev, self.slot, self.gen, frame) {
            let _ = poll(now, Some(&mut *vol), &|_| None, &mut |_, _| true);
            let _ = on_session(self.dev, self.slot, self.gen, frame);
        }
    }
    /// The answer to the LAST request: its own request id, no error, and the wanted integer of its fields.
    fn answer(&self, key: u64) -> Option<u64> {
        use hsp_wire::Item;
        let (m, _) = self.whole?;
        let own = request_id(&self.ans[..m]) == Some(self.request);
        let error = field(&self.ans[..m], 7, 0).is_some();
        match field(&self.ans[..m], 5, key) {
            Some(Item::Uint(v)) if own && !error => Some(v),
            _ => None,
        }
    }
}

/// The request id of an answer (key 2 of its map).
fn request_id(ans: &[u8]) -> Option<u64> {
    let mut r = hsp_wire::Reader::new(ans, &hsp_wire::Limits::CONTROL).ok()?;
    let Some(hsp_wire::Item::Map(n)) = r.next_item() else { return None };
    for _ in 0..n {
        let Some(hsp_wire::Item::Uint(k)) = r.next_item() else { return None };
        if k == 2 {
            return match r.next_item() {
                Some(hsp_wire::Item::Uint(v)) => Some(v),
                _ => None,
            };
        }
        r.skip()?;
    }
    None
}

/// Run the service and both devices for `steps` steps of 10 ms, or until `until` holds. The time it took.
fn turns(vol: &mut RamVol, clock: &mut u64, p: &mut [Phone; 2], steps: u32, until: &mut dyn FnMut(&mut [Phone; 2]) -> bool) -> Option<u64> {
    let t0 = *clock;
    let mut back = [[0u8; hsp_link::FRAME_MAX]; TX_SLOTS];
    for _ in 0..steps {
        for ph in p.iter_mut() {
            ph.send(vol, *clock);
        }
        let _ = poll(*clock, Some(&mut *vol), &|_| None, &mut |_, _| true);
        let (mut n, mut of) = (0usize, [(0u8, 0u32, 0usize); TX_SLOTS]);
        take_session_frames(&mut |s, g, fr| {
            if n < TX_SLOTS && fr.len() <= hsp_link::FRAME_MAX {
                back[n][..fr.len()].copy_from_slice(fr);
                of[n] = (s, g, fr.len());
                n += 1;
            }
        });
        for (f, &(s, g, len)) in back[..n].iter().zip(&of) {
            for ph in p.iter_mut().filter(|ph| ph.slot == s && ph.gen == g) {
                let mut reply = [0u8; hsp_link::ACK];
                let Some(Ok(t)) = ph.call.as_mut().map(|c| c.receive(*clock as i64, &f[..len], &mut ph.ans[..], &mut reply)) else { continue };
                ph.whole = ph.whole.or(t.whole);
                if t.reply_len > 0 {
                    ph.give(vol, *clock, &reply[..t.reply_len]);
                }
            }
        }
        if until(p) {
            // the last acknowledgements reach the service
            let _ = poll(*clock, Some(&mut *vol), &|_| None, &mut |_, _| true);
            return Some(*clock - t0);
        }
        *clock += 10;
    }
    None
}

/// `[P-stor-turns]` — two devices at the service's one request buffer (`hsp_link::desk::Desk`; Conductor, #1815
/// 2026-12-28 17:01Z). Both upload without a pause and both finish, taking turns. And a request that ends without
/// an answer never keeps the buffer: one larger than the command core takes, one its device gave up for a newer one
/// while it was at the engine (the newer one gets its OWN answer), one whose session ended, and one whose store
/// closed under it.
pub fn turns_selftest() -> bool {
    static mut MORE: ([u8; hsp_link::STREAM_MAX], [u8; hsp_link::STREAM_MAX]) = ([0; hsp_link::STREAM_MAX], [0; hsp_link::STREAM_MAX]);
    /// Chunks each device uploads, one after the other.
    const UPLOADS: u32 = 6;
    RamVol::mem().fill(GUARD);
    RamVol::mem()[VOL_BASE * BLOCK..(VOL_BASE + VOL_BLOCKS) * BLOCK].fill(0);
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    let mut clock = 12_000_000u64;
    host().budget_us = BUDGET_US;
    let _ = engine_ask(&mut vol, b"P", clock);
    let fmt = engine_ask(&mut vol, b"f", clock);
    // SAFETY: core 0, the boot self-tests, one after the other; nothing else uses these buffers.
    let ((q0, a0), (q1, a1)) = unsafe { (&mut *core::ptr::addr_of_mut!(SESSION_BUFS), &mut *core::ptr::addr_of_mut!(MORE)) };
    let phone = |dev, slot, req, ans| Phone { dev, slot, gen: 1, exchange: 0, request: 0, call: None, message: 0, total: 0, req, ans, whole: None };
    let mut p = [phone(0xD1CE_0011, 1, q0, a0), phone(0xD1CE_0012, 6, q1, a1)];
    // ---- both begin a put ----
    let begin_of = |ph: &mut Phone, object: u64, chunks: u64| {
        ph.ask(0x20, 0, &mut |w| {
            w.map(3);
            for (k, v) in [(0, object), (1, chunks), (2, 0)] {
                w.uint(k);
                w.uint(v);
            }
        })
    };
    let begin = |ph: &mut Phone, object: u64| begin_of(ph, object, 2);
    let both = &mut |p: &mut [Phone; 2]| p.iter().all(|ph| ph.whole.is_some());
    begin(&mut p[0], 21);
    begin(&mut p[1], 22);
    let _ = turns(&mut vol, &mut clock, &mut p, 1000, both);
    let mut put = [(0u64, [0u8; 64], 0usize); 2];
    for (ph, put) in p.iter().zip(put.iter_mut()) {
        put.0 = ph.answer(0).unwrap_or(u64::MAX);
        if let Some(hsp_wire::Item::Bytes(t)) = ph.whole.and_then(|(m, _)| field(&ph.ans[..m], 5, 1)) {
            if t.len() <= 64 {
                put.1[..t.len()].copy_from_slice(t);
                put.2 = t.len();
            }
        }
    }
    let began = fmt.1 == 0 && put.iter().all(|t| t.0 != u64::MAX && t.2 > 0);
    let chunk = |ph: &mut Phone, put: &(u64, [u8; 64], usize), bulk: usize, i: u64| {
        ph.ask(0x21, bulk, &mut |w| {
            w.map(3);
            w.uint(0);
            w.uint(put.0);
            w.uint(1);
            w.bytes(&put.1[..put.2]);
            w.uint(2);
            w.uint(i);
        })
    };
    // ---- both upload without a pause: the next chunk is on its way as soon as the last one is answered ----
    let (mut done, mut bad, mut ahead) = ([0u32; 2], 0u32, 0u32);
    for (ph, put) in p.iter_mut().zip(&put) {
        chunk(ph, put, 16 * BLOCK, 0);
    }
    let shared = turns(&mut vol, &mut clock, &mut p, 6000, &mut |p| {
        for k in 0..2 {
            if done[k] < UPLOADS && p[k].whole.is_some() {
                bad += (p[k].answer(0) != Some(done[k] as u64 % 2)) as u32;
                done[k] += 1;
                if done[k] < UPLOADS {
                    chunk(&mut p[k], &put[k], 16 * BLOCK, done[k] as u64 % 2);
                }
            }
        }
        if done.iter().all(|d| *d < UPLOADS) {
            ahead = ahead.max(done[0].abs_diff(done[1]));
        }
        done == [UPLOADS; 2]
    });
    let fair = began && shared.is_some() && bad == 0 && ahead <= 2;
    // ---- a request larger than the command core takes (17 blocks), then the other device ----
    chunk(&mut p[0], &put[0], 17 * BLOCK, 0);
    let _ = turns(&mut vol, &mut clock, &mut p, 100, &mut |_| false);
    begin(&mut p[1], 23);
    let large_ms = turns(&mut vol, &mut clock, &mut p, 1000, &mut |p| p[1].whole.is_some());
    let large = p[0].whole.is_none() && large_ms.is_some() && p[1].answer(0).is_some();
    // ---- a newer request while the last one is at the engine: it gets its own answer, not the older one's ----
    begin(&mut p[0], 24);
    p[0].send(&mut vol, clock);
    begin(&mut p[0], 25); // no poll between: both are in the service's queue for one call
    let _ = turns(&mut vol, &mut clock, &mut p, 1000, &mut |p| p[0].whole.is_some());
    let own = p[0].answer(0).is_some();
    // ---- a session that ends with its request at the engine: a new one in its slot, and the other device ----
    begin(&mut p[0], 26);
    p[0].send(&mut vol, clock);
    (p[0].gen, p[0].exchange) = (2, 0);
    begin(&mut p[0], 27);
    begin(&mut p[1], 28);
    let _ = turns(&mut vol, &mut clock, &mut p, 1000, both);
    let ended = p.iter().all(|ph| ph.answer(0).is_some());
    // ---- the store closes under a commit (the volume takes no writes); opened again, the other device is served ----
    // (a chunk is answered once it is queued; a commit only when it is on the volume, and it names every chunk begun)
    begin_of(&mut p[0], 30, 1);
    let _ = turns(&mut vol, &mut clock, &mut p, 1000, &mut |p| p[0].whole.is_some());
    let mut fresh = (p[0].answer(0).unwrap_or(u64::MAX), [0u8; 64], 0usize);
    if let Some(hsp_wire::Item::Bytes(t)) = p[0].whole.and_then(|(m, _)| field(&p[0].ans[..m], 5, 1)) {
        if t.len() <= 64 {
            fresh.1[..t.len()].copy_from_slice(t);
            fresh.2 = t.len();
        }
    }
    chunk(&mut p[0], &fresh, BLOCK, 0);
    let _ = turns(&mut vol, &mut clock, &mut p, 1000, &mut |p| p[0].whole.is_some());
    let mut hash = [0u8; 32];
    if let Some(hsp_wire::Item::Bytes(h)) = p[0].whole.and_then(|(m, _)| field(&p[0].ans[..m], 5, 1)) {
        if h.len() == 32 {
            hash.copy_from_slice(h);
        }
    }
    vol.stuck = true;
    p[0].ask(0x22, 0, &mut |w| {
        w.map(6);
        w.uint(0);
        w.uint(fresh.0);
        w.uint(1);
        w.bytes(&fresh.1[..fresh.2]);
        w.uint(2);
        w.array(1);
        w.bytes(&hash);
        w.uint(3);
        w.bytes(b"turns");
        w.uint(4);
        w.uint(30);
        w.uint(5);
        w.uint(0);
    });
    let _ = turns(&mut vol, &mut clock, &mut p, 300, &mut |_| false);
    let unanswered = fresh.2 > 0 && hash != [0; 32] && p[0].whole.is_none();
    vol.stuck = false;
    p[0].call = None;
    let again = engine_ask(&mut vol, b"f", clock);
    begin(&mut p[1], 29);
    let _ = turns(&mut vol, &mut clock, &mut p, 1000, &mut |p| p[1].whole.is_some());
    let served = p[1].answer(0).is_some();
    let closed = unanswered && again.1 == 0 && served;
    let pass = fair && large && own && ended && closed;
    arch_aarch64::_print(format_args!(
        " [P-stor-turns] {} — two devices at the storage service's one request buffer (hsp_link::desk::Desk): both upload {} chunks of 16 blocks without a pause and both finish, in {} ms of the link's clock, neither more than {} chunks ahead, every answer its own={} | a request larger than the command core takes keeps nobody out (the other device served after {} ms)={} | a device that begins a newer request while its last one is at the engine gets the newer one's own answer={} | a session that ends with its request at the engine: the new session in its slot and the other device are served={} | a store that closes under a commit: no answer={} opened again with status {}, and the next request is served={}\n",
        if pass { "PASS" } else { "FAIL" },
        UPLOADS, shared.unwrap_or(0), ahead, fair, large_ms.unwrap_or(0), large, own, ended, unanswered, again.1, served
    ));
    pass
}

/// The node-to-device datagrams of `journey_selftest`, in order.
#[cfg(feature = "htpstor")]
static mut JOURNEY_Q: ([[u8; 1600]; 32], [usize; 32], usize, usize) = ([[0; 1600]; 32], [0; 32], 0, 0);

#[cfg(feature = "htpstor")]
fn journey_push(_to: &crate::htpnode::Peer, d: &[u8]) {
    // SAFETY: core 0, the boot self-tests; no reference outlives the call.
    let q = unsafe { &mut *core::ptr::addr_of_mut!(JOURNEY_Q) };
    if q.3 - q.2 < 32 && d.len() <= 1600 {
        let i = q.3 % 32;
        q.0[i][..d.len()].copy_from_slice(d);
        q.1[i] = d.len();
        q.3 += 1;
    }
}

#[cfg(feature = "htpstor")]
fn journey_pop(out: &mut [u8; 1600]) -> Option<usize> {
    // SAFETY: as for `journey_push`.
    let q = unsafe { &mut *core::ptr::addr_of_mut!(JOURNEY_Q) };
    if q.2 == q.3 {
        return None;
    }
    let i = q.2 % 32;
    let n = q.1[i];
    out[..n].copy_from_slice(&q.0[i][..n]);
    q.2 += 1;
    Some(n)
}

/// `[P-htp-stor]` — one device's way to its files inside HTP v2 (spec section 11), with the device's own library:
/// Conductor's `hsp_link::device::Device` (handshake, sends again, renewal, `CLOSE`) against the node's real
/// pieces: the session table (`htpnode`), the glue (`htpstor`) and the EL0 storage service. The device opens a
/// session, puts an object of two chunks and commits it; 23 hours later (keepalives every 20 s on the way) it
/// opens the next session, reads the object back byte for byte there, and closes the old one, which the node
/// ends at once. A device whose key is not enrolled gets no session. TEST keys (htp-noise test vectors).
#[cfg(feature = "htpstor")]
pub fn journey_selftest() -> bool {
    use crate::htpnode::{Fresh, Node, Peer};
    use crate::htpstor::Stor;
    use crate::securechannel::{test_vectors, ResponderRandomness};
    use boot_abi::sha256;
    use hsp_link::device::{Device, OUT_MAX};
    use hsp_link::remote::Event as Got;
    use hsp_wire::{Item, Writer};
    use htp_noise::entropy::{EntropyError, EntropySource};
    const NS: u64 = 1;
    const OBJECT: u64 = 11;

    struct Seeds(u32);
    impl Seeds {
        fn next(&mut self, tag: u8) -> [u8; 32] {
            self.0 += 1;
            let c = self.0.to_le_bytes();
            sha256::digest(&[tag, c[0], c[1], c[2], c[3]])
        }
    }
    impl Fresh for Seeds {
        fn responder(&mut self) -> Option<ResponderRandomness> {
            let (a, b) = (self.next(b'x'), self.next(b'm'));
            Some(ResponderRandomness::from_test_seeds(a, b))
        }
        fn index(&mut self) -> u32 {
            let h = self.next(b'i');
            u32::from_le_bytes([h[0], h[1], h[2], h[3]]) | 1
        }
        fn cookie_key(&mut self) -> [u8; 32] {
            self.next(b'c')
        }
    }
    impl EntropySource for Seeds {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
            for c in out.chunks_mut(32) {
                let h = self.next(b'e');
                c.copy_from_slice(&h[..c.len()]);
            }
            Ok(())
        }
        fn health_check(&mut self) -> Result<(), EntropyError> {
            Ok(())
        }
    }

    RamVol::mem().fill(GUARD);
    RamVol::mem()[VOL_BASE * BLOCK..(VOL_BASE + VOL_BLOCKS) * BLOCK].fill(0);
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    let clock = core::cell::Cell::new(20_000_000u64);
    host().budget_us = BUDGET_US;
    let _ = engine_ask(&mut vol, b"P", clock.get());
    let fmt = engine_ask(&mut vol, b"f", clock.get());

    let tv = test_vectors();
    let dev_pk: [u8; 32] = *tv.dev.pk;
    let keys = &tv.resp;
    let node_pub = keys.public();
    let enrolled = |k: &[u8; 32]| *k == dev_pk;
    let mut fresh = Seeds(0);
    let mut ent = Seeds(1_000_000);
    let mut stor = Stor::new(Node::new(&mut fresh, 8, 2, clock.get() as i64));
    let mut device = Device::new(&tv.dev, &node_pub);
    let none = |_: u8| None;
    let peer = Peer::v4([10, 99, 0, 0x60], 47_000);

    // One turn: the device's datagrams to the node, the service, the node's datagrams to the device (and the
    // device's replies). Some((message, total)) when a command's answer came whole.
    let turn = |vol: &mut RamVol, stor: &mut Stor, device: &mut Device, fresh: &mut Seeds, ent: &mut Seeds, rlen: usize| -> Option<(usize, usize)> {
        let now = clock.get() as i64;
        // SAFETY: core 0, the boot self-tests; no reference outlives this turn.
        let (req, ans) = unsafe { &mut *core::ptr::addr_of_mut!(SESSION_BUFS) };
        let mut out = [0u8; OUT_MAX];
        for _ in 0..64 {
            match device.send(now, ent, &req[..rlen], &mut out) {
                Ok(Some(n)) => stor.datagram(now, peer, &out[..n], keys, &enrolled, fresh, &mut journey_push),
                Ok(None) => break,
                Err(_) => {}
            }
        }
        let _ = poll(now as u64, Some(&mut *vol), &none, &mut |_, _| true);
        stor.flush(now, &mut journey_push);
        stor.tick(now, fresh, &mut journey_push);
        let mut answer = None;
        let mut d = [0u8; 1600];
        let mut budget = 256;
        while let Some(n) = journey_pop(&mut d) {
            budget -= 1;
            if budget == 0 {
                break;
            }
            if let Ok(r) = device.receive(now, &mut d[..n], &mut ans[..], &mut out) {
                if let Got::Answer { message, total } = r.event {
                    answer = Some((message, total));
                }
                if r.reply_len > 0 {
                    stor.datagram(now, peer, &out[..r.reply_len], keys, &enrolled, fresh, &mut journey_push);
                }
            }
            let _ = poll(now as u64, Some(&mut *vol), &none, &mut |_, _| true);
            stor.flush(now, &mut journey_push);
        }
        answer
    };

    // A command once the device is connected and free: the message `{0: 1, 1: kind, 2: request, 3: ns, 5:
    // fields}` and `bulk` bytes of `byte(i)`.
    let mut request = 0u64;
    let mut command = |vol: &mut RamVol, stor: &mut Stor, device: &mut Device, fresh: &mut Seeds, ent: &mut Seeds, kind: u64, bulk: usize, byte: &dyn Fn(usize) -> u8, fields: &mut dyn FnMut(&mut Writer<'_>)| -> Option<(usize, usize)> {
        for _ in 0..400 {
            if device.connected(clock.get() as i64) && !device.busy() {
                break;
            }
            let _ = turn(vol, stor, device, fresh, ent, 0);
            clock.set(clock.get() + 50);
        }
        request += 1;
        let total = {
            // SAFETY: as in `turn`.
            let req = unsafe { &mut (*core::ptr::addr_of_mut!(SESSION_BUFS)).0 };
            let m = {
                let mut w = Writer::new(&mut req[..]);
                w.map(5);
                for (k, v) in [(0, 1), (1, kind), (2, request), (3, NS)] {
                    w.uint(k);
                    w.uint(v);
                }
                w.uint(5);
                fields(&mut w);
                w.finish().map_or(0, |b| b.len())
            };
            for (i, b) in req[m..m + bulk].iter_mut().enumerate() {
                *b = byte(i);
            }
            device.begin(m, m + bulk).ok()?;
            m + bulk
        };
        for _ in 0..6000 {
            if let Some(a) = turn(vol, stor, device, fresh, ent, total) {
                return Some(a);
            }
            // the node said WAIT: the device ended the command (it is no longer busy) without an answer
            if device.pending() && !device.busy() {
                return None;
            }
            clock.set(clock.get() + 10);
        }
        None
    };
    fn ans() -> &'static [u8] {
        // SAFETY: core 0; read between turns only.
        unsafe { &(*core::ptr::addr_of!(SESSION_BUFS)).1 }
    }
    let uint = |w: Option<(usize, usize)>, top: u64, key: u64| match w.and_then(|(m, _)| field(&ans()[..m], top, key)) {
        Some(Item::Uint(v)) => Some(v),
        _ => None,
    };
    let byte = |chunk: u8, i: usize| (i as u8).wrapping_mul(41) ^ (i >> 8) as u8 ^ chunk.wrapping_mul(0x3b);

    // ---- the first session; a put of two chunks; the commit ----
    let b = command(&mut vol, &mut stor, &mut device, &mut fresh, &mut ent, 0x20, 0, &|_| 0, &mut |w| {
        w.map(3);
        for (k, v) in [(0, OBJECT), (1, 2), (2, 0)] {
            w.uint(k);
            w.uint(v);
        }
    });
    let connected = stor.stats.opened == 1 && stor.node.sessions() == 1;
    let transfer = uint(b, 5, 0).unwrap_or(u64::MAX);
    let mut token = [0u8; 64];
    let tlen = match b.and_then(|(m, _)| field(&ans()[..m], 5, 1)) {
        Some(Item::Bytes(t)) if t.len() <= 64 => {
            token[..t.len()].copy_from_slice(t);
            t.len()
        }
        _ => 0,
    };
    let began = fmt.1 == 0 && connected && transfer != u64::MAX && tlen > 0;
    let mut hashes = [[0u8; 32]; 2];
    let mut staged = began;
    for (i, len) in [(0u8, 16 * BLOCK), (1u8, 3 * BLOCK)] {
        let p = command(&mut vol, &mut stor, &mut device, &mut fresh, &mut ent, 0x21, len, &|k| byte(i, k), &mut |w| {
            w.map(3);
            w.uint(0);
            w.uint(transfer);
            w.uint(1);
            w.bytes(&token[..tlen]);
            w.uint(2);
            w.uint(i as u64);
        });
        if let Some(Item::Bytes(h)) = p.and_then(|(m, _)| field(&ans()[..m], 5, 1)) {
            if h.len() == 32 {
                hashes[i as usize].copy_from_slice(h);
            }
        }
        staged &= uint(p, 5, 0) == Some(i as u64) && hashes[i as usize] != [0; 32];
    }
    let c = command(&mut vol, &mut stor, &mut device, &mut fresh, &mut ent, 0x22, 0, &|_| 0, &mut |w| {
        w.map(6);
        w.uint(0);
        w.uint(transfer);
        w.uint(1);
        w.bytes(&token[..tlen]);
        w.uint(2);
        w.array(2);
        w.bytes(&hashes[0]);
        w.bytes(&hashes[1]);
        w.uint(3);
        w.bytes(b"journey manifest");
        w.uint(4);
        w.uint(OBJECT);
        w.uint(5);
        w.uint(0);
    });
    let committed = staged && uint(c, 7, 0).is_none() && uint(c, 5, 0) == Some(OBJECT) && uint(c, 5, 1).is_some_and(|g| g != 0);
    // ---- 23 hours on, 20 s at a time: the keepalives hold the session; the device opens the next one ----
    let opened0 = stor.stats.opened;
    // (stop once it has: the old session gets no more keepalives, so its CLOSE must come within the node's 90 s)
    for _ in 0..(23 * 3600 / 20 + 30) {
        clock.set(clock.get() + 20_000);
        let _ = turn(&mut vol, &mut stor, &mut device, &mut fresh, &mut ent, 0);
        if stor.stats.opened > opened0 {
            break;
        }
    }
    let quiet_none = stor.stats.closed[1] == 0;
    let renewed = stor.stats.opened == opened0 + 1 && device.sessions() >= 2;
    // ---- read back on the new session; then the device closes the old one, and the node ends it at once ----
    let mut read_back = committed && renewed;
    for (i, len) in [(0u8, 16 * BLOCK), (1u8, 3 * BLOCK)] {
        let g = command(&mut vol, &mut stor, &mut device, &mut fresh, &mut ent, 0x30, 0, &|_| 0, &mut |w| {
            w.map(2);
            w.uint(0);
            w.uint(OBJECT);
            w.uint(1);
            w.uint(i as u64);
        });
        let hash_ok = matches!(g.and_then(|(m, _)| field(&ans()[..m], 5, 2)), Some(Item::Bytes(h)) if h == hashes[i as usize]);
        read_back &= hash_ok && g.is_some_and(|(m, t)| t - m == len && ans()[m..t].iter().enumerate().all(|(k, x)| *x == byte(i, k)));
    }
    for _ in 0..4 {
        clock.set(clock.get() + 50);
        let _ = turn(&mut vol, &mut stor, &mut device, &mut fresh, &mut ent, 0);
    }
    let closed = stor.stats.closed[0] == 1 && stor.node.sessions() == 1;
    // ---- a device whose key is not enrolled: no session ----
    let stranger_kp = htp_noise::KeyPair::from_seed(ed25519_compact::Seed::new([0x5a; 32]));
    let mut stranger = Device::new(&stranger_kp, &node_pub);
    let opened1 = stor.stats.opened;
    for _ in 0..40 {
        clock.set(clock.get() + 500);
        let _ = turn(&mut vol, &mut stor, &mut stranger, &mut fresh, &mut ent, 0);
    }
    let refused = stor.stats.opened == opened1 && !stranger.connected(clock.get() as i64);
    // ---- pairing (spec section 8) with Conductor's `hsp_link::pairing` and `Device` against the node ----
    use htp_wire::pair::{Endpoint, Invite, NodeKeys as WireKeys, CODE_LEN};
    use hsp_link::pairing::Pairing;
    let mut ek = [0u8; htp_wire::pair::MLKEM_EK_LEN];
    ek.copy_from_slice(node_pub.k_ek_bytes());
    let wire_keys = WireKeys { x25519: node_pub.x_pk(), mlkem_ek: ek };
    let invite = |code: [u8; CODE_LEN]| {
        let mut qr = [0u8; 256];
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&[10, 99, 0, 1]);
        let inv = Invite { keys_hash: wire_keys.hash(), code, endpoints: [Some(Endpoint { addr, len: 4, port: 7654 }), None, None, None] };
        let n = inv.encode(&mut qr).unwrap_or(0);
        (qr, n)
    };
    // the node's datagrams back, as they came
    let mut back = |f: &mut dyn FnMut(&[u8])| {
        let mut d = [0u8; 1600];
        while let Some(n) = journey_pop(&mut d) {
            f(&d[..n]);
        }
    };
    // a hello (msg1 carrying the code) to the node; true if a session opened for the device
    let mut hello = |stor: &mut Stor, fresh: &mut Seeds, back: &mut dyn FnMut(&mut dyn FnMut(&[u8])), h: &mut hsp_link::connect::Hello| -> bool {
        let mut open = false;
        for k in 0..5 {
            let now = clock.get() as i64;
            let mut emit = |d: &[u8]| {
                stor.datagram(now, peer, d, keys, &enrolled, fresh, &mut journey_push);
                true
            };
            if k == 0 {
                h.datagrams(&mut emit);
            } else {
                h.resend(now, &mut emit);
            }
            let mut pl = [0u8; 256];
            back(&mut |d| open |= matches!(h.receive(now, d, &mut pl), Ok(Some(_))));
            if open {
                break;
            }
            clock.set(clock.get() + 1_000);
        }
        open
    };
    crate::ownerapi::install_ram(&[0x3c; 32]); // the owner journal the confirm writes to (RAM here)
    let code = [0x7c; CODE_LEN];
    let (qr, qn) = invite(code);
    let pairing = Pairing::scan(&qr[..qn]);
    let mut kreq = [0u8; htp_wire::pair::KEY_DATAGRAM];
    let kn = pairing.as_ref().ok().and_then(|p| p.request(&mut kreq)).unwrap_or(0);
    // (a) no window open: a key request gets nothing at all
    stor.datagram(clock.get() as i64, peer, &kreq[..kn], keys, &enrolled, &mut fresh, &mut journey_push);
    let mut answers = 0;
    back(&mut |_| answers += 1);
    let silent = kn > 0 && answers == 0;
    // (b) the owner opens "Add a device": the answer is as long as the request, and its keys match the QR code
    stor.node.open_pairing(code, &wire_keys, clock.get() as i64);
    stor.datagram(clock.get() as i64, peer, &kreq[..kn], keys, &enrolled, &mut fresh, &mut journey_push);
    let mut got = None;
    let mut alen = 0;
    back(&mut |d| {
        alen = d.len();
        got = pairing.as_ref().ok().and_then(|p| p.keys(d).ok());
    });
    let keys_ok = got.is_some() && alen == kn;
    // (c) a wrong code: no session, and the window stays open
    let (bad_qr, bad_n) = invite([0x11; CODE_LEN]);
    let bad_kp = htp_noise::KeyPair::from_seed(ed25519_compact::Seed::new([0x6a; 32]));
    let wrong = match (Pairing::scan(&bad_qr[..bad_n]), got.as_ref()) {
        (Ok(bp), Some(k)) => bp.hello(&bad_kp, k, &mut ent, 0x0b0b, "Not mine").ok().is_some_and(|mut h| !hello(&mut stor, &mut fresh, &mut back, &mut h)),
        _ => false,
    } && stor.node.stats.pair_refused == 1 && stor.node.pairing_open(clock.get() as i64);
    // (d) the right code: a session, the device pending under its name
    let phone_kp = htp_noise::KeyPair::from_seed(ed25519_compact::Seed::new([0x6b; 32]));
    let phone_pk: [u8; 32] = *phone_kp.pk;
    let paired = match (pairing.as_ref(), got.as_ref()) {
        (Ok(p), Some(k)) => p.hello(&phone_kp, k, &mut ent, 0x0c0c, "Bench phone").ok().is_some_and(|mut h| hello(&mut stor, &mut fresh, &mut back, &mut h)),
        _ => false,
    } && stor.stats.pending == 1
        && stor.devices.borrow().get(&phone_pk).is_some_and(|d| matches!(d.state, crate::htpstor::State::Pending(_)) && d.name() == "Bench phone");
    // (e) the code is spent: another key with it gets no session
    let reuse_kp = htp_noise::KeyPair::from_seed(ed25519_compact::Seed::new([0x6c; 32]));
    let spent = match (pairing.as_ref(), got.as_ref()) {
        (Ok(p), Some(k)) => p.hello(&reuse_kp, k, &mut ent, 0x0d0d, "Copy").ok().is_some_and(|mut h| !hello(&mut stor, &mut fresh, &mut back, &mut h)),
        _ => false,
    } && stor.devices.borrow().get(&*reuse_kp.pk).is_none();
    // (f) pending: the phone's storage frames reach nothing; (g) the owner confirms: the same read is served
    let read0 = |w: &mut Writer<'_>| {
        w.map(2);
        w.uint(0);
        w.uint(OBJECT);
        w.uint(1);
        w.uint(0);
    };
    let mut served = false;
    let mut refused_pending = false;
    let mut revoked = false;
    let mut rebooted = false;
    let mut unkept = false;
    if let Some(k) = got.as_ref() {
        let mut phone = Device::new(&phone_kp, k.node());
        let (fp, w0, t0) = (stor.stats.frames_pending, stor.stats.waits, clock.get());
        let r0 = command(&mut vol, &mut stor, &mut phone, &mut fresh, &mut ent, 0x30, 0, &|_| 0, &mut |w| read0(w));
        // WAIT: told when the session opened and at the refused frame; the command ends at once, not after its
        // resends (Conductor #2669)
        let waited = clock.get() - t0;
        refused_pending = r0.is_none() && stor.stats.frames_pending > fp && stor.stats.waits >= w0 + 2 && phone.pending() && waited < 10_000;
        // the device's command has timed out by now; it begins again once confirmed
        let confirmed = stor.confirm(&phone_pk);
        let r1 = command(&mut vol, &mut stor, &mut phone, &mut fresh, &mut ent, 0x30, 0, &|_| 0, &mut |w| read0(w));
        served = confirmed && !phone.pending() && matches!(r1.and_then(|(m, _)| field(&ans()[..m], 5, 2)), Some(Item::Bytes(h)) if h == hashes[0]);
        // (g2) kept: the confirm wrote the phone to the owner journal. A reboot (the RAM store and table forget it,
        // the journal is replayed) still knows it, confirmed: the same read is served, no WAIT
        let written = stor.stats.kept == 1 && crate::htppaired::get(&phone_pk).is_some_and(|p| p.name() == "Bench phone");
        crate::htppaired::journal_reset();
        let _ = stor.devices.borrow_mut().remove(&phone_pk);
        let rp = crate::ownerapi::replay_now();
        let fp2 = stor.stats.frames_pending;
        let r2 = command(&mut vol, &mut stor, &mut phone, &mut fresh, &mut ent, 0x30, 0, &|_| 0, &mut |w| read0(w));
        rebooted = written && rp.is_some_and(|r| !r.damaged && r.records >= 1) && crate::htppaired::known(&phone_pk)
            && stor.stats.frames_pending == fp2 && matches!(r2.and_then(|(m, _)| field(&ans()[..m], 5, 2)), Some(Item::Bytes(h)) if h == hashes[0]);
        // (h) the owner removes it: CLOSE reason 1 in its session, the device stops for good
        let was = stor.node.sessions();
        let removed = stor.revoke(clock.get() as i64, &phone_pk, &mut journey_push);
        for _ in 0..4 {
            clock.set(clock.get() + 50);
            let _ = turn(&mut vol, &mut stor, &mut phone, &mut fresh, &mut ent, 0);
        }
        // the removal is written too: gone from the journal, and a replay agrees
        let gone = !crate::htppaired::known(&phone_pk);
        unkept = stor.stats.unkept == 1 && stor.stats.keep_failed == 0 && gone && crate::ownerapi::replay_now().is_some() && !crate::htppaired::known(&phone_pk);
        revoked = removed && phone.revoked() && phone.begin(0, 0).is_err() && stor.node.sessions() < was && stor.stats.closed[5] >= 1 && stor.devices.borrow().get(&phone_pk).is_none();
    }
    // (i) a pending device the owner never confirms is revoked after ten minutes
    let code2 = [0x2e; CODE_LEN];
    stor.node.open_pairing(code2, &wire_keys, clock.get() as i64);
    let (qr2, qn2) = invite(code2);
    let late_kp = htp_noise::KeyPair::from_seed(ed25519_compact::Seed::new([0x6d; 32]));
    let late_open = match (Pairing::scan(&qr2[..qn2]), got.as_ref()) {
        (Ok(p), Some(k)) => p.hello(&late_kp, k, &mut ent, 0x0e0e, "Late phone").ok().is_some_and(|mut h| hello(&mut stor, &mut fresh, &mut back, &mut h)),
        _ => false,
    };
    let rv = stor.stats.revoked;
    clock.set(clock.get() + crate::htpstor::CONFIRM_MS as u64);
    stor.tick(clock.get() as i64, &mut fresh, &mut journey_push);
    back(&mut |_| {});
    let timed_out = late_open && stor.stats.revoked == rv + 1 && stor.devices.borrow().get(&*late_kp.pk).is_none();
    crate::htppaired::journal_reset();
    let paired_all = silent && keys_ok && wrong && paired && spent && refused_pending && served && rebooted && revoked && unkept && timed_out;
    let st = stor.stats;
    let ns = stor.node.stats;
    let pass = began && staged && committed && quiet_none && renewed && read_back && closed && refused && paired_all;
    arch_aarch64::_print(format_args!(
        " [P-htp-stor] {} — one device's way to its files inside HTP v2 with its own library (hsp_link::device::Device) against the node's session table, glue and EL0 storage service, TEST keys: the session opens and BEGIN_PUT answers a transfer={} | two chunks (16 and 3 blocks) in parts, staged={} | committed={} | 23 h of keepalives every 20 s, no session lost to quiet={} | the device opened the next session itself={} | the object read back on it byte for byte={} | the device's CLOSE ended the old session at once (1 left)={} | a key not enrolled gets no session={} | opened {} closed (close/quiet/24h/replaced/stream/revoked) {:?} frames in {} refused {} out {} lost {} | PAIRING with Conductor's hsp_link::pairing: no window, a key request gets nothing={} | window open: the key answer as long as the request, its keys match the QR code={} | a wrong code gets no session, the window stays open={} | the right code: a session, the device pending under its name={} | the spent code gets no session for another key={} | pending: WAIT when its session opens and at its command, which ends at once, its frames reach nothing={} | the owner confirms: the same read served={} | the confirm kept it in the owner journal; after a reboot (RAM forgotten, journal replayed) it is still confirmed and served={} | removed: CLOSE reason 1, the device stops for good={}, its revocation written and a replay agrees={} | never confirmed: revoked after ten minutes={} | key answers {} enrolled {} refused {} pending {} confirmed {} revoked {} frames pending {} waits {}\n",
        if pass { "PASS" } else { "FAIL" },
        began, staged, committed, quiet_none, renewed, read_back, closed, refused, st.opened, st.closed, st.frames_in, st.frames_refused, st.frames_out, st.frames_lost,
        silent, keys_ok, wrong, paired, spent, refused_pending, served, rebooted, revoked, unkept, timed_out, ns.key_answers, ns.enrolled, ns.pair_refused, st.pending, st.confirmed, st.revoked, st.frames_pending, st.waits
    ));
    pass
}

/// `[P-stor-emmc]` — the storage engine on the CM5's eMMC storage volume, across two boots (power cut between them).
/// Silent when the medium has no storage volume.
#[cfg(feature = "cm5")]
pub fn emmc_selftest() -> bool {
    match EmmcVol::open() {
        Ok(Some(mut v)) => {
            let r = disk_gate(&mut v, "P-stor-emmc", "eMMC storage volume, cache off, CMD13 settle", false).0;
            v.dev.revoke_store();
            r
        }
        Ok(None) => true,
        Err(why) => {
            arch_aarch64::_print(format_args!(" [P-stor-emmc] FAIL — the storage volume is not usable: {}\n", why));
            false
        }
    }
}

/// The CM5 (bench `storsvc`): the RAM-volume gates of steps 1, 2, 6, 7, K9 and the HSP core, then `[P-stor-emmc]` on the
/// eMMC storage volume, in the access point image after the lansvc self-test; el0-stor in the fourth private block of
/// its own address space. The virtio disk and NVMe gates stay QEMU's (the CM5 has neither).
#[cfg(feature = "cm5")]
pub fn cm5_gates() {
    // bench `htpstorcm5` (live storage in the AP loop): the image has no room for the gates beside the live turn
    // (5,298,704 B against HBoot's 5,242,880), and they format and fill RAM volumes the live store does not need.
    // The gates' image stays `storsvc` without `htpstorcm5`.
    if cfg!(feature = "htpstorcm5") {
        arch_aarch64::_print(format_args!(" [P-stor-cm5] not in this image (bench htpstorcm5: the live turn only; the gates run in the storsvc image)\n"));
        return;
    }
    // the eMMC gate runs last: [P-stor-lat] (bench storlat) in its place, after the RAM-volume gates (run first, it
    // left the service with work and [P-stor-svc]'s "no event, no call" failed; metal 2026-12-21)
    #[cfg(not(feature = "storlat"))]
    fn emmc_gate() -> bool { emmc_selftest() }
    #[cfg(feature = "storlat")]
    fn emmc_gate() -> bool { lat_row() }
    let r = [selftest(), engine_selftest(), reclaim_selftest(), v6_selftest(), seed_selftest(), hsp_selftest(), emmc_gate()];
    arch_aarch64::_print(format_args!(" [P-stor-cm5] {} — the storage service on the CM5: {} of {} gates pass (svc, engine, reclaim, v6, seed, hsp on RAM volumes; emmc on the eMMC storage volume), el0-stor at {:#x}\n",
        if r.iter().all(|&x| x) { "PASS" } else { "FAIL" }, r.iter().filter(|&&x| x).count(), r.len(), BASE));
}

/// Bench `walkrow` (the Conductor and Neuro, 2026-12-16 07:49Z): the storage walk that runs beside a model job. The
/// eMMC storage volume is formatted and filled with [`walk::KEYS`] blocks; one walk is a reclaim (`r`, the daily
/// walk of the store) and then a scrub: every key read back and checked (`g`). Core 0 runs it between polls of the
/// model job.
#[cfg(all(feature = "cm5", feature = "walkrow"))]
pub mod walk {
    use super::*;
    /// Blocks of data the walk covers (the service opens 262,144 blocks at most).
    pub const KEYS: u64 = 1500;
    const NOW: u64 = 950_000;
    pub struct Walk {
        vol: EmmcVol,
    }
    /// What one walk did: (passed, block reads).
    pub type One = (bool, u32);
    impl Walk {
        /// Format the volume and fill it; Err names the step that failed.
        pub fn open() -> Result<Walk, &'static str> {
            let mut vol = EmmcVol::open()?.ok_or("no storage volume (MBR type 0xDD)")?;
            host().budget_us = BUDGET_US;
            let _ = engine_ask(&mut vol, b"P", NOW);
            if engine_ask(&mut vol, b"f", NOW).1 != 0 {
                return Err("format refused");
            }
            let mut free = 0u64;
            for k in 0..KEYS {
                let x = engine_ask(&mut vol, &engine_key(b'p', k, (k as u8) | 1), NOW);
                if x.1 != 0 {
                    arch_aarch64::_print(format_args!("   [stor-walk] put of key {} refused: tag {} status {} (free after the last reclaim: {})\n", k, x.0, x.1, free));
                    return Err("a put was refused");
                }
                // a commit every 48 puts (the engine's write queue holds 64 blocks; metal 2026-12-16: every 250 was
                // refused), then a reclaim: each commit leaves the previous map behind, and without a reclaim the
                // fill ran out of space at key 314 (metal 2026-12-17, status 13 = full)
                if k % 48 == 47 {
                    if engine_ask(&mut vol, b"c", NOW).1 != 0 {
                        return Err("a commit was refused");
                    }
                    let r = engine_ask(&mut vol, b"r", NOW);
                    if r.1 != 0 {
                        return Err("a reclaim was refused");
                    }
                    free = r.2[0];
                }
            }
            if engine_ask(&mut vol, b"c", NOW).1 != 0 {
                return Err("the last commit was refused");
            }
            Ok(Walk { vol })
        }
        /// One walk: a reclaim, then every key read back with its own fill.
        pub fn once(&mut self) -> One {
            let r0 = self.vol.reads;
            let mut ok = {
                let a = engine_ask(&mut self.vol, b"r", NOW);
                a.0 == b'r' && a.1 == 0
            };
            for k in 0..KEYS {
                let g = engine_ask(&mut self.vol, &engine_key(b'g', k, 0), NOW);
                ok &= g.2 == [1, (k & 0xFF) | 1, 1, 0];
            }
            (ok, self.vol.reads - r0)
        }
        pub fn close(mut self) {
            self.vol.dev.revoke_store();
        }
    }
}

/// `[P-stor-lat]` (bench `storlat`, CM5; the Conductor's question of 2026-12-20: the longest a command runs at the
/// node before the first part of its answer). The storage engine on the eMMC storage volume, each command timed from
/// the request frame to its answer: the format, 1500 one-block puts with a commit after every 48 and a reclaim after
/// each commit, then three walks (a reclaim and a read of every block). Worst and average per kind; the commit after
/// 48 queued blocks is the heaviest write a command makes (the engine's write queue holds 64). Runs in place of
/// `[P-stor-emmc]` (it formats the volume, so the two-boot proof would not hold). Silent without a storage volume.
#[cfg(all(feature = "cm5", feature = "storlat"))]
pub fn lat_row() -> bool {
    const KEYS: u64 = 1500;
    const NOW: u64 = 960_000;
    const WALKS: u32 = 3;
    let tick = || -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack)) };
        v
    };
    let hz: u64 = {
        let v: u64;
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack)) };
        v.max(1)
    };
    let us = |t: u64| t.saturating_mul(1_000_000) / hz;
    // (count, total us, worst us) per kind: format, put, commit, reclaim, get
    let mut k = [(0u32, 0u64, 0u64); 5];
    let names = ["format", "put (1 block)", "commit (48 blocks queued)", "reclaim", "get (1 block)"];
    let mut vol = match EmmcVol::open() {
        Ok(Some(v)) => v,
        Ok(None) => return true,
        Err(why) => {
            arch_aarch64::_print(format_args!(" [P-stor-lat] FAIL — the storage volume is not usable: {}\n", why));
            return false;
        }
    };
    host().budget_us = BUDGET_US;
    let _ = engine_ask(&mut vol, b"P", NOW);
    let mut ok = true;
    // What an earlier boot of this row committed must still be there (a power cut between the boots makes this the
    // proof that the writes reached the medium): every block of its fill is read back before the volume is formatted.
    let before = engine_ask(&mut vol, b"a", NOW);
    if before.0 == b'a' && before.1 == 0 {
        let held = (0..KEYS).filter(|&n| engine_ask(&mut vol, &engine_key(b'g', n, 0), NOW).2 == [1, (n & 0xFF) | 1, 1, 0]).count();
        arch_aarch64::_print(format_args!("   [stor-lat] the volume opened at generation {}: {} of {} blocks of an earlier boot's fill read back before the format\n", before.2[0], held, KEYS));
    } else {
        arch_aarch64::_print(format_args!("   [stor-lat] no store on the volume before the format (answer {})\n", before.1));
    }
    let mut timed = |vol: &mut EmmcVol, i: usize, pl: &[u8], k: &mut [(u32, u64, u64); 5]| -> Ans {
        let t = tick();
        let a = engine_ask(vol, pl, NOW);
        let d = us(tick().wrapping_sub(t));
        k[i].0 += 1;
        k[i].1 += d;
        k[i].2 = k[i].2.max(d);
        a
    };
    ok &= timed(&mut vol, 0, b"f", &mut k).1 == 0 && hold(&mut vol, NOW);
    let (w0, f0) = (vol.writes, vol.flushes);
    for n in 0..KEYS {
        if !ok {
            break;
        }
        ok &= timed(&mut vol, 1, &engine_key(b'p', n, (n as u8) | 1), &mut k).1 == 0;
        if n % 48 == 47 {
            ok &= timed(&mut vol, 2, b"c", &mut k).1 == 0;
            ok &= timed(&mut vol, 3, b"r", &mut k).1 == 0;
        }
    }
    ok = ok && engine_ask(&mut vol, b"c", NOW).1 == 0;
    let (writes, flushes) = (vol.writes - w0, vol.flushes - f0);
    let mut walk_worst = 0u64;
    for _ in 0..WALKS {
        let t = tick();
        ok &= timed(&mut vol, 3, b"r", &mut k).1 == 0;
        for n in 0..KEYS {
            ok &= timed(&mut vol, 4, &engine_key(b'g', n, 0), &mut k).2 == [1, (n & 0xFF) | 1, 1, 0];
        }
        walk_worst = walk_worst.max(us(tick().wrapping_sub(t)));
    }
    vol.dev.revoke_store();
    let worst = k.iter().map(|x| x.2).max().unwrap_or(0);
    let worst_kind = k.iter().zip(names).max_by_key(|(x, _)| x.2).map(|(_, n)| n).unwrap_or("-");
    for (x, n) in k.iter().zip(names) {
        arch_aarch64::_print(format_args!("   [stor-lat] {}: {} commands, average {} us, worst {} us\n", n, x.0, x.1 / u64::from(x.0.max(1)), x.2));
    }
    arch_aarch64::_print(format_args!(" [P-stor-lat] {} — each storage command on the eMMC storage volume (cache off, CMD13 settle; a block written as {}; changes to the tree {}) timed from request to answer: the longest {} us ({}); fill of {} blocks: {} writes, {} flushes confirmed; a whole walk (reclaim + {} reads) worst {} ms; every block read back={}\n",
        if ok { "PASS" } else { "FAIL" }, if cfg!(feature = "stormulti") { "one CMD25 of 8 sectors" } else { "eight CMD24" }, if cfg!(not(feature = "stornohold")) { "held, a path at a time" } else { "written one by one" }, worst, worst_kind, KEYS, writes, flushes, KEYS, walk_worst / 1000, ok));
    ok
}

/// Bench `htplive` (src/htplive.rs): the live RAM volume, formatted for HSP inside HTP v2 sessions (as the gates'
/// exerciser formats theirs). True if the format was answered.
#[cfg(feature = "htplive")]
pub fn htplive_volume(now_ms: u64) -> bool {
    RamVol::mem().fill(GUARD);
    RamVol::mem()[VOL_BASE * BLOCK..(VOL_BASE + VOL_BLOCKS) * BLOCK].fill(0);
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    host().budget_us = BUDGET_US;
    let _ = engine_ask(&mut vol, b"P", now_ms);
    engine_ask(&mut vol, b"f", now_ms).1 == 0
}

/// Bench `htplive`, the self-test: the service's turn on the live RAM volume (session frames only, no datagrams).
#[cfg(feature = "htplive")]
pub fn htplive_turn(now_ms: u64) {
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    for _ in 0..16 {
        if !live_step(&mut vol, now_ms) {
            break;
        }
    }
}

/// The Mission Control loop's hook (beside [`on_frame`]): a frame for the HTP v2 node's port, when the bench
/// `htplive` node runs. False otherwise.
#[cfg(feature = "mcserve")]
pub fn htplive_frame(frame: &[u8], ip: [u8; 4], now_ms: u64) -> bool {
    #[cfg(feature = "htplive")]
    return crate::htplive::on_frame(frame, ip, now_ms);
    #[cfg(not(feature = "htplive"))]
    {
        let _ = (frame, ip, now_ms);
        false
    }
}

/// Ask the engine to hold changes to the tree (`h`, once per open; the default since 2026-12-23, bench `stornohold` leaves it out). True when it does, and always
/// true with `stornohold` (nothing is asked, the engine writes every path as it did before).
fn hold<V: Volume>(vol: &mut V, now: u64) -> bool {
    if cfg!(feature = "stornohold") {
        return true;
    }
    let h = engine_ask(vol, b"h", now);
    h.0 == b'h' && h.1 == 0 && h.2[0] == 1
}

// ---- bench `htpstorcm5`: the storage service's live turn in the CM5's access point loop ---------------------------
//
// Until here the CM5 ran the service in boot gates only. This is its turn in the AP loop, for storage frames of
// HTP v2 sessions (htpstor.rs). What it does and does not do:
// - The volume is the eMMC storage volume (MBR type 0xDD, `EmmcVol`). The store on it is OPENED (`a`), never
//   formatted here: a volume without a store stays closed, frames are refused, and the owner formats it with
//   `cm5_live_format` (POST /api/htp/storage/format), which is refused when a store is there.
// - The service's UDP port 7443 is NOT taken from the LAN in this loop (`on_frame` is not called): the bench
//   exerciser's commands (`f`, `p`, ...) cannot be sent by a client. Only session frames reach the service.
// - ONE service call per loop iteration, and after a call that took T the next is not made before T has passed
//   again: storage takes at most half the loop's time. One call is one EL0 excursion (budget `LIVE_BUDGET_US`)
//   and the block requests of that call: the ABI carries at most `BLK_BUFS` (32) blocks, the engine as built asks
//   for at most 16 writes or 20 reads. Its time is measured and served (`cm5_live_status`).
// - A restarted service (fault, budget, the engine's own close after refused writes) has no store: it is opened again.

/// One step of a live loop on `vol`: at most one call of the service, session frames only (no datagram leaves,
/// no port identity). True if the service was called.
#[cfg(any(feature = "htplive", all(feature = "cm5", feature = "htpstorcm5")))]
fn live_step<V: Volume>(vol: &mut V, now_ms: u64) -> bool {
    let none = |_: u8| None;
    poll(now_ms, Some(vol), &none, &mut |_, _| false)
}

#[cfg(all(feature = "cm5", feature = "htpstorcm5"))]
mod cm5live {
    use super::*;
    /// A service call in the AP loop that runs longer than this is cut and the service restarted. The boot gates'
    /// budget is 2 s (a watchdog); the loop cannot stand still that long. Not measured on a device yet: the worst
    /// call seen is served, and a restart is counted.
    pub const LIVE_BUDGET_US: u64 = 200_000;
    /// The store is asked whether it is still open this often (the engine closes it after refused writes).
    const CHECK_MS: u64 = 10_000;
    /// After a question for the store's state that got no answer: when it is asked again.
    const RETRY_MS: u64 = 250;
    pub struct Live {
        pub vol: EmmcVol,
        pub open: bool,
        pub generation: u64,
        pub held: bool,
        next_ms: u64,
        check_ms: u64,
        restarts_seen: u32,
        pub reopened: u32,
        /// Questions for the store's state that got no answer (the store was left open).
        pub unanswered: u32,
        pub calls: u64,
        ticks: u64,
        worst: u64,
    }
    static mut LIVE: core::mem::MaybeUninit<Live> = core::mem::MaybeUninit::uninit();
    static mut UP: bool = false;
    pub fn live() -> Option<&'static mut Live> {
        // SAFETY: core 0 only (the AP loop and its start); `UP` is set after `LIVE` was written.
        unsafe {
            if UP {
                Some((*core::ptr::addr_of_mut!(LIVE)).assume_init_mut())
            } else {
                None
            }
        }
    }
    /// Ask the engine with the boot budget (an open or a format reads and writes a handful of blocks at once).
    fn ask(l: &mut Live, pl: &[u8], now_ms: u64) -> Ans {
        host().budget_us = BUDGET_US;
        let a = engine_ask(&mut l.vol, pl, now_ms);
        host().budget_us = LIVE_BUDGET_US;
        a
    }
    /// Open what is on the volume. Never formats.
    fn open(l: &mut Live, now_ms: u64) -> u32 {
        let a = ask(l, b"a", now_ms);
        l.open = a.0 == b'a' && a.1 == 0;
        l.generation = if l.open { a.2[0] } else { 0 };
        // the engine holds changes to the tree (the default; bench `stornohold` leaves it out)
        l.held = l.open && cfg!(not(feature = "stornohold")) && { host().budget_us = BUDGET_US; let h = hold(&mut l.vol, now_ms); host().budget_us = LIVE_BUDGET_US; h };
        l.restarts_seen = host().st.restarts;
        a.1
    }
    pub fn init(now_ms: u64) {
        let vol = match EmmcVol::open() {
            Ok(Some(v)) => v,
            Ok(None) => {
                arch_aarch64::_print(format_args!(" [STOR-LIVE] storage in HTP v2 sessions is OFF (bench htpstorcm5): the eMMC has no storage volume (no partition of type 0xDD)\n"));
                return;
            }
            Err(why) => {
                arch_aarch64::_print(format_args!(" [STOR-LIVE] storage in HTP v2 sessions is OFF (bench htpstorcm5): the storage volume is not usable: {}\n", why));
                return;
            }
        };
        let mut l = Live { vol, open: false, generation: 0, held: false, next_ms: 0, check_ms: now_ms + CHECK_MS, restarts_seen: 0, reopened: 0, unanswered: 0, calls: 0, ticks: 0, worst: 0 };
        let _ = ask(&mut l, b"P", now_ms); // the service starts from its signed image: nothing of the boot gates is left in it
        let st = open(&mut l, now_ms);
        if l.open {
            arch_aarch64::_print(format_args!(" [STOR-LIVE] storage in HTP v2 sessions (bench htpstorcm5): the store on the eMMC storage volume {:#x} ({} blocks) is open at generation {}; one service call per loop turn, budget {} ms; changes to the tree {}\n",
                l.vol.id(), l.vol.blocks(), l.generation, LIVE_BUDGET_US / 1000, if l.held { "held" } else { "written one by one" }));
        } else {
            arch_aarch64::_print(format_args!(" [STOR-LIVE] storage in HTP v2 sessions (bench htpstorcm5): the eMMC storage volume {:#x} ({} blocks) holds no store that opens (answer {}): CLOSED, frames are refused; the owner formats it with POST /api/htp/storage/format\n",
                l.vol.id(), l.vol.blocks(), st));
        }
        // SAFETY: core 0, before the loop.
        unsafe {
            (*core::ptr::addr_of_mut!(LIVE)).write(l);
            UP = true;
        }
    }
    pub fn turn(now_ms: u64) {
        let Some(l) = live() else { return };
        if now_ms < l.next_ms {
            return;
        }
        if l.open && (host().st.restarts != l.restarts_seen || now_ms >= l.check_ms) {
            // a restarted service has no store; the engine may also have closed it (`q` answers 20 then)
            l.check_ms = now_ms + CHECK_MS;
            // Only a restart, or the engine's own answer that it has no store, is a lost store. An open closes every
            // transfer in progress and drops what the engine holds, so a question that got no answer (the service
            // was in the middle of something) is asked again and the store is left as it is.
            let restarted = host().st.restarts != l.restarts_seen;
            let q = if restarted { (b'q', 20, [0u64; 4], 0) } else { ask(l, b"q", now_ms) };
            if q.0 != b'q' {
                l.check_ms = now_ms + RETRY_MS;
                l.unanswered = l.unanswered.wrapping_add(1);
                if l.unanswered <= 8 {
                    arch_aarch64::_print(format_args!(" [STOR-LIVE] the question for the store's state got no answer (tag {:#04x}, status {:#x}, {} call(s)): asked again in {} ms, the store is left open ({} so far)\n", q.0, q.1, q.3, RETRY_MS, l.unanswered));
                }
            } else if q.1 != 0 {
                let _ = open(l, now_ms);
                l.reopened = l.reopened.wrapping_add(1);
                arch_aarch64::_print(format_args!(" [STOR-LIVE] the storage service lost its store ({} restart(s) so far, restarted now={}, the engine answered {}): opened again={} (generation {})\n", host().st.restarts, restarted, q.1, l.open, l.generation));
            }
        }
        if !due(now_ms) {
            return;
        }
        let st = crate::mcserve::state();
        if st.epoch_at_ms(0) != 0 {
            set_wall(st.epoch_at_ms(now_ms), now_ms, st.clock_synced);
        }
        let t0 = crate::clock::ticks();
        if live_step(&mut l.vol, now_ms) {
            let d = crate::clock::ticks().wrapping_sub(t0);
            l.calls += 1;
            l.ticks += d;
            l.worst = l.worst.max(d);
            // no more than half the loop's time: the next call not before this one's time has passed again
            l.next_ms = now_ms + d.saturating_mul(1000) / crate::clock::freq().max(1);
        }
    }
    /// The owner's format: only on a volume that holds NO store (the engine's open answers 10, "no root").
    pub fn format(now_ms: u64) -> Result<u64, &'static str> {
        let Some(l) = live() else { return Err("no storage volume") };
        if l.open {
            return Err("a store is open on the volume");
        }
        match open(l, now_ms) {
            0 => return Err("a store is on the volume"),
            10 => {}
            _ => return Err("the volume does not answer as an empty one"),
        }
        let f = ask(l, b"f", now_ms);
        if f.0 != b'f' || f.1 != 0 {
            return Err("the format failed");
        }
        l.open = true;
        l.generation = f.2[0];
        l.restarts_seen = host().st.restarts;
        arch_aarch64::_print(format_args!(" [STOR-LIVE] the owner formatted the storage volume {:#x}: open at generation {}\n", l.vol.id(), l.generation));
        Ok(l.generation)
    }
    pub fn us(t: u64) -> u64 {
        t.saturating_mul(1_000_000) / crate::clock::freq().max(1)
    }
    pub fn times(l: &Live) -> (u64, u64) {
        (us(l.ticks / l.calls.max(1)), us(l.worst))
    }
}

/// The CM5 (bench `htpstorcm5`): open the eMMC storage volume and the store on it, once, before the AP loop and
/// after the boot gates (`cm5_gates`, which leave the volume to this handle).
#[cfg(all(feature = "cm5", feature = "htpstorcm5"))]
pub fn cm5_live_init(now_ms: u64) {
    cm5live::init(now_ms)
}
/// The CM5: the service's turn in the AP loop, before the HTP v2 node's (`htplive::poll` seals what it answered).
#[cfg(all(feature = "cm5", feature = "htpstorcm5"))]
pub fn cm5_live_turn(now_ms: u64) {
    cm5live::turn(now_ms)
}
/// The CM5: a storage frame of a session, taken only while the store is open.
#[cfg(all(feature = "cm5", feature = "htpstorcm5"))]
pub fn cm5_live_on_session(device: u64, slot: u8, gen: u32, frame: &[u8]) -> bool {
    cm5live::live().is_some_and(|l| l.open) && on_session(device, slot, gen, frame)
}
/// The CM5: the owner's format of a volume that holds no store. The new generation, or why not.
#[cfg(all(feature = "cm5", feature = "htpstorcm5"))]
pub fn cm5_live_format(now_ms: u64) -> Result<u64, &'static str> {
    cm5live::format(now_ms)
}
/// The CM5: `GET /api/htp/storage`.
#[cfg(all(feature = "cm5", feature = "htpstorcm5"))]
pub fn cm5_live_render(w: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write;
    let st = host().st;
    match cm5live::live() {
        Some(l) => {
            let (avg, worst) = cm5live::times(l);
            let _ = write!(w, "{{\"volume\":true,\"blocks\":{},\"open\":{},\"generation\":{},\"changes_held\":{},\"staged_uploads\":{},\"staged_blocks\":{},\"turn\":{{\"calls\":{},\"avg_us\":{},\"worst_us\":{},\"budget_us\":{}}},\"service\":{{\"calls\":{},\"restarts\":{},\"reopened\":{},\"unanswered\":{},\"frames_in\":{},\"frames_dropped\":{},\"frames_out\":{},\"blk_ok\":{},\"blk_failed\":{},\"blk_retries\":{}}}}}",
                l.vol.blocks(), l.open, l.generation, l.held, st.staged.0, st.staged.1, l.calls, avg, worst, cm5live::LIVE_BUDGET_US, st.calls, st.restarts, l.reopened, l.unanswered, st.rx, st.rx_dropped, st.tx, st.blk_ok, st.blk_failed, st.blk_retries);
        }
        None => w.raw("{\"volume\":false,\"open\":false}"),
    }
}
/// The CM5: true while the store is open (a confirmed device's storage frames are taken).
#[cfg(all(feature = "cm5", feature = "htpstorcm5"))]
pub fn cm5_live_open() -> bool {
    cm5live::live().is_some_and(|l| l.open)
}

/// `[P-stor-quota]` — the namespace quota in force in the service (storage track #2972): el0-stor gives the engine
/// the memory for its count at every mount (`Fs::keep_use`), so a limit the owner sets with `SET_QUOTA` refuses
/// an upload over it, and `GET_STORAGE_STATUS` answers what the namespace holds (keys 4 to 6). Through the bench
/// datagrams and the TEST identity, as `[P-stor-hsp]`. QEMU only: not in `cm5_gates`.
#[cfg_attr(feature = "cm5", allow(dead_code))]
pub fn quota_selftest() -> bool {
    use hsp_wire::{Item, Writer};
    const NS: u64 = 1;
    const CHUNK: usize = 4 * BLOCK;
    RamVol::mem().fill(GUARD);
    RamVol::mem()[VOL_BASE * BLOCK..(VOL_BASE + VOL_BLOCKS) * BLOCK].fill(0);
    let mut vol = RamVol { flushes: 0, writes: 0, reads: 0, stuck: false, transient: 0, bad_block: None, skip_writes: 0, fail_writes: 0 };
    const NOW: u64 = 15_000_000;
    host().budget_us = BUDGET_US;
    // no synced wall time: the node takes no snapshot of its own in this row, so nothing is held (put back at the end)
    let wall0 = host().wall;
    set_wall(0, NOW, false);
    let _ = engine_ask(&mut vol, b"P", NOW);
    let fmt = engine_ask(&mut vol, b"f", NOW);
    // (status, [counted, the test device is the owner, the core's recount wait])
    let u0 = engine_ask(&mut vol, b"u", NOW);
    let mounted = fmt.1 == 0 && u0.0 == b'u' && u0.1 == 0 && u0.2[0] == 1 && u0.2[1] == 0 && u0.2[2] == 0;
    // one control message, as in `hsp_selftest`: (the service's status, the core's answer, its length)
    let request = core::cell::Cell::new(0u64);
    let call = |vol: &mut RamVol, kind: u64, data_len: u32, fields: &mut dyn FnMut(&mut Writer<'_>)| -> (u32, [u8; PKT_MAX], usize) {
        request.set(request.get() + 1);
        let mut m = [0u8; PKT_MAX];
        m[0] = b'H';
        m[1..5].copy_from_slice(&data_len.to_le_bytes());
        let n = {
            let mut w = Writer::new(&mut m[5..]);
            w.map(5);
            for (k, v) in [(0, 1), (1, kind), (2, request.get()), (3, NS)] {
                w.uint(k);
                w.uint(v);
            }
            w.uint(5);
            fields(&mut w);
            w.finish().map_or(0, |b| b.len())
        };
        let mut a = [0u8; PKT_MAX];
        let got = raw_ask(vol, &m[..5 + n], NOW, &mut a);
        if got < 9 || a[0] != b'H' {
            return (u32::MAX, a, 0);
        }
        let mut r = [0u8; PKT_MAX];
        r[..got - 9].copy_from_slice(&a[9..got]);
        (u32::from_le_bytes([a[1], a[2], a[3], a[4]]), r, got - 9)
    };
    let uint = |a: &(u32, [u8; PKT_MAX], usize), top: u64, key: u64| match field(&a.1[..a.2], top, key) {
        Some(Item::Uint(v)) => Some(v),
        _ => None,
    };
    // answered whole and without an error
    let fine = |a: &(u32, [u8; PKT_MAX], usize)| a.0 == 0 && a.2 > 0 && field(&a.1[..a.2], 7, 0).is_none();
    // GET_STORAGE_STATUS: (total, used, live, held, limit), each only if the answer names it
    let status = |vol: &mut RamVol| {
        let s = call(vol, 0x40, 0, &mut |w| w.map(0));
        (fine(&s), uint(&s, 5, 1), uint(&s, 5, 2), uint(&s, 5, 4), uint(&s, 5, 5), uint(&s, 5, 6))
    };
    let set_quota = |vol: &mut RamVol, blocks: u64| {
        call(vol, 0x41, 0, &mut |w| {
            w.map(1);
            w.uint(0);
            w.uint(blocks);
        })
    };
    // ---- a new volume is counted: the namespace holds nothing and has no limit ----
    let s0 = status(&mut vol);
    let empty = s0.0 && s0.1 == Some(VOL_BLOCKS as u64) && s0.2.is_some_and(|u| u > 0) && s0.3 == Some(0) && s0.4 == Some(0) && s0.5 == Some(0);
    // ---- the limit is the owner's to set ----
    let no = set_quota(&mut vol, 8);
    let s1 = status(&mut vol);
    let owner_only = no.0 == 0 && uint(&no, 7, 0) == Some(5) && s1.5 == Some(0);
    let own = engine_ask(&mut vol, b"u\x01", NOW);
    let q8 = set_quota(&mut vol, 8);
    let s2 = status(&mut vol);
    let set = own.1 == 0 && own.2[1] == 1 && fine(&q8) && uint(&q8, 5, 1) == Some(8) && uint(&q8, 5, 0).is_some_and(|g| g > 0) && s2.5 == Some(8);
    // ---- one object of one 4-block chunk, under the limit: taken, and counted ----
    // The bulk buffer keeps the chunk's bytes for every PUT_CHUNK of this row (no other command writes it).
    let mut filled = true;
    for off in (0..CHUNK).step_by(1024) {
        let mut m = [0u8; 5 + 1024];
        m[0] = b'B';
        m[1..5].copy_from_slice(&(off as u32).to_le_bytes());
        for (k, b) in m[5..].iter_mut().enumerate() {
            *b = ((off + k) as u8).wrapping_mul(29) ^ ((off + k) >> 8) as u8;
        }
        let mut a = [0u8; PKT_MAX];
        let got = raw_ask(&mut vol, &m, NOW, &mut a);
        filled &= got == 13 && a[0] == b'B' && a[1..5] == [0; 4] && a[5..13] == ((off + 1024) as u64).to_le_bytes();
    }
    // BEGIN_PUT of `object` -> (transfer, token, its length)
    let begin = |vol: &mut RamVol, object: u64| {
        let b = call(vol, 0x20, 0, &mut |w| {
            w.map(3);
            for (k, v) in [(0, object), (1, 1), (2, 0)] {
                w.uint(k);
                w.uint(v);
            }
        });
        let mut token = [0u8; 64];
        let tlen = match field(&b.1[..b.2], 5, 1) {
            Some(Item::Bytes(t)) if t.len() <= 64 => {
                token[..t.len()].copy_from_slice(t);
                t.len()
            }
            _ => 0,
        };
        (if fine(&b) && tlen > 0 { uint(&b, 5, 0) } else { None }, token, tlen)
    };
    let put_chunk = |vol: &mut RamVol, t: &(Option<u64>, [u8; 64], usize)| {
        call(vol, 0x21, CHUNK as u32, &mut |w| {
            w.map(3);
            w.uint(0);
            w.uint(t.0.unwrap_or(u64::MAX));
            w.uint(1);
            w.bytes(&t.1[..t.2]);
            w.uint(2);
            w.uint(0);
        })
    };
    let hash_of = |p: &(u32, [u8; PKT_MAX], usize)| -> [u8; 32] {
        let mut o = [0u8; 32];
        if let Some(Item::Bytes(b)) = field(&p.1[..p.2], 5, 1) {
            if b.len() == 32 {
                o.copy_from_slice(b);
            }
        }
        o
    };
    let commit = |vol: &mut RamVol, t: &(Option<u64>, [u8; 64], usize), hash: &[u8; 32], object: u64| {
        call(vol, 0x22, 0, &mut |w| {
            w.map(6);
            w.uint(0);
            w.uint(t.0.unwrap_or(u64::MAX));
            w.uint(1);
            w.bytes(&t.1[..t.2]);
            w.uint(2);
            w.array(1);
            w.bytes(hash);
            w.uint(3);
            w.bytes(b"quota gate");
            w.uint(4);
            w.uint(object);
            w.uint(5);
            w.uint(0);
        })
    };
    let t1 = begin(&mut vol, 21);
    let p1 = put_chunk(&mut vol, &t1);
    let h1 = hash_of(&p1);
    let c1 = commit(&mut vol, &t1, &h1, 21);
    let s3 = status(&mut vol);
    let live1 = s3.3.unwrap_or(0);
    // its chunk and at least its record, and no more than the limit it was taken under; no snapshot, nothing held
    let under = filled && t1.0.is_some() && fine(&p1) && h1 != [0; 32] && fine(&c1) && uint(&c1, 5, 0) == Some(21) && s3.0 && live1 > 4 && live1 <= 8 && s3.4 == Some(0);
    // ---- a limit two blocks above what the namespace holds: a second 4-block chunk is refused with QUOTA ----
    let tight = live1 + 2;
    let q_tight = set_quota(&mut vol, tight);
    let w0 = engine_ask(&mut vol, b"u", NOW);
    let t2 = begin(&mut vol, 22);
    let over = put_chunk(&mut vol, &t2);
    let w1 = engine_ask(&mut vol, b"u", NOW);
    let s4 = status(&mut vol);
    // refused with the limit as the detail; the node walked once to count anew before it refused (the wait is set
    // from then, 15 minutes); what the namespace holds did not change
    let refused = fine(&q_tight) && t2.0.is_some() && over.0 == 0 && uint(&over, 7, 0) == Some(21) && uint(&over, 7, 1) == Some(tight) && field(&over.1[..over.2], 5, 0).is_none()
        && w0.2[2] == 0 && w1.2[2] == NOW / 1000 + 900 && w1.2[0] == 1 && s4.3 == Some(live1) && s4.5 == Some(tight);
    // ---- the limit raised: the same chunk of the same transfer is taken, and the object committed ----
    let wide = live1 + 16;
    let q_wide = set_quota(&mut vol, wide);
    let p2 = put_chunk(&mut vol, &t2);
    let h2 = hash_of(&p2);
    let c2 = commit(&mut vol, &t2, &h2, 22);
    let s5 = status(&mut vol);
    let live2 = s5.3.unwrap_or(0);
    let raised = fine(&q_wide) && fine(&p2) && h2 == h1 && fine(&c2) && uint(&c2, 5, 0) == Some(22) && s5.0 && live2 >= live1 + 4 && live2 <= wide && s5.4 == Some(0) && s5.5 == Some(wide);
    // ---- the service restarts and opens the volume (the other mount path): the numbers and the limit are the volume's ----
    let _ = engine_ask(&mut vol, b"P", NOW);
    let opened = engine_ask(&mut vol, b"a", NOW);
    let u2 = engine_ask(&mut vol, b"u", NOW);
    let s6 = status(&mut vol);
    let no2 = set_quota(&mut vol, 0);
    let kept = opened.1 == 0 && u2.1 == 0 && u2.2[0] == 1 && u2.2[1] == 0 && s6.0 && s6.3 == Some(live2) && s6.4 == Some(0) && s6.5 == Some(wide) && uint(&no2, 7, 0) == Some(5);
    host().wall = wall0;
    let stack = stack_high_water();
    let stack_ok = stack > 0 && stack <= STACK_SIZE * 3 / 4;
    let guards = RamVol::mem()[..VOL_BASE * BLOCK].iter().all(|b| *b == GUARD) && RamVol::mem()[(VOL_BASE + VOL_BLOCKS) * BLOCK..].iter().all(|b| *b == GUARD);
    let pass = mounted && empty && owner_only && set && under && refused && raised && kept && stack_ok && guards;
    arch_aarch64::_print(format_args!(
        " [P-stor-quota] {} — the namespace quota in the EL0 service (hpsf Fs::keep_use at every mount, 12 KiB of the service's static memory; TEST identity, bench datagrams): a formatted volume is counted, the test device is not the owner, no recount wait={} | GET_STORAGE_STATUS answers keys 4 to 6 on the new volume: live 0, held 0, no limit ({} blocks, {} used)={} | SET_QUOTA from a device that is not the owner is denied (code 5) and sets nothing={} | made the owner (bench `u`), SET_QUOTA 8 blocks is answered with the limit and its commit, and key 6 says 8={} | an object of one 4-block chunk under the limit is taken and counted (live {} of 8, held 0)={} | limit {}: a second 4-block chunk is refused QUOTA (code 21) with the limit as detail, after one walk that counted anew (recount wait {} s), live unchanged={} | limit {}: the same chunk of the same transfer is taken and committed (live {})={} | after a service restart and open the volume is counted, live and limit are the volume's, the test device is not the owner again={} | the service's stack, deepest since load: {} of {} bytes, at most three quarters={} | guard blocks untouched={}\n",
        if pass { "PASS" } else { "FAIL" }, mounted, s0.1.unwrap_or(0), s0.2.unwrap_or(0), empty, owner_only, set, live1, under, tight, w1.2[2], refused, wide, live2, raised, kept, stack, STACK_SIZE, stack_ok, guards
    ));
    pass
}
