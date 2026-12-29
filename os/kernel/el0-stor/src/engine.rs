// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The storage engine (`hpsf`, sans-IO) under the kernel's event loop: step 2 of the storage service work.
//!
//! The engine never calls a disk. It runs on `hpsf::sansio::CacheDev`: a read the cache cannot answer is noted as
//! missing and the operation is undone; a write and a flush are queued. Between two runs of an operation this
//! driver turns the head of that queue, or the first missing block, into ONE block request of the storage ABI,
//! and takes the completion in a later call (`done`). An operation is answered when it completes; a commit is
//! answered only when the device has confirmed it (`CacheDev::durable`, ADR 0082).
//!
//! Commands (first payload byte; the answer is the same byte, a status, then the values named):
//! - `f`: format the volume and open it -> generation.
//! - `a`: open what is on the volume -> generation.
//! - `p` key:u64 fill:u8: store one block of `fill` under `key` (part of the next commit).
//! - `g` key:u64 -> found:u8, the block's first byte, uniform:u8 (every byte equal).
//! - `c`: commit -> generation, the generation the device has confirmed.
//! - `q`: generation, confirmed generation, operations undone, cache misses (answered at once).
//! - `d` key:u64: remove the key (part of the next commit).
//! - `r`: reclaim (commits first if needed) -> used blocks, ledger valid:u8, dead runs waiting in the ledger.
//! - `l`: keep an allocation ledger from now on (`Fs::keep_ledger`; once per open) -> 1.
//! - `h`: hold changes to the tree and write a path at a time from now on (`Fs::keep_changes`; once per open) -> 1.
//! - `u` [owner:u8]: the count of blocks by namespace (`Fs::keep_use`, given at every open) -> counted:u8, the test
//!   device is the owner:u8, the core's recount wait (answered at once). With the byte: TEST ONLY, make the bench
//!   datagrams' test device the volume's owner (1) or not (0) until the next open, for the owner's `SET_QUOTA`.
//!
//! `!` with a status is sent when the device refused a write or a flush `WRITE_TRIES` times: the store is closed
//! and must be opened again (`a`).
use crate::{blk_buf, io, Out};
use core::mem::MaybeUninit;
use hal::storabi::*;
use hpsf::sansio::{CacheDev, Entry, Request, Slot};
use hpsf::{Fs, FsError, IoError, Space, BLOCK as FS_BLOCK};

const _: () = assert!(FS_BLOCK == BLOCK);
/// The engine's measured need (HPSF spec 11a): every operation completes with these.
const SLOTS: usize = 32;
const QUEUE: usize = 64;
/// The largest store this service opens: 262,144 blocks (1 GiB), one bit each (32 KiB of bitmap). A larger volume
/// is used up to here. It was 4096 blocks (16 MiB) until 2026-12-22, which a 16 MiB object could not fit; a store
/// formatted at that size on a larger volume does not open at this one (the root names its size) and is formatted
/// again.
const MAX_BLOCKS: u64 = 262_144;
/// Request ids of the engine (the exerciser's own jobs use small numbers).
pub const ID_BIT: u32 = 0x8000_0000;

static mut SLOT_MEM: MaybeUninit<[Slot; SLOTS]> = MaybeUninit::uninit();
static mut QUEUE_MEM: MaybeUninit<[Entry; QUEUE]> = MaybeUninit::uninit();
static mut BITMAP: [u64; (MAX_BLOCKS / 64) as usize] = [0; (MAX_BLOCKS / 64) as usize];
static mut NODE: [u8; BLOCK] = [0; BLOCK];
/// The allocation ledger's memory, the sizes the storage track suggests (sync file 2026-12-11): 64 KiB of events,
/// 96 KiB of dead runs, three blocks of scratch.
const LEDGER: usize = 4096;
static mut EVENTS: MaybeUninit<[hpsf::ledger::Event; LEDGER]> = MaybeUninit::uninit();
static mut DEAD: MaybeUninit<[hpsf::ledger::Dead; LEDGER]> = MaybeUninit::uninit();
static mut LEDGER_SCRATCH: [[u8; BLOCK]; 3] = [[0; BLOCK]; 3];
/// Changes to the tree the engine holds and writes a path at a time (`Fs::keep_changes`, the storage track's #2732):
/// two entries for each change held, so 32 changes. 2,560 bytes.
const CHANGES: usize = 64;
static mut HELD: MaybeUninit<[hpsf::tree::Change; CHANGES]> = MaybeUninit::uninit();
/// The blocks each namespace holds (`Fs::keep_use`, the storage track's namespace quota): about 12 KiB, built in
/// place by the const `Usage::new()` and never on the stack. Lent to the open store at every mount (`attach`), so
/// the engine counts from the first commit on and a limit set by `SET_QUOTA` is in force.
static mut USAGE: hpsf::quota::Usage = hpsf::quota::Usage::new();

#[derive(Clone, Copy, PartialEq)]
enum Op {
    None,
    /// Format wrote its blocks into the queue: answer when the device has them.
    Formatted,
    Open,
    Put(u64, u8),
    Get(u64),
    Commit,
    Delete(u64),
    Reclaim,
    /// The store was opened: forget every transfer, then give the command core a fresh start.
    Forget(u8, u64),
    /// One control message of the command core (`crate::hsp`).
    Hsp,
    /// The command core's housekeeping, on the service's own deadline (no client asked).
    Tick,
}

#[derive(Clone, Copy, PartialEq)]
enum Flight {
    None,
    /// Queued writes (and at most one flush, last) are out: `left` completions still to come, the first has
    /// request id `first`; `failed` holds the status of the first one the device did not take.
    Batch { first: u32, left: u8, taken: u8, failed: u32 },
    /// This many reads are out, all in one call; `Eng::reads` says which.
    Reads(u8),
}

struct Eng {
    fs: Option<Fs<'static, CacheDev<'static>>>,
    op: Op,
    who: Dgram,
    flight: Flight,
    next_id: u32,
    /// A commit of this generation is waiting for the device's confirmation (0: none).
    wait_durable: u64,
    /// Writes or flushes the device refused in a row; at `WRITE_TRIES` the store closes.
    write_fails: u32,
    /// The store closed on this block status: answered to whoever waits, by the next `pump`.
    closed: u32,
    /// The open store keeps a ledger (its memory is lent until the store is dropped).
    ledger: bool,
    /// The engine holds changes to the tree (`h`); cleared with the store.
    held: bool,
    /// The command core's answer waits for this commit: (answer length, bulk length, generation).
    hsp_wait: Option<(usize, usize, u64)>,
    /// The reads in flight: (request id, block); read `k` lands in block buffer `k`. Id 0: answered.
    reads: [(u32, u64); READS],
    /// When the command core is next ticked without a command (ms; `NO_DEADLINE`: no core), and how often it was.
    tick_at: u64,
    ticks: u32,
}
/// A write or a flush the device does not take is sent again this often. Then the store closes: what the engine
/// queued cannot reach the device, and nothing may be answered as if it had. The volume holds its last commit.
const WRITE_TRIES: u32 = 3;
/// Queued requests handed to the kernel in one call (one block buffer each; the ABI carries 32 requests).
const BATCH: usize = 16;
/// The command core is ticked this often when no command arrives (the kernel calls on the service's deadline).
const TICK_MS: u64 = 3_600_000;
/// Every block an undone operation missed is read in one call. The engine's list holds 17 since its read-ahead
/// (the sync file, 2026-12-12 evening); one block buffer each.
const READS: usize = 20;
const _: () = assert!(READS <= BLK_BUFS && READS <= REQ_MAX);
static mut ENG: Eng = Eng { fs: None, op: Op::None, who: crate::Z, flight: Flight::None, next_id: 1, wait_durable: 0, write_fails: 0, closed: 0, ledger: false, held: false, hsp_wait: None, reads: [(0, 0); READS], tick_at: NO_DEADLINE, ticks: 0 };

fn eng() -> &'static mut Eng {
    // SAFETY: one thread, one call at a time; no reference outlives the call.
    unsafe { &mut *core::ptr::addr_of_mut!(ENG) }
}

fn code(e: FsError) -> u32 {
    match e {
        FsError::Io(IoError::Range) => 1,
        FsError::Io(IoError::Device) => 2,
        FsError::Io(IoError::Unavailable) => 3,
        FsError::Io(_) => 4,
        FsError::NoRoot => 10,
        FsError::Corrupt => 11,
        FsError::Damaged => 12,
        FsError::Full => 13,
        _ => 20,
    }
}

fn answer(out: &mut Out, who: &Dgram, tag: u8, status: u32, vals: &[u64]) {
    if who.as_session().is_some() {
        // a session's device speaks HSP only: a bench status line has no place in it. Its request ends without an
        // answer (the store closed under it, or its commit was not confirmed), and the buffer is free again
        crate::link::answered(who, None, crate::now_ms(), out);
        return;
    }
    let mut m = [0u8; 5 + 8 * 4];
    m[0] = tag;
    m[1..5].copy_from_slice(&status.to_le_bytes());
    let n = vals.len().min(4);
    for (i, v) in vals.iter().take(n).enumerate() {
        m[5 + 8 * i..13 + 8 * i].copy_from_slice(&v.to_le_bytes());
    }
    out.send(who, &m[..5 + 8 * n]);
}

/// A cache over a volume of `blocks` blocks, in this service's own memory.
fn cache(blocks: u64) -> CacheDev<'static> {
    // SAFETY: the two arrays are written element by element before they are read (a whole array by value would
    // not fit the stack), and the engine that borrows them is dropped (`ENG.fs = None`) before they are reused.
    unsafe {
        let s = core::ptr::addr_of_mut!(SLOT_MEM) as *mut Slot;
        for i in 0..SLOTS {
            s.add(i).write(Slot::default());
        }
        let q = core::ptr::addr_of_mut!(QUEUE_MEM) as *mut Entry;
        for i in 0..QUEUE {
            q.add(i).write(Entry::default());
        }
        CacheDev::new(blocks, core::slice::from_raw_parts_mut(s, SLOTS), core::slice::from_raw_parts_mut(q, QUEUE))
    }
}

fn attach(dev: CacheDev<'static>) -> Result<Fs<'static, CacheDev<'static>>, FsError> {
    let words = Space::words(dev_blocks(&dev));
    // SAFETY: as for `cache`: the previous engine is gone before its bitmap and node block are lent again.
    let (bitmap, node) = unsafe {
        let all: &'static mut [u64; (MAX_BLOCKS / 64) as usize] = &mut *core::ptr::addr_of_mut!(BITMAP);
        (all.get_mut(..words).ok_or(FsError::Size)?, &mut *core::ptr::addr_of_mut!(NODE))
    };
    let mut fs = Fs::attach(dev, bitmap, node)?;
    // After the mount and before the first commit, on every mount there is (`f` and `a` both come here). The engine
    // reads the numbers from the root it opened, so what an earlier store left in the memory does not count.
    // SAFETY: as for the bitmap: the previous engine (the only other borrower) is gone before this one is made.
    fs.keep_use(unsafe { &mut *core::ptr::addr_of_mut!(USAGE) });
    Ok(fs)
}

fn dev_blocks(dev: &CacheDev<'static>) -> u64 {
    use hpsf::BlockDev as _;
    dev.blocks()
}

/// A datagram for the engine. True if the byte is one of its commands.
pub fn command(d: &Dgram, pl: &[u8], vol_blocks: u64, out: &mut Out) -> bool {
    let e = eng();
    let tag = pl.first().copied().unwrap_or(0);
    if !matches!(tag, b'f' | b'a' | b'p' | b'g' | b'c' | b'q' | b'd' | b'r' | b'l' | b'h' | b'H' | b'B' | b'D' | b'k' | b'u') {
        return false;
    }
    if tag == b'q' {
        let v = match e.fs.as_mut() {
            Some(fs) => {
                let g = fs.generation();
                let c = fs.dev_mut();
                [g, c.durable(), c.retries, c.misses]
            }
            None => [0; 4],
        };
        answer(out, d, b'q', if e.fs.is_some() { 0 } else { 20 }, &v);
        return true;
    }
    if tag == b'k' {
        answer(out, d, b'k', 0, &[e.ticks as u64, e.tick_at]);
        return true;
    }
    if tag == b'u' {
        if let (Some(&on), true) = (pl.get(1), crate::hsp::ready()) {
            crate::hsp::set_owner(on == 1);
        }
        let counted = e.fs.as_ref().is_some_and(|fs| fs.counted());
        answer(out, d, b'u', if e.fs.is_some() { 0 } else { 20 }, &[counted as u64, crate::hsp::owner() as u64, crate::hsp::recount_wait()]);
        return true;
    }
    if tag == b'D' {
        // the bulk answer of the last control message, in parts
        let (off, len) = (pl.get(1..5).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize), pl.get(5..7).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize));
        let mut m = [0u8; PKT_MAX];
        m[0] = b'D';
        match (off, len) {
            (Some(off), Some(len)) if len <= PKT_MAX - 9 => match crate::hsp::data(off, len) {
                Some(b) => {
                    m[5..9].copy_from_slice(&(off as u32).to_le_bytes());
                    m[9..9 + len].copy_from_slice(b);
                    out.send(d, &m[..9 + len]);
                }
                None => answer(out, d, tag, 1, &[]),
            },
            _ => answer(out, d, tag, 20, &[]),
        }
        return true;
    }
    if e.op != Op::None || e.flight != Flight::None || e.wait_durable != 0 || e.hsp_wait.is_some() {
        out.send(d, b"BUSY");
        return true;
    }
    if tag == b'B' {
        let off = pl.get(1..5).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
        match off.and_then(|off| crate::hsp::bulk(off, pl.get(5..).unwrap_or(&[]))) {
            Some(end) => answer(out, d, tag, 0, &[end as u64]),
            None => answer(out, d, tag, 1, &[]),
        }
        return true;
    }
    let key = |pl: &[u8]| pl.get(1..9).map(crate::le64);
    let blocks = vol_blocks.min(MAX_BLOCKS);
    e.who = *d;
    match tag {
        b'f' | b'a' => {
            e.fs = None;
            e.ledger = false;
            e.held = false;
            crate::hsp::close();
            e.tick_at = NO_DEADLINE;
            let mut dev = cache(blocks);
            if tag == b'f' {
                if let Err(err) = Fs::format(&mut dev) {
                    answer(out, d, tag, code(err), &[]);
                    return true;
                }
            }
            match attach(dev) {
                Ok(fs) => {
                    e.fs = Some(fs);
                    e.op = if tag == b'f' { Op::Formatted } else { Op::Open };
                }
                Err(err) => answer(out, d, tag, code(err), &[]),
            }
        }
        _ if e.fs.is_none() => answer(out, d, tag, 20, &[]),
        b'H' => {
            let data_len = pl.get(1..5).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
            match (data_len, pl.get(5..)) {
                (Some(n), Some(msg)) if crate::hsp::ready() && crate::hsp::set(msg, n) => {
                    crate::hsp::set_device(None);
                    e.op = Op::Hsp
                }
                _ if !crate::hsp::has_seed() => answer(out, d, tag, crate::hsp::NO_SEED, &[]),
                _ => answer(out, d, tag, 20, &[]),
            }
        }
        b'p' => match (key(pl), pl.get(9)) {
            (Some(k), Some(&fill)) => e.op = Op::Put(k, fill),
            _ => answer(out, d, tag, 20, &[]),
        },
        b'g' => match key(pl) {
            Some(k) => e.op = Op::Get(k),
            None => answer(out, d, tag, 20, &[]),
        },
        b'd' => match key(pl) {
            Some(k) => e.op = Op::Delete(k),
            None => answer(out, d, tag, 20, &[]),
        },
        b'r' => e.op = Op::Reclaim,
        b'l' => {
            if !e.ledger {
                if let Some(fs) = e.fs.as_mut() {
                    // SAFETY: as for `cache`: written element by element before use, and lent to this store only;
                    // `e.ledger` is cleared where the store is dropped for a new one.
                    unsafe {
                        let ev = core::ptr::addr_of_mut!(EVENTS) as *mut hpsf::ledger::Event;
                        let dd = core::ptr::addr_of_mut!(DEAD) as *mut hpsf::ledger::Dead;
                        for i in 0..LEDGER {
                            ev.add(i).write(Default::default());
                            dd.add(i).write(Default::default());
                        }
                        fs.keep_ledger(core::slice::from_raw_parts_mut(ev, LEDGER), core::slice::from_raw_parts_mut(dd, LEDGER), &mut *core::ptr::addr_of_mut!(LEDGER_SCRATCH));
                    }
                    e.ledger = true;
                }
            }
            answer(out, d, tag, 0, &[e.ledger as u64]);
        }
        b'h' => {
            if !e.held {
                if let Some(fs) = e.fs.as_mut() {
                    // SAFETY: as for the ledger: written element by element before use, lent to this store only;
                    // `e.held` is cleared where the store is dropped for a new one.
                    unsafe {
                        let ch = core::ptr::addr_of_mut!(HELD) as *mut hpsf::tree::Change;
                        for i in 0..CHANGES {
                            ch.add(i).write(Default::default());
                        }
                        fs.keep_changes(core::slice::from_raw_parts_mut(ch, CHANGES));
                    }
                    e.held = true;
                }
            }
            answer(out, d, tag, 0, &[e.held as u64]);
        }
        _ => e.op = Op::Commit,
    }
    true
}

/// The completion of one of the engine's requests in flight.
pub fn done(id: u32, status: u32) {
    let e = eng();
    let flight = core::mem::replace(&mut e.flight, Flight::None);
    match flight {
        Flight::None => {}
        Flight::Batch { first, left, mut taken, mut failed } => {
            // The kernel ran them in order and answers in order. Up to the first failure each one is off the
            // engine's queue; from there on nothing is: the failed one and the rest stay queued and go out again.
            if failed == 0 && id == ID_BIT | (first.wrapping_add(taken as u32) & !ID_BIT) {
                if status == BLK_OK {
                    if let Some(fs) = e.fs.as_mut() {
                        fs.dev_mut().done();
                    }
                    taken += 1;
                } else {
                    failed = status;
                }
            }
            if left > 1 {
                e.flight = Flight::Batch { first, left: left - 1, taken, failed };
                return;
            }
            if failed == 0 {
                e.write_fails = 0;
                return;
            }
            // A write or a flush the device did not take is sent again, a few times.
            e.write_fails += 1;
            if e.write_fails >= WRITE_TRIES {
                e.fs = None;
                e.ledger = false;
                e.closed = failed;
            }
        }
        Flight::Reads(left) => {
            // one of the reads of a call: the others are answered in this same call
            let Some(k) = e.reads.iter().position(|r| r.0 == id) else {
                e.flight = flight;
                return;
            };
            let n = e.reads[k].1;
            e.reads[k].0 = 0;
            if left > 1 {
                e.flight = Flight::Reads(left - 1);
            }
            let Some(fs) = e.fs.as_mut() else { return };
            let c = fs.dev_mut();
            match status {
                BLK_OK => {
                    let mut b = [0u8; BLOCK];
                    b.copy_from_slice(io(blk_buf(k), BLOCK));
                    c.fill(n, &b);
                }
                // only the medium's own answer is damage; everything else may be asked again
                BLK_DEVICE => c.fail(n, IoError::Device),
                _ => c.fail(n, IoError::Unavailable),
            }
        }
    }
}

/// Carry the engine on as far as this call allows. What the engine queued leaves `BATCH` requests at a time,
/// up to and including the first flush; the blocks an undone operation missed are read in one call.
pub fn pump(out: &mut Out, now_s: u64) {
    let e = eng();
    if e.closed != 0 {
        // the store closed under an operation or a commit: say so, once
        let status = if core::mem::take(&mut e.closed) == BLK_DEVICE { 2 } else { 3 };
        let waited = core::mem::replace(&mut e.op, Op::None) != Op::None;
        let hsp = e.hsp_wait.take().is_some();
        crate::hsp::close();
        e.tick_at = NO_DEADLINE;
        if waited || hsp || core::mem::take(&mut e.wait_durable) != 0 {
            answer(out, &e.who, b'!', status, &[]);
        }
        e.write_fails = 0;
    }
    for _ in 0..8 {
        if e.flight != Flight::None {
            return;
        }
        let Some(fs) = e.fs.as_mut() else { return };
        // 1. what the engine queued goes to the device first, in order: several in one call, a flush last
        let c = fs.dev_mut();
        let first = e.next_id;
        let mut n = 0usize;
        while n < BATCH {
            let id = ID_BIT | (first.wrapping_add(n as u32) & !ID_BIT);
            match c.request(n) {
                Some(Request::Write(lba, data)) => {
                    io(blk_buf(n), BLOCK).copy_from_slice(data);
                    out.submit(&BlkReq { id, op: OP_WRITE, buf: n as u8, count: 1, lba });
                    n += 1;
                }
                Some(Request::Flush(_)) => {
                    out.submit(&BlkReq { id, op: OP_FLUSH, buf: 0, count: 0, lba: 0 });
                    n += 1;
                    break;
                }
                None => break,
            }
        }
        if n > 0 {
            e.flight = Flight::Batch { first, left: n as u8, taken: 0, failed: 0 };
            e.next_id = first.wrapping_add(n as u32) & !ID_BIT;
            return;
        }
        // 2. then the blocks the undone operation needed, and those the engine says it will read next: all in one call
        let mut k = 0usize;
        for lba in c.missing().iter().copied().filter(|n| *n != u64::MAX).take(READS) {
            let id = ID_BIT | (first.wrapping_add(k as u32) & !ID_BIT);
            out.submit(&BlkReq { id, op: OP_READ, buf: k as u8, count: 1, lba });
            e.reads[k] = (id, lba);
            k += 1;
        }
        if k > 0 {
            e.flight = Flight::Reads(k as u8);
            e.next_id = first.wrapping_add(k as u32) & !ID_BIT;
            return;
        }
        // 3. the device has everything: a commit waiting for its confirmation, or the operation's next run
        if e.wait_durable != 0 {
            // nothing is queued and nothing is in flight: the device has confirmed every flush of that commit
            let g = core::mem::take(&mut e.wait_durable);
            answer(out, &e.who, b'c', 0, &[g, c.durable()]);
            continue;
        }
        if let Some((len, data, after)) = e.hsp_wait.take() {
            // as for a commit: the queue is empty, so every flush is confirmed; the answer may go
            if c.durable() >= after {
                send_hsp(out, &e.who, len, data);
            } else {
                answer(out, &e.who, b'H', 3, &[]);
            }
            continue;
        }
        if e.op == Op::Tick {
            if crate::hsp::tick(fs, now_s).is_ok() {
                e.op = Op::None;
                e.ticks = e.ticks.wrapping_add(1);
            }
            continue;
        }
        if e.op == Op::Hsp {
            match crate::hsp::run(fs, now_s) {
                // undone: the queue or the missing list says what the device must do first
                Err(hsp_core::Wait) => {}
                Ok(r) => {
                    e.op = Op::None;
                    if r.durable_after != 0 {
                        e.hsp_wait = Some((r.len, r.data, r.durable_after));
                    } else {
                        send_hsp(out, &e.who, r.len, r.data);
                    }
                }
            }
            continue;
        }
        let (op, who) = (e.op, e.who);
        let r: Result<(u8, [u64; 3]), FsError> = match op {
            Op::None | Op::Hsp | Op::Tick => return,
            Op::Forget(tag, g) => fs.run(|fs| fs.forget_transfers()).map(|()| (tag, [g, 0, 0])),
            Op::Formatted | Op::Open => fs.run(|fs| Ok(fs.generation())).map(|g| (if op == Op::Open { b'a' } else { b'f' }, [g, 0, 0])),
            Op::Put(k, fill) => fs.run(|fs| fs.put(k, &[fill; BLOCK])).map(|()| (b'p', [0; 3])),
            Op::Get(k) => {
                let mut b = [0u8; BLOCK];
                fs.run(|fs| fs.get(k, &mut b)).map(|found| (b'g', [found as u64, b[0] as u64, b.iter().all(|x| *x == b[0]) as u64]))
            }
            Op::Commit => fs.run(|fs| fs.commit().map(|()| fs.generation())).map(|g| (b'c', [g, 0, 0])),
            Op::Delete(k) => fs.run(|fs| fs.delete(k)).map(|()| (b'd', [0; 3])),
            Op::Reclaim => fs.run(|fs| fs.reclaim()).map(|()| (b'r', [fs.space().count(), fs.space().ledger_valid() as u64, fs.space().ledger_waiting() as u64])),
        };
        match r {
            // undone: the queue or the missing list says what the device must do first
            Err(FsError::Io(IoError::Pending)) => continue,
            Err(err) => {
                e.op = Op::None;
                let tag = match op {
                    Op::Formatted => b'f',
                    Op::Open => b'a',
                    Op::Forget(tag, _) => tag,
                    Op::Put(..) => b'p',
                    Op::Get(_) => b'g',
                    Op::Delete(_) => b'd',
                    Op::Reclaim => b'r',
                    _ => b'c',
                };
                answer(out, &who, tag, code(err), &[]);
                // what it queued before it failed (nothing, for a read) still goes to the device
                continue;
            }
            Ok((b'c', v)) => {
                // answered when the device has confirmed it, not when the engine returns
                e.op = Op::None;
                e.wait_durable = v[0];
            }
            Ok((_, v)) if matches!(op, Op::Formatted | Op::Open) => {
                // open: one more step before the answer (no transfer outlives a start)
                e.op = Op::Forget(if op == Op::Open { b'a' } else { b'f' }, v[0]);
            }
            Ok((tag, v)) => {
                if matches!(op, Op::Forget(..)) {
                    crate::hsp::open();
                    e.tick_at = if crate::hsp::ready() { now_s * 1000 + TICK_MS } else { NO_DEADLINE };
                }
                // answered now; the writes it queued leave in the next rounds (they are part of the next commit)
                e.op = Op::None;
                answer(out, &who, tag, 0, &v);
            }
        }
    }
}

/// A whole request from an HTP v2 session's link (`crate::link`): run it on the command core as that session's
/// device.
pub fn start_session(who: &Dgram, msg: &[u8], data: &[u8]) -> Start {
    let e = eng();
    if e.fs.is_none() || e.op != Op::None || e.flight != Flight::None || e.wait_durable != 0 || e.hsp_wait.is_some() || !crate::hsp::ready() {
        return Start::Later;
    }
    if !crate::hsp::set(msg, data.len()) || crate::hsp::bulk(0, data).is_none() {
        // larger than the command core takes: asking again would not change that
        return Start::Never;
    }
    crate::hsp::set_device(crate::link::device(who));
    e.who = *who;
    e.op = Op::Hsp;
    Start::Taken
}

/// What became of a session's request at the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    Taken,
    /// Not now (no store, no seed, or an operation under way): ask again.
    Later,
    /// Never: it is larger than the command core takes.
    Never,
}

/// The command core's answer: `H`, status 0, the length of its bulk answer, then its bytes; into the session's
/// link instead when the request came from a session.
fn send_hsp(out: &mut Out, who: &Dgram, len: usize, data: usize) {
    if who.as_session().is_some() {
        crate::link::answered(who, Some((len, data)), crate::now_ms(), out);
        return;
    }
    let mut m = [0u8; PKT_MAX];
    let a = crate::hsp::answer(len);
    m[0] = b'H';
    m[5..9].copy_from_slice(&(data as u32).to_le_bytes());
    m[9..9 + a.len()].copy_from_slice(a);
    out.send(who, &m[..9 + a.len()]);
}

/// When the service wants to be called with no event: the command core's next tick.
pub fn deadline() -> u64 {
    eng().tick_at
}

/// The service's own deadline passed: tick the command core, if nothing else is under way (else at the next call).
pub fn on_time(now_ms: u64) {
    let e = eng();
    if e.tick_at == NO_DEADLINE || now_ms < e.tick_at {
        return;
    }
    if e.fs.is_none() || !crate::hsp::ready() {
        e.tick_at = NO_DEADLINE;
        return;
    }
    if e.op == Op::None && e.flight == Flight::None && e.wait_durable == 0 && e.hsp_wait.is_none() {
        e.op = Op::Tick;
        e.tick_at = now_ms + TICK_MS;
    }
}
