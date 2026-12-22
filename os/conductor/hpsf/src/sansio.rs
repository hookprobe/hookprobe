// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The engine without I/O of its own: a block cache and a queue of requests, served by an event loop.
//!
//! On the device the storage engine never calls a disk (`docs/storage/kernel-interface-requirements.md`,
//! section 4, agreed with the kernel's owners on 2026-12-08). [`CacheDev`] is the [`BlockDev`] it runs on there:
//!
//! - **A read** is served from the cache. A block that is not there is noted as missing and the read answers
//!   [`IoError::Pending`]; [`Fs::run`](crate::Fs::run) then undoes the operation, the event loop reads the
//!   missing blocks ([`CacheDev::missing`], [`CacheDev::fill`]) and runs the operation again.
//! - **A write** goes into the cache and onto the queue ([`CacheDev::next_request`]); it never waits.
//! - **A flush** is a barrier on the queue: the event loop must complete every write before it, then flush the
//!   device, then go on. The flush that confirms a commit carries the commit's generation, and
//!   [`CacheDev::durable`] says which commit the device has confirmed. **A commit is acknowledged to a client only
//!   when `durable` has reached it** (ADR 0082), not when [`Fs::commit`](crate::Fs::commit) returns.
//!
//! The cache and the queue are memory the caller gives; nothing is allocated. The cache must hold the blocks one
//! operation reads (a block it wrote may be evicted: the queue answers a read of it until the event loop has written
//! it), or the operation cannot complete ([`IoError::Device`], or no progress). It need not hold the trees: the
//! surveys of `attach` and `reclaim` resume where they stopped. 32 blocks complete every operation of the tests.
//!
//! Requests are executed in queue order, so the device sees exactly the writes and flushes the engine would have
//! made on a synchronous device: `tests/sansio.rs` checks this event for event, which carries every result of the
//! crash harness over to this form.
use crate::{Block, BlockDev, IoError, BLOCK};

/// One block of cache.
#[derive(Clone)]
pub struct Slot {
    block: u64,
    /// When the slot was last used, on the cache's clock: the slot used longest ago is evicted first.
    used: u64,
    /// The operation that last used it: a slot the running operation used is not evicted while it runs.
    op: u64,
    /// The operation that last wrote it: if that operation is undone, the slot is dropped (a root slot is written
    /// in place, and the device still holds the older root).
    written: u64,
    data: Block,
}

impl Default for Slot {
    fn default() -> Self {
        Self { block: u64::MAX, used: 0, op: 0, written: 0, data: [0u8; BLOCK] }
    }
}

/// One request for the event loop.
#[derive(Clone)]
pub struct Entry {
    /// `u64::MAX` for a flush.
    block: u64,
    /// For a flush: the commit it confirms, or 0.
    generation: u64,
    data: Block,
}

impl Default for Entry {
    fn default() -> Self {
        Self { block: u64::MAX, generation: 0, data: [0u8; BLOCK] }
    }
}

/// What the event loop is asked to do next.
#[derive(Debug, PartialEq, Eq)]
pub enum Request<'a> {
    Write(u64, &'a Block),
    /// Complete every earlier write, then flush the device. `Some(g)`: this flush makes commit `g` durable.
    Flush(Option<u64>),
}

/// Blocks one operation may find missing before it is undone: the one it stops at, and what it hinted before
/// ([`BlockDev::want`], at most [`READ_AHEAD`]).
const MISSING: usize = 17;

/// Blocks the engine hints at once ([`BlockDev::want`]): one fewer than the missing list holds, so the block an operation
/// stops at always has room on the list. A step of a chunk read ([`crate::object::STAGE_STEP`] blocks) fits.
pub const READ_AHEAD: usize = MISSING - 1;
const _: () = assert!(READ_AHEAD >= crate::object::STAGE_STEP);

/// Blocks the event loop could not read, remembered at once ([`CacheDev::fail`]).
const FAILED: usize = 8;

pub struct CacheDev<'c> {
    blocks: u64,
    slots: &'c mut [Slot],
    queue: &'c mut [Entry],
    /// Requests issued (`head`) and queued (`tail`), counted from the start; the queue holds `tail - head`.
    head: usize,
    tail: usize,
    op: u64,
    /// Counts every use of a slot (for eviction).
    clock: u64,
    missing: [u64; MISSING],
    nmissing: usize,
    /// Blocks the event loop could not read, and what the device answered, oldest first.
    /// The third field: an [`IoError::Unavailable`] was answered to the running operation.
    failed: [(u64, IoError, bool); FAILED],
    nfailed: usize,
    durable: u64,
    /// Operations undone because of a miss or a full queue: for tests and for tuning the cache.
    pub retries: u64,
    /// Reads the cache could not answer (each became a block for the event loop to read).
    pub misses: u64,
    /// Whether hints ([`BlockDev::want`]) go on the missing list: on by default; off only to measure what they save.
    read_ahead: bool,
}

impl<'c> CacheDev<'c> {
    /// A device of `blocks` blocks, with `slots` of cache and a queue of `queue` requests.
    pub fn new(blocks: u64, slots: &'c mut [Slot], queue: &'c mut [Entry]) -> Self {
        Self { blocks, slots, queue, head: 0, tail: 0, op: 1, clock: 0, missing: [0; MISSING], nmissing: 0, failed: [(u64::MAX, IoError::Device, false); FAILED], nfailed: 0, durable: 0, retries: 0, misses: 0, read_ahead: true }
    }

    /// The blocks the last undone operation needed: read each and give it to [`CacheDev::fill`].
    pub fn missing(&self) -> &[u64] {
        self.missing.get(..self.nmissing).unwrap_or(&[])
    }

    fn slot_of(&self, n: u64) -> Option<usize> {
        self.slots.iter().position(|s| s.block == n)
    }

    /// A slot for block `n`: its own, an empty one, one the running operation wrote, or the one used longest ago.
    /// During an operation (`in_op`), a slot that operation read is not taken (it may read it again, and it would
    /// miss); one it wrote may be, and is taken first, because the queue still holds that block until the event loop
    /// has written it ([`CacheDev::queued`]).
    /// Between operations any slot may be taken.
    fn slot_for(&mut self, n: u64, in_op: bool) -> Option<usize> {
        if let Some(i) = self.slot_of(n) {
            return Some(i);
        }
        let op = self.op;
        // Within an operation, a slot it wrote goes first (the queue still answers for it), so its writes do not
        // evict the blocks the event loop just read in for it; otherwise an operation that writes more than the
        // cache holds before reading those blocks would miss them on every run.
        let i = self.slots.iter().enumerate().filter(|(_, s)| !in_op || s.op < op || s.written == op).min_by_key(|(_, s)| (s.block != u64::MAX, !(in_op && s.written == op), s.used)).map(|(i, _)| i)?;
        if let Some(s) = self.slots.get_mut(i) {
            s.block = n;
        }
        Some(i)
    }

    /// Mark slot `i` used now, by the running operation.
    fn touch(&mut self, i: usize) {
        self.clock += 1;
        let (clock, op) = (self.clock, self.op);
        if let Some(s) = self.slots.get_mut(i) {
            s.used = clock;
            s.op = op;
        }
    }

    /// The event loop could not read block `n`: the device answered `e`. The next read of it answers `e` too, in
    /// place of [`IoError::Pending`]:
    /// - [`IoError::Device`] (the device says the block cannot be read) is answered to every read until the block
    ///   is written, filled or forgotten, so an operation run again sees the same damage;
    /// - [`IoError::Unavailable`] (no answer) is answered to every read of the operation that first reads the
    ///   block, and forgotten when the next operation starts, so the next run reads the device again. (Answered
    ///   only once, an operation that took the block's second copy and read the block again later was told to
    ///   wait for it, and an event loop whose device stayed away was asked for the block without end; found
    ///   2026-12-22.)
    ///
    /// At most [`FAILED`] blocks are remembered; the oldest is dropped first (a read of it then misses again).
    pub fn fail(&mut self, n: u64, e: IoError) {
        self.forget_missing(n);
        self.drop_failed(n);
        if self.nfailed == FAILED {
            self.failed.copy_within(1.., 0);
            self.nfailed -= 1;
        }
        if let Some(f) = self.failed.get_mut(self.nfailed) {
            *f = (n, e, false);
            self.nfailed += 1;
        }
    }

    /// What the event loop recorded for block `n` ([`CacheDev::fail`]). An [`IoError::Unavailable`] is marked as
    /// answered: it goes when the next operation starts ([`BlockDev::checkpoint`]).
    fn failure(&mut self, n: u64) -> Option<IoError> {
        let f = self.failed.iter_mut().take(self.nfailed).find(|f| f.0 == n)?;
        if f.1 == IoError::Unavailable {
            f.2 = true;
        }
        Some(f.1)
    }

    /// Take off every failure for which `gone` holds, keeping the rest in order.
    fn drop_failures(&mut self, gone: impl Fn(&(u64, IoError, bool)) -> bool) {
        let mut k = 0;
        for i in 0..self.nfailed {
            let f = self.failed.get(i).copied().unwrap_or((u64::MAX, IoError::Device, false));
            if !gone(&f) {
                if let Some(d) = self.failed.get_mut(k) {
                    *d = f;
                }
                k += 1;
            }
        }
        self.nfailed = k;
    }

    fn drop_failed(&mut self, n: u64) {
        self.drop_failures(|f| f.0 == n);
    }

    /// The event loop read block `n`: keep it. Blocks already in the cache are not replaced (the cache may hold
    /// writes the device has not seen yet).
    pub fn fill(&mut self, n: u64, data: &Block) {
        self.drop_failed(n);
        if self.slot_of(n).is_some() {
            return;
        }
        if let Some(i) = self.slot_for(n, false) {
            self.touch(i);
            if let Some(s) = self.slots.get_mut(i) {
                s.data = *data;
                s.written = 0;
            }
        }
        self.forget_missing(n);
    }

    /// Take `n` off the missing list, keeping the rest in order.
    fn forget_missing(&mut self, n: u64) {
        let mut k = 0;
        for i in 0..self.nmissing {
            let m = self.missing.get(i).copied().unwrap_or(n);
            if m != n {
                if let Some(d) = self.missing.get_mut(k) {
                    *d = m;
                }
                k += 1;
            }
        }
        self.nmissing = k;
    }

    /// The next request, if any. It stays first until [`CacheDev::done`].
    pub fn next_request(&self) -> Option<Request<'_>> {
        if self.head == self.tail {
            return None;
        }
        let e = self.queue.get(self.head % self.queue.len())?;
        Some(if e.block == u64::MAX { Request::Flush((e.generation != 0).then_some(e.generation)) } else { Request::Write(e.block, &e.data) })
    }

    /// The `i`-th request waiting (0 is [`CacheDev::next_request`]), so the event loop can hand the device several
    /// in one call (HomePods' ask on #1815, 2026-12-12). The queue does not change between two runs of an
    /// operation, so what this shows stays valid until [`CacheDev::done`] takes it off. They are carried out in
    /// order: call [`CacheDev::done`] once per request, first to last, as each completes; if one fails, stop
    /// there and send it and the rest again.
    pub fn request(&self, i: usize) -> Option<Request<'_>> {
        if i >= self.waiting() {
            return None;
        }
        let e = self.queue.get((self.head + i) % self.queue.len())?;
        Some(if e.block == u64::MAX { Request::Flush((e.generation != 0).then_some(e.generation)) } else { Request::Write(e.block, &e.data) })
    }

    /// Requests waiting for the device.
    pub fn waiting(&self) -> usize {
        self.tail - self.head
    }

    /// The first request is complete on the device.
    pub fn done(&mut self) {
        if self.head == self.tail {
            return;
        }
        if let Some(e) = self.queue.get(self.head % self.queue.len()) {
            if e.block == u64::MAX && e.generation > self.durable {
                self.durable = e.generation;
            }
        }
        self.head += 1;
    }

    /// Turn the read-ahead of hints on or off ([`BlockDev::want`]); on by default. For measurement.
    pub fn set_read_ahead(&mut self, on: bool) {
        self.read_ahead = on;
    }

    /// The newest commit the device has confirmed durable.
    pub fn durable(&self) -> u64 {
        self.durable
    }

    /// The newest queued write of block `n`, if the event loop has not taken it off the queue yet.
    fn queued(&self, n: u64) -> Option<&Block> {
        let len = self.queue.len();
        (self.head..self.tail).rev().filter_map(|i| self.queue.get(i % len)).find(|e| e.block == n).map(|e| &e.data)
    }

    fn push(&mut self, block: u64, generation: u64, data: Option<&Block>) -> Result<(), IoError> {
        if self.tail - self.head >= self.queue.len() {
            return Err(IoError::Pending);
        }
        let len = self.queue.len();
        let e = self.queue.get_mut(self.tail % len).ok_or(IoError::Device)?;
        e.block = block;
        e.generation = generation;
        if let Some(d) = data {
            e.data = *d;
        }
        self.tail += 1;
        Ok(())
    }
}

impl BlockDev for CacheDev<'_> {
    fn blocks(&self) -> u64 {
        self.blocks
    }

    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError> {
        if n >= self.blocks {
            return Err(IoError::Range);
        }
        if let Some(i) = self.slot_of(n) {
            self.touch(i);
            if let Some(s) = self.slots.get(i) {
                *out = s.data;
                return Ok(());
            }
        }
        // Evicted, but still on its way to the device: the queue has it.
        if let Some(d) = self.queued(n).copied() {
            *out = d;
            if let Some(i) = self.slot_for(n, true) {
                self.touch(i);
                let op = self.op;
                if let Some(s) = self.slots.get_mut(i) {
                    s.data = d;
                    s.written = op;
                }
            }
            return Ok(());
        }
        if let Some(e) = self.failure(n) {
            return Err(e);
        }
        self.misses += 1;
        if !self.missing().contains(&n) {
            if let Some(m) = self.missing.get_mut(self.nmissing) {
                *m = n;
                self.nmissing += 1;
            }
        }
        Err(IoError::Pending)
    }

    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError> {
        if n >= self.blocks {
            return Err(IoError::Range);
        }
        self.push(n, 0, Some(data))?;
        self.drop_failed(n);
        let i = self.slot_for(n, true).ok_or(IoError::Device)?;
        self.touch(i);
        if let Some(s) = self.slots.get_mut(i) {
            s.data = *data;
            s.written = self.op;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), IoError> {
        self.push(u64::MAX, 0, None)
    }

    /// Put `n` on the missing list, so the event loop reads it in the same round as the block the operation stops
    /// at: unless it is at hand (cached, queued), known bad, listed already, or the list has room only for that
    /// block. Not counted as a miss.
    fn want(&mut self, n: u64) {
        if !self.read_ahead || n >= self.blocks {
            return;
        }
        // At hand already: the operation says it will read it again, so it is not the next to go when the blocks
        // this round brings need room.
        if let Some(i) = self.slot_of(n) {
            self.touch(i);
            return;
        }
        if self.nmissing >= READ_AHEAD || self.queued(n).is_some() {
            return;
        }
        if self.failed.iter().take(self.nfailed).any(|f| f.0 == n) || self.missing().contains(&n) {
            return;
        }
        if let Some(m) = self.missing.get_mut(self.nmissing) {
            *m = n;
            self.nmissing += 1;
        }
    }

    fn peek(&mut self, n: u64, out: &mut Block) -> bool {
        if !self.read_ahead {
            return false;
        }
        match self.slot_of(n).and_then(|i| self.slots.get(i)) {
            Some(s) => {
                *out = s.data;
                true
            }
            None => false,
        }
    }

    fn flush_commit(&mut self, generation: u64) -> Result<(), IoError> {
        self.push(u64::MAX, generation, None)
    }

    fn checkpoint(&mut self) -> usize {
        // A new operation: its misses start empty, and what it uses is not evicted while it runs.
        self.op += 1;
        self.nmissing = 0;
        // A block that did not answer the last operation is asked of the device again.
        self.drop_failures(|f| f.1 == IoError::Unavailable && f.2);
        self.tail
    }

    fn forget(&mut self) {
        self.nfailed = 0;
        for s in self.slots.iter_mut() {
            s.block = u64::MAX;
            s.written = 0;
        }
    }

    fn rollback(&mut self, checkpoint: usize) {
        self.retries += 1;
        self.tail = checkpoint.max(self.head);
        // What the undone operation wrote is not on the device and never will be.
        let op = self.op;
        for s in self.slots.iter_mut().filter(|s| s.written == op) {
            s.block = u64::MAX;
            s.written = 0;
        }
    }
}
