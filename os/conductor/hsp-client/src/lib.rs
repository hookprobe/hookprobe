// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The client's side of HSP (`docs/storage/hsp-v1-spec.md`, section 6a), first slice.
//!
//! - [`Client`] writes requests; [`Answer`] reads what the node says.
//! - [`Listing`] reads a namespace's objects page by page; [`Client::delete_object`] and
//!   [`Client::storage_status`] write the two single requests, and [`deleted`] and [`status`] read their answers.
//! - [`index::Index`] is what the device remembers of a node between sessions, for the rollback checks.
//! - [`Upload`] and [`Download`] carry one object up or down as state machines: the caller sends what
//!   [`Step::Send`] gives and feeds the answer back. A chunk goes in parts no larger than the caller's window (the
//!   kernel's storage service takes 16 blocks of bulk data a command), and every chunk's SHA-256 is checked: on
//!   the way up against the hash the node answers, on the way down against the hash the node states and the one
//!   the caller expects.
//!
//! Sans-IO, `no_std`, no allocation, no `unsafe`.
//!
//! **The transfers encrypt nothing:** they send the bytes they are given. [`seal`] is a draft of the end-to-end
//! layer's object encryption (what to give them); it has had no cryptographic review. Keys' distribution, the
//! roster, revocation and recovery (`docs/storage/key-management.md`, sections 3 to 5) are not here.
#![no_std]
#![forbid(unsafe_code)]

pub mod index;
#[cfg(feature = "keys")]
pub mod keys;
#[cfg(feature = "seal")]
pub mod seal;

use hsp_wire::{Item, Limits, Reader, Writer};
use sha2::{Digest, Sha256};

/// The storage block: chunks and their parts are whole blocks.
pub const BLOCK: usize = 4096;
/// The objects that hold a device's own link (`keys::binding`), one device each: the node lets a device
/// write only the one whose low 16 bits are its own number's, and only a link that names it.
pub const LINK_FIRST: u32 = 0xFFFE_0000;
pub const LINK_LAST: u32 = 0xFFFE_FFFF;

/// The protocol version this client speaks.
pub const VERSION: u64 = 1;
/// The largest chunk, in blocks (4 MiB).
pub const MAX_CHUNK_BLOCKS: u32 = 1024;
/// Room a request needs besides its variable fields.
pub const REQUEST_MIN: usize = 128;

/// Message types (the same numbers as the node's; a test compares them).
pub mod msg {
    pub const LIST_OBJECTS: u64 = 0x10;
    pub const BEGIN_PUT: u64 = 0x20;
    pub const PUT_CHUNK: u64 = 0x21;
    pub const COMMIT_OBJECT: u64 = 0x22;
    pub const RESUME_TRANSFER: u64 = 0x23;
    pub const ABORT_TRANSFER: u64 = 0x24;
    pub const GET_OBJECT: u64 = 0x30;
    pub const DELETE_OBJECT: u64 = 0x31;
    pub const VERIFY_OBJECT: u64 = 0x32;
    pub const GET_STORAGE_STATUS: u64 = 0x40;
    pub const SET_QUOTA: u64 = 0x41;
    pub const SET_SCHEDULE: u64 = 0x42;
    pub const REMOVE_DEVICE: u64 = 0x43;
    pub const CREATE_SNAPSHOT: u64 = 0x50;
    pub const RESTORE_SNAPSHOT: u64 = 0x51;
    pub const LIST_SNAPSHOTS: u64 = 0x52;
    pub const DELETE_SNAPSHOT: u64 = 0x53;
}

/// The error codes this client acts on (the same numbers as the node's).
pub mod code {
    /// Too large. For a snapshot's lock: the detail is the latest time the node takes now.
    pub const TOO_LARGE: u64 = 12;
    pub const FULL: u64 = 13;
    pub const UNKNOWN_COMMAND: u64 = 3;
    pub const NOT_FOUND: u64 = 6;
    /// The object is not at the generation the request names: another device stored it. The detail is the one it is at.
    pub const CONFLICT: u64 = 7;
    /// The node knows no such transfer: it was idle too long, or the node started again.
    pub const BAD_TRANSFER: u64 = 9;
    pub const UNAVAILABLE: u64 = 15;
    pub const BUSY: u64 = 16;
    /// A snapshot of that number exists, and it is not the one asked for.
    pub const EXISTS: u64 = 17;
    /// The snapshot is locked; the detail is the time it is locked until.
    pub const LOCKED: u64 = 18;
    /// The node does not know the time, so a locked snapshot stays; the detail is the time it is locked until.
    pub const NO_CLOCK: u64 = 19;
    pub const OUT_OF_ORDER: u64 = 20;
    /// The namespace would hold more than the limit its owner set, counting what snapshots keep of what it
    /// deleted or replaced. The detail is the limit, in blocks. Deleting frees room only once no snapshot holds
    /// what was deleted.
    pub const QUOTA: u64 = 21;
    /// A snapshot schedule the node does not take; the detail is the least lock, in seconds, for that period.
    pub const BAD_SCHEDULE: u64 = 22;
}

/// What went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A buffer of the caller's is too small for the request or the part.
    Buffer,
    /// The answer is not a message of this protocol, or not the answer to the request that was sent.
    Answer,
    /// The node refused: its code and detail (`hsp-v1-spec.md`, the error table).
    Refused(u64, Option<u64>),
    /// A chunk's SHA-256 is not what it must be: the node's answer after an upload, or the bytes of a download.
    /// The chunk's index.
    Hash(u16),
    /// The object changed while it was read (another generation answered).
    Changed,
    /// The source or the sink gave a size that cannot be: a chunk of no blocks or more than [`MAX_CHUNK_BLOCKS`].
    Size,
    /// The commit has no manifest. The node would take the object, and no shell could ever open it. See
    /// [`Upload::pass_held`].
    NoManifest,
    /// The transfer is over (it finished or failed); nothing more to send.
    Over,
    /// The node answered from a root older than one this client has seen ([`Newest`]): the highest seen, and
    /// the one answered.
    Rollback { seen: u64, answered: u64 },
    /// The node answered an older generation of one object than this client knows of ([`Download::at_least`],
    /// [`not_older`]): the one known, and the one answered. Nothing of that answer is to be used.
    Stale { known: u64, answered: u64 },
}

/// One object's generation as the node answered it, against the one the caller's index holds for that object:
/// older is [`Error::Stale`]. For a list's entries; a download checks it by itself ([`Download::at_least`]).
///
/// - A generation only grows while an object lives: every replacement is `base + 1`.
/// - **An object deleted and stored again begins at 1.** The shell that deletes an object takes it out of its
///   index, so it holds no floor for it. A device that did not see the deletion gets `Stale` for the new
///   object: with the owner's signed checkpoints (not built) it could tell the two apart; until then it treats
///   `Stale` as "ask the owner", never as bytes to show.
pub fn not_older(known: u64, answered: u64) -> Result<(), Error> {
    if answered < known {
        return Err(Error::Stale { known, answered });
    }
    Ok(())
}

/// The newest root generation this client has seen from its node (`hsp-v1-spec.md`, section 9).
///
/// A node's root generation only ever grows: every commit, delete, snapshot and restore makes a higher one. A
/// node that answers from a lower one is serving an older state of the volume, and [`Newest::see`] refuses it.
///
/// - The caller gives it every root generation an answer carries: [`Status::root_generation`],
///   [`Page::root_generation`], and what [`deleted`], [`snapshot_gone`] and [`snapshot_restored`] return.
/// - **It must outlive the session.** The shell stores [`Newest::get`] with the node's identity and starts from
///   it again ([`Newest::from`]). A client that starts from 0 after every restart notices nothing.
/// - **What it does not catch:** a node that keeps its root generation growing while it serves an older version
///   of one object, and a first contact (nothing seen yet). The first needs the owner's signed checkpoints,
///   which are not built; until then a shell also keeps each object's generation in its index and gives it to
///   [`Download::at_least`] and [`not_older`], which refuse an older one. That covers the objects this device
///   has seen, not ones only another device has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Newest(u64);

impl Newest {
    /// Start from what was stored (0: this node was never seen).
    pub fn from(seen: u64) -> Self {
        Self(seen)
    }

    /// The highest root generation seen: what the shell stores.
    pub fn get(&self) -> u64 {
        self.0
    }

    /// A root generation the node answered. Lower than one seen before is [`Error::Rollback`], and nothing of
    /// that answer is to be used. Otherwise it is remembered.
    pub fn see(&mut self, root_generation: u64) -> Result<(), Error> {
        if root_generation < self.0 {
            return Err(Error::Rollback { seen: self.0, answered: root_generation });
        }
        self.0 = root_generation;
        Ok(())
    }
}

/// Writes requests: the namespace and the request numbers.
#[derive(Clone, Copy, Debug)]
pub struct Client {
    namespace: u8,
    next: u64,
    /// Reads and listings are of this snapshot, not of the current state ([`Client::in_snapshot`]).
    snapshot: Option<u8>,
}

impl Client {
    /// A client for `namespace` (1 to 255). Request numbers start at 1.
    pub fn new(namespace: u8) -> Self {
        Self { namespace, next: 1, snapshot: None }
    }

    /// The same client reading from snapshot `number` (0 to 63) as it was taken: [`Download`] fetches the
    /// object the snapshot holds, an older version or one since deleted, and [`Objects`] and [`Listing`] list
    /// what it holds. Nothing is restored, and nothing else this client writes is changed by it.
    ///
    /// An object from a snapshot is older than the device's index says by design: read it with a
    /// [`Download`] that has no floor ([`Download::at_least`]), into a place of its own.
    pub fn in_snapshot(mut self, number: u8) -> Self {
        self.snapshot = Some(number);
        self
    }

    /// The same client reading the current state again, after [`Client::in_snapshot`].
    pub fn now(mut self) -> Self {
        self.snapshot = None;
        self
    }

    /// A new request number.
    fn number(&mut self) -> u64 {
        let n = self.next;
        self.next += 1;
        n
    }

    /// Write the request `kind` with number `request` into `out`: `{0: version, 1: kind, 2: request, 3: namespace,
    /// 5: {fields}}`. `fields` writes the map of fields. The length written.
    pub fn write(&self, out: &mut [u8], kind: u64, request: u64, fields: &mut dyn FnMut(&mut Writer<'_>)) -> Result<usize, Error> {
        let mut w = Writer::new(out);
        w.map(5);
        for (k, v) in [(0, VERSION), (1, kind), (2, request), (3, u64::from(self.namespace))] {
            w.uint(k);
            w.uint(v);
        }
        w.uint(5);
        fields(&mut w);
        w.finish().map(<[u8]>::len).map_err(|_| Error::Buffer)
    }

    /// Write `DELETE_OBJECT` of `object` at generation `base` (the generation this client last saw: another is
    /// refused, so a delete never removes a version the client has not seen). The length, and the request's
    /// number for [`deleted`].
    pub fn delete_object(&mut self, out: &mut [u8], object: u32, base: u64) -> Result<(usize, u64), Error> {
        let request = self.number();
        let n = self.write(out, msg::DELETE_OBJECT, request, &mut |w| {
            w.map(2);
            for (k, v) in [(0, u64::from(object)), (1, base)] {
                w.uint(k);
                w.uint(v);
            }
        })?;
        Ok((n, request))
    }

    /// Write `GET_STORAGE_STATUS`. The length, and the request's number for [`status`].
    pub fn storage_status(&mut self, out: &mut [u8]) -> Result<(usize, u64), Error> {
        let request = self.number();
        Ok((self.write(out, msg::GET_STORAGE_STATUS, request, &mut |w| w.map(0))?, request))
    }

    /// Write `REMOVE_DEVICE`: the node closes every session of the device it knows by `device` and forgets its
    /// key. The node takes it from the owner only and never for the asking device itself. `NOT_FOUND`: it
    /// knows no such device (one removed before answers so too). The length, and the request's number for
    /// [`device_removed`].
    pub fn remove_device(&mut self, out: &mut [u8], device: u64) -> Result<(usize, u64), Error> {
        let request = self.number();
        let n = self.write(out, msg::REMOVE_DEVICE, request, &mut |w| {
            w.map(1);
            w.uint(0);
            w.uint(device);
        })?;
        Ok((n, request))
    }

    /// Write `SET_SCHEDULE`: the node takes a snapshot of the volume every `every` seconds, keeps `keep` of them
    /// and locks each for `lock` seconds. The node takes it from the owner only, and only within its ranges and
    /// above its floor (a lock of at least one period and seven days; never off). Locks that exist are not
    /// changed. The length, and the request's number for [`schedule_set`].
    pub fn set_schedule(&mut self, out: &mut [u8], every: u64, keep: u64, lock: u64) -> Result<(usize, u64), Error> {
        let request = self.number();
        let n = self.write(out, msg::SET_SCHEDULE, request, &mut |w| {
            w.map(3);
            for (k, v) in [(0, every), (1, keep), (2, lock)] {
                w.uint(k);
                w.uint(v);
            }
        })?;
        Ok((n, request))
    }

    /// Write `SET_QUOTA`: this client's namespace may hold `blocks` blocks of [`BLOCK`] bytes (0: no limit),
    /// counting what snapshots keep of it. The node takes it from the owner only. A limit below what the namespace
    /// holds removes nothing: it only refuses what would add. The length, and the request's number for
    /// [`quota_set`].
    pub fn set_quota(&mut self, out: &mut [u8], blocks: u64) -> Result<(usize, u64), Error> {
        let request = self.number();
        let n = self.write(out, msg::SET_QUOTA, request, &mut |w| {
            w.map(1);
            w.uint(0);
            w.uint(blocks);
        })?;
        Ok((n, request))
    }

    /// Write `CREATE_SNAPSHOT`: snapshot `number` (0 to 31; the higher numbers are the node's own) of the whole
    /// volume, locked until `lock_until` (wall-clock seconds since 1970; 0: not locked), with `label` (at most
    /// [`LABEL_MAX`] bytes, stored as given: seal it if it says anything). The length, and the request's number
    /// for [`snapshot_made`].
    ///
    /// **A lock cannot be taken back by any device.** Until that time the snapshot's blocks stay in use.
    ///
    /// The node bounds a device's lock: one further ahead than 30 days of the node's clock is refused
    /// ([`code::TOO_LARGE`], the detail is the latest time it takes now), and while the node does not know the
    /// time any lock is refused ([`code::NO_CLOCK`]; send it again later, or take the snapshot unlocked).
    ///
    /// Sent again after a lost answer, the same request is answered again. Another lock or label on a number
    /// that is taken is refused ([`code::EXISTS`]).
    pub fn create_snapshot(&mut self, out: &mut [u8], number: u8, lock_until: u64, label: &[u8]) -> Result<(usize, u64), Error> {
        let request = self.number();
        let n = self.write(out, msg::CREATE_SNAPSHOT, request, &mut |w| {
            w.map(3);
            for (k, v) in [(0, u64::from(number)), (1, lock_until)] {
                w.uint(k);
                w.uint(v);
            }
            w.uint(2);
            w.bytes(label);
        })?;
        Ok((n, request))
    }

    /// Write `DELETE_SNAPSHOT` of `number`. The length, and the request's number for [`snapshot_gone`]. A locked
    /// snapshot is refused ([`code::LOCKED`], or [`code::NO_CLOCK`] while the node does not know the time), with
    /// the time it is locked until.
    pub fn delete_snapshot(&mut self, out: &mut [u8], number: u8) -> Result<(usize, u64), Error> {
        self.one_number(out, msg::DELETE_SNAPSHOT, number)
    }

    /// Write `RESTORE_SNAPSHOT` of `number`: **every namespace of the volume goes back to what it was then**,
    /// and what was written since is lost unless another snapshot holds it. The node takes it from the owner
    /// only. The length, and the request's number for [`snapshot_restored`].
    pub fn restore_snapshot(&mut self, out: &mut [u8], number: u8) -> Result<(usize, u64), Error> {
        self.one_number(out, msg::RESTORE_SNAPSHOT, number)
    }

    fn one_number(&mut self, out: &mut [u8], kind: u64, number: u8) -> Result<(usize, u64), Error> {
        let request = self.number();
        let n = self.write(out, kind, request, &mut |w| {
            w.map(1);
            w.uint(0);
            w.uint(u64::from(number));
        })?;
        Ok((n, request))
    }
}

/// What one answer of a [`Verify`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checked {
    /// The chunks before `next` that were asked for are good on the node's disk; more follow.
    More { next: u16 },
    /// The chunk of this index is damaged: its hash fails, or the device cannot read a block of it. The check
    /// goes on after it.
    Damaged(u16),
    /// The check reached the object's end, at this generation.
    Done { generation: u64 },
}

/// Has the node read an object again and check every chunk against its hash (`VERIFY_OBJECT`). Nothing of the
/// object is sent. A command reads about 16 MiB, so a large object takes several: [`Verify::next`] writes the
/// request, [`Verify::answer`] reads what it found, until `next` gives `None`.
///
/// - It is the node's word about its own disk: what the node stores, not that the bytes are the owner's. Only
///   reading the object and opening it ([`seal::Opening`]) shows that.
/// - It names every damaged chunk and repairs none. An object with a damaged chunk is put again, from the
///   client's own copy.
/// - `UNAVAILABLE` and `BUSY` are [`Error::Refused`] and leave the check where it is: the same request goes
///   again. Any other refusal ends it, and so does [`Error::Changed`] (the object was written meanwhile).
pub struct Verify {
    client: Client,
    object: u32,
    first: Option<u16>,
    request: Option<u64>,
    generation: Option<u64>,
}

impl Verify {
    /// A check of `object`, from its first chunk.
    pub fn new(client: Client, object: u32) -> Self {
        Self { client, object, first: Some(0), request: None, generation: None }
    }

    /// The client, with its request numbers moved on.
    pub fn client(&self) -> Client {
        self.client
    }

    /// The next request, written into `msg`; `None` when the check is over. Asked again without an answer, it
    /// writes the same request with the same number.
    pub fn next(&mut self, msg: &mut [u8]) -> Result<Option<usize>, Error> {
        let Some(first) = self.first else { return Ok(None) };
        let request = match self.request {
            Some(n) => n,
            None => {
                let n = self.client.number();
                self.request = Some(n);
                n
            }
        };
        let object = self.object;
        let n = self.client.write(msg, msg::VERIFY_OBJECT, request, &mut |w| {
            w.map(2);
            for (k, v) in [(0, u64::from(object)), (1, u64::from(first))] {
                w.uint(k);
                w.uint(v);
            }
        })?;
        Ok(Some(n))
    }

    /// The node's answer.
    pub fn answer(&mut self, answer: &[u8]) -> Result<Checked, Error> {
        let a = Answer::parse(answer)?;
        let Some(first) = self.first else { return Err(Error::Over) };
        if a.request.is_none() || a.request != self.request {
            return Err(Error::Answer);
        }
        if let Some((c, d)) = a.refused() {
            if !matches!(c, code::UNAVAILABLE | code::BUSY) {
                self.first = None;
            }
            return Err(Error::Refused(c, d));
        }
        let item = |key| a.field(key).and_then(|mut r| r.next_item());
        let index = |i: Item<'_>| match i {
            Item::Null => Ok(None),
            Item::Uint(n) => u16::try_from(n).map(Some).map_err(|_| Error::Answer),
            _ => Err(Error::Answer),
        };
        let generation = a.uint(0).ok_or(Error::Answer)?;
        let next = index(item(1).ok_or(Error::Answer)?)?;
        let damaged = index(item(2).ok_or(Error::Answer)?)?;
        if self.generation.is_some_and(|g| g != generation) {
            self.first = None;
            return Err(Error::Changed);
        }
        self.generation = Some(generation);
        self.request = None;
        let (to, said) = match (damaged, next) {
            // A damaged chunk before the one asked for, or a check that does not move on, would never end.
            (Some(d), _) if d < first => return Err(Error::Answer),
            (Some(d), _) => (d.checked_add(1), Checked::Damaged(d)),
            (None, Some(n)) if n <= first => return Err(Error::Answer),
            (None, Some(n)) => (Some(n), Checked::More { next: n }),
            (None, None) => (None, Checked::Done { generation }),
        };
        self.first = to;
        Ok(said)
    }
}

/// The longest label of a snapshot.
pub const LABEL_MAX: usize = 512;

/// A snapshot: the state of the whole volume at one root generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot<'a> {
    /// 0 to 31 are devices' numbers; 32 to 63 are the node's own, taken on its schedule.
    pub number: u8,
    /// The root generation it holds.
    pub generation: u64,
    /// Wall-clock seconds since 1970 until which no device can delete it (0: not locked).
    pub lock_until: u64,
    /// As it was given when the snapshot was taken. The node's own carry a mark and the period, not text.
    pub label: &'a [u8],
}

impl Snapshot<'_> {
    /// When the node says it took this snapshot (wall-clock seconds), if it is one of the node's own: number
    /// 32 or above, which no device can create, and the node's label (`hp-schd2` and the time, or the older
    /// `hp-sched` and a day number). `None` for a device's snapshot, whatever its label says.
    pub fn taken(&self) -> Option<u64> {
        if self.number < 32 {
            return None;
        }
        let (mark, n) = self.label.split_at_checked(8)?;
        let n = u64::from_le_bytes(n.try_into().ok()?);
        match mark {
            b"hp-schd2" => Some(n),
            b"hp-sched" => Some(n.saturating_mul(86_400)),
            _ => None,
        }
    }
}

/// Read the answer to [`Client::create_snapshot`]: the root generation the snapshot holds.
pub fn snapshot_made(answer: &[u8], request: u64) -> Result<u64, Error> {
    accepted(answer, request)?.uint(1).ok_or(Error::Answer)
}

/// Read the answer to [`Client::delete_snapshot`]: the root generation in which it is gone. A snapshot that was
/// not there is gone too.
pub fn snapshot_gone(answer: &[u8], request: u64) -> Result<u64, Error> {
    accepted(answer, request)?.uint(0).ok_or(Error::Answer)
}

/// Read the answer to [`Client::restore_snapshot`]: the new root generation. Every generation number this
/// client kept (objects' bases, a listing) is from before the restore: list again.
pub fn snapshot_restored(answer: &[u8], request: u64) -> Result<u64, Error> {
    accepted(answer, request)?.uint(0).ok_or(Error::Answer)
}

/// Read the answer to [`Client::set_quota`]: the root generation the limit is in force from.
pub fn quota_set(answer: &[u8], request: u64) -> Result<u64, Error> {
    accepted(answer, request)?.uint(0).ok_or(Error::Answer)
}

/// Read the answer to [`Client::remove_device`]: the device is out. Its number, as the node gives it back.
pub fn device_removed(answer: &[u8], request: u64) -> Result<u64, Error> {
    accepted(answer, request)?.uint(0).ok_or(Error::Answer)
}

/// The answer to `SET_SCHEDULE`: the root generation that holds the schedule.
pub fn schedule_set(answer: &[u8], request: u64) -> Result<u64, Error> {
    accepted(answer, request)?.uint(0).ok_or(Error::Answer)
}

/// The node's snapshot schedule, as its status answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// A snapshot every `every` seconds, `keep` kept, each locked for `lock` seconds.
    pub every: u64,
    pub keep: u64,
    pub lock: u64,
    /// When the owner set it (wall-clock seconds) and how many times it has been set; `None`: the owner never
    /// set one, and this is the node's own. A count that has grown is a change, from whichever device.
    pub set: Option<(u64, u64)>,
    /// The last period went without a snapshot: every number of the node's was held by a locked one.
    pub skipped: bool,
}

/// A page of the volume's snapshots, in the order of their numbers. Iterate it for the snapshots.
pub struct SnapshotPage<'a> {
    entries: Reader<'a>,
    left: u64,
    /// No page follows.
    pub last: bool,
}

impl<'a> Iterator for SnapshotPage<'a> {
    type Item = Snapshot<'a>;
    fn next(&mut self) -> Option<Snapshot<'a>> {
        self.left = self.left.checked_sub(1)?;
        let r = &mut self.entries;
        let (Some(Item::Array(4)), Some(Item::Uint(number)), Some(Item::Uint(generation)), Some(Item::Uint(lock_until)), Some(Item::Bytes(label))) = (r.next_item(), r.next_item(), r.next_item(), r.next_item(), r.next_item()) else {
            // Not the shape of an entry: the page ends here.
            self.left = 0;
            return None;
        };
        // A number no snapshot has: the page ends here too.
        let Ok(number) = u8::try_from(number) else {
            self.left = 0;
            return None;
        };
        Some(Snapshot { number, generation, lock_until, label })
    }
}

/// The volume's snapshots, page by page (`LIST_SNAPSHOTS`), as [`Listing`] does objects: [`Snapshots::next`]
/// writes the request for the next page, [`Snapshots::answer`] reads it.
///
/// `UNAVAILABLE` and `BUSY` are [`Error::Refused`] and leave the listing where it is: the same request goes
/// again. Any other refusal ends it.
pub struct Snapshots {
    pager: Pager,
}

impl Snapshots {
    /// Every snapshot of the volume, the node's own too.
    pub fn new(client: Client) -> Self {
        Self { pager: Pager::new(client, 0) }
    }

    /// The client, with its request numbers moved on.
    pub fn client(&self) -> Client {
        self.pager.client
    }

    /// The request for the next page, written into `msg`; `None` after the last page. Asked again without an
    /// answer, it writes the same request with the same number.
    pub fn next(&mut self, msg: &mut [u8]) -> Result<Option<usize>, Error> {
        self.pager.next(msg, msg::LIST_SNAPSHOTS)
    }

    /// The node's answer: the page.
    pub fn answer<'a>(&mut self, answer: &'a [u8]) -> Result<SnapshotPage<'a>, Error> {
        let (_, entries, left, last) = self.pager.answer(answer)?;
        Ok(SnapshotPage { entries, left, last })
    }
}

/// A list asked page by page: where it is, and the request that is out.
struct Pager {
    client: Client,
    cursor: Option<u64>,
    request: Option<u64>,
}

impl Pager {
    fn new(client: Client, from: u64) -> Self {
        Self { client, cursor: Some(from), request: None }
    }

    fn next(&mut self, msg: &mut [u8], kind: u64) -> Result<Option<usize>, Error> {
        let Some(cursor) = self.cursor else { return Ok(None) };
        let request = match self.request {
            Some(n) => n,
            None => {
                let n = self.client.number();
                self.request = Some(n);
                n
            }
        };
        let snapshot = self.client.snapshot.filter(|_| kind == msg::LIST_OBJECTS);
        let n = self.client.write(msg, kind, request, &mut |w| {
            w.map(1 + u64::from(snapshot.is_some()));
            w.uint(0);
            w.uint(cursor);
            if let Some(s) = snapshot {
                w.uint(2);
                w.uint(u64::from(s));
            }
        })?;
        Ok(Some(n))
    }

    /// The answer, the entries (after their array's head), how many, and whether the page is the last.
    fn answer<'a>(&mut self, answer: &'a [u8]) -> Result<(Answer<'a>, Reader<'a>, u64, bool), Error> {
        let a = Answer::parse(answer)?;
        if a.request.is_none() || a.request != self.request || self.cursor.is_none() {
            return Err(Error::Answer);
        }
        if let Some((c, d)) = a.refused() {
            if !matches!(c, code::UNAVAILABLE | code::BUSY) {
                self.cursor = None;
            }
            return Err(Error::Refused(c, d));
        }
        let mut entries = a.field(0).ok_or(Error::Answer)?;
        let Some(Item::Array(left)) = entries.next_item() else { return Err(Error::Answer) };
        let next = match a.field(1).and_then(|mut r| r.next_item()) {
            Some(Item::Null) => None,
            // A cursor that does not move on would list the same page for ever.
            Some(Item::Uint(c)) => Some(Some(c).filter(|c| Some(*c) > self.cursor).ok_or(Error::Answer)?),
            _ => return Err(Error::Answer),
        };
        (self.cursor, self.request) = (next, None);
        Ok((a, entries, left, next.is_none()))
    }
}

/// The answer to request `request`, if it is one and the node did not refuse.
fn accepted(answer: &[u8], request: u64) -> Result<Answer<'_>, Error> {
    let a = Answer::parse(answer)?;
    if a.request != Some(request) {
        return Err(Error::Answer);
    }
    match a.refused() {
        Some((c, d)) => Err(Error::Refused(c, d)),
        None => Ok(a),
    }
}

/// Read the answer to [`Client::delete_object`]: the root generation in which the object is gone.
pub fn deleted(answer: &[u8], request: u64) -> Result<u64, Error> {
    accepted(answer, request)?.uint(0).ok_or(Error::Answer)
}

/// What the node says of its volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub root_generation: u64,
    /// The volume's size and what is in use, in blocks of [`BLOCK`] bytes. In use counts everything the volume
    /// holds: other namespaces, snapshots and the engine's own blocks too.
    pub blocks: u64,
    pub used: u64,
    /// The state of a second copy (0: there is none).
    pub secondary: u64,
    /// This client's namespace: the blocks its objects take now, and the blocks only snapshots still hold of
    /// what it deleted or replaced. `None`: the volume does not count them (and enforces no limit). The second
    /// number is right or too high: the node brings it down when it next walks the volume.
    pub mine: Option<(u64, u64)>,
    /// The namespace's limit in blocks (0: none), for the two numbers of `mine` and its unfinished uploads together.
    pub limit: u64,
    /// The node's own snapshots; `None`: it takes none, or it is a node from before it said.
    pub schedule: Option<Schedule>,
    /// The number the node knows this device by (what [`Client::remove_device`] names). `None`: a node from
    /// before it said.
    pub device: Option<u64>,
}

/// Read the answer to [`Client::storage_status`].
pub fn status(answer: &[u8], request: u64) -> Result<Status, Error> {
    let a = accepted(answer, request)?;
    let (Some(root_generation), Some(blocks), Some(used), Some(secondary)) = (a.uint(0), a.uint(1), a.uint(2), a.uint(3)) else { return Err(Error::Answer) };
    // A node from before the quota answers none of these three.
    let mine = a.uint(4).zip(a.uint(5));
    let schedule = match (a.uint(7), a.uint(8), a.uint(9)) {
        (Some(every), Some(keep), Some(lock)) => Some(Schedule { every, keep, lock, set: a.uint(10).zip(a.uint(11)), skipped: a.uint(12) == Some(1) }),
        _ => None,
    };
    Ok(Status { root_generation, blocks, used, secondary, mine, limit: a.uint(6).unwrap_or(0), schedule, device: a.uint(13) })
}

/// One object of a list page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub object: u32,
    pub generation: u64,
    pub chunks: u16,
    /// Its stored manifest, as the client that wrote it sealed it.
    pub manifest: &'a [u8],
}

/// A page of a namespace's objects, in the order of their numbers. Iterate it for the entries.
pub struct Page<'a> {
    entries: Reader<'a>,
    left: u64,
    /// The root generation the page was read in. Pages of one listing may differ in it: the namespace can change
    /// between them, and a listing is then not one consistent view.
    pub root_generation: u64,
    /// No page follows.
    pub last: bool,
}

impl<'a> Iterator for Page<'a> {
    type Item = Entry<'a>;
    fn next(&mut self) -> Option<Entry<'a>> {
        self.left = self.left.checked_sub(1)?;
        let r = &mut self.entries;
        let (Some(Item::Array(4)), Some(Item::Uint(object)), Some(Item::Uint(generation)), Some(Item::Uint(chunks)), Some(Item::Bytes(manifest))) = (r.next_item(), r.next_item(), r.next_item(), r.next_item(), r.next_item()) else {
            // Not the shape of an entry: the page ends here.
            self.left = 0;
            return None;
        };
        // A number or a count no object has: the page ends here too, and stays ended.
        let (Ok(object), Ok(chunks)) = (u32::try_from(object), u16::try_from(chunks)) else {
            self.left = 0;
            return None;
        };
        Some(Entry { object, generation, chunks, manifest })
    }
}

/// A namespace's objects, page by page (`LIST_OBJECTS`): [`Listing::next`] writes the request for the next page,
/// [`Listing::answer`] reads it. A page holds what the node's answer buffer does, at most 8 objects.
///
/// `UNAVAILABLE` and `BUSY` are [`Error::Refused`] and leave the listing where it is: the same request goes
/// again. Any other refusal ends it.
pub struct Listing {
    pager: Pager,
}

impl Listing {
    /// A listing from object number `from` on (0: all).
    pub fn new(client: Client, from: u32) -> Self {
        Self { pager: Pager::new(client, u64::from(from)) }
    }

    /// The client, with its request numbers moved on.
    pub fn client(&self) -> Client {
        self.pager.client
    }

    /// The request for the next page, written into `msg`; `None` after the last page. Asked again without an
    /// answer, it writes the same request with the same number.
    pub fn next(&mut self, msg: &mut [u8]) -> Result<Option<usize>, Error> {
        self.pager.next(msg, msg::LIST_OBJECTS)
    }

    /// The node's answer: the page.
    pub fn answer<'a>(&mut self, answer: &'a [u8]) -> Result<Page<'a>, Error> {
        let (a, entries, left, last) = self.pager.answer(answer)?;
        Ok(Page { entries, left, root_generation: a.uint(2).ok_or(Error::Answer)?, last })
    }
}

/// What a listing says of one object against the caller's index ([`Audit`]). An object the index holds at the
/// generation listed is not reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    /// Listed, and not in the index: another device stored it, or this is a first listing.
    New { object: u32, generation: u64 },
    /// Listed at a higher generation than the index holds: another device replaced it.
    Newer { object: u32, known: u64, answered: u64 },
    /// Listed at a lower generation than the index holds: an older version, or an object deleted and stored
    /// again ([`not_older`]). Nothing of this object is to be shown before the owner was asked.
    Stale { object: u32, known: u64, answered: u64 },
    /// In the index, and not listed: another device deleted it, or the node withholds it. The list alone
    /// cannot tell the two apart.
    Gone { object: u32, known: u64 },
}

/// A whole listing checked against the caller's index in one pass, with no download: every object the index
/// holds is found at its generation or newer, or reported.
///
/// - `known` is the index: `(object, generation)`, in the order of the object numbers, each object once.
///   [`Audit::new`] refuses another order.
/// - The caller gives it every page ([`Audit::page`]) and then ends it ([`Audit::end`]). A listing that began
///   at object number `from` is checked against the index from `from` on.
/// - **It needs one view.** A listing whose pages were read in different root generations ([`Audit::moved`])
///   can miss an object stored behind the cursor and report nothing wrong; the caller lists again.
/// - It keeps nothing but its place: no allocation, any number of objects.
/// - What it cannot say is what [`not_older`] cannot: whether `Stale` and `Gone` are the node's doing or
///   another device's. That needs the owner's signed checkpoints, which are not built.
pub struct Audit<'k> {
    known: &'k [(u32, u64)],
    last: Option<u32>,
    root: Option<u64>,
    moved: bool,
}

impl<'k> Audit<'k> {
    /// An audit of a listing from object number `from` on (0: all) against `known`. `None`: `known` is not in
    /// the order of its object numbers, or names an object twice.
    pub fn new(known: &'k [(u32, u64)], from: u32) -> Option<Self> {
        if !known.windows(2).all(|w| w[0].0 < w[1].0) {
            return None;
        }
        let known = &known[known.partition_point(|k| k.0 < from)..];
        Some(Self { known, last: None, root: None, moved: false })
    }

    /// A page of the listing: `found` is called for every object that is not as the index holds it, in the
    /// order of the object numbers. A page whose objects are not in that order is [`Error::Answer`], and the
    /// audit is over: the node's list cannot be checked.
    pub fn page(&mut self, page: Page<'_>, found: &mut dyn FnMut(Finding)) -> Result<(), Error> {
        if self.root.is_some_and(|r| r != page.root_generation) {
            self.moved = true;
        }
        self.root = Some(page.root_generation);
        for e in page {
            if self.last.is_some_and(|l| e.object <= l) {
                self.known = &[];
                return Err(Error::Answer);
            }
            self.last = Some(e.object);
            self.gone(e.object, found);
            match self.known.first() {
                Some(&(object, known)) if object == e.object => {
                    self.known = &self.known[1..];
                    match e.generation.cmp(&known) {
                        core::cmp::Ordering::Less => found(Finding::Stale { object, known, answered: e.generation }),
                        core::cmp::Ordering::Greater => found(Finding::Newer { object, known, answered: e.generation }),
                        core::cmp::Ordering::Equal => {}
                    }
                }
                _ => found(Finding::New { object: e.object, generation: e.generation }),
            }
        }
        Ok(())
    }

    /// After the last page: what the index holds and the listing never named.
    pub fn end(&mut self, found: &mut dyn FnMut(Finding)) {
        self.gone(u32::MAX, found);
        if let Some(&(object, known)) = self.known.first() {
            found(Finding::Gone { object, known });
            self.known = &[];
        }
    }

    /// The pages were read in more than one root generation: the listing was not one view, and the findings
    /// may be short. List again.
    pub fn moved(&self) -> bool {
        self.moved
    }

    /// Everything the index holds below `object` was passed over by the listing.
    fn gone(&mut self, object: u32, found: &mut dyn FnMut(Finding)) {
        while let Some(&(o, known)) = self.known.first().filter(|k| k.0 < object) {
            found(Finding::Gone { object: o, known });
            self.known = &self.known[1..];
        }
    }
}

/// An answer: what it answers, and its fields or the node's refusal.
#[derive(Clone, Copy, Debug)]
pub struct Answer<'a> {
    pub kind: Option<u64>,
    pub request: Option<u64>,
    /// The answer's fields (a map, read with [`Answer::uint`] and [`Answer::bytes`]), if the node did not refuse.
    fields: Option<&'a [u8]>,
    refused: Option<(u64, Option<u64>)>,
}

impl<'a> Answer<'a> {
    /// Read an answer. [`Error::Answer`] if it is not one.
    pub fn parse(msg: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(msg, &Limits::CONTROL).map_err(|_| Error::Answer)?;
        let Some(Item::Map(n)) = r.next_item() else { return Err(Error::Answer) };
        let mut a = Answer { kind: None, request: None, fields: None, refused: None };
        let mut version = None;
        for _ in 0..n {
            let Some(Item::Uint(k)) = r.next_item() else { return Err(Error::Answer) };
            match k {
                0..=2 => {
                    let Some(Item::Uint(v)) = r.next_item() else { return Err(Error::Answer) };
                    match k {
                        0 => version = Some(v),
                        1 => a.kind = Some(v),
                        _ => a.request = Some(v),
                    }
                }
                5 => {
                    let from = r.position();
                    r.skip().ok_or(Error::Answer)?;
                    a.fields = msg.get(from..r.position());
                }
                7 => {
                    let Some(Item::Map(m)) = r.next_item() else { return Err(Error::Answer) };
                    let (mut c, mut d) = (None, None);
                    for _ in 0..m {
                        let (Some(Item::Uint(f)), Some(Item::Uint(v))) = (r.next_item(), r.next_item()) else { return Err(Error::Answer) };
                        match f {
                            0 => c = Some(v),
                            1 => d = Some(v),
                            _ => return Err(Error::Answer),
                        }
                    }
                    a.refused = Some((c.ok_or(Error::Answer)?, d));
                }
                _ => r.skip().ok_or(Error::Answer)?,
            }
        }
        if version != Some(VERSION) || (a.fields.is_none() && a.refused.is_none()) {
            return Err(Error::Answer);
        }
        Ok(a)
    }

    /// The node's refusal, if it refused: code and detail.
    pub fn refused(&self) -> Option<(u64, Option<u64>)> {
        self.refused
    }

    /// The value of field `key`, positioned at it.
    fn field(&self, key: u64) -> Option<Reader<'a>> {
        let mut r = Reader::new(self.fields?, &Limits::CONTROL).ok()?;
        let Some(Item::Map(n)) = r.next_item() else { return None };
        for _ in 0..n {
            let Some(Item::Uint(k)) = r.next_item() else { return None };
            if k == key {
                return Some(r);
            }
            r.skip()?;
        }
        None
    }

    /// Field `key`, an unsigned integer.
    pub fn uint(&self, key: u64) -> Option<u64> {
        match self.field(key)?.next_item()? {
            Item::Uint(v) => Some(v),
            _ => None,
        }
    }

    /// Field `key`, a byte string.
    pub fn bytes(&self, key: u64) -> Option<&'a [u8]> {
        match self.field(key)?.next_item()? {
            Item::Bytes(b) => Some(b),
            _ => None,
        }
    }
}

/// A request to send: the first `msg` bytes of the message buffer as the control message, with the first `bulk`
/// bytes of the bulk buffer as its data. Then give the node's answer to the transfer. Asked again without an
/// answer (the answer was lost), the same request is written again, with the same number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Send {
    pub msg: usize,
    pub bulk: usize,
}

/// Where an upload's chunks come from. A chunk is 1 to [`MAX_CHUNK_BLOCKS`] blocks.
pub trait Source {
    /// The length of chunk `index`, in blocks.
    fn blocks(&self, index: u16) -> u32;
    /// Read the blocks of chunk `index` from block `at` on into `out` (a whole number of blocks).
    fn read(&mut self, index: u16, at: u32, out: &mut [u8]);
}

/// A transfer token as the node gave it (at most 32 bytes).
#[derive(Clone, Copy, Debug)]
struct Token([u8; 32], usize);

impl Token {
    fn bytes(&self) -> &[u8] {
        self.0.get(..self.1).unwrap_or(&[])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Up {
    Begin,
    /// Asking the node which chunks of a transfer begun earlier are still missing.
    Resume,
    /// Sending chunk `index` from block `at`.
    Chunk(u16, u32),
    Commit,
    /// Giving the transfer up after the failure kept in `failed`.
    Abort,
    Over,
}

/// How an upload stands after an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// More to send: call [`Upload::next`].
    More,
    /// The object is committed, as this generation.
    Done { generation: u64 },
}

/// One object on its way up: `BEGIN_PUT`, every chunk in parts of at most `window` blocks, `COMMIT_OBJECT`.
///
/// - Each chunk's SHA-256 is computed as its parts are read, and compared with the hash the node answers for the
///   chunk: a difference is [`Error::Hash`], and the transfer is given up.
/// - `UNAVAILABLE` and `BUSY` send the same request again. `OUT_OF_ORDER`, or an answer that places the chunk
///   somewhere else than this client has it, begins the chunk again from its first block.
/// - Any other refusal gives the transfer up (`ABORT_TRANSFER`, so its place and space come back) and is then
///   the upload's error.
pub struct Upload<'h> {
    client: Client,
    object: u64,
    base: u64,
    window: u32,
    manifest: &'h [u8],
    /// One hash a chunk; its length is the number of chunks.
    hashes: &'h mut [[u8; 32]],
    state: Up,
    /// The number of the request under way, kept so that it is sent again with the same number.
    request: Option<u64>,
    transfer: u64,
    token: Token,
    /// The hash of the chunk under way, and the block it has been fed up to.
    hasher: Sha256,
    hashed: u32,
    failed: Option<Error>,
    /// A transfer taken up again: the chunks the node said are missing, as ranges, and the chunk up to which
    /// that list is whole (from there on the node is asked again).
    resumed: bool,
    missing: [(u16, u16); RANGES],
    ranges: usize,
    known: usize,
    /// The root generation the commit answered.
    root: Option<u64>,
}

/// The missing ranges an upload keeps from one `RESUME_TRANSFER` answer; past them it asks again.
const RANGES: usize = 16;

impl<'h> Upload<'h> {
    /// An upload of `object` as generation `base + 1` (`base` 0: it must not exist) with `manifest`, in chunks
    /// whose hashes go into `hashes` (one entry a chunk), in parts of at most `window` blocks.
    pub fn new(client: Client, object: u32, base: u64, window: u32, manifest: &'h [u8], hashes: &'h mut [[u8; 32]]) -> Self {
        Self { client, object: u64::from(object), base, window: window.max(1), manifest, hashes, state: Up::Begin, request: None, transfer: 0, token: Token([0; 32], 0), hasher: Sha256::new(), hashed: 0, failed: None, resumed: false, missing: [(0, 0); RANGES], ranges: 0, known: 0, root: None }
    }

    /// Take up again a transfer that an earlier `Upload` began (the client restarted, or the link was down for
    /// long): the same object, base, manifest and chunks, with the transfer and token [`Upload::transfer`] gave.
    ///
    /// - The node is asked which chunks are missing, and only those are sent.
    /// - The others are read from the source and hashed here, for the commit. If the source has changed since,
    ///   the commit is refused and the transfer given up.
    /// - **With object encryption, take a transfer up again only if the file is the same bytes.** A chunk sent
    ///   in part before and sealed again from other bytes puts two texts under one key ([`seal`], "one
    ///   content"). If the file may have changed, begin a new upload with a new object key. That its hash is
    ///   the old one is not enough: it may have been another text in between, and part of that was sent.
    /// - A transfer the node no longer has (it went idle, or was committed) is refused: begin a new upload.
    ///
    /// `None` if the token is longer than a token can be.
    #[allow(clippy::too_many_arguments)]
    pub fn resume(client: Client, object: u32, base: u64, window: u32, manifest: &'h [u8], hashes: &'h mut [[u8; 32]], transfer: u64, token: &[u8]) -> Option<Self> {
        let mut u = Self::new(client, object, base, window, manifest, hashes);
        u.token.0.get_mut(..token.len())?.copy_from_slice(token);
        u.token.1 = token.len();
        (u.transfer, u.resumed, u.state) = (transfer, true, Up::Resume);
        Some(u)
    }

    /// The root generation in which the object was committed, once the upload is [`Sent::Done`]: for
    /// [`Newest::see`] or [`index::Index::see`]. Without it a shell that stores would know only the roots its
    /// listings and status answers carried, all from before the commit. `None` before the commit, and if the
    /// node's answer did not state one.
    pub fn root(&self) -> Option<u64> {
        self.root
    }

    /// Whether the next request is the commit: every chunk is at the node. The last moment for
    /// [`Upload::set_manifest`]. An upload taken up again can have chunks left that the node holds already: call
    /// [`Upload::pass_held`] first, or the commit comes without this having said so.
    pub fn at_commit(&self) -> bool {
        self.state == Up::Commit
    }

    /// Give the manifest to commit with, in place of the one the upload was made with. For a manifest that is
    /// only known once every chunk has been read (one that holds a hash over them): make the upload with an
    /// empty manifest and set the real one when [`Upload::at_commit`] says so.
    pub fn set_manifest(&mut self, manifest: &'h [u8]) {
        self.manifest = manifest;
    }

    /// The transfer and its token, once the node has begun it: what [`Upload::resume`] needs. Keep them where a
    /// restart finds them. The token lets its holder write into this one transfer and nothing else.
    pub fn transfer(&self) -> Option<(u64, &[u8])> {
        (!matches!(self.state, Up::Begin) && self.token.1 > 0).then(|| (self.transfer, self.token.bytes()))
    }

    /// Whether chunk `index` is to be sent: always, except in a transfer taken up again where the node has it.
    fn wanted(&self, index: u16) -> bool {
        !self.resumed || self.missing.get(..self.ranges).unwrap_or(&[]).iter().any(|r| r.0 <= index && index < r.1)
    }

    /// Chunk `index` is next: begin it, or ask the node again where its list ended, or commit after the last.
    fn at_chunk(&mut self, index: usize) {
        match u16::try_from(index) {
            Ok(i) if index < self.hashes.len() && (!self.resumed || index < self.known) => self.chunk(i),
            Ok(_) if index < self.hashes.len() => {
                // The node's list ended here: it is asked again, and the upload goes on from this chunk.
                self.known = index;
                self.go(Up::Resume);
            }
            _ => self.go(Up::Commit),
        }
    }

    /// The client, with its request numbers moved on: for the next transfer.
    pub fn client(&self) -> Client {
        self.client
    }

    fn number(&mut self) -> u64 {
        match self.request {
            Some(n) => n,
            None => {
                let n = self.client.number();
                self.request = Some(n);
                n
            }
        }
    }

    /// Move to `state`, with a new request.
    fn go(&mut self, state: Up) {
        self.state = state;
        self.request = None;
    }

    /// Begin chunk `index` (again) from its first block.
    fn chunk(&mut self, index: u16) {
        self.hasher = Sha256::new();
        self.hashed = 0;
        self.go(Up::Chunk(index, 0));
    }

    /// Give the transfer up because of `e`: abort it at the node, then fail.
    fn fail(&mut self, e: Error) {
        self.failed = Some(e);
        self.go(Up::Abort);
    }

    /// Give the transfer up from the caller's side: the source is no longer the bytes that were being sent (a
    /// file written since). The next request aborts the transfer at the node, so its place and space come
    /// back, and the upload then ends with [`Error::Changed`]. Nothing is committed. Before the node has begun
    /// the transfer, and after the upload is over, it does nothing.
    pub fn give_up(&mut self) {
        if !matches!(self.state, Up::Begin | Up::Resume | Up::Abort | Up::Over) {
            self.fail(Error::Changed);
        }
    }

    /// In a transfer taken up again, the chunks the node has are read and hashed here and not sent: go past those
    /// that are next. If they are the last ones, the commit is next, and [`Upload::at_commit`] says so only after
    /// this. [`Upload::next`] does it too, but then it is too late for [`Upload::set_manifest`].
    pub fn pass_held(&mut self, src: &mut impl Source, bulk: &mut [u8]) -> Result<(), Error> {
        while let Up::Chunk(index, 0) = self.state {
            if self.wanted(index) {
                break;
            }
            let of = src.blocks(index);
            if of == 0 || of > MAX_CHUNK_BLOCKS {
                return Err(Error::Size);
            }
            let mut at = 0;
            while at < of {
                let blocks = (of - at).min(self.window);
                let data = bulk.get_mut(..blocks as usize * BLOCK).ok_or(Error::Buffer)?;
                src.read(index, at, data);
                self.hasher.update(&*data);
                at += blocks;
            }
            let ours: [u8; 32] = core::mem::take(&mut self.hasher).finalize().into();
            if let Some(h) = self.hashes.get_mut(usize::from(index)) {
                *h = ours;
            }
            self.at_chunk(usize::from(index) + 1);
        }
        Ok(())
    }

    /// The next request, written into `msg` and `bulk`. A commit without a manifest is [`Error::NoManifest`], and
    /// nothing of the upload changes: set it and ask again.
    pub fn next(&mut self, src: &mut impl Source, msg: &mut [u8], bulk: &mut [u8]) -> Result<Send, Error> {
        if self.state == Up::Over {
            return Err(self.failed.unwrap_or(Error::Over));
        }
        self.pass_held(src, bulk)?;
        if self.state == Up::Commit && self.manifest.is_empty() {
            return Err(Error::NoManifest);
        }
        let request = self.number();
        let (transfer, token) = (self.transfer, self.token);
        match self.state {
            Up::Resume => {
                let n = self.client.write(msg, msg::RESUME_TRANSFER, request, &mut |w| {
                    w.map(2);
                    w.uint(0);
                    w.uint(transfer);
                    w.uint(1);
                    w.bytes(token.bytes());
                })?;
                Ok(Send { msg: n, bulk: 0 })
            }
            Up::Begin => {
                let (object, chunks, base) = (self.object, self.hashes.len() as u64, self.base);
                let n = self.client.write(msg, msg::BEGIN_PUT, request, &mut |w| {
                    w.map(3);
                    for (k, v) in [(0, object), (1, chunks), (2, base)] {
                        w.uint(k);
                        w.uint(v);
                    }
                })?;
                Ok(Send { msg: n, bulk: 0 })
            }
            Up::Chunk(index, at) => {
                let of = src.blocks(index);
                if of == 0 || of > MAX_CHUNK_BLOCKS || at >= of {
                    return Err(Error::Size);
                }
                let blocks = (of - at).min(self.window);
                let data = bulk.get_mut(..blocks as usize * BLOCK).ok_or(Error::Buffer)?;
                src.read(index, at, data);
                // A part is hashed once, the first time it is read: sent again, it is the same bytes.
                if self.hashed == at {
                    self.hasher.update(&*data);
                    self.hashed = at + blocks;
                }
                let n = self.client.write(msg, msg::PUT_CHUNK, request, &mut |w| {
                    w.map(5);
                    w.uint(0);
                    w.uint(transfer);
                    w.uint(1);
                    w.bytes(token.bytes());
                    for (k, v) in [(2, u64::from(index)), (3, u64::from(of)), (4, u64::from(at))] {
                        w.uint(k);
                        w.uint(v);
                    }
                })?;
                Ok(Send { msg: n, bulk: blocks as usize * BLOCK })
            }
            Up::Commit => {
                let (object, base, hashes, manifest) = (self.object, self.base, &*self.hashes, self.manifest);
                let n = self.client.write(msg, msg::COMMIT_OBJECT, request, &mut |w| {
                    w.map(6);
                    w.uint(0);
                    w.uint(transfer);
                    w.uint(1);
                    w.bytes(token.bytes());
                    w.uint(2);
                    w.array(hashes.len() as u64);
                    for h in hashes {
                        w.bytes(h);
                    }
                    w.uint(3);
                    w.bytes(manifest);
                    w.uint(4);
                    w.uint(object);
                    w.uint(5);
                    w.uint(base);
                })?;
                Ok(Send { msg: n, bulk: 0 })
            }
            Up::Abort | Up::Over => {
                let n = self.client.write(msg, msg::ABORT_TRANSFER, request, &mut |w| {
                    w.map(2);
                    w.uint(0);
                    w.uint(transfer);
                    w.uint(1);
                    w.bytes(token.bytes());
                })?;
                Ok(Send { msg: n, bulk: 0 })
            }
        }
    }

    /// The node's answer to the request [`Upload::next`] wrote. An answer to another request is
    /// [`Error::Answer`] and changes nothing: send the request again.
    pub fn answer(&mut self, answer: &[u8]) -> Result<Sent, Error> {
        if self.state == Up::Over {
            return Err(self.failed.unwrap_or(Error::Over));
        }
        let a = Answer::parse(answer)?;
        if a.request.is_none() || a.request != self.request {
            return Err(Error::Answer);
        }
        if self.state == Up::Abort {
            // Whatever the node says to the abort, the upload ends with the failure that caused it.
            self.state = Up::Over;
            return Err(self.failed.unwrap_or(Error::Over));
        }
        if let Some((c, d)) = a.refused() {
            match (c, self.state) {
                (code::UNAVAILABLE | code::BUSY, _) => {}
                (code::OUT_OF_ORDER, Up::Chunk(index, _)) => self.chunk(index),
                (_, Up::Begin | Up::Resume) => {
                    // Nothing was begun, or the node does not have the transfer: there is nothing to abort.
                    self.failed = Some(Error::Refused(c, d));
                    self.state = Up::Over;
                    return Err(Error::Refused(c, d));
                }
                _ => self.fail(Error::Refused(c, d)),
            }
            return Ok(Sent::More);
        }
        match self.state {
            Up::Begin => {
                let (Some(t), Some(token)) = (a.uint(0), a.bytes(1)) else { return Err(Error::Answer) };
                let mut k = Token([0; 32], token.len());
                k.0.get_mut(..token.len()).ok_or(Error::Answer)?.copy_from_slice(token);
                (self.transfer, self.token) = (t, k);
                self.at_chunk(0);
            }
            Up::Resume => {
                // `[[from, to)…]`, in order, and whether the node had more to say than fitted.
                let mut r = a.field(0).ok_or(Error::Answer)?;
                let Some(Item::Array(n)) = r.next_item() else { return Err(Error::Answer) };
                let mut more = matches!(a.field(1).and_then(|mut r| r.next_item()), Some(Item::Bool(true)));
                self.ranges = 0;
                for _ in 0..n {
                    let (Some(Item::Array(2)), Some(Item::Uint(from)), Some(Item::Uint(to))) = (r.next_item(), r.next_item(), r.next_item()) else { return Err(Error::Answer) };
                    let (Ok(from), Ok(to)) = (u16::try_from(from), u16::try_from(to.min(u64::from(u16::MAX)))) else { return Err(Error::Answer) };
                    let Some(slot) = self.missing.get_mut(self.ranges) else {
                        more = true;
                        break;
                    };
                    *slot = (from, to);
                    self.ranges += 1;
                }
                // The list is whole up to the end of its last range, or to the end of the object.
                let from = self.known;
                self.known = match (more, self.missing.get(..self.ranges).and_then(<[_]>::last)) {
                    (true, Some(last)) => usize::from(last.1),
                    // More to say and nothing said: no way on.
                    (true, None) => return Err(Error::Answer),
                    (false, _) => self.hashes.len(),
                };
                if self.known <= from && from < self.hashes.len() {
                    // The node's list does not reach the chunk this client is at: it would never end.
                    return Err(Error::Answer);
                }
                self.at_chunk(from);
            }
            Up::Chunk(index, _) => {
                if a.uint(0) != Some(u64::from(index)) {
                    return Err(Error::Answer);
                }
                match (a.bytes(1), a.uint(2)) {
                    // The chunk is whole at the node: its hash there must be the hash of what was read here.
                    (Some(theirs), _) => {
                        let ours: [u8; 32] = core::mem::take(&mut self.hasher).finalize().into();
                        if theirs != ours {
                            self.fail(Error::Hash(index));
                            return Ok(Sent::More);
                        }
                        if let Some(h) = self.hashes.get_mut(usize::from(index)) {
                            *h = ours;
                        }
                        self.at_chunk(usize::from(index) + 1);
                    }
                    // Part of it: go on where the node is, if that is where this client is.
                    (None, Some(done)) if done == u64::from(self.hashed) => self.go(Up::Chunk(index, self.hashed)),
                    (None, Some(_)) => self.chunk(index),
                    (None, None) => return Err(Error::Answer),
                }
            }
            Up::Commit => {
                let generation = a.uint(1).ok_or(Error::Answer)?;
                self.root = a.uint(3);
                self.state = Up::Over;
                return Ok(Sent::Done { generation });
            }
            Up::Abort | Up::Over => {}
        }
        Ok(Sent::More)
    }
}

/// What a download got from an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Got<'a> {
    /// The object's record: its generation, its number of chunks and its manifest.
    Info { generation: u64, chunks: u16, manifest: &'a [u8] },
    /// The bulk data of this answer is chunk `index` from block `at` on. `last`: the chunk is whole and its
    /// SHA-256 is the one the node stated. Until then its bytes are unchecked: do not use them.
    Part { index: u16, at: u32, last: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Down {
    Info,
    Chunk(u16, u32),
    Over,
}

/// One object on its way down: its record, then every chunk in parts of at most `window` blocks.
///
/// - Each chunk's bytes are hashed as they arrive and compared with the hash the node states for the chunk:
///   a difference is [`Error::Hash`]. The chunk's bytes are then not to be used.
/// - Every answer must be of the generation the record named: another is [`Error::Changed`].
/// - `UNAVAILABLE` and `BUSY` send the same request again; any other refusal is the download's error.
/// - A download that stopped is taken up again from its first chunk not yet whole ([`Download::resume`]).
///
/// **What this check is worth:** it catches damage between the node's disk and this client. It does not show the
/// bytes are the ones the owner stored, because the hash comes from the same node. That is the end-to-end
/// layer's work (the manifest names the chunks under the owner's key), and it is not in this slice.
pub struct Download {
    client: Client,
    object: u64,
    window: u32,
    state: Down,
    request: Option<u64>,
    generation: u64,
    chunks: u16,
    hasher: Sha256,
    /// Taken up again: the first chunk to ask for, and the generation the object must still have.
    start: u16,
    expect: Option<u64>,
    /// The generation the caller's index holds: an older one is refused.
    floor: u64,
    /// Chunks from this one on are not asked for.
    end: u16,
}

impl Download {
    /// A download of `object`, in parts of at most `window` blocks.
    pub fn new(client: Client, object: u32, window: u32) -> Self {
        Self { client, object: u64::from(object), window: window.max(1), state: Down::Info, request: None, generation: 0, chunks: 0, hasher: Sha256::new(), start: 0, expect: None, floor: 0, end: u16::MAX }
    }

    /// A download taken up again: the record, then the chunks from `chunk` on. The caller has chunks
    /// `0..chunk` of `generation` whole (each ended with `last`), from the download that stopped.
    ///
    /// - If the object is no longer of that generation, the answer to the record is [`Error::Changed`]: what the
    ///   caller has is of another version, and the download starts anew.
    /// - With `chunk` equal to the object's number of chunks, only the record is read.
    /// - With object encryption, the chunks the caller has go into [`seal::Opening::held`], so the object is
    ///   still checked as a whole at the end.
    pub fn resume(client: Client, object: u32, window: u32, generation: u64, chunk: u16) -> Self {
        Self { start: chunk, expect: Some(generation), ..Self::new(client, object, window) }
    }

    /// Refuse an object older than `generation`, the one the caller's index holds for it: the record is then
    /// answered [`Error::Stale`] and no chunk is asked for. A node that serves an older version of one object
    /// while its root generation grows is caught here and not by [`Newest`].
    #[must_use]
    pub fn at_least(mut self, generation: u64) -> Self {
        self.floor = generation;
        self
    }

    /// Stop before chunk `end`: with [`Download::resume`] at chunk `first`, only chunks `first..end` are asked
    /// for, a part of the object. With `end` 0, only the record. An `end` past the object's last chunk is
    /// the object's end.
    ///
    /// A part is not the object: with object encryption each chunk still opens only as the chunk it was
    /// stored as ([`seal::Opening::part`]), but nothing says the chunks not asked for are there.
    #[must_use]
    pub fn until(mut self, end: u16) -> Self {
        self.end = end;
        self
    }

    /// The client, with its request numbers moved on.
    pub fn client(&self) -> Client {
        self.client
    }

    /// The next request, written into `msg`; `None` once every chunk has arrived.
    pub fn next(&mut self, msg: &mut [u8]) -> Result<Option<Send>, Error> {
        let request = match (self.state, self.request) {
            (Down::Over, _) => return Ok(None),
            (_, Some(n)) => n,
            (_, None) => {
                let n = self.client.number();
                self.request = Some(n);
                n
            }
        };
        let (object, window, snapshot) = (self.object, u64::from(self.window), self.client.snapshot);
        let from = |w: &mut Writer<'_>| {
            if let Some(s) = snapshot {
                w.uint(4);
                w.uint(u64::from(s));
            }
        };
        let n = match self.state {
            Down::Chunk(index, at) => self.client.write(msg, msg::GET_OBJECT, request, &mut |w| {
                w.map(4 + u64::from(snapshot.is_some()));
                for (k, v) in [(0, object), (1, u64::from(index)), (2, u64::from(at)), (3, window)] {
                    w.uint(k);
                    w.uint(v);
                }
                from(w);
            })?,
            _ => self.client.write(msg, msg::GET_OBJECT, request, &mut |w| {
                w.map(1 + u64::from(snapshot.is_some()));
                w.uint(0);
                w.uint(object);
                from(w);
            })?,
        };
        Ok(Some(Send { msg: n, bulk: 0 }))
    }

    /// The node's answer and the bulk data that came with it.
    pub fn answer<'a>(&mut self, answer: &'a [u8], data: &[u8]) -> Result<Got<'a>, Error> {
        let a = Answer::parse(answer)?;
        if a.request.is_none() || a.request != self.request || self.state == Down::Over {
            return Err(Error::Answer);
        }
        if let Some((c, d)) = a.refused() {
            return match c {
                // The same request again.
                code::UNAVAILABLE | code::BUSY => Err(Error::Refused(c, d)),
                _ => {
                    self.state = Down::Over;
                    Err(Error::Refused(c, d))
                }
            };
        }
        match self.state {
            Down::Info => {
                let (Some(generation), Some(chunks), Some(manifest)) = (a.uint(0), a.uint(1), a.bytes(2)) else { return Err(Error::Answer) };
                let chunks = u16::try_from(chunks).map_err(|_| Error::Answer)?;
                (self.generation, self.chunks) = (generation, chunks);
                self.request = None;
                if let Err(stale) = not_older(self.floor, generation) {
                    self.state = Down::Over;
                    return Err(stale);
                }
                if self.expect.is_some_and(|g| g != generation) {
                    self.state = Down::Over;
                    return Err(Error::Changed);
                }
                // More chunks held than the object has: not the object the caller thinks it is.
                if self.start > chunks {
                    self.state = Down::Over;
                    return Err(Error::Answer);
                }
                self.state = if self.start >= chunks.min(self.end) { Down::Over } else { Down::Chunk(self.start, 0) };
                self.hasher = Sha256::new();
                Ok(Got::Info { generation, chunks, manifest })
            }
            Down::Chunk(index, at) => {
                let (Some(generation), Some(i), Some(hash), Some(of), Some(from)) = (a.uint(0), a.uint(1), a.bytes(2), a.uint(3), a.uint(4)) else { return Err(Error::Answer) };
                if generation != self.generation {
                    self.state = Down::Over;
                    return Err(Error::Changed);
                }
                let blocks = u32::try_from(data.len() / BLOCK).map_err(|_| Error::Answer)?;
                let of = u32::try_from(of).ok().filter(|o| *o <= MAX_CHUNK_BLOCKS).ok_or(Error::Answer)?;
                if i != u64::from(index) || from != u64::from(at) || blocks == 0 || !data.len().is_multiple_of(BLOCK) || blocks > self.window || at + blocks > of {
                    return Err(Error::Answer);
                }
                self.hasher.update(data);
                self.request = None;
                let last = at + blocks == of;
                if last {
                    let ours: [u8; 32] = core::mem::take(&mut self.hasher).finalize().into();
                    if hash != ours {
                        self.state = Down::Over;
                        return Err(Error::Hash(index));
                    }
                    self.state = if index + 1 < self.chunks.min(self.end) { Down::Chunk(index + 1, 0) } else { Down::Over };
                } else {
                    self.state = Down::Chunk(index, at + blocks);
                }
                Ok(Got::Part { index, at, last })
            }
            Down::Over => Err(Error::Over),
        }
    }
}
