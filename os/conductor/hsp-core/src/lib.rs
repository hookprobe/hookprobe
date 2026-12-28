// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The transport-independent core of HSP (`docs/storage/hsp-v1-spec.md`, sections 6 to 9a), first slice: the data
//! commands of one namespace's objects, on the storage engine.
//!
//! **What it is.** A sans-IO command processor. The session layer (QUIC, pairing, device authentication: not here)
//! hands it one control message that came from an authenticated device, with the bulk data that came with it, and
//! an [`Authority`] that says what that device may do in each namespace. [`Core::handle`] answers into the caller's
//! buffers. It never waits: when the engine needs a block the device does not have yet, it answers [`Wait`], the
//! caller serves the device and calls again **with the same arguments**, and the command goes on from where it
//! was. Each engine step runs through [`hpsf::Fs::run`], so a step either completes or changes nothing.
//!
//! **The two rules it adds to the engine** (`docs/storage/testing-and-acceptance.md`):
//! - **A duplicate transaction has the same result.** A client that lost the answer to `COMMIT_OBJECT` sends it
//!   again and gets the same object generation, not a second one. While the transfer is known, its result is kept;
//!   after the node forgot it (a restart, a time-out), the object is compared with what the client sends (its
//!   chunks' Merkle root and its manifest) and, if they are the same, the same generation is answered. A
//!   `DELETE_OBJECT` of an object that is already gone succeeds.
//! - **A concurrent modification is an explicit conflict.** `COMMIT_OBJECT` and `DELETE_OBJECT` carry the object
//!   generation the client last saw (`base`, 0 for none). If the object is not at that generation, nothing
//!   changes and the answer is [`code::CONFLICT`] with the generation it is at.
//!
//! **Durability** (section 8, ADR 0082). A command that commits answers with the generation of that commit in
//! [`Reply::durable_after`]: the caller sends the answer only once the device has confirmed that commit
//! (`hpsf::sansio::CacheDev::durable`). On a synchronous device the commit is durable when it returns.
//!
//! **Not in this slice:** authentication, enrolment, capabilities (the [`Authority`] stands in for them), the
//! owner's removal of a locked snapshot (a signed recovery request and a notice period, threat model E3),
//! replication requests, checkpoints, repair of a chunk `VERIFY_OBJECT` found damaged, `LIST_OBJECTS` since a root generation, transfers that outlive a restart (the
//! node forgets them all at start, [`hpsf::Fs::forget_transfers`]), more than one command at a time, chunk sizes
//! that are not a whole number of 4 KiB blocks (the client pads; its manifest holds the real length).
//!
//! **The wire schema is a draft** (`docs/storage/hsp-v1-spec.md`, section 6a): integer keys for every map, in
//! the strict deterministic CBOR of `hsp-wire`.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use hpsf::object::{self, Extent, Upload, MANIFEST_MAX, MAX_CHUNKS, MAX_CHUNK_BLOCKS, STAGE_STEP};
use hpsf::{BlockDev, Fs, FsError, IoError, BLOCK};
use hsp_wire::{Item, Limits, Reader, Writer};
use sha2::{Digest, Sha256};

/// The protocol version this core speaks.
pub const VERSION: u64 = 1;

/// The objects that hold a device's own statement of the number this node knows it by, one device each
/// (`docs/storage/revoked-device-access.md`): in every namespace, the object numbers from here to
/// [`LINK_LAST`]. **The one place where the node reads what a client stores:** such an object is written and
/// deleted only by the device whose number ends in the object's low 16 bits, and only as one block whose
/// bytes 40 to 47 are that device's number (big endian). So no device can state another's number. Reading
/// is as for any object.
pub const LINK_FIRST: u32 = 0xFFFE_0000;
pub const LINK_LAST: u32 = 0xFFFE_FFFF;
/// Where a link holds the number, and how long a link is: the node reads these bytes and no others.
const LINK_NUMBER: core::ops::Range<usize> = 40..48;

/// Whether `device` may write or delete the link object `object`. `None`: not a link object.
fn link_of(object: u32, device: u64) -> Option<bool> {
    (LINK_FIRST..=LINK_LAST).contains(&object).then(|| object & 0xFFFF == (device & 0xFFFF) as u32)
}

/// Message types (the envelope's key 1).
pub mod msg {
    pub const LIST_OBJECTS: u64 = 0x10;
    pub const BEGIN_PUT: u64 = 0x20;
    pub const PUT_CHUNK: u64 = 0x21;
    pub const COMMIT_OBJECT: u64 = 0x22;
    pub const RESUME_TRANSFER: u64 = 0x23;
    /// Give a transfer up: its staged chunks are forgotten and its place freed.
    pub const ABORT_TRANSFER: u64 = 0x24;
    pub const GET_OBJECT: u64 = 0x30;
    pub const DELETE_OBJECT: u64 = 0x31;
    pub const VERIFY_OBJECT: u64 = 0x32;
    pub const GET_STORAGE_STATUS: u64 = 0x40;
    /// Set the limit of the envelope's namespace, in blocks (0: none). The owner's.
    pub const SET_QUOTA: u64 = 0x41;
    /// Set the node's snapshot schedule, within [`Schedule::allowed`]. The owner's.
    pub const SET_SCHEDULE: u64 = 0x42;
    /// End a device's access at the node: its sessions are closed and its key is forgotten. The owner's, and
    /// never on the device that asks (`docs/storage/revoked-device-access.md`).
    pub const REMOVE_DEVICE: u64 = 0x43;
    pub const CREATE_SNAPSHOT: u64 = 0x50;
    pub const RESTORE_SNAPSHOT: u64 = 0x51;
    pub const LIST_SNAPSHOTS: u64 = 0x52;
    pub const DELETE_SNAPSHOT: u64 = 0x53;
}

/// Error codes (the error map's key 0). None carries a secret: the detail is a generation or an index.
pub mod code {
    /// Not a message of this profile and schema.
    pub const BAD_MESSAGE: u64 = 1;
    pub const UNSUPPORTED_VERSION: u64 = 2;
    pub const UNKNOWN_COMMAND: u64 = 3;
    /// An extension marked critical that this node does not know.
    pub const UNSUPPORTED_EXTENSION: u64 = 4;
    /// The device may not do this in this namespace.
    pub const DENIED: u64 = 5;
    pub const NOT_FOUND: u64 = 6;
    /// The object is not at the generation the client gave; the detail is the one it is at (0: none).
    pub const CONFLICT: u64 = 7;
    /// Too many transfers under way (for this device, or on the node).
    pub const TOO_MANY: u64 = 8;
    /// No such transfer for this device, or the token is wrong, or the transfer is over.
    pub const BAD_TRANSFER: u64 = 9;
    /// A chunk the commit names is not staged; the client resumes the transfer.
    pub const INCOMPLETE: u64 = 10;
    /// A staged chunk does not hash to the value the client gives for it.
    pub const MISMATCH: u64 = 11;
    /// Too large. For a snapshot's lock ([`DEVICE_LOCK_MAX`]): the detail is the latest time the node takes now.
    pub const TOO_LARGE: u64 = 12;
    /// No free space (after reclaim).
    pub const FULL: u64 = 13;
    /// The volume cannot read what it must: nothing it holds is to be trusted until a scrub or a restore.
    pub const DAMAGED: u64 = 14;
    /// The device did not answer: the same request may be sent again.
    pub const UNAVAILABLE: u64 = 15;
    /// Another command is under way; send this one again after it.
    pub const BUSY: u64 = 16;
    /// A snapshot of that number exists, and it is not the one asked for.
    pub const EXISTS: u64 = 17;
    /// The snapshot is locked; the detail is the time it is locked until.
    pub const LOCKED: u64 = 18;
    /// The node does not know the time (its clock is not set yet), so it cannot say whether a lock has run out.
    /// Send the request again later.
    pub const NO_CLOCK: u64 = 19;
    /// A part of a chunk that is not the next one; the detail is the offset (in blocks) the node takes next for
    /// that chunk (0: it holds none of it, begin again).
    pub const OUT_OF_ORDER: u64 = 20;
    /// The namespace would hold more than its limit, counting what snapshots keep of it and what its unfinished
    /// uploads hold (after one walk has counted anew). The detail is the limit, in blocks.
    pub const QUOTA: u64 = 21;
    /// A snapshot schedule outside what the node takes ([`Schedule::allowed`]). The detail is the least lock,
    /// in seconds, for the period asked for.
    pub const BAD_SCHEDULE: u64 = 22;
}

/// What a device may do in a namespace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rights {
    pub read: bool,
    pub write: bool,
    pub delete: bool,
    pub status: bool,
}

/// What a device may do to the whole volume (every namespace at once).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Volume {
    /// Take snapshots and delete unlocked ones.
    pub snapshot: bool,
    /// The owner's rights: restore a snapshot, which changes every namespace.
    pub owner: bool,
}

/// What the session layer did when asked to remove a device ([`Authority::remove_device`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    /// This node's session layer does not take the request from a device.
    Unsupported,
    /// It knows no such device (or no longer: one removed before).
    Unknown,
    /// Its sessions are closed and its key is forgotten; it pairs again to come back.
    Removed,
}

/// The authenticated device behind a message, from the session layer.
pub trait Authority {
    /// The device's identifier (its enrolment, ADR 0078).
    fn device(&self) -> u64;
    /// What it may do in `namespace`, given the capability it presented (`None`: the message named none).
    fn rights(&self, namespace: u8, capability: Option<&[u8]>) -> Rights;
    /// What it may do to the whole volume, given the capability it presented. Default: nothing.
    fn volume(&self, capability: Option<&[u8]>) -> Volume {
        let _ = capability;
        Volume::default()
    }
    /// The owner asks, through this device, that `device` (a number as [`Authority::device`] gives it) loses
    /// its access to the node: every session closed, the key forgotten, as when the owner removes it at the
    /// node itself. Called once per request, only for a device with the owner's right, never with the
    /// asking device's own number. Default: [`Removal::Unsupported`].
    fn remove_device(&self, device: u64) -> Removal {
        let _ = device;
        Removal::Unsupported
    }
}

/// The answer to a command.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    /// Bytes of the answer, at the start of `out`.
    pub len: usize,
    /// Bytes of bulk data, at the start of `data_out` (a chunk read).
    pub data: usize,
    /// Send the answer only once this commit is durable (0: at once).
    pub durable_after: u64,
}

/// The engine needs the device: serve it, then call [`Core::handle`] again with the same arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wait;

/// Transfers under way on the node at once.
pub const TRANSFERS: usize = 64;
/// Transfers under way per device (section 7: concurrent uploads per device).
pub const PER_DEVICE: usize = 8;
/// A transfer idle this long is dropped, in the caller's time unit as given to [`Core::handle`] (section 7: 60 s;
/// the caller's unit is seconds).
pub const IDLE: u64 = 60;
/// The longest idle time a node may be given ([`Core::set_idle`]): a day.
pub const IDLE_MAX: u64 = 86_400;
/// Entries one `LIST_OBJECTS` answers at most: one engine step reads them all, and must fit the event loop's cache.
pub const LIST_MAX: usize = 8;
/// What an answer takes besides a list's entries, at most: the envelope, the payload's keys, a cursor and a root
/// generation.
const ROOM: usize = 64;
/// What one list entry takes besides its manifest or label, at most: an array head, three integers, a length.
const ENTRY: usize = 32;
/// What one range of `RESUME_TRANSFER` takes, at most: an array head and two chunk indexes.
const RANGE: usize = 7;
/// Blocks one `VERIFY_OBJECT` reads before it answers with the chunk to carry on from (16 MiB), so a large
/// object does not hold the node's one command for long. A chunk begun is finished.
pub const VERIFY_BLOCKS: u32 = 4096;
/// Missing ranges one `RESUME_TRANSFER` answers at most; the answer says whether there are more.
pub const RANGES: usize = 128;
/// Staged chunks one step of `RESUME_TRANSFER` looks up.
const RESUME_STEP: usize = 32;
/// Chunk hashes one `COMMIT_OBJECT` may name: what fits a 64 KiB control message, as the caller's buffer holds.
pub const fn max_hashes(buf: usize) -> usize {
    if buf < MAX_CHUNKS {
        buf
    } else {
        MAX_CHUNKS
    }
}

#[derive(Clone, Copy)]
struct Transfer {
    id: u32,
    device: u64,
    namespace: u8,
    object: u32,
    chunks: u16,
    base: u64,
    last: u64,
    /// Blocks its staged chunks hold, with a chunk whose upload is under way counted whole ([`Core::staged`]).
    /// 32 bits hold every object: at most 65,535 chunks of 1,024 blocks.
    staged: u32,
    /// The commit's answer, kept for a client that sends it again: (object generation, root generation).
    done: Option<(u64, u64)>,
}

/// A command under way across [`Wait`]s.
#[derive(Clone)]
struct Work {
    device: u64,
    request: u64,
    kind: u64,
    stage: Stage,
    /// The command found the volume full: a reclaim is under way before it carries on.
    reclaiming: bool,
    /// Before it, what the store can give back without a commit or a walk ([`hpsf::Fs::release`]).
    releasing: bool,
    /// The volume had no room for the commit a reclaim begins with: the walk goes without one.
    uncommitted: bool,
    /// The blocks that were free when a reclaim that walks began (none: this one does not walk).
    walk_from: Option<u64>,
    /// That reclaim was asked for: a command that finds the volume full again is refused.
    reclaimed: bool,
    /// The command found its namespace at its limit: a walk counts anew before it carries on, once. 1: the walk
    /// is to run; 2: what it counted is to be committed; 0: neither.
    recounting: u8,
    recounted: bool,
}

// One command is under way at a time, so one stage is kept: no allocator to box the large one into.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum Stage {
    Start,
    /// A chunk being written in steps.
    Upload(Upload, usize),
    /// A chunk being read in steps: where, the generation, the blocks read, the hash so far.
    Read(Extent, u64, u32, Sha256),
    /// A commit that has built its object and must now commit (its generation).
    Built(u64),
    /// A delete that has removed its object and must now commit.
    Deleted,
    /// A verify: the object's generation and chunk count, the chunk being read (its index, where, the blocks
    /// read, the hash so far) if one is, and the blocks read in this command.
    Verify(u64, usize, usize, Option<(Extent, u32, Sha256)>, u32),
    /// A resume: the next index, the missing ranges so far.
    Resume(u16, [(u16, u16); RANGES], usize, bool),
}

/// The node's own snapshots (threat model E3): one every `every` seconds, each locked for `lock` seconds, removed
/// once it is `keep` periods old. A scheduled snapshot is taken by [`Core::tick`], by no device.
///
/// It runs on the wall clock ([`Core::set_wall_clock`]), and does nothing while the node does not know the time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    pub every: u64,
    pub keep: u64,
    pub lock: u64,
}

impl Schedule {
    /// The operator's limits (2026-12-13): daily, 30 kept, each locked for 30 days.
    pub const DEFAULT: Schedule = Schedule { every: 86_400, keep: 30, lock: 30 * 86_400 };
    /// What the owner may set (operator, 2026-12-27): a snapshot every 6 hours to 7 days, 2 to 31 kept, each
    /// locked for at most 30 days.
    pub const EVERY_MIN: u64 = 6 * 3600;
    pub const EVERY_MAX: u64 = 7 * 86_400;
    pub const KEEP_MIN: u64 = 2;
    pub const KEEP_MAX: u64 = 31;
    pub const LOCK_MAX: u64 = 30 * 86_400;
    /// The floor: every snapshot is locked for at least one period and this much more. The newest snapshot is
    /// less than a period old, so at any moment it stays locked for at least this long: the time the owner has
    /// to notice an attack and restore, whatever a program holding the owner's device has set.
    pub const FLOOR: u64 = 7 * 86_400;

    /// Whether the owner may set this schedule (`SET_SCHEDULE`). The service's own ([`Core::set_schedule`]) is
    /// not held to it.
    ///
    /// Beside the ranges and the floor: a lock is no longer than the snapshot is kept, and the locked
    /// snapshots fit the node's numbers with one to spare.
    pub fn allowed(&self) -> bool {
        (Self::EVERY_MIN..=Self::EVERY_MAX).contains(&self.every)
            && (Self::KEEP_MIN..=Self::KEEP_MAX).contains(&self.keep)
            && self.lock >= self.every.saturating_add(Self::FLOOR)
            && self.lock <= Self::LOCK_MAX
            && self.lock <= self.every.saturating_mul(self.keep)
            && self.lock.div_ceil(self.every) < SLOTS
    }
}

/// The least time between two walks that count anew because a namespace was at its limit, in seconds. Such a
/// walk reads every tree: without a bound a device at its limit could keep the node walking.
/// A device's removal of a snapshot shortens the wait to [`RECOUNT_FLOOR`] after the last such walk: what the
/// snapshot held is counted off by the next one.
pub const RECOUNT_EVERY: u64 = 900;
/// The least time between two such walks whatever a device does (HomePods, 2026-12-27: a device with the
/// snapshot right must not keep the node walking by taking and removing snapshots; a first value, until a walk
/// of the 2 TB disk has been timed).
pub const RECOUNT_FLOOR: u64 = 60;

/// Walks for space on a full volume: [`FULL_WALKS`] at once, then one in this many seconds. With snapshots every
/// reclaim walks every tree, and without a bound each refused upload was a walk (2026-12-28). Not counted: a
/// reclaim that needs no walk, a walk that gave back one part in [`WORTH_A_WALK`] of the volume (writing that
/// much again costs a device more than the walk costs the node), and one for a delete, which makes room.
pub const FULL_WALK_EVERY: u64 = 600;
/// See [`FULL_WALK_EVERY`]. Enough for an owner who finds the volume full, deletes something and tries again.
pub const FULL_WALKS: u64 = 4;
/// See [`FULL_WALK_EVERY`]. More than the reserve ([`hpsf::Space::reserve`]) that deletes use up and a walk
/// gives back.
pub const WORTH_A_WALK: u64 = 32;

/// The longest a device may lock a snapshot it takes, in seconds from the node's wall clock (30 days, the lock of
/// a scheduled one). Without a bound, a device with the snapshot right could hold `SCHEDULED` snapshots for ever
/// and the volume would fill for good; with it, what a device holds is free again this long after its right is
/// taken away. The node's own snapshots are not under it ([`Schedule::lock`]).
pub const DEVICE_LOCK_MAX: u64 = 30 * 86_400;

/// The first snapshot number the schedule uses: numbers `SCHEDULED..MAX_SNAPSHOTS` are the node's, and a device
/// cannot create one there. Period `p` uses number `SCHEDULED + p % SLOTS`.
pub const SCHEDULED: u64 = 32;
const SLOTS: u64 = object::MAX_SNAPSHOTS - SCHEDULED;
/// A scheduled snapshot's label: this mark, then the wall-clock time it was taken at (8 bytes, little-endian).
/// Not encrypted: the node wrote it and it says nothing about the data.
pub const SCHEDULE_MARK: &[u8; 8] = b"hp-schd2";
/// The label before the owner could change the period: this mark, then the number of the day it was taken in
/// (every schedule that wrote it was daily). Still read.
pub const SCHEDULE_MARK_DAYS: &[u8; 8] = b"hp-sched";
/// The reclaim walk of a volume with snapshots, once in this time whatever the schedule's period (operator,
/// 2026-12-13: one walk a day). [`Core::set_walk_every`] changes it.
pub const WALK_EVERY: u64 = 86_400;
/// After a step of the schedule failed (a damaged block, a scrub under way), it is tried again this much later.
const SCHEDULE_RETRY: u64 = 60;

/// Where the schedule's work for one period is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Due {
    /// Removing expired scheduled snapshots: the next number to look at, whether this period's snapshot was
    /// seen, and a free number for it (0: none seen yet).
    Expire(u64, bool, u64),
    /// Take this period's snapshot under that number (0: every number is held, and the period goes without).
    Take(u64),
}

/// The time a scheduled snapshot's label says it was taken at, if it is one.
fn scheduled_taken(label: &[u8]) -> Option<u64> {
    let (mark, n) = label.split_at_checked(8)?;
    let n = n.try_into().ok().map(u64::from_le_bytes)?;
    match mark {
        m if m == SCHEDULE_MARK => Some(n),
        m if m == SCHEDULE_MARK_DAYS => Some(n.saturating_mul(86_400)),
        _ => None,
    }
}

/// What one device changed in the current window (threat model A4: mass change is visible without plaintext).
/// The node cannot read an object, but it sees every new generation and every deletion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Activity {
    pub device: u64,
    /// Objects stored that did not exist.
    pub created: u32,
    /// Objects given a new generation: what ransomware does to a file.
    pub replaced: u32,
    pub deleted: u32,
    /// Different objects among those replaced or deleted: one object saved a hundred times counts once here.
    /// Never more than [`Activity::changed`]; it can be a few short of the true number (about 9 in 100, 35 in
    /// 200), because the node keeps a table of [`SEEN_BITS`] bits for each device and not a list.
    pub objects: u32,
    /// Blocks of chunk data in the objects this device committed in the window, new or replaced. Deleting
    /// them later takes nothing off: on a volume with locked snapshots the space stays held ([`Core::mass_write`]).
    pub blocks: u64,
}

impl Activity {
    /// Times this device took an object's current version away in the window: replaced or deleted. The same
    /// object changed twice counts twice; [`Activity::objects`] counts it once.
    pub fn changed(&self) -> u32 {
        self.replaced.saturating_add(self.deleted)
    }
}

/// Devices counted apart in one window. Any further device is counted together under [`OTHERS`].
pub const WATCHED: usize = 16;
/// The device number the devices beyond [`WATCHED`] are counted under.
pub const OTHERS: u64 = u64::MAX;
/// The length of a window of [`Core::activity`], in seconds of the `now` clock.
pub const ACTIVITY_WINDOW: u64 = 3600;
/// A default for [`Core::mass_change`]: this many different objects replaced or deleted by one device in one
/// window. A starting value, not a measured one: no home's normal use has been counted yet.
pub const MASS_CHANGE: u32 = 100;
/// The bits of the table that tells a device's different objects apart in one window.
pub const SEEN_BITS: usize = 512;
const SEEN_WORDS: usize = SEEN_BITS / 64;

/// The HSP core of one node.
pub struct Core<'c> {
    secret: [u8; 32],
    transfers: [Option<Transfer>; TRANSFERS],
    /// The chunk each transfer is sending in parts, if it is; the upload names its transfer and its chunk
    /// ([`Upload::of`]). It lives here only: a restart, or the transfer's place given to another, and the
    /// chunk begins again.
    open: [Option<Upload>; TRANSFERS],
    /// How long a transfer may be idle ([`Core::set_idle`]).
    idle_after: u64,
    next: u32,
    /// Chunk hashes of the `COMMIT_OBJECT` under way (the caller's memory).
    hashes: &'c mut [[u8; 32]],
    work: Option<Work>,
    schedule: Option<Schedule>,
    /// The period whose scheduled work is done, and the work under way for a later one (the period, where).
    scheduled: Option<u64>,
    due: Option<(u64, Due)>,
    /// No scheduled work before this time (after a failure).
    not_before: u64,
    /// The owner's schedule from the volume, once it has been read (`owner_read`); it goes before `schedule`.
    owner: Option<Schedule>,
    owner_read: bool,
    /// The reclaim walk: how often ([`WALK_EVERY`]), and the last stretch of that length it ran in.
    walk_every: u64,
    walked: Option<u64>,
    /// The last period went without a snapshot: every number of the node's was held.
    skipped: bool,
    /// Wall-clock seconds, if the node knows the time ([`Core::set_wall_clock`]).
    wall: Option<u64>,
    /// False only in a core made by [`Core::idle`] and not started yet: it has no secret.
    ready: bool,
    /// What each device changed since `window` (seconds of the `now` clock). In memory only: a restart
    /// begins a new window.
    activity: [Option<Activity>; WATCHED],
    /// For each place of `activity`: the objects that device replaced or deleted in the window, one bit each
    /// at a place the node's secret picks, so a device cannot choose objects that share a bit.
    seen: [[u64; SEEN_WORDS]; WATCHED],
    window: u64,
    /// The window before `window`: each place's device and its count of different objects (0: none), for
    /// [`Core::mass_change`] across the boundary. All zero if the window before had no change.
    before_device: [u64; WATCHED],
    before_objects: [u32; WATCHED],
    /// No walk to count anew for a namespace at its limit before this time ([`RECOUNT_EVERY`]).
    recount_after: u64,
    /// The earliest that time can become ([`RECOUNT_FLOOR`] after the last such walk).
    recount_floor: u64,
    /// The time by which the walks for space made so far are paid for, at one in [`FULL_WALK_EVERY`].
    walks_paid: u64,
}

/// The fields of a request's envelope.
struct Env<'a> {
    kind: u64,
    request: u64,
    namespace: u8,
    capability: Option<&'a [u8]>,
}

/// A request that cannot be answered as asked: the code and its detail.
struct Refuse(u64, Option<u64>);

impl From<FsError> for Refuse {
    fn from(e: FsError) -> Self {
        Refuse(
            match e {
                FsError::Io(IoError::Unavailable) => code::UNAVAILABLE,
                FsError::Full => code::FULL,
                FsError::TooLarge | FsError::Size => code::TOO_LARGE,
                FsError::Missing => code::NOT_FOUND,
                FsError::Mismatch => code::MISMATCH,
                FsError::Key => code::BAD_MESSAGE,
                FsError::Busy => code::BUSY,
                FsError::Exists => code::EXISTS,
                FsError::Locked => code::LOCKED,
                _ => code::DAMAGED,
            },
            None,
        )
    }
}

/// Why a step stopped: the device must be served, or the command is refused.
enum Stop {
    Wait,
    Refuse(Refuse),
}

impl From<Refuse> for Stop {
    fn from(r: Refuse) -> Self {
        Stop::Refuse(r)
    }
}

fn refuse(code: u64) -> Stop {
    Stop::Refuse(Refuse(code, None))
}

/// One engine step that reads objects: from snapshot `snapshot` as it was taken, or the current ones.
fn look<D: BlockDev, R>(fs: &mut Fs<'_, D>, snapshot: Option<u64>, mut op: impl FnMut(&mut Fs<'_, D>) -> Result<R, FsError>) -> Result<R, Stop> {
    match snapshot {
        Some(n) => step(fs, |fs| fs.read_snapshot(n, &mut op)),
        None => step(fs, op),
    }
}

/// One engine step through [`Fs::run`].
fn step<D: BlockDev, R>(fs: &mut Fs<'_, D>, op: impl FnMut(&mut Fs<'_, D>) -> Result<R, FsError>) -> Result<R, Stop> {
    match fs.run(op) {
        Ok(r) => Ok(r),
        Err(FsError::Io(IoError::Pending)) => Err(Stop::Wait),
        Err(e) => Err(Stop::Refuse(e.into())),
    }
}

/// The engine's object id for object `id` of `namespace`.
fn oid(namespace: u8, id: u32) -> u64 {
    (u64::from(namespace) << 32) | u64::from(id)
}

/// The generation of object `id`, if it is newer than `base` and is what a commit of `hashes` and `manifest`
/// makes: as many chunks, their Merkle root, the same manifest.
fn made<D: BlockDev>(fs: &mut Fs<'_, D>, id: u64, base: u64, hashes: &[[u8; 32]], manifest: &[u8]) -> Result<Option<u64>, FsError> {
    let Some(info) = fs.object(id)? else { return Ok(None) };
    if info.generation <= base || info.chunks != hashes.len() || info.merkle_root != object::merkle_root(hashes) {
        return Ok(None);
    }
    let mut m = [0u8; MANIFEST_MAX];
    let n = fs.read_manifest(id, &mut m)?;
    Ok(same(m.get(..n).unwrap_or(&[]), manifest).then_some(info.generation))
}

/// HMAC-SHA256 (RFC 2104) over the parts, one after another.
fn mac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    k.iter_mut().zip(key).for_each(|(d, s)| *d = *s);
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    parts.iter().for_each(|p| inner.update(p));
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// Equal, in time that does not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

// Reading values from a validated message.

fn uint(r: &mut Reader<'_>) -> Result<u64, Stop> {
    match r.next_item() {
        Some(Item::Uint(v)) => Ok(v),
        _ => Err(refuse(code::BAD_MESSAGE)),
    }
}

fn bytes<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], Stop> {
    match r.next_item() {
        Some(Item::Bytes(b)) => Ok(b),
        _ => Err(refuse(code::BAD_MESSAGE)),
    }
}

/// A map of `n` entries with integer keys: `f(key, reader)` reads each value. Text keys are refused.
fn fields<'a>(r: &mut Reader<'a>, f: &mut dyn FnMut(u64, &mut Reader<'a>) -> Result<(), Stop>) -> Result<(), Stop> {
    let n = match r.next_item() {
        Some(Item::Map(n)) => n,
        _ => return Err(refuse(code::BAD_MESSAGE)),
    };
    for _ in 0..n {
        let k = uint(r)?;
        f(k, r)?;
    }
    Ok(())
}

impl<'c> Core<'c> {
    /// A core with `secret` (32 bytes from the node's DRBG, for transfer tokens) and room for `hashes.len()` chunk
    /// hashes per commit. Call [`hpsf::Fs::forget_transfers`] on the store once before the first command.
    pub fn new(secret: [u8; 32], hashes: &'c mut [[u8; 32]]) -> Self {
        Self { secret, transfers: [None; TRANSFERS], open: [const { None }; TRANSFERS], idle_after: IDLE, next: 1, hashes, work: None, schedule: None, scheduled: None, due: None, not_before: 0, wall: None, ready: true, activity: [None; WATCHED], seen: [[0; SEEN_WORDS]; WATCHED], window: 0, before_device: [0; WATCHED], before_objects: [0; WATCHED], recount_after: 0, recount_floor: 0, walks_paid: 0, owner: None, owner_read: false, walk_every: WALK_EVERY, walked: None, skipped: false }
    }

    /// A core that is not started: for a `static`, so that the core (about 16 KiB) is never built on a stack
    /// and moved. Until [`Core::start`] it has no secret: every command is answered [`code::UNAVAILABLE`] and
    /// [`Core::tick`] does nothing.
    ///
    /// `static mut CORE: Core<'static> = Core::idle();` then, once, `CORE.start(secret, hashes)`.
    pub const fn idle() -> Self {
        Self { secret: [0; 32], transfers: [None; TRANSFERS], open: [const { None }; TRANSFERS], idle_after: IDLE, next: 1, hashes: &mut [], work: None, schedule: None, scheduled: None, due: None, not_before: 0, wall: None, ready: false, activity: [None; WATCHED], seen: [[0; SEEN_WORDS]; WATCHED], window: 0, before_device: [0; WATCHED], before_objects: [0; WATCHED], recount_after: 0, recount_floor: 0, walks_paid: 0, owner: None, owner_read: false, walk_every: WALK_EVERY, walked: None, skipped: false }
    }

    /// Start a core in place, as [`Core::new`] would make it: `secret` and the room for hashes are set, and
    /// everything else is as new (no transfer, no command under way, no schedule, no clock). Nothing of the
    /// core's size passes over the stack.
    pub fn start(&mut self, secret: [u8; 32], hashes: &'c mut [[u8; 32]]) {
        self.secret = secret;
        self.hashes = hashes;
        for t in &mut self.transfers {
            *t = None;
        }
        for o in &mut self.open {
            *o = None;
        }
        self.idle_after = IDLE;
        (self.next, self.work, self.schedule, self.scheduled, self.due, self.not_before, self.wall) = (1, None, None, None, None, 0, None);
        self.ready = true;
        self.activity.iter_mut().for_each(|a| *a = None);
        self.seen.as_flattened_mut().fill(0);
        self.window = 0;
        (self.before_device, self.before_objects) = ([0; WATCHED], [0; WATCHED]);
        (self.recount_after, self.recount_floor) = (0, 0);
        self.walks_paid = 0;
        (self.owner, self.owner_read, self.walk_every, self.walked, self.skipped) = (None, false, WALK_EVERY, None, false);
    }

    /// The time for locks and the schedule: wall-clock seconds since 1970, or `None` while the node does not know
    /// the time (not set from the network yet). Call it before [`Core::tick`] and [`Core::handle`] whenever it
    /// changes. Until it is given:
    /// - no scheduled snapshot is taken and none removed;
    /// - no locked snapshot is deleted ([`code::NO_CLOCK`]).
    ///
    /// The `now` of `tick` and `handle` is a different clock: seconds that only go forward (since the node
    /// started is enough), used for idle transfers. A lock is a date, and a clock that starts again at a restart
    /// would hold every lock for years or, started late, release none; hence two clocks.
    ///
    /// Limit: whoever can set the node's clock forward can run a lock out early. The core cannot tell.
    pub fn set_wall_clock(&mut self, seconds: Option<u64>) {
        self.wall = seconds;
    }

    /// How long a transfer that receives nothing is kept, in the unit of `now` (seconds). [`IDLE`] until it is
    /// set, and again after [`Core::start`]; held between [`IDLE`] and [`IDLE_MAX`]. A device that was away
    /// for less takes its upload up again (`RESUME_TRANSFER`); one away for longer sends the object whole.
    ///
    /// The cost of a longer time: the chunks of an abandoned transfer hold their blocks that long, and so does
    /// its place among the [`PER_DEVICE`] and [`TRANSFERS`] under way. Transfers live in memory only, so a
    /// restart of the node ends them whatever this says.
    pub fn set_idle(&mut self, time: u64) {
        self.idle_after = time.clamp(IDLE, IDLE_MAX);
    }

    /// Take the node's own snapshots on `schedule` from the next [`Core::tick`] on (`None`: stop; the snapshots
    /// taken stay, with their locks). Off until this is called.
    ///
    /// **A schedule the owner set on the volume (`SET_SCHEDULE`) goes before this one**, whatever this says,
    /// `None` too: the core reads it at its first tick after a start. This is the schedule of a volume whose
    /// owner never set one.
    pub fn set_schedule(&mut self, schedule: Option<Schedule>) {
        (self.schedule, self.scheduled, self.due, self.not_before) = (schedule.filter(|s| s.every > 0), None, None, 0);
    }

    /// How often the schedule's reclaim walk runs, in seconds ([`WALK_EVERY`] until this is called, and again
    /// after [`Core::start`]). The walk reads every tree: on a large disk it is the schedule's expensive part.
    pub fn set_walk_every(&mut self, seconds: u64) {
        (self.walk_every, self.walked) = (seconds.max(1), None);
    }

    /// Whether the last period went without its snapshot because every number of the node's was held by a
    /// locked one (after the owner shortened the period, until the older locks run out). For the service to show.
    pub fn snapshot_skipped(&self) -> bool {
        self.skipped
    }

    /// The scheduled work due at the wall-clock time, one engine step at a time: expired scheduled snapshots
    /// removed, this period's snapshot taken and locked; and the reclaim walk, once in [`WALK_EVERY`]. Nothing
    /// if this period's snapshot is there already.
    fn run_schedule<D: BlockDev>(&mut self, fs: &mut Fs<'_, D>) -> Result<(), Stop> {
        let Some(now) = self.wall else { return Ok(()) };
        // A command under way keeps the store.
        if self.work.is_some() || now < self.not_before {
            return Ok(());
        }
        if !self.owner_read {
            // A record that is not one the owner may set (a damaged or forged disk) is not followed.
            let stored = step(fs, |fs| fs.schedule())?;
            self.owner = stored.map(|s| Schedule { every: s.every, keep: s.keep, lock: s.lock }).filter(Schedule::allowed);
            self.owner_read = true;
        }
        let Some(sch) = self.owner.or(self.schedule) else { return Ok(()) };
        let period = now / sch.every;
        let stretch = now / self.walk_every.max(1);
        // A period is done once.
        if self.scheduled != Some(period) {
            // The number a period would take if nothing held it: the same after a restart.
            let slot = SCHEDULED + period % SLOTS;
            let mut label = [0u8; 16];
            if let Some((mark, at)) = label.split_at_mut_checked(8) {
                mark.copy_from_slice(SCHEDULE_MARK);
                at.copy_from_slice(&now.to_le_bytes());
            }
            let mut due = match self.due {
                Some((p, d)) if p == period => d,
                _ => Due::Expire(SCHEDULED, false, 0),
            };
            loop {
                self.due = Some((period, due));
                due = match due {
                    // There already (taken before a restart, or under the schedule before a change): no
                    // snapshot, and no walk either if this is the first look since the start.
                    Due::Expire(n, true, _) if n >= object::MAX_SNAPSHOTS => {
                        self.walked = self.walked.or(Some(stretch));
                        break;
                    }
                    Due::Expire(n, false, free) if n >= object::MAX_SNAPSHOTS => Due::Take(free),
                    Due::Expire(n, have, free) => {
                        // (this period's, the number is free)
                        let (this, empty) = step(fs, |fs| {
                            let Some(info) = fs.snapshot(n)? else { return Ok((false, true)) };
                            let mut l = [0u8; object::LABEL_MAX];
                            let len = fs.snapshot_label(n, &mut l)?;
                            let Some(taken) = scheduled_taken(l.get(..len).unwrap_or(&[])) else { return Ok((false, false)) };
                            // Kept for `keep` periods by its age, so a change of period keeps its meaning.
                            // Removed once its lock has run out; one still locked stays (the clock went
                            // back, or it was locked under a longer schedule).
                            if now.saturating_sub(taken) >= sch.keep.saturating_mul(sch.every) && now >= info.lock_until {
                                fs.delete_snapshot(n, now)?;
                                fs.commit()?;
                                return Ok((false, true));
                            }
                            Ok((taken / sch.every == period, false))
                        })?;
                        Due::Expire(n + 1, have || this, if empty && (free == 0 || n == slot) { n } else { free })
                    }
                    Due::Take(0) => {
                        self.skipped = true;
                        break;
                    }
                    Due::Take(free) => {
                        step(fs, |fs| {
                            fs.create_snapshot(free, now.saturating_add(sch.lock), &label)?;
                            fs.commit()
                        })?;
                        self.skipped = false;
                        break;
                    }
                };
            }
            (self.scheduled, self.due) = (Some(period), None);
        }
        if self.walked != Some(stretch) {
            step(fs, |fs| fs.reclaim())?;
            self.walked = Some(stretch);
        }
        Ok(())
    }

    /// What each device changed in the window that `now` is in: at most [`WATCHED`] devices, and one entry
    /// for [`OTHERS`] if there were more. A window is [`ACTIVITY_WINDOW`] seconds; counts begin again with each.
    pub fn activity(&self, now: u64) -> impl Iterator<Item = Activity> + '_ {
        let live = now / ACTIVITY_WINDOW == self.window;
        self.activity.iter().flatten().copied().filter(move |_| live)
    }

    /// The device that replaced or deleted the most different objects in about the last hour, if that is
    /// `least` objects or more ([`MASS_CHANGE`] is a default). For the service to tell the owner: it stops
    /// nothing. What was replaced or deleted is still in the node's locked snapshots.
    ///
    /// One object saved again and again is not a mass change: it counts once ([`Activity::objects`]).
    ///
    /// The count is this window's plus the window before's, weighted by the part of this window still to come
    /// (all of it at the window's start, none at its end), so a run of changes across the full hour is seen
    /// and nothing older than one window counts. In the answer `objects` is that sum; `created`, `replaced`
    /// and `deleted` are this window's alone. An object changed in both windows counts in both.
    pub fn mass_change(&self, now: u64, least: u32) -> Option<Activity> {
        let window = now / ACTIVITY_WINDOW;
        let left = ACTIVITY_WINDOW - now % ACTIVITY_WINDOW;
        let weigh = |objects: u32| u32::try_from(u64::from(objects) * left / ACTIVITY_WINDOW).unwrap_or(u32::MAX);
        let mut most: Option<Activity> = None;
        let mut offer = |a: Activity| {
            if most.is_none_or(|m| a.objects > m.objects) {
                most = Some(a);
            }
        };
        if window == self.window {
            let before = || self.before_device.iter().zip(&self.before_objects).filter(|(_, o)| **o > 0);
            for a in self.activity.iter().flatten() {
                let old = before().find(|(d, _)| **d == a.device).map_or(0, |(_, o)| weigh(*o));
                offer(Activity { objects: a.objects.saturating_add(old), ..*a });
            }
            // A device that changed nothing yet in this window.
            for (device, objects) in before() {
                if !self.activity.iter().flatten().any(|a| a.device == *device) {
                    offer(Activity { device: *device, objects: weigh(*objects), ..Activity::default() });
                }
            }
        } else if window == self.window.wrapping_add(1) {
            // Nothing was counted in this window yet, so the table still holds the one before.
            for a in self.activity.iter().flatten() {
                offer(Activity { device: a.device, objects: weigh(a.objects), ..Activity::default() });
            }
        }
        most.filter(|a| a.objects >= least.max(1))
    }

    /// The device that committed the most blocks in the window `now` is in, if that is `least` blocks or more.
    /// For the service to tell the owner: it stops nothing.
    ///
    /// Why it is worth telling: the node has no quota, so a device with the right to write can fill the volume,
    /// and where a scheduled snapshot is locked the space is not free again until the lock ends, whatever is
    /// deleted. `least` is the service's to choose against the free space it sees (`GET_STORAGE_STATUS`); no
    /// default is given, because no home's normal use has been counted.
    ///
    /// This window only: a device writing across the hour's turn is seen in each window for its part.
    /// Uploads that were not committed are not here; [`Core::staged`] counts those.
    pub fn mass_write(&self, now: u64, least: u64) -> Option<Activity> {
        self.activity(now).max_by_key(|a| a.blocks).filter(|a| a.blocks >= least.max(1))
    }

    /// Count one change by `device` at `now`. `object` is the object it replaced or deleted, as (namespace,
    /// object); `None` for one it created.
    fn count(&mut self, device: u64, now: u64, object: Option<(u8, u64)>, f: impl Fn(&mut Activity)) {
        let window = now / ACTIVITY_WINDOW;
        if window != self.window {
            // The window that ends is kept as each device's count, if this one follows it directly.
            let next = window == self.window.wrapping_add(1);
            for ((a, device), objects) in self.activity.iter().zip(&mut self.before_device).zip(&mut self.before_objects) {
                (*device, *objects) = a.filter(|_| next).map_or((0, 0), |a| (a.device, a.objects));
            }
            // In place: nothing of the table's size on the stack (the service's stack is small).
            self.activity.iter_mut().for_each(|a| *a = None);
            self.seen.as_flattened_mut().fill(0);
            self.window = window;
        }
        let known = self.activity.iter().position(|a| a.is_some_and(|a| a.device == device));
        let free = || self.activity.iter().position(Option::is_none);
        // The last place is for the others, once every place is taken.
        let last = WATCHED - 1;
        let (i, device) = match known.or_else(free) {
            Some(i) if i < last || known.is_some() => (i, device),
            _ => (last, OTHERS),
        };
        if let Some(slot) = self.activity.get_mut(i) {
            let a = slot.get_or_insert(Activity { device, ..Activity::default() });
            f(a);
            if let Some((namespace, object)) = object {
                // The bit is picked with the node's secret and the window: not known to a device, and not
                // the same from one hour to the next.
                let m = mac(&self.secret, &[b"seen", &window.to_le_bytes(), &[namespace], &object.to_le_bytes()]);
                let bit = usize::from(u16::from_le_bytes([m[0], m[1]])) % SEEN_BITS;
                if let Some(word) = self.seen.get_mut(i).and_then(|s| s.get_mut(bit / 64)) {
                    if *word >> (bit % 64) & 1 == 0 {
                        *word |= 1 << (bit % 64);
                        a.objects = a.objects.saturating_add(1);
                    }
                }
            }
        }
    }

    /// The time before which a namespace at its limit is not counted anew by a walk ([`RECOUNT_EVERY`]; 0: no
    /// wait). For the service to show.
    pub fn recount_wait(&self) -> u64 {
        self.recount_after
    }

    /// Uploads that have not committed, and the blocks their staged chunks hold: the space an upload that is
    /// never finished keeps until it is given up or goes idle ([`Core::set_idle`]). Counted in memory, no read of the
    /// disk. A chunk whose upload is under way counts whole, as its blocks are reserved. Not counted: the
    /// blocks of a transfer that was dropped, which are free at the next reclaim, and a transfer whose commit
    /// is under way counts what it staged until the commit answers.
    pub fn staged(&self) -> (usize, u64) {
        self.transfers.iter().flatten().filter(|t| t.done.is_none()).fold((0, 0), |(n, b), t| (n + 1, b + u64::from(t.staged)))
    }

    /// Transfers under way.
    pub fn transfers(&self) -> usize {
        self.transfers.iter().flatten().count()
    }

    fn token(&self, t: &Transfer) -> [u8; 16] {
        let m = mac(&self.secret, &[&t.id.to_le_bytes(), &t.device.to_le_bytes(), &[t.namespace], &t.object.to_le_bytes()]);
        let mut out = [0u8; 16];
        out.iter_mut().zip(m).for_each(|(d, s)| *d = s);
        out
    }

    /// The transfer `id` of this device, if the token is its own.
    fn transfer(&self, id: u64, device: u64, token: &[u8]) -> Option<usize> {
        let i = self.transfers.iter().position(|t| t.is_some_and(|t| u64::from(t.id) == id && t.device == device))?;
        let t = self.transfers.get(i).copied().flatten()?;
        same(&self.token(&t), token).then_some(i)
    }

    /// Drop transfers idle for longer than the idle time ([`Core::set_idle`]), one engine step each: their staged chunks are forgotten.
    /// Then the node's own snapshots, if a schedule is set ([`Core::set_schedule`]).
    pub fn tick<D: BlockDev>(&mut self, fs: &mut Fs<'_, D>, now: u64) -> Result<(), Wait> {
        if !self.ready {
            return Ok(());
        }
        self.drop_idle(fs, now)?;
        match self.run_schedule(fs) {
            Ok(()) => Ok(()),
            Err(Stop::Wait) => Err(Wait),
            // A step failed: the schedule tries again later, from where it was. Commands are not held up.
            Err(Stop::Refuse(_)) => {
                self.not_before = self.wall.unwrap_or(0).saturating_add(SCHEDULE_RETRY);
                Ok(())
            }
        }
    }

    fn drop_idle<D: BlockDev>(&mut self, fs: &mut Fs<'_, D>, now: u64) -> Result<(), Wait> {
        for i in 0..TRANSFERS {
            let Some(t) = self.transfers.get(i).copied().flatten() else { continue };
            if now.saturating_sub(t.last) <= self.idle_after {
                continue;
            }
            match step(fs, |fs| fs.abandon_transfer(t.id, t.chunks)) {
                Err(Stop::Wait) => return Err(Wait),
                // A failure leaves its chunks for the next start; the transfer is over either way.
                Ok(()) | Err(Stop::Refuse(_)) => {}
            }
            if let Some(slot) = self.transfers.get_mut(i) {
                *slot = None;
            }
        }
        Ok(())
    }

    /// Answer one control message `msg` from the device `who`, with its bulk `data` (a chunk to store; empty
    /// otherwise), at time `now` (seconds). The answer goes into `out`, a chunk read into `data_out`.
    ///
    /// `data_out` is also the core's scratch for a list page (the manifests or labels on their way into the
    /// answer), so it holds at least [`MANIFEST_MAX`] bytes. Only the first [`Reply::data`] bytes of it are to be
    /// sent; a list answers 0.
    ///
    /// [`Wait`]: the engine needs the device; serve it and call again with the same arguments. Only one command is
    /// under way at a time: another one meanwhile is answered [`code::BUSY`].
    #[allow(clippy::too_many_arguments)]
    pub fn handle<D: BlockDev>(&mut self, fs: &mut Fs<'_, D>, who: &dyn Authority, now: u64, msg: &[u8], data: &[u8], out: &mut [u8], data_out: &mut [u8]) -> Result<Reply, Wait> {
        let env = match envelope(msg) {
            Ok(e) => e,
            Err(Refuse(c, d)) => return Ok(Reply { len: error(out, None, None, c, d), data: 0, durable_after: 0 }),
        };
        if !self.ready {
            return Ok(Reply { len: error(out, Some(env.kind), Some(env.request), code::UNAVAILABLE, None), data: 0, durable_after: 0 });
        }
        let device = who.device();
        let mine = |w: &Work| w.device == device && w.request == env.request && w.kind == env.kind;
        if self.work.as_ref().is_some_and(|w| !mine(w)) {
            return Ok(Reply { len: error(out, Some(env.kind), Some(env.request), code::BUSY, None), data: 0, durable_after: 0 });
        }
        let rights = who.rights(env.namespace, env.capability);
        let volume = who.volume(env.capability);
        let mut work = self.work.take().unwrap_or(Work { device, request: env.request, kind: env.kind, stage: Stage::Start, reclaiming: false, releasing: false, uncommitted: false, walk_from: None, reclaimed: false, recounting: 0, recounted: false });
        // A command that finds the volume full has the store reclaim, once, and carries on from where it stopped:
        // space that deletes and overwrites gave back is used without anyone asking for a reclaim. On a volume with
        // snapshots that reclaim walks every tree (`docs/storage/snapshot-aware-reclaim.md`, option 0).
        let r = loop {
            if work.releasing {
                match step(fs, |fs| fs.release()) {
                    Ok(freed) => {
                        // If the reclaim will walk: not more often than this, unless the command makes room.
                        let makes_room = matches!(env.kind, msg::DELETE_OBJECT | msg::DELETE_SNAPSHOT);
                        work.releasing = false;
                        work.reclaiming = freed || makes_room || self.walks_paid <= now.saturating_add((FULL_WALKS - 1) * FULL_WALK_EVERY);
                        work.walk_from = (!freed && work.reclaiming && !makes_room).then(|| fs.space().free());
                        if work.walk_from.is_some() {
                            self.walks_paid = self.walks_paid.max(now).saturating_add(FULL_WALK_EVERY);
                        }
                    }
                    Err(e) => break Err(e),
                }
            }
            if work.reclaiming {
                let uncommitted = work.uncommitted;
                match step(fs, |fs| if uncommitted { fs.walk_uncommitted() } else { fs.reclaim() }) {
                    // No room for the commit a reclaim begins with: walk without it.
                    Err(Stop::Refuse(Refuse(code::FULL, _))) if !work.uncommitted => {
                        work.uncommitted = true;
                        continue;
                    }
                    Ok(()) => {
                        work.reclaiming = false;
                        // A walk that gave back this much was worth it, and writing it again costs a device more.
                        let gained = work.walk_from.take().map_or(0, |from| fs.space().free().saturating_sub(from));
                        if gained > 0 && gained >= fs.dev_mut().blocks() / WORTH_A_WALK {
                            self.walks_paid = self.walks_paid.saturating_sub(FULL_WALK_EVERY);
                        }
                    }
                    Err(e) => break Err(e),
                }
            }
            // The walk, then the commit of what it counted (a count in memory only would be lost at a restart).
            // Two steps: as one, a commit that had to wait for the device undid the walk, and the walk run again
            // took from the cache what the commit was waiting for (seen in the event loop's test, 2026-12-26).
            if work.recounting == 1 {
                match step(fs, |fs| fs.recount()) {
                    Ok(_) => work.recounting = 2,
                    Err(e) => break Err(e),
                }
            }
            if work.recounting == 2 {
                match step(fs, |fs| fs.commit()) {
                    Ok(()) => work.recounting = 0,
                    Err(e) => break Err(e),
                }
            }
            match self.command(fs, &env, who, rights, volume, device, now, msg, data, out, data_out, &mut work) {
                Err(Stop::Refuse(Refuse(code::FULL, _))) if !work.reclaimed => (work.releasing, work.reclaimed) = (true, true),
                // What snapshots hold of a namespace is right or too high between walks: a namespace is refused
                // only on a count a walk has made, and a device cannot make the node walk more often than this.
                Err(Stop::Refuse(Refuse(code::QUOTA, _))) if !work.recounted && now >= self.recount_after => {
                    (work.recounting, work.recounted) = (1, true);
                    (self.recount_after, self.recount_floor) = (now.saturating_add(RECOUNT_EVERY), now.saturating_add(RECOUNT_FLOOR));
                }
                r => break r,
            }
        };
        match r {
            Ok(reply) => Ok(reply),
            Err(Stop::Wait) => {
                self.work = Some(work);
                Err(Wait)
            }
            Err(Stop::Refuse(Refuse(c, d))) => Ok(Reply { len: error(out, Some(env.kind), Some(env.request), c, d), data: 0, durable_after: 0 }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn command<D: BlockDev>(&mut self, fs: &mut Fs<'_, D>, env: &Env<'_>, who: &dyn Authority, rights: Rights, volume: Volume, device: u64, now: u64, msg: &[u8], data: &[u8], out: &mut [u8], data_out: &mut [u8], work: &mut Work) -> Result<Reply, Stop> {
        let need = |ok: bool| if ok { Ok(()) } else { Err(refuse(code::DENIED)) };
        let ns = env.namespace;
        let mut r = payload(msg)?;
        let head = (env.kind, env.request);
        match env.kind {
            msg::BEGIN_PUT => {
                need(rights.write)?;
                let (mut object, mut chunks, mut base) = (None, None, None);
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => object = Some(uint(r)?),
                        1 => chunks = Some(uint(r)?),
                        2 => base = Some(uint(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let (Some(object), Some(chunks), Some(base)) = (object, chunks, base) else { return Err(refuse(code::BAD_MESSAGE)) };
                let object = u32::try_from(object).map_err(|_| refuse(code::BAD_MESSAGE))?;
                if chunks == 0 || chunks > MAX_CHUNKS as u64 || chunks > self.hashes.len() as u64 {
                    return Err(refuse(code::TOO_LARGE));
                }
                // A link is its device's own, and one chunk.
                if let Some(own) = link_of(object, device) {
                    need(own && chunks == 1)?;
                }
                let current = step(fs, |fs| Ok(fs.object(oid(ns, object))?.map_or(0, |i| i.generation)))?;
                if current != base {
                    return Err(Stop::Refuse(Refuse(code::CONFLICT, Some(current))));
                }
                // A finished transfer only keeps its answer for a client that sends its commit again: it does not
                // count against the device, and the oldest one gives its place when the table is full.
                let mine = self.transfers.iter().flatten().filter(|t| t.device == device && t.done.is_none()).count();
                let oldest_done = self.transfers.iter().enumerate().filter_map(|(i, t)| t.filter(|t| t.done.is_some()).map(|t| (t.last, i))).min().map(|(_, i)| i);
                let free = self.transfers.iter().position(Option::is_none).or(oldest_done);
                let (true, Some(free)) = (mine < PER_DEVICE, free) else { return Err(refuse(code::TOO_MANY)) };
                let id = self.new_id();
                let t = Transfer { id, device, namespace: ns, object, chunks: chunks as u16, base, last: now, staged: 0, done: None };
                if let Some(slot) = self.transfers.get_mut(free) {
                    *slot = Some(t);
                }
                let token = self.token(&t);
                Ok(answer(out, head, 0, &mut |w| {
                    w.map(2);
                    w.uint(0);
                    w.uint(u64::from(id));
                    w.uint(1);
                    w.bytes(&token);
                }))
            }
            msg::PUT_CHUNK => {
                need(rights.write)?;
                let (mut transfer, mut token, mut index, mut of, mut part_at) = (None, None, None, None, 0u64);
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => transfer = Some(uint(r)?),
                        1 => token = Some(bytes(r)?),
                        2 => index = Some(uint(r)?),
                        3 => of = Some(uint(r)?),
                        4 => part_at = uint(r)?,
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let (Some(transfer), Some(token), Some(index)) = (transfer, token, index) else { return Err(refuse(code::BAD_MESSAGE)) };
                let i = self.transfer(transfer, device, token).ok_or(refuse(code::BAD_TRANSFER))?;
                let t = self.transfers.get(i).copied().flatten().ok_or(refuse(code::BAD_TRANSFER))?;
                if t.done.is_some() || t.namespace != ns {
                    return Err(refuse(code::BAD_TRANSFER));
                }
                if index >= u64::from(t.chunks) {
                    return Err(refuse(code::BAD_MESSAGE));
                }
                let blocks = data.len() / BLOCK;
                if data.is_empty() || !data.len().is_multiple_of(BLOCK) || blocks > MAX_CHUNK_BLOCKS as usize {
                    return Err(refuse(code::TOO_LARGE));
                }
                // A link: one block, sent whole, that names the device that sends it. (The transfer is this
                // device's own: `transfer` above found it by the device.)
                if link_of(t.object, device).is_some() {
                    need(blocks == 1 && part_at == 0 && of.is_none_or(|of| of == 1) && data.get(LINK_NUMBER) == Some(&device.to_be_bytes()[..]))?;
                }
                let index = index as u16;
                // A chunk in parts (field 3, its whole length in blocks): the bulk data is the part at block
                // `part_at`, for a link or a buffer smaller than the chunk. Parts come in order.
                if let Some(of) = of {
                    let (of, part_at) = (u32::try_from(of).map_err(|_| refuse(code::TOO_LARGE))?, u32::try_from(part_at).map_err(|_| refuse(code::BAD_MESSAGE))?);
                    if of == 0 || of > MAX_CHUNK_BLOCKS || part_at as usize + blocks > of as usize {
                        return Err(refuse(code::TOO_LARGE));
                    }
                    let end = part_at + blocks as u32;
                    if !matches!(work.stage, Stage::Upload(..)) {
                        let held = self.open.get(i).and_then(|o| o.as_ref()).filter(|up| up.of() == (t.id, index) && up.progress().1 == of).cloned();
                        let done = held.as_ref().map_or(0, |up| up.progress().0);
                        let up = match held {
                            // The next part.
                            Some(up) if done == part_at => up,
                            // The part before, sent again: it is written; say where the chunk is.
                            Some(_) if done == end => {
                                self.touch(i, now);
                                return Ok(answer(out, head, 0, &mut |w| {
                                    w.map(2);
                                    w.uint(0);
                                    w.uint(u64::from(index));
                                    w.uint(2);
                                    w.uint(u64::from(done));
                                }));
                            }
                            // The first part: the chunk begins (again, if some of it was here).
                            _ if part_at == 0 => {
                                self.room(fs, ns, Some((t.id, index)), u64::from(of))?;
                                let (was, up) = step(fs, |fs| Ok((fs.staged_len(t.id, index)?, fs.stage_begin(t.id, index, of)?)))?;
                                self.restaged(i, was, of);
                                up
                            }
                            // The last part sent again: the chunk is staged, and its hash is the answer.
                            None if end == of => match step(fs, |fs| fs.staged(t.id, index))? {
                                Some(hash) => {
                                    self.touch(i, now);
                                    return Ok(answer(out, head, 0, &mut |w| {
                                        w.map(2);
                                        w.uint(0);
                                        w.uint(u64::from(index));
                                        w.uint(1);
                                        w.bytes(&hash);
                                    }));
                                }
                                None => return Err(Stop::Refuse(Refuse(code::OUT_OF_ORDER, Some(0)))),
                            },
                            _ => return Err(Stop::Refuse(Refuse(code::OUT_OF_ORDER, Some(u64::from(done))))),
                        };
                        work.stage = Stage::Upload(up, 0);
                    }
                    let hash = loop {
                        let Stage::Upload(up, at) = &work.stage else { return Err(refuse(code::BAD_MESSAGE)) };
                        let (up, at) = (up.clone(), *at);
                        if at >= data.len() {
                            break None;
                        }
                        let part = data.get(at..(at + STAGE_STEP * BLOCK).min(data.len())).ok_or(refuse(code::BAD_MESSAGE))?;
                        let (up, h) = step(fs, |fs| {
                            let mut u = up.clone();
                            let h = fs.stage_part(&mut u, part)?;
                            Ok((u, h))
                        })?;
                        if h.is_some() {
                            break h;
                        }
                        work.stage = Stage::Upload(up, at + part.len());
                    };
                    let Stage::Upload(up, _) = core::mem::replace(&mut work.stage, Stage::Start) else { return Err(refuse(code::BAD_MESSAGE)) };
                    if let Some(slot) = self.open.get_mut(i) {
                        *slot = hash.is_none().then_some(up);
                    }
                    self.touch(i, now);
                    return Ok(answer(out, head, 0, &mut |w| {
                        w.map(2);
                        w.uint(0);
                        w.uint(u64::from(index));
                        match &hash {
                            Some(h) => {
                                w.uint(1);
                                w.bytes(h);
                            }
                            None => {
                                w.uint(2);
                                w.uint(u64::from(end));
                            }
                        }
                    }));
                }
                let hash = if blocks <= STAGE_STEP {
                    self.room(fs, ns, Some((t.id, index)), blocks as u64)?;
                    let (was, hash) = step(fs, |fs| Ok((fs.staged_len(t.id, index)?, fs.stage_chunk(t.id, index, data)?)))?;
                    self.restaged(i, was, blocks as u32);
                    hash
                } else {
                    loop {
                        let (up, at) = match &work.stage {
                            Stage::Upload(up, at) => (up.clone(), *at),
                            _ => {
                                self.room(fs, ns, Some((t.id, index)), blocks as u64)?;
                                let (was, up) = step(fs, |fs| Ok((fs.staged_len(t.id, index)?, fs.stage_begin(t.id, index, blocks as u32)?)))?;
                                self.restaged(i, was, blocks as u32);
                                work.stage = Stage::Upload(up.clone(), 0);
                                (up, 0)
                            }
                        };
                        let part = data.get(at..(at + STAGE_STEP * BLOCK).min(data.len())).ok_or(refuse(code::BAD_MESSAGE))?;
                        let (up, h) = step(fs, |fs| {
                            let mut u = up.clone();
                            let h = fs.stage_part(&mut u, part)?;
                            Ok((u, h))
                        })?;
                        if let Some(h) = h {
                            break h;
                        }
                        work.stage = Stage::Upload(up, at + part.len());
                    }
                };
                self.touch(i, now);
                Ok(answer(out, head, 0, &mut |w| {
                    w.map(2);
                    w.uint(0);
                    w.uint(u64::from(index));
                    w.uint(1);
                    w.bytes(&hash);
                }))
            }
            msg::ABORT_TRANSFER => {
                need(rights.write)?;
                let (mut transfer, mut token) = (None, None);
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => transfer = Some(uint(r)?),
                        1 => token = Some(bytes(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let (Some(transfer), Some(token)) = (transfer, token) else { return Err(refuse(code::BAD_MESSAGE)) };
                // No such transfer of this device: it is gone already (this request sent again, or it went idle),
                // and that is what was asked for. One that is there needs its token.
                let mut root = 0;
                if self.transfers.iter().flatten().any(|t| u64::from(t.id) == transfer && t.device == device) {
                    let i = self.transfer(transfer, device, token).ok_or(refuse(code::BAD_TRANSFER))?;
                    let t = self.transfers.get(i).copied().flatten().ok_or(refuse(code::BAD_TRANSFER))?;
                    // A transfer that has committed is an object: there is nothing left to give up.
                    if t.done.is_some() || t.namespace != ns {
                        return Err(refuse(code::BAD_TRANSFER));
                    }
                    // Its chunks are forgotten in a commit of their own; their blocks come back at a reclaim
                    // once no root in the ring names them.
                    step(fs, |fs| {
                        fs.abandon_transfer(t.id, t.chunks)?;
                        fs.commit()
                    })?;
                    if let Some(slot) = self.transfers.get_mut(i) {
                        *slot = None;
                    }
                    root = fs.generation();
                }
                Ok(answer(out, head, root, &mut |w| w.map(0)))
            }
            msg::RESUME_TRANSFER => {
                need(rights.write)?;
                let (mut transfer, mut token) = (None, None);
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => transfer = Some(uint(r)?),
                        1 => token = Some(bytes(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let (Some(transfer), Some(token)) = (transfer, token) else { return Err(refuse(code::BAD_MESSAGE)) };
                let i = self.transfer(transfer, device, token).ok_or(refuse(code::BAD_TRANSFER))?;
                let t = self.transfers.get(i).copied().flatten().ok_or(refuse(code::BAD_TRANSFER))?;
                if t.done.is_some() || t.namespace != ns {
                    return Err(refuse(code::BAD_TRANSFER));
                }
                if !matches!(work.stage, Stage::Resume(..)) {
                    work.stage = Stage::Resume(0, [(0, 0); RANGES], 0, false);
                }
                // As many ranges as the answer's buffer holds; the rest is `more`.
                let fit = (out.len().saturating_sub(ROOM) / RANGE).clamp(1, RANGES);
                loop {
                    let Stage::Resume(next, ranges, n, more) = &mut work.stage else { return Err(refuse(code::BAD_MESSAGE)) };
                    if *next >= t.chunks || *more {
                        break;
                    }
                    let to = (*next as usize + RESUME_STEP).min(t.chunks as usize) as u16;
                    let from = *next;
                    let mut found = [false; RESUME_STEP];
                    step(fs, |fs| {
                        for (j, f) in (from..to).zip(found.iter_mut()) {
                            *f = fs.staged(t.id, j)?.is_some();
                        }
                        Ok(())
                    })?;
                    for (j, f) in (from..to).zip(found) {
                        if f {
                            continue;
                        }
                        match n.checked_sub(1).and_then(|l| ranges.get_mut(l)) {
                            Some(last) if last.1 == j => last.1 = j + 1,
                            _ if *n >= fit => {
                                *more = true;
                                break;
                            }
                            _ => {
                                if let Some(r) = ranges.get_mut(*n) {
                                    *r = (j, j + 1);
                                }
                                *n += 1;
                            }
                        }
                    }
                    *next = to;
                }
                let Stage::Resume(_, ranges, n, more) = &work.stage else { return Err(refuse(code::BAD_MESSAGE)) };
                self.touch(i, now);
                let list = ranges.get(..*n).unwrap_or(&[]);
                Ok(answer(out, head, 0, &mut |w| {
                    w.map(2);
                    w.uint(0);
                    w.array(list.len() as u64);
                    for (a, b) in list {
                        w.array(2);
                        w.uint(u64::from(*a));
                        w.uint(u64::from(*b));
                    }
                    w.uint(1);
                    w.bool(*more);
                }))
            }
            msg::COMMIT_OBJECT => {
                need(rights.write)?;
                let (mut transfer, mut token, mut manifest, mut object, mut base, mut count) = (None, None, None, None, None, None);
                let hashes = &mut *self.hashes;
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => transfer = Some(uint(r)?),
                        1 => token = Some(bytes(r)?),
                        2 => {
                            let n = match r.next_item() {
                                Some(Item::Array(n)) => n,
                                _ => return Err(refuse(code::BAD_MESSAGE)),
                            };
                            if n == 0 || n > hashes.len() as u64 || n > MAX_CHUNKS as u64 {
                                return Err(refuse(code::TOO_LARGE));
                            }
                            for h in hashes.iter_mut().take(n as usize) {
                                *h = bytes(r)?.try_into().map_err(|_| refuse(code::BAD_MESSAGE))?;
                            }
                            count = Some(n as usize);
                        }
                        3 => manifest = Some(bytes(r)?),
                        4 => object = Some(uint(r)?),
                        5 => base = Some(uint(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let (Some(transfer), Some(token), Some(manifest), Some(object), Some(base), Some(count)) = (transfer, token, manifest, object, base, count) else {
                    return Err(refuse(code::BAD_MESSAGE));
                };
                let object = u32::try_from(object).map_err(|_| refuse(code::BAD_MESSAGE))?;
                if manifest.len() > MANIFEST_MAX {
                    return Err(refuse(code::TOO_LARGE));
                }
                let hashes = self.hashes.get(..count).ok_or(refuse(code::TOO_LARGE))?;
                let id = oid(ns, object);
                let commit_answer = |out: &mut [u8], generation: u64, root: u64| {
                    let len = answer(out, head, root, &mut |w| {
                        w.map(4);
                        w.uint(0);
                        w.uint(u64::from(object));
                        w.uint(1);
                        w.uint(generation);
                        // The state the answer reports (section 8): 1, durable on the primary.
                        w.uint(2);
                        w.uint(1);
                        w.uint(3);
                        w.uint(root);
                    });
                    Ok(len)
                };
                let Some(i) = self.transfer(transfer, device, token) else {
                    // The node does not know the transfer (a restart, a time-out): a client sending again a commit
                    // that was made gets the same answer, if the object is what it sends.
                    let Some(generation) = step(fs, |fs| made(fs, id, base, hashes, manifest))? else { return Err(refuse(code::BAD_TRANSFER)) };
                    // The object may be in memory only (its commit was refused before it reached the device):
                    // it is committed before it is answered. Nothing happens if it is on the device already.
                    step(fs, |fs| fs.commit())?;
                    return commit_answer(out, generation, fs.generation());
                };
                let t = self.transfers.get(i).copied().flatten().ok_or(refuse(code::BAD_TRANSFER))?;
                if let Some((generation, root)) = t.done {
                    return commit_answer(out, generation, root);
                }
                if t.namespace != ns || t.object != object || t.base != base || usize::from(t.chunks) != hashes.len() {
                    return Err(refuse(code::BAD_MESSAGE));
                }
                let generation = match work.stage {
                    Stage::Built(g) => g,
                    _ => {
                        // The record and its lists of chunks are the namespace's blocks too.
                        let lists = if hashes.len() > object::INLINE_CHUNKS { hashes.len().div_ceil(object::LIST_EXTENTS) } else { 0 };
                        self.room(fs, ns, None, 2 + 2 * lists as u64)?;
                        let current = step(fs, |fs| Ok(fs.object(id)?.map_or(0, |i| i.generation)))?;
                        let g = if current == base {
                            loop {
                                match step(fs, |fs| fs.commit_object_step(id, t.id, hashes, manifest)) {
                                    Ok(Some(g)) => break g,
                                    Ok(None) => {}
                                    Err(Stop::Refuse(Refuse(code::NOT_FOUND, _))) => return Err(refuse(code::INCOMPLETE)),
                                    Err(e) => return Err(e),
                                }
                            }
                        } else if current == base.saturating_add(1) && step(fs, |fs| made(fs, id, base, hashes, manifest))?.is_some() {
                            // This commit sent again after the node built the object and was refused at the
                            // commit below (the device did not take it): the object is there, in memory only.
                            // It is not a conflict with itself; it is committed now.
                            current
                        } else {
                            return Err(Stop::Refuse(Refuse(code::CONFLICT, Some(current))));
                        };
                        work.stage = Stage::Built(g);
                        g
                    }
                };
                step(fs, |fs| fs.commit())?;
                let root = fs.generation();
                if let Some(Some(t)) = self.transfers.get_mut(i) {
                    t.done = Some((generation, root));
                    t.last = now;
                }
                // Counted once: a commit sent again is answered from `done` above.
                self.count(device, now, (base != 0).then_some((ns, u64::from(object))), |a| {
                    if base == 0 {
                        a.created = a.created.saturating_add(1);
                    } else {
                        a.replaced = a.replaced.saturating_add(1);
                    }
                    a.blocks = a.blocks.saturating_add(u64::from(t.staged));
                });
                commit_answer(out, generation, root)
            }
            msg::DELETE_OBJECT => {
                need(rights.delete)?;
                let (mut object, mut base) = (None, None);
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => object = Some(uint(r)?),
                        1 => base = Some(uint(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let (Some(object), Some(base)) = (object, base) else { return Err(refuse(code::BAD_MESSAGE)) };
                let object = u32::try_from(object).map_err(|_| refuse(code::BAD_MESSAGE))?;
                // A link is deleted by its own device only: no other takes it away.
                need(link_of(object, device) != Some(false))?;
                let id = oid(ns, object);
                if !matches!(work.stage, Stage::Deleted) {
                    let current = step(fs, |fs| Ok(fs.object(id)?.map_or(0, |i| i.generation)))?;
                    if current != 0 {
                        if current != base {
                            return Err(Stop::Refuse(Refuse(code::CONFLICT, Some(current))));
                        }
                        step(fs, |fs| fs.delete_object(id))?;
                        work.stage = Stage::Deleted;
                    }
                }
                // Already gone (a delete sent again): the same result. The commit runs then too: the object may
                // be gone in memory only, by a delete whose commit was refused before it reached the device, and
                // an answer must not say more than the device holds. With nothing changed it does nothing.
                step(fs, |fs| fs.commit())?;
                if matches!(work.stage, Stage::Deleted) {
                    // Counted once: a delete sent again finds nothing and does not come here.
                    self.count(device, now, Some((ns, u64::from(object))), |a| a.deleted = a.deleted.saturating_add(1));
                }
                let root = fs.generation();
                Ok(answer(out, head, root, &mut |w| {
                    w.map(1);
                    w.uint(0);
                    w.uint(root);
                }))
            }
            msg::GET_OBJECT => {
                need(rights.read)?;
                let (mut object, mut index, mut part_at, mut part_len, mut snapshot) = (None, None, None, u64::MAX, None);
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => object = Some(uint(r)?),
                        1 => index = Some(uint(r)?),
                        2 => part_at = Some(uint(r)?),
                        3 => part_len = uint(r)?,
                        // The object as snapshot 4 holds it, not as it is now: an older version, or one since
                        // deleted, read without restoring the volume. The same right as any read.
                        4 => snapshot = Some(uint(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                if snapshot.is_some_and(|n| n >= hpsf::object::MAX_SNAPSHOTS) {
                    return Err(refuse(code::BAD_MESSAGE));
                }
                let Some(object) = object else { return Err(refuse(code::BAD_MESSAGE)) };
                let id = oid(ns, u32::try_from(object).map_err(|_| refuse(code::BAD_MESSAGE))?);
                let Some(index) = index else {
                    let mut m = [0u8; MANIFEST_MAX];
                    let (info, n) = look(fs, snapshot, |fs| {
                        let info = fs.object(id)?.ok_or(FsError::Missing)?;
                        Ok((info, fs.read_manifest(id, &mut m)?))
                    })?;
                    let manifest = m.get(..n).unwrap_or(&[]);
                    return Ok(answer(out, head, 0, &mut |w| {
                        w.map(4);
                        w.uint(0);
                        w.uint(info.generation);
                        w.uint(1);
                        w.uint(info.chunks as u64);
                        w.uint(2);
                        w.bytes(manifest);
                        w.uint(3);
                        w.bytes(&info.merkle_root);
                    }));
                };
                let index = usize::try_from(index).map_err(|_| refuse(code::BAD_MESSAGE))?;
                // A part of the chunk (field 2, the block it starts at; field 3, how many blocks at most): for a
                // link or a buffer smaller than the chunk. The node does not check a part against the chunk's
                // hash, which covers the whole chunk: the client does once it has all the parts (it has the hash
                // from the answer), and `VERIFY_OBJECT` is the node's own check.
                if let Some(part_at) = part_at {
                    if !matches!(work.stage, Stage::Read(..)) {
                        let (x, g) = look(fs, snapshot, |fs| {
                            let info = fs.object(id)?.ok_or(FsError::Missing)?;
                            Ok((fs.chunk(id, index)?, info.generation))
                        })?;
                        work.stage = Stage::Read(x, g, 0, Sha256::new());
                    }
                    let Stage::Read(x, g, _, _) = &work.stage else { return Err(refuse(code::BAD_MESSAGE)) };
                    let (x, g) = (*x, *g);
                    let part_at = u32::try_from(part_at).ok().filter(|a| *a < x.blocks).ok_or(refuse(code::BAD_MESSAGE))?;
                    let room = u32::try_from(data_out.len() / BLOCK).unwrap_or(u32::MAX);
                    let want = u32::try_from(part_len).unwrap_or(u32::MAX).min(x.blocks - part_at).min(room);
                    if want == 0 {
                        return Err(refuse(code::BAD_MESSAGE));
                    }
                    loop {
                        let Stage::Read(_, _, read, _) = &mut work.stage else { return Err(refuse(code::BAD_MESSAGE)) };
                        if *read >= want {
                            break;
                        }
                        let n = (want - *read).min(STAGE_STEP as u32);
                        let from = *read as usize * BLOCK;
                        let dst = data_out.get_mut(from..from + n as usize * BLOCK).ok_or(refuse(code::TOO_LARGE))?;
                        let first = part_at + *read;
                        step(fs, |fs| fs.read_chunk_blocks(&x, first, dst))?;
                        *read += n;
                    }
                    let len_out = answer(out, head, 0, &mut |w| {
                        w.map(5);
                        w.uint(0);
                        w.uint(g);
                        w.uint(1);
                        w.uint(index as u64);
                        w.uint(2);
                        w.bytes(&x.hash);
                        w.uint(3);
                        w.uint(u64::from(x.blocks));
                        w.uint(4);
                        w.uint(u64::from(part_at));
                    });
                    return Ok(Reply { data: want as usize * BLOCK, ..len_out });
                }
                if !matches!(work.stage, Stage::Read(..)) {
                    let (x, g) = look(fs, snapshot, |fs| {
                        let info = fs.object(id)?.ok_or(FsError::Missing)?;
                        Ok((fs.chunk(id, index)?, info.generation))
                    })?;
                    if x.blocks as usize * BLOCK > data_out.len() {
                        return Err(refuse(code::TOO_LARGE));
                    }
                    work.stage = Stage::Read(x, g, 0, Sha256::new());
                }
                loop {
                    let Stage::Read(x, g, at, h) = &mut work.stage else { return Err(refuse(code::BAD_MESSAGE)) };
                    if *at >= x.blocks {
                        break;
                    }
                    let n = (x.blocks - *at).min(STAGE_STEP as u32);
                    let from = *at as usize * BLOCK;
                    let dst = data_out.get_mut(from..from + n as usize * BLOCK).ok_or(refuse(code::TOO_LARGE))?;
                    let (xx, first) = (*x, *at);
                    let _ = g;
                    step(fs, |fs| fs.read_chunk_blocks(&xx, first, dst))?;
                    h.update(&*dst);
                    *at += n;
                }
                let Stage::Read(x, g, _, h) = &work.stage else { return Err(refuse(code::BAD_MESSAGE)) };
                let len = x.blocks as usize * BLOCK;
                if <[u8; 32]>::from(h.clone().finalize()) != x.hash {
                    // What was read is not the chunk the record names: none of it is sent.
                    data_out.iter_mut().take(len).for_each(|b| *b = 0);
                    return Err(refuse(code::DAMAGED));
                }
                let (g, hash) = (*g, x.hash);
                let len_out = answer(out, head, 0, &mut |w| {
                    w.map(3);
                    w.uint(0);
                    w.uint(g);
                    w.uint(1);
                    w.uint(index as u64);
                    w.uint(2);
                    w.bytes(&hash);
                });
                Ok(Reply { data: len, ..len_out })
            }
            msg::VERIFY_OBJECT => {
                need(rights.read)?;
                let (mut object, mut first) = (None, 0u64);
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => object = Some(uint(r)?),
                        1 => first = uint(r)?,
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let Some(object) = object else { return Err(refuse(code::BAD_MESSAGE)) };
                let id = oid(ns, u32::try_from(object).map_err(|_| refuse(code::BAD_MESSAGE))?);
                let first = usize::try_from(first).map_err(|_| refuse(code::BAD_MESSAGE))?;
                // The bulk buffer is only the place the blocks are read into: nothing of it is sent.
                let room = (data_out.len() / BLOCK).min(STAGE_STEP);
                if room == 0 {
                    return Err(refuse(code::TOO_LARGE));
                }
                if !matches!(work.stage, Stage::Verify(..)) {
                    let info = step(fs, |fs| fs.object(id)?.ok_or(FsError::Missing))?;
                    if first > info.chunks {
                        return Err(refuse(code::BAD_MESSAGE));
                    }
                    work.stage = Stage::Verify(info.generation, info.chunks, first, None, 0);
                }
                let mut damaged = None;
                loop {
                    let Stage::Verify(_, chunks, index, cur, read) = &mut work.stage else { return Err(refuse(code::BAD_MESSAGE)) };
                    if *index >= *chunks || (cur.is_none() && *read >= VERIFY_BLOCKS) {
                        break;
                    }
                    let i = *index;
                    let (x, at, h) = match cur {
                        Some(c) => c,
                        None => {
                            let x = step(fs, |fs| fs.chunk(id, i))?;
                            cur.insert((x, 0, Sha256::new()))
                        }
                    };
                    let good = if *at < x.blocks {
                        let n = (x.blocks - *at).min(room as u32);
                        let dst = data_out.get_mut(..n as usize * BLOCK).ok_or(refuse(code::TOO_LARGE))?;
                        let (xx, from) = (*x, *at);
                        match step(fs, |fs| fs.read_chunk_blocks(&xx, from, dst)) {
                            Ok(()) => {
                                h.update(&*dst);
                                *at += n;
                                *read += n;
                                continue;
                            }
                            // A block the device cannot read is damage to report, as a failed hash is.
                            Err(Stop::Refuse(Refuse(code::DAMAGED, _))) => false,
                            Err(e) => return Err(e),
                        }
                    } else {
                        <[u8; 32]>::from(h.clone().finalize()) == x.hash
                    };
                    if !good {
                        damaged = Some(i);
                        break;
                    }
                    *cur = None;
                    *index += 1;
                }
                data_out.iter_mut().take(room * BLOCK).for_each(|b| *b = 0);
                let Stage::Verify(g, chunks, index, _, _) = &work.stage else { return Err(refuse(code::BAD_MESSAGE)) };
                let (g, next) = (*g, (*index < *chunks && damaged.is_none()).then_some(*index));
                Ok(answer(out, head, 0, &mut |w| {
                    w.map(3);
                    w.uint(0);
                    w.uint(g);
                    w.uint(1);
                    match next {
                        Some(n) => w.uint(n as u64),
                        None => w.null(),
                    }
                    w.uint(2);
                    match damaged {
                        Some(d) => w.uint(d as u64),
                        None => w.null(),
                    }
                }))
            }
            msg::LIST_OBJECTS => {
                need(rights.read)?;
                let (mut cursor, mut limit, mut snapshot) = (0u64, LIST_MAX as u64, None);
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => cursor = uint(r)?,
                        1 => limit = uint(r)?,
                        // The namespace as snapshot 2 holds it.
                        2 => snapshot = Some(uint(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                if snapshot.is_some_and(|n| n >= hpsf::object::MAX_SNAPSHOTS) {
                    return Err(refuse(code::BAD_MESSAGE));
                }
                let cursor = u32::try_from(cursor).map_err(|_| refuse(code::BAD_MESSAGE))?;
                // The manifests of the page are kept in `data_out` while it is built (a list sends no bulk data):
                // not on the stack, which in the kernel's service is small. As many entries as it holds.
                let page = &mut *data_out;
                let limit = (limit as usize).clamp(1, LIST_MAX).min(page.len() / MANIFEST_MAX);
                if limit == 0 {
                    return Err(refuse(code::TOO_LARGE));
                }
                let mut entries = [(0u32, 0u64, 0usize, 0usize); LIST_MAX];
                // A page ends where the answer's buffer does: the cursor names the first entry left out.
                let fit = out.len().saturating_sub(ROOM);
                let (n, next) = look(fs, snapshot, |fs| {
                    let mut from = oid(ns, cursor);
                    let (mut n, mut used) = (0, 0usize);
                    while let Some(id) = fs.next_object(from)? {
                        if id >> 32 != u64::from(ns) {
                            return Ok((n, None));
                        }
                        if n == limit {
                            return Ok((n, Some(id as u32)));
                        }
                        let info = fs.object(id)?.ok_or(FsError::Corrupt)?;
                        let m = page.get_mut(n * MANIFEST_MAX..(n + 1) * MANIFEST_MAX).ok_or(FsError::Size)?;
                        let len = fs.read_manifest(id, m)?;
                        used += ENTRY + len;
                        if n > 0 && used > fit {
                            return Ok((n, Some(id as u32)));
                        }
                        if let Some(e) = entries.get_mut(n) {
                            *e = (id as u32, info.generation, info.chunks, len);
                        }
                        n += 1;
                        from = id + 1;
                    }
                    Ok((n, None))
                })?;
                let root = fs.generation();
                Ok(answer(out, head, 0, &mut |w| {
                    w.map(3);
                    w.uint(0);
                    w.array(n as u64);
                    for (e, m) in entries.iter().zip(page.chunks(MANIFEST_MAX)).take(n) {
                        w.array(4);
                        w.uint(u64::from(e.0));
                        w.uint(e.1);
                        w.uint(e.2 as u64);
                        w.bytes(m.get(..e.3).unwrap_or(&[]));
                    }
                    w.uint(1);
                    match next {
                        Some(c) => w.uint(u64::from(c)),
                        None => w.null(),
                    }
                    w.uint(2);
                    w.uint(root);
                }))
            }
            msg::GET_STORAGE_STATUS => {
                need(rights.status)?;
                fields(&mut r, &mut |_, _| Err(refuse(code::BAD_MESSAGE)))?;
                let (root, used, total) = (fs.generation(), fs.space().count(), fs.dev_mut().blocks());
                // The namespace's own blocks and its limit (0: none). What it holds is left out on a volume
                // that is not counted: no number is better than a wrong one.
                let (mine, limit, stored) = step(fs, |fs| Ok((fs.used(ns)?, fs.limit(ns)?, fs.schedule()?)))?;
                // The schedule in force: the owner's if the volume holds one the owner may set, else the
                // service's. Read from the volume here, so it is right before the first tick too.
                let own = stored.map(|s| Schedule { every: s.every, keep: s.keep, lock: s.lock }).filter(Schedule::allowed);
                let (sch, set) = (own.or(self.schedule), stored.filter(|_| own.is_some()));
                let skipped = self.skipped;
                Ok(answer(out, head, 0, &mut |w| {
                    w.map(6 + 2 * u64::from(mine.is_some()) + 3 * u64::from(sch.is_some()) + 2 * u64::from(set.is_some()) + u64::from(skipped));
                    w.uint(0);
                    w.uint(root);
                    w.uint(1);
                    w.uint(total);
                    w.uint(2);
                    w.uint(used);
                    // The secondary: 0, absent. Never reported healthy when it is not there (section 8).
                    w.uint(3);
                    w.uint(0);
                    if let Some(u) = mine {
                        w.uint(4);
                        w.uint(u.live);
                        w.uint(5);
                        w.uint(u.held);
                    }
                    w.uint(6);
                    w.uint(limit);
                    if let Some(s) = sch {
                        for (k, v) in [(7, s.every), (8, s.keep), (9, s.lock)] {
                            w.uint(k);
                            w.uint(v);
                        }
                    }
                    // When the owner set it, and how many times it has been set: a change shows to every device.
                    if let Some(s) = set {
                        w.uint(10);
                        w.uint(s.at);
                        w.uint(11);
                        w.uint(s.changes);
                    }
                    if skipped {
                        w.uint(12);
                        w.uint(1);
                    }
                    // The number this node knows the asking device by: what another device names to have
                    // it removed (`REMOVE_DEVICE`). Nothing secret; the device's own.
                    w.uint(13);
                    w.uint(device);
                }))
            }
            msg::REMOVE_DEVICE => {
                need(volume.owner)?;
                let mut gone = None;
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => gone = Some(uint(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let gone = gone.ok_or(refuse(code::BAD_MESSAGE))?;
                // Not on itself: a device does not lock its owner out by a slip, and the answer would have
                // no session to travel in.
                need(gone != device)?;
                // Nothing of the volume is read or written here, so this arm never waits and the session
                // layer is asked once.
                match who.remove_device(gone) {
                    Removal::Unsupported => return Err(refuse(code::UNKNOWN_COMMAND)),
                    Removal::Unknown => return Err(refuse(code::NOT_FOUND)),
                    Removal::Removed => {}
                }
                // Nothing of the volume to wait for: whether the removal outlives a restart is the session
                // layer's to keep (the node's journal).
                Ok(answer(out, head, 0, &mut |w| {
                    w.map(1);
                    w.uint(0);
                    w.uint(gone);
                }))
            }
            msg::SET_SCHEDULE => {
                need(volume.owner)?;
                let (mut every, mut keep, mut lock) = (None, None, None);
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => every = Some(uint(r)?),
                        1 => keep = Some(uint(r)?),
                        2 => lock = Some(uint(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let (Some(every), Some(keep), Some(lock)) = (every, keep, lock) else { return Err(refuse(code::BAD_MESSAGE)) };
                let sch = Schedule { every, keep, lock };
                // Nothing here turns the schedule off or goes below the floor: that is not a device's to ask
                // (threat model E3).
                if !sch.allowed() {
                    return Err(Stop::Refuse(Refuse(code::BAD_SCHEDULE, Some(every.clamp(Schedule::EVERY_MIN, Schedule::EVERY_MAX).saturating_add(Schedule::FLOOR)))));
                }
                // A schedule runs on the wall clock, and the record says when it was set.
                let Some(wall) = self.wall else { return Err(Stop::Refuse(Refuse(code::NO_CLOCK, None))) };
                // Set and committed as one step: the schedule is in force when it is answered. Locks that
                // exist are dates on their snapshots and are not touched.
                step(fs, |fs| {
                    let changes = fs.schedule()?.map_or(0, |s| s.changes).saturating_add(1);
                    fs.set_schedule(&hpsf::quota::Stored { every, keep, lock, at: wall, by: device, changes })?;
                    fs.commit()
                })?;
                (self.owner, self.owner_read) = (Some(sch), true);
                (self.scheduled, self.due, self.not_before) = (None, None, 0);
                let root = fs.generation();
                Ok(answer(out, head, root, &mut |w| {
                    w.map(1);
                    w.uint(0);
                    w.uint(root);
                }))
            }
            msg::SET_QUOTA => {
                need(volume.owner)?;
                let mut blocks = None;
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => blocks = Some(uint(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let blocks = blocks.ok_or(refuse(code::BAD_MESSAGE))?;
                // Set and committed as one step: a limit is in force when it is answered.
                step(fs, |fs| {
                    fs.set_limit(ns, blocks)?;
                    fs.commit()
                })?;
                let root = fs.generation();
                Ok(answer(out, head, root, &mut |w| {
                    w.map(2);
                    w.uint(0);
                    w.uint(root);
                    w.uint(1);
                    w.uint(blocks);
                }))
            }
            msg::CREATE_SNAPSHOT => {
                need(volume.snapshot)?;
                let (mut number, mut lock, mut label) = (None, 0u64, None);
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => number = Some(uint(r)?),
                        1 => lock = uint(r)?,
                        2 => label = Some(bytes(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let (Some(number), Some(label)) = (number, label) else { return Err(refuse(code::BAD_MESSAGE)) };
                if number >= object::MAX_SNAPSHOTS {
                    return Err(refuse(code::BAD_MESSAGE));
                }
                // The node's own numbers: a device cannot take one, so it cannot stand in the schedule's way.
                if number >= SCHEDULED {
                    return Err(refuse(code::DENIED));
                }
                if label.len() > object::LABEL_MAX {
                    return Err(refuse(code::TOO_LARGE));
                }
                // Sent again: the snapshot it made is there with the same lock and label, and is answered again.
                let made = step(fs, |fs| {
                    let Some(info) = fs.snapshot(number)? else { return Ok(None) };
                    let mut l = [0u8; object::LABEL_MAX];
                    let n = fs.snapshot_label(number, &mut l)?;
                    Ok(Some((info, same(l.get(..n).unwrap_or(&[]), label))))
                })?;
                let generation = match made {
                    Some((info, true)) if info.lock_until == lock => info.generation,
                    Some(_) => return Err(refuse(code::EXISTS)),
                    None => {
                        // A lock is a date, so the node must know the time to bound it. One that is there already
                        // is answered above whatever the time is now.
                        if lock > 0 {
                            let Some(wall) = self.wall else { return Err(Stop::Refuse(Refuse(code::NO_CLOCK, Some(lock)))) };
                            let latest = wall.saturating_add(DEVICE_LOCK_MAX);
                            if lock > latest {
                                return Err(Stop::Refuse(Refuse(code::TOO_LARGE, Some(latest))));
                            }
                        }
                        step(fs, |fs| fs.create_snapshot(number, lock, label))?
                    }
                };
                let root = fs.generation();
                Ok(answer(out, head, root, &mut |w| {
                    w.map(3);
                    w.uint(0);
                    w.uint(number);
                    w.uint(1);
                    w.uint(generation);
                    w.uint(2);
                    w.uint(root);
                }))
            }
            msg::RESTORE_SNAPSHOT => {
                need(volume.owner)?;
                let mut number = None;
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => number = Some(uint(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let number = number.filter(|n| *n < object::MAX_SNAPSHOTS).ok_or(refuse(code::BAD_MESSAGE))?;
                // Restore and commit as one step: a restore left uncommitted would mix with the next command.
                step(fs, |fs| {
                    fs.restore_snapshot(number)?;
                    fs.commit()
                })?;
                let root = fs.generation();
                Ok(answer(out, head, root, &mut |w| {
                    w.map(1);
                    w.uint(0);
                    w.uint(root);
                }))
            }
            msg::DELETE_SNAPSHOT => {
                need(volume.snapshot)?;
                let mut number = None;
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => number = Some(uint(r)?),
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                let number = number.filter(|n| *n < object::MAX_SNAPSHOTS).ok_or(refuse(code::BAD_MESSAGE))?;
                // A lock holds against every device. Removing a locked snapshot needs the owner's signed recovery
                // request and a notice period (threat model E3), which this slice does not take.
                // A lock is a date: without the time, a locked snapshot stays (one never locked can go).
                let wall = self.wall;
                let gone = step(fs, |fs| match (fs.snapshot(number)?, wall) {
                    (None, _) => Ok(Ok(true)),
                    (Some(info), None) if info.lock_until > 0 => Ok(Err((code::NO_CLOCK, info.lock_until))),
                    (Some(info), Some(t)) if t < info.lock_until => Ok(Err((code::LOCKED, info.lock_until))),
                    (Some(_), _) => {
                        fs.delete_snapshot(number, wall.unwrap_or(0))?;
                        fs.commit()?;
                        Ok(Ok(false))
                    }
                })?;
                match gone {
                    Err((why, until)) => return Err(Stop::Refuse(Refuse(why, Some(until)))),
                    // A snapshot that is gone holds nothing more, and only a walk shows it: the next namespace
                    // at its limit is counted anew without waiting. Removing a snapshot is the way to make
                    // room, and it takes the volume's snapshot right, so a device at its limit alone gains no
                    // walk by this. Not at once if the node has just walked: one such walk in [`RECOUNT_FLOOR`].
                    Ok(false) => {
                        self.recount_after = self.recount_after.min(self.recount_floor);
                    }
                    Ok(true) => {}
                }
                let root = fs.generation();
                Ok(answer(out, head, root, &mut |w| {
                    w.map(1);
                    w.uint(0);
                    w.uint(root);
                }))
            }
            msg::LIST_SNAPSHOTS => {
                need(rights.read || volume.snapshot || volume.owner)?;
                let mut cursor = 0u64;
                fields(&mut r, &mut |k, r| {
                    match k {
                        0 => cursor = uint(r)?,
                        _ => return Err(refuse(code::BAD_MESSAGE)),
                    }
                    Ok(())
                })?;
                // A page of snapshots in one step: as many as the event loop's cache holds with their labels.
                // The labels are kept in `data_out` while the page is built, as a list of objects keeps manifests.
                let page = &mut *data_out;
                let limit = LIST_MAX.min(page.len() / object::LABEL_MAX);
                if limit == 0 {
                    return Err(refuse(code::TOO_LARGE));
                }
                let mut entries = [(0u64, 0u64, 0u64, 0usize); LIST_MAX];
                let fit = out.len().saturating_sub(ROOM);
                let (n, next) = step(fs, |fs| {
                    let (mut n, mut used) = (0, 0usize);
                    for number in cursor.min(object::MAX_SNAPSHOTS)..object::MAX_SNAPSHOTS {
                        let Some(info) = fs.snapshot(number)? else { continue };
                        if n == limit {
                            return Ok((n, Some(number)));
                        }
                        let l = page.get_mut(n * object::LABEL_MAX..(n + 1) * object::LABEL_MAX).ok_or(FsError::Size)?;
                        let l: &mut [u8; object::LABEL_MAX] = l.try_into().map_err(|_| FsError::Size)?;
                        let len = fs.snapshot_label(number, l)?;
                        used += ENTRY + len;
                        if n > 0 && used > fit {
                            return Ok((n, Some(number)));
                        }
                        if let Some(e) = entries.get_mut(n) {
                            *e = (number, info.generation, info.lock_until, len);
                        }
                        n += 1;
                    }
                    Ok((n, None))
                })?;
                Ok(answer(out, head, 0, &mut |w| {
                    w.map(2);
                    w.uint(0);
                    w.array(n as u64);
                    for (e, l) in entries.iter().zip(page.chunks(object::LABEL_MAX)).take(n) {
                        w.array(4);
                        w.uint(e.0);
                        w.uint(e.1);
                        w.uint(e.2);
                        w.bytes(l.get(..e.3).unwrap_or(&[]));
                    }
                    w.uint(1);
                    match next {
                        Some(c) => w.uint(c),
                        None => w.null(),
                    }
                }))
            }
            _ => Err(refuse(code::UNKNOWN_COMMAND)),
        }
    }

    fn new_id(&mut self) -> u32 {
        loop {
            let id = self.next;
            self.next = if self.next >= (1 << 24) - 1 { 1 } else { self.next + 1 };
            if !self.transfers.iter().flatten().any(|t| t.id == id) {
                return id;
            }
        }
    }

    /// Whether namespace `ns` may take `add` more blocks: what it holds, what snapshots keep of it and what its
    /// unfinished uploads hold must stay within its limit. `chunk`: the staged chunk the blocks replace, if any
    /// (a chunk sent again is not counted twice). No limit, or a volume that is not counted: always.
    fn room<D: BlockDev>(&self, fs: &mut Fs<'_, D>, ns: u8, chunk: Option<(u32, u16)>, add: u64) -> Result<(), Stop> {
        let (used, limit, was) = step(fs, |fs| {
            let limit = fs.limit(ns)?;
            if limit == 0 {
                return Ok((None, 0, 0));
            }
            let was = match chunk {
                Some((transfer, index)) => fs.staged_len(transfer, index)?,
                None => 0,
            };
            Ok((fs.used(ns)?, limit, was))
        })?;
        let Some(u) = used else { return Ok(()) };
        let staged: u64 = self.transfers.iter().flatten().filter(|t| t.namespace == ns && t.done.is_none()).map(|t| u64::from(t.staged)).sum();
        let after = u.live.saturating_add(u.held).saturating_add(staged).saturating_sub(u64::from(was)).saturating_add(add);
        if after > limit {
            return Err(Stop::Refuse(Refuse(code::QUOTA, Some(limit))));
        }
        Ok(())
    }

    /// Chunk of transfer `i` staged, or begun: `was` blocks under its key before, `now` blocks after.
    fn restaged(&mut self, i: usize, was: u32, now: u32) {
        if let Some(Some(t)) = self.transfers.get_mut(i) {
            t.staged = t.staged.saturating_sub(was).saturating_add(now);
        }
    }

    fn touch(&mut self, i: usize, now: u64) {
        if let Some(Some(t)) = self.transfers.get_mut(i) {
            t.last = now;
        }
    }
}

/// The envelope of `msg`: version, type, request id, namespace, capability; extensions checked.
fn envelope(msg: &[u8]) -> Result<Env<'_>, Refuse> {
    let bad = || Refuse(code::BAD_MESSAGE, None);
    let mut r = Reader::new(msg, &Limits::CONTROL).map_err(|_| bad())?;
    let n = match r.next_item() {
        Some(Item::Map(n)) => n,
        _ => return Err(bad()),
    };
    let (mut version, mut kind, mut request, mut namespace, mut capability, mut payload) = (None, None, None, None, None, false);
    for _ in 0..n {
        let Some(Item::Uint(k)) = r.next_item() else { return Err(bad()) };
        match k {
            0 => version = Some(uint(&mut r).map_err(|_| bad())?),
            1 => kind = Some(uint(&mut r).map_err(|_| bad())?),
            2 => request = Some(uint(&mut r).map_err(|_| bad())?),
            3 => namespace = Some(uint(&mut r).map_err(|_| bad())?),
            4 => capability = Some(bytes(&mut r).map_err(|_| bad())?),
            5 => {
                payload = true;
                r.skip().ok_or_else(bad)?;
            }
            6 => {
                // Extensions: a map of id → [critical, value]. None is known yet, so a critical one is refused.
                let Some(Item::Map(m)) = r.next_item() else { return Err(bad()) };
                for _ in 0..m {
                    let Some(Item::Uint(_)) = r.next_item() else { return Err(bad()) };
                    let (Some(Item::Array(2)), Some(Item::Bool(critical))) = (r.next_item(), r.next_item()) else { return Err(bad()) };
                    r.skip().ok_or_else(bad)?;
                    if critical {
                        return Err(Refuse(code::UNSUPPORTED_EXTENSION, None));
                    }
                }
            }
            _ => return Err(bad()),
        }
    }
    let (Some(version), Some(kind), Some(request), Some(namespace), true) = (version, kind, request, namespace, payload) else { return Err(bad()) };
    if version != VERSION {
        return Err(Refuse(code::UNSUPPORTED_VERSION, Some(VERSION)));
    }
    let namespace = u8::try_from(namespace).ok().filter(|n| *n != 0).ok_or_else(bad)?;
    Ok(Env { kind, request, namespace, capability })
}

/// A reader at the payload (key 5) of a message [`envelope`] accepted.
fn payload(msg: &[u8]) -> Result<Reader<'_>, Stop> {
    let bad = || refuse(code::BAD_MESSAGE);
    let mut r = Reader::new(msg, &Limits::CONTROL).map_err(|_| bad())?;
    let Some(Item::Map(n)) = r.next_item() else { return Err(bad()) };
    for _ in 0..n {
        let Some(Item::Uint(k)) = r.next_item() else { return Err(bad()) };
        if k == 5 {
            return Ok(r);
        }
        r.skip().ok_or_else(bad)?;
    }
    Err(bad())
}

/// Write an answer: `{0: version, 1: type, 2: request id, 5: payload}`, the payload written by `f`.
fn answer(out: &mut [u8], (kind, request): (u64, u64), durable_after: u64, f: &mut dyn FnMut(&mut Writer<'_>)) -> Reply {
    let mut w = Writer::new(out);
    w.map(4);
    w.uint(0);
    w.uint(VERSION);
    w.uint(1);
    w.uint(kind);
    w.uint(2);
    w.uint(request);
    w.uint(5);
    f(&mut w);
    match w.finish() {
        Ok(b) => Reply { len: b.len(), data: 0, durable_after },
        // The caller's buffer is too small for the answer: say so, in what fits.
        Err(_) => Reply { len: error(out, Some(kind), Some(request), code::TOO_LARGE, None), data: 0, durable_after },
    }
}

/// Write an error: `{0: version, 1: type, 2: request id, 7: {0: code, 1: detail}}` (type and id if known).
fn error(out: &mut [u8], kind: Option<u64>, request: Option<u64>, c: u64, detail: Option<u64>) -> usize {
    let mut w = Writer::new(out);
    w.map(2 + u64::from(kind.is_some()) + u64::from(request.is_some()));
    w.uint(0);
    w.uint(VERSION);
    if let Some(k) = kind {
        w.uint(1);
        w.uint(k);
    }
    if let Some(r) = request {
        w.uint(2);
        w.uint(r);
    }
    w.uint(7);
    w.map(1 + u64::from(detail.is_some()));
    w.uint(0);
    w.uint(c);
    if let Some(d) = detail {
        w.uint(1);
        w.uint(d);
    }
    w.finish().map_or(0, <[u8]>::len)
}
