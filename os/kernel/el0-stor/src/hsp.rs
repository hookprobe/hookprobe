// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The HSP command core (`os/conductor/hsp-core`, sans-IO) behind the service's datagrams: a bench step, so a
//! gate can show the whole path (client, kernel, service, core, engine, disk) before there is a session layer.
//!
//! **There is no session here, so there is no authentication.** Every datagram is taken as coming from ONE
//! test device that has every right in namespace 1 and none anywhere else ([`TestDevice`]). That may not leave
//! the bench: the real `Authority` is the session layer's (QUIC, pairing, ADR 0078).
//!
//! **The transfer-token secret comes from the kernel's seed** (K9; operator decision 2026-12-13): SHA-256 over a
//! label and the 48 seed bytes, taken when the kernel hands a seed over. Without a seed there is no secret and
//! no core: a control message is answered `NO_SEED` (fail closed). In plain QEMU the kernel's seed is a test
//! pattern, so the secret there is not secret.
//!
//! A chunk is a whole number of 4 KiB blocks and a datagram holds less than one, so bulk data moves in parts:
//! - `B` offset:u32 bytes: copy into the bulk buffer -> `B` status, the offset after them.
//! - `H` data_len:u32 message: run one control message with the first `data_len` bytes of the bulk buffer ->
//!   `H` status, the length of the bulk answer, then the core's answer (CBOR). Sent only once the commit the
//!   core names is confirmed by the device.
//! - `D` offset:u32 len:u16: read the bulk answer of the last `H` -> `D` status, offset, the bytes.
use hal::storabi::BLOCK;
use hpsf::sansio::CacheDev;
use hpsf::Fs;
use hsp_core::{Activity, Authority, Core, Reply, Rights, Schedule, Volume, Wait, ACTIVITY_WINDOW, MASS_CHANGE};

/// The largest control message and the largest answer: what one datagram carries after this module's header.
pub const MSG_MAX: usize = 1400;
/// The bulk buffers: the largest chunk this exerciser stores or serves (16 blocks).
pub const BULK: usize = 16 * BLOCK;
/// Chunk hashes one `COMMIT_OBJECT` may name here.
const HASHES: usize = 32;
/// How long the node keeps an upload that receives nothing, so a device that was away can take it up again:
/// 15 minutes (operator 2026-12-24; the core's own is 60 s). The cost: an abandoned upload holds its staged blocks
/// and one of the device's 8 places that long.
const IDLE_S: u64 = 900;

static mut HASH_MEM: [[u8; 32]; HASHES] = [[0; 32]; HASHES];
/// The command core, in the image and started in place (`Core::start`): nothing of its size (14.5 KiB) passes
/// over the service's stack. `READY`: it was started for the store now open.
static mut CORE: Core<'static> = Core::idle();
static mut READY: bool = false;
static mut MSG: [u8; MSG_MAX] = [0; MSG_MAX];
static mut MSG_LEN: usize = 0;
static mut DATA_LEN: usize = 0;
static mut BULK_IN: [u8; BULK] = [0; BULK];
static mut DATA_OUT: [u8; BULK] = [0; BULK];
static mut DATA_OUT_LEN: usize = 0;
/// The transfer-token secret of this start, once the kernel gave a seed.
static mut SECRET: Option<[u8; 32]> = None;
/// The answer to a control message when the service holds no seed.
pub const NO_SEED: u32 = 21;
/// The kept message has had its `Core::tick` (idle transfers dropped before it runs).
static mut TICKED: bool = false;
/// Wall time for the core's snapshot schedule and locks: seconds since 1970, only while the kernel says its clock
/// was set from the network time source. `None`: the core takes no snapshot, expires none, releases no lock.
static mut WALL: Option<u64> = None;
static mut OUT: [u8; MSG_MAX] = [0; MSG_MAX];
/// Devices already told as a mass change, and the window they were told in (operator 2026-12-15).
static mut MASS_TOLD: [(u64, u64); 8] = [(0, u64::MAX); 8];

/// TEST ONLY: the bench datagrams' test device is the volume's owner (bench command `u`). Off at every open, so a
/// gate that wants the owner's commands (`SET_QUOTA`) says so, and a device of a session is never the owner here.
static mut OWNER: bool = false;

/// TEST ONLY: the one device every datagram is taken to come from.
struct TestDevice;
impl Authority for TestDevice {
    fn device(&self) -> u64 {
        1
    }
    fn rights(&self, namespace: u8, _capability: Option<&[u8]>) -> Rights {
        if namespace == 1 {
            Rights { read: true, write: true, delete: true, status: true }
        } else {
            Rights::default()
        }
    }
    fn volume(&self, _capability: Option<&[u8]>) -> Volume {
        // SAFETY: one thread, one call at a time.
        Volume { snapshot: false, owner: unsafe { *core::ptr::addr_of!(OWNER) } }
    }
}

/// A device of an HTP v2 session (bench policy): the device the session's handshake proved, with the rights the
/// bench test device has (every right in namespace 1, none elsewhere) and none over the volume (`Authority::volume`
/// is the default: never the owner). Real rights come with pairing's grants.
struct Paired(u64);
impl Authority for Paired {
    fn device(&self) -> u64 {
        self.0
    }
    fn rights(&self, namespace: u8, capability: Option<&[u8]>) -> Rights {
        TestDevice.rights(namespace, capability)
    }
}

/// Who the kept message comes from: a session's device, or (None) the bench datagrams' test device.
static mut DEVICE: Option<u64> = None;

/// Say who the next [`run`] runs for.
pub fn set_device(device: Option<u64>) {
    // SAFETY: one thread, one call at a time.
    unsafe { *core::ptr::addr_of_mut!(DEVICE) = device };
}

/// The kernel handed over a seed: derive this start's transfer-token secret from it. A core that is already
/// running keeps the secret it started with (its tokens stay valid); the new one serves the next open.
pub fn seed(seed: &[u8]) {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"heqk el0-stor hsp transfer-token secret v1");
    h.update(seed);
    // SAFETY: one thread, one call at a time.
    unsafe { *core::ptr::addr_of_mut!(SECRET) = Some(h.finalize().into()) };
}

pub fn has_seed() -> bool {
    // SAFETY: as for `seed`.
    unsafe { (*core::ptr::addr_of!(SECRET)).is_some() }
}

/// A store was opened: a new core (it knows no transfer), if the service holds a secret. The caller has run
/// `Fs::forget_transfers`.
pub fn open() {
    // SAFETY: one thread, one call at a time. The previous core is dropped before its hash memory is lent again.
    unsafe {
        *core::ptr::addr_of_mut!(READY) = false;
        *core::ptr::addr_of_mut!(OWNER) = false;
        *core::ptr::addr_of_mut!(DATA_OUT_LEN) = 0;
        if let Some(secret) = *core::ptr::addr_of!(SECRET) {
            // `start` forgets what the core held; the hash memory is lent to this one core only
            let core = &mut *core::ptr::addr_of_mut!(CORE);
            core.start(secret, &mut *core::ptr::addr_of_mut!(HASH_MEM));
            // the node's own snapshots, on the operator's limits (2026-12-13: daily, 30 kept, locked 30 days)
            core.set_idle(IDLE_S); // after `start`, which puts the core's own 60 s back
            core.set_schedule(Some(Schedule::DEFAULT));
            *core::ptr::addr_of_mut!(READY) = true;
        }
    }
}

/// The store closed: no core.
pub fn close() {
    // SAFETY: as for `open`.
    unsafe { *core::ptr::addr_of_mut!(READY) = false };
}

pub fn ready() -> bool {
    // SAFETY: as for `open`.
    unsafe { *core::ptr::addr_of!(READY) }
}

/// TEST ONLY: make the bench datagrams' test device the volume's owner, or not (until the next open).
pub fn set_owner(on: bool) {
    // SAFETY: as for `open`.
    unsafe { *core::ptr::addr_of_mut!(OWNER) = on };
}

pub fn owner() -> bool {
    // SAFETY: as for `open`.
    unsafe { *core::ptr::addr_of!(OWNER) }
}

/// The time (the kernel's clock, seconds) before which the core does not walk again to count a namespace at its
/// limit (`Core::recount_wait`; 0: no wait, or no core).
pub fn recount_wait() -> u64 {
    // SAFETY: as for `open`.
    unsafe {
        if *core::ptr::addr_of!(READY) {
            (*core::ptr::addr_of!(CORE)).recount_wait()
        } else {
            0
        }
    }
}

/// Copy `bytes` into the bulk buffer at `off`. The offset after them, or None if they do not fit.
pub fn bulk(off: usize, bytes: &[u8]) -> Option<usize> {
    // SAFETY: as for `open`.
    let b = unsafe { &mut *core::ptr::addr_of_mut!(BULK_IN) };
    b.get_mut(off..off.checked_add(bytes.len())?)?.copy_from_slice(bytes);
    Some(off + bytes.len())
}

/// Keep one control message and the length of its bulk data for [`run`]. False: it does not fit.
pub fn set(msg: &[u8], data_len: usize) -> bool {
    if msg.len() > MSG_MAX || data_len > BULK {
        return false;
    }
    // SAFETY: as for `open`.
    unsafe {
        (&mut *core::ptr::addr_of_mut!(MSG))[..msg.len()].copy_from_slice(msg);
        *core::ptr::addr_of_mut!(MSG_LEN) = msg.len();
        *core::ptr::addr_of_mut!(DATA_LEN) = data_len;
        *core::ptr::addr_of_mut!(TICKED) = false;
        *core::ptr::addr_of_mut!(DATA_OUT_LEN) = 0;
    }
    true
}

/// Run the kept message on `fs`. `Wait`: serve the cache and call again.
pub fn run(fs: &mut Fs<'static, CacheDev<'static>>, now_s: u64) -> Result<Reply, Wait> {
    // SAFETY: as for `open`; the buffers are this module's and nothing else holds them during the call.
    unsafe {
        if !*core::ptr::addr_of!(READY) {
            return Ok(Reply::default());
        }
        let core = &mut *core::ptr::addr_of_mut!(CORE);
        // Before each command: drop the transfers idle too long (the core's clock is the kernel's, in seconds).
        core.set_wall_clock(*core::ptr::addr_of!(WALL));
        if !*core::ptr::addr_of!(TICKED) {
            core.tick(fs, now_s)?;
            *core::ptr::addr_of_mut!(TICKED) = true;
        }
        let msg = &(&*core::ptr::addr_of!(MSG))[..*core::ptr::addr_of!(MSG_LEN)];
        let data = &(&*core::ptr::addr_of!(BULK_IN))[..*core::ptr::addr_of!(DATA_LEN)];
        let (out, data_out) = (&mut *core::ptr::addr_of_mut!(OUT), &mut *core::ptr::addr_of_mut!(DATA_OUT));
        let r = match *core::ptr::addr_of!(DEVICE) {
            Some(d) => core.handle(fs, &Paired(d), now_s, msg, data, out, data_out)?,
            None => core.handle(fs, &TestDevice, now_s, msg, data, out, data_out)?,
        };
        *core::ptr::addr_of_mut!(DATA_OUT_LEN) = r.data.min(BULK);
        Ok(r)
    }
}

/// The core's housekeeping with no command (idle transfers; later its snapshot schedule). `Wait`: serve the
/// cache and call again.
pub fn tick(fs: &mut Fs<'static, CacheDev<'static>>, now_s: u64) -> Result<(), Wait> {
    // SAFETY: as for `open`.
    unsafe {
        if !*core::ptr::addr_of!(READY) {
            return Ok(());
        }
        let core = &mut *core::ptr::addr_of_mut!(CORE);
        core.set_wall_clock(*core::ptr::addr_of!(WALL));
        core.tick(fs, now_s)
    }
}

/// The wall time of this call (see `WALL`).
pub fn set_wall(seconds: Option<u64>) {
    // SAFETY: as for `open`.
    unsafe { *core::ptr::addr_of_mut!(WALL) = seconds }
}

/// The first `len` bytes of the core's answer.
pub fn answer(len: usize) -> &'static [u8] {
    // SAFETY: as for `open`.
    unsafe { &(&*core::ptr::addr_of!(OUT))[..len.min(MSG_MAX)] }
}

/// Bytes of the last bulk answer.
pub fn data(off: usize, len: usize) -> Option<&'static [u8]> {
    // SAFETY: as for `open`.
    unsafe {
        let all = &(&*core::ptr::addr_of!(DATA_OUT))[..*core::ptr::addr_of!(DATA_OUT_LEN)];
        all.get(off..off.checked_add(len)?)
    }
}

/// The uploads that have not committed and the blocks they hold (`Core::staged`); 0 and 0 with no core.
pub fn staged() -> (usize, u64) {
    // SAFETY: as for `open`.
    unsafe { if *core::ptr::addr_of!(READY) { (*core::ptr::addr_of!(CORE)).staged() } else { (0, 0) } }
}

/// A device that replaced or deleted at least [`MASS_CHANGE`] DIFFERENT objects in this window (`Activity::objects`,
/// Conductor #2486: a notes app saving one object all hour is not ransomware) and was not told yet: told once per
/// device and window (operator 2026-12-15: an event, it stops nothing). Of several, the one with most objects.
pub fn mass_note(now_s: u64, least: u32) -> Option<Activity> {
    let least = if least == 0 { MASS_CHANGE } else { least };
    // SAFETY: as for `open`.
    unsafe {
        if !*core::ptr::addr_of!(READY) {
            return None;
        }
        let core = &*core::ptr::addr_of!(CORE);
        let window = now_s / ACTIVITY_WINDOW;
        let told = &mut *core::ptr::addr_of_mut!(MASS_TOLD);
        let a = core
            .activity(now_s)
            .filter(|a| a.objects >= least && !told.iter().any(|&(d, w)| d == a.device && w == window))
            .max_by_key(|a| a.objects)?;
        // a slot of a past window; with all eight told in this one, the oldest goes
        let slot = told.iter().position(|&(_, w)| w != window).unwrap_or_else(|| {
            told.copy_within(1.., 0);
            told.len() - 1
        });
        told[slot] = (a.device, window);
        Some(a)
    }
}
