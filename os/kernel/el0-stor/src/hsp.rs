// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The HSP command core (`os/conductor/hsp-core`, sans-IO) behind the service's datagrams: a bench step, so a
//! gate can show the whole path (client, kernel, service, core, engine, disk) before there is a session layer.
//!
//! **There is no session here, so there is no authentication.** Every datagram is taken as coming from ONE
//! test device that has every right in namespace 1 and none anywhere else ([`TestDevice`]). The transfer-token
//! secret is a fixed test pattern. Neither may leave the bench: the real `Authority` is the session layer's
//! (QUIC, pairing, ADR 0078), and where the secret comes from is the operator's decision.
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
use hsp_core::{Authority, Core, Reply, Rights, Wait};

/// The largest control message and the largest answer: what one datagram carries after this module's header.
pub const MSG_MAX: usize = 1400;
/// The bulk buffers: the largest chunk this exerciser stores or serves (16 blocks).
pub const BULK: usize = 16 * BLOCK;
/// Chunk hashes one `COMMIT_OBJECT` may name here.
const HASHES: usize = 32;

static mut HASH_MEM: [[u8; 32]; HASHES] = [[0; 32]; HASHES];
static mut CORE: Option<Core<'static>> = None;
static mut MSG: [u8; MSG_MAX] = [0; MSG_MAX];
static mut MSG_LEN: usize = 0;
static mut DATA_LEN: usize = 0;
static mut BULK_IN: [u8; BULK] = [0; BULK];
static mut DATA_OUT: [u8; BULK] = [0; BULK];
static mut DATA_OUT_LEN: usize = 0;
/// The kept message has had its `Core::tick` (idle transfers dropped before it runs).
static mut TICKED: bool = false;
static mut OUT: [u8; MSG_MAX] = [0; MSG_MAX];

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
}

/// A store was opened: a new core (it knows no transfer). The caller has run `Fs::forget_transfers`.
pub fn open() {
    // TEST ONLY: a fixed pattern, not a secret.
    let mut secret = [0u8; 32];
    for (i, b) in secret.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37) ^ 0xA5;
    }
    // SAFETY: one thread, one call at a time. The previous core is dropped before its hash memory is lent again.
    unsafe {
        *core::ptr::addr_of_mut!(CORE) = None;
        *core::ptr::addr_of_mut!(CORE) = Some(Core::new(secret, &mut *core::ptr::addr_of_mut!(HASH_MEM)));
        *core::ptr::addr_of_mut!(DATA_OUT_LEN) = 0;
    }
}

/// The store closed: no core.
pub fn close() {
    // SAFETY: as for `open`.
    unsafe { *core::ptr::addr_of_mut!(CORE) = None };
}

pub fn ready() -> bool {
    // SAFETY: as for `open`.
    unsafe { (*core::ptr::addr_of!(CORE)).is_some() }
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
        let Some(core) = (*core::ptr::addr_of_mut!(CORE)).as_mut() else { return Ok(Reply::default()) };
        // Before each command: drop the transfers idle too long (the core's clock is the kernel's, in seconds).
        if !*core::ptr::addr_of!(TICKED) {
            core.tick(fs, now_s)?;
            *core::ptr::addr_of_mut!(TICKED) = true;
        }
        let msg = &(&*core::ptr::addr_of!(MSG))[..*core::ptr::addr_of!(MSG_LEN)];
        let data = &(&*core::ptr::addr_of!(BULK_IN))[..*core::ptr::addr_of!(DATA_LEN)];
        let r = core.handle(fs, &TestDevice, now_s, msg, data, &mut *core::ptr::addr_of_mut!(OUT), &mut *core::ptr::addr_of_mut!(DATA_OUT))?;
        *core::ptr::addr_of_mut!(DATA_OUT_LEN) = r.data.min(BULK);
        Ok(r)
    }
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
