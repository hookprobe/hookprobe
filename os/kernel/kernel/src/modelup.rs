// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P4 phase 2 (design note heqk-model-from-emmc-2026-11-30 (b)/(c), BENCH ONLY: feature `modelup`; the logic and its
//! QEMU gate `[P-model-up]` also build under `modelup-core` via `smpboot`): the `model` upload.
//!
//! `POST /api/upload/model-begin` (type=model, size, gen, owner_key, seq; owner re-auth) →
//! `POST /api/upload/model-chunk?id=&off=&seq=` (raw body ≤ 64 KiB, STREAMED: never buffered whole) →
//! `POST /api/upload/model-finish` (id, seq) → `POST /api/upload/model-activate` (id, envelope, seq) |
//! `POST /api/upload/model-abort` (id, seq). One model upload in flight per device.
//!
//! * The upload is a package (`hal::modelsig`): the 16-sector `HQMSIG1` block, then the HQMODEL1 container. It is
//!   written straight into the INACTIVE p3 half, through this upload's OWN eMMC handle whose model gate admits exactly
//!   that half (`ModelGate::admit_half`: p3 and the active half are read from the medium by the driver). Nothing is
//!   armed outside an in-flight upload: finish, abort, a stall, any failure and the end of activate revoke it.
//! * The chunk route's whole auth chain (live owner session, Origin, CSRF, per-session seq, the upload id, the offset
//!   = bytes received so far, the declared length within the upload) runs on the HEADERS (`chunk_begin`), before the
//!   first body byte is consumed. The server then hands body bytes to `stream` as they arrive in its existing 4 KiB
//!   receive buffer: one 512-byte sector is filled, hashed and written. RAM: `Up` (one sector + a SHA-256 state +
//!   ~100 B) and, at finish only, the 8 KiB `SIGBUF` that holds the HQMSIG1 block for the signature check.
//! * Chunks start on a sector boundary and are whole sectors except the last one (so a sector is never split between
//!   two requests). A chunk that breaks off (connection lost, overrun) leaves the received count where it was: the
//!   client resends from that offset, overwriting; finish then hashes the half from the medium instead of the stream.
//! * A stream with no bytes for `STALL_MS` aborts the upload and revokes the admission (slowloris cannot pin it).
//! * finish: the HQMSIG1 header (gen, length, sha256(container)) must match, the container's digest must equal it, and
//!   the hybrid signature (Ed25519 + SLH-DSA, the model key of `trustkeys`: release gate TC-09) must verify over
//!   `sha256("HQ-model-v1" ‖ LE64(gen) ‖ sha256(HNX prefix))`; gen ≥ ModelFloor.
//! * activate: an owner-signed HQMGMT1 envelope (UPLOAD_ACTIVATE, arg = `CODE` 0xfd, gen, sha256(container)); the half
//!   is read back and re-hashed (K5); then the HQMVOL1 manifest (both copies) is flipped through the one-shot manifest
//!   admission. It applies at the next boot. Activate touches NO floor: ModelFloor (K2) advances only after a boot
//!   loaded and verified that generation and committed (`floor_after_commit`).

#![cfg_attr(not(feature = "modelup"), allow(dead_code))]

use crate::actionapi::{form_get, origin_ok, Ctx};
use hal::modelsig as ms;
use hal::{BlockDev, BlockErr};

/// The model's audit / envelope type code (os_image is 0xfe).
pub const CODE: u8 = 0xfd;
/// A model upload that receives no byte for this long is aborted and its eMMC admission revoked.
pub const STALL_MS: u64 = 20_000;
/// A verified (finished, not activated) upload holds no admission; it expires like a pack upload.
const IDLE_MS: u64 = 10 * 60 * 1000;

/// A block device that carries the model gate (the CM5 eMMC; the QEMU self-test's gated test disk).
pub trait ModelDev: BlockDev {
    fn admit_model_half(&mut self, lo: u64, hi: u64) -> Result<(), ms::GateRefusal>;
    fn admit_model_manifest(&mut self) -> Result<(), ms::GateRefusal>;
    fn revoke_model(&mut self);
}

#[cfg(all(feature = "cm5", feature = "modelup"))]
impl ModelDev for arch_aarch64::emmc::Emmc {
    fn admit_model_half(&mut self, lo: u64, hi: u64) -> Result<(), ms::GateRefusal> {
        arch_aarch64::emmc::Emmc::admit_model_half(self, lo, hi)
    }
    fn admit_model_manifest(&mut self) -> Result<(), ms::GateRefusal> {
        arch_aarch64::emmc::Emmc::admit_model_manifest(self)
    }
    fn revoke_model(&mut self) {
        arch_aarch64::emmc::Emmc::revoke_model(self)
    }
}

/// Milliseconds on the counter (the stall clock of the HTTP path and the AP loop's tick).
pub fn clock_ms() -> u64 {
    crate::clock::ticks() / (crate::clock::freq() / 1000).max(1)
}

/// The stall clock (`last_ms`, `tick`): the counter (`clock_ms`, what the AP loop passes to `tick`), never the
/// HTTP layer's own `now_ms` (a different base on the AP). The self-test drives it with the value it passes.
fn stall_clock(given: u64) -> u64 {
    if unsafe { TEST } { given } else { clock_ms() }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Receiving,
    Verified,
    /// activate accepted: the K5 read-back runs as a stepped job in the AP loop (`tick`); the manifest flips only
    /// after the whole container re-hashed to the verified digest.
    Activating,
}

struct Up {
    id: u64,
    session: [u8; 4],
    gen: u64,
    /// Package bytes (HQMSIG1 block + container).
    size: u64,
    half_no: u32,
    half: (u64, u64),
    p3_lo: u64,
    /// Bytes received in completed chunks.
    got: u64,
    /// The chunk in flight: (token, next byte, end).
    chunk: Option<(u32, u64, u64)>,
    /// A chunk broke off: the streamed hash is void; finish hashes the half from the medium.
    rehash: bool,
    h: boot_abi::sha256::Hasher,
    part: [u8; 512],
    plen: usize,
    last_ms: u64,
    phase: Phase,
    digest: [u8; 32],
    clen: u64,
    /// K5 job: container bytes re-hashed so far (into `h`), and the activating session's tag (for the journal).
    k5_done: u64,
    act_tag: [u8; 4],
}

/// K5 read-back per AP-loop step (the os_image InstallJob's 64 KiB, ~20 ms at the bench eMMC's ~3 MB/s PIO reads).
pub const K5_STEP_BYTES: u64 = 64 * 1024;
fn k5_step_bytes() -> u64 {
    if unsafe { TEST } { 512 } else { K5_STEP_BYTES } // the self-test steps one sector at a time
}

static mut UP: Option<Up> = None;
static mut CTR: u64 = 0;
static mut TOKEN: u32 = 0;
static mut DEV: Option<*mut dyn ModelDev> = None;
/// Set only by the self-test: the device and floor are the test's, never the eMMC.
static mut TEST: bool = false;
/// QEMU self-test only (never in a CM5 build): an Ed25519 test key standing in for the boot root, so the activate
/// path can run in CI (signatures by the real boot key cannot be produced there).
#[cfg(not(feature = "cm5"))]
static mut TEST_PK: Option<[u8; 32]> = None;
static mut SIGBUF: [u8; ms::SIG_BYTES] = [0; ms::SIG_BYTES];

fn up() -> &'static mut Option<Up> {
    unsafe { &mut *core::ptr::addr_of_mut!(UP) }
}
fn dev() -> Option<&'static mut dyn ModelDev> {
    unsafe { (*core::ptr::addr_of!(DEV)).map(|p| &mut *p) }
}

/// This upload's own eMMC handle (a fresh probe per upload; nothing else holds its model gate).
#[cfg(all(feature = "cm5", feature = "modelup"))]
fn acquire() -> Option<&'static mut dyn ModelDev> {
    if unsafe { TEST } {
        return dev();
    }
    static mut EMMC: Option<arch_aarch64::emmc::Emmc> = None;
    unsafe {
        EMMC = arch_aarch64::emmc::Emmc::probe().ok();
        DEV = (*core::ptr::addr_of_mut!(EMMC)).as_mut().map(|e| e as *mut dyn ModelDev);
    }
    dev()
}
#[cfg(not(all(feature = "cm5", feature = "modelup")))]
fn acquire() -> Option<&'static mut dyn ModelDev> {
    if unsafe { TEST } { dev() } else { None }
}

/// End the upload in flight: drop its state and revoke every model admission of its handle.
fn end() {
    if let Some(d) = dev() {
        d.revoke_model();
    }
    *up() = None;
}

fn id_of(s: &str) -> Option<u64> {
    (s.len() == 16).then(|| u64::from_str_radix(s, 16).ok()).flatten()
}
fn q<'a>(query: &'a str, k: &str) -> Option<&'a str> {
    query.split('&').find_map(|kv| kv.split_once('=').filter(|(a, _)| *a == k).map(|(_, v)| v))
}

fn guards(c: &Ctx, seq: u64) -> Result<(), &'static str> {
    if !origin_ok(c.origin, c.host) {
        return Err("origin");
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return Err("csrf");
    }
    if !crate::actions::accept_seq(crate::mcauth::session_tag(c.session), seq) {
        return Err("replay");
    }
    Ok(())
}
fn form_seq(body: &[u8]) -> u64 {
    let mut b = [0u8; 192];
    form_get(body, "seq", &mut b).and_then(|v| v.parse().ok()).unwrap_or(0)
}
fn mine(c: &Ctx, id: Option<u64>) -> Result<&'static mut Up, &'static str> {
    let tag = crate::mcauth::session_tag(c.session);
    match up() {
        Some(u) if Some(u.id) == id && u.session == tag => Ok(u),
        _ => Err("unknown upload id"),
    }
}

/// The AP loop, every pass (via `upload::step`): a stalled stream is aborted and its admission revoked; a verified
/// upload left alone expires.
pub fn tick(now_ms: u64) {
    if let Some(u) = up() {
        let idle = now_ms.saturating_sub(u.last_ms);
        if (u.phase != Phase::Verified && idle > STALL_MS) || idle > IDLE_MS {
            let (id, got) = (u.id, u.got);
            if u.phase == Phase::Activating {
                crate::upload::model_job(b"failed", "the K5 read-back stalled", u.k5_done, u.clen, u.gen, u.clen, u.digest);
            }
            end();
            arch_aarch64::_print(format_args!(
                " [MODEL-UP] upload {:016x} idle {} ms (> {} ms) after {} B: aborted, eMMC model admission revoked\n", id, idle, STALL_MS, got));
            return;
        }
        if u.phase == Phase::Activating {
            k5_step(now_ms);
        }
    }
}

/// One bounded step of the K5 read-back (at most `K5_STEP_BYTES` of the container from the medium); the last step
/// compares the digest and, only on a match, commits (`k5_commit`). A mismatch or a read error ends the upload with
/// nothing flipped.
fn k5_step(now_ms: u64) {
    let Some(u) = up().as_mut() else { return };
    let Some(d) = dev() else {
        end();
        return;
    };
    let n = k5_step_bytes().min(u.clen - u.k5_done);
    let lba = u.half.0 + ms::SIG_SECT + u.k5_done / 512;
    let h = &mut u.h;
    if crate::store::stream_blocks(&*d, lba, n, &mut |c| h.update(c)).is_none() {
        crate::upload::model_job(b"failed", "K5 read error", u.k5_done, u.clen, u.gen, u.clen, u.digest);
        k5_journal(u.gen, u.half_no, &u.digest, u.act_tag, now_ms, false);
        end();
        return;
    }
    u.k5_done += n;
    u.last_ms = stall_clock(now_ms);
    crate::upload::model_job(b"running", "", u.k5_done, u.clen, u.gen, u.clen, u.digest);
    if u.k5_done < u.clen {
        return;
    }
    let sha = core::mem::replace(&mut u.h, boot_abi::sha256::Hasher::new()).finish();
    let r = if sha == u.digest { k5_commit(now_ms) } else { Err("read-back of the staged half does not match the verified package (K5): nothing activated") };
    match r {
        Ok(()) => {}
        Err(why) => {
            if let Some(u) = up().as_ref() {
                crate::upload::model_job(b"failed", why, u.k5_done, u.clen, u.gen, u.clen, u.digest);
                k5_journal(u.gen, u.half_no, &u.digest, u.act_tag, now_ms, false);
            }
            arch_aarch64::_print(format_args!(" [MODEL-UP] activate refused: {}\n", why));
            end();
        }
    }
}

/// After a matching K5: floor, then the one-shot manifest admission and the flip of both copies (read back).
fn k5_commit(now_ms: u64) -> Result<(), &'static str> {
    let u = up().as_mut().ok_or("the model upload ended")?;
    let d = dev().ok_or("no device")?;
    let (gen, clen, digest, half_no, p3_lo, tag) = (u.gen, u.clen, u.digest, u.half_no, u.p3_lo, u.act_tag);
    if gen < floor()? {
        return Err("rollback refused: generation below the model floor");
    }
    d.admit_model_manifest().map_err(|_| "the eMMC gate refused the manifest admission")?;
    let m = ms::encode_manifest(half_no, gen, clen);
    let mut ok = true;
    for k in 0..2 {
        let mut r = [0u8; 512];
        ok &= d.write_block(p3_lo + k, &m).is_ok() && d.read_block(p3_lo + k, &mut r).is_ok() && r == m;
    }
    let jseq = k5_journal(gen, half_no, &digest, tag, now_ms, ok);
    if !ok {
        return Err("manifest write / read-back failed: check the model volume (the previous half may no longer load)");
    }
    crate::upload::model_job(b"done", "", clen, clen, gen, clen, digest);
    crate::upload::model_job_seq(jseq);
    end(); // revokes whatever is left
    arch_aarch64::_print(format_args!(" [MODEL-UP] activated gen {} (half {}): K5 read-back matched, HQMVOL1 manifest flipped (both copies, read back); loads at the next boot; floor unchanged until that boot verifies it\n",
        gen, if half_no == 1 { 'A' } else { 'B' }));
    Ok(())
}

/// The durable journal record of an activation (value 1 = activated, 2 = refused).
fn k5_journal(gen: u64, half_no: u32, digest: &[u8; 32], tag: [u8; 4], now_ms: u64, ok: bool) -> Option<u64> {
    let mut reason = [0u8; 64];
    let rl = {
        use core::fmt::Write;
        let mut w = crate::mcstate::JsonBuf::new(&mut reason);
        let _ = write!(w, "gen {} half {} sha256:{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}", gen, if half_no == 1 { 'A' } else { 'B' },
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]);
        w.len
    };
    crate::ownerapi::audit_artifact("model", if ok { 1 } else { 2 }, &reason[..rl], tag, now_ms)
}

// ---- ModelFloor (K2): a sealed 2-sector record in DataVolume `ModelFloor` ----

const FMAGIC: &[u8; 8] = b"HQMFLR1\0";
const FMAC_OFF: usize = 480;

/// The device-bound floor key = HKDF(SRK, "HQ-model-floor-v1").
#[cfg(all(feature = "cm5", feature = "modelup"))]
fn floor_key(srk: &[u8; 32]) -> [u8; 32] {
    let prk = boot_abi::kdf::hkdf_extract(b"HQ-model-floor-v1", srk);
    boot_abi::kdf::hkdf_expand32(&prk, b"model-floor")
}
fn fencode(key: &[u8; 32], gen: u64) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[..8].copy_from_slice(FMAGIC);
    s[8..16].copy_from_slice(&gen.to_le_bytes());
    let m = boot_abi::kdf::hmac_sha256(key, &s[..FMAC_OFF]);
    s[FMAC_OFF..].copy_from_slice(&m);
    s
}
fn fdecode(key: &[u8; 32], s: &[u8; 512]) -> Option<u64> {
    if &s[..8] != FMAGIC {
        return None;
    }
    let m = boot_abi::kdf::hmac_sha256(key, &s[..FMAC_OFF]);
    let mut d = 0u8;
    for i in 0..32 {
        d |= m[i] ^ s[FMAC_OFF + i];
    }
    (d == 0).then(|| u64::from_le_bytes(s[8..16].try_into().unwrap()))
}
/// The highest genuine floor in the two sectors at `lo` (0 = never written). Err = nothing could be read.
pub fn floor_load<D: BlockDev + ?Sized>(d: &D, lo: u64, key: &[u8; 32]) -> Result<u64, ()> {
    let (mut best, mut any) = (0u64, false);
    for i in 0..2 {
        let mut s = [0u8; 512];
        if d.read_block(lo + i, &mut s).is_ok() {
            any = true;
            best = best.max(fdecode(key, &s).unwrap_or(0));
        }
    }
    if any { Ok(best) } else { Err(()) }
}
/// Raise the floor to `gen` (never lowers it): write the sector that does not hold the current floor, read it back.
pub fn floor_advance<D: BlockDev + ?Sized>(d: &mut D, lo: u64, key: &[u8; 32], gen: u64) -> Result<u64, ()> {
    let cur = floor_load(d, lo, key)?;
    if gen <= cur {
        return Ok(cur);
    }
    let mut s0 = [0u8; 512];
    let held0 = d.read_block(lo, &mut s0).is_ok() && fdecode(key, &s0) == Some(cur) && cur != 0;
    let slot = if held0 { 1 } else { 0 };
    let s = fencode(key, gen);
    d.write_block(lo + slot, &s).map_err(|_| ())?;
    let mut r = [0u8; 512];
    d.read_block(lo + slot, &mut r).map_err(|_| ())?;
    if r == s { Ok(gen) } else { Err(()) }
}

/// The self-test's floor: a 2-sector RAM disk and a test key.
struct FloorMem([[u8; 512]; 2]);
impl BlockDev for FloorMem {
    fn block_count(&self) -> u64 {
        2
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        *buf = *self.0.get(lba as usize).ok_or(BlockErr::OutOfRange)?;
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        *self.0.get_mut(lba as usize).ok_or(BlockErr::OutOfRange)? = *buf;
        Ok(())
    }
}
static mut TEST_FLOOR: FloorMem = FloorMem([[0; 512]; 2]);
const TEST_FLOOR_KEY: [u8; 32] = [0x4d; 32];

/// An eMMC handle whose only writable sectors are `ModelFloor` (its own Gate-2 window), and the record key.
#[cfg(all(feature = "cm5", feature = "modelup"))]
fn floor_emmc() -> Result<(arch_aarch64::emmc::Emmc, u64, [u8; 32]), &'static str> {
    let key = floor_key(&crate::seal_srk().ok_or("no device key (SRK): the model floor cannot be read, model uploads are refused")?);
    let mut dev = arch_aarch64::emmc::Emmc::probe().map_err(|_| "eMMC probe failed (model floor)")?;
    let mut mbr = [0u8; 512];
    dev.read_block(0, &mut mbr).map_err(|_| "MBR read failed (model floor)")?;
    let dv = crate::datavol::DataVol::from_mbr(&mbr).ok_or("no DataVolume: no model floor")?;
    let (lo, hi) = dv.region(crate::datavol::Region::ModelFloor);
    let (blo, bhi) = dv.bounds();
    dev.set_data_volume(blo, bhi);
    if dev.arm_write_window(lo, hi) != (lo, hi) {
        return Err("the model floor window could not be armed");
    }
    Ok((dev, lo, key))
}

/// The model anti-rollback floor (K2). Fail-closed: no key / no DataVolume / unreadable = Err (uploads refused).
pub fn floor() -> Result<u64, &'static str> {
    if unsafe { TEST } {
        return floor_load(unsafe { &*core::ptr::addr_of!(TEST_FLOOR) }, 0, &TEST_FLOOR_KEY).map_err(|_| "floor unreadable");
    }
    floor_dev(None)
}

#[cfg_attr(all(feature = "cm5", not(feature = "smpengine")), allow(dead_code))] // used by the boot hook and the self-test
fn floor_raise(gen: u64) -> Result<u64, &'static str> {
    if unsafe { TEST } {
        return floor_advance(unsafe { &mut *core::ptr::addr_of_mut!(TEST_FLOOR) }, 0, &TEST_FLOOR_KEY, gen).map_err(|_| "floor write failed");
    }
    floor_dev(Some(gen))
}

/// The eMMC floor: read it (None) or raise it to `gen`.
#[cfg(all(feature = "cm5", feature = "modelup"))]
fn floor_dev(raise: Option<u64>) -> Result<u64, &'static str> {
    let (mut d, lo, key) = floor_emmc()?;
    match raise {
        None => floor_load(&d, lo, &key).map_err(|_| "the model floor could not be read"),
        Some(g) => floor_advance(&mut d, lo, &key, g).map_err(|_| "the model floor write / read-back failed"),
    }
}
#[cfg(not(all(feature = "cm5", feature = "modelup")))]
fn floor_dev(_: Option<u64>) -> Result<u64, &'static str> {
    Err("no model floor on this device")
}

// ---- the hybrid signature (the model key of `trustkeys`, TC-09) ----

fn sigs_ok(digest: &[u8; 32], sigs: &[u8]) -> bool {
    let (Ok(ed), Ok(pq)) = (<&[u8; 64]>::try_from(&sigs[..64]), <&[u8; ms::SLHDSA_SIG_LEN]>::try_from(&sigs[64..ms::SIGS_LEN])) else { return false };
    #[cfg(not(feature = "cm5"))]
    if let Some(pk) = unsafe { TEST_PK } {
        let Ok(s) = ed25519_compact::Signature::from_slice(ed) else { return false };
        return ed25519_compact::PublicKey::new(pk).verify(digest, &s).is_ok();
    }
    #[cfg(any(feature = "modelup", feature = "kr2"))] // boot_abi::verify (otaverify): modelup (p15-write) on the bench, kr2 in the QEMU gate
    let real = crate::trustkeys::verify(crate::trustkeys::Use::Model, digest, ed, pq); // the model key slot (TC-09); the boot root while it is empty
    #[cfg(not(any(feature = "modelup", feature = "kr2")))]
    let real = {
        let _ = (digest, ed, pq); // no verifier in this build: nothing verifies
        false
    };
    real
}

/// sha256 of `len` bytes starting `skip` bytes into the sector at `lba`.
fn hash_range<D: BlockDev + ?Sized>(d: &D, lba: u64, skip: u64, len: u64) -> Option<[u8; 32]> {
    let mut h = boot_abi::sha256::Hasher::new();
    let mut at = 0u64;
    crate::store::stream_blocks(d, lba, skip + len, &mut |c| {
        let (lo, hi) = (at, at + c.len() as u64);
        if hi > skip {
            h.update(&c[(skip.max(lo) - lo) as usize..]);
        }
        at = hi;
    })?;
    Some(h.finish())
}

// ---- the steps ----

/// `model-begin`: type=model, size (package bytes), gen, owner_key, seq.
pub fn begin(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth) -> Result<crate::upload::Begun, &'static str> {
    let r = begin_inner(c, body, auth);
    if r.is_err() {
        arch_aarch64::_print(format_args!(" [MODEL-UP] begin refused: {}\n", r.as_ref().err().copied().unwrap_or("")));
    }
    r
}
fn begin_inner(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth) -> Result<crate::upload::Begun, &'static str> {
    guards(c, form_seq(body))?;
    tick(stall_clock(c.now_ms));
    let mut b = [[0u8; 192]; 4];
    let [ref mut b0, ref mut b1, ref mut b2, ref mut b3] = b;
    if form_get(body, "type", b0) != Some("model") {
        return Err("type");
    }
    let size: u64 = form_get(body, "size", b1).and_then(|v| v.parse().ok()).ok_or("size")?;
    let gen: u64 = form_get(body, "gen", b2).and_then(|v| v.parse().ok()).ok_or("gen")?;
    let key = form_get(body, "owner_key", b3).unwrap_or("");
    if size < ms::SIG_BYTES as u64 + 48 || size > ms::MODEL_HALF * 512 {
        return Err("size");
    }
    if gen == 0 {
        return Err("gen");
    }
    if up().is_some() {
        return Err("a model upload is in flight");
    }
    if gen < floor()? {
        return Err("rollback refused: generation below the model floor");
    }
    if !auth.reauth(key.trim().as_bytes(), c.now_ms) {
        return Err("re-authentication failed");
    }
    let d = acquire().ok_or("no eMMC model volume on this device")?;
    let mut mbr = [0u8; 512];
    d.read_block(0, &mut mbr).map_err(|_| "MBR read failed")?;
    let p3 = boot_abi::modelvol::find(&mbr, d.block_count()).map_err(|_| "no model volume (p3): docs/roadmap/heqk-model-p3-runbook.md")?;
    let (mut m0, mut m1) = ([0u8; 512], [0u8; 512]);
    d.read_block(p3.0, &mut m0).map_err(|_| "manifest read failed")?;
    d.read_block(p3.0 + 1, &mut m1).map_err(|_| "manifest read failed")?;
    // the boot rule (boot_abi::modelvol::active): copy 0 decides, copy 1 only when copy 0 is not well-formed, so a
    // crash between activate's two manifest writes never blocks the next upload (review 2026-12-02)
    let Some(active) = ms::manifest_half(&m0).or_else(|| ms::manifest_half(&m1)) else {
        return Err("the model volume has no well-formed HQMVOL1 manifest copy");
    };
    let half_no = if active == 1 { 2 } else { 1 };
    let half = ms::half_range(p3, half_no);
    d.admit_model_half(half.0, half.1).map_err(|e| match e {
        ms::GateRefusal::Active => "the eMMC gate refused: that half is the active one",
        ms::GateRefusal::Layout => "the eMMC gate refused: p3 is not the 64 + 2 x 2 GiB layout",
        _ => "the eMMC gate refused the half",
    })?;
    let tag = crate::mcauth::session_tag(c.session);
    let id = unsafe {
        CTR += 1;
        let mut m = [0u8; 24];
        m[..4].copy_from_slice(&tag);
        m[4..12].copy_from_slice(&c.now_ms.to_le_bytes());
        m[12..20].copy_from_slice(&CTR.to_le_bytes());
        u64::from_le_bytes(boot_abi::sha256::digest(&m)[..8].try_into().unwrap()) | 1
    };
    *up() = Some(Up {
        id, session: tag, gen, size, half_no, half, p3_lo: p3.0, got: 0, chunk: None, rehash: false, h: boot_abi::sha256::Hasher::new(),
        part: [0; 512], plen: 0, last_ms: stall_clock(c.now_ms), phase: Phase::Receiving, digest: [0; 32], clen: 0,
        k5_done: 0, act_tag: [0; 4],
    });
    arch_aarch64::_print(format_args!(" [MODEL-UP] begin {:016x}: gen {} {} B into half {} (LBA {}..{}), eMMC model gate armed for that half only\n",
        id, gen, size, if half_no == 1 { 'A' } else { 'B' }, half.0, half.1));
    Ok(crate::upload::Begun { id })
}

/// The chunk route, on the HEADERS only (nothing of the body has been read): every guard, then the chunk opens.
/// Ok(token) for `stream`. A previously open chunk (its connection gone) is abandoned first.
pub fn chunk_begin(c: &Ctx, auth: &crate::mcauth::Auth, query: &str, clen: usize, now_ms: u64) -> Result<u32, &'static str> {
    if !auth.check(c.session, c.now_ms) {
        return Err("sign in required");
    }
    let seq = q(query, "seq").and_then(|v| v.parse().ok()).unwrap_or(0);
    guards(c, seq)?;
    let id = q(query, "id").and_then(id_of);
    let off: u64 = q(query, "off").and_then(|v| v.parse().ok()).ok_or("off")?;
    let u = mine(c, id)?;
    if u.phase != Phase::Receiving {
        return Err("not receiving");
    }
    if u.chunk.is_some() {
        u.chunk = None;
        u.rehash = true;
    }
    let stop = off.checked_add(clen as u64).ok_or("chunk out of range")?;
    if off != u.got || !off.is_multiple_of(512) || clen == 0 || clen > ms::MAX_CHUNK || stop > u.size || (!clen.is_multiple_of(512) && stop != u.size) {
        return Err("chunk out of order, misaligned or too large");
    }
    let t = unsafe {
        TOKEN = TOKEN.wrapping_add(1).max(1);
        TOKEN
    };
    u.chunk = Some((t, off, stop));
    u.plen = 0;
    u.last_ms = stall_clock(now_ms);
    Ok(t)
}

/// Body bytes of chunk `token` as they arrive. Ok(true) = the chunk is complete. More bytes than the chunk's
/// Content-Length is an overrun: refused, nothing of them written, the chunk abandoned (resend from `got`).
pub fn stream(token: u32, data: &[u8], now_ms: u64) -> Result<bool, &'static str> {
    let u = up().as_mut().ok_or("the model upload ended")?;
    let Some((t, mut pos, stop)) = u.chunk else { return Err("no chunk in flight") };
    if t != token {
        return Err("another chunk replaced this one");
    }
    if data.len() as u64 > stop - pos {
        u.chunk = None;
        u.rehash = true;
        return Err("overrun: more body bytes than Content-Length");
    }
    let d = dev().ok_or("no device")?;
    for &b in data {
        u.part[u.plen] = b;
        u.plen += 1;
        pos += 1;
        if u.plen == 512 || pos == u.size {
            let off = pos - u.plen as u64; // sector-aligned (chunks start on a sector)
            u.part[u.plen..].fill(0);
            if d.write_block(u.half.0 + off / 512, &u.part).is_err() {
                end();
                return Err("eMMC write refused or failed: upload aborted");
            }
            if off >= ms::SIG_BYTES as u64 {
                u.h.update(&u.part[..u.plen]);
            }
            u.plen = 0;
        }
    }
    u.last_ms = stall_clock(now_ms);
    if pos == stop {
        u.chunk = None;
        u.got = stop;
        return Ok(true);
    }
    u.chunk = Some((t, pos, stop));
    Ok(false)
}

/// The connection carrying chunk `token` went away mid-body: the chunk is abandoned (resend from `got`).
pub fn chunk_abort(token: u32) {
    if let Some(u) = up() {
        if matches!(u.chunk, Some((t, _, _)) if t == token) {
            u.chunk = None;
            u.rehash = true;
        }
    }
}

/// Bytes received so far (the reply to a completed chunk).
pub fn received() -> u64 {
    up().as_ref().map_or(0, |u| u.got)
}

/// `model-finish`: id, seq.
pub fn finish(c: &Ctx, body: &[u8]) -> Result<crate::upload::Finished, &'static str> {
    let r = finish_inner(c, body);
    if let Err(why) = r {
        arch_aarch64::_print(format_args!(" [MODEL-UP] finish refused: {} (upload ended, admission revoked)\n", why));
        if why != "unknown upload id" && why != "origin" && why != "csrf" && why != "replay" {
            end();
        }
    }
    r
}
fn finish_inner(c: &Ctx, body: &[u8]) -> Result<crate::upload::Finished, &'static str> {
    guards(c, form_seq(body))?;
    let mut b = [0u8; 192];
    let id = form_get(body, "id", &mut b).and_then(id_of);
    let u = mine(c, id)?;
    if u.phase != Phase::Receiving || u.got != u.size || u.chunk.is_some() {
        return Err("incomplete");
    }
    let d = dev().ok_or("no device")?;
    let sb = unsafe { &mut *core::ptr::addr_of_mut!(SIGBUF) };
    d.read_blocks(u.half.0, &mut sb[..]).map_err(|_| "HQMSIG1 read failed")?;
    let hdr = ms::parse_header(&sb[..ms::HEADER_LEN]).map_err(|_| "not an HQMSIG1 package")?;
    if hdr.gen != u.gen || hdr.len + ms::SIG_BYTES as u64 != u.size || sb[ms::HEADER_LEN + ms::SIGS_LEN..].iter().any(|&x| x != 0) {
        return Err("the HQMSIG1 header does not match the declared generation / size");
    }
    let cl = u.half.0 + ms::SIG_SECT;
    let sha = if u.rehash {
        hash_range(&*d, cl, 0, hdr.len).ok_or("read-back failed")?
    } else {
        core::mem::replace(&mut u.h, boot_abi::sha256::Hasher::new()).finish()
    };
    if sha != hdr.sha {
        return Err("sha256(container) differs from the HQMSIG1 header");
    }
    let mut first = [0u8; 512];
    d.read_block(cl, &mut first).map_err(|_| "container read failed")?;
    let (p_off, p_len) = ms::container_prefix(&first, hdr.len).map_err(|_| "a malformed HQMODEL1 container header")?;
    let ph = hash_range(&*d, cl + p_off / 512, p_off % 512, p_len).ok_or("prefix read failed")?;
    let digest = ms::signed_digest_of_hash(hdr.gen, &ph);
    if !sigs_ok(&digest, &sb[ms::HEADER_LEN..ms::HEADER_LEN + ms::SIGS_LEN]) {
        return Err("bad signature (not the key that signs models, or not this model's HQ-model-v1 digest)");
    }
    if hdr.gen < floor()? {
        return Err("rollback refused: generation below the model floor");
    }
    d.revoke_model(); // nothing more to write until activate
    u.phase = Phase::Verified;
    u.digest = hdr.sha;
    u.clen = hdr.len;
    u.last_ms = stall_clock(c.now_ms);
    arch_aarch64::_print(format_args!(" [MODEL-UP] finish {:016x}: HQMSIG1 hybrid signature + sha256(container) OK, gen {} {} B; admission revoked until activate\n", u.id, u.gen, hdr.len));
    Ok(crate::upload::Finished { pending: false, gen: u.gen, active_gen: 0, len: hdr.len, digest: hdr.sha })
}

/// `model-activate`: id, envelope (HQMGMT1 UPLOAD_ACTIVATE bound to (0xfd, gen, sha256(container))), seq.
pub fn activate(c: &Ctx, body: &[u8]) -> Result<crate::upload::Activated, &'static str> {
    let r = activate_inner(c, body);
    if let Err(why) = r {
        arch_aarch64::_print(format_args!(" [MODEL-UP] activate refused: {}\n", why));
    }
    r
}
fn activate_inner(c: &Ctx, body: &[u8]) -> Result<crate::upload::Activated, &'static str> {
    guards(c, form_seq(body))?;
    let mut b = [0u8; 192];
    let id = form_get(body, "id", &mut b).and_then(id_of);
    let u = mine(c, id)?;
    if u.phase != Phase::Verified {
        return Err("not verified (finish first)");
    }
    let tag = crate::mcauth::session_tag(c.session);
    let mut env = [0u8; hal::mgmtabi::ENV_LEN];
    let given = crate::mgmtenv::from_form(body, &mut env);
    crate::mgmtenv::authorise(hal::mgmtabi::UPLOAD_ACTIVATE, CODE as u64, u.gen, &u.digest, if given { &env[..] } else { &[] }, tag, c.now_ms)?;
    let (gen, clen, digest, half) = (u.gen, u.clen, u.digest, u.half);
    let d = dev().ok_or("no device")?;
    // K5 begins with what is on the medium now: the HQMSIG1 header (one sector), then the container as a stepped job.
    let mut s0 = [0u8; 512];
    let hdr_ok = d.read_block(half.0, &mut s0).is_ok()
        && ms::parse_header(&s0[..ms::HEADER_LEN]).is_ok_and(|h| h.gen == gen && h.len == clen && h.sha == digest);
    if !hdr_ok {
        end();
        return Err("read-back of the staged half does not match the verified package (K5): nothing activated");
    }
    if gen < floor()? {
        end();
        return Err("rollback refused: generation below the model floor");
    }
    u.phase = Phase::Activating;
    u.h = boot_abi::sha256::Hasher::new();
    u.k5_done = 0;
    u.act_tag = tag;
    u.last_ms = stall_clock(c.now_ms);
    crate::upload::model_job(b"running", "", 0, clen, gen, clen, digest);
    arch_aarch64::_print(format_args!(" [MODEL-UP] activate gen {}: K5 read-back of {} B running in the AP loop ({} B per step); the manifest flips only after it matches\n",
        gen, clen, k5_step_bytes()));
    Ok(crate::upload::Activated { pending: true, gen, journal_seq: None, staged: true, at_rest: None, live: false, needs_confirm: false })
}

/// `model-abort`: id, seq.
pub fn abort(c: &Ctx, body: &[u8]) -> Result<(), &'static str> {
    guards(c, form_seq(body))?;
    let mut b = [0u8; 192];
    let id = form_get(body, "id", &mut b).and_then(id_of);
    mine(c, id)?;
    end();
    Ok(())
}

// ---- boot (p_model_emmc, CM5 bench smpengine + modelup) ----

/// The generation of the HQMSIG1 block the boot read into `SIGBUF` (its signatures stay there until the RAM check).
#[cfg(all(feature = "cm5", feature = "smpengine", feature = "modelup"))]
static mut BOOT_HDR: Option<u64> = None;
#[cfg(all(feature = "cm5", feature = "smpengine", feature = "modelup"))]
static mut BOOT_ADMITTED: Option<u64> = None;

/// Before the load: the active half starts with HQMSIG1 (gen and length = the manifest's, gen ≥ ModelFloor); the
/// container follows 16 sectors later. Err = do not load.
#[cfg(all(feature = "cm5", feature = "smpengine", feature = "modelup"))]
pub fn boot_signed_half<D: BlockDev + ?Sized>(d: &D, a: (u64, u64, u64)) -> Result<(u64, u64, u64), &'static str> {
    let (lba, len, gen) = a;
    let sb = unsafe { &mut *core::ptr::addr_of_mut!(SIGBUF) };
    d.read_blocks(lba, &mut sb[..]).map_err(|_| "HQMSIG1 read failed")?;
    let h = ms::parse_header(&sb[..ms::HEADER_LEN]).map_err(|_| "the active half has no HQMSIG1 block")?;
    if h.gen != gen || h.len != len {
        return Err("HQMSIG1 generation / length differ from the manifest's");
    }
    if gen < floor()? {
        return Err("rollback refused: the active model's generation is below ModelFloor");
    }
    unsafe { BOOT_HDR = Some(gen) };
    Ok((lba + ms::SIG_SECT, len, gen))
}

/// After the load, before publish (C2): the hybrid signature over the HNX prefix AS IT IS IN RAM.
#[cfg(all(feature = "cm5", feature = "smpengine", feature = "modelup"))]
pub fn boot_prefix_in_ram(prefix: &[u8]) -> Result<u64, &'static str> {
    let gen = unsafe { BOOT_HDR }.ok_or("no HQMSIG1 header read")?;
    let digest = ms::signed_digest(gen, prefix);
    let sb = unsafe { &*core::ptr::addr_of!(SIGBUF) };
    if !sigs_ok(&digest, &sb[ms::HEADER_LEN..ms::HEADER_LEN + ms::SIGS_LEN]) {
        return Err("HQMSIG1: the hybrid signature over the HNX prefix in RAM does not verify against the key that signs models");
    }
    unsafe { BOOT_ADMITTED = Some(gen) };
    Ok(gen)
}

/// After [P-model-emmc] PASS (post-commit): raise ModelFloor to the generation this boot verified and published.
#[cfg(all(feature = "cm5", feature = "smpengine", feature = "modelup"))]
pub fn boot_floor_after_commit(committed: bool) {
    let Some(gen) = (unsafe { BOOT_ADMITTED }) else { return };
    if arch_aarch64::smp::model_region().is_none() {
        return;
    }
    if !committed {
        arch_aarch64::_print(format_args!(" [P-model-floor] SKIP the boot is not committed yet (late-confirm): ModelFloor stays\n"));
        return;
    }
    match (floor(), floor_raise(gen)) {
        (Ok(old), Ok(new)) => arch_aarch64::_print(format_args!(
            " [P-model-floor] PASS ModelFloor {} -> {} (sealed, read back) after this committed boot verified + published gen {}\n", old, new, gen)),
        (_, Err(why)) | (Err(why), _) => arch_aarch64::_print(format_args!(" [P-model-floor] FAIL {}\n", why)),
    }
}

// ---- the server hook's header decision (pure: the QEMU gate drives it without a socket) ----

pub enum HeadAction<'a> {
    /// Not the model-chunk route.
    Other,
    /// Wait for the rest of the header block.
    Wait,
    /// Refuse with this status and reason, consuming NO body byte, and close.
    Refuse(u16, &'static str),
    /// Stream: (token, body starts at, Content-Length, keep-alive); `rest` = body bytes already received.
    Stream { token: u32, head_len: usize, keep: bool, _rest: &'a [u8] },
}

/// The model-chunk request's header block in `buf` (the server's receive buffer): parse, then the whole auth chain.
pub fn on_head<'a>(buf: &'a [u8], auth: &crate::mcauth::Auth, now_ms: u64) -> HeadAction<'a> {
    match ms::chunk_head(buf, crate::mcauth::COOKIE) {
        ms::Head::Other => HeadAction::Other,
        ms::Head::Incomplete => HeadAction::Wait,
        ms::Head::Bad => HeadAction::Refuse(400, "bad request"),
        ms::Head::Chunk(h) => {
            let c = Ctx { session: h.session, origin: h.origin, host: h.host, csrf: h.csrf, now_ms };
            match chunk_begin(&c, auth, h.query, h.clen, now_ms) {
                Ok(token) => HeadAction::Stream { token, head_len: h.head_len, keep: h.keep_alive, _rest: &buf[h.head_len..] },
                Err(why) => HeadAction::Refuse(
                    match why {
                        "sign in required" => 401,
                        "origin" | "csrf" => 403,
                        "replay" => 409,
                        _ => 400,
                    },
                    why,
                ),
            }
        }
    }
}

// ---- [P-model-up] (QEMU) ----

/// The self-test's device: the shared sparse test disk re-laid as the bench layout (p1, p2, p3), whose ONLY write path
/// is the same `hal::modelsig::ModelGate` the CM5 eMMC driver uses.
#[cfg(not(feature = "cm5"))]
struct GatedDisk {
    d: &'static mut crate::artstore::SparseDisk,
    g: ms::ModelGate,
    refused: u32,
}
#[cfg(not(feature = "cm5"))]
impl BlockDev for GatedDisk {
    fn block_count(&self) -> u64 {
        self.d.size
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        self.d.read_block(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        if !self.g.allows(lba) {
            self.refused += 1;
            return Err(BlockErr::WriteRefused);
        }
        self.d.write_block(lba, buf)
    }
}
#[cfg(not(feature = "cm5"))]
impl ModelDev for GatedDisk {
    fn admit_model_half(&mut self, lo: u64, hi: u64) -> Result<(), ms::GateRefusal> {
        let d = &*self.d;
        self.g.admit_half(&mut |l, b| d.read_block(l, b).is_ok(), d.size, lo, hi)
    }
    fn admit_model_manifest(&mut self) -> Result<(), ms::GateRefusal> {
        let d = &*self.d;
        self.g.admit_manifest(&mut |l, b| d.read_block(l, b).is_ok(), d.size)
    }
    fn revoke_model(&mut self) {
        self.g.revoke();
    }
}
#[cfg(not(feature = "cm5"))]
static mut TDISK: Option<GatedDisk> = None;

#[cfg(not(feature = "cm5"))]
const PKG_LEN: usize = ms::SIG_BYTES + 1500;

/// A test package: HQMSIG1 (16 sectors) + a 1,500-byte HQMODEL1 container (prefix 64..264) signed by `signer`.
/// `tamper_prefix`: one prefix byte changed AFTER signing (the header's sha256(container) covers the changed bytes).
#[cfg(not(feature = "cm5"))]
fn test_pkg(gen: u64, tamper_prefix: bool, signer: &ed25519_compact::KeyPair, out: &mut [u8; PKG_LEN]) {
    let cn = &mut out[ms::SIG_BYTES..];
    cn.fill(0x21);
    cn[..8].copy_from_slice(ms::CONTAINER_MAGIC);
    for (o, v) in [(8usize, 64u64), (16, 200), (24, 264), (32, 1500 - 264), (40, 1500)] {
        cn[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    let digest = ms::signed_digest(gen, &cn[64..264]);
    if tamper_prefix {
        cn[100] ^= 1;
    }
    let sha = boot_abi::sha256::digest(cn);
    let sig = signer.sk.sign(&digest[..], Some(ed25519_compact::Noise::from_slice(&[3u8; 16]).unwrap()));
    out[..ms::SIG_BYTES].fill(0);
    out[..64].copy_from_slice(&ms::encode_header(&ms::Header { gen, len: 1500, sha }));
    out[64..128].copy_from_slice(&sig[..]);
}

/// The self-test's owner session: the auth state, the session cookie and its CSRF token.
#[cfg(not(feature = "cm5"))]
struct TestSess<'a> {
    auth: &'a crate::mcauth::Auth,
    sess: &'a str,
    csrf: &'a str,
}

/// A model-chunk request's header block (+ `body`) into `hb`; its length. `t` gives the cookie and the CSRF token.
#[cfg(not(feature = "cm5"))]
fn test_head(t: (&str, &str), id: u64, off: usize, clen: usize, seq: u64, body: &[u8], hb: &mut [u8; 700]) -> usize {
    let (sess, csrf) = t;
    use core::fmt::Write;
    let mut w = crate::mcstate::JsonBuf::new(&mut hb[..]);
    let _ = write!(w, "POST /api/upload/model-chunk?id={:016x}&off={}&seq={} HTTP/1.1\r\nHost: 10.99.0.1\r\nCookie: hq_session={}\r\nOrigin: https://10.99.0.1\r\nX-HQ-CSRF: {}\r\nContent-Length: {}\r\n\r\n", id, off, seq, sess, csrf, clen);
    let n = w.len;
    let m = body.len().min(700 - n);
    hb[n..n + m].copy_from_slice(&body[..m]);
    n + m
}

/// One chunk through the header decision and then `stream`, in 1,460-byte pieces as the server hook delivers them;
/// `extra` > 0 appends that many bytes past Content-Length to the last piece (an overrun). Ok(received).
#[cfg(not(feature = "cm5"))]
fn test_send(t: &TestSess, id: u64, off: usize, data: &[u8], extra: usize, seq: &mut u64, now: u64) -> Result<u64, &'static str> {
    let mut hb = [0u8; 700];
    *seq += 1;
    let n = test_head((t.sess, t.csrf), id, off, data.len(), *seq, &[], &mut hb);
    match on_head(&hb[..n], t.auth, now) {
        HeadAction::Stream { token, .. } => {
            let mut at = 0;
            while at < data.len() {
                let e = (at + 1460).min(data.len());
                if e == data.len() && extra > 0 {
                    let mut over = [0u8; 1460 + 16];
                    over[..e - at].copy_from_slice(&data[at..e]);
                    stream(token, &over[..e - at + extra.min(16)], now)?;
                }
                stream(token, &data[at..e], now)?;
                at = e;
            }
            Ok(received())
        }
        HeadAction::Refuse(_, why) => Err(why),
        _ => Err("head"),
    }
}

/// A form body into `fb`.
#[cfg(not(feature = "cm5"))]
fn test_form<'a>(fb: &'a mut [u8; 400], a: core::fmt::Arguments) -> &'a [u8] {
    use core::fmt::Write;
    let mut w = crate::mcstate::JsonBuf::new(&mut fb[..]);
    let _ = w.write_fmt(a);
    let n = w.len;
    &fb[..n]
}

/// begin -> stream (8 KiB chunks) -> finish of a fresh test package; Ok((id, sha256(container))).
#[cfg(not(feature = "cm5"))]
fn test_run(c: &Ctx, auth: &mut crate::mcauth::Auth, kp: &ed25519_compact::KeyPair, gen: u64, tamper: bool, seq: &mut u64) -> Result<(u64, [u8; 32]), &'static str> {
    let mut pkg = [0u8; PKG_LEN];
    test_pkg(gen, tamper, kp, &mut pkg);
    let mut fb = [0u8; 400];
    *seq += 1;
    let id = begin(c, test_form(&mut fb, format_args!("type=model&size={}&gen={}&owner_key=owner-key-for-the-model-test&seq={}", PKG_LEN, gen, *seq)), auth)?.id;
    let mut off = 0;
    while off < PKG_LEN {
        let e = (off + 8192).min(PKG_LEN);
        test_send(&TestSess { auth: &*auth, sess: c.session.unwrap_or(""), csrf: c.csrf }, id, off, &pkg[off..e], 0, seq, c.now_ms)?;
        off = e;
    }
    *seq += 1;
    let fin = finish(c, test_form(&mut fb, format_args!("id={:016x}&seq={}", id, *seq)))?;
    Ok((id, fin.digest))
}

#[cfg(not(feature = "cm5"))]
fn test_manifest(d: &crate::artstore::SparseDisk, lo: u64) -> ([u8; 512], [u8; 512]) {
    let (mut a, mut b) = ([0u8; 512], [0u8; 512]);
    let _ = d.read_block(lo, &mut a);
    let _ = d.read_block(lo + 1, &mut b);
    (a, b)
}

/// `[P-model-up]`: the model upload end to end on the QEMU test disk (see the row text).
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    use crate::mcauth::{session_hex, verifier_for, Auth, Owner};
    const P3: (u64, u64) = (2_097_152, 2_097_152 + 8_388_672);
    let k = "owner-key-for-the-model-test";
    let salt = [7u8; 16];
    let mut auth = Auth::new(Some(Owner { salt, verifier: verifier_for(&salt, k.as_bytes()) }));
    let Ok(sid) = auth.login(k.as_bytes(), 5_000, || Some([0x52; 16])) else {
        arch_aarch64::_print(format_args!(" [P-model-up] FAIL self-test login refused\n"));
        return false;
    };
    let mut hex = [0u8; 32];
    session_hex(&sid, &mut hex);
    let sess = core::str::from_utf8(&hex).unwrap_or("");
    let mut tok = [0u8; 32];
    let _ = crate::mcauth::csrf_token(Some(sess), &mut tok);
    let csrf = core::str::from_utf8(&tok).unwrap_or("");
    let c = Ctx { session: Some(sess), origin: "https://10.99.0.1", host: "10.99.0.1", csrf, now_ms: 6_000 };
    let kown = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new([0x6c; 32]));
    let saved_owner = (crate::anchor::owner(), crate::anchor::owner_gen());
    crate::anchor::install_owner(Some(*kown.pk), 1);
    crate::mgmtenv::test_reset();
    crate::ownerapi::install_ram(&[0x32u8; 32]);
    let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new([0x4b; 32])); // not the boot root
    // the bench layout on the shared sparse test disk: p1, p2, p3 (factory LBAs), half A active at gen 1
    let sd = crate::artstore::test_disk();
    *sd = crate::artstore::SparseDisk::new(122_142_720);
    let mut mbr = [0u8; 512];
    for (i, &(t, s, n)) in [(0x0Cu8, 8192u32, 131_072u32), (0xDA, 139_264, 909_312), (0xDB, P3.0 as u32, (P3.1 - P3.0) as u32)].iter().enumerate() {
        let o = 446 + 16 * i;
        mbr[o + 4] = t;
        mbr[o + 8..o + 12].copy_from_slice(&s.to_le_bytes());
        mbr[o + 12..o + 16].copy_from_slice(&n.to_le_bytes());
    }
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    let man_a = ms::encode_manifest(1, 1, 1000);
    let _ = sd.write_block(0, &mbr);
    let _ = sd.write_block(P3.0, &man_a);
    let _ = sd.write_block(P3.0 + 1, &man_a);
    let td = unsafe {
        TDISK = Some(GatedDisk { d: sd, g: ms::ModelGate::NONE, refused: 0 });
        TEST = true;
        TEST_PK = None;
        TEST_FLOOR = FloorMem([[0; 512]; 2]);
        let td = (*core::ptr::addr_of_mut!(TDISK)).as_mut().unwrap();
        DEV = Some(td as *mut GatedDisk as *mut dyn ModelDev);
        td
    };
    let (a_half, b_half) = (ms::half_range(P3, 1), ms::half_range(P3, 2));
    let mut pkg = [0u8; PKG_LEN];
    let mut seq = 100u64;
    let mut fb = [0u8; 400];
    let mut hb = [0u8; 700];
    let s = [0xEEu8; 512];
    // 1. K2: the floor is sealed and only rises; a generation below it is refused at begin; oversize refused
    let floor_set = floor_raise(2) == Ok(2) && floor() == Ok(2) && floor_raise(1) == Ok(2);
    seq += 1;
    let below_floor = begin(&c, test_form(&mut fb, format_args!("type=model&size={}&gen=1&owner_key={}&seq={}", PKG_LEN, k, seq)), &mut auth).err() == Some("rollback refused: generation below the model floor");
    seq += 1;
    let oversize = begin(&c, test_form(&mut fb, format_args!("type=model&size={}&gen=3&owner_key={}&seq={}", ms::MODEL_HALF * 512 + 1, k, seq)), &mut auth).err() == Some("size");
    // 2. begin admits ONLY the inactive half (B: A is active)
    seq += 1;
    let id = begin(&c, test_form(&mut fb, format_args!("type=model&size={}&gen=3&owner_key={}&seq={}", PKG_LEN, k, seq)), &mut auth).map(|b| b.id).unwrap_or(0);
    let half_b = up().as_ref().is_some_and(|u| u.half == b_half && u.half_no == 2);
    let gate = td.g.armed()
        && td.write_block(a_half.0, &s).is_err()
        && td.write_block(a_half.0 + 100, &s).is_err()
        && td.write_block(P3.0, &s).is_err()
        && td.write_block(P3.0 + 1, &s).is_err()
        && td.write_block(b_half.1, &s).is_err()
        && td.write_block(139_264, &s).is_err()
        && td.refused == 6;
    // 3. the chunk route's auth chain on the HEADERS: refused before any body byte, nothing written or received
    test_pkg(3, false, &kp, &mut pkg);
    let writes0 = td.d.writes;
    seq += 1;
    let n = test_head((sess, "00000000000000000000000000000000"), id, 0, 4096, seq, &pkg[..200], &mut hb);
    let bad_csrf = matches!(on_head(&hb[..n], &auth, 7_000), HeadAction::Refuse(403, "csrf"));
    let n = test_head((sess, csrf), id, 0, 4096, seq - 1, &pkg[..200], &mut hb); // seq - 1 = begin's, already used
    let replay = matches!(on_head(&hb[..n], &auth, 7_000), HeadAction::Refuse(409, "replay"));
    seq += 1;
    let n = test_head((sess, csrf), id ^ 2, 0, 4096, seq, &pkg[..200], &mut hb);
    let other_id = matches!(on_head(&hb[..n], &auth, 7_000), HeadAction::Refuse(400, "unknown upload id"));
    seq += 1;
    let n = test_head((sess, csrf), id, 512, 4096, seq, &[], &mut hb);
    let off_wrong = matches!(on_head(&hb[..n], &auth, 7_000), HeadAction::Refuse(400, _));
    seq += 1;
    let n = test_head((sess, csrf), id, 0, 65_537, seq, &[], &mut hb);
    let over_cap = matches!(on_head(&hb[..n], &auth, 7_000), HeadAction::Refuse(400, "bad request"));
    let n = test_head(("ffffffffffffffffffffffffffffffff", csrf), id, 0, 4096, seq + 1, &[], &mut hb);
    let no_session = matches!(on_head(&hb[..n], &auth, 7_000), HeadAction::Refuse(401, _));
    let no_body = td.d.writes == writes0 && received() == 0 && up().as_ref().is_some_and(|u| u.chunk.is_none());
    let head_auth = bad_csrf && replay && other_id && off_wrong && over_cap && no_session && no_body;
    // 4. an overrun (bytes past Content-Length) is refused; the chunk is resent at the same offset; then to the end
    let overrun = test_send(&TestSess { auth: &auth, sess, csrf }, id, 0, &pkg[..4096], 1, &mut seq, 8_000) == Err("overrun: more body bytes than Content-Length") && received() == 0;
    let resent = test_send(&TestSess { auth: &auth, sess, csrf }, id, 0, &pkg[..4096], 0, &mut seq, 8_100) == Ok(4096);
    seq += 1;
    let n = test_head((sess, csrf), id, 4096, PKG_LEN, seq, &[], &mut hb);
    let past_end = matches!(on_head(&hb[..n], &auth, 8_200), HeadAction::Refuse(400, _));
    let rest = test_send(&TestSess { auth: &auth, sess, csrf }, id, 4096, &pkg[4096..], 0, &mut seq, 8_300) == Ok(PKG_LEN as u64);
    // 5. the real trust root: a package signed by another key is refused at finish; the upload ends, the gate closes
    const BADSIG: &str = "bad signature (not the key that signs models, or not this model's HQ-model-v1 digest)";
    seq += 1;
    let mis_signed = finish(&c, test_form(&mut fb, format_args!("id={:016x}&seq={}", id, seq))).err() == Some(BADSIG) && up().is_none() && !td.g.armed();
    // 6. a test key stands in for the boot root: the digest binding, then begin -> stream -> finish -> activate
    unsafe { TEST_PK = Some(*kp.pk) };
    let binding = test_run(&Ctx { now_ms: 9_000, ..c }, &mut auth, &kp, 3, true, &mut seq).err() == Some(BADSIG) && up().is_none() && !td.g.armed();
    let staged = test_run(&Ctx { now_ms: 9_100, ..c }, &mut auth, &kp, 3, false, &mut seq);
    let fin_ok = staged.is_ok() && !td.g.armed() && up().as_ref().is_some_and(|u| u.phase == Phase::Verified);
    let (sid1, dg) = staged.unwrap_or((0, [0; 32]));
    let mut eh = [0u8; 2 * hal::mgmtabi::ENV_LEN];
    seq += 1;
    let no_env = activate(&c, test_form(&mut fb, format_args!("id={:016x}&seq={}", sid1, seq))).err() == Some(crate::mgmtenv::REASONS[0]);
    crate::mgmtenv::test_sign_hex(&kown, hal::mgmtabi::UPLOAD_ACTIVATE, CODE as u64, 4, dg, &mut eh);
    seq += 1;
    let other_gen = activate(&c, test_form(&mut fb, format_args!("id={:016x}&envelope={}&seq={}", sid1, core::str::from_utf8(&eh).unwrap_or(""), seq))).err() == Some(crate::mgmtenv::OTHER_TARGET);
    // K5 is a stepped job (one sector per AP-loop step here): activate returns `pending`; the read-back progresses
    // across steps, and a byte of the staged half changed MID-WAY (a raw medium edit, outside every gate) is found at
    // the end: refused, nothing flipped, the upload ended
    let env = |eh: &mut [u8; 2 * hal::mgmtabi::ENV_LEN], dg: [u8; 32]| crate::mgmtenv::test_sign_hex(&kown, hal::mgmtabi::UPLOAD_ACTIVATE, CODE as u64, 3, dg, eh);
    let steps_until_done = |now: u64| {
        let mut n = 0u32;
        while up().as_ref().is_some_and(|u| u.phase == Phase::Activating) && n < 64 {
            tick(now);
            n += 1;
        }
        n
    };
    env(&mut eh, dg);
    seq += 1;
    let pending = activate(&c, test_form(&mut fb, format_args!("id={:016x}&envelope={}&seq={}", sid1, core::str::from_utf8(&eh).unwrap_or(""), seq))).is_ok_and(|a| a.pending && a.gen == 3);
    tick(6_000);
    let (st, done1, total) = crate::upload::model_job_peek();
    let progressing = pending && &st[..7] == b"running" && done1 == 512 && total == 1500 && up().is_some() && test_manifest(td.d, P3.0) == (man_a, man_a);
    let mut sec = [0u8; 512];
    let _ = td.d.read_block(b_half.0 + 18, &mut sec); // container bytes 1024.., not read yet
    sec[5] ^= 1;
    let _ = td.d.write_block(b_half.0 + 18, &sec);
    let n_mid = steps_until_done(6_000);
    let (st, done2, _) = crate::upload::model_job_peek();
    let k5 = progressing && n_mid == 2 && &st[..6] == b"failed" && done2 == 1500 && up().is_none() && !td.g.armed();
    let mut unchanged = test_manifest(td.d, P3.0) == (man_a, man_a);
    // the stall rule holds while the job runs: no step for STALL_MS aborts it, nothing flipped
    let (sid_s, dg) = test_run(&Ctx { now_ms: 9_150, ..c }, &mut auth, &kp, 3, false, &mut seq).unwrap_or((0, [0; 32]));
    env(&mut eh, dg);
    seq += 1;
    let p2 = activate(&Ctx { now_ms: 9_150, ..c }, test_form(&mut fb, format_args!("id={:016x}&envelope={}&seq={}", sid_s, core::str::from_utf8(&eh).unwrap_or(""), seq))).is_ok_and(|a| a.pending);
    tick(9_150);
    tick(9_150 + STALL_MS + 1);
    let stalled_job = p2 && up().is_none() && &crate::upload::model_job_peek().0[..6] == b"failed" && !td.g.armed();
    unchanged &= stalled_job && test_manifest(td.d, P3.0) == (man_a, man_a);
    // the happy path: the job steps through the container, then flips both manifest copies
    let (sid2, dg) = test_run(&Ctx { now_ms: 9_200, ..c }, &mut auth, &kp, 3, false, &mut seq).unwrap_or((0, [0; 32]));
    env(&mut eh, dg);
    seq += 1;
    let p3 = activate(&Ctx { now_ms: 9_200, ..c }, test_form(&mut fb, format_args!("id={:016x}&envelope={}&seq={}", sid2, core::str::from_utf8(&eh).unwrap_or(""), seq))).is_ok_and(|a| a.pending && a.gen == 3);
    let n_ok = steps_until_done(9_200);
    let act = p3 && n_ok == 3 && &crate::upload::model_job_peek().0[..4] == b"done";
    let (m0, m1) = test_manifest(td.d, P3.0);
    let flipped = boot_abi::modelvol::active(P3, &m0, &m1) == Ok((b_half.0, 1500, 3));
    let after_act = !td.g.armed() && up().is_none() && floor() == Ok(2) && td.write_block(P3.0, &s).is_err();
    let mut audited = false;
    crate::ownerjournal::for_each_artifact(&mut |r| audited |= r.target() == b"model" && r.value == 1);
    // 7. a stall: no byte for STALL_MS aborts the upload and revokes the admission (half A now: B is active)
    test_pkg(4, false, &kp, &mut pkg);
    seq += 1;
    let sid3 = begin(&Ctx { now_ms: 10_000, ..c }, test_form(&mut fb, format_args!("type=model&size={}&gen=4&owner_key={}&seq={}", PKG_LEN, k, seq)), &mut auth).map(|b| b.id).unwrap_or(0);
    let half_a = up().as_ref().is_some_and(|u| u.half == a_half) && td.g.armed() && td.write_block(b_half.0, &s).is_err();
    let part = test_send(&TestSess { auth: &auth, sess, csrf }, sid3, 0, &pkg[..4096], 0, &mut seq, 10_000) == Ok(4096);
    tick(10_000 + STALL_MS);
    let held = up().is_some() && td.g.armed();
    tick(10_000 + STALL_MS + 1);
    let stalled = part && held && up().is_none() && !td.g.armed() && td.write_block(a_half.0, &s).is_err();
    // 8. K2 after a committed boot verified gen 3: gen 2 is refused
    let raised = floor_raise(3) == Ok(3);
    seq += 1;
    let below = begin(&c, test_form(&mut fb, format_args!("type=model&size={}&gen=2&owner_key={}&seq={}", PKG_LEN, k, seq)), &mut auth).err() == Some("rollback refused: generation below the model floor");
    // clean up: nothing of the test survives into the running image
    end();
    unsafe {
        TEST = false;
        TEST_PK = None;
        DEV = None;
        TDISK = None;
        TEST_FLOOR = FloorMem([[0; 512]; 2]);
    }
    let _ = crate::artstore::test_disk();
    crate::ownerjournal::clear();
    crate::anchor::install_owner(saved_owner.0, saved_owner.1);
    crate::mgmtenv::test_reset();
    let refusals = floor_set && below_floor && oversize;
    let admitted = half_b && gate;
    let resend = overrun && resent && past_end;
    let activated = fin_ok && no_env && other_gen && k5 && unchanged && act && flipped && after_act && audited;
    let pass = refusals && admitted && head_auth && resend && rest && mis_signed && binding && activated && half_a && stalled && raised && below;
    arch_aarch64::_print(format_args!(
        " [P-model-up] {} P4 phase 2 model upload on a sparse bench-layout disk whose ONLY write path is hal::modelsig::ModelGate (the CM5 eMMC model gate): gen below ModelFloor / oversize refused at begin={} begin admits only the inactive half B (writes to active half A, both manifest copies, past the half, p2 refused)={} chunk header auth (session / CSRF / replayed seq / other id / wrong offset / > 64 KiB) refused before any body byte, nothing written={} overrun past Content-Length refused + resend at the same offset={} streamed to the end={} HQMSIG1 not by the boot root refused at finish, upload ended + gate revoked={} [a test key standing in for the boot root] a prefix changed after signing refused={} finish, then activate without / with another generation's envelope refused; activate = a STEPPED K5 read-back job (pending, progress 512 / 1500 B after one step): a raw edit found mid-way refused + nothing flipped, a job stalled > STALL_MS aborted + nothing flipped, the full read-back then flips both HQMVOL1 copies to half B gen 3 (3 steps) + journaled, gate closed after, ModelFloor untouched={} the next upload goes to half A={} a stream idle > {} ms aborted + admission revoked={} ModelFloor raised after a committed boot: gen 2 refused={}\n",
        if pass { "PASS" } else { "FAIL" }, refusals, admitted, head_auth, resend, rest, mis_signed, binding, activated, half_a, STALL_MS, stalled, raised && below
    ));
    pass
}
