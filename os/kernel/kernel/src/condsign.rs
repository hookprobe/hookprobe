// SPDX-License-Identifier: AGPL-3.0-only
//! KR-3 (3)+(4), ADR 0071 D2 (C1): the Conductor's delegation key and the one EL1 service that uses it,
//! `conductor_sign`. Bench feature `kr3` (QEMU via `smpboot`): no shipping change until the G46 review.
//!
//! **Keys (KR-3 row 3).** `delegation = HKDF(SRK, "HQ-conductor-delegation-v1")` and
//! `salt = HKDF(SRK, "HQ-conductor-salt-v1")`, derived exactly like the owner journal key (extract with the label
//! without its version, expand with the label). They live in EL1 kernel memory only (`KEYS`) and are never copied into
//! an EL0 mapping; `[P-cond-sign]` proves with `AT S1E0R` that no EL0 address space the kernel can name reads the page
//! that holds them (VA level; the full PA-alias walk and metal are pre-G46). No SRK = no key: every request is refused
//! (there is no fallback key). The kernel holds NO owner key: pairings are signed by the owner (below).
//!
//! **Scrubbing (what is and is not zeroed).** The kernel-side copies are: `KEYS` (zeroed on re-install), the working
//! copy each operation fills in place (`keys_into`, zeroed on drop), the HKDF PRK and output in `derive_into`, the
//! signer's whole struct after `sign` (volatile), the entropy buffer, and — best effort — 4 KiB of stack below each
//! key-using entry point after it returns (`scrub_stack`: the by-value seed / salt `Signer::new` takes, and the HKDF /
//! SHA-512 / Ed25519 temporaries of `boot_abi::kdf` and `conductor_core::crypto`, which this module does not own).
//! Not covered: temporaries deeper than 4 KiB, and anything spilled to registers only.
//!
//! **Pairings and the owner policy (ADR 0071 D3; ADR 0055 journal).** The owner signs each pairing record with their
//! owner key K_own in the Conductor's own format (`Ed25519(K_own, "hookprobe/conductor/pairing/v1\0" || record)`) and
//! sends it in an HQMGMT1 envelope (`hal::mgmtabi::COND_PAIR`, arg 1, digest = SHA-256(record || record-sig),
//! generation = revision), verified by `mgmtenv::authorise` (owner anchor, this device, this boot, fresh sequence)
//! after the owner token re-authenticates. The record is then checked against the anchor's K_own (the same
//! `pairing::open_record` that `Signer::install_pairing` runs) and journaled (record kind `Conductor`). The owner policy
//! (arg 2) and unpairing (arg 3) use the same envelope with digest = SHA-256 of their body. Every sign re-installs the
//! journaled pairings through `install_pairing` with `owner_pk = anchor::owner()`, so an `ANCHOR_ROTATE` invalidates
//! every existing pairing until the owner re-signs it; such pairings are dropped LOUDLY (`[cond] pairings dropped
//! (anchor changed): N`) at boot (`boot_check`, after the journal replay) and at the next sign / pairing.
//! `valid_until_ms` is boot-relative (`superv::now_ms`): a pairing that lapsed comes back after a reboot until absolute
//! time exists (pre-G46). Revocation (unpair, a narrowing policy, revoke-all) takes effect in RAM first, then bumps
//! the revocation epoch durably, then journals.
//!
//! **The service (KR-3 row 4).** The harness asks with its `Sign` action; the payload is its `SignRequest` in the
//! `conductor_core::abi` encoding (exactly one 333-byte HP-EXEC body, authority fields zero). `conductor_sign` checks
//! the exact length, decodes and re-validates the body, refuses any authority field the harness tried to set, refuses
//! a tier the owner policy does not enable and an empty class mask, and runs `conductor_core::signer::Signer::sign`.
//! The answer is exactly 397 bytes (`Event::Signed`) or a refusal code (`Event::SignRefused`).
//!
//! **The sealed state (KR-3 rows 1-2, H2): durable on the DataVolume.** `CondCtr` (2058+2) and `CondEpoch` (2060+2)
//! hold `g19ctr` records on the DataVolume: the CM5 eMMC (Gate 2 armed over those four sectors only) or, on QEMU, the
//! virtio-blk disk whose MBR carries the 0xDA partition (`[P-cond-durable]` proves both records survive a reboot).
//! There is no RAM fallback: no DataVolume (or a build without the store write path, `p15-write`) = every request is
//! refused (`REF_NO_STORE`); only `[P-cond-sign]` installs a RAM device of its own, on a boot with no data disk, after
//! proving that refusal. RPMB (rollback of the whole eMMC) is pre-G46. Every access is a short IRQ-masked claim, then
//! the I/O with IRQs ON (only the claim holder touches the device), then a short masked release. A second request
//! while the claim is held (a preempted signer) gets nothing. The counter is written AND read back before the signature is computed (`g19ctr::advance`),
//! both sectors must read for a load (a read error refuses; only a decode failure falls back), so a crash, a torn
//! write or a refused write never hands out a counter twice and never hands out a signature without a durable counter.
//! After signing, a short masked check that the journal state the signature was made under is still current closes
//! the check-then-use gap with a concurrent revocation.
//!
//! Concurrency: core 0's kernel threads are preempted by the timer, so the key cell and the journal table are only
//! touched inside short IRQ-masked sections (DAIF saved / restored), and every one fails closed off core 0.

// The owner admission API (`pair` / `unpair` / `set_policy`) has its caller only in the smpboot gate today.
#![cfg_attr(not(feature = "smpboot"), allow(dead_code))]

use crate::ownerjournal::{self as oj, Kind, OP_CLEAR, OP_REMOVE, OP_SET};
use conductor_core::cap::{HpExec, BODY_LEN, SIGNED_LEN, VERSION};
use conductor_core::class::{OwnerPolicy, Tier};
use conductor_core::pairing::{open_record, PairingRecord, RECORD_LEN as PAIR_LEN};
use conductor_core::signer::{CounterStore, SignRefusal, Signer, MAX_PAIRINGS};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use hal::BlockDev;

// The harness ABI: exactly one HP-EXEC body in, exactly one signed capability out.
const _: () = assert!(BODY_LEN == 333 && SIGNED_LEN == 397);

/// HKDF labels (extract salt, expand info), the owner journal's pattern.
const DELEGATION: (&[u8], &[u8]) = (b"HQ-conductor-delegation", b"HQ-conductor-delegation-v1");
const SALT: (&[u8], &[u8]) = (b"HQ-conductor-salt", b"HQ-conductor-salt-v1");

/// `Kind::Conductor` record values: an owner-signed pairing (target = the 61-byte `PairingRecord`, reason = the
/// owner's 64-byte record signature; remove: target = tier ‖ worker_pk) and the owner policy (target = remote ‖ tiers ‖
/// fingerprints_p1 ‖ addresses_p1, the `abi` env order).
pub const V_PAIRING: u8 = 1;
pub const V_POLICY: u8 = 2;

/// Refusal codes of `Event::SignRefused` (the harness aborts the job on any of them).
pub const REF_INVALID: u16 = 1;
pub const REF_NOT_PAIRED: u16 = 2;
pub const REF_EGRESS: u16 = 3;
pub const REF_CLASSES: u16 = 4;
pub const REF_COUNTER: u16 = 5;
pub const REF_EPOCH: u16 = 6;
pub const REF_CLOCK: u16 = 7;
pub const REF_ENCODE: u16 = 8;
pub const REF_PAIRING_EXPIRED: u16 = 9;
/// No device key (no SRK): nothing is ever signed.
pub const REF_NO_KEY: u16 = 0x10;
/// The request is not exactly one HP-EXEC body.
pub const REF_LENGTH: u16 = 0x11;
/// The harness set an authority field (identity, counter, time window, epoch, ids, nonce, cache salt).
pub const REF_AUTHORITY: u16 = 0x12;
/// No entropy, or not enough of it, for the capability id and nonce (fail closed).
pub const REF_ENTROPY: u16 = 0x13;
/// The owner policy does not enable the request's tier (or remote execution is off), or the class mask is empty.
pub const REF_POLICY: u16 = 0x14;
/// The pairings / owner policy changed (a revocation) while the capability was being signed: it is withheld.
pub const REF_REVOKED: u16 = 0x15;
/// No owner anchor enrolled: no pairing can verify.
pub const REF_NO_OWNER: u16 = 0x16;
/// Kernel state reached off core 0 (fail closed).
pub const REF_CORE: u16 = 0x17;
/// No DataVolume for the sealed counter / epoch (or no store write path in this build): nothing is ever signed.
pub const REF_NO_STORE: u16 = 0x18;

fn code(r: SignRefusal) -> u16 {
    match r {
        SignRefusal::Invalid(_) => REF_INVALID,
        SignRefusal::NotPaired => REF_NOT_PAIRED,
        SignRefusal::EgressMismatch => REF_EGRESS,
        SignRefusal::ClassesNotAllowed => REF_CLASSES,
        SignRefusal::Counter => REF_COUNTER,
        SignRefusal::Epoch => REF_EPOCH,
        SignRefusal::Clock => REF_CLOCK,
        SignRefusal::Encode => REF_ENCODE,
        SignRefusal::PairingExpired => REF_PAIRING_EXPIRED,
    }
}

/// Core 0 (affinity 0.0.0.0): the only core that runs kernel code (ADR 0060 S0a).
fn core0() -> bool {
    let m: u64;
    unsafe { core::arch::asm!("mrs {}, mpidr_el1", out(reg) m, options(nomem, nostack)) };
    m & 0xff_00ff_ffff == 0
}

/// Run `f` with IRQs masked on this core. DAIF is saved and restored (so it nests); the mask has no `nomem`, so it
/// is also a compiler barrier.
fn masked<R>(f: impl FnOnce() -> R) -> R {
    let daif: u64;
    unsafe {
        core::arch::asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack));
        core::arch::asm!("msr daifset, #2", options(nostack));
    }
    let r = f();
    unsafe { core::arch::asm!("msr daif, {}", in(reg) daif, options(nostack)) };
    r
}

/// A shared cell reached only inside `masked` on core 0; None (fail closed) on any other core.
struct Cell<T>(UnsafeCell<T>);
// SAFETY: every access goes through `with`, which refuses off core 0 and masks IRQs for the whole closure on core 0
// (the one core that runs kernel code), and no closure re-enters `with` for the same cell.
unsafe impl<T> Sync for Cell<T> {}
impl<T> Cell<T> {
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        if !core0() {
            return None;
        }
        Some(masked(|| f(unsafe { &mut *self.0.get() })))
    }
}

fn zero(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Best effort: zero the 4 KiB of stack below the caller's frame, where the key-using callee just ran (the by-value
/// key copies, the HKDF / SHA-512 / Ed25519 temporaries of code this module does not own).
#[inline(never)]
fn scrub_stack() {
    let mut s = [0u8; 4096];
    zero(&mut s);
    core::hint::black_box(&s);
}

// ------------------------------------------------------------------ keys (KR-3 row 3)

/// A working copy of the keys, filled in place (`keys_into`); zeroed when dropped.
struct Keys {
    delegation: [u8; 32],
    salt: [u8; 32],
}
impl Keys {
    const fn zeroed() -> Self {
        Keys { delegation: [0; 32], salt: [0; 32] }
    }
}
impl Drop for Keys {
    fn drop(&mut self) {
        zero(&mut self.delegation);
        zero(&mut self.salt);
    }
}

struct KeyState {
    present: bool,
    delegation: [u8; 32],
    salt: [u8; 32],
}
static KEYS: Cell<KeyState> = Cell(UnsafeCell::new(KeyState { present: false, delegation: [0; 32], salt: [0; 32] }));

/// `HKDF(SRK, label)` as the owner journal derives its key, written into `out`; the PRK and the output copy zeroed.
fn derive_into(srk: &[u8; 32], label: (&[u8], &[u8]), out: &mut [u8; 32]) {
    let mut prk = boot_abi::kdf::hkdf_extract(label.0, srk);
    let mut k = boot_abi::kdf::hkdf_expand32(&prk, label.1);
    out.copy_from_slice(&k);
    zero(&mut k);
    zero(&mut prk);
}

/// Install the keys from the device SRK, or (`None`: no device key) clear them: then every request is refused.
pub fn install_keys(srk: Option<&[u8; 32]>) -> bool {
    let r = install_keys_in(srk);
    scrub_stack();
    r
}
#[inline(never)]
fn install_keys_in(srk: Option<&[u8; 32]>) -> bool {
    KEYS.with(|k| {
        zero(&mut k.delegation);
        zero(&mut k.salt);
        k.present = false;
        if let Some(srk) = srk {
            derive_into(srk, DELEGATION, &mut k.delegation);
            derive_into(srk, SALT, &mut k.salt);
            k.present = true;
        }
        k.present
    })
    .unwrap_or(false)
}

/// Fill `out` with the keys in place (no by-value return). false = no device key (or off core 0).
fn keys_into(out: &mut Keys) -> bool {
    KEYS.with(|k| {
        if k.present {
            out.delegation.copy_from_slice(&k.delegation);
            out.salt.copy_from_slice(&k.salt);
        }
        k.present
    })
    .unwrap_or(false)
}

/// The delegation public key (what the harness and the workers verify capabilities with).
pub fn delegation_public_key() -> Option<[u8; 32]> {
    let r = dpk_in();
    scrub_stack();
    r
}
#[inline(never)]
fn dpk_in() -> Option<[u8; 32]> {
    let mut k = Keys::zeroed();
    keys_into(&mut k).then(|| conductor_core::crypto::public_key(&k.delegation))
}

/// The kernel VA range of the key cell (for the `AT S1E0R` check).
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn key_range() -> (usize, usize) {
    let lo = KEYS.0.get() as usize;
    (lo, lo + core::mem::size_of::<KeyState>())
}

// ------------------------------------------------------------------ the owner journal's Conductor records

#[derive(Clone, Copy, PartialEq, Eq)]
struct Pair {
    rec: [u8; PAIR_LEN],
    sig: [u8; 64],
}
impl Pair {
    fn same(&self, tier: u8, worker_pk: &[u8]) -> bool {
        self.rec[0] == tier && self.rec[1..33] == *worker_pk
    }
}
/// The live Conductor state; `gen` changes on every mutation (the check-then-use guard of `conductor_sign`).
struct JState {
    pairs: [Option<Pair>; MAX_PAIRINGS],
    policy: Option<[u8; 4]>,
    gen: u64,
}
impl JState {
    fn clear(&mut self) {
        self.pairs = [None; MAX_PAIRINGS];
        self.policy = None;
        self.gen = self.gen.wrapping_add(1);
    }
}
static JS: Cell<JState> = Cell(UnsafeCell::new(JState { pairs: [None; MAX_PAIRINGS], policy: None, gen: 0 }));

fn policy_of(b: [u8; 4]) -> Option<OwnerPolicy> {
    let f = |v: u8| match v {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };
    if b[1] & !Tier::ALL_BITS != 0 {
        return None;
    }
    Some(OwnerPolicy { remote_enabled: f(b[0])?, tiers: b[1], fingerprints_p1: f(b[2])?, addresses_p1: f(b[3])? })
}

/// Does `new` take away anything `old` allowed (remote, a tier, a class)? No policy = everything off.
#[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
fn narrows(old: Option<[u8; 4]>, new: [u8; 4]) -> bool {
    let o = old.unwrap_or([0; 4]);
    (o[0] == 1 && new[0] != 1) || o[1] & !new[1] != 0 || (o[2] == 1 && new[2] != 1) || (o[3] == 1 && new[3] != 1)
}

/// Replay / append of a `Kind::Conductor` record (`ownerjournal::apply`). A malformed record is ignored (it was
/// written by this kernel under the journal MAC, so it can only be a newer format); a ninth pairing is `TooManyRules`.
/// The record signature is NOT checked here: every use re-verifies it under the current owner anchor (`prune`).
pub fn journal_apply(r: &oj::Record) -> Result<(), oj::JErr> {
    let t = r.target();
    JS.with(|s| {
        s.gen = s.gen.wrapping_add(1);
        match (r.value, r.op) {
            (_, OP_CLEAR) => s.clear(),
            (V_PAIRING, OP_SET) => {
                if t.len() != PAIR_LEN || r.rlen as usize != 64 || PairingRecord::decode(t).is_none() {
                    return Ok(());
                }
                let mut p = Pair { rec: [0; PAIR_LEN], sig: [0; 64] };
                p.rec.copy_from_slice(t);
                p.sig.copy_from_slice(&r.reason[..64]);
                if let Some(slot) = s.pairs.iter_mut().flatten().find(|q| q.same(t[0], &t[1..33])) {
                    *slot = p;
                } else if let Some(free) = s.pairs.iter_mut().find(|q| q.is_none()) {
                    *free = Some(p);
                } else {
                    return Err(oj::JErr::TooManyRules);
                }
            }
            (V_PAIRING, OP_REMOVE) if t.len() == 33 => {
                for q in s.pairs.iter_mut() {
                    if q.is_some_and(|p| p.same(t[0], &t[1..33])) {
                        *q = None;
                    }
                }
            }
            (V_POLICY, OP_SET) if t.len() == 4 => s.policy = Some([t[0], t[1], t[2], t[3]]),
            (V_POLICY, OP_REMOVE) => s.policy = None,
            _ => {}
        }
        Ok(())
    })
    .unwrap_or(Err(oj::JErr::Io))
}

/// Forget the Conductor state (journal replay / compaction restart, revoke-all, factory reset, the test hook).
pub fn journal_reset() {
    let _ = JS.with(|s| s.clear());
}

/// Records the live Conductor state needs in a compaction checkpoint (off core 0: "too many", so compaction refuses).
pub fn journal_count() -> usize {
    JS.with(|s| s.pairs.iter().flatten().count() + usize::from(s.policy.is_some())).unwrap_or(usize::MAX / 4)
}

/// The live Conductor state as journal records (for the compaction checkpoint).
pub fn journal_records(f: &mut dyn FnMut(oj::Record)) {
    let Some((pairs, policy)) = JS.with(|s| (s.pairs, s.policy)) else { return };
    for p in pairs.iter().flatten() {
        f(oj::rec(Kind::Conductor, OP_SET, &p.rec, V_PAIRING, &p.sig));
    }
    if let Some(b) = policy {
        f(oj::rec(Kind::Conductor, OP_SET, &b, V_POLICY, b"checkpoint"));
    }
}

/// Drop (from the live state) every pairing whose record signature does not verify under `owner` (None: no anchor
/// enrolled, so none can), and say so. Returns how many were dropped. The journal keeps them until its next compaction.
fn prune(owner: Option<&[u8; 32]>) -> usize {
    let Some(pairs) = JS.with(|s| s.pairs) else { return 0 };
    let mut bad = [None; MAX_PAIRINGS];
    let mut n = 0usize;
    for (b, p) in bad.iter_mut().zip(pairs.iter()) {
        if let Some(p) = p {
            if owner.is_none_or(|o| open_record(&p.rec, &p.sig, o).is_none()) {
                *b = Some(*p);
                n += 1;
            }
        }
    }
    if n > 0 {
        let _ = JS.with(|s| {
            for q in s.pairs.iter_mut() {
                if q.is_some_and(|x| bad.contains(&Some(x))) {
                    *q = None;
                }
            }
            s.gen = s.gen.wrapping_add(1);
        });
        let why = if owner.is_some() { "anchor changed" } else { "no owner anchor" };
        arch_aarch64::_print(format_args!(" [cond] pairings dropped ({}): {}\n", why, n));
    }
    n
}

/// Boot (after the owner journal replay): re-check every journaled pairing against the current owner anchor; any
/// that no longer verifies (an `ANCHOR_ROTATE` since it was signed) is dropped with a boot line, never silently.
pub fn boot_check() -> usize {
    prune(crate::anchor::owner().as_ref())
}

/// The revocation epoch, durably bumped (`Signer` semantics: workers refuse every older capability once announced).
/// With no DataVolume at all nothing was ever signed, so there is nothing to revoke: true (a busy store is NOT that
/// case: it fails the bump, and the caller refuses).
fn bump_epoch_durable() -> bool {
    Store.bump_epoch().is_some() || store_absent()
}

/// Revoke-all / "start over" (`ownerapi`, before its `OP_CLEAR` is journaled): forget every pairing in RAM first, then
/// bump the revocation epoch durably. false = the epoch did not persist: the caller refuses the operation.
pub fn revoke_all() -> bool {
    journal_reset();
    bump_epoch_durable()
}

/// Remove one pairing from the live state (RAM first: a revocation takes effect before it is durable).
#[cfg_attr(not(feature = "netsvc"), allow(dead_code))]
fn revoke_ram(tier: u8, worker_pk: &[u8; 32]) -> bool {
    JS.with(|s| {
        for q in s.pairs.iter_mut() {
            if q.is_some_and(|p| p.same(tier, worker_pk)) {
                *q = None;
            }
        }
        s.gen = s.gen.wrapping_add(1);
    })
    .is_some()
}

/// One owner operation's credentials: the owner token (ADR 0053 re-auth) and the HQMGMT1 envelope (K_own).
#[cfg(feature = "netsvc")]
pub struct OwnerOp<'a> {
    pub auth: &'a mut crate::mcauth::Auth,
    pub token: &'a [u8],
    pub env: &'a [u8],
    pub tag: [u8; 4],
    pub now_ms: u64,
}
#[cfg(feature = "netsvc")]
impl OwnerOp<'_> {
    /// Re-authenticate, then verify the envelope binds exactly (`arg`, `generation`, SHA-256(`body`)).
    fn admit(&mut self, arg: u64, generation: u64, body: &[u8]) -> Result<(), &'static str> {
        if !self.auth.reauth(self.token, self.now_ms) {
            return Err("re-authentication failed");
        }
        let d = boot_abi::sha256::digest(body);
        crate::mgmtenv::authorise(hal::mgmtabi::COND_PAIR, arg, generation, &d, self.env, self.tag, self.now_ms)
    }
    /// Journal the outcome after admission (the envelope verifier journals its own refusals).
    fn outcome(&self, generation: u64, r: Result<u64, &'static str>) -> Result<u64, &'static str> {
        crate::mgmtenv::journal(hal::mgmtabi::COND_PAIR, r.is_ok(), generation, r.err().unwrap_or("ok"), self.tag, self.now_ms);
        r
    }
}

/// The owner's pairing (ADR 0071 D3 P1): after the owner compared the six digits, they sign the record with K_own and
/// send it with the owner token and an envelope (arg 1, generation = revision, digest = SHA-256(record || sig)).
/// Refused unless the owner token re-authenticates, the envelope verifies, the record decodes (P2 is never paired),
/// has not lapsed, verifies under the anchor's K_own, its revision is above the installed one, and there is room.
#[cfg(feature = "netsvc")]
pub fn pair(mut o: OwnerOp, record: &[u8; PAIR_LEN], sig: &[u8; 64], append: &mut dyn FnMut(oj::Record) -> Result<u64, oj::JErr>) -> Result<u64, &'static str> {
    let mut body = [0u8; PAIR_LEN + 64];
    body[..PAIR_LEN].copy_from_slice(record);
    body[PAIR_LEN..].copy_from_slice(sig);
    let generation = u64::from(u32::from_le_bytes([record[57], record[58], record[59], record[60]]));
    o.admit(hal::mgmtabi::COND_ARG_PAIR, generation, &body)?;
    let r = (|| {
        let rec = PairingRecord::decode(record).ok_or("tier: P1 or P3")?;
        if rec.valid_until_ms <= o.now_ms {
            return Err("expired: valid_until is not in the future (boot-relative clock)");
        }
        let owner = crate::anchor::owner().ok_or(crate::mgmtenv::REASONS[1])?;
        open_record(record, sig, &owner).ok_or("record signature is not the owner key's")?;
        prune(Some(&owner));
        let (stale, full) = JS
            .with(|s| {
                let cur = s.pairs.iter().flatten().find(|p| p.same(record[0], &record[1..33])).and_then(|p| PairingRecord::decode(&p.rec));
                (cur.is_some_and(|c| rec.revision <= c.revision), cur.is_none() && s.pairs.iter().all(|p| p.is_some()))
            })
            .ok_or("core")?;
        if stale {
            return Err("stale: the revision must be above the installed record's");
        }
        if full {
            return Err("full: unpair a worker first");
        }
        let mut r = oj::rec(Kind::Conductor, OP_SET, record, V_PAIRING, sig);
        r.ms = o.now_ms;
        append(r).map_err(jerr)
    })();
    o.outcome(generation, r)
}

/// Unpair a worker (arg 3, body = tier || worker_pk): out of RAM at once, the revocation epoch bumped durably, then
/// journaled.
#[cfg(feature = "netsvc")]
pub fn unpair(mut o: OwnerOp, tier: Tier, worker_pk: &[u8; 32], append: &mut dyn FnMut(oj::Record) -> Result<u64, oj::JErr>) -> Result<u64, &'static str> {
    let mut t = [0u8; 33];
    t[0] = tier as u8;
    t[1..].copy_from_slice(worker_pk);
    o.admit(hal::mgmtabi::COND_ARG_UNPAIR, 0, &t)?;
    let r = (|| {
        if !revoke_ram(t[0], worker_pk) {
            return Err("core");
        }
        if !bump_epoch_durable() {
            return Err("revocation epoch not durable");
        }
        let mut r = oj::rec(Kind::Conductor, OP_REMOVE, &t, V_PAIRING, b"unpair");
        r.ms = o.now_ms;
        append(r).map_err(jerr)
    })();
    o.outcome(0, r)
}

/// The owner's Conductor policy (arg 2, body = the 4 policy bytes). With no policy record the design default holds:
/// remote execution off, so every request is refused. A narrowing policy applies in RAM at once and bumps the
/// revocation epoch durably before it is journaled.
#[cfg(feature = "netsvc")]
pub fn set_policy(mut o: OwnerOp, p: &OwnerPolicy, append: &mut dyn FnMut(oj::Record) -> Result<u64, oj::JErr>) -> Result<u64, &'static str> {
    let b = [u8::from(p.remote_enabled), p.tiers, u8::from(p.fingerprints_p1), u8::from(p.addresses_p1)];
    o.admit(hal::mgmtabi::COND_ARG_POLICY, 0, &b)?;
    let r = (|| {
        if policy_of(b).is_none() {
            return Err("tiers");
        }
        let narrowing = JS
            .with(|s| {
                let n = narrows(s.policy, b);
                if n {
                    s.policy = Some(b);
                    s.gen = s.gen.wrapping_add(1);
                }
                n
            })
            .ok_or("core")?;
        if narrowing && !bump_epoch_durable() {
            return Err("revocation epoch not durable");
        }
        let mut r = oj::rec(Kind::Conductor, OP_SET, &b, V_POLICY, b"policy");
        r.ms = o.now_ms;
        append(r).map_err(jerr)
    })();
    o.outcome(0, r)
}

#[cfg(feature = "netsvc")]
fn jerr(e: oj::JErr) -> &'static str {
    match e {
        oj::JErr::Full => "journal full",
        oj::JErr::RolledBack => "rolled back: a factory reset is required before new owner changes",
        _ => "storage error",
    }
}

// ------------------------------------------------------------------ the sealed state (KR-3 rows 1-2, H2)

/// The device the sealed records live on: the DataVolume (eMMC on the CM5, the virtio-blk disk that carries the
/// 0xDA partition on QEMU), opened once with a write window over `CondCtr`..`CondEpoch` only. A build without the
/// store write path (`p15-write`) has none: every request is then refused (there is no RAM fallback).
#[cfg(all(feature = "p15-write", feature = "cm5"))]
type Dev = arch_aarch64::emmc::Emmc;
#[cfg(all(feature = "p15-write", not(feature = "cm5")))]
type Dev = arch_aarch64::virtio_blk::VirtioBlk;
#[cfg(not(feature = "p15-write"))]
type Dev = NoDev;

/// No write path in this build: never constructed.
#[cfg(not(feature = "p15-write"))]
struct NoDev;
#[cfg(not(feature = "p15-write"))]
impl BlockDev for NoDev {
    fn block_count(&self) -> u64 {
        0
    }
    fn read_block(&self, _: u64, _: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
        Err(hal::BlockErr::Io)
    }
}

/// Distance from the `CondCtr` record to the `CondEpoch` record (registry offsets: 2058 and 2060).
const EPOCH_OFF: u64 = crate::datavol::COND_EPOCH.0 - crate::datavol::COND_CTR.0;

/// The absolute `[lo, hi)` of `CondCtr` + `CondEpoch` (contiguous) from the MBR, or None (no DataVolume).
#[cfg(feature = "p15-write")]
fn cond_window(mbr: &[u8; 512]) -> Option<(u64, u64)> {
    let dv = crate::datavol::DataVol::from_mbr(mbr)?;
    let (lo, _) = dv.region(crate::datavol::Region::CondCtr);
    let (elo, hi) = dv.region(crate::datavol::Region::CondEpoch);
    (elo == lo + EPOCH_OFF).then_some((lo, hi))
}

/// CM5: the eMMC with the DataVolume registered and Gate 2 armed over the four Conductor sectors only.
#[cfg(all(feature = "p15-write", feature = "cm5"))]
fn probe() -> Option<Window<Dev>> {
    let mut d = arch_aarch64::emmc::Emmc::probe().ok()?;
    let mut mbr = [0u8; 512];
    d.read_block(0, &mut mbr).ok()?;
    let (lo, hi) = cond_window(&mbr)?;
    let (blo, bhi) = crate::datavol::DataVol::from_mbr(&mbr)?.bounds();
    d.set_data_volume(blo, bhi);
    if d.arm_write_window(lo, hi) != (lo, hi) {
        return None;
    }
    Some(Window { d, lo, hi })
}
/// QEMU: the virtio-blk data disk whose MBR carries a DataVolume (virtio-blk has no Gate 2 of its own: `Window`
/// is it — no read or write outside the four Conductor sectors).
#[cfg(all(feature = "p15-write", not(feature = "cm5")))]
fn probe() -> Option<Window<Dev>> {
    let d = arch_aarch64::virtio_blk::open_data_where(|mbr| cond_window(mbr).is_some())?;
    let mut mbr = [0u8; 512];
    d.read_block(0, &mut mbr).ok()?;
    let (lo, hi) = cond_window(&mbr)?;
    Some(Window { d, lo, hi })
}
#[cfg(not(feature = "p15-write"))]
fn probe() -> Option<Window<Dev>> {
    None
}

/// The gate's RAM device (`[P-cond-sign]`, a boot with no DataVolume disk): only the `CondCtr` and `CondEpoch`
/// sectors exist, at their registry offsets. Installed and removed by the gate itself; production never uses it.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
struct SealRam {
    s: [[u8; 512]; 4],
}
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
impl BlockDev for SealRam {
    fn block_count(&self) -> u64 {
        crate::datavol::COND_EPOCH.0 + crate::datavol::COND_EPOCH.1
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
        let i = lba.checked_sub(crate::datavol::COND_CTR.0).ok_or(hal::BlockErr::OutOfRange)?;
        *buf = *self.s.get(i as usize).ok_or(hal::BlockErr::OutOfRange)?;
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
        let i = lba.checked_sub(crate::datavol::COND_CTR.0).ok_or(hal::BlockErr::OutOfRange)?;
        *self.s.get_mut(i as usize).ok_or(hal::BlockErr::OutOfRange)? = *buf;
        Ok(())
    }
}

/// Gate fault injection (any backing): 0 none, 1 refuse every write, 2 tear the next write (only its first 12 bytes
/// land, the old tail stays), 3 the second `CondCtr` sector does not read.
static FAULT: AtomicU8 = AtomicU8::new(0);
/// Gate: run once inside the next write, with the claim held and IRQs on (a request that preempted the I/O).
static HOOK: Cell<Option<fn()>> = Cell(UnsafeCell::new(None));

/// The Conductor's view of its device: reads and writes inside `[lo, hi)` only (on the CM5 the eMMC's own Gate 2
/// says the same), plus the gate's fault injection.
struct Window<D: BlockDev> {
    d: D,
    lo: u64,
    hi: u64,
}
impl<D: BlockDev> Window<D> {
    fn inside(&self, lba: u64) -> Result<(), hal::BlockErr> {
        if (self.lo..self.hi).contains(&lba) {
            Ok(())
        } else {
            Err(hal::BlockErr::OutOfRange)
        }
    }
}
impl<D: BlockDev> BlockDev for Window<D> {
    fn block_count(&self) -> u64 {
        self.d.block_count()
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
        self.inside(lba)?;
        if FAULT.load(Ordering::Relaxed) == 3 && lba == self.lo + 1 {
            return Err(hal::BlockErr::Io);
        }
        self.d.read_block(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
        self.inside(lba)?;
        if let Some(h) = HOOK.with(|h| h.take()).flatten() {
            h();
        }
        match FAULT.load(Ordering::Relaxed) {
            1 => Err(hal::BlockErr::Io),
            2 => {
                FAULT.store(0, Ordering::Relaxed);
                let mut torn = [0u8; 512];
                self.d.read_block(lba, &mut torn)?;
                torn[..12].copy_from_slice(&buf[..12]);
                self.d.write_block(lba, &torn)
            }
            _ => self.d.write_block(lba, buf),
        }
    }
}

struct SealState {
    probed: bool,
    dev: Option<Window<Dev>>,
    #[cfg(all(feature = "smpboot", feature = "netsvc"))]
    test: Option<Window<SealRam>>,
}
struct Sealed(UnsafeCell<SealState>);
// SAFETY: only reached through `claimed`, whose masked reservation gives one holder at a time on core 0.
unsafe impl Sync for Sealed {}
static SEALED: Sealed = Sealed(UnsafeCell::new(SealState {
    probed: false,
    dev: None,
    #[cfg(all(feature = "smpboot", feature = "netsvc"))]
    test: None,
}));
static CLAIM: AtomicBool = AtomicBool::new(false);

/// Why there is no device to work on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NoStore {
    /// Another request holds the claim (a preempted one), or not core 0.
    Busy,
    /// No DataVolume (or no write path in this build): every request is refused.
    Absent,
}

/// A short masked reservation, then the device (opened once, on first use) and the I/O with IRQs ON — only the
/// holder touches it — then a short masked release. `f` gets the device and the absolute `CondCtr` / `CondEpoch`
/// record LBAs.
fn claimed<R>(f: impl FnOnce(&mut dyn BlockDev, u64, u64) -> Option<R>) -> Result<Option<R>, NoStore> {
    if !core0() || !masked(|| !CLAIM.swap(true, Ordering::Acquire)) {
        return Err(NoStore::Busy);
    }
    let s = unsafe { &mut *SEALED.0.get() };
    let r = (|| {
        #[cfg(all(feature = "smpboot", feature = "netsvc"))]
        if let Some(t) = s.test.as_mut() {
            let lo = t.lo;
            return Ok(f(t, lo, lo + EPOCH_OFF));
        }
        if !s.probed {
            s.probed = true;
            s.dev = probe();
        }
        let w = s.dev.as_mut().ok_or(NoStore::Absent)?;
        let lo = w.lo;
        Ok(f(w, lo, lo + EPOCH_OFF))
    })();
    masked(|| CLAIM.store(false, Ordering::Release));
    r
}
/// `claimed`, flattened: no device, busy, or `f` said no.
fn with_store<R>(f: impl FnOnce(&mut dyn BlockDev, u64, u64) -> Option<R>) -> Option<R> {
    claimed(f).ok().flatten()
}
/// Is there no DataVolume at all (as opposed to busy)?
fn store_absent() -> bool {
    claimed(|_, _, _| Some(())) == Err(NoStore::Absent)
}

/// Both sectors of a Conductor record must read (a read error refuses: an unreadable newer copy must never let the
/// older one be handed out again); only a sector that reads but does not decode falls back to the other.
fn both_read(d: &dyn BlockDev, lo: u64) -> bool {
    let mut b = [0u8; 512];
    d.read_block(lo, &mut b).is_ok() && d.read_block(lo + 1, &mut b).is_ok()
}
fn load(d: &dyn BlockDev, lo: u64, magic: &[u8; 8]) -> Option<u64> {
    if !both_read(d, lo) {
        return None;
    }
    crate::g19ctr::load(d, lo, magic).ok()
}

/// The signer's counter store: `g19ctr`'s record (one mechanism, KR-3 row 2) on the DataVolume regions.
struct Store;
impl CounterStore for Store {
    fn advance(&mut self) -> Option<u64> {
        let m = crate::g19ctr::MAGIC_COND_CTR;
        with_store(|d, c, _| {
            load(d, c, m)?;
            crate::g19ctr::advance(d, c, m)
        })
    }
    fn epoch(&self) -> Option<u32> {
        let v = with_store(|d, _, e| load(d, e, crate::g19ctr::MAGIC_COND_EPOCH))?;
        u32::try_from(v.max(1)).ok()
    }
    fn bump_epoch(&mut self) -> Option<u32> {
        // A fresh store reads 0 and means epoch 1, so the first bump writes 1 and then 2 (`conductor_core::durable`).
        let m = crate::g19ctr::MAGIC_COND_EPOCH;
        with_store(|d, _, e| {
            if load(d, e, m)? == 0 {
                crate::g19ctr::advance(d, e, m)?;
            }
            u32::try_from(crate::g19ctr::advance(d, e, m)?).ok()
        })
    }
}

/// The durable delegation counter (0 = never used).
#[cfg(any(all(feature = "smpboot", feature = "netsvc"), all(feature = "p15-write", not(feature = "cm5"))))]
fn counter_now() -> Option<u64> {
    with_store(|d, c, _| load(d, c, crate::g19ctr::MAGIC_COND_CTR))
}

// ------------------------------------------------------------------ the service (KR-3 row 4)

/// 32 bytes for the capability id and the nonce. CM5: the TRNG, fail closed. QEMU (kr3 is QEMU-only today): a hash of
/// the counter-timer and a sequence number — ids, not secrets; never shipped.
fn entropy32() -> Option<[u8; 32]> {
    #[cfg(feature = "cm5")]
    {
        let mut o = [0u8; 32];
        for c in o.chunks_mut(8) {
            c.copy_from_slice(&arch_aarch64::rng200::next_word_strict()?.to_le_bytes());
        }
        Some(o)
    }
    #[cfg(not(feature = "cm5"))]
    {
        static N: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let mut h = boot_abi::sha256::Hasher::new();
        h.update(&crate::clock::ticks().to_le_bytes());
        h.update(&n.to_le_bytes());
        h.update(b"heqk-qemu-conductor-ids");
        Some(h.finish())
    }
}

/// `conductor_sign`: one HP-EXEC request body from the harness in (exactly 333 bytes), the 397-byte signed capability
/// or a refusal code out. Nothing in `req` is trusted: exact length, the Conductor's own decoder and structural rules,
/// every authority field zero, a tier the owner policy enables and a non-empty class mask, then `Signer::sign`
/// re-checks pairing, egress profile and data classes against the journal's state.
pub fn conductor_sign(req: &[u8], now_ms: u64) -> Result<[u8; SIGNED_LEN], u16> {
    let r = sign_in(req, now_ms);
    scrub_stack();
    r
}

#[inline(never)]
fn sign_in(req: &[u8], now_ms: u64) -> Result<[u8; SIGNED_LEN], u16> {
    if req.len() != BODY_LEN {
        return Err(REF_LENGTH);
    }
    let body: &[u8; BODY_LEN] = req.try_into().map_err(|_| REF_LENGTH)?;
    let cap = HpExec::decode(body).map_err(|_| REF_INVALID)?;
    let authority_zero = cap.version == VERSION
        && cap.capability_id == [0; 16]
        && cap.device_identity == [0; 32]
        && cap.counter == 0
        && cap.not_before_ms == 0
        && cap.revocation_epoch == 0
        && cap.nonce == [0; 16]
        && cap.cache_salt == [0; 32];
    if !authority_zero {
        return Err(REF_AUTHORITY);
    }
    let owner_pk = crate::anchor::owner().ok_or(REF_NO_OWNER)?;
    prune(Some(&owner_pk));
    let (pairs, policy, gen) = JS.with(|s| (s.pairs, s.policy, s.gen)).ok_or(REF_CORE)?;
    let policy = policy.and_then(policy_of).unwrap_or_default();
    // the tier must be one the owner enabled (remote on), and the request must declare its data classes
    if !(Tier::from_u8(cap.req.tier).is_some_and(|t| policy.tier_enabled(t)) && cap.req.data_classes != 0) {
        return Err(REF_POLICY);
    }
    if store_absent() {
        return Err(REF_NO_STORE);
    }
    let mut k = Keys::zeroed();
    if !keys_into(&mut k) {
        return Err(REF_NO_KEY);
    }
    let mut ent = entropy32().ok_or(REF_ENTROPY)?;
    let mut signer = core::mem::ManuallyDrop::new(Signer::new(k.delegation, k.salt, owner_pk, policy, Store));
    drop(k);
    for p in pairs.iter().flatten() {
        // every record was just re-verified under the anchor (`prune`); install_pairing verifies it again
        let _ = signer.install_pairing(&p.rec, &p.sig);
    }
    let mut short = false;
    let r = {
        let mut at = 0usize;
        let mut take = |b: &mut [u8]| match ent.get(at..at + b.len()) {
            Some(src) => {
                b.copy_from_slice(src);
                at += b.len();
            }
            None => {
                b.fill(0);
                short = true;
            }
        };
        signer.sign(&cap.req, now_ms, &mut take)
    };
    // scrub the signer's copy of the keys (it is never used again and never dropped)
    unsafe {
        let p = &mut *signer as *mut Signer<Store> as *mut u8;
        for i in 0..core::mem::size_of::<Signer<Store>>() {
            core::ptr::write_volatile(p.add(i), 0);
        }
    }
    zero(&mut ent);
    let blob = r.map_err(code)?;
    if short {
        return Err(REF_ENTROPY); // more ids than entropy: withheld, never zero-filled
    }
    // publish only if no revocation (unpair, narrowing policy, revoke-all, anchor change) landed while signing
    if JS.with(|s| s.gen) != Some(gen) {
        return Err(REF_REVOKED);
    }
    Ok(blob)
}

/// Serve the harness's `Sign` action: `req` is its payload, already copied out of the IO page by
/// `harness::Server::event` (and out of its output buffer by the caller). Runs `conductor_sign` and delivers the answer
/// to the harness as its next event, written into its IO page. Returns the service's result and the harness's next step.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
pub fn serve(s: &mut crate::harness::Server, now_ms: u64, req: &[u8], out: &mut [u8; conductor_core::abi::OUT_MAX]) -> (Result<[u8; SIGNED_LEN], u16>, Option<crate::harness::Step>) {
    let r = conductor_sign(req, now_ms);
    let ev = match &r {
        Ok(blob) => conductor_core::harness::Event::Signed(blob),
        Err(c) => conductor_core::harness::Event::SignRefused(*c),
    };
    let step = s.event(now_ms, &ev, out).map(|o| crate::harness::absorb(now_ms, &o));
    (r, step)
}

// ------------------------------------------------------------------ [P-cond-sign]

/// Gate: the RAM device for a boot with no DataVolume disk, over the registry's `CondCtr`..`CondEpoch` sectors.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn test_ram() -> Window<SealRam> {
    Window { d: SealRam { s: [[0; 512]; 4] }, lo: crate::datavol::COND_CTR.0, hi: crate::datavol::COND_EPOCH.0 + crate::datavol::COND_EPOCH.1 }
}
/// Gate: install (Some) or remove (None) the gate's RAM device under the claim; returns the previous one.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn swap_test(t: Option<Window<SealRam>>) -> Option<Window<SealRam>> {
    if !core0() || !masked(|| !CLAIM.swap(true, Ordering::Acquire)) {
        return t;
    }
    let prev = core::mem::replace(unsafe { &mut (*SEALED.0.get()).test }, t);
    masked(|| CLAIM.store(false, Ordering::Release));
    prev
}

/// Gate: the request a preempting signer sends from inside the counter write, and what it got.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
type Nested = ([u8; BODY_LEN], Option<Result<(), u16>>);
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
static NESTED: Cell<Nested> = Cell(UnsafeCell::new(([0; BODY_LEN], None)));
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn nested_sign() {
    let Some(req) = NESTED.with(|n| n.0) else { return };
    let r = conductor_sign(&req, 1).map(|_| ());
    let _ = NESTED.with(|n| n.1 = Some(r));
}
/// Gate: the test worker's unpairing, landing (RAM first, as `unpair` does) while a capability is being signed.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn revoke_test_worker() {
    let _ = revoke_ram(Tier::P1 as u8, &[0x51; 32]);
}

/// `[P-cond-sign]` (QEMU): KR-3 (3)+(4) end to end, with a test SRK and a test owner key.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
pub fn selftest() -> bool {
    use conductor_core::abi::OUT_MAX;
    use conductor_core::cap::{self, SignRequest};
    use conductor_core::class::DataClass;
    use conductor_core::harness::Event;
    use conductor_core::pairing::TAG_RECORD;
    use conductor_core::place::{Env, WorkerInfo};
    use hal::mgmtabi as m;
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

    const SRK: [u8; 32] = [0x5c; 32];
    const SRK2: [u8; 32] = [0x5d; 32];
    const WORKER: [u8; 32] = [0x51; 32];
    const EGRESS: [u8; 16] = [0x0e; 16];
    const OWN: [u8; 32] = [0x6d; 32]; // test K_own (this gate only; the device never holds the real one)
    const OTHER: [u8; 32] = [0x6e; 32];
    const T0: u64 = 50_000;
    const TAG: [u8; 4] = [0xc0, 0xd5, 0, 3];

    // 0. gate-only state: nothing installed on entry (the gate never clobbers a real device key)
    let fresh = KEYS.with(|k| !k.present).unwrap_or(false) && journal_count() == 0;
    if !fresh {
        kprint!(" [P-cond-sign] FAIL — keys or Conductor state already installed on entry (the gate needs a clean slate)\n");
        return false;
    }
    let saved_owner = (crate::anchor::owner(), crate::anchor::owner_gen());
    crate::mgmtenv::test_reset();
    let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(OWN));
    let own_pk = *kp.pk;
    let other_pk = conductor_core::crypto::public_key(&OTHER);
    crate::anchor::install_owner(Some(own_pk), 1);
    let key_match = conductor_core::crypto::public_key(&OWN) == own_pk;

    // 1. derivation: deterministic, one key per label, one per SRK, none equal to the owner journal's key
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let mut c = [0u8; 32];
    let mut d = [0u8; 32];
    let mut j = [0u8; 32];
    derive_into(&SRK, DELEGATION, &mut a);
    derive_into(&SRK, DELEGATION, &mut b);
    derive_into(&SRK, SALT, &mut c);
    derive_into(&SRK2, DELEGATION, &mut d);
    derive_into(&SRK, (b"HQ-owner-journal", b"HQ-owner-journal-v1"), &mut j);
    let derive_ok = a == b && a != c && a != d && a != j && c != j && a != [0; 32];
    for k in [&mut a, &mut b, &mut c, &mut d, &mut j] {
        zero(k);
    }
    scrub_stack();

    // 2. no SRK: nothing is signed, the counter does not move
    FAULT.store(0, Ordering::Relaxed);
    // this boot has no DataVolume disk (and the main build no store write path): the store is ABSENT, never a RAM
    // fallback; the gate installs its own RAM device for the logic rows below
    let no_datavol = store_absent();
    let _ = swap_test(Some(test_ram()));
    let any = [0u8; BODY_LEN];
    let no_key = !install_keys(None) && delegation_public_key().is_none() && counter_now() == Some(0);
    let mut probe = [0u8; BODY_LEN];
    let _ = HpExec { version: VERSION, req: SignRequest { tier: 1, operations: 1, max_input_units: 1, max_output_units: 1, max_compute_ms: 1, max_response_bytes: 1, ttl_ms: 1, data_classes: 1, ..SignRequest::ZERO }, expiry_ms: 1, ..HpExec::ZERO }.encode(&mut probe);
    let no_key = no_key && conductor_sign(&probe, T0).is_err() && conductor_sign(&any, T0).is_err() && counter_now() == Some(0);

    // 3. the test device key
    install_keys(Some(&SRK));
    let Some(dpk) = delegation_public_key() else {
        kprint!(" [P-cond-sign] FAIL — no delegation key after install\n");
        return false;
    };

    // 4. pairing + policy: owner token re-auth + an HQMGMT1 envelope (K_own), record signed by K_own, through the owner
    //    journal (a RAM journal, the ADR 0055 code)
    struct Mem([[u8; 512]; 16]);
    impl BlockDev for Mem {
        fn block_count(&self) -> u64 {
            16
        }
        fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
            *buf = *self.0.get(lba as usize).ok_or(hal::BlockErr::OutOfRange)?;
            Ok(())
        }
        fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
            *self.0.get_mut(lba as usize).ok_or(hal::BlockErr::OutOfRange)? = *buf;
            Ok(())
        }
    }
    static mut DISK: Mem = Mem([[0; 512]; 16]);
    let disk = unsafe { &mut *core::ptr::addr_of_mut!(DISK) };
    disk.0 = [[0; 512]; 16];
    oj::clear();
    journal_reset();
    let mut jr = oj::Journal::new(0, 16, &SRK);
    let _ = jr.replay(&*disk);
    let token: &[u8] = b"conductor-owner-token-for-the-gate";
    let salt = [0x3cu8; 16];
    let mut auth = crate::mcauth::Auth::new(Some(crate::mcauth::Owner { salt, verifier: crate::mcauth::verifier_for(&salt, token) }));
    // an envelope for THIS device and boot at the next sequence, signed by the test K_own
    let env = |arg: u64, generation: u64, body: &[u8]| {
        let mut h = [0u8; 2 * m::ENV_LEN];
        crate::mgmtenv::test_sign_hex(&kp, m::COND_PAIR, arg, generation, boot_abi::sha256::digest(body), &mut h);
        let mut e = [0u8; m::ENV_LEN];
        let _ = crate::mgmtenv::unhex(&h, &mut e);
        e
    };
    let rec_of = |r: &PairingRecord| {
        let mut b = [0u8; PAIR_LEN];
        r.encode(&mut b);
        b
    };
    let rsig = |seed: &[u8; 32], rb: &[u8; PAIR_LEN]| conductor_core::crypto::sign(seed, TAG_RECORD, rb).unwrap_or([0; 64]);
    let pbody = |rb: &[u8; PAIR_LEN], s: &[u8; 64]| {
        let mut b = [0u8; PAIR_LEN + 64];
        b[..PAIR_LEN].copy_from_slice(rb);
        b[PAIR_LEN..].copy_from_slice(s);
        b
    };
    let polb = |p: &OwnerPolicy| [u8::from(p.remote_enabled), p.tiers, u8::from(p.fingerprints_p1), u8::from(p.addresses_p1)];
    let rec = PairingRecord { tier: Tier::P1, worker_pk: WORKER, egress_policy_id: EGRESS, valid_until_ms: u64::MAX / 2, revision: 1 };
    let pol = OwnerPolicy { remote_enabled: true, tiers: Tier::P1.bit(), fingerprints_p1: true, addresses_p1: true };
    let rb = rec_of(&rec);
    let rs = rsig(&OWN, &rb);
    macro_rules! op { ($tok:expr, $env:expr, $now:expr) => { OwnerOp { auth: &mut auth, token: $tok, env: &$env[..], tag: TAG, now_ms: $now } }; }
    let (bad_reauth, wrong_digest, no_owner, bad_rsig, paired, replayed_env, stale, p2, expired) = {
        let mut append = |r: oj::Record| jr.append(&mut *disk, r);
        let e = env(m::COND_ARG_PAIR, 1, &pbody(&rb, &rs));
        let bad = pair(op!(b"not-the-owner-token", e, T0), &rb, &rs, &mut append) == Err("re-authentication failed")
            && set_policy(op!(b"not-the-owner-token", env(m::COND_ARG_POLICY, 0, &polb(&pol)), T0), &pol, &mut append) == Err("re-authentication failed")
            && journal_count() == 0;
        // the envelope binds another body (here: the record with a different signature)
        let wrong = pair(op!(token, env(m::COND_ARG_PAIR, 1, &pbody(&rb, &[0x99; 64])), T0), &rb, &rs, &mut append) == Err(crate::mgmtenv::OTHER_TARGET);
        // no owner anchor enrolled: no envelope can verify
        let e = env(m::COND_ARG_PAIR, 1, &pbody(&rb, &rs));
        crate::anchor::install_owner(None, 0);
        let unenrolled = pair(op!(token, e, T0), &rb, &rs, &mut append) == Err(crate::mgmtenv::REASONS[1]);
        crate::anchor::install_owner(Some(own_pk), 1);
        // a record signature that is not K_own's (the envelope itself is the owner's and binds exactly that body)
        let bad_s = rsig(&OTHER, &rb);
        let not_owner = pair(op!(token, env(m::COND_ARG_PAIR, 1, &pbody(&rb, &bad_s)), T0), &rb, &bad_s, &mut append) == Err("record signature is not the owner key's");
        let nothing = journal_count() == 0;
        let good = env(m::COND_ARG_PAIR, 1, &pbody(&rb, &rs));
        let ok = pair(op!(token, good, T0), &rb, &rs, &mut append).is_ok() && set_policy(op!(token, env(m::COND_ARG_POLICY, 0, &polb(&pol)), T0), &pol, &mut append).is_ok();
        let replay = pair(op!(token, good, T0), &rb, &rs, &mut append) == Err(crate::mgmtenv::REASONS[7]);
        let stale = pair(op!(token, env(m::COND_ARG_PAIR, 1, &pbody(&rb, &rs)), T0), &rb, &rs, &mut append).is_err();
        let rb2 = rec_of(&PairingRecord { tier: Tier::P2, ..rec });
        let rs2 = rsig(&OWN, &rb2);
        let p2 = pair(op!(token, env(m::COND_ARG_PAIR, 1, &pbody(&rb2, &rs2)), T0), &rb2, &rs2, &mut append) == Err("tier: P1 or P3");
        let rb3 = rec_of(&PairingRecord { worker_pk: [0x53; 32], valid_until_ms: T0, ..rec });
        let rs3 = rsig(&OWN, &rb3);
        let lapsed = pair(op!(token, env(m::COND_ARG_PAIR, 1, &pbody(&rb3, &rs3)), T0), &rb3, &rs3, &mut append).is_err_and(|e| e.starts_with("expired"));
        (bad, wrong, unenrolled, not_owner && nothing, ok, replay, stale, p2, lapsed)
    };
    // round trip: forget the RAM state, replay the journal from the disk with the same device key
    journal_reset();
    let mut jr2 = oj::Journal::new(0, 16, &SRK);
    let rp = jr2.replay(&*disk);
    let replayed = JS.with(|s| s.pairs.iter().flatten().count() == 1 && s.pairs.iter().flatten().any(|p| p.rec == rb && p.sig == rs) && s.policy == Some([1, Tier::P1.bit(), 1, 1])).unwrap_or(false);
    let roundtrip = paired && !rp.damaged && rp.records == 2 && replayed;
    // compaction carries the Conductor records: a 4-sector journal (3 records per half) through 6 owner changes
    static mut DISK2: Mem = Mem([[0; 512]; 16]);
    let disk2 = unsafe { &mut *core::ptr::addr_of_mut!(DISK2) };
    disk2.0 = [[0; 512]; 16];
    journal_reset();
    let mut jc = oj::Journal::new(0, 4, &SRK);
    let _ = jc.replay(&*disk2);
    let compacted = {
        let mut append = |r: oj::Record| jc.append(&mut *disk2, r);
        let mut ok = pair(op!(token, env(m::COND_ARG_PAIR, 1, &pbody(&rb, &rs)), T0), &rb, &rs, &mut append).is_ok();
        for i in 0..5u64 {
            let p = OwnerPolicy { fingerprints_p1: i % 2 == 0, ..pol };
            ok &= set_policy(op!(token, env(m::COND_ARG_POLICY, 0, &polb(&p)), T0 + i), &p, &mut append).is_ok();
        }
        ok
    };
    journal_reset();
    let rpc = oj::Journal::new(0, 4, &SRK).replay(&*disk2);
    let compacted = compacted && jc.epoch() > 1 && !rpc.damaged && JS.with(|s| s.pairs.iter().flatten().any(|p| p.rec == rb) && s.policy == Some([1, Tier::P1.bit(), 1, 1])).unwrap_or(false);
    // another device key reads none of it
    journal_reset();
    let _ = oj::Journal::new(0, 16, &SRK2).replay(&*disk);
    let other_key = journal_count() == 0;
    // the owner anchor changed (ANCHOR_ROTATE): the boot re-check drops the pairing, loudly; the old anchor restores it
    journal_reset();
    let _ = jr2.replay(&*disk);
    crate::anchor::install_owner(Some(other_pk), 2);
    let dropped = boot_check();
    let gone = JS.with(|s| s.pairs.iter().flatten().count() == 0).unwrap_or(false);
    crate::anchor::install_owner(Some(own_pk), 1);
    journal_reset();
    let _ = jr2.replay(&*disk);
    let anchor_drop = dropped == 1 && gone && boot_check() == 0 && journal_count() == 2;

    // 5. the real el0-harness gets its signature through conductor_sign: Start -> OpenSession(P1) -> SessionOpened ->
    //    Sign(payload) -> conductor_sign -> Signed -> the harness verifies it with the delegation key and sends
    #[cfg(feature = "kr2")]
    let loaded = crate::harness::load_admitted();
    #[cfg(not(feature = "kr2"))]
    let loaded = crate::harness::load();
    let Ok(mut h) = loaded else {
        kprint!(" [P-cond-sign] FAIL — el0-harness did not load\n");
        return false;
    };
    let Some(job) = crate::jobissue::sample_job() else {
        kprint!(" [P-cond-sign] FAIL — no job\n");
        return false;
    };
    let w = WorkerInfo { present: true, public_key: WORKER, egress_policy_id: EGRESS, available: true, idle: true };
    let none = WorkerInfo { present: false, public_key: [0; 32], egress_policy_id: [0; 16], available: false, idle: false };
    let henv = Env { device_pk: dpk, policy: pol, workers: [none, w, none, none] };
    let mut out = [0u8; OUT_MAX];
    let mut req = [0u8; BODY_LEN];
    let opened = h.load_job(&henv, job) && h.event(T0, &Event::Start, &mut out).is_some_and(|o| crate::harness::absorb(T0, &o).open_session == Some(1));
    let mut why = (0u8, 0u16, 0usize);
    let asked = match h.event(T0 + 10, &Event::SessionOpened { tier: 1, binding: [0x77; 32] }, &mut out) {
        Some(o) => {
            let st = crate::harness::absorb(T0 + 10, &o);
            why = st.finished.map_or((0, 0, o.payload.len()), |(k, c)| (k, c, o.payload.len()));
            if st.sign && o.payload.len() == BODY_LEN {
                req.copy_from_slice(o.payload);
                true
            } else {
                false
            }
        }
        None => false,
    };
    let c0 = counter_now().unwrap_or(u64::MAX);
    let (r, step) = serve(&mut h, T0 + 20, &req, &mut out);
    let blob0 = r.ok();
    let e2e = opened && asked && step.is_some_and(|s| s.send && s.finished.is_none());
    if !e2e {
        kprint!("   [P-cond-sign] harness path: loaded+opened={} sign asked={} (finished kind/code {}/{}, payload {} B) signed={:?} next step={:?}\n", opened, asked, why.0, why.1, why.2, r.err(), step);
    }
    let verifies = blob0.is_some_and(|b| b.len() == 397 && cap::open(&b, &dpk).is_ok_and(|c| c.counter == c0 + 1 && c.req.worker_public_key == WORKER && c.device_identity == dpk))
        && blob0.is_some_and(|b| cap::open(&b, &[0x44; 32]).is_err());

    // 6. the refusals of the KR-3 gate row, each built as the harness builds a request (`abi::encode_output`)
    let base = HpExec::decode(&req).map(|c| c.req).unwrap_or(SignRequest::ZERO);
    let body = |r: SignRequest| {
        let mut b = [0u8; BODY_LEN];
        let _ = HpExec { version: VERSION, req: r, expiry_ms: r.ttl_ms, ..HpExec::ZERO }.encode(&mut b);
        b
    };
    let epoch_now = || Store.epoch().unwrap_or(0);
    let c1 = counter_now();
    let e0 = epoch_now();
    let unpaired = conductor_sign(&body(SignRequest { worker_public_key: [0x52; 32], ..base }), T0 + 30) == Err(REF_NOT_PAIRED);
    // H2: without the DataVolume the same valid request is refused (no RAM fallback)
    let ram = swap_test(None);
    let no_store = no_datavol && store_absent() && conductor_sign(&body(base), T0 + 30) == Err(REF_NO_STORE);
    let _ = swap_test(ram);
    // H1: an empty class mask, a tier the policy does not enable (P3), remote off
    let mask0 = conductor_sign(&body(SignRequest { data_classes: 0, ..base }), T0 + 30) == Err(REF_POLICY);
    let p3 = conductor_sign(&body(SignRequest { tier: Tier::P3 as u8, ..base }), T0 + 30) == Err(REF_POLICY);
    // the owner narrows the policy (envelope, re-authenticated): addresses may no longer go to P1 -> the revocation
    // epoch moves (durably, before the journal); widening it back does not move it
    let narrow = OwnerPolicy { addresses_p1: false, ..pol };
    let narrowed = {
        let mut append = |r: oj::Record| jr2.append(&mut *disk, r);
        set_policy(op!(token, env(m::COND_ARG_POLICY, 0, &polb(&narrow)), T0 + 25), &narrow, &mut append).is_ok()
    };
    let e1 = epoch_now();
    let class = narrowed && conductor_sign(&body(SignRequest { data_classes: base.data_classes | DataClass::Address.bit(), ..base }), T0 + 30) == Err(REF_CLASSES);
    let off = OwnerPolicy { remote_enabled: false, ..pol };
    let remote_off = {
        let mut append = |r: oj::Record| jr2.append(&mut *disk, r);
        set_policy(op!(token, env(m::COND_ARG_POLICY, 0, &polb(&off)), T0 + 26), &off, &mut append).is_ok()
    } && conductor_sign(&body(base), T0 + 30) == Err(REF_POLICY)
        && conductor_sign(&body(SignRequest { data_classes: 0, ..base }), T0 + 30) == Err(REF_POLICY);
    let e2 = epoch_now();
    let restored = {
        let mut append = |r: oj::Record| jr2.append(&mut *disk, r);
        set_policy(op!(token, env(m::COND_ARG_POLICY, 0, &polb(&pol)), T0 + 35), &pol, &mut append).is_ok()
    };
    let epoch_moves = e1 > e0 && e2 > e1 && epoch_now() == e2;
    let egress = conductor_sign(&body(SignRequest { egress_policy_id: [0xee; 16], ..base }), T0 + 30) == Err(REF_EGRESS);
    let authority = {
        let mut b = body(base);
        b[2] = 1; // a byte of capability_id
        conductor_sign(&b, T0 + 30) == Err(REF_AUTHORITY)
    };
    let length = conductor_sign(&body(base)[..BODY_LEN - 1], T0 + 30) == Err(REF_LENGTH) && {
        let mut long = [0u8; BODY_LEN + 1];
        long[..BODY_LEN].copy_from_slice(&body(base));
        conductor_sign(&long, T0 + 30) == Err(REF_LENGTH)
    };
    let refusals_hold_counter = restored && counter_now() == c1;

    // 7. the counter: strictly increasing; a refused, torn or unreadable counter write hands out no signature and
    //    the next one is last durable + 1; a request that preempts the counter I/O gets nothing and shares nothing;
    //    a revocation that lands while signing withholds the capability
    let counter_of = |r: Result<[u8; SIGNED_LEN], u16>| r.ok().and_then(|b| cap::open(&b, &dpk).ok()).map(|c| c.counter);
    let s1 = counter_of(conductor_sign(&body(base), T0 + 40));
    let s2 = counter_of(conductor_sign(&body(base), T0 + 50));
    let increasing = matches!((c1, s1, s2), (Some(x), Some(y), Some(z)) if x < y && y < z) && counter_now() == s2;
    FAULT.store(1, Ordering::Relaxed);
    let refused_write = conductor_sign(&body(base), T0 + 60) == Err(REF_COUNTER);
    FAULT.store(2, Ordering::Relaxed);
    let torn = conductor_sign(&body(base), T0 + 61) == Err(REF_COUNTER) && counter_now() == s2;
    FAULT.store(3, Ordering::Relaxed);
    let unreadable = conductor_sign(&body(base), T0 + 62) == Err(REF_COUNTER);
    FAULT.store(0, Ordering::Relaxed);
    let after = counter_of(conductor_sign(&body(base), T0 + 70));
    let no_reuse = refused_write && torn && unreadable && s2.is_some() && after == s2.map(|x| x + 1);
    let _ = NESTED.with(|n| *n = (body(base), None));
    let _ = HOOK.with(|h| *h = Some(nested_sign as fn()));
    let outer = counter_of(conductor_sign(&body(base), T0 + 71));
    let inner = NESTED.with(|n| n.1).flatten();
    let next = counter_of(conductor_sign(&body(base), T0 + 72));
    let preempted = inner.is_some_and(|r| r.is_err()) && after.is_some() && outer == after.map(|x| x + 1) && next == after.map(|x| x + 2);
    let _ = HOOK.with(|h| *h = Some(revoke_test_worker as fn()));
    let withheld = conductor_sign(&body(base), T0 + 73) == Err(REF_REVOKED);
    let _ = HOOK.with(|h| *h = None);
    journal_reset();
    let _ = jr2.replay(&*disk);
    let check_then_use = withheld && conductor_sign(&body(base), T0 + 74).is_ok();

    // 8. unpairing (owner envelope, re-authenticated) ends it and moves the revocation epoch; revoke-all moves it too
    let e3 = epoch_now();
    let unpaired_now = {
        let mut t = [0u8; 33];
        t[0] = Tier::P1 as u8;
        t[1..].copy_from_slice(&WORKER);
        let mut append = |r: oj::Record| jr2.append(&mut *disk, r);
        unpair(op!(token, env(m::COND_ARG_UNPAIR, 0, &t), T0 + 80), Tier::P1, &WORKER, &mut append).is_ok()
    } && conductor_sign(&body(base), T0 + 90) == Err(REF_NOT_PAIRED);
    let e4 = epoch_now();
    let revoked_all = revoke_all() && epoch_now() > e4 && journal_count() == 0;
    let unpair_epoch = e4 > e3;

    // 9. AT S1E0R: no EL0 address space (the kernel's global table, the harness's, every resident server's) reads a
    //    page of the key cell; AT S1E1R translates every page under each TTBR0 checked; each server's own probe page
    //    translates in its own space (the check is live); the server table never overflowed
    let (lo, hi) = key_range();
    let reach = crate::el0as::el0_reach(lo, hi);
    let el0_blind = reach.spaces >= 2 && reach.el0_readable == 0 && reach.el1_mapped_all && reach.own_probe_live && !reach.overflow;

    install_keys(None);
    journal_reset();
    oj::clear();
    FAULT.store(0, Ordering::Relaxed);
    let _ = swap_test(None);
    crate::mgmtenv::test_reset();
    crate::anchor::install_owner(saved_owner.0, saved_owner.1);

    let pass = fresh && key_match && derive_ok && no_key && bad_reauth && wrong_digest && no_owner && bad_rsig && roundtrip && replayed_env && stale && p2 && expired && other_key && compacted && anchor_drop && e2e && verifies && unpaired && no_store && mask0 && p3 && class && remote_off && epoch_moves && egress && authority && length && refusals_hold_counter && increasing && no_reuse && preempted && check_then_use && unpaired_now && unpair_epoch && revoked_all && el0_blind;
    kprint!(
        " [P-cond-sign] {} — KR-3 (3)+(4), ADR 0071 D2 C1 (sealed counter/epoch on the DataVolume, durability in [P-cond-durable]; this boot has none, so the logic rows run on the gate's own RAM device; RPMB pre-G46): keys HKDF(SRK, HQ-conductor-delegation-v1 / -salt-v1) deterministic, label- and SRK-separated, not the owner journal key={} | no SRK -> every request refused, counter unmoved={} | pairing = K_own-signed record in an HQMGMT1 envelope (msg {}, digest = SHA-256(record||sig)) + owner re-auth: bad re-auth refused={} wrong digest refused={} unenrolled owner refused={} record-sig not K_own's refused, nothing written={} round-trip through journal append + replay={} replayed envelope refused={} stale revision refused={} P2 refused={} lapsed valid_until refused={} compaction carries them={} another device key reads nothing={} anchor changed -> boot drops it loudly (1), old anchor restores (0)={} | the real el0-harness: Start -> OpenSession(P1) -> Sign -> conductor_sign -> Signed (397 B) -> the harness accepted it and Sends={} verifies with the delegation key (counter = sealed + 1), not another={} | refused: unpaired worker={} no DataVolume (store absent, valid request refused, no RAM fallback)={} empty class mask={} tier not enabled (P3)={} disallowed class after the owner narrowed the policy={} remote off (any mask)={} narrowing moves the revocation epoch, widening does not ({} -> {} -> {})={} wrong egress={} harness-set authority field={} length 332 / 334={} none moves the counter={} | counter strictly increasing ({:?} -> {:?} -> {:?})={} refused / torn / unreadable counter write -> no signature, next = last durable + 1={} a request preempting the counter I/O gets nothing, no shared counter={} a revocation landing mid-sign withholds the capability={} | owner unpair -> refused={} and the epoch moves={} revoke-all clears + moves the epoch={} | AT S1E0R: key cell EL0-readable in 0 of {} address spaces (readable pages {}), AT S1E1R maps it in each={} own probe pages translate={} servers registered {} (no overflow)={}\n",
        if pass { "PASS" } else { "FAIL" }, derive_ok && key_match, no_key, m::COND_PAIR, bad_reauth, wrong_digest, no_owner, bad_rsig, roundtrip, replayed_env, stale, p2, expired, compacted, other_key, anchor_drop, e2e, verifies, unpaired, no_store, mask0, p3, class, remote_off, e0, e1, e2, epoch_moves, egress, authority, length, refusals_hold_counter, c1, s1, s2, increasing, no_reuse, preempted, check_then_use, unpaired_now, unpair_epoch, revoked_all, reach.spaces, reach.el0_readable, reach.el1_mapped_all, reach.own_probe_live, reach.registered, !reach.overflow
    );
    pass
}

// ------------------------------------------------------------------ [P-cond-durable] (H2)

/// `[P-cond-durable]` (QEMU two-boot, validate.sh: a p15-write + kr3 build, one file-backed disk whose MBR carries the
/// DataVolume, attached after a scratch disk): `CondCtr` / `CondEpoch` are durable on the DataVolume. Boot 1 (fresh
/// records) hands out counters 1, 2, 3 at the current epoch, bumps the epoch, then a counter write is torn (only its
/// first 12 bytes land): refused, no signature. Boot 2 (same disk) reads counter 3 (the torn record fell back to the
/// other sector) and an epoch no lower than boot 1's last (validate.sh compares the two), and its next capability
/// carries counter 4 at that epoch — above every counter boot 1 handed out.
#[cfg(all(feature = "p15-write", not(feature = "cm5")))]
pub fn durable_selftest() -> bool {
    use conductor_core::cap::{self, SignRequest};
    use conductor_core::class::DataClass;
    use conductor_core::pairing::TAG_RECORD;
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }
    const SRK: [u8; 32] = [0x5c; 32];
    const OWN: [u8; 32] = [0x6d; 32]; // test K_own (this gate only)
    const WORKER: [u8; 32] = [0x51; 32];
    const EGRESS: [u8; 16] = [0x0e; 16];
    const T: u64 = 50_000;

    if !(KEYS.with(|k| !k.present).unwrap_or(false) && journal_count() == 0) {
        kprint!(" [P-cond-durable] FAIL — keys or Conductor state already installed on entry\n");
        return false;
    }
    if store_absent() {
        // not the two-boot disk stage (validate.sh greps the BOOT1 / PASS lines of that stage only)
        kprint!(" [P-cond-durable] SKIP — no DataVolume disk on this boot: every Conductor request is refused\n");
        return false;
    }
    let saved_owner = (crate::anchor::owner(), crate::anchor::owner_gen());
    crate::anchor::install_owner(Some(conductor_core::crypto::public_key(&OWN)), 1);
    install_keys(Some(&SRK));
    let dpk = delegation_public_key();
    let mut rb = [0u8; PAIR_LEN];
    PairingRecord { tier: Tier::P1, worker_pk: WORKER, egress_policy_id: EGRESS, valid_until_ms: u64::MAX / 2, revision: 1 }.encode(&mut rb);
    let rs = conductor_core::crypto::sign(&OWN, TAG_RECORD, &rb).unwrap_or([0; 64]);
    let setup = journal_apply(&oj::rec(Kind::Conductor, OP_SET, &rb, V_PAIRING, &rs)).is_ok()
        && journal_apply(&oj::rec(Kind::Conductor, OP_SET, &[1, Tier::P1.bit(), 0, 0], V_POLICY, b"durable")).is_ok();
    let req = SignRequest {
        tier: Tier::P1 as u8,
        worker_public_key: WORKER,
        operations: 1,
        data_classes: DataClass::Public.bit(),
        egress_policy_id: EGRESS,
        max_input_units: 1,
        max_output_units: 1,
        max_compute_ms: 1,
        max_response_bytes: 1,
        ttl_ms: 1_000,
        ..SignRequest::ZERO
    };
    let mut body = [0u8; BODY_LEN];
    let _ = HpExec { version: VERSION, req, expiry_ms: req.ttl_ms, ..HpExec::ZERO }.encode(&mut body);
    let sign = |t: u64| conductor_sign(&body, t).ok().and_then(|b| dpk.and_then(|k| cap::open(&b, &k).ok())).map(|c| (c.counter, c.revocation_epoch));
    let c0 = counter_now();
    let e0 = Store.epoch();
    // (the epoch may already be above 1: the owner journal self-test's revoke-all bumps it durably every boot, as
    //  it must; so the epoch checks are relative, and validate.sh compares boot 2's epoch with boot 1's last one)
    let pass = if c0 == Some(0) {
        let a = sign(T);
        let b = sign(T + 1);
        let c = sign(T + 2);
        let bumped = Store.bump_epoch();
        FAULT.store(2, Ordering::Relaxed);
        let torn = conductor_sign(&body, T + 3) == Err(REF_COUNTER);
        FAULT.store(0, Ordering::Relaxed);
        let fell_back = counter_now() == Some(3);
        let e1 = e0.unwrap_or(0);
        let ok = setup && e1 >= 1 && a == Some((1, e1)) && b == Some((2, e1)) && c == Some((3, e1)) && bumped == Some(e1 + 1) && Store.epoch() == Some(e1 + 1) && torn && fell_back;
        kprint!(
            " [P-cond-durable] BOOT1 {} — on the DataVolume disk (CondCtr 2058+2 / CondEpoch 2060+2): handed out (counter, epoch) {:?} {:?} {:?}, then the epoch bumped durably to {:?}, a torn counter write (first 12 bytes landed) refused with no signature={} and falls back to the other sector={} — reboot next; epoch_end={}\n",
            if ok { "OK" } else { "FAIL" }, a, b, c, bumped, torn, fell_back, bumped.unwrap_or(0)
        );
        ok
    } else {
        let n = sign(T);
        let ok = setup && c0 == Some(3) && e0.is_some_and(|e| e >= 2) && e0.is_some_and(|e| n == Some((4, e))) && counter_now() == Some(4);
        kprint!(
            " [P-cond-durable] {} — KR-3 H2: CondCtr / CondEpoch survive a reboot on the DataVolume disk: boot 2 reads counter {:?} (boot 1 handed out 1..3, then its torn write of 4 fell back to the other sector) and epoch {:?} (at least boot 1's last epoch: checked by validate.sh); the next capability carries (counter, epoch) {:?}: counter 4, above every counter boot 1 handed out, at the durable epoch; the counter is durable again ({:?}); epoch_read={}\n",
            if ok { "PASS" } else { "FAIL" }, c0, e0, n, counter_now(), e0.unwrap_or(0)
        );
        ok
    };
    install_keys(None);
    journal_reset();
    crate::anchor::install_owner(saved_owner.0, saved_owner.1);
    pass
}
