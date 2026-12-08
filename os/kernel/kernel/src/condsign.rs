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
//! **The ledger (KR-3 row 6).** Every `conductor_sign` call leaves one `conductor_core::ledger::Record` (kind `Signed`
//! or `Refused`) in the sealed evidence log, as fslog record type `RT_COND_LEDGER` through the log's own append path
//! (`LogStore::append_sealed`), chained by `conductor_core::chain` under its own key
//! `HKDF(SRK, "HQ-conductor-ledger-v1")`, sealed under its own key `HKDF(VEK, "HQ-conductor-ledger-seal-v1")`; the
//! chain's anchor and the record budget live in `CondAnchor` (2062+2). A signature is returned only after its record
//! is in the log and the anchor names it, and only if no revocation landed during the ledger I/O. The ledger runs on
//! the QEMU / gate builds only (its own ring); the CM5 path (the evidence log's shared ring) is compiled but NOT
//! exercised and fails closed (every Sign refused, REF_NO_LEDGER) until `evlog::with` has a lock (pre-G46). See the
//! ledger section at the end of this file.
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
const LEDGER: (&[u8], &[u8]) = (b"HQ-conductor-ledger", b"HQ-conductor-ledger-v1");
/// The ledger records' seal key, derived from the evidence volume key (not the SRK): `HKDF(VEK, ...)`.
const LSEAL: (&[u8], &[u8]) = (b"HQ-conductor-ledger-seal", b"HQ-conductor-ledger-seal-v1");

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
/// KR-3 (6): the ledger could not take the record (no evidence ring, a failed append or anchor write, or the ledger is
/// not wired on this target: the CM5 until the evidence log has a lock): no signature.
pub const REF_NO_LEDGER: u16 = 0x19;
/// KR-3 (6): the ledger's record budget is spent (it refills only with accumulated uptime, never at boot).
pub const REF_LEDGER_BUDGET: u16 = 0x1A;
/// KR-3 (6): the ledger failed its boot check (edited, removed, reordered or truncated records): nothing is signed.
pub const REF_LEDGER_BROKEN: u16 = 0x1B;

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
    /// KR-3 (6): the ledger chain key (its own purpose), the ledger records' seal key `HKDF(VEK, LSEAL)` and the
    /// evidence-log volume key `evlog::vek_of(SRK)` (the gate's detection records in the QEMU ring).
    ledger: [u8; 32],
    lseal: [u8; 32],
    vek: [u8; 32],
}
static KEYS: Cell<KeyState> = Cell(UnsafeCell::new(KeyState { present: false, delegation: [0; 32], salt: [0; 32], ledger: [0; 32], lseal: [0; 32], vek: [0; 32] }));

/// Bench `apjoin`: the device node's result key for one bench run, derived from the device key like every other key
/// here (its own label; the label is public, the secret is the SRK).
#[cfg(feature = "apjoin")]
pub fn bench_node_seed(srk: &[u8; 32]) -> [u8; 32] {
    let mut k = [0u8; 32];
    derive_into(srk, (b"HQ-p0-node-bench", b"result-key-v1"), &mut k);
    k
}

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
        zero(&mut k.ledger);
        zero(&mut k.lseal);
        zero(&mut k.vek);
        k.present = false;
        if let Some(srk) = srk {
            derive_into(srk, DELEGATION, &mut k.delegation);
            derive_into(srk, SALT, &mut k.salt);
            derive_into(srk, LEDGER, &mut k.ledger);
            let mut v = crate::evlog::vek_of(srk);
            derive_into(&v, LSEAL, &mut k.lseal);
            k.vek.copy_from_slice(&v);
            zero(&mut v);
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

/// KR-11 step 4: the result key of this device's own worker node (`Tier::P0`), while it can serve. Not journaled and
/// not the owner's to set: the kernel made that key and states it only while a model is loaded and verified. `None`
/// (the boot state) refuses every tier-6 request as `REF_NOT_PAIRED`.
static LOCAL: Cell<Option<[u8; 32]>> = Cell(UnsafeCell::new(None));

/// State (`Some`) or withdraw (`None`) the local worker node's result key. Core 0 only, like every signer entry.
pub fn set_local(worker_pk: Option<[u8; 32]>) {
    LOCAL.with(|l| *l = worker_pk);
}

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
    // KR-3 (6): on the CM5 the ledger is compiled but not wired (the evidence log has no lock yet): say so at boot
    #[cfg(all(feature = "cm5", feature = "appersist"))]
    if !CM5_LEDGER_WIRED {
        ledger_line(&Ledger { broken: Some(Broken::Unwired), ..Ledger::NEW });
    }
    prune(crate::anchor::owner().as_ref())
}

/// The revocation epoch, durably bumped (`Signer` semantics: workers refuse every older capability once announced).
/// With no DataVolume at all nothing was ever signed, so there is nothing to revoke: true (a busy store is NOT that
/// case: it fails the bump, and the caller refuses).
///
/// KR-3 (6) + conductor #1894: every bump leaves a `Revoked` ledger record naming the new epoch (`cause` =
/// `conductor_core::ledger::revoked::*`), so the ledger's freshness check can test CondEpoch strictly. The revocation
/// itself never waits on the ledger: it is in force (RAM, then the durable epoch) before the record is attempted, and a
/// record the ledger cannot take is counted in `UNRECORDED` like a refusal.
fn bump_epoch_durable(cause: u16) -> bool {
    // No delegation keys = no SRK: this device cannot sign, and (the SRK being its hardware root) never signed under a
    // key it does not hold, so no capability exists to revoke (the RAM pairings are cleared by the caller). The epoch
    // is NOT moved: a bump with no ledger to take its Revoked record would leave a zeroed anchor under a moved
    // CondEpoch, which the strict freshness rule (conductor #1894) must read as a removed chain, refusing every
    // later signature (the QEMU gate's owner-journal self-test did exactly that before [P-cond-durable], #1898).
    let Some(k) = lkeys() else { return true };
    // open (boot-check) the ledger BEFORE the epoch moves: a fresh ledger is recognised by CondCtr = CondEpoch = 0, so
    // the first revocation on a fresh device must find it open, or its own Revoked record could never be appended
    let _ = claimed_all(|d, g, led| Some(ledger_check(d, g, led, &k, false)));
    match Store.bump_epoch() {
        Some(e) => {
            if ledger_record(&LRecord::revoked(cause, e)).is_err() {
                UNRECORDED.fetch_add(1, Ordering::Relaxed);
            }
            true
        }
        None => store_absent(),
    }
}

/// Revoke-all / "start over" (`ownerapi`, before its `OP_CLEAR` is journaled): forget every pairing in RAM first, then
/// bump the revocation epoch durably. false = the epoch did not persist: the caller refuses the operation.
pub fn revoke_all() -> bool {
    journal_reset();
    bump_epoch_durable(conductor_core::ledger::revoked::ALL)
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
        if !bump_epoch_durable(conductor_core::ledger::revoked::PAIRING) {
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
        if narrowing && !bump_epoch_durable(conductor_core::ledger::revoked::POLICY) {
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

/// Distance from the `CondCtr` record to the ledger's `CondAnchor` record (registry offsets: 2058 and 2062).
const ANCHOR_OFF: u64 = crate::datavol::COND_ANCHOR.0 - crate::datavol::COND_CTR.0;

/// The absolute `[lo, hi)` of `CondCtr` + `CondEpoch` + `CondAnchor` (contiguous, six sectors) from the MBR, or None
/// (no DataVolume).
fn cond_window(mbr: &[u8; 512]) -> Option<(u64, u64)> {
    let dv = crate::datavol::DataVol::from_mbr(mbr)?;
    let (lo, _) = dv.region(crate::datavol::Region::CondCtr);
    let (elo, _) = dv.region(crate::datavol::Region::CondEpoch);
    let (alo, hi) = dv.region(crate::datavol::Region::CondAnchor);
    (elo == lo + EPOCH_OFF && alo == lo + ANCHOR_OFF).then_some((lo, hi))
}

/// QEMU (no product evidence log there): the ledger's ring, laid out like the evidence log (fslog superblock + slots)
/// at the start of the DataVolume `Evidence` region, `slots` record slots.
#[cfg(not(feature = "cm5"))]
fn own_ring(mbr: &[u8; 512], slots: u64) -> Option<(u64, u64)> {
    let (lo, hi) = crate::datavol::DataVol::from_mbr(mbr)?.region(crate::datavol::Region::Evidence);
    let end = lo.checked_add(1 + slots)?;
    (end <= hi).then_some((lo, end))
}

/// CM5: the eMMC with the DataVolume registered and Gate 2 armed over the six Conductor sectors only (the ledger's
/// ring is the evidence log's own instance, `evlog::with`, on its own handle).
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
    Some(Window { d, lo, hi, ring: (0, 0) })
}
/// QEMU: the virtio-blk data disk whose MBR carries a DataVolume (virtio-blk has no Gate 2 of its own: `Window`
/// is it — no write outside the six Conductor sectors and the ledger's ring, no read elsewhere but the MBR).
#[cfg(all(feature = "p15-write", not(feature = "cm5")))]
fn probe() -> Option<Window<Dev>> {
    let d = arch_aarch64::virtio_blk::open_data_where(|mbr| cond_window(mbr).is_some())?;
    let mut mbr = [0u8; 512];
    d.read_block(0, &mut mbr).ok()?;
    let (lo, hi) = cond_window(&mbr)?;
    // the own ring only on the QEMU gate targets (L5); a cloud build gets none, so the ledger refuses there
    #[cfg(not(feature = "cloud"))]
    let ring = own_ring(&mbr, QEMU_RING_SLOTS)?;
    #[cfg(feature = "cloud")]
    let ring = (0, 0);
    Some(Window { d, lo, hi, ring })
}
#[cfg(not(feature = "p15-write"))]
fn probe() -> Option<Window<Dev>> {
    None
}

/// The gate's RAM device (`[P-cond-sign]` / `[P-cond-ledger]`, a boot with no DataVolume disk): a sparse disk whose
/// MBR carries a DataVolume at `TEST_PART`; only the MBR, the six Conductor sectors and a `TEST_RING_SLOTS` ring at
/// the start of `Evidence` exist (in `RAMDISK`). Installed and removed by the gate itself; production never uses it.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
struct SealRam {
    cond_lo: u64,
    ring_lo: u64,
}
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
const TEST_PART: u64 = 2048;
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
const TEST_RING_SLOTS: u64 = 16;
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
const RAM_SECT: usize = 1 + 6 + 1 + TEST_RING_SLOTS as usize;
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
static mut RAMDISK: [[u8; 512]; RAM_SECT] = [[0; 512]; RAM_SECT];
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
impl SealRam {
    fn index(&self, lba: u64) -> Option<usize> {
        if lba == 0 {
            Some(0)
        } else if (self.cond_lo..self.cond_lo + 6).contains(&lba) {
            Some(1 + (lba - self.cond_lo) as usize)
        } else if (self.ring_lo..self.ring_lo + 1 + TEST_RING_SLOTS).contains(&lba) {
            Some(7 + (lba - self.ring_lo) as usize)
        } else {
            None
        }
    }
}
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
impl BlockDev for SealRam {
    fn block_count(&self) -> u64 {
        TEST_PART + crate::datavol::MIN_SECT
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
        let i = self.index(lba).ok_or(hal::BlockErr::OutOfRange)?;
        // SAFETY: the RAM disk is reached only through the claim holder (one at a time, core 0) and the gate
        *buf = unsafe { (*core::ptr::addr_of!(RAMDISK))[i] };
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
        let i = self.index(lba).ok_or(hal::BlockErr::OutOfRange)?;
        unsafe { (*core::ptr::addr_of_mut!(RAMDISK))[i] = *buf };
        Ok(())
    }
}

/// Gate fault injection (any backing): 0 none, 1 refuse every `CondCtr`/`CondEpoch` write, 2 tear the next one (only
/// its first 12 bytes land, the old tail stays), 3 the second `CondCtr` sector does not read, 4 refuse every
/// `CondAnchor` write (a power cut between the ledger append and its anchor), 5 tear the next ledger-ring write.
static FAULT: AtomicU8 = AtomicU8::new(0);
/// Gate: run once inside the next write, with the claim held and IRQs on (a request that preempted the I/O).
static HOOK: Cell<Option<fn()>> = Cell(UnsafeCell::new(None));
/// Gate: the same, but only inside the next ledger-ring write (a revocation landing during the ledger I/O).
static LHOOK: Cell<Option<fn()>> = Cell(UnsafeCell::new(None));

/// The Conductor's view of its device: reads and writes inside `[lo, hi)` only (on the CM5 the eMMC's own Gate 2
/// says the same), plus the gate's fault injection.
struct Window<D: BlockDev> {
    d: D,
    lo: u64,
    hi: u64,
    /// The ledger's own fslog ring `[lo, hi)` where this module keeps one (QEMU, the gate); `(0, 0)` on the CM5.
    ring: (u64, u64),
}
/// Where the records are on the claimed device (absolute LBAs).
#[derive(Clone, Copy)]
struct Geo {
    ctr: u64,
    epo: u64,
    anc: u64,
    #[cfg_attr(not(all(not(feature = "cm5"), not(feature = "cloud"), any(feature = "smpboot", feature = "p15-write"))), allow(dead_code))]
    ring: (u64, u64),
}
impl<D: BlockDev> Window<D> {
    fn writable(&self, lba: u64) -> bool {
        (self.lo..self.hi).contains(&lba) || (self.ring.0..self.ring.1).contains(&lba)
    }
    fn geo(&self) -> Geo {
        Geo { ctr: self.lo, epo: self.lo + EPOCH_OFF, anc: self.lo + ANCHOR_OFF, ring: self.ring }
    }
    fn torn(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
        FAULT.store(0, Ordering::Relaxed);
        let mut torn = [0u8; 512];
        self.d.read_block(lba, &mut torn)?;
        torn[..12].copy_from_slice(&buf[..12]);
        self.d.write_block(lba, &torn)
    }
}
impl<D: BlockDev> BlockDev for Window<D> {
    fn block_count(&self) -> u64 {
        self.d.block_count()
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
        // the MBR is readable only where this module keeps its own ring (the fslog store opens by it)
        if !(self.writable(lba) || (lba == 0 && self.ring.1 > self.ring.0)) {
            return Err(hal::BlockErr::OutOfRange);
        }
        if FAULT.load(Ordering::Relaxed) == 3 && lba == self.lo + 1 {
            return Err(hal::BlockErr::Io);
        }
        self.d.read_block(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
        if !self.writable(lba) {
            return Err(hal::BlockErr::OutOfRange);
        }
        if let Some(h) = HOOK.with(|h| h.take()).flatten() {
            h();
        }
        let counter = (self.lo..self.lo + ANCHOR_OFF).contains(&lba); // CondCtr / CondEpoch
        let anchor = (self.lo + ANCHOR_OFF..self.hi).contains(&lba);
        if !counter && !anchor {
            if let Some(h) = LHOOK.with(|h| h.take()).flatten() {
                h();
            }
        }
        match FAULT.load(Ordering::Relaxed) {
            1 if counter => Err(hal::BlockErr::Io),
            2 if counter => self.torn(lba, buf),
            4 if anchor => Err(hal::BlockErr::Io),
            5 if !counter && !anchor => self.torn(lba, buf),
            _ => self.d.write_block(lba, buf),
        }
    }
}

struct SealState {
    probed: bool,
    dev: Option<Window<Dev>>,
    #[cfg(all(feature = "smpboot", feature = "netsvc"))]
    test: Option<Window<SealRam>>,
    /// KR-3 (6): the ledger's RAM view (loaded on first use, from the device in use).
    led: Ledger,
}
struct Sealed(UnsafeCell<SealState>);
// SAFETY: only reached through `claimed`, whose masked reservation gives one holder at a time on core 0.
unsafe impl Sync for Sealed {}
static SEALED: Sealed = Sealed(UnsafeCell::new(SealState {
    probed: false,
    dev: None,
    #[cfg(all(feature = "smpboot", feature = "netsvc"))]
    test: None,
    led: Ledger::NEW,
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
    claimed_all(|d, g, _| f(d, g.ctr, g.epo))
}
/// `claimed`, with the whole geometry and the ledger's RAM view.
fn claimed_all<R>(f: impl FnOnce(&mut dyn BlockDev, Geo, &mut Ledger) -> Option<R>) -> Result<Option<R>, NoStore> {
    if !core0() || !masked(|| !CLAIM.swap(true, Ordering::Acquire)) {
        return Err(NoStore::Busy);
    }
    let s = unsafe { &mut *SEALED.0.get() };
    let r = (|| {
        #[cfg(all(feature = "smpboot", feature = "netsvc"))]
        if let Some(t) = s.test.as_mut() {
            let g = t.geo();
            return Ok(f(t, g, &mut s.led));
        }
        if !s.probed {
            s.probed = true;
            s.dev = probe();
        }
        let w = s.dev.as_mut().ok_or(NoStore::Absent)?;
        let g = w.geo();
        Ok(f(w, g, &mut s.led))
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
#[cfg(any(all(feature = "smpboot", feature = "netsvc"), all(feature = "p15-write", not(feature = "cm5")), feature = "condmetal"))]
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
///
/// KR-3 (6): every call leaves a ledger record (`Signed`, or a coalesced `Refused`) when the ledger can take one, and
/// a capability is returned only after its `Signed` record is in the evidence log and the anchor names it
/// (`ledger_note`), and only if the journal state it was signed under is still current after that I/O.
pub fn conductor_sign(req: &[u8], now_ms: u64) -> Result<[u8; SIGNED_LEN], u16> {
    let r = sign_in(req, now_ms);
    let gen = r.as_ref().ok().map(|x| x.1);
    let r = ledger_note(req, r.map(|x| x.0));
    // a revocation that landed during the ledger I/O (IRQs on) withholds the capability; its Signed record stays in
    // the ledger (it was signed), the withholding is a coalesced Refused(REF_REVOKED)
    let r = match (r, gen) {
        (Ok(_), Some(g)) if JS.with(|s| s.gen) != Some(g) => {
            note_refused(req, REF_REVOKED);
            Err(REF_REVOKED)
        }
        (r, _) => r,
    };
    scrub_stack();
    r
}

/// The signed capability and the journal generation it was signed under.
#[inline(never)]
fn sign_in(req: &[u8], now_ms: u64) -> Result<([u8; SIGNED_LEN], u64), u16> {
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
    // KR-3 (6): no counter is spent when the ledger cannot take the record (broken chain, spent budget, no ring)
    ledger_ready()?;
    let mut ent = entropy32().ok_or(REF_ENTROPY)?;
    let mut signer = core::mem::ManuallyDrop::new(Signer::new(k.delegation, k.salt, owner_pk, policy, Store));
    drop(k);
    for p in pairs.iter().flatten() {
        // every record was just re-verified under the anchor (`prune`); install_pairing verifies it again
        let _ = signer.install_pairing(&p.rec, &p.sig);
    }
    // KR-11: the device's own worker node, if the kernel has stated one (no owner record exists for tier 6)
    signer.set_local(LOCAL.with(|l| *l).flatten());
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
    Ok((blob, gen))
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
    let mut mbr = [0u8; 512];
    mbr[450] = 0xDA;
    mbr[454..458].copy_from_slice(&(TEST_PART as u32).to_le_bytes());
    mbr[458..462].copy_from_slice(&(crate::datavol::MIN_SECT as u32).to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    let (lo, hi) = cond_window(&mbr).unwrap_or((0, 0));
    let ring = own_ring(&mbr, TEST_RING_SLOTS).unwrap_or((0, 0));
    unsafe {
        let d = &mut *core::ptr::addr_of_mut!(RAMDISK);
        *d = [[0; 512]; RAM_SECT];
        d[0] = mbr;
    }
    Window { d: SealRam { cond_lo: lo, ring_lo: ring.0 }, lo, hi, ring }
}
/// Gate: install (Some) or remove (None) the gate's RAM device under the claim; returns the previous one.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn swap_test(t: Option<Window<SealRam>>) -> Option<Window<SealRam>> {
    if !core0() || !masked(|| !CLAIM.swap(true, Ordering::Acquire)) {
        return t;
    }
    let s = unsafe { &mut *SEALED.0.get() };
    let prev = core::mem::replace(&mut s.test, t);
    s.led = Ledger::NEW; // another device: the ledger is loaded again from it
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
    let refused_logged = ledger_last().is_some_and(|(k, _, c, _)| k == LKind::Refused as u8 && c == REF_NOT_PAIRED);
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
    // 7b. KR-11 step 4: the device's own worker node (tier 6). No owner record and no owner switch: only the key
    //     the kernel states, and no way out of the device (an all-zero egress policy).
    const LOCAL_PK: [u8; 32] = [0x60; 32];
    let p0 = |pk: [u8; 32], egress: [u8; 16]| body(SignRequest { tier: Tier::P0 as u8, worker_public_key: pk, egress_policy_id: egress, ..base });
    let p0_unstated = conductor_sign(&p0(LOCAL_PK, [0; 16]), T0 + 72) == Err(REF_NOT_PAIRED);
    set_local(Some(LOCAL_PK));
    let p0_signed = conductor_sign(&p0(LOCAL_PK, [0; 16]), T0 + 72).ok().and_then(|b| cap::open(&b, &dpk).ok()).is_some_and(|c| c.req.tier == Tier::P0 as u8 && c.req.worker_public_key == LOCAL_PK && Some(c.counter) == next.map(|x| x + 1));
    let p0_other_key = conductor_sign(&p0([0x61; 32], [0; 16]), T0 + 72) == Err(REF_NOT_PAIRED);
    let p0_egress = conductor_sign(&p0(LOCAL_PK, [0xee; 16]), T0 + 72) == Err(REF_EGRESS);
    let p0_paired_key_as_local = conductor_sign(&p0(base.worker_public_key, [0; 16]), T0 + 72) == Err(REF_NOT_PAIRED);
    set_local(None);
    let p0_withdrawn = conductor_sign(&p0(LOCAL_PK, [0; 16]), T0 + 72) == Err(REF_NOT_PAIRED);
    let p0_ok = p0_unstated && p0_signed && p0_other_key && p0_egress && p0_paired_key_as_local && p0_withdrawn;
    let _ = HOOK.with(|h| *h = Some(revoke_test_worker as fn()));
    let withheld = conductor_sign(&body(base), T0 + 73) == Err(REF_REVOKED);
    let _ = HOOK.with(|h| *h = None);
    journal_reset();
    let _ = jr2.replay(&*disk);
    let ctu = conductor_sign(&body(base), T0 + 74);
    let check_then_use = withheld && ctu.is_ok();
    let signed_logged = ctu.is_ok_and(|b| {
        ledger_last().is_some_and(|(k, cid, _, dg)| k == LKind::Signed as u8 && dg == boot_abi::sha256::digest(&b) && cap::open(&b, &dpk).is_ok_and(|c| c.capability_id == cid))
    });
    // KR-3 (6) M1: a revocation landing during the LEDGER write (after the signature and sign_in's own check, IRQs on)
    // withholds the capability; its Signed record stays in the ledger (then at most a coalesced Refused)
    let h0 = ledger_stat().map(|s| s.head);
    let _ = LHOOK.with(|h| *h = Some(revoke_test_worker as fn()));
    let lw = conductor_sign(&body(base), T0 + 75) == Err(REF_REVOKED);
    let fired = LHOOK.with(|h| h.is_none()).unwrap_or(false);
    let _ = LHOOK.with(|h| *h = None);
    let mut last2 = [0u8; 2];
    let _ = ledger_records(&mut |_, k, _, _, _| last2 = [last2[1], k]);
    let (ks, kr) = (LKind::Signed as u8, LKind::Refused as u8);
    let kept = match ledger_stat().zip(h0).map(|(s, h)| s.head.wrapping_sub(h)) {
        Some(1) => last2[1] == ks,
        Some(2) => last2 == [ks, kr],
        _ => false,
    };
    let ledger_revoked = lw && fired && kept;
    journal_reset();
    let _ = jr2.replay(&*disk);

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

    // KR-3 row 6, on a fresh RAM device (its own row)
    let _ = ledger_selftest(&SRK, signed_logged, refused_logged);

    install_keys(None);
    journal_reset();
    oj::clear();
    FAULT.store(0, Ordering::Relaxed);
    let _ = swap_test(None);
    crate::mgmtenv::test_reset();
    crate::anchor::install_owner(saved_owner.0, saved_owner.1);

    let pass = p0_ok && fresh && key_match && derive_ok && no_key && bad_reauth && wrong_digest && no_owner && bad_rsig && roundtrip && replayed_env && stale && p2 && expired && other_key && compacted && anchor_drop && e2e && verifies && unpaired && no_store && mask0 && p3 && class && remote_off && epoch_moves && egress && authority && length && refusals_hold_counter && increasing && no_reuse && preempted && check_then_use && ledger_revoked && unpaired_now && unpair_epoch && revoked_all && el0_blind;
    kprint!(
        " [P-cond-sign] {} — KR-3 (3)+(4), ADR 0071 D2 C1 (sealed counter/epoch on the DataVolume, durability in [P-cond-durable]; this boot has none, so the logic rows run on the gate's own RAM device; RPMB pre-G46): keys HKDF(SRK, HQ-conductor-delegation-v1 / -salt-v1) deterministic, label- and SRK-separated, not the owner journal key={} | no SRK -> every request refused, counter unmoved={} | pairing = K_own-signed record in an HQMGMT1 envelope (msg {}, digest = SHA-256(record||sig)) + owner re-auth: bad re-auth refused={} wrong digest refused={} unenrolled owner refused={} record-sig not K_own's refused, nothing written={} round-trip through journal append + replay={} replayed envelope refused={} stale revision refused={} P2 refused={} lapsed valid_until refused={} compaction carries them={} another device key reads nothing={} anchor changed -> boot drops it loudly (1), old anchor restores (0)={} | the real el0-harness: Start -> OpenSession(P1) -> Sign -> conductor_sign -> Signed (397 B) -> the harness accepted it and Sends={} verifies with the delegation key (counter = sealed + 1), not another={} | refused: unpaired worker={} no DataVolume (store absent, valid request refused, no RAM fallback)={} empty class mask={} tier not enabled (P3)={} disallowed class after the owner narrowed the policy={} remote off (any mask)={} narrowing moves the revocation epoch, widening does not ({} -> {} -> {})={} wrong egress={} harness-set authority field={} length 332 / 334={} none moves the counter={} | counter strictly increasing ({:?} -> {:?} -> {:?})={} refused / torn / unreadable counter write -> no signature, next = last durable + 1={} a request preempting the counter I/O gets nothing, no shared counter={} a revocation landing mid-sign withholds the capability={} a revocation landing during the ledger write (after the signature) withholds it too, its Signed record kept (KR-3 (6))={} | owner unpair -> refused={} and the epoch moves={} revoke-all clears + moves the epoch={} | AT S1E0R: key cell EL0-readable in 0 of {} address spaces (readable pages {}), AT S1E1R maps it in each={} own probe pages translate={} servers registered {} (no overflow)={} | KR-11 step 4, the device's own worker node (tier 6): refused until the kernel states its key, signed for that key with an all-zero egress (counter + 1), refused for another key / a non-zero egress / the paired P1 key / after the key is withdrawn={}\n",
        if pass { "PASS" } else { "FAIL" }, derive_ok && key_match, no_key, m::COND_PAIR, bad_reauth, wrong_digest, no_owner, bad_rsig, roundtrip, replayed_env, stale, p2, expired, compacted, other_key, anchor_drop, e2e, verifies, unpaired, no_store, mask0, p3, class, remote_off, e0, e1, e2, epoch_moves, egress, authority, length, refusals_hold_counter, c1, s1, s2, increasing, no_reuse, preempted, check_then_use, ledger_revoked, unpaired_now, unpair_epoch, revoked_all, reach.spaces, reach.el0_readable, reach.el1_mapped_all, reach.own_probe_live, reach.registered, !reach.overflow, p0_ok
    );
    pass
}

/// Gate only (`[P-join]`): the signer as `[P-cond-sign]` sets it up (the gate's RAM device, a test device key, a
/// test owner anchor, no pairing and the default owner policy: remote execution off) for the time of `f`, which gets
/// the delegation public key. Everything is put back. `None` when a key or Conductor state is installed (never
/// clobbers a real device key).
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
pub fn with_gate_signer<R>(f: impl FnOnce([u8; 32]) -> R) -> Option<R> {
    if !(KEYS.with(|k| !k.present).unwrap_or(false) && journal_count() == 0) {
        return None;
    }
    let saved_owner = (crate::anchor::owner(), crate::anchor::owner_gen());
    crate::anchor::install_owner(Some(conductor_core::crypto::public_key(&[0x6d; 32])), 1);
    FAULT.store(0, Ordering::Relaxed);
    let _ = swap_test(Some(test_ram()));
    install_keys(Some(&[0x5c; 32]));
    let r = delegation_public_key().map(f);
    set_local(None);
    install_keys(None);
    journal_reset();
    let _ = swap_test(None);
    crate::anchor::install_owner(saved_owner.0, saved_owner.1);
    r
}

/// Bench `condmetal` (CM5): the signer on the device, once at boot after the evidence log is open. The delegation
/// keys are derived from the device key and stay installed. Then one check: a tier-6 request is refused with no local
/// key stated, signed with one (the capability verifies under the delegation key and carries the next counter), and
/// refused again after the key is withdrawn. The signature and both refusals leave ledger records in the evidence ring.
#[cfg(feature = "condmetal")]
pub fn metal_check(srk: &[u8; 32]) {
    use conductor_core::cap::{self, SignRequest};
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }
    let t0 = crate::clock::ticks();
    if !install_keys(Some(srk)) {
        kprint!(" [COND-METAL] FAIL the delegation keys could not be installed\n");
        return;
    }
    let Some(dpk) = delegation_public_key() else {
        kprint!(" [COND-METAL] FAIL no delegation key after install\n");
        return;
    };
    #[cfg(feature = "condreset")]
    metal_reset();
    const LOCAL: [u8; 32] = [0x60; 32];
    let mut body = [0u8; BODY_LEN];
    let enc = HpExec { version: VERSION, req: SignRequest { tier: Tier::P0 as u8, operations: 1, max_input_units: 1, max_output_units: 1, max_compute_ms: 1, max_response_bytes: 1, ttl_ms: 1000, data_classes: 1, worker_public_key: LOCAL, ..SignRequest::ZERO }, expiry_ms: 1, ..HpExec::ZERO }.encode(&mut body).is_some();
    let now = uptime_ms();
    let c0 = counter_now();
    let unstated = conductor_sign(&body, now);
    set_local(Some(LOCAL));
    let signed = conductor_sign(&body, now);
    set_local(None);
    let withdrawn = conductor_sign(&body, now);
    let c1 = counter_now();
    let opened = signed.as_ref().ok().and_then(|b| cap::open(b, &dpk).ok());
    let ok = enc && unstated == Err(REF_NOT_PAIRED) && withdrawn == Err(REF_NOT_PAIRED) && opened.is_some_and(|c| c.req.tier == Tier::P0 as u8 && c.req.worker_public_key == LOCAL && Some(c.counter) == c0.map(|x| x + 1)) && c1 == c0.map(|x| x + 1);
    let ms = u128::from(crate::clock::ticks().wrapping_sub(t0)) * 1000 / u128::from(crate::clock::freq().max(1));
    kprint!(
        " [COND-METAL] {} the Conductor signer on this device: keys from the device key; tier 6 with no local key -> {:?}; with the key stated -> {} (capability verifies under the delegation key, counter {:?} -> {:?}, epoch {:?}); after the key is withdrawn -> {:?}; evidence log entries refused while in use {}; {} ms\n",
        if ok { "PASS" } else { "FAIL" }, unstated.err(), match &signed { Ok(_) => "signed", Err(_) => "REFUSED" }, c0, c1, opened.map(|c| c.revocation_epoch), withdrawn.err(), crate::evlog::refused(), ms
    );
    if let Err(c) = signed {
        kprint!("   [COND-METAL] sign refused with code {:#x}\n", c);
    }
    // What the next boot will find: the ring mounted again from the disk, then the ledger's boot check again.
    let mut scan = None;
    crate::evlog::with(&mut |l, s| scan = l.rescan(s));
    let again = claimed_all(|d, g, led| {
        let k = lkeys()?;
        ledger_load(d, g, led, &k);
        Some((led.loaded, led.broken.is_none(), led.entries, led.head.seq))
    });
    // the head must agree; the record count may differ after `condreset` erased a slot in this boot
    let kept = matches!(scan, Some((a, b)) if a.0 == b.0 && a.1 <= b.1) && matches!(again, Ok(Some((true, true, n, _))) if n >= 1);
    kprint!(
        " [COND-METAL] reboot view {} a fresh mount of the evidence ring finds (next_seq, records) {:?}, mounted {:?}; the ledger's boot check again: (loaded, chain ok, entries, head) {:?}\n",
        if kept { "PASS" } else { "FAIL" }, scan.map(|s| s.0), scan.map(|s| s.1), again.ok().flatten()
    );
}

/// Bench only, operator-approved (2026-12-07): this device's Conductor state back to "never signed". The ledger's
/// records leave the evidence ring (their slots are zeroed; detection records are not touched), then the six
/// sectors of CondCtr / CondEpoch / CondAnchor are zeroed. Runs before the ledger is first used in this boot.
#[cfg(feature = "condreset")]
fn metal_reset() {
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }
    let Some(k) = lkeys() else {
        kprint!(" [COND-RESET] FAIL no ledger keys\n");
        return;
    };
    let (mut seqs, mut n) = ([0u64; 16], 0usize);
    let (mut before, mut erased, mut after) = (None, 0usize, None);
    crate::evlog::with(&mut |l, s| {
        before = l.rescan(s).map(|r| r.0);
        l.for_each_rt(s, &k.lseal, RT_COND_LEDGER, &mut |f, _| {
            if n < seqs.len() {
                seqs[n] = f;
            }
            n += 1;
        });
        for f in &seqs[..n.min(seqs.len())] {
            erased += usize::from(l.erase(s, *f));
        }
        after = l.rescan(s).map(|r| r.0);
    });
    let zeroed = claimed_all(|d, g, led| {
        led.loaded = false; // the boot check runs again, on the zeroed state
        let mut ok = true;
        for lba in [g.ctr, g.ctr + 1, g.epo, g.epo + 1, g.anc, g.anc + 1] {
            let mut back = [0xffu8; 512];
            ok &= d.write_block(lba, &[0u8; 512]).is_ok() && d.read_block(lba, &mut back).is_ok() && back == [0u8; 512];
        }
        Some(ok)
    });
    let ok = n <= seqs.len() && erased == n && zeroed == Ok(Some(true));
    kprint!(
        " [COND-RESET] {} bench reset of the Conductor state: ledger records in the evidence ring {} at {:?}, erased {}; ring (next_seq, records) {:?} -> {:?}; six sectors zeroed and read back: {:?}\n",
        if ok { "PASS" } else { "FAIL" }, n, &seqs[..n.min(seqs.len())], erased, before, after, zeroed
    );
}

// ------------------------------------------------------------------ [P-cond-durable] (H2)

/// `[P-cond-durable]` (QEMU two-boot, validate.sh: a p15-write + kr3 build, one file-backed disk whose MBR carries the
/// DataVolume, attached after a scratch disk): `CondCtr` / `CondEpoch` are durable on the DataVolume. Boot 1 (fresh
/// records) hands out counters 1, 2, 3 at the current epoch, bumps the epoch, then a counter write is torn (only its
/// first 12 bytes land): refused, no signature, and the counter falls back to 3; then (KR-3 (6)) capabilities 4..64
/// spend the ledger's budget of Signed records. Boot 2 (same disk) reads counter 64 and an epoch no lower than boot 1's
/// last (validate.sh compares the two), and its next capability carries counter 65 at that epoch — above every
/// counter boot 1 handed out.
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
    // (the epoch checks are relative: a keyless revoke-all, the owner journal self-test's, no longer moves it, but any
    //  keyed one does; validate.sh compares boot 2's epoch with boot 1's last one)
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
        let ok = setup && a == Some((1, e1)) && b == Some((2, e1)) && c == Some((3, e1)) && bumped == Some(e1 + 1) && Store.epoch() == Some(e1 + 1) && torn && fell_back;
        kprint!(
            " [P-cond-durable] BOOT1 {} — on the DataVolume disk (CondCtr 2058+2 / CondEpoch 2060+2): handed out (counter, epoch) {:?} {:?} {:?}, then the epoch bumped durably to {:?}, a torn counter write (first 12 bytes landed) refused with no signature={} and falls back to the other sector={} — reboot next; epoch_end={}\n",
            if ok { "OK" } else { "FAIL" }, a, b, c, bumped, torn, fell_back, bumped.unwrap_or(0)
        );
        // KR-3 (6): this boot's ledger (Signed 1..3, then the torn write's Refused), then the budget (Signed records
        // only) is spent with real capabilities: counters 4..64
        let mut kinds = [(0u8, 0u16); 4];
        let mut nk = 0usize;
        let _ = ledger_records(&mut |_, k, _, c, _| {
            if nk < 4 {
                kinds[nk] = (k, c);
            }
            nk += 1;
        });
        let (s_, r_) = (LKind::Signed as u8, LKind::Refused as u8);
        let first4 = nk == 4 && kinds == [(s_, 0), (s_, 0), (s_, 0), (r_, REF_COUNTER)];
        let mut spent = 0u32;
        while spent < LEDGER_BURST + 8 && ledger_stat().is_some_and(|s| s.tokens > 0) {
            if sign(T + 4).is_none() {
                break;
            }
            spent += 1;
        }
        let ls = ledger_stat();
        let (ids, nsig) = signed_ids();
        let ring = claimed_all(|_, g, _| Some(g.ring)).ok().flatten().unwrap_or((0, 0));
        let lok = first4 && spent == LEDGER_BURST - 3 && nsig == LEDGER_BURST && counter_now() == Some(u64::from(LEDGER_BURST))
            && ls.is_some_and(|s| s.broken.is_none() && s.tokens == 0 && s.head == 4 + u64::from(spent) && s.first == 1);
        kprint!(
            " [P-cond-ledger-boot] BOOT1 {} — the ledger on the DataVolume disk's evidence ring (fslog type {}): Signed x3 then the torn write's Refused (REF_COUNTER) in order={}, then {} more capabilities (counters 4..{:?}) spent the budget of Signed records (tokens {:?}) — reboot next; head_end={} sig_ids={:016x} ring_lba={}..{}\n",
            if lok { "OK" } else { "FAIL" }, RT_COND_LEDGER, first4, spent, counter_now(), ls.map(|s| s.tokens), ls.map_or(0, |s| s.head), ids, ring.0, ring.1
        );
        ok && lok
    } else {
        // KR-3 (6): the boot check replays boot 1's chain; the spent budget is still spent (no refill at boot), so the
        // first request is refused before any counter; one refill interval of accumulated uptime later it is signed
        let last1 = u64::from(LEDGER_BURST); // boot 1's last counter: 1..3, the torn 4 fell back, then 4..64 (ledger rows)
        let ls = ledger_stat();
        let (ids, nsig) = signed_ids();
        let starved = conductor_sign(&body, T) == Err(REF_LEDGER_BUDGET) && counter_now() == Some(last1);
        TEST_UP.store(LEDGER_REFILL_MS + 1, Ordering::Relaxed);
        let n = sign(T);
        let ok = setup && c0 == Some(last1) && e0.is_some_and(|e| e >= 1) && e0.is_some_and(|e| n == Some((last1 + 1, e))) && counter_now() == Some(last1 + 1);
        kprint!(
            " [P-cond-durable] {} — KR-3 H2: CondCtr / CondEpoch survive a reboot on the DataVolume disk: boot 2 reads counter {:?} (boot 1 handed out 1..3, its torn write of 4 fell back to the other sector, then the ledger rows handed out 4..{}) and epoch {:?} (at least boot 1's last epoch: checked by validate.sh); the next capability carries (counter, epoch) {:?}: above every counter boot 1 handed out, at the durable epoch; the counter is durable again ({:?}); epoch_read={}\n",
            if ok { "PASS" } else { "FAIL" }, c0, last1, e0, n, counter_now(), e0.unwrap_or(0)
        );
        let ls2 = ledger_stat();
        let chained = ls.zip(ls2).is_some_and(|(a, b)| b.broken.is_none() && b.head == a.head + 1);
        let signed_last = ledger_last().is_some_and(|(k, _, _, _)| k == LKind::Signed as u8);
        let lok = ls.is_some_and(|s| s.broken.is_none() && s.tokens == 0 && s.first == 1) && nsig == LEDGER_BURST && starved && chained && signed_last;
        kprint!(
            " [P-cond-ledger-boot] {} — KR-3 row 6: the Conductor ledger survives a reboot in the evidence ring: boot 2's check replays boot 1's chain (head {:?}, chain ok={}, Signed records {} with the same capability ids as boot 1: checked by validate.sh); boot 1 spent the budget and it is still spent (tokens {:?}: no refill at boot), so the first request is refused before any counter (REF_LEDGER_BUDGET, counter still {})={}; after one refill interval of accumulated uptime the next capability (counter {}) is signed and its Signed record chains onto boot 1's head (the refusal before it was coalesced, no record)={}; head_read={} sig_ids={:016x}\n",
            if lok { "PASS" } else { "FAIL" }, ls.map(|s| s.head), ls.is_some_and(|s| s.broken.is_none()), nsig, ls.map(|s| s.tokens), last1, starved, last1 + 1, chained && signed_last, ls.map_or(0, |s| s.head), ids
        );
        TEST_UP.store(0, Ordering::Relaxed);
        ok && lok
    };
    install_keys(None);
    journal_reset();
    crate::anchor::install_owner(saved_owner.0, saved_owner.1);
    pass
}

// ------------------------------------------------------------------ the ledger (KR-3 row 6)
//
// Every `conductor_sign` call leaves a `conductor_core::ledger::Record` in the sealed evidence log (refusals coalesced,
// below): an fslog record of type `RT_COND_LEDGER` written through the log's own append path
// (`LogStore::append_sealed`, HQKSEAL1), sealed under the ledger's own seal key `HKDF(VEK, "HQ-conductor-ledger-seal-v1")`
// (not the evidence key: a type-7 record relabelled as evidence does not unseal as evidence, and no detection record
// unseals as a ledger entry). The ring is selected per target, explicitly:
//   * QEMU gate builds (smpboot, or p15-write; not cm5, not cloud): this module's own ring, laid out like the evidence
//     log at the start of the DataVolume `Evidence` region (`QEMU_RING_SLOTS` slots), mounted KEY-FREE (it holds
//     records under two seal keys, so its head comes from the framing, not from one key's view). This is the only
//     target the ledger runs on.
//   * CM5 (cm5 + appersist): the evidence log's own instance (`evlog::with`). COMPILED, NOT EXERCISED, FAIL-CLOSED:
//     `evlog::with` has no lock and the AP loop appends through it while a sign runs with IRQs on, so two `&mut EvLog`
//     could write the same slot and drop a released capability's record after the fact. Until that lock exists
//     (pre-G46, a shipping change, not this PR) every Sign is refused with REF_NO_LEDGER, nothing is written to the
//     ring, and the boot line says why. The code is kept so the later wiring is right: mount, the window floor and
//     the scan run inside ONE `evlog::with`. Also needed before it is wired (pre-G46): `EvLog::open` mounts with
//     `mount_sealed` under the evidence key, which would DROP the ledger's records and derive a head below them (the
//     next append would overwrite one): it has to mount key-free first. And the ring I/O would run under this module's
//     CLAIM (the evidence log's own callers do not take it).
//   * any other target: no ring, every Sign refused (REF_NO_LEDGER).
// `datavol::usage` counts the ledger's records as evidence (they are records of the same ring).
//
// The record: `conductor_core::chain`'s entry, used as is (`seq | prev_mac | Record | mac`, mac = HMAC(K_ledger,
// chain::TAG | seq | prev | record), K_ledger = HKDF(SRK, "HQ-conductor-ledger-v1"), its own purpose), then `prev_f`:
// the fslog seq of the previous ledger entry (`NO_F` before the first). Records carry hashes and codes only.
//   Signed:  job_id, capability_id and tier of the capability, digest = SHA-256 of the 397-byte signed capability.
//   Refused: job_id and tier of the request when it decodes, code = the REF_* code, digest = SHA-256 of the request,
//            capability_id[0..8] = LE64 count of the refusals it stands for (itself + those coalesced before it).
//
// The anchor (`CondAnchor`, two alternating sectors, newest valid wins, written and read back, HMAC under K_ledger):
// `HQCLAN1\0 | seq | mac | head_f | tokens | accum_ms | basis_ms | ctr | epoch | ref_ms | tag`. `ctr` / `epoch` are
// the durable CondCtr / CondEpoch values the anchor was written under: an anchor AHEAD of them means those records
// were rolled back (broken). Commit order of a sign: counter (claim, I/O, release) -> signature -> ledger entry
// appended -> anchor advanced -> a masked check that no revocation landed meanwhile -> only then the capability is
// returned. A failed append or anchor write withholds the capability (REF_NO_LEDGER) and stops the ledger for the
// rest of the boot.
//
// The boot check (first use): the durable counter and epoch, the anchor, every surviving entry's MAC, its link to the
// previous one (prev mac, prev_f, seq + 1), then the anchor: up to the anchor everything must verify; one complete
// entry beyond it is rolled forward (a power cut between append and anchor) and the anchor re-committed; more than
// one, a chain short of the anchor, or an entry at the anchor's seq that is not the anchored one = tampering,
// reported and never repaired: nothing is signed (REF_LEDGER_BROKEN) until an owner reset (not in this PR). Old
// entries leave the shared ring as it wraps: a missing prefix 1..k-1 counts as evicted only when entry k's sealed
// prev_f lies below the ring's window floor (next_seq - nslots); otherwise the head was deleted (tampering). A
// zeroed anchor counts as a fresh ledger only while CondCtr is 0 (no capability was ever signed on this device);
// otherwise, and for any anchor that does not decode (even over an empty ring), the ledger is broken
// (AnchorMissing) with an empty bucket: never a silent genesis restart. CondEpoch is part of freshness too: every
// epoch bump (revoke-all, unpair, a narrowing policy) appends a `Revoked` record naming the new epoch (conductor
// #1894), so a zeroed anchor counts as fresh only while CondCtr AND CondEpoch are both 0.
// A ring that is not there at first use (not mounted / not readable) is not sticky: nothing is signed and the check
// runs again at the next use.
//
// The budget: a token bucket in the anchor, `LEDGER_BURST` = 64 Signed records, refilled one per `LEDGER_REFILL_MS`
// of ACCUMULATED DEVICE UPTIME (512 a day = 1/8 of the 4096-slot CM5 ring), `accum_ms` / `basis_ms` persisted at
// every anchor write. Only Signed records spend it. A reboot restores the bucket from the anchor and never refills it
// (uptime after the last anchor write of a boot is not counted: the fail-safe direction). A fresh device starts
// full; a missing, unreadable or undecodable anchor means an EMPTY bucket. Bucket empty: a sign is refused before
// any counter is spent (REF_LEDGER_BUDGET). Refusals are coalesced: at most one Refused record per
// `LEDGER_REFILL_MS` of accumulated uptime (`ref_ms` in the anchor), carrying the count; the refusals in between
// are counted in RAM (`refusals_pending`, in the next Refused record; a reboot loses that count, it was never on
// disk). So the ledger writes at most 512 Signed + 512 Refused records a day. Refusals that cannot be recorded at
// all (no ring, broken chain, busy) are counted in `unrecorded`. The fslog ring is FIFO (an append at seq S
// overwrites only seq S - nslots, the oldest), so a Conductor record never evicts a detection younger than the
// oldest surviving Conductor record (`[P-cond-ledger]` checks it after a wrap).

use conductor_core::chain::{self, Anchor, ENTRY_LEN, GENESIS};
use conductor_core::ledger::{Kind as LKind, Record as LRecord, RECORD_LEN as LREC_LEN};

/// fslog record type of a Conductor ledger entry (the log's other types: 1..6 and 0xFF, `fslog.rs`).
pub const RT_COND_LEDGER: u16 = 7;
/// The ledger entry in the fslog payload: the chain entry, then `prev_f` (LE64).
const LPAYLOAD: usize = ENTRY_LEN + 8;
const _: () = assert!(LPAYLOAD <= crate::fslog::MAX_SEALED_PAYLOAD);
/// `prev_f` / `head_f` of "no entry".
const NO_F: u64 = u64::MAX;
/// `ref_ms` of "no Refused record yet".
const NO_MS: u64 = u64::MAX;
/// The record budget: burst, and one record per this much accumulated uptime (512 per 24 h).
pub const LEDGER_BURST: u32 = 64;
pub const LEDGER_REFILL_MS: u64 = 168_750;
const _: () = assert!(LEDGER_REFILL_MS * 512 == 86_400_000);
/// QEMU: slots of the ledger's own ring (the CM5 would use the evidence log's 4096).
#[cfg(all(feature = "p15-write", not(feature = "cm5"), not(feature = "cloud")))]
const QEMU_RING_SLOTS: u64 = 128;
const ANCHOR_MAGIC: &[u8; 8] = b"HQCLAN1\0";
const ANCHOR_TAG: &[u8] = b"hookprobe/conductor/ledger-anchor/v1\0";
const ANCHOR_BODY: usize = 104;
/// CM5: the shared evidence ring is not wired until `evlog::with` has a lock (pre-G46): every Sign is refused.
#[cfg(all(feature = "cm5", feature = "appersist"))]
const CM5_LEDGER_WIRED: bool = cfg!(feature = "condmetal"); // bench only (operator 2026-12-07): `evlog::with` has its lock

/// Why the ledger stopped (boot check or a failed write this boot).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Broken {
    /// An anchor or counter sector did not read.
    Unreadable,
    /// The ring append failed this boot (the slot may or may not hold the entry: the next boot check decides).
    Ring,
    /// Entry `n` fails its MAC or its link (prev mac / prev_f / position).
    Entry(u64),
    /// Entries out of sequence at `n` (removed, duplicated or reordered).
    Sequence(u64),
    /// Entry `n` is missing although its successor says it is still inside the ring's window (head deleted).
    HeadMissing(u64),
    /// The chain ends at `.0` below the anchor `.1` (committed entries removed).
    Truncated(u64, u64),
    /// The chain does not pass through the anchor, or runs more than one entry past it.
    AnchorMismatch,
    /// The anchor write after an append failed (this boot).
    AnchorWrite,
    /// A zeroed anchor on a device that has signed (CondCtr > 0), or an anchor that does not decode: no genesis restart.
    AnchorMissing,
    /// The anchor names a CondCtr / CondEpoch value above the durable one (those records were rolled back).
    AnchorAhead,
    /// CM5: compiled, not wired (the evidence log has no lock yet, pre-G46).
    #[cfg_attr(not(all(feature = "cm5", feature = "appersist")), allow(dead_code))]
    Unwired,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Bucket {
    tokens: u32,
    accum_ms: u64,
    basis_ms: u64,
}
impl Bucket {
    const EMPTY: Bucket = Bucket { tokens: 0, accum_ms: 0, basis_ms: 0 };
    const FULL: Bucket = Bucket { tokens: LEDGER_BURST, accum_ms: 0, basis_ms: 0 };
    /// Credit the tokens earned by accumulated uptime `now` (never above the burst; a full bucket banks nothing).
    fn refill(&mut self, now: u64) {
        self.accum_ms = self.accum_ms.max(now);
        if self.tokens >= LEDGER_BURST {
            self.tokens = LEDGER_BURST;
            self.basis_ms = self.accum_ms;
            return;
        }
        let n = self.accum_ms.saturating_sub(self.basis_ms) / LEDGER_REFILL_MS;
        if n > 0 {
            self.tokens = (u64::from(self.tokens) + n).min(u64::from(LEDGER_BURST)) as u32;
            self.basis_ms = if self.tokens == LEDGER_BURST { self.accum_ms } else { self.basis_ms + n * LEDGER_REFILL_MS };
        }
    }
}

#[derive(Clone, Copy)]
struct ARec {
    a: Anchor,
    head_f: u64,
    b: Bucket,
    /// The durable CondCtr / CondEpoch values when this anchor was written.
    ctr: u64,
    epo: u64,
    /// Accumulated uptime of the last Refused record (`NO_MS`: none yet).
    ref_ms: u64,
}

fn anchor_encode(key: &[u8; 32], r: &ARec) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[..8].copy_from_slice(ANCHOR_MAGIC);
    s[8..16].copy_from_slice(&r.a.seq.to_le_bytes());
    s[16..48].copy_from_slice(&r.a.mac);
    s[48..56].copy_from_slice(&r.head_f.to_le_bytes());
    s[56..60].copy_from_slice(&r.b.tokens.to_le_bytes());
    s[64..72].copy_from_slice(&r.b.accum_ms.to_le_bytes());
    s[72..80].copy_from_slice(&r.b.basis_ms.to_le_bytes());
    s[80..88].copy_from_slice(&r.ctr.to_le_bytes());
    s[88..96].copy_from_slice(&r.epo.to_le_bytes());
    s[96..104].copy_from_slice(&r.ref_ms.to_le_bytes());
    let t = conductor_core::crypto::hmac_sha256(key, &[ANCHOR_TAG, &s[..ANCHOR_BODY]]);
    s[ANCHOR_BODY..ANCHOR_BODY + 32].copy_from_slice(&t);
    s
}
fn anchor_decode(key: &[u8; 32], s: &[u8; 512]) -> Option<ARec> {
    let t = conductor_core::crypto::hmac_sha256(key, &[ANCHOR_TAG, &s[..ANCHOR_BODY]]);
    if &s[..8] != ANCHOR_MAGIC || !conductor_core::crypto::ct_eq(&t, &s[ANCHOR_BODY..ANCHOR_BODY + 32]) {
        return None;
    }
    let u = |o: usize| u64::from_le_bytes(s[o..o + 8].try_into().unwrap_or([0; 8]));
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&s[16..48]);
    let tokens = u32::from_le_bytes(s[56..60].try_into().unwrap_or([0; 4])).min(LEDGER_BURST);
    Some(ARec { a: Anchor { seq: u(8), mac }, head_f: u(48), b: Bucket { tokens, accum_ms: u(64), basis_ms: u(72) }, ctr: u(80), epo: u(88), ref_ms: u(96) })
}
enum ALoad {
    /// Both sectors zero: never written.
    Fresh,
    Found(ARec),
    /// Readable, but no sector decodes under this key.
    Invalid,
    Unreadable,
}
fn anchor_load(d: &dyn BlockDev, lo: u64, key: &[u8; 32]) -> ALoad {
    let mut best: Option<ARec> = None;
    let mut zero = true;
    for i in 0..2 {
        let mut s = [0u8; 512];
        if d.read_block(lo + i, &mut s).is_err() {
            return ALoad::Unreadable;
        }
        zero &= s.iter().all(|&x| x == 0);
        if let Some(r) = anchor_decode(key, &s) {
            if best.is_none_or(|b| r.a.seq > b.a.seq) {
                best = Some(r);
            }
        }
    }
    match best {
        Some(r) => ALoad::Found(r),
        None if zero => ALoad::Fresh,
        None => ALoad::Invalid,
    }
}
/// Write the anchor into the sector of its seq's parity and read it back.
fn anchor_store(d: &mut dyn BlockDev, lo: u64, key: &[u8; 32], r: &ARec) -> bool {
    let s = anchor_encode(key, r);
    let at = lo + (r.a.seq & 1);
    let mut back = [0u8; 512];
    d.write_block(at, &s).is_ok() && d.read_block(at, &mut back).is_ok() && back == s
}

/// Uptime of this boot in ms (gate builds: + the gate's simulated uptime).
fn uptime_ms() -> u64 {
    let f = u128::from(crate::clock::freq().max(1));
    let ms = u128::from(crate::clock::ticks()) * 1000 / f;
    let up = u64::try_from(ms).unwrap_or(u64::MAX);
    #[cfg(any(all(feature = "smpboot", feature = "netsvc"), all(feature = "p15-write", not(feature = "cm5"))))]
    let up = up.saturating_add(TEST_UP.load(Ordering::Relaxed));
    up
}
/// Gate builds only: simulated uptime added to the clock (the refill rows).
#[cfg(any(all(feature = "smpboot", feature = "netsvc"), all(feature = "p15-write", not(feature = "cm5"))))]
static TEST_UP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Refusals that left no record and are not pending (no ring, broken chain, busy, or a failed append).
static UNRECORDED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Signs refused because the budget was spent.
static BUDGET_REFUSED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The "no ring yet" line was printed (it is not repeated at every retry).
static NO_RING_SAID: AtomicBool = AtomicBool::new(false);

/// The ledger's RAM view, under the claim.
struct Ledger {
    loaded: bool,
    broken: Option<Broken>,
    head: Anchor,
    head_f: u64,
    b: Bucket,
    /// Accumulated uptime at load (from the anchor) and this boot's uptime then.
    acc0: u64,
    up0: u64,
    first: u64,
    entries: u64,
    rolled: bool,
    /// Accumulated uptime of the last Refused record, and the refusals counted since (not yet in a record).
    ref_ms: u64,
    ref_pend: u64,
    #[cfg(all(not(feature = "cm5"), not(feature = "cloud"), any(feature = "smpboot", feature = "p15-write")))]
    ring: Option<crate::fslog::LogStore>,
}
impl Ledger {
    const NEW: Ledger = Ledger {
        loaded: false,
        broken: None,
        head: Anchor::EMPTY,
        head_f: NO_F,
        b: Bucket::EMPTY,
        acc0: 0,
        up0: 0,
        first: 0,
        entries: 0,
        rolled: false,
        ref_ms: NO_MS,
        ref_pend: 0,
        #[cfg(all(not(feature = "cm5"), not(feature = "cloud"), any(feature = "smpboot", feature = "p15-write")))]
        ring: None,
    };
    fn now(&self) -> u64 {
        self.acc0.saturating_add(uptime_ms().saturating_sub(self.up0))
    }
    fn evicted(&self) -> u64 {
        if self.first > 0 {
            self.first - 1
        } else {
            self.head.seq
        }
    }
}

/// A working copy of the ledger key, the ledger seal key and the volume key, zeroed when dropped.
struct LKeys {
    ledger: [u8; 32],
    lseal: [u8; 32],
    #[cfg_attr(not(all(feature = "smpboot", feature = "netsvc")), allow(dead_code))]
    vek: [u8; 32],
}
impl Drop for LKeys {
    fn drop(&mut self) {
        zero(&mut self.ledger);
        zero(&mut self.lseal);
        zero(&mut self.vek);
    }
}
fn lkeys() -> Option<LKeys> {
    let mut o = LKeys { ledger: [0; 32], lseal: [0; 32], vek: [0; 32] };
    KEYS.with(|k| {
        if k.present {
            o.ledger.copy_from_slice(&k.ledger);
            o.lseal.copy_from_slice(&k.lseal);
            o.vek.copy_from_slice(&k.vek);
        }
        k.present
    })
    .unwrap_or(false)
    .then_some(o)
}

/// The chain check over the surviving entries in ring order (`feed`), then against the anchor (`finish`).
struct Verify<'k> {
    key: &'k [u8; 32],
    a: Anchor,
    a_f: u64,
    /// The ring's window floor: fslog seqs below it have been overwritten.
    wlow: u64,
    last: Option<(u64, [u8; 32], u64)>,
    first: u64,
    n: u64,
    err: Option<Broken>,
}
impl Verify<'_> {
    fn feed(&mut self, f: u64, pl: &[u8]) {
        if self.err.is_none() {
            self.err = self.step(f, pl).err();
        }
    }
    fn step(&mut self, f: u64, pl: &[u8]) -> Result<(), Broken> {
        let at = self.last.map_or(0, |l| l.0.wrapping_add(1));
        if pl.len() != LPAYLOAD {
            return Err(Broken::Entry(at));
        }
        let u = |o: usize| u64::from_le_bytes(pl[o..o + 8].try_into().unwrap_or([0; 8]));
        let seq = u(0);
        let mut prev = [0u8; 32];
        prev.copy_from_slice(&pl[8..40]);
        let rec = &pl[40..40 + LREC_LEN];
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&pl[40 + LREC_LEN..ENTRY_LEN]);
        let pf = u(ENTRY_LEN);
        let want = conductor_core::crypto::hmac_sha256(self.key, &[chain::TAG, &seq.to_le_bytes(), &prev, rec]);
        if !conductor_core::crypto::ct_eq(&want, &mac) {
            return Err(Broken::Entry(seq));
        }
        match self.last {
            None => {
                if seq == 0 {
                    return Err(Broken::Sequence(0));
                }
                if seq == 1 {
                    if !(conductor_core::crypto::ct_eq(&prev, &GENESIS) && pf == NO_F) {
                        return Err(Broken::Entry(1));
                    }
                } else if !(pf != NO_F && pf < self.wlow && pf < f) {
                    // the predecessor is gone, but the ring has not overwritten its slot: deleted, not evicted
                    return Err(Broken::HeadMissing(seq - 1));
                }
                if self.a.seq > 0 && seq == self.a.seq + 1 && !conductor_core::crypto::ct_eq(&prev, &self.a.mac) {
                    return Err(Broken::AnchorMismatch);
                }
                self.first = seq;
            }
            Some((ls, lm, lf)) => {
                if seq != ls.wrapping_add(1) {
                    return Err(Broken::Sequence(seq));
                }
                if !conductor_core::crypto::ct_eq(&prev, &lm) || pf != lf || f <= lf {
                    return Err(Broken::Entry(seq));
                }
            }
        }
        if seq == self.a.seq && !(conductor_core::crypto::ct_eq(&mac, &self.a.mac) && f == self.a_f) {
            return Err(Broken::AnchorMismatch);
        }
        self.last = Some((seq, mac, f));
        self.n += 1;
        Ok(())
    }
    /// The head after the check, its fslog seq, and whether one entry beyond the anchor was rolled forward.
    fn finish(&self) -> Result<(Anchor, u64, bool), Broken> {
        if let Some(e) = self.err {
            return Err(e);
        }
        let a = self.a;
        match self.last {
            None if a.seq == 0 || (self.a_f != NO_F && self.a_f < self.wlow) => Ok((a, self.a_f, false)),
            None => Err(Broken::Truncated(0, a.seq)),
            Some((s, _, _)) if s < a.seq => Err(Broken::Truncated(s, a.seq)),
            Some((s, _, _)) if s == a.seq => Ok((a, self.a_f, false)),
            Some((s, m, f)) if s == a.seq + 1 => Ok((Anchor { seq: s, mac: m }, f, true)),
            Some(_) => Err(Broken::AnchorMismatch),
        }
    }
}

/// A `&mut dyn BlockDev` as a sized device (the fslog store is generic over one).
struct Dyn<'a>(&'a mut dyn BlockDev);
impl BlockDev for Dyn<'_> {
    fn block_count(&self) -> u64 {
        self.0.block_count()
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
        self.0.read_block(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
        self.0.write_block(lba, buf)
    }
}

// ---- the ring, selected per target (see above): own (QEMU gate builds), shared (CM5, fail-closed), none

/// The own ring's seal policy: the evidence log's device-id-only policy (`evlog::evidence_policy`); QEMU has no
/// device id, so 0.
#[cfg(all(not(feature = "cm5"), not(feature = "cloud"), any(feature = "smpboot", feature = "p15-write")))]
fn ring_policy() -> crate::seal::Policy {
    crate::evlog::evidence_policy(0)
}
/// Mount KEY-FREE (the framing: the ring holds records under two seal keys) or format on first use; (next seq, slots).
#[cfg(all(not(feature = "cm5"), not(feature = "cloud"), any(feature = "smpboot", feature = "p15-write")))]
fn ring_mount(d: &mut dyn BlockDev, g: Geo, led: &mut Ledger) -> Option<(u64, u64)> {
    use crate::fslog::{FsErr, LogStore};
    let (lo, hi) = g.ring;
    if hi <= lo + 1 {
        return None;
    }
    let mut dd = Dyn(d);
    let mut st = crate::store::SealedStore::open(&mut dd).ok()?;
    st.add_region(lo, hi, crate::store::RegionKind::DataVolume).ok()?;
    let log = match LogStore::mount(&st, lo, hi) {
        Ok(l) => l,
        Err(FsErr::NotFormatted) => crate::fslog::format(&mut st, lo, hi).ok()?,
        Err(_) => return None,
    };
    let r = (log.next_seq(), log.capacity());
    led.ring = Some(log);
    Some(r)
}
/// Every live record of type `rt` that unseals under `key`, oldest first: `cb(fslog seq, plaintext)`.
#[cfg(all(not(feature = "cm5"), not(feature = "cloud"), any(feature = "smpboot", feature = "p15-write")))]
fn ring_scan(d: &mut dyn BlockDev, led: &Ledger, key: &[u8; 32], rt: u16, cb: &mut dyn FnMut(u64, &[u8])) -> bool {
    let Some(log) = led.ring.as_ref() else { return false };
    let mut dd = Dyn(d);
    let Ok(st) = crate::store::SealedStore::open(&mut dd) else { return false };
    let pol = ring_policy();
    log.for_each_sealed(&st, &crate::fslog::SealCtx { vek: key, policy: &pol }, |f, t, pt| {
        if t == rt {
            cb(f, pt);
        }
    })
    .is_ok()
}
/// Append one record of type `rt` sealed under `key` through the log's own path (`append_sealed`); its fslog seq.
#[cfg(all(not(feature = "cm5"), not(feature = "cloud"), any(feature = "smpboot", feature = "p15-write")))]
fn ring_append(d: &mut dyn BlockDev, g: Geo, led: &mut Ledger, key: &[u8; 32], rt: u16, pt: &[u8]) -> Option<u64> {
    let log = led.ring.as_mut()?;
    let mut dd = Dyn(d);
    let mut st = crate::store::SealedStore::open(&mut dd).ok()?;
    st.add_region(g.ring.0, g.ring.1, crate::store::RegionKind::DataVolume).ok()?;
    let pol = ring_policy();
    log.append_sealed(&mut st, &crate::fslog::SealCtx { vek: key, policy: &pol }, rt, pt).ok()
}
/// The boot check's ring part: mount, the window floor, every ledger entry into `v`. false = no ring (retry later).
#[cfg(all(not(feature = "cm5"), not(feature = "cloud"), any(feature = "smpboot", feature = "p15-write")))]
fn ring_load(d: &mut dyn BlockDev, g: Geo, led: &mut Ledger, key: &[u8; 32], v: &mut Verify) -> bool {
    let Some((next, nslots)) = ring_mount(d, g, led) else { return false };
    v.wlow = next.saturating_sub(nslots);
    ring_scan(d, led, key, RT_COND_LEDGER, &mut |f, pl| v.feed(f, pl))
}
/// CM5 (compiled, not exercised: `ledger_load` refuses first while `CM5_LEDGER_WIRED` is false): mount state, window
/// floor and scan inside ONE `evlog::with`, so they see one ring state.
#[cfg(all(feature = "cm5", feature = "appersist"))]
fn ring_load(_d: &mut dyn BlockDev, _g: Geo, _led: &mut Ledger, key: &[u8; 32], v: &mut Verify) -> bool {
    let mut ok = false;
    crate::evlog::with(&mut |l, s| {
        v.wlow = l.log.next_seq().saturating_sub(l.log.capacity());
        ok = l.for_each_rt(s, key, RT_COND_LEDGER, &mut |f, pl| v.feed(f, pl));
    });
    ok
}
#[cfg(all(feature = "cm5", feature = "appersist"))]
fn ring_scan(_d: &mut dyn BlockDev, _led: &Ledger, key: &[u8; 32], rt: u16, cb: &mut dyn FnMut(u64, &[u8])) -> bool {
    let mut ok = false;
    crate::evlog::with(&mut |l, s| ok = l.for_each_rt(s, key, rt, &mut *cb));
    ok
}
#[cfg(all(feature = "cm5", feature = "appersist"))]
fn ring_append(_d: &mut dyn BlockDev, _g: Geo, _led: &mut Ledger, key: &[u8; 32], rt: u16, pt: &[u8]) -> Option<u64> {
    let mut r = None;
    crate::evlog::with(&mut |l, s| r = l.append_rt(s, key, rt, pt).ok());
    r
}
/// Any other target: no ring, so nothing is signed (REF_NO_LEDGER).
#[cfg(not(any(all(not(feature = "cm5"), not(feature = "cloud"), any(feature = "smpboot", feature = "p15-write")), all(feature = "cm5", feature = "appersist"))))]
fn ring_load(_d: &mut dyn BlockDev, _g: Geo, _led: &mut Ledger, _key: &[u8; 32], _v: &mut Verify) -> bool {
    false
}
#[cfg(not(any(all(not(feature = "cm5"), not(feature = "cloud"), any(feature = "smpboot", feature = "p15-write")), all(feature = "cm5", feature = "appersist"))))]
fn ring_scan(_d: &mut dyn BlockDev, _led: &Ledger, _key: &[u8; 32], _rt: u16, _cb: &mut dyn FnMut(u64, &[u8])) -> bool {
    false
}
#[cfg(not(any(all(not(feature = "cm5"), not(feature = "cloud"), any(feature = "smpboot", feature = "p15-write")), all(feature = "cm5", feature = "appersist"))))]
fn ring_append(_d: &mut dyn BlockDev, _g: Geo, _led: &mut Ledger, _key: &[u8; 32], _rt: u16, _pt: &[u8]) -> Option<u64> {
    None
}

// ---- load, append, the sign path

/// The boot check (first use on this device): counter, epoch, anchor, ring, chain; rolls one entry forward; prints
/// the operator line. A ring that is not there leaves `loaded` unset (retried at the next use).
fn ledger_load(d: &mut dyn BlockDev, g: Geo, led: &mut Ledger, k: &LKeys) {
    *led = Ledger::NEW;
    led.loaded = true;
    led.up0 = uptime_ms();
    #[cfg(all(feature = "cm5", feature = "appersist"))]
    if !CM5_LEDGER_WIRED {
        led.broken = Some(Broken::Unwired);
        ledger_line(led);
        return;
    }
    if ledger_open(d, g, led, k).is_none() {
        led.loaded = false;
        if !NO_RING_SAID.swap(true, Ordering::Relaxed) {
            arch_aarch64::_print(format_args!(" [cond-ledger] chain=no-ring (the ledger ring is not mounted or not readable: every Sign refused with REF_NO_LEDGER; checked again at the next use)\n"));
        }
        return;
    }
    if led.broken.is_some() {
        led.b.tokens = 0; // a broken ledger shows (and has) an empty bucket
    }
    ledger_line(led);
}
/// `ledger_load`'s body. None = the ring could not be mounted or scanned (not sticky); a broken ledger is Some.
fn ledger_open(d: &mut dyn BlockDev, g: Geo, led: &mut Ledger, k: &LKeys) -> Option<()> {
    let (Some(ctr), Some(epo)) = (load(d, g.ctr, crate::g19ctr::MAGIC_COND_CTR), load(d, g.epo, crate::g19ctr::MAGIC_COND_EPOCH)) else {
        led.broken = Some(Broken::Unreadable);
        return Some(());
    };
    let r = match anchor_load(d, g.anc, &k.ledger) {
        ALoad::Found(r) if r.ctr <= ctr && r.epo <= epo => r,
        ALoad::Found(_) => {
            led.broken = Some(Broken::AnchorAhead);
            return Some(());
        }
        // zeroed: fresh only on a device that never signed AND never revoked (every epoch bump leaves a Revoked record,
        // conductor #1894, so a zeroed anchor under a moved CondEpoch means the chain was removed)
        ALoad::Fresh if ctr == 0 && epo == 0 => ARec { a: Anchor::EMPTY, head_f: NO_F, b: Bucket::FULL, ctr, epo, ref_ms: NO_MS },
        ALoad::Fresh | ALoad::Invalid => {
            led.broken = Some(Broken::AnchorMissing);
            return Some(());
        }
        ALoad::Unreadable => {
            led.broken = Some(Broken::Unreadable);
            return Some(());
        }
    };
    led.b = r.b;
    led.acc0 = r.b.accum_ms;
    led.head = r.a;
    led.head_f = r.head_f;
    led.ref_ms = r.ref_ms;
    let mut v = Verify { key: &k.ledger, a: r.a, a_f: r.head_f, wlow: 0, last: None, first: 0, n: 0, err: None };
    if !ring_load(d, g, led, &k.lseal, &mut v) {
        return None;
    }
    match v.finish() {
        Err(e) => led.broken = Some(e),
        Ok((head, hf, rolled)) => {
            let mut b = r.b;
            if rolled {
                // the rolled-forward entry is charged a token whatever its kind (fail-safe)
                b.tokens = b.tokens.saturating_sub(1);
                if !anchor_store(d, g.anc, &k.ledger, &ARec { a: head, head_f: hf, b, ctr, epo, ref_ms: r.ref_ms }) {
                    led.broken = Some(Broken::AnchorWrite);
                }
            }
            led.head = head;
            led.head_f = hf;
            led.b = b;
            led.first = v.first;
            led.entries = v.n;
            led.rolled = rolled;
        }
    }
    Some(())
}

/// The operator line (boot check). Semantics: `tokens_left` is the persisted bucket of Signed records (refilled only
/// by accumulated uptime, never by a reboot; a missing, unreadable or undecodable anchor = an empty bucket);
/// `evicted_by_ring` = older entries the shared ring overwrote (bounded retention, not tampering);
/// `refusals_pending` = refusals counted since the last Refused record (they go into the next one);
/// `unrecorded_refusals` = refusals that could not be recorded at all.
fn ledger_line(led: &Ledger) {
    let chain = match led.broken {
        None => "ok",
        Some(Broken::Unreadable) => "anchor-or-counter-unreadable",
        Some(Broken::Ring) => "ring-write-failed",
        Some(Broken::Entry(_)) => "broken (edited or relinked entry)",
        Some(Broken::Sequence(_)) => "broken (removed / reordered entry)",
        Some(Broken::HeadMissing(_)) => "broken (head deleted inside the window)",
        Some(Broken::Truncated(..)) => "truncated (committed entries removed)",
        Some(Broken::AnchorMismatch) => "anchor-mismatch",
        Some(Broken::AnchorWrite) => "anchor-write-failed",
        Some(Broken::AnchorMissing) => "anchor-missing (zeroed on a device that has signed, or undecodable: no genesis restart)",
        Some(Broken::AnchorAhead) => "anchor-ahead (the CondCtr / CondEpoch records were rolled back)",
        Some(Broken::Unwired) => "unavailable (evlog shared ring: needs the evlog lock, pre-G46; every Sign refused with REF_NO_LEDGER, nothing written)",
    };
    arch_aarch64::_print(format_args!(
        " [cond-ledger] chain={} entries={} window={}..{} evicted_by_ring={} rolled_forward={} tokens_left={}/{} (Signed records; refill 1 per {} ms of accumulated uptime, persisted in CondAnchor; a reboot does not refill; a missing, unreadable or undecodable anchor = empty bucket) refusals: at most 1 Refused record per {} ms (with a count), pending={} budget_refused={} unrecorded_refusals={}\n",
        chain,
        led.entries,
        led.first,
        led.head.seq,
        led.evicted(),
        led.rolled,
        led.b.tokens,
        LEDGER_BURST,
        LEDGER_REFILL_MS,
        LEDGER_REFILL_MS,
        led.ref_pend,
        BUDGET_REFUSED.load(Ordering::Relaxed),
        UNRECORDED.load(Ordering::Relaxed)
    ));
}

/// Load if needed, refuse if broken or absent, credit uptime; with `signed`, refuse a spent budget. Ok = a record
/// (of that kind) can be taken now.
fn ledger_check(d: &mut dyn BlockDev, g: Geo, led: &mut Ledger, k: &LKeys, signed: bool) -> Result<(), u16> {
    if !led.loaded {
        ledger_load(d, g, led, k);
    }
    if !led.loaded {
        return Err(REF_NO_LEDGER);
    }
    match led.broken {
        Some(Broken::Unwired) => return Err(REF_NO_LEDGER),
        Some(_) => return Err(REF_LEDGER_BROKEN),
        None => {}
    }
    let now = led.now();
    led.b.refill(now);
    if signed && led.b.tokens == 0 {
        return Err(REF_LEDGER_BUDGET);
    }
    Ok(())
}

/// Append one record: entry into the ring, then the anchor (a Signed record spends a token; a Refused one moves
/// `ref_ms`; a Revoked one does neither; all carry the durable counter / epoch).
fn ledger_append(d: &mut dyn BlockDev, g: Geo, led: &mut Ledger, rec: &LRecord) -> Result<(), u16> {
    let k = lkeys().ok_or(REF_NO_KEY)?;
    let signed = rec.kind == LKind::Signed;
    ledger_check(d, g, led, &k, signed)?;
    let ctr = load(d, g.ctr, crate::g19ctr::MAGIC_COND_CTR).ok_or(REF_NO_LEDGER)?;
    let epo = load(d, g.epo, crate::g19ctr::MAGIC_COND_EPOCH).ok_or(REF_NO_LEDGER)?;
    let (entry, next) = chain::append(&k.ledger, &led.head, rec).ok_or(REF_NO_LEDGER)?;
    let mut pl = [0u8; LPAYLOAD];
    pl[..ENTRY_LEN].copy_from_slice(&entry);
    pl[ENTRY_LEN..].copy_from_slice(&led.head_f.to_le_bytes());
    let Some(f) = ring_append(d, g, led, &k.lseal, RT_COND_LEDGER, &pl) else {
        led.broken = Some(Broken::Ring); // the slot may hold the entry or not: stop for this boot, the boot check decides
        return Err(REF_NO_LEDGER);
    };
    let mut b = led.b;
    if signed {
        b.tokens -= 1;
    }
    // only a Refused record moves the refusal window: a Revoked record (KR-3, #1898) is an owner action, not a refusal,
    // and must not swallow the next refusal into a coalesced count
    let refused = rec.kind == LKind::Refused;
    let ref_ms = if refused { b.accum_ms } else { led.ref_ms };
    if !anchor_store(d, g.anc, &k.ledger, &ARec { a: next, head_f: f, b, ctr, epo, ref_ms }) {
        led.broken = Some(Broken::AnchorWrite); // the next boot rolls this entry forward
        return Err(REF_NO_LEDGER);
    }
    led.head = next;
    led.head_f = f;
    led.b = b;
    led.ref_ms = ref_ms;
    if refused {
        led.ref_pend = 0;
    }
    led.entries += 1;
    if led.first == 0 {
        led.first = next.seq;
    }
    Ok(())
}

fn no_store_code(e: NoStore) -> u16 {
    match e {
        NoStore::Busy => REF_CORE,
        NoStore::Absent => REF_NO_STORE,
    }
}
/// `sign_in`'s check before any counter is spent.
fn ledger_ready() -> Result<(), u16> {
    let k = lkeys().ok_or(REF_NO_KEY)?;
    claimed_all(|d, g, led| Some(ledger_check(d, g, led, &k, true))).map_err(no_store_code)?.unwrap_or(Err(REF_NO_LEDGER))
}
fn ledger_record(rec: &LRecord) -> Result<(), u16> {
    claimed_all(|d, g, led| Some(ledger_append(d, g, led, rec))).map_err(no_store_code)?.unwrap_or(Err(REF_NO_LEDGER))
}

/// A refusal, coalesced: a Refused record when none was written in the last `LEDGER_REFILL_MS` of accumulated
/// uptime (carrying the count of the refusals it stands for in `capability_id[0..8]`), else only counted
/// (`ref_pend`). Never spends the budget.
fn refusal_in(d: &mut dyn BlockDev, g: Geo, led: &mut Ledger, k: &LKeys, rec: &LRecord) -> Result<(), u16> {
    ledger_check(d, g, led, k, false)?;
    let now = led.b.accum_ms; // credited just now
    if led.ref_ms != NO_MS && now < led.ref_ms.saturating_add(LEDGER_REFILL_MS) {
        led.ref_pend += 1;
        return Ok(());
    }
    let mut r = *rec;
    r.capability_id[..8].copy_from_slice(&(led.ref_pend + 1).to_le_bytes());
    ledger_append(d, g, led, &r)
}
fn ledger_refusal(rec: &LRecord) -> Result<(), u16> {
    let k = lkeys().ok_or(REF_NO_KEY)?;
    claimed_all(|d, g, led| Some(refusal_in(d, g, led, &k, rec))).map_err(no_store_code)?.unwrap_or(Err(REF_NO_LEDGER))
}
/// Note a refusal in the ledger (coalesced), or count it in `unrecorded` when the ledger cannot take it.
fn note_refused(req: &[u8], c: u16) {
    let cannot = matches!(c, REF_NO_STORE | REF_NO_LEDGER | REF_LEDGER_BROKEN | REF_CORE | REF_NO_KEY);
    if cannot || ledger_refusal(&refused_record(req, c)).is_err() {
        UNRECORDED.fetch_add(1, Ordering::Relaxed);
    }
}

fn signed_record(blob: &[u8; SIGNED_LEN]) -> LRecord {
    let c = blob[..BODY_LEN].try_into().ok().and_then(|b: &[u8; BODY_LEN]| HpExec::decode(b).ok());
    LRecord {
        kind: LKind::Signed,
        job_id: c.map_or([0; 16], |c| c.req.job_id),
        capability_id: c.map_or([0; 16], |c| c.capability_id),
        tier: c.map_or(0, |c| c.req.tier),
        step: 0,
        code: 0,
        digest: boot_abi::sha256::digest(blob),
    }
}
fn refused_record(req: &[u8], code: u16) -> LRecord {
    let c = <&[u8; BODY_LEN]>::try_from(req).ok().and_then(|b| HpExec::decode(b).ok());
    LRecord {
        kind: LKind::Refused,
        job_id: c.map_or([0; 16], |c| c.req.job_id),
        capability_id: [0; 16],
        tier: c.map_or(0, |c| c.req.tier),
        step: 0,
        code,
        digest: boot_abi::sha256::digest(req),
    }
}

/// After `sign_in`: a capability goes out only with its `Signed` record committed; a refusal is noted (coalesced)
/// when the ledger can take it, else counted in `unrecorded`.
fn ledger_note(req: &[u8], r: Result<[u8; SIGNED_LEN], u16>) -> Result<[u8; SIGNED_LEN], u16> {
    let r = match r {
        Ok(blob) => match ledger_record(&signed_record(&blob)) {
            Ok(()) => Ok(blob),
            Err(c) => {
                note_refused(req, c);
                Err(c)
            }
        },
        Err(c) => {
            note_refused(req, c);
            Err(c)
        }
    };
    if r == Err(REF_LEDGER_BUDGET) {
        BUDGET_REFUSED.fetch_add(1, Ordering::Relaxed);
    }
    r
}

// ---- gate helpers

/// What the gates read back (loads the ledger if needed, credits uptime).
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(any(all(feature = "smpboot", feature = "netsvc"), all(feature = "p15-write", not(feature = "cm5")))), allow(dead_code))]
struct LStat {
    broken: Option<Broken>,
    head: u64,
    head_f: u64,
    first: u64,
    entries: u64,
    evicted: u64,
    rolled: bool,
    tokens: u32,
    ref_pend: u64,
}
#[cfg(any(all(feature = "smpboot", feature = "netsvc"), all(feature = "p15-write", not(feature = "cm5"))))]
fn ledger_stat() -> Option<LStat> {
    let k = lkeys()?;
    claimed_all(|d, g, led| {
        let _ = ledger_check(d, g, led, &k, false);
        Some(LStat { broken: led.broken, head: led.head.seq, head_f: led.head_f, first: led.first, entries: led.entries, evicted: led.evicted(), rolled: led.rolled, tokens: led.b.tokens, ref_pend: led.ref_pend })
    })
    .ok()
    .flatten()
}
/// Gate: a reboot as the ledger sees it (the RAM view is dropped; the next use runs the boot check again).
#[cfg(any(all(feature = "smpboot", feature = "netsvc"), all(feature = "p15-write", not(feature = "cm5"))))]
fn ledger_reboot() -> Option<LStat> {
    let _ = claimed_all(|_, _, led| {
        *led = Ledger::NEW;
        Some(())
    });
    ledger_stat()
}
/// Gate: every surviving ledger record, oldest first: `cb(fslog seq, kind, capability_id, code, digest)`.
#[cfg(any(all(feature = "smpboot", feature = "netsvc"), all(feature = "p15-write", not(feature = "cm5"))))]
fn ledger_records(cb: &mut dyn FnMut(u64, u8, [u8; 16], u16, [u8; 32])) -> bool {
    let Some(k) = lkeys() else { return false };
    claimed_all(|d, _, led| {
        Some(ring_scan(d, led, &k.lseal, RT_COND_LEDGER, &mut |f, pl| {
            if pl.len() == LPAYLOAD {
                let r = &pl[40..40 + LREC_LEN];
                let mut cid = [0u8; 16];
                cid.copy_from_slice(&r[17..33]);
                let mut dg = [0u8; 32];
                dg.copy_from_slice(&r[37..69]);
                cb(f, r[0], cid, u16::from_le_bytes([r[35], r[36]]), dg);
            }
        }))
    })
    .ok()
    .flatten()
    .unwrap_or(false)
}
/// Gate: SHA-256 over the capability ids of the surviving `Signed` records, in order (first 8 bytes), and their count.
#[cfg(all(feature = "p15-write", not(feature = "cm5")))]
fn signed_ids() -> (u64, u32) {
    let mut h = boot_abi::sha256::Hasher::new();
    let mut n = 0u32;
    let _ = ledger_records(&mut |_, kind, cid, _, _| {
        if kind == LKind::Signed as u8 {
            h.update(&cid);
            n += 1;
        }
    });
    (u64::from_be_bytes(h.finish()[..8].try_into().unwrap_or([0; 8])), n)
}
/// Gate: the newest surviving ledger record: (kind, capability_id, code, digest).
#[cfg(any(all(feature = "smpboot", feature = "netsvc"), all(feature = "p15-write", not(feature = "cm5"))))]
fn ledger_last() -> Option<(u8, [u8; 16], u16, [u8; 32])> {
    let mut l = None;
    let _ = ledger_records(&mut |_, k, c, code, dg| l = Some((k, c, code, dg)));
    l
}

// ------------------------------------------------------------------ [P-cond-ledger]

/// Gate: one detection-shaped record (`RT_EVIDENCE_C`: build tag, provenance, one 16-byte image) through the same
/// ring and append path; its fslog seq.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn test_evidence(tag: u8) -> Option<u64> {
    let k = lkeys()?;
    let mut pt = [0u8; 48];
    pt[16..32].fill(0xff);
    pt[32..].fill(tag);
    claimed_all(|d, g, led| {
        if !led.loaded {
            ledger_load(d, g, led, &k);
        }
        ring_append(d, g, led, &k.vek, crate::fslog::RT_EVIDENCE_C, &pt)
    })
    .ok()
    .flatten()
}
/// Gate: the fslog seqs of the surviving records of type `rt` that unseal under the ledger seal key (`ledger`) or the
/// evidence key (up to 32), and how many.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn ring_seqs(rt: u16, ledger: bool, out: &mut [u64; 32]) -> usize {
    let Some(k) = lkeys() else { return 0 };
    let mut n = 0usize;
    let _ = claimed_all(|d, _, led| {
        Some(ring_scan(d, led, if ledger { &k.lseal } else { &k.vek }, rt, &mut |f, _| {
            if n < out.len() {
                out[n] = f;
            }
            n += 1;
        }))
    });
    n.min(out.len())
}
/// Gate: read (and with `put`, write back) one sector of the claimed device.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn raw(lba: u64, put: Option<&[u8; 512]>) -> [u8; 512] {
    let mut s = [0u8; 512];
    let _ = claimed_all(|d, _, _| {
        if let Some(p) = put {
            let _ = d.write_block(lba, p);
        }
        d.read_block(lba, &mut s).ok()
    });
    s
}
/// Gate: the chain check alone, over `items` (fslog seq, payload) in ring order.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn vcheck(key: &[u8; 32], a: Anchor, a_f: u64, wlow: u64, items: &[(u64, &[u8])]) -> (Result<(Anchor, u64, bool), Broken>, u64) {
    let mut v = Verify { key, a, a_f, wlow, last: None, first: 0, n: 0, err: None };
    for (f, pl) in items {
        v.feed(*f, pl);
    }
    (v.finish(), v.first)
}

/// `[P-cond-ledger]` (QEMU, after `[P-cond-sign]`'s rows, its keys still installed; on a fresh RAM device with a
/// `TEST_RING_SLOTS` ring): KR-3 row 6.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn ledger_selftest(srk: &[u8; 32], signed_logged: bool, refused_logged: bool) -> bool {
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }
    let _ = swap_test(Some(test_ram()));
    FAULT.store(0, Ordering::Relaxed);
    TEST_UP.store(0, Ordering::Relaxed);
    let Some(geo) = claimed_all(|_, g, _| Some(g)).ok().flatten() else {
        kprint!(" [P-cond-ledger] FAIL — no RAM device\n");
        return false;
    };
    let slot = |f: u64| geo.ring.0 + 1 + f % TEST_RING_SLOTS;
    let rec = |i: u8| LRecord { kind: LKind::Refused, job_id: [i; 16], capability_id: [0xc0 | (i & 0x0f); 16], tier: 1, step: 0, code: u16::from(i), digest: [i; 32] };
    let srec = |i: u8| LRecord { kind: LKind::Signed, code: 0, ..rec(i) };
    let put = |i: u8| ledger_record(&rec(i)).ok().and_then(|()| ledger_stat()).map(|s| s.head_f);
    let ok_at = |s: Option<LStat>, head: u64| s.is_some_and(|s| s.broken.is_none() && s.head == head);

    // 1. fresh (zeroed anchor AND CondCtr 0: this device never signed): an empty chain, a full bucket
    let fresh = counter_now() == Some(0) && ledger_stat().is_some_and(|s| s.broken.is_none() && s.entries == 0 && s.head == 0 && s.tokens == LEDGER_BURST);

    // 2. ledger records land in the evidence ring next to detection records, ciphertext at rest; a reboot replays them
    let (l1, l2, l3) = (put(1), put(2), put(3));
    let (e1, e2) = (test_evidence(0xe1), test_evidence(0xe2));
    let l4 = put(4);
    let mut clear = false;
    for s in geo.ring.0..geo.ring.1 {
        clear |= raw(s, None).windows(16).any(|w| w == [0xc1; 16]);
    }
    let r = ledger_reboot();
    let mut evs = [0u64; 32];
    let nev = ring_seqs(crate::fslog::RT_EVIDENCE_C, false, &mut evs);
    let landed = l1.is_some() && l2.is_some() && l3.is_some() && l4.is_some() && e1.is_some() && e2.is_some() && !clear
        && r.is_some_and(|s| s.broken.is_none() && s.entries == 4 && s.head == 4 && s.first == 1) && nev == 2;
    // the same chain through conductor_core::chain::verify and ::recover (no eviction yet)
    let mut lk = [0u8; 32];
    derive_into(srk, LEDGER, &mut lk);
    let mut buf = [0u8; 4 * ENTRY_LEN];
    let mut nb = 0usize;
    let _ = claimed_all(|d, _, led| {
        let Some(k) = lkeys() else { return Some(()) };
        let _ = ring_scan(d, led, &k.lseal, RT_COND_LEDGER, &mut |_, pl| {
            if nb < 4 && pl.len() == LPAYLOAD {
                buf[nb * ENTRY_LEN..(nb + 1) * ENTRY_LEN].copy_from_slice(&pl[..ENTRY_LEN]);
                nb += 1;
            }
        });
        Some(())
    });
    let head = claimed_all(|_, _, led| Some(led.head)).ok().flatten().unwrap_or(Anchor::EMPTY);
    let mut m3 = [0u8; 32];
    m3.copy_from_slice(&buf[2 * ENTRY_LEN + ENTRY_LEN - 32..3 * ENTRY_LEN]);
    let cross = nb == 4
        && chain::verify(&lk, &buf, &head) == Ok(head)
        && chain::recover(&lk, &buf, &Anchor { seq: 3, mac: m3 }).is_ok_and(|rc| rc.rolled_forward && rc.anchor == head);

    // 3. a power cut between the append and the anchor: no capability; the next boot rolls the entry forward
    FAULT.store(4, Ordering::Relaxed);
    let cut = ledger_note(&[0u8; BODY_LEN], Ok([0u8; SIGNED_LEN])) == Err(REF_NO_LEDGER);
    let stopped = ledger_stat().is_some_and(|s| s.broken == Some(Broken::AnchorWrite)) && ledger_ready() == Err(REF_LEDGER_BROKEN);
    FAULT.store(0, Ordering::Relaxed);
    let rf = ledger_reboot();
    let rolled = cut && stopped && ok_at(rf, 5) && rf.is_some_and(|s| s.rolled) && ledger_reboot().is_some_and(|s| !s.rolled && s.head == 5);
    // 4. a torn ring write: refused, the torn tail is discarded at the next boot
    FAULT.store(5, Ordering::Relaxed);
    let tw = ledger_record(&rec(6)) == Err(REF_NO_LEDGER);
    FAULT.store(0, Ordering::Relaxed);
    let torn = tw && ok_at(ledger_reboot(), 5);
    // 5. a flipped ciphertext byte in a middle entry (the seal drops it): the chain breaks; restored, it holds again
    let edited = l2.is_some_and(|f| {
        let saved = raw(slot(f), None);
        let mut bad = saved;
        bad[200] ^= 1;
        let _ = raw(slot(f), Some(&bad));
        // the seal drops the record; fslog's live window (next_seq - count) then also hides the oldest valid record,
        // so the chain sees a gap or a head deleted inside the window: either way refused
        let b = ledger_reboot().is_some_and(|s| matches!(s.broken, Some(Broken::Sequence(_) | Broken::Entry(_) | Broken::HeadMissing(_))));
        let _ = raw(slot(f), Some(&saved));
        b && ok_at(ledger_reboot(), 5)
    });
    // 6. the newest committed entry removed: truncated below the anchor; restored, it holds again
    let tail = ledger_stat().is_some_and(|st| {
        let saved = raw(slot(st.head_f), None);
        let _ = raw(slot(st.head_f), Some(&[0u8; 512]));
        let b = ledger_reboot().is_some_and(|s| s.broken == Some(Broken::Truncated(4, 5)));
        let _ = raw(slot(st.head_f), Some(&saved));
        b && ok_at(ledger_reboot(), 5)
    });

    // 7. the chain check itself: five entries at fslog seqs 10..14
    let mut ent = [[0u8; LPAYLOAD]; 5];
    let mut anc = [Anchor::EMPTY; 6];
    for i in 0..5 {
        let Some((e, nx)) = chain::append(&lk, &anc[i], &rec(0x20 + i as u8)) else { return false };
        ent[i][..ENTRY_LEN].copy_from_slice(&e);
        let pf = if i == 0 { NO_F } else { 10 + i as u64 - 1 };
        ent[i][ENTRY_LEN..].copy_from_slice(&pf.to_le_bytes());
        anc[i + 1] = nx;
    }
    let it = |i: usize| (10 + i as u64, &ent[i][..]);
    let all = [it(0), it(1), it(2), it(3), it(4)];
    let ok_all = vcheck(&lk, anc[5], 14, 0, &all).0 == Ok((anc[5], 14, false));
    let mut ed3 = ent[2];
    ed3[45] ^= 1; // a record byte
    let p_edit = vcheck(&lk, anc[5], 14, 0, &[it(0), it(1), (12, &ed3[..]), it(3), it(4)]).0 == Err(Broken::Entry(3));
    let p_removed = vcheck(&lk, anc[5], 14, 0, &[it(0), it(1), it(3), it(4)]).0 == Err(Broken::Sequence(4));
    let p_swapped = vcheck(&lk, anc[5], 14, 0, &[it(0), it(1), it(3), it(2), it(4)]).0 == Err(Broken::Sequence(4));
    let p_trunc = vcheck(&lk, anc[5], 14, 0, &all[..4]).0 == Err(Broken::Truncated(4, 5));
    let p_relabel = vcheck(&lk, anc[5], 14, 0, &[it(0), it(1), (20, &ent[2][..]), it(3), it(4)]).0 == Err(Broken::Entry(4));
    let p_roll = vcheck(&lk, anc[4], 13, 0, &all).0 == Ok((anc[5], 14, true));
    let p_two = vcheck(&lk, anc[3], 12, 0, &all).0 == Err(Broken::AnchorMismatch);
    let p_evict = vcheck(&lk, anc[5], 14, 12, &all[2..]) == (Ok((anc[5], 14, false)), 3);
    let p_deleted = vcheck(&lk, anc[5], 14, 11, &all[2..]).0 == Err(Broken::HeadMissing(2));
    let p_gone = vcheck(&lk, anc[5], 14, 15, &[]).0 == Ok((anc[5], 14, false)) && vcheck(&lk, anc[5], 14, 14, &[]).0 == Err(Broken::Truncated(0, 5));
    let pure = ok_all && p_edit && p_removed && p_swapped && p_trunc && p_relabel && p_roll && p_two && p_evict && p_deleted && p_gone;

    // 8. the ring wraps: detection records evict the oldest ledger entries (reported as evicted, not tampering), and
    //    the FIFO order holds: every evicted detection is older than every surviving detection and than the oldest
    //    surviving Conductor record
    let mut written = [0u64; 32];
    let mut nw = 0usize;
    for f in [e1, e2].into_iter().flatten() {
        written[nw] = f;
        nw += 1;
    }
    for i in 0..12u8 {
        if let Some(f) = test_evidence(0x40 + i) {
            written[nw] = f;
            nw += 1;
        }
    }
    let l7 = put(7);
    let wr = ledger_reboot();
    let mut sev = [0u64; 32];
    let nsev = ring_seqs(crate::fslog::RT_EVIDENCE_C, false, &mut sev);
    let mut sled = [0u64; 32];
    let nsled = ring_seqs(RT_COND_LEDGER, true, &mut sled);
    let min_ev = sev[..nsev].iter().copied().min().unwrap_or(u64::MAX);
    let min_led = sled[..nsled].iter().copied().min().unwrap_or(u64::MAX);
    let evicted_ev: u64 = written[..nw].iter().filter(|f| !sev[..nsev].contains(f)).count() as u64;
    let fifo = written[..nw].iter().filter(|f| !sev[..nsev].contains(f)).all(|&f| f < min_ev && f < min_led);
    let wrapped = l7.is_some() && nw == 14 && wr.is_some_and(|s| s.broken.is_none() && s.head == 6 && s.evicted >= 1 && s.first == s.evicted + 1) && evicted_ev >= 1 && nsled >= 1;
    let priority = wrapped && fifo;
    // 9. the oldest surviving entry deleted although its slot is inside the window: tampering, not eviction
    let head_del = wr.is_some_and(|w| {
        let f = min_led;
        let saved = raw(slot(f), None);
        let _ = raw(slot(f), Some(&[0u8; 512]));
        let b = ledger_reboot().is_some_and(|s| s.broken == Some(Broken::HeadMissing(w.first)));
        let _ = raw(slot(f), Some(&saved));
        b && ok_at(ledger_reboot(), 6)
    });

    // 9b. (L1) a ledger record relabelled as a detection (type 7 -> 6, framing digest recomputed: the framing is keyless)
    //     does not unseal under the evidence key, so the evidence reader never sees it; under the ledger seal key it
    //     still does (the record is there and authentic: only the key separation rejects it); restored, the chain holds
    let relabelled = ledger_stat().is_some_and(|st| {
        let f = st.head_f;
        let saved = raw(slot(f), None);
        let mut sec = saved;
        sec[18..20].copy_from_slice(&crate::fslog::RT_EVIDENCE_C.to_le_bytes());
        let len = usize::from(u16::from_le_bytes([sec[16], sec[17]])).min(crate::fslog::MAX_PAYLOAD);
        let mut h = boot_abi::sha256::Hasher::new();
        h.update(&sec[..24]);
        h.update(&sec[32..32 + len]);
        sec[24..32].copy_from_slice(&h.finish()[..8]);
        let mut x = [0u64; 32];
        let nb = ring_seqs(crate::fslog::RT_EVIDENCE_C, false, &mut x);
        let _ = raw(slot(f), Some(&sec));
        let na = ring_seqs(crate::fslog::RT_EVIDENCE_C, false, &mut x);
        let as_evidence = x[..na].contains(&f);
        let nl = ring_seqs(crate::fslog::RT_EVIDENCE_C, true, &mut x);
        let under_lseal = x[..nl].contains(&f);
        let _ = raw(slot(f), Some(&saved));
        nb == na && !as_evidence && under_lseal && ok_at(ledger_reboot(), 6)
    });

    // 10. the budget (Signed records only): spent -> a sign is refused before any counter, no capability, a refusal is
    //     still noted (coalesced, never spending), detections still land; a reboot does not refill it; only
    //     accumulated uptime does
    let mut spent = 0u32;
    for _ in 0..(LEDGER_BURST + 8) {
        match ledger_record(&srec(9)) {
            Ok(()) => spent += 1,
            Err(_) => break,
        }
    }
    let empty = ledger_stat().is_some_and(|s| s.tokens == 0 && s.broken.is_none());
    let ready = ledger_ready() == Err(REF_LEDGER_BUDGET);
    let br0 = BUDGET_REFUSED.load(Ordering::Relaxed);
    let no_cap = ledger_note(&[0u8; BODY_LEN], Ok([0u8; SIGNED_LEN])) == Err(REF_LEDGER_BUDGET) && BUDGET_REFUSED.load(Ordering::Relaxed) == br0 + 1;
    let u0 = UNRECORDED.load(Ordering::Relaxed);
    let p0 = ledger_stat().map_or(u64::MAX, |s| s.ref_pend);
    let counted = ledger_note(&[0u8; BODY_LEN], Err(REF_NOT_PAIRED)) == Err(REF_NOT_PAIRED)
        && UNRECORDED.load(Ordering::Relaxed) == u0
        && ledger_stat().is_some_and(|s| s.tokens == 0 && s.ref_pend == p0.wrapping_add(1));
    let detections = test_evidence(0x77).is_some();
    let after_boot = ledger_reboot();
    let no_boot_refill = after_boot.is_some_and(|s| s.tokens == 0 && s.broken.is_none());
    TEST_UP.store(LEDGER_REFILL_MS / 2, Ordering::Relaxed);
    let half = ledger_stat().is_some_and(|s| s.tokens == 0);
    TEST_UP.store(LEDGER_REFILL_MS + 1, Ordering::Relaxed);
    let one = ledger_stat().is_some_and(|s| s.tokens == 1) && ledger_record(&srec(10)).is_ok() && ledger_stat().is_some_and(|s| s.tokens == 0);
    let budget = spent >= 1 && empty && ready && no_cap && counted && detections && no_boot_refill && half && one;

    // 11. (L2) a refusal flood: one Refused record per refill interval of accumulated uptime, carrying the count of the
    //     refusals it stands for (capability_id[0..8]); in between they are only counted; none spends the budget
    let cnt = |c: [u8; 16]| u64::from_le_bytes(c[..8].try_into().unwrap_or([0; 8]));
    let up = 4 * LEDGER_REFILL_MS;
    TEST_UP.store(up, Ordering::Relaxed);
    let u1 = UNRECORDED.load(Ordering::Relaxed);
    let f0 = ledger_stat();
    let first_ref = ledger_note(&[0u8; BODY_LEN], Err(REF_POLICY)) == Err(REF_POLICY);
    let f1 = ledger_stat();
    let rec1 = ledger_last();
    for _ in 0..20 {
        let _ = ledger_note(&[0u8; BODY_LEN], Err(REF_POLICY));
    }
    let f2 = ledger_stat();
    TEST_UP.store(up + LEDGER_REFILL_MS, Ordering::Relaxed);
    let _ = ledger_note(&[0u8; BODY_LEN], Err(REF_EGRESS));
    let f3 = ledger_stat();
    let rec3 = ledger_last();
    let coalesced = first_ref
        && matches!((f0, f1, f2, f3), (Some(a), Some(b), Some(c), Some(d)) if b.head == a.head + 1 && b.ref_pend == 0
            && c.head == b.head && c.ref_pend == 20 && c.tokens == b.tokens
            && d.head == c.head + 1 && d.ref_pend == 0 && d.tokens >= c.tokens && d.broken.is_none())
        && rec1.is_some_and(|(k, c, code, _)| k == LKind::Refused as u8 && code == REF_POLICY && cnt(c) == 1)
        && rec3.is_some_and(|(k, c, code, _)| k == LKind::Refused as u8 && code == REF_EGRESS && cnt(c) == 21)
        && UNRECORDED.load(Ordering::Relaxed) == u1;

    // 12. an anchor that does not decode (both sectors overwritten): an EMPTY bucket, broken (AnchorMissing)
    let junk = [0x5au8; 512];
    let _ = raw(geo.anc, Some(&junk));
    let _ = raw(geo.anc + 1, Some(&junk));
    let invalid = ledger_reboot().is_some_and(|s| s.tokens == 0 && s.broken == Some(Broken::AnchorMissing)) && ledger_ready() == Err(REF_LEDGER_BROKEN);
    // 13. (M2) the anchor is bound to the durable counter: a valid anchor naming a CondCtr above the durable one (the
    //     counter records rolled back) is refused; a zeroed anchor on a device that has signed (CondCtr > 0) is
    //     broken with an empty bucket, never a fresh start
    let ahead = anchor_encode(&lk, &ARec { a: Anchor::EMPTY, head_f: NO_F, b: Bucket::FULL, ctr: 99, epo: 0, ref_ms: NO_MS });
    let _ = raw(geo.anc, Some(&ahead));
    let _ = raw(geo.anc + 1, Some(&[0u8; 512]));
    let bound = ledger_reboot().is_some_and(|s| s.tokens == 0 && s.broken == Some(Broken::AnchorAhead));
    let ctr1 = Store.advance();
    let _ = raw(geo.anc, Some(&[0u8; 512]));
    let zeroed = ctr1 == Some(1)
        && ledger_reboot().is_some_and(|s| s.tokens == 0 && s.broken == Some(Broken::AnchorMissing))
        && ledger_ready() == Err(REF_LEDGER_BROKEN);
    // 14. (M2) garbage in the anchor over an EMPTY ring (a fresh device): broken, empty bucket, not a silent genesis
    //     restart; the same device with the anchor zeroed is a fresh ledger (it never signed)
    let _ = swap_test(Some(test_ram()));
    let _ = raw(geo.anc, Some(&junk));
    let _ = raw(geo.anc + 1, Some(&junk));
    let garbage = ledger_stat().is_some_and(|s| s.tokens == 0 && s.head == 0 && s.entries == 0 && s.broken == Some(Broken::AnchorMissing)) && ledger_ready() == Err(REF_LEDGER_BROKEN);
    let _ = raw(geo.anc, Some(&[0u8; 512]));
    let _ = raw(geo.anc + 1, Some(&[0u8; 512]));
    let garbage = garbage && ledger_reboot().is_some_and(|s| s.broken.is_none() && s.tokens == LEDGER_BURST && s.head == 0);
    // 15. (conductor #1894) every epoch bump leaves a Revoked record naming the new epoch, the ledger stays whole; a
    //     zeroed anchor under a moved CondEpoch (the chain removed after a revoke-all, no sign ever) is broken, never fresh
    let _ = swap_test(Some(test_ram()));
    let rv_ok = bump_epoch_durable(conductor_core::ledger::revoked::ALL);
    let e_now = Store.epoch();
    let rv = ledger_last();
    let rv_stat = ledger_stat();
    let revoked_rec = rv_ok
        && rv.is_some_and(|(k, _, code, dg)| k == LKind::Revoked as u8 && code == conductor_core::ledger::revoked::ALL
            && e_now.is_some_and(|e| dg[..4] == e.to_le_bytes() && dg[4..].iter().all(|&b| b == 0)))
        && rv_stat.is_some_and(|s| s.broken.is_none() && s.head == 1)
        && counter_now() == Some(0);
    let _ = raw(geo.anc, Some(&[0u8; 512]));
    let _ = raw(geo.anc + 1, Some(&[0u8; 512]));
    let epoch_strict = ledger_reboot().is_some_and(|s| s.tokens == 0 && s.broken == Some(Broken::AnchorMissing)) && ledger_ready() == Err(REF_LEDGER_BROKEN);
    let anchor_rows = invalid && bound && zeroed && garbage && revoked_rec && epoch_strict;
    TEST_UP.store(0, Ordering::Relaxed);
    FAULT.store(0, Ordering::Relaxed);
    zero(&mut lk);

    let pass = signed_logged && refused_logged && fresh && landed && cross && rolled && torn && edited && tail && pure && priority && head_del && relabelled && budget && coalesced && anchor_rows;
    kprint!(
        " [P-cond-ledger] {} — KR-3 row 6 (ADR 0071 C1), QEMU gate target (own ring; the CM5 path is compiled, NOT exercised, and fail-closed: every Sign refused with REF_NO_LEDGER until evlog::with has a lock, pre-G46): every conductor_sign leaves a conductor_core::ledger::Record in the sealed evidence log (fslog record type {}, written by LogStore::append_sealed: the log's existing append path, HQKSEAL1 under the ledger's own seal key HKDF(VEK, HQ-conductor-ledger-seal-v1)), chained by conductor_core::chain under HKDF(SRK, HQ-conductor-ledger-v1); anchor + budget in CondAnchor (2062+2), bound to CondCtr / CondEpoch | the harness's signed capability is in the ledger (kind Signed, its capability id, digest = SHA-256 of the 397 bytes)={} a refusal is in it (kind Refused, code)={} | fresh (zeroed anchor and CondCtr 0): empty chain, full bucket={} | records land next to detection records, ciphertext at rest, a reboot replays the chain (4 entries)={} same verdict as conductor_core::chain::verify / ::recover={} | power cut between append and anchor: no capability, the ledger stops for the boot, the next boot rolls the entry forward once={} torn ring write discarded={} flipped ciphertext in a middle entry detected={} newest committed entry removed -> truncated={} | chain check: edited / removed / swapped / truncated / relabeled position / two past the anchor / evicted head vs head deleted inside the window / all evicted={} | ring wrap: {} of {} detection records evicted, the oldest ledger entries reported evicted_by_ring (not tampering)={} FIFO: every evicted detection is older than every surviving one and than the oldest surviving Conductor record={} | oldest surviving entry deleted inside the window -> tampering={} | a ledger record relabelled 7 -> evidence (framing digest recomputed) does not unseal as evidence, the evidence reader never sees it (it still unseals under the ledger seal key)={} | budget (Signed records only) {} burst, 1 per {} ms of accumulated uptime: spent ({} records) -> sign refused before any counter, no capability, a refusal still noted without spending, detections still land, a reboot does not refill, half the interval adds nothing, the full interval adds one={} | refusal flood: 1 Refused record per {} ms of accumulated uptime carrying the count (1, then 21 after 20 coalesced), none spends the budget, none unrecorded={} | anchor: undecodable -> broken + empty bucket, naming a CondCtr above the durable one -> broken (anchor-ahead), zeroed on a device that has signed (CondCtr 1) -> broken + empty bucket, garbage over an empty ring -> broken (no silent genesis restart) while zeroed on that never-signed device = fresh, a revoke-all leaves a Revoked record naming the new epoch and a zeroed anchor under that moved CondEpoch -> broken (conductor #1894)={}\n",
        if pass { "PASS" } else { "FAIL" }, RT_COND_LEDGER, signed_logged, refused_logged, fresh, landed, cross, rolled, torn, edited, tail, pure, evicted_ev, nw, wrapped, fifo, head_del, relabelled, LEDGER_BURST, LEDGER_REFILL_MS, spent, budget, LEDGER_REFILL_MS, coalesced, anchor_rows
    );
    if !pass {
        // the row line above is longer than the gate report keeps: name the false checks on a short line of their own
        let checks = [("signed_logged", signed_logged), ("refused_logged", refused_logged), ("fresh", fresh), ("landed", landed), ("cross", cross), ("rolled", rolled), ("torn", torn), ("edited", edited), ("tail", tail), ("pure", pure), ("priority", priority), ("head_del", head_del), ("relabelled", relabelled), ("budget", budget), ("coalesced", coalesced), ("invalid", invalid), ("bound", bound), ("zeroed", zeroed), ("garbage", garbage), ("revoked_rec", revoked_rec), ("epoch_strict", epoch_strict)];
        kprint!(" [P-cond-ledger] false:");
        for (n, v) in checks {
            if !v {
                kprint!(" {}", n);
            }
        }
        kprint!("\n");
    }
    pass
}
