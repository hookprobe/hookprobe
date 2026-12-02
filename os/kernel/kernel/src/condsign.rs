// SPDX-License-Identifier: AGPL-3.0-only
//! KR-3 (3)+(4), ADR 0071 D2 (C1): the Conductor's delegation key and the one EL1 service that uses it,
//! `conductor_sign`. Bench feature `kr3` (QEMU via `smpboot`): no shipping change until the G46 review.
//!
//! **Keys (KR-3 row 3).** `delegation = HKDF(SRK, "HQ-conductor-delegation-v1")` and
//! `salt = HKDF(SRK, "HQ-conductor-salt-v1")`, derived exactly like the owner journal key (extract with the label
//! without its version, expand with the label). A third key, `owner_pair = HKDF(SRK, "HQ-conductor-owner-pairing-v1")`,
//! signs a pairing record ON the owner's re-authenticated confirmation (heqk has no owner key pair; the owner
//! authenticates with the owner token, ADR 0053), so `conductor_core::signer` keeps its rule "pairings only from an
//! owner-signed record" unchanged. All three live in EL1 kernel memory only (`KEYS`): they are never copied into an
//! EL0 mapping, every working copy is zeroed after use, and `[P-cond-sign]` proves with `AT S1E0R` that no EL0 address
//! space can read the page that holds them. No SRK = no key: every request is refused (there is no fallback key).
//!
//! **The service (KR-3 row 4).** The harness asks with its `Sign` action; the payload is its `SignRequest` in the
//! `conductor_core::abi` encoding (an HP-EXEC body with zero authority fields and expiry = ttl), copied out of its IO
//! page by `harness::Server::event` (length clamped, decoded by the Conductor's own decoder). `conductor_sign` checks
//! the exact length, decodes and re-validates the body, refuses any authority field the harness tried to set, and runs
//! `conductor_core::signer::Signer::sign` with the pairings and the owner policy from the owner policy journal (ADR
//! 0055: record kind `Conductor`, written only through the owner's re-authentication) and the sealed state of KR-3 rows
//! 1-2 (`g19ctr::{load, advance}` with `HQCDLG1\0` / `HQCEPO1\0`). The counter is written AND read back inside
//! `Signer::sign` before the signature is computed, so a crash can never hand out one counter twice, and a refused
//! write hands out nothing. The answer (`Event::Signed` with the 397-byte capability, or `Event::SignRefused(code)`)
//! goes back into the harness's IO page as its next event.
//!
//! Concurrency: core 0's kernel threads are preempted by the timer, so every access to the key cell, the journal
//! table and the sealed store is inside an IRQ-masked critical section (DAIF saved and restored).

use crate::ownerjournal::{self as oj, Kind, OP_CLEAR, OP_REMOVE, OP_SET};
use conductor_core::cap::{HpExec, BODY_LEN, SIGNED_LEN, VERSION};
use conductor_core::class::{OwnerPolicy, Tier};
use conductor_core::pairing::{PairingRecord, RECORD_LEN as PAIR_LEN};
use conductor_core::signer::{CounterStore, SignRefusal, Signer, MAX_PAIRINGS};
use core::cell::UnsafeCell;
use hal::BlockDev;

/// HKDF labels (extract salt, expand info), the owner journal's pattern.
const DELEGATION: (&[u8], &[u8]) = (b"HQ-conductor-delegation", b"HQ-conductor-delegation-v1");
const SALT: (&[u8], &[u8]) = (b"HQ-conductor-salt", b"HQ-conductor-salt-v1");
const OWNER_PAIR: (&[u8], &[u8]) = (b"HQ-conductor-owner-pairing", b"HQ-conductor-owner-pairing-v1");

/// `Kind::Conductor` record values: an owner-confirmed pairing (target = the 61-byte `PairingRecord`, reason = its
/// 64-byte owner-pairing signature; remove: target = tier ‖ worker_pk) and the owner policy (target = remote ‖ tiers ‖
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
/// No entropy for the capability id and nonce (fail closed).
pub const REF_ENTROPY: u16 = 0x13;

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

/// A shared cell reached only inside `masked` on core 0 (worker cores never run kernel code, ADR 0060 S0a).
struct Cell<T>(UnsafeCell<T>);
// SAFETY: every access goes through `with`, which masks IRQs for the whole closure on the one core that runs kernel
// code, and no closure re-enters `with` for the same cell.
unsafe impl<T> Sync for Cell<T> {}
impl<T> Cell<T> {
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        masked(|| f(unsafe { &mut *self.0.get() }))
    }
}

fn zero(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

// ------------------------------------------------------------------ keys (KR-3 row 3)

/// A working copy of the keys; zeroed when dropped.
struct Keys {
    delegation: [u8; 32],
    salt: [u8; 32],
    owner_pair: [u8; 32],
}
impl Drop for Keys {
    fn drop(&mut self) {
        zero(&mut self.delegation);
        zero(&mut self.salt);
        zero(&mut self.owner_pair);
    }
}

struct KeyState {
    present: bool,
    delegation: [u8; 32],
    salt: [u8; 32],
    owner_pair: [u8; 32],
}
static KEYS: Cell<KeyState> = Cell(UnsafeCell::new(KeyState { present: false, delegation: [0; 32], salt: [0; 32], owner_pair: [0; 32] }));

/// `HKDF(SRK, label)` as the owner journal derives its key.
fn derive(srk: &[u8; 32], label: (&[u8], &[u8])) -> [u8; 32] {
    let mut prk = boot_abi::kdf::hkdf_extract(label.0, srk);
    let k = boot_abi::kdf::hkdf_expand32(&prk, label.1);
    zero(&mut prk);
    k
}

/// Install the keys from the device SRK, or (`None`: no device key) clear them: then every request is refused.
pub fn install_keys(srk: Option<&[u8; 32]>) -> bool {
    KEYS.with(|k| {
        zero(&mut k.delegation);
        zero(&mut k.salt);
        zero(&mut k.owner_pair);
        k.present = false;
        if let Some(srk) = srk {
            k.delegation = derive(srk, DELEGATION);
            k.salt = derive(srk, SALT);
            k.owner_pair = derive(srk, OWNER_PAIR);
            k.present = true;
        }
        k.present
    })
}

fn keys() -> Option<Keys> {
    KEYS.with(|k| k.present.then(|| Keys { delegation: k.delegation, salt: k.salt, owner_pair: k.owner_pair }))
}

/// The delegation public key (what the harness and the workers verify capabilities with).
pub fn delegation_public_key() -> Option<[u8; 32]> {
    keys().map(|k| conductor_core::crypto::public_key(&k.delegation))
}

/// The kernel VA range of the key cell (for the `AT S1E0R` check).
fn key_range() -> (usize, usize) {
    let lo = KEYS.0.get() as usize;
    (lo, lo + core::mem::size_of::<KeyState>())
}

// ------------------------------------------------------------------ the owner journal's Conductor records

#[derive(Clone, Copy)]
struct Pair {
    rec: [u8; PAIR_LEN],
    sig: [u8; 64],
}
impl Pair {
    fn same(&self, tier: u8, worker_pk: &[u8]) -> bool {
        self.rec[0] == tier && self.rec[1..33] == *worker_pk
    }
}
struct JState {
    pairs: [Option<Pair>; MAX_PAIRINGS],
    policy: Option<[u8; 4]>,
}
static JS: Cell<JState> = Cell(UnsafeCell::new(JState { pairs: [None; MAX_PAIRINGS], policy: None }));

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

/// Replay / append of a `Kind::Conductor` record (`ownerjournal::apply`). A malformed record is ignored (it was
/// written by this kernel under the journal MAC, so it can only be a newer format); a ninth pairing is `TooManyRules`.
pub fn journal_apply(r: &oj::Record) -> Result<(), oj::JErr> {
    let t = r.target();
    JS.with(|s| {
        match (r.value, r.op) {
            (_, OP_CLEAR) => *s = JState { pairs: [None; MAX_PAIRINGS], policy: None },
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
}

/// Forget the Conductor state (journal replay / compaction restart, revoke-all, factory reset, the test hook).
pub fn journal_reset() {
    JS.with(|s| *s = JState { pairs: [None; MAX_PAIRINGS], policy: None });
}

/// Records the live Conductor state needs in a compaction checkpoint.
pub fn journal_count() -> usize {
    JS.with(|s| s.pairs.iter().flatten().count() + usize::from(s.policy.is_some()))
}

/// The live Conductor state as journal records (for the compaction checkpoint).
pub fn journal_records(f: &mut dyn FnMut(oj::Record)) {
    let (pairs, policy) = JS.with(|s| (s.pairs, s.policy));
    for p in pairs.iter().flatten() {
        f(oj::rec(Kind::Conductor, OP_SET, &p.rec, V_PAIRING, &p.sig));
    }
    if let Some(b) = policy {
        f(oj::rec(Kind::Conductor, OP_SET, &b, V_POLICY, b"checkpoint"));
    }
}

/// The owner's re-authenticated pairing (ADR 0071 D3 P1; ADR 0053 re-auth, ADR 0055 journal): after the owner compared
/// the six digits, Mission Control sends the record with the owner token. Refused unless the record decodes (P2 is
/// never paired), its revision is above the installed one for the same worker and tier, there is room, the device has
/// its key, and the owner token re-authenticates. Then the record is signed with the owner-pairing key and appended.
#[cfg(feature = "netsvc")]
pub fn pair(auth: &mut crate::mcauth::Auth, owner_key: &[u8], now_ms: u64, rec: &PairingRecord, append: &mut dyn FnMut(oj::Record) -> Result<u64, oj::JErr>) -> Result<u64, &'static str> {
    let mut b = [0u8; PAIR_LEN];
    rec.encode(&mut b);
    if PairingRecord::decode(&b).is_none() {
        return Err("tier: P1 or P3");
    }
    let (stale, full) = JS.with(|s| {
        let cur = s.pairs.iter().flatten().find(|p| p.same(b[0], &b[1..33])).and_then(|p| PairingRecord::decode(&p.rec));
        (cur.is_some_and(|c| rec.revision <= c.revision), cur.is_none() && s.pairs.iter().all(|p| p.is_some()))
    });
    if stale {
        return Err("stale: the revision must be above the installed record's");
    }
    if full {
        return Err("full: unpair a worker first");
    }
    let Some(k) = keys() else { return Err("no device key (SRK): pairing refused") };
    if !auth.reauth(owner_key, now_ms) {
        return Err("re-authentication failed");
    }
    let sig = conductor_core::crypto::sign(&k.owner_pair, conductor_core::pairing::TAG_RECORD, &b).ok_or("sign")?;
    drop(k);
    let mut r = oj::rec(Kind::Conductor, OP_SET, &b, V_PAIRING, &sig);
    r.ms = now_ms;
    append(r).map_err(jerr)
}

/// Unpair a worker (owner, re-authenticated): the pairing is removed from the journal state.
#[cfg(feature = "netsvc")]
pub fn unpair(auth: &mut crate::mcauth::Auth, owner_key: &[u8], now_ms: u64, tier: Tier, worker_pk: &[u8; 32], append: &mut dyn FnMut(oj::Record) -> Result<u64, oj::JErr>) -> Result<u64, &'static str> {
    if !auth.reauth(owner_key, now_ms) {
        return Err("re-authentication failed");
    }
    let mut t = [0u8; 33];
    t[0] = tier as u8;
    t[1..].copy_from_slice(worker_pk);
    let mut r = oj::rec(Kind::Conductor, OP_REMOVE, &t, V_PAIRING, b"unpair");
    r.ms = now_ms;
    append(r).map_err(jerr)
}

/// The owner's Conductor policy (owner, re-authenticated). With no policy record the design default holds: remote
/// execution off, so every request is refused.
#[cfg(feature = "netsvc")]
pub fn set_policy(auth: &mut crate::mcauth::Auth, owner_key: &[u8], now_ms: u64, p: &OwnerPolicy, append: &mut dyn FnMut(oj::Record) -> Result<u64, oj::JErr>) -> Result<u64, &'static str> {
    let b = [u8::from(p.remote_enabled), p.tiers, u8::from(p.fingerprints_p1), u8::from(p.addresses_p1)];
    if policy_of(b).is_none() {
        return Err("tiers");
    }
    if !auth.reauth(owner_key, now_ms) {
        return Err("re-authentication failed");
    }
    let mut r = oj::rec(Kind::Conductor, OP_SET, &b, V_POLICY, b"policy");
    r.ms = now_ms;
    append(r).map_err(jerr)
}

#[cfg(feature = "netsvc")]
fn jerr(e: oj::JErr) -> &'static str {
    match e {
        oj::JErr::Full => "journal full",
        oj::JErr::RolledBack => "rolled back: a factory reset is required before new owner changes",
        _ => "storage error",
    }
}

// ------------------------------------------------------------------ the sealed state (KR-3 rows 1-2)

/// The QEMU stand-in for the DataVolume: only the `CondCtr` and `CondEpoch` sectors exist (their Gate-2 windows), at
/// their registry offsets. `fail` refuses every write (the "refused write hands out nothing" case).
struct SealRam {
    s: [[u8; 512]; 4],
    fail: bool,
}
impl SealRam {
    fn idx(lba: u64) -> Option<usize> {
        let (c, e) = (crate::datavol::COND_CTR, crate::datavol::COND_EPOCH);
        if (c.0..c.0 + c.1).contains(&lba) {
            Some((lba - c.0) as usize)
        } else if (e.0..e.0 + e.1).contains(&lba) {
            Some(2 + (lba - e.0) as usize)
        } else {
            None
        }
    }
}
impl BlockDev for SealRam {
    fn block_count(&self) -> u64 {
        crate::datavol::COND_EPOCH.0 + crate::datavol::COND_EPOCH.1
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
        *buf = *Self::idx(lba).and_then(|i| self.s.get(i)).ok_or(hal::BlockErr::OutOfRange)?;
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
        if self.fail {
            return Err(hal::BlockErr::Io);
        }
        *Self::idx(lba).and_then(|i| self.s.get_mut(i)).ok_or(hal::BlockErr::OutOfRange)? = *buf;
        Ok(())
    }
}
static SEALED: Cell<SealRam> = Cell(UnsafeCell::new(SealRam { s: [[0; 512]; 4], fail: false }));

/// The signer's counter store: `g19ctr`'s record (one mechanism, KR-3 row 2) on the sealed regions, each access
/// IRQ-masked so two preempted signers can never load the same value.
struct Store;
impl CounterStore for Store {
    fn advance(&mut self) -> Option<u64> {
        SEALED.with(|d| crate::g19ctr::advance(d, crate::datavol::COND_CTR.0, crate::g19ctr::MAGIC_COND_CTR))
    }
    fn epoch(&self) -> Option<u32> {
        let v = SEALED.with(|d| crate::g19ctr::load(d, crate::datavol::COND_EPOCH.0, crate::g19ctr::MAGIC_COND_EPOCH)).ok()?;
        u32::try_from(v.max(1)).ok()
    }
    fn bump_epoch(&mut self) -> Option<u32> {
        // A fresh store reads 0 and means epoch 1, so the first bump writes 1 and then 2 (`conductor_core::durable`).
        SEALED.with(|d| {
            let lo = crate::datavol::COND_EPOCH.0;
            let m = crate::g19ctr::MAGIC_COND_EPOCH;
            if crate::g19ctr::load(d, lo, m).ok()? == 0 {
                crate::g19ctr::advance(d, lo, m)?;
            }
            u32::try_from(crate::g19ctr::advance(d, lo, m)?).ok()
        })
    }
}

/// The durable delegation counter (0 = never used).
fn counter_now() -> Option<u64> {
    SEALED.with(|d| crate::g19ctr::load(d, crate::datavol::COND_CTR.0, crate::g19ctr::MAGIC_COND_CTR)).ok()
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
        let n = N.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let mut h = boot_abi::sha256::Hasher::new();
        h.update(&crate::clock::ticks().to_le_bytes());
        h.update(&n.to_le_bytes());
        h.update(b"heqk-qemu-conductor-ids");
        Some(h.finish())
    }
}

/// `conductor_sign`: one HP-EXEC request body from the harness in, the 397-byte signed capability or a refusal code
/// out. Nothing in `req` is trusted: exact length, the Conductor's own decoder and structural rules, every authority
/// field zero, then `Signer::sign` re-checks pairing, egress profile and data classes against the journal's state.
pub fn conductor_sign(req: &[u8], now_ms: u64) -> Result<[u8; SIGNED_LEN], u16> {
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
    let k = keys().ok_or(REF_NO_KEY)?;
    let mut ent = entropy32().ok_or(REF_ENTROPY)?;
    let owner_pk = conductor_core::crypto::public_key(&k.owner_pair);
    let (pairs, policy) = JS.with(|s| (s.pairs, s.policy));
    let policy = policy.and_then(policy_of).unwrap_or_default();
    let mut signer = core::mem::ManuallyDrop::new(Signer::new(k.delegation, k.salt, owner_pk, policy, Store));
    drop(k);
    for p in pairs.iter().flatten() {
        // a record that does not verify under the owner-pairing key is simply not installed (NotPaired later)
        let _ = signer.install_pairing(&p.rec, &p.sig);
    }
    let mut at = 0usize;
    let mut take = |b: &mut [u8]| {
        for x in b.iter_mut() {
            *x = ent.get(at).copied().unwrap_or(0);
            at += 1;
        }
    };
    let r = signer.sign(&cap.req, now_ms, &mut take);
    // scrub the signer's copy of the keys (it is never used again and never dropped)
    unsafe {
        let p = &mut *signer as *mut Signer<Store> as *mut u8;
        for i in 0..core::mem::size_of::<Signer<Store>>() {
            core::ptr::write_volatile(p.add(i), 0);
        }
    }
    zero(&mut ent);
    r.map_err(code)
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

/// `AT S1E0R` over every page of the key cell, in every EL0 address space the kernel can name (its own global table
/// and each registered resident server's, the harness's among them): (spaces checked, EL0-readable pages, positive
/// control = every server's own probe page translates in its own space).
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
fn key_el0_reach() -> (usize, usize, bool) {
    let (lo, hi) = key_range();
    crate::el0as::el0_reach(lo, hi)
}

/// `[P-cond-sign]` (QEMU): KR-3 (3)+(4) end to end, with a test SRK.
#[cfg(all(feature = "smpboot", feature = "netsvc"))]
pub fn selftest() -> bool {
    use conductor_core::abi::OUT_MAX;
    use conductor_core::cap::{self, SignRequest};
    use conductor_core::class::DataClass;
    use conductor_core::harness::Event;
    use conductor_core::place::{Env, WorkerInfo};
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

    const SRK: [u8; 32] = [0x5c; 32];
    const SRK2: [u8; 32] = [0x5d; 32];
    const WORKER: [u8; 32] = [0x51; 32];
    const EGRESS: [u8; 16] = [0x0e; 16];
    const T0: u64 = 50_000;

    // 1. derivation: deterministic, one key per label, one per SRK, none equal to the owner journal's key
    let mut a = derive(&SRK, DELEGATION);
    let mut b = derive(&SRK, DELEGATION);
    let mut c = derive(&SRK, SALT);
    let mut d = derive(&SRK2, DELEGATION);
    let mut e = derive(&SRK, OWNER_PAIR);
    let mut j = derive(&SRK, (b"HQ-owner-journal", b"HQ-owner-journal-v1"));
    let derive_ok = a == b && a != c && a != d && a != e && c != e && a != j && c != j && e != j;
    for k in [&mut a, &mut b, &mut c, &mut d, &mut e, &mut j] {
        zero(k);
    }

    // 2. no SRK: nothing is signed, the counter does not move
    SEALED.with(|s| *s = SealRam { s: [[0; 512]; 4], fail: false });
    journal_reset();
    let any = [0u8; BODY_LEN];
    let no_key = !install_keys(None) && delegation_public_key().is_none() && counter_now() == Some(0);
    let mut probe = [0u8; BODY_LEN];
    let _ = HpExec { version: VERSION, req: SignRequest { tier: 1, operations: 1, max_input_units: 1, max_output_units: 1, max_compute_ms: 1, max_response_bytes: 1, ttl_ms: 1, ..SignRequest::ZERO }, expiry_ms: 1, ..HpExec::ZERO }.encode(&mut probe);
    let no_key = no_key && conductor_sign(&probe, T0) == Err(REF_NO_KEY) && conductor_sign(&any, T0).is_err() && counter_now() == Some(0);

    // 3. the test device key
    install_keys(Some(&SRK));
    let Some(dpk) = delegation_public_key() else {
        kprint!(" [P-cond-sign] FAIL — no delegation key after install\n");
        return false;
    };

    // 4. pairing + policy through the owner journal, re-authenticated (a RAM journal, the ADR 0055 code)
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
    let token = b"conductor-owner-token-for-the-gate";
    let salt = [0x3cu8; 16];
    let mut auth = crate::mcauth::Auth::new(Some(crate::mcauth::Owner { salt, verifier: crate::mcauth::verifier_for(&salt, token) }));
    let rec = PairingRecord { tier: Tier::P1, worker_pk: WORKER, egress_policy_id: EGRESS, valid_until_ms: u64::MAX / 2, revision: 1 };
    let pol = OwnerPolicy { remote_enabled: true, tiers: Tier::P1.bit(), fingerprints_p1: true, addresses_p1: true };
    let (bad_reauth, paired, stale, p2) = {
        let mut append = |r: oj::Record| jr.append(&mut *disk, r);
        let bad = pair(&mut auth, b"not-the-owner-token", T0, &rec, &mut append) == Err("re-authentication failed")
            && set_policy(&mut auth, b"not-the-owner-token", T0, &pol, &mut append) == Err("re-authentication failed")
            && journal_count() == 0;
        let ok = pair(&mut auth, token, T0, &rec, &mut append).is_ok() && set_policy(&mut auth, token, T0, &pol, &mut append).is_ok();
        let stale = pair(&mut auth, token, T0, &rec, &mut append).is_err();
        let p2 = pair(&mut auth, token, T0, &PairingRecord { tier: Tier::P2, ..rec }, &mut append).is_err();
        (bad, ok, stale, p2)
    };
    // round trip: forget the RAM state, replay the journal from the disk with the same device key
    journal_reset();
    let mut jr2 = oj::Journal::new(0, 16, &SRK);
    let rp = jr2.replay(&*disk);
    let mut want = [0u8; PAIR_LEN];
    rec.encode(&mut want);
    let replayed = JS.with(|s| s.pairs.iter().flatten().count() == 1 && s.pairs.iter().flatten().any(|p| p.rec == want) && s.policy == Some([1, Tier::P1.bit(), 1, 1]));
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
        let mut ok = pair(&mut auth, token, T0, &rec, &mut append).is_ok();
        for i in 0..5u64 {
            ok &= set_policy(&mut auth, token, T0 + i, &OwnerPolicy { fingerprints_p1: i % 2 == 0, ..pol }, &mut append).is_ok();
        }
        ok
    };
    journal_reset();
    let rpc = oj::Journal::new(0, 4, &SRK).replay(&*disk2);
    let compacted = compacted && jc.epoch() > 1 && !rpc.damaged && JS.with(|s| s.pairs.iter().flatten().any(|p| p.rec == want) && s.policy == Some([1, Tier::P1.bit(), 1, 1]));
    // another device key reads none of it
    journal_reset();
    let _ = oj::Journal::new(0, 16, &SRK2).replay(&*disk);
    let other_key = journal_count() == 0;
    journal_reset();
    let _ = jr2.replay(&*disk);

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
    let env = Env { device_pk: dpk, policy: pol, workers: [none, w, none, none] };
    let mut out = [0u8; OUT_MAX];
    let mut req = [0u8; BODY_LEN];
    let opened = h.load_job(&env, job) && h.event(T0, &Event::Start, &mut out).is_some_and(|o| crate::harness::absorb(T0, &o).open_session == Some(1));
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
        kprint!("   [P-cond-sign] harness path: loaded+opened={} sign asked={} (finished kind/code {}/{}, payload {} B) signed={} next step={:?}\n", opened, asked, why.0, why.1, why.2, blob0.is_some(), step);
    }
    let verifies = blob0.is_some_and(|b| cap::open(&b, &dpk).is_ok_and(|c| c.counter == c0 + 1 && c.req.worker_public_key == WORKER && c.device_identity == dpk))
        && blob0.is_some_and(|b| cap::open(&b, &[0x44; 32]).is_err());

    // 6. the refusals of the KR-3 gate row, each built as the harness builds a request (`abi::encode_output`)
    let base = HpExec::decode(&req).map(|c| c.req).unwrap_or(SignRequest::ZERO);
    let body = |r: SignRequest| {
        let mut b = [0u8; BODY_LEN];
        let _ = HpExec { version: VERSION, req: r, expiry_ms: r.ttl_ms, ..HpExec::ZERO }.encode(&mut b);
        b
    };
    let c1 = counter_now();
    let unpaired = conductor_sign(&body(SignRequest { worker_public_key: [0x52; 32], ..base }), T0 + 30) == Err(REF_NOT_PAIRED);
    // the owner narrows the policy (journal, re-authenticated): addresses may no longer go to P1
    let narrowed = {
        let mut append = |r: oj::Record| jr2.append(&mut *disk, r);
        set_policy(&mut auth, token, T0 + 25, &OwnerPolicy { addresses_p1: false, ..pol }, &mut append).is_ok()
    };
    let class = narrowed && conductor_sign(&body(SignRequest { data_classes: base.data_classes | DataClass::Address.bit(), ..base }), T0 + 30) == Err(REF_CLASSES);
    let restored = {
        let mut append = |r: oj::Record| jr2.append(&mut *disk, r);
        set_policy(&mut auth, token, T0 + 35, &pol, &mut append).is_ok()
    };
    let egress = conductor_sign(&body(SignRequest { egress_policy_id: [0xee; 16], ..base }), T0 + 30) == Err(REF_EGRESS);
    let authority = {
        let mut b = body(base);
        b[2] = 1; // a byte of capability_id
        conductor_sign(&b, T0 + 30) == Err(REF_AUTHORITY)
    };
    let length = conductor_sign(&body(base)[..BODY_LEN - 1], T0 + 30) == Err(REF_LENGTH);
    let refusals_hold_counter = restored && counter_now() == c1;

    // 7. the counter strictly increases across signs; a refused write hands out no signature
    let counter_of = |r: Result<[u8; SIGNED_LEN], u16>| r.ok().and_then(|b| cap::open(&b, &dpk).ok()).map(|c| c.counter);
    let s1 = counter_of(conductor_sign(&body(base), T0 + 40));
    let s2 = counter_of(conductor_sign(&body(base), T0 + 50));
    let increasing = matches!((c1, s1, s2), (Some(x), Some(y), Some(z)) if x < y && y < z) && counter_now() == s2;
    SEALED.with(|s| s.fail = true);
    let refused_write = conductor_sign(&body(base), T0 + 60) == Err(REF_COUNTER);
    SEALED.with(|s| s.fail = false);
    let after = counter_of(conductor_sign(&body(base), T0 + 70));
    let no_reuse = refused_write && s2.is_some() && after == s2.map(|x| x + 1);

    // 8. unpairing (owner, re-authenticated) ends it
    let unpaired_now = {
        let mut append = |r: oj::Record| jr2.append(&mut *disk, r);
        unpair(&mut auth, token, T0 + 80, Tier::P1, &WORKER, &mut append).is_ok()
    } && conductor_sign(&body(base), T0 + 90) == Err(REF_NOT_PAIRED);

    // 9. AT S1E0R: no EL0 address space (the kernel's global table, the harness's, every resident server's) reads a
    //    page of the key cell; each server's own probe page does translate in its own space (the check is live)
    let (spaces, readable, live) = key_el0_reach();
    let el0_blind = spaces >= 2 && readable == 0 && live;

    install_keys(None);
    journal_reset();
    oj::clear();
    SEALED.with(|s| *s = SealRam { s: [[0; 512]; 4], fail: false });

    let pass = derive_ok && no_key && bad_reauth && roundtrip && stale && p2 && other_key && compacted && e2e && verifies && unpaired && class && egress && authority && length && refusals_hold_counter && increasing && no_reuse && unpaired_now && el0_blind;
    kprint!(
        " [P-cond-sign] {} — KR-3 (3)+(4), ADR 0071 D2 C1: keys HKDF(SRK, HQ-conductor-delegation-v1 / -salt-v1 / -owner-pairing-v1) deterministic, label- and SRK-separated, not the owner journal key={} | no SRK -> every request refused, counter unmoved={} | pairing via the owner journal (kind conductor): bad owner re-auth refused, nothing written={} pairing + policy round-trip through append + replay={} stale revision refused={} P2 refused={} compaction carries them (epoch > 1, replayed intact)={} another device key reads nothing={} | the real el0-harness: Start -> OpenSession(P1) -> Sign -> conductor_sign -> Signed -> the harness accepted it and Sends={} the capability verifies with the delegation public key (counter = sealed + 1), not with another key={} | refused: unpaired worker={} disallowed class (after the owner narrowed the policy)={} wrong egress policy={} harness-set authority field={} wrong length={} none of them moves the counter={} | counter strictly increasing across signs ({:?} -> {:?} -> {:?})={} refused counter write -> no signature, next = last durable + 1={} | owner unpair -> refused={} | AT S1E0R: the key cell is EL0-readable in 0 of {} address spaces (readable pages {}), own probe pages translate={}\n",
        if pass { "PASS" } else { "FAIL" }, derive_ok, no_key, bad_reauth, roundtrip, stale, p2, compacted, other_key, e2e, verifies, unpaired, class, egress, authority, length, refusals_hold_counter, c1, s1, s2, increasing, no_reuse, unpaired_now, spaces, readable, live
    );
    pass
}
