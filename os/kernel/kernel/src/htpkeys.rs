// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The node's HTP v2 static keys (bench `htpwire`). Phones pin them at pairing (spec section 8: the key answer).
//!
//! Operator 2026-12-21, option B: **random, sealed under the SRK, new on a factory reset or a rotation.**
//! - Made once from 96 bytes of the fail-closed entropy source (the TRNG on the CM5): the X25519 seed and the
//!   ML-KEM-768 seeds `d` and `z` (`ResponderStatic::from_seeds`).
//! - Kept as one owner-journal record (ADR 0055), kind `NodeKeys`: the 96 seed bytes encrypted with
//!   ChaCha20-Poly1305 under `K = HKDF(SRK, "HTP2-node-static-v1")`, a random 12-byte nonce. The journal MACs
//!   the record as it MACs every record; the AEAD keeps the seeds secret on the disk.
//! - The latest record wins and compaction carries it; "start over" (the owner rules) leaves it.
//! - **Rotation** appends a new record. **A factory reset** wipes the journal, so the next start makes new keys.
//!   Either way every paired device must pair again (its pinned keys no longer answer).
//!
//! Record layout: target (64) = version 1 ‖ nonce (12) ‖ ciphertext[0..51]; reason (61) = ciphertext[51..112]
//! (96 bytes of seeds + the 16-byte tag).

use crate::ownerjournal::{self as oj, Kind, OP_SET};
use crate::securechannel::entropy::EntropySource;
use crate::securechannel::ResponderStatic;
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};

const VERSION: u8 = 1;
const SEEDS: usize = 96;
const CT: usize = SEEDS + 16;
const IN_TARGET: usize = oj::TARGET_MAX - 1 - 12; // 51 ciphertext bytes after the version and the nonce
const AAD: &[u8] = b"HTP2-node-static-v1";

static mut LATEST: Option<oj::Record> = None;

fn key(srk: &[u8; 32]) -> [u8; 32] {
    let prk = boot_abi::kdf::hkdf_extract(b"HTP2-node-static", srk);
    boot_abi::kdf::hkdf_expand32(&prk, AAD)
}

fn keys_from(seeds: &[u8; SEEDS]) -> ResponderStatic {
    let (mut x, mut d, mut z) = ([0u8; 32], [0u8; 32], [0u8; 32]);
    x.copy_from_slice(&seeds[..32]);
    d.copy_from_slice(&seeds[32..64]);
    z.copy_from_slice(&seeds[64..]);
    let k = ResponderStatic::from_seeds(&x, &d, &z);
    x.fill(0);
    d.fill(0);
    z.fill(0);
    k
}

/// New keys: the record to append and the keys. None if the entropy source fails (fail closed: no keys).
pub fn create(srk: &[u8; 32], ent: &mut dyn EntropySource) -> Option<(oj::Record, ResponderStatic)> {
    let mut seeds = [0u8; SEEDS];
    let mut nonce = [0u8; 12];
    ent.fill(&mut seeds).ok()?;
    ent.fill(&mut nonce).ok()?;
    let keys = keys_from(&seeds);
    let mut ct = [0u8; CT];
    ct[..SEEDS].copy_from_slice(&seeds);
    seeds.fill(0);
    let mut k = key(srk);
    let tag = ChaCha20Poly1305::new(Key::from_slice(&k)).encrypt_in_place_detached(Nonce::from_slice(&nonce), AAD, &mut ct[..SEEDS]).ok()?;
    k.fill(0);
    ct[SEEDS..].copy_from_slice(&tag);
    let mut t = [0u8; oj::TARGET_MAX];
    t[0] = VERSION;
    t[1..13].copy_from_slice(&nonce);
    t[13..].copy_from_slice(&ct[..IN_TARGET]);
    Some((oj::rec(Kind::NodeKeys, OP_SET, &t, 0, &ct[IN_TARGET..]), keys))
}

/// The keys the latest record holds, opened under this SRK. None: no record, or it does not open (another SRK,
/// a damaged record): the caller makes new keys.
pub fn load(srk: &[u8; 32]) -> Option<ResponderStatic> {
    let r = unsafe { (*core::ptr::addr_of!(LATEST)).as_ref().copied() }?;
    if r.tlen as usize != oj::TARGET_MAX || r.rlen as usize != CT - IN_TARGET || r.target[0] != VERSION {
        return None;
    }
    let mut ct = [0u8; CT];
    ct[..IN_TARGET].copy_from_slice(&r.target[13..]);
    ct[IN_TARGET..].copy_from_slice(&r.reason[..CT - IN_TARGET]);
    let mut k = key(srk);
    let tag = Tag::clone_from_slice(&ct[SEEDS..]);
    let ok = ChaCha20Poly1305::new(Key::from_slice(&k)).decrypt_in_place_detached(Nonce::from_slice(&r.target[1..13]), AAD, &mut ct[..SEEDS], &tag).is_ok();
    k.fill(0);
    let mut seeds = [0u8; SEEDS];
    seeds.copy_from_slice(&ct[..SEEDS]);
    ct.fill(0);
    let keys = ok.then(|| keys_from(&seeds));
    seeds.fill(0);
    keys
}

/// The node's keys: the stored ones, else new ones appended through `append` (the owner journal). None if new keys
/// were needed and either the entropy source or the journal failed: the node then has no keys and answers nobody.
pub fn load_or_create(srk: &[u8; 32], ent: &mut dyn EntropySource, append: &mut dyn FnMut(oj::Record) -> bool) -> Option<ResponderStatic> {
    if let Some(k) = load(srk) {
        return Some(k);
    }
    let (r, k) = create(srk, ent)?;
    append(r).then_some(k)
}

/// The journal applies a `NodeKeys` record (append and replay): the latest wins.
pub fn journal_apply(r: &oj::Record) -> Result<(), oj::JErr> {
    if r.op == OP_SET {
        unsafe { *core::ptr::addr_of_mut!(LATEST) = Some(*r) };
    }
    Ok(())
}

pub fn journal_reset() {
    unsafe { *core::ptr::addr_of_mut!(LATEST) = None };
}

pub fn journal_count() -> usize {
    usize::from(unsafe { (*core::ptr::addr_of!(LATEST)).is_some() })
}

/// The latest record, for the compaction checkpoint.
pub fn journal_records(f: &mut dyn FnMut(oj::Record)) {
    if let Some(r) = unsafe { *core::ptr::addr_of!(LATEST) } {
        f(r);
    }
}
