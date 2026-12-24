// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The slots for the dedicated verification keys of release gates TC-08 (signed EL0 workloads, HQW1 kind 1;
//! ADR 0074's "vendor root") and TC-09 (signed models, HQMSIG1).
//!
//! **The committed keys apply to CM5 builds only.** A QEMU build reads both slots as empty whatever is committed
//! here: its test packages are signed with the dev boot pair, and a filled slot would refuse them (found in review
//! of #2820). So QEMU never exercises the committed keys; a CM5 image does, and the real keys need one check on
//! metal when they are put in (a package signed with the new key admitted, one under the boot root refused).
//!
//! **Today both slots are empty**, and a signature is verified under the boot trust root, as before this file
//! (interim, operator decision 2026-11-30). To put a key in, the operator replaces `None` by
//! `Some(Pair { ed: [..32 bytes..], slh: [..32 bytes..] })`: the two public keys `heqk-sign keygen <keydir>` writes
//! (`ed25519.pk`, `slhdsa.pk`). Nothing else changes in the kernel.
//!
//! **A filled slot is the only key for its use.** A package signed under the boot root is then refused
//! (`Why::Signature`, the model gate's signature refusal): every kind 1 workload and every model must be signed
//! again with the new key before the image that carries it is installed. The OS image and a kind 2 workload (the
//! engine) stay under the boot root (ADR 0074 D4).
//!
//! The signed digest and the SLH-DSA context are unchanged (`HQ-workload-v1` / `HQ-model-v1` digests keep the
//! signatures of one use from being accepted for another, as they do under one key).
//!
//! `[P-trust-slot]` (QEMU) proves the slot's logic with the dev boot pair standing in for a dedicated key, and
//! reports whether the committed slots are empty or filled. It does not prove that a real key works: `line()` says
//! at boot which key each use verifies under in this build.
//!
//! Decided by the operator 2026-12-24 (recorded on #2820): a filled slot refuses boot-root packages at once, with no
//! time in which both keys are accepted; workloads and models keep the boot SLH-DSA context.

use fips205::slh_dsa_sha2_128s;
use fips205::traits::{SerDes, Verifier};

/// A hybrid public key: Ed25519 and SLH-DSA-SHA2-128s. Both signatures must verify.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Pair {
    pub ed: [u8; 32],
    pub slh: [u8; 32],
}

/// TC-08: the key of signed EL0 workloads (kind 1). `None` = the boot trust root (interim).
pub const WORKLOAD: Option<Pair> = None;
/// TC-09: the key of signed models. `None` = the boot trust root (interim).
pub const MODEL: Option<Pair> = None;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Use {
    Workload,
    Model,
}

/// The gate's stand-in for a filled slot (never on the CM5).
#[cfg(not(feature = "cm5"))]
static mut TEST: Option<(Use, Pair)> = None;

fn slot(u: Use) -> Option<Pair> {
    #[cfg(not(feature = "cm5"))]
    // SAFETY: core 0 only, written by the gate around its own calls.
    if let Some((tu, p)) = unsafe { *core::ptr::addr_of!(TEST) } {
        if tu == u {
            return Some(p);
        }
    }
    committed(u).filter(|_| cfg!(feature = "cm5")) // a QEMU build's packages are signed with the dev boot pair
}

/// The key committed for `u`, in any build (`slot` applies it on the CM5 only).
pub fn committed(u: Use) -> Option<Pair> {
    match u {
        Use::Workload => WORKLOAD,
        Use::Model => MODEL,
    }
}

/// Is `u` verified under its own key (true) or under the boot trust root (false)?
pub fn dedicated(u: Use) -> bool {
    slot(u).is_some()
}

/// Both signatures over `digest`, under `u`'s key if its slot is filled, else under the boot trust root.
pub fn verify(u: Use, digest: &[u8; 32], ed: &[u8; 64], pq: &[u8; boot_abi::SLHDSA_SIG_LEN]) -> bool {
    match slot(u) {
        None => boot_abi::verify::verify_ed25519(digest, ed) && boot_abi::verify::verify_slhdsa(digest, pq),
        Some(p) => {
            let ed_ok = ed25519_compact::Signature::from_slice(ed).is_ok_and(|s| ed25519_compact::PublicKey::new(p.ed).verify(digest, &s).is_ok());
            ed_ok && slh_dsa_sha2_128s::PublicKey::try_from_bytes(&p.slh).is_ok_and(|k| k.verify(digest, pq, boot_abi::SIG_CTX))
        }
    }
}

/// One boot line: which key each use verifies under.
pub fn line() {
    let t = |u| match (dedicated(u), committed(u).is_some()) {
        (true, _) => "its own key",
        (false, false) => "the boot trust root (interim)",
        (false, true) => "the boot trust root (a key is committed; it applies to CM5 builds only)",
    };
    kprint!(" [TRUST] signed workloads (kind 1) verify under {} (TC-08); signed models under {} (TC-09)\n", t(Use::Workload), t(Use::Model));
}

/// Run `f` with `pair` standing in `u`'s slot.
#[cfg(not(feature = "cm5"))]
pub fn with_test<R>(u: Use, pair: Pair, f: impl FnOnce() -> R) -> R {
    // SAFETY: core 0 only (as `slot`).
    unsafe { *core::ptr::addr_of_mut!(TEST) = Some((u, pair)) };
    let r = f();
    unsafe { *core::ptr::addr_of_mut!(TEST) = None };
    r
}

/// The boot trust root as a pair: the gate's stand-in key.
#[cfg(not(feature = "cm5"))]
pub const BOOT_PAIR: Pair = Pair { ed: boot_abi::verify::TRUSTED_ED25519_PUBKEY, slh: boot_abi::verify::TRUSTED_SLHDSA_PUBKEY };
