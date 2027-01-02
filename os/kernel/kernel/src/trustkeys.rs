// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The slots for the dedicated verification keys of release gates TC-08 (signed EL0 workloads, HQW1 kind 1;
//! ADR 0074's "vendor root") and TC-09 (signed models, HQMSIG1).
//!
//! **The committed keys apply to CM5 builds and to the image of a cloud machine.** A QEMU build reads both slots as empty whatever is committed
//! here: its test packages are signed with the dev boot pair, and a filled slot would refuse them (found in review
//! of #2820). So QEMU never exercises the committed keys; a CM5 image does, and the real keys need one check on
//! metal when they are put in (a package signed with the new key admitted, one under the boot root refused).
//! The emulator gate of a cloud machine (`sitegate`) takes a workload key made for that one build, so it needs nobody's key.
//!
//! **Today both slots are filled.** An empty slot would verify under the boot trust root, as before this file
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

/// TC-08: the key of signed EL0 workloads (kind 1) (put in 2026-12-24). Fingerprint, sha256 over `ed` then `slh`:
/// 3caf6f9683787afcd5c51cbe6efc86417023f8e1dd0612816223f34f4ceade8e. A workload signed under the boot trust root is refused on the CM5.
pub const WORKLOAD: Option<Pair> = Some(Pair { ed: [0xf2, 0x76, 0x0d, 0xf4, 0x47, 0x7e, 0x87, 0x99, 0x35, 0x3d, 0x39, 0x43, 0x10, 0xf0, 0xb9, 0xbf, 0x70, 0xc3, 0x75, 0x53, 0xf2, 0x28, 0x8e, 0x61, 0x99, 0xec, 0x24, 0x52, 0x6d, 0x34, 0x91, 0x1e], slh: [0xc5, 0xf7, 0x5b, 0x96, 0x18, 0x09, 0x4e, 0xbc, 0x95, 0x62, 0xcc, 0x47, 0x5d, 0x6d, 0x4b, 0x15, 0xca, 0xcf, 0xf3, 0xb1, 0xba, 0xeb, 0x36, 0x96, 0x20, 0xcc, 0x30, 0x1d, 0x09, 0x6c, 0x37, 0x80] });
/// TC-09: the key of signed models (put in 2026-12-24). Fingerprint, sha256 over `ed` then `slh`:
/// aaf1cf65ca4a35f353b7f9dd17efb980d66f2a2626e37b4b11e27c837c79eb17. A model signed under the boot trust root is refused on the CM5.
pub const MODEL: Option<Pair> = Some(Pair { ed: [0xc5, 0xbd, 0x9d, 0x7d, 0x97, 0xd8, 0x54, 0x1a, 0x69, 0xce, 0x8f, 0xb8, 0x59, 0x91, 0xf9, 0x07, 0x33, 0x70, 0x3e, 0x46, 0x0b, 0xe2, 0xa8, 0x3e, 0x18, 0xa2, 0x5c, 0x69, 0x4b, 0x64, 0x78, 0x6f], slh: [0xa1, 0x6f, 0x10, 0xee, 0x41, 0x35, 0x7c, 0xdc, 0xb9, 0xdf, 0x94, 0xb0, 0xf7, 0x2a, 0xea, 0xb7, 0xb3, 0x93, 0xe7, 0xff, 0xdd, 0xee, 0xa0, 0xd3, 0xc4, 0xc0, 0x38, 0x1e, 0x24, 0x91, 0x21, 0x20] });

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Use {
    Workload,
    Model,
}

/// The gate's stand-in for a filled slot (never on a real machine).
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
static mut TEST: Option<(Use, Pair)> = None;

/// Where the committed keys count: in an image for a machine, and in no test build.
const REAL: bool = cfg!(any(feature = "cm5", all(feature = "cloud", not(feature = "vmgate"))));

fn slot(u: Use) -> Option<Pair> {
    #[cfg(all(feature = "sitegate", not(feature = "cm5")))]
    if u == Use::Workload {
        let k = crate::sitepages::test_key::TEST_KEY;
        return Some(Pair { ed: k.ed, slh: k.slh });
    }
    #[cfg(not(any(feature = "cm5", feature = "cloud")))]
    // SAFETY: core 0 only, written by the gate around its own calls.
    if let Some((tu, p)) = unsafe { *core::ptr::addr_of!(TEST) } {
        if tu == u {
            return Some(p);
        }
    }
    committed(u).filter(|_| REAL) // a QEMU build's packages are signed with the dev boot pair
}

/// The key committed for `u`, in any build (`slot` applies it in an image for a machine only).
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
        (false, true) => "the boot trust root (a key is committed; a test build does not use it)",
    };
    kprint!(" [TRUST] signed workloads (kind 1) verify under {} (TC-08); signed models under {} (TC-09)\n", t(Use::Workload), t(Use::Model));
}

/// Run `f` with `pair` standing in `u`'s slot.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
pub fn with_test<R>(u: Use, pair: Pair, f: impl FnOnce() -> R) -> R {
    // SAFETY: core 0 only (as `slot`).
    unsafe { *core::ptr::addr_of_mut!(TEST) = Some((u, pair)) };
    let r = f();
    unsafe { *core::ptr::addr_of_mut!(TEST) = None };
    r
}

/// The boot trust root as a pair: the gate's stand-in key.
#[cfg(not(any(feature = "cm5", feature = "cloud")))]
pub const BOOT_PAIR: Pair = Pair { ed: boot_abi::verify::TRUSTED_ED25519_PUBKEY, slh: boot_abi::verify::TRUSTED_SLHDSA_PUBKEY };
