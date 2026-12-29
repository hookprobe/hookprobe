// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The PRODUCTION boot trust root: the two public keys a release build's HBoot, network update and flash stub verify
//! the OS image against. Compiled only with the feature `release-root`; every other build has the development pair
//! in `verify.rs`.
//!
//! **Empty today: no production pair has been put in, and a build with `release-root` stops here.** To put one in,
//! replace each `None` by `Some([..32 bytes..])` with the public key files `heqk-sign keygen` writes (`ed25519.pk`,
//! `slhdsa.pk`). Nothing else changes in the code. Installed devices take a new root over USB only: HBoot's bytes
//! change, and a network update refuses an image with another boot loader.
//!
//! The image scripts check a finished image against this file (`os/build/heqk_boot_root.py`).

pub const RELEASE_ED25519_PUBKEY: Option<[u8; 32]> = None;
pub const RELEASE_SLHDSA_PUBKEY: Option<[u8; 32]> = None;

const fn put_in(k: Option<[u8; 32]>) -> [u8; 32] {
    match k {
        Some(k) => k,
        None => panic!("release-root: no production boot key pair has been put in (boot-abi/src/release_root.rs)"),
    }
}

pub const TRUSTED_ED25519_PUBKEY: [u8; 32] = put_in(RELEASE_ED25519_PUBKEY);
pub const TRUSTED_SLHDSA_PUBKEY: [u8; 32] = put_in(RELEASE_SLHDSA_PUBKEY);
