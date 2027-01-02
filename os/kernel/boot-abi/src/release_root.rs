// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The PRODUCTION boot trust root: the two public keys a release build's HBoot, network update and flash stub verify
//! the OS image against. Compiled only with the feature `release-root`; every other build has the development pair
//! in `verify.rs`.
//!
//! **Put in on 2027-01-02. Nothing has been signed with it, and no device has it.** A release build is still refused: both
//! keys must also be on the list of production keys (`os/build/heqk-prod-key-fingerprints.txt`), a second step of its own.
//! The bytes are those of the public key files that `heqk-sign keygen` writes (`ed25519.pk`, `slhdsa.pk`). Installed
//! devices take a new root over USB only: HBoot's bytes change, and a network update refuses an image with another boot
//! loader.
//!
//! The image scripts check a finished image against this file (`os/build/heqk_boot_root.py`).

pub const RELEASE_ED25519_PUBKEY: Option<[u8; 32]> = Some([
    0x57, 0xdb, 0x32, 0x5e, 0xe0, 0x37, 0x02, 0xac, 0xc7, 0xae, 0x7b, 0x7d, 0xc2, 0x11, 0x17, 0xdd,
    0x93, 0xc5, 0xf0, 0x9e, 0xa5, 0x2e, 0xc0, 0x41, 0x55, 0xe0, 0x6a, 0x5e, 0x8b, 0xdb, 0x29, 0xc0,
]);
pub const RELEASE_SLHDSA_PUBKEY: Option<[u8; 32]> = Some([
    0x0e, 0x34, 0x5f, 0x5e, 0x72, 0x0f, 0x6d, 0xef, 0xff, 0xcf, 0x39, 0x40, 0xbd, 0x12, 0x66, 0x1b,
    0x42, 0xee, 0x9d, 0x76, 0x5b, 0x66, 0x44, 0x47, 0x81, 0x5a, 0x76, 0x73, 0x62, 0x9b, 0x6e, 0xf8,
]);

const fn put_in(k: Option<[u8; 32]>) -> [u8; 32] {
    match k {
        Some(k) => k,
        None => panic!("release-root: no production boot key pair has been put in (boot-abi/src/release_root.rs)"),
    }
}

pub const TRUSTED_ED25519_PUBKEY: [u8; 32] = put_in(RELEASE_ED25519_PUBKEY);
pub const TRUSTED_SLHDSA_PUBKEY: [u8; 32] = put_in(RELEASE_SLHDSA_PUBKEY);
