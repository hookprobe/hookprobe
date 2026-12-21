// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! htp-noise: the HTP v2 secure channel's cryptography, one implementation for the kernel and the Conductor
//! (#1815, Conductor's (6) item 2, option (a)): `Noise_HTP2hybrid_25519+MLKEM768_ChaChaPoly_SHA256`.
//!
//! - The handshake: initiator (`initiator_write_msg1` / `initiator_read_msg2`) and responder
//!   (`responder_read_msg1` / `responder_write_msg2`).
//! - The transport: `CipherState`, the datagram record layer with the RFC 6479 anti-replay window, in-session rekey.
//! - The handshake datagram chunking: `hs_chunk` / `HsReasm`; HTP v2's framing of it (`htp_hs`, types 1 and 2) and
//!   of transport records (`htp_rec`, type 4), one copy for both sides (Conductor 2026-12-17).
//! - The primitive KATs and the `[P19-pqc-kat]`, `[P19-noise]` and `[P-rekey]` self-tests. The kernel runs them at
//!   boot on its console (`set_console`); `cargo test` runs them on the host.
//!
//! Moved unchanged from the kernel's `securechannel.rs` (2026-12-17). The kernel keeps its key custody (the
//! SRK-derived static key never leaves it), its entropy sources and the `[P-htp-rec]` cross-check against `htp-wire`.
//!
//! `no_std`, no `alloc`. The base crate holds only `entropy` (the fail-closed `EntropySource` trait); the protocol
//! is the `noise` feature. `test-seeds` (deterministic seeds, `key_for_test`, the self-test vectors) and
//! `seeded-responder` (a seeded responder static for a host responder) must never reach a device image: the kernel
//! refuses both on cm5 at compile time.
#![cfg_attr(not(test), no_std)]

pub mod entropy;
#[cfg(feature = "noise")]
mod noise;
#[cfg(feature = "noise")]
pub use noise::*;
/// The signature types the handshake uses, so a caller needs no second `ed25519-compact` (Conductor 2026-12-17).
#[cfg(feature = "noise")]
pub use ed25519_compact::{KeyPair, PublicKey};

/// Where the self-tests print (the kernel passes its early console; nothing is printed until it is set).
static mut CONSOLE: fn(core::fmt::Arguments) = |_| {};

/// Set the self-tests' console.
pub fn set_console(f: fn(core::fmt::Arguments)) {
    unsafe { CONSOLE = f };
}

#[doc(hidden)]
pub fn console(a: core::fmt::Arguments) {
    let f = unsafe { CONSOLE };
    f(a)
}

/// The kernel's boot self-tests, on the host: the same vectors and properties `[P19-pqc-kat]`, `[P19-noise]` and
/// `[P-rekey]` check under QEMU.
#[cfg(all(test, feature = "test-seeds"))]
mod tests {
    fn out(a: core::fmt::Arguments) {
        std::print!("{}", a);
    }

    #[test]
    fn pqc_kat() {
        crate::set_console(out);
        assert!(crate::securechannel_selftest());
    }

    #[test]
    fn noise_handshake() {
        crate::set_console(out);
        assert!(crate::noise_selftest());
    }

    #[test]
    fn rekey() {
        crate::set_console(out);
        assert!(crate::rekey_selftest());
    }

    #[test]
    fn htp_framing() {
        crate::set_console(out);
        assert!(crate::htp_framing_selftest());
    }

    #[cfg(feature = "suite2")]
    #[test]
    fn suites() {
        crate::set_console(out);
        assert!(crate::suites_selftest());
    }
}
