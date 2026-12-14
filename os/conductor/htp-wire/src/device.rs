// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The device signature, suite 2 (ADR 0083 amendment 1): ECDSA P-256 over the handshake hash `h`, the key held
//! in hardware. Pinned to `p256` 0.14, the version the kernel already uses (`tlsprov`, `sae`).
//!
//! **On the wire** the signature is 64 bytes `r ‖ s` with low S. Platform key stores (Secure Enclave, CNG/TPM,
//! Android Keystore) return DER and may return a high S, so the app passes their output through [`to_wire`]
//! before sending. The node accepts only the wire form ([`verify`]): a high S or DER is refused, so a signature has
//! exactly one valid encoding.
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};

/// A wire signature.
pub const SIG_LEN: usize = 64;

/// Why a device signature was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a P-256 point in SEC 1 form (33 or 65 bytes).
    Key,
    /// Not 64 bytes, a zero or out-of-range scalar, a high S, or not DER (in [`to_wire`]).
    Encoding,
    /// The signature does not verify.
    Bad,
}

/// The app: a platform key store's DER signature, to the 64-byte low-S wire form.
pub fn to_wire(der: &[u8]) -> Result<[u8; SIG_LEN], Error> {
    let s = Signature::from_der(der).map_err(|_| Error::Encoding)?;
    let s = s.normalize_s();
    let mut out = [0u8; SIG_LEN];
    out.copy_from_slice(&s.to_bytes());
    Ok(out)
}

/// The node: verify `sig` (wire form) by the SEC 1 public `key` over the handshake hash `h` (SHA-256 inside ECDSA).
pub fn verify(key: &[u8], h: &[u8; 32], sig: &[u8]) -> Result<(), Error> {
    if !(key.len() == 33 || key.len() == 65) {
        return Err(Error::Key);
    }
    let k = VerifyingKey::from_sec1_bytes(key).map_err(|_| Error::Key)?;
    let s = Signature::from_slice(sig).map_err(|_| Error::Encoding)?;
    if s.normalize_s() != s {
        return Err(Error::Encoding);
    }
    k.verify(h, &s).map_err(|_| Error::Bad)
}
