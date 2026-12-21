// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Suite 2: a device identity held in hardware (Secure Enclave, StrongBox, a TPM), ECDSA P-256.
//! `docs/design/htp-v2-spec.md` section 8.
//!
//! The private key never leaves the hardware, so the handshake cannot sign in memory as it does for suite 1.
//! The shell gives a [`P256Signer`]: the public key, and one signature when a session is opened (first, at
//! each renewal about once a day, and after the node closed a session). [`from_der`] turns what the platforms
//! return into what the handshake carries.
//!
//! What the key must allow: signing without the user present. A key that asks for a fingerprint each time
//! cannot renew a session while a backup runs at night.

/// The device's hardware key.
pub trait P256Signer {
    /// The public key, SEC 1 compressed: 33 bytes, the first 2 or 3. The 65-byte form is not accepted.
    fn key(&self) -> [u8; 33];

    /// Sign `h` with ECDSA P-256 and SHA-256 as the message hash: the signer hashes these 32 bytes itself
    /// (`SHA256withECDSA`, `ecdsaSignatureMessageX962SHA256`). The result is `r ‖ s`, each 32 bytes big-endian;
    /// see [`from_der`]. `None`: the hardware refused (locked, key gone). This call may take 50 to 100 ms.
    fn sign(&self, h: &[u8; 32]) -> Option<[u8; 64]>;
}

/// The order of the P-256 group, big-endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// Make `s` the smaller of `s` and `n - s`. Both verify; the handshake accepts only the smaller, so that a
/// signature has one form. Hardware returns either. The handshake applies this to every signature itself.
pub fn low_s(sig: &mut [u8; 64]) {
    let (mut other, mut borrow) = ([0u8; 32], 0u16);
    for i in (0..32).rev() {
        let d = 0x100 + u16::from(N[i]) - u16::from(sig[32 + i]) - borrow;
        other[i] = d as u8;
        borrow = u16::from(d < 0x100);
    }
    // `s` at or above `n` is no signature: it is left as it is and the handshake refuses it.
    if borrow == 0 && sig[32..] > other[..] {
        sig[32..].copy_from_slice(&other);
    }
}

/// A signature as the platforms return it (ASN.1 DER, `SEQUENCE { INTEGER r, INTEGER s }`) as `r ‖ s` with the
/// smaller `s`. `None` for anything that is not exactly that.
pub fn from_der(der: &[u8]) -> Option<[u8; 64]> {
    fn integer<'a>(d: &'a [u8], out: &mut [u8]) -> Option<&'a [u8]> {
        let (&tag, d) = d.split_first()?;
        let (&len, d) = d.split_first()?;
        let len = usize::from(len);
        if tag != 0x02 || len == 0 || len > 33 || d.len() < len {
            return None;
        }
        let (mut v, rest) = d.split_at(len);
        // Positive, and in its shortest form: a leading zero only before a byte with the top bit set.
        if v[0] & 0x80 != 0 || (len > 1 && v[0] == 0 && v[1] & 0x80 == 0) {
            return None;
        }
        if v[0] == 0 {
            v = &v[1..];
        }
        if v.is_empty() || v.len() > 32 {
            return None;
        }
        out[32 - v.len()..].copy_from_slice(v);
        Some(rest)
    }
    let (&tag, d) = der.split_first()?;
    let (&len, d) = d.split_first()?;
    if tag != 0x30 || len >= 0x80 || d.len() != usize::from(len) {
        return None;
    }
    let mut sig = [0u8; 64];
    let (r, s) = sig.split_at_mut(32);
    let d = integer(d, r)?;
    if !integer(d, s)?.is_empty() {
        return None;
    }
    low_s(&mut sig);
    Some(sig)
}
