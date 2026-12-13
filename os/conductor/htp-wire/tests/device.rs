// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Suite 2 device signatures (ADR 0083 amendment 1): the wire form, low S only, and a vector for the kernel's
//! gate. The vector was also checked by an independent P-256 ECDSA verifier written from SEC 1 / FIPS 186 in
//! plain Python (which derives the same public key from the private scalar).
use htp_wire::device::*;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};

/// The vector: private scalar 0x11 × 32, `h` = 0x48 × 32, deterministic (RFC 6979) signature, low S.
const H: [u8; 32] = [0x48; 32];
const PK: &str = "040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";
const PK_COMPRESSED: &str = "020217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed";
const SIG: &str = "9ddd2bd5712b25a2f5055d3858ffa0cdfa1c88e07581b05b2ef418212a632f1f71df68e53c51f03db43bc9c7a97c64c4dd09c62945820759619e93465f7bd795";
/// The group order, for making a high S.
const N: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// n - s, big-endian, 32 bytes.
fn neg(s: &[u8]) -> Vec<u8> {
    let n = hex(N);
    let mut out = vec![0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = n[i] as i16 - s[i] as i16 - borrow;
        borrow = (d < 0) as i16;
        if d < 0 {
            d += 256;
        }
        out[i] = d as u8;
    }
    out
}

#[test]
fn the_vector_verifies_with_either_key_form() {
    let sk = SigningKey::from_slice(&[0x11; 32]).unwrap();
    assert_eq!(sk.verifying_key().to_sec1_point(false).as_bytes(), &hex(PK)[..]);
    let s: Signature = sk.sign(&H);
    assert_eq!(&s.normalize_s().to_bytes()[..], &hex(SIG)[..]);
    assert_eq!(verify(&hex(PK), &H, &hex(SIG)), Ok(()));
    assert_eq!(verify(&hex(PK_COMPRESSED), &H, &hex(SIG)), Ok(()));
}

#[test]
fn only_the_wire_form_is_accepted() {
    let pk = hex(PK);
    let sig = hex(SIG);
    // The same signature with a high S: mathematically valid, refused.
    let mut high = sig.clone();
    high[32..].copy_from_slice(&neg(&sig[32..]));
    assert_eq!(verify(&pk, &H, &high), Err(Error::Encoding));
    // DER, a short signature, zero scalars: refused.
    let der = Signature::from_slice(&sig).unwrap().to_der();
    assert!(verify(&pk, &H, der.as_bytes()).is_err());
    assert_eq!(verify(&pk, &H, &sig[..63]), Err(Error::Encoding));
    assert_eq!(verify(&pk, &H, &[0u8; 64]), Err(Error::Encoding));
    // The app's conversion: DER of either S gives the one wire form.
    assert_eq!(to_wire(der.as_bytes()).unwrap()[..], sig[..]);
    let high_der = Signature::from_slice(&high).unwrap().to_der();
    assert_eq!(to_wire(high_der.as_bytes()).unwrap()[..], sig[..]);
    assert_eq!(to_wire(&sig), Err(Error::Encoding), "raw is not DER");
}

#[test]
fn wrong_hash_key_or_bits_fail() {
    let pk = hex(PK);
    let sig = hex(SIG);
    let mut h = H;
    h[31] ^= 1;
    assert_eq!(verify(&pk, &h, &sig), Err(Error::Bad));
    let other = SigningKey::from_slice(&[0x22; 32]).unwrap();
    assert_eq!(verify(other.verifying_key().to_sec1_point(true).as_bytes(), &H, &sig), Err(Error::Bad));
    for i in 0..64 {
        let mut t = sig.clone();
        t[i] ^= 0x80;
        assert!(verify(&pk, &H, &t).is_err(), "bit in byte {i}");
    }
    // Keys: wrong length, not on the curve, Ed25519-sized.
    assert_eq!(verify(&pk[..64], &H, &sig), Err(Error::Key));
    let mut off = pk.clone();
    off[64] ^= 1;
    assert_eq!(verify(&off, &H, &sig), Err(Error::Key));
    assert_eq!(verify(&[7u8; 32], &H, &sig), Err(Error::Key));
}
