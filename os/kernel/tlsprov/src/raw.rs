// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A signature as its two numbers, for the certificate request of a cloud machine (feature `vmcert`, ADR 0097 D5).

/// r and s (32 bytes each) of the ECDSA P-256 / SHA-256 signature over `message`; the nonce is that of RFC 6979.
pub fn sign(scalar: &[u8; 32], message: &[u8]) -> Option<[u8; 64]> {
    let key = p256::ecdsa::SigningKey::from_bytes(scalar.into()).ok()?;
    let signature: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::try_sign(&key, message).ok()?;
    Some(signature.to_bytes().into())
}

#[test]
fn the_signature_fits_the_published_key() {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    let scalar = [0x5a; 32];
    let public = crate::public_point_from_scalar(&scalar).unwrap();
    let signature = Signature::from_bytes((&sign(&scalar, b"a request").unwrap()).into()).unwrap();
    let key = VerifyingKey::from_sec1_bytes(&public).unwrap();
    assert!(key.verify(b"a request", &signature).is_ok() && key.verify(b"another", &signature).is_err());
    assert!(sign(&[0; 32], b"a request").is_none());
}
