// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The examples of the standard itself: made by others, so they also catch a mistake shared by our code and our tests.
mod vectors;
use heqk_passkey::*;
use sha2::{Digest, Sha256};
use vectors::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn run(v: &Vector) -> (Result<(), Refused>, Option<Result<SignIn, Refused>>) {
    let rp: [u8; 32] = Sha256::digest(b"example.org").into();
    let (c1, c2) = (hex(v.reg_challenge), hex(v.get_challenge));
    let e = |challenge| Expect { challenge, origin: "https://example.org", rp_id_hash: &rp, user_verification: false, device_bound: false };
    let att = hex(v.attestation);
    match verify_registration(&hex(v.reg_client), &att, &e(&c1)) {
        Err(r) => (Err(r), None),
        Ok(r) => {
            let s = verify_sign_in(&r.credential, r.credential.id, &hex(v.get_client), &hex(v.auth_data), &hex(v.signature), &e(&c2));
            // the same sign-in never fits another attempt or another credential
            assert_eq!(verify_sign_in(&r.credential, r.credential.id, &hex(v.get_client), &hex(v.auth_data), &hex(v.signature), &e(&c1)), Err(Refused::Challenge));
            assert_eq!(verify_sign_in(&r.credential, b"other", &hex(v.get_client), &hex(v.auth_data), &hex(v.signature), &e(&c2)), Err(Refused::CredentialId));
            (Ok(()), Some(s))
        }
    }
}

#[test]
fn accepted_examples() {
    for v in [&NONE, &SELF_SIGNED] {
        let (reg, sign_in) = run(v);
        assert_eq!(reg, Ok(()));
        assert!(sign_in.unwrap().is_ok());
    }
}

#[test]
fn examples_we_do_not_accept() {
    assert_eq!(run(&CROSS_ORIGIN).0, Err(Refused::CrossOrigin));
    assert_eq!(run(&TOP_ORIGIN).0, Err(Refused::CrossOrigin));
    assert!(matches!(run(&LONG_ID).0, Err(Refused::AuthData | Refused::TooLong)));
    assert!(matches!(run(&WITH_CERTIFICATE).0, Err(Refused::Attestation)));
    assert!(matches!(run(&ED25519).0, Err(Refused::Attestation | Refused::Key)));
}
