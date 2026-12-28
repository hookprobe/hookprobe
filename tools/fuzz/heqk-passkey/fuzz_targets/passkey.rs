// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
// A passkey registration and sign-in as a hostile browser could send them (ADR 0092). Byte 0 picks the message and
// which parts stay genuine, so the fuzzer gets past the challenge and the site into the parsers behind them. Nothing
// may panic, and the only sign-in that may be accepted is the genuine one of the standard's example.
use heqk_passkey::*;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

#[allow(dead_code)]
#[path = "../../../../os/kernel/passkey/tests/vectors/mod.rs"]
mod vectors;
use vectors::NONE;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
// [create challenge, create client data, attestation, get challenge, get client data, authenticator data, signature]
static V: LazyLock<[Vec<u8>; 7]> =
    LazyLock::new(|| [NONE.reg_challenge, NONE.reg_client, NONE.attestation, NONE.get_challenge, NONE.get_client, NONE.auth_data, NONE.signature].map(hex));

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else { return };
    let [c1, client1, att, c2, client2, auth, sig] = &*V;
    let rp: &[u8; 32] = auth[..32].try_into().unwrap();
    let expect = |challenge| Expect { challenge, origin: "https://example.org", rp_id_hash: rp, user_verification: false, device_bound: false };
    if pick & 1 == 0 {
        let r = if pick & 2 == 0 { verify_registration(client1, rest, &expect(c1)) } else { verify_registration(rest, att, &expect(c1)) };
        if let Ok(r) = r {
            assert!((1..=MAX_CREDENTIAL_ID).contains(&r.credential.id.len()));
        }
        return;
    }
    let stored = verify_registration(client1, att, &expect(c1)).unwrap().credential;
    let (c, a, s) = match pick >> 1 & 3 {
        0 => (rest, &auth[..], &sig[..]),
        1 => (&client2[..], rest, &sig[..]),
        2 => (&client2[..], &auth[..], rest),
        _ => {
            let (c, r) = rest.split_at(rest.len() / 2);
            let (a, s) = r.split_at(r.len() / 2);
            (c, a, s)
        }
    };
    if verify_sign_in(&stored, stored.id, c, a, s, &expect(c2)).is_ok() {
        assert!(c == client2 && a == auth);
    }
});
