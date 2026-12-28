// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What pairing reads before anything is authenticated: an invite (from a QR code), an enrolment (from the
//! app), the key request and its answer. What is read has one encoding; the node answers only a request of the
//! exact size and never with more bytes than it was sent; a name carries no control character.
//! Seeds: `48545002`, `48545003`, `48545004`, `48545005`.
#![no_main]
use conductor_fuzz::encoded;
use htp_wire::pair::{accept_keys, Enroll, Invite, NodeKeys, Window, CODE_LEN, KEY_DATAGRAM, X25519_LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|d: &[u8]| {
    let keys = NodeKeys { x25519: [1; X25519_LEN], mlkem_ek: core::array::from_fn(|i| (i as u8) ^ 1) };
    if let Ok(i) = Invite::decode(d) {
        assert_eq!(encoded(|b| i.encode(b).expect("what was read can be written")), d, "{i:?}");
        // The keys an invite names are taken only if they hash to what it says.
        if let Ok(k) = accept_keys(d, &i) {
            assert_eq!(k.hash(), i.keys_hash);
        }
    }
    if let Ok(e) = Enroll::decode(d) {
        assert_eq!(encoded(|b| e.encode(b).expect("what was read can be written")), d, "{e:?}");
        assert!(!e.name.chars().any(char::is_control), "a name with a control character came through");
    }
    let window = Window::open([0x5a; CODE_LEN], 0);
    let mut out = vec![0u8; KEY_DATAGRAM];
    if let Ok(n) = window.answer(0, d, &keys, &mut out) {
        assert_eq!((n, d.len()), (KEY_DATAGRAM, KEY_DATAGRAM), "an answer to a request of another size");
    }
    let invite = Invite { keys_hash: keys.hash(), code: [0x5a; CODE_LEN], endpoints: Default::default() };
    if let Ok(k) = accept_keys(d, &invite) {
        assert_eq!(k.hash(), invite.keys_hash, "keys accepted that the invite does not name");
    }
});
