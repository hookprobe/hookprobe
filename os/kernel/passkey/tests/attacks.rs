// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A passkey in software, honest first and then cheating in one way at a time. Each attack is signed with the right
//! key wherever a real attacker could get that, so the check under test is what refuses it, not the signature.
use heqk_passkey::*;
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://hookprobe.example";
const CH: [u8; 32] = [7; 32];
const ID: &[u8] = b"credential-of-ana";
const UP: u8 = 1;
const UV: u8 = 4;
const BE: u8 = 8;
const BS: u8 = 16;
const AT: u8 = 64;
const ED: u8 = 128;

fn rp() -> [u8; 32] {
    Sha256::digest(b"hookprobe.example").into()
}
fn key(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}
fn xy(k: &SigningKey) -> [u8; 64] {
    k.verifying_key().to_sec1_point(false).as_bytes()[1..].try_into().unwrap()
}
fn b64(raw: &[u8]) -> String {
    const S: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bits: String = raw.iter().map(|b| format!("{b:08b}")).collect();
    bits.as_bytes().chunks(6).map(|c| S[usize::from_str_radix(&format!("{:0<6}", std::str::from_utf8(c).unwrap()), 2).unwrap()] as char).collect()
}
fn client(kind: &str, ch: &[u8], origin: &str, more: &str) -> Vec<u8> {
    format!(r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}"{more}}}"#, b64(ch)).into_bytes()
}
fn get(more: &str) -> Vec<u8> {
    client("webauthn.get", &CH, ORIGIN, more)
}
fn auth(rp: &[u8; 32], flags: u8, count: u32, rest: &[u8]) -> Vec<u8> {
    [&rp[..], &[flags], &count.to_be_bytes(), rest].concat()
}
fn cose(p: &[u8; 64]) -> Vec<u8> {
    [&[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20][..], &p[..32], &[0x22, 0x58, 0x20], &p[32..]].concat()
}
fn attested(id: &[u8], cose: &[u8]) -> Vec<u8> {
    [&[9u8; 16][..], &(id.len() as u16).to_be_bytes(), id, cose].concat()
}
fn sign(k: &SigningKey, auth: &[u8], client: &[u8]) -> Vec<u8> {
    let h = Sha256::digest([auth, &Sha256::digest(client)[..]].concat());
    let s: Signature = k.sign_prehash(&h).unwrap();
    s.to_der().as_bytes().to_vec()
}
fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    match b.len() {
        n @ 0..=23 => [&[0x40 | n as u8][..], b].concat(),
        n @ 24..=255 => [&[0x58, n as u8][..], b].concat(),
        n => [&[0x59][..], &(n as u16).to_be_bytes(), b].concat(),
    }
}
fn none(auth: &[u8]) -> Vec<u8> {
    [b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData".as_slice(), &cbor_bytes(auth)].concat()
}
fn packed(auth: &[u8], sig: &[u8]) -> Vec<u8> {
    [b"\xa3\x63fmt\x66packed\x67attStmt\xa2\x63alg\x26\x63sig".as_slice(), &cbor_bytes(sig), b"\x68authData", &cbor_bytes(auth)].concat()
}
fn stored(k: &SigningKey) -> Credential<'static> {
    Credential { id: ID, public_key: xy(k), backup_eligible: false, counter: 5 }
}
fn with(f: impl FnOnce(&mut Expect)) -> Expect<'static> {
    let mut e = Expect { challenge: &CH, origin: ORIGIN, rp_id_hash: Box::leak(Box::new(rp())), user_verification: true, device_bound: false };
    f(&mut e);
    e
}
/// A sign-in signed with Ana's key.
fn go(c: &[u8], a: &[u8]) -> Result<SignIn, Refused> {
    let k = key(1);
    verify_sign_in(&stored(&k), ID, c, a, &sign(&k, a, c), &with(|_| ()))
}
fn reg(att: &[u8]) -> Result<([u8; 64], usize), Refused> {
    verify_registration(&client("webauthn.create", &CH, ORIGIN, ""), att, &with(|_| ())).map(|r| (r.credential.public_key, r.credential.id.len()))
}

#[test]
fn honest_registration_and_sign_in() {
    let k = key(1);
    let c = client("webauthn.create", &CH, ORIGIN, r#","crossOrigin":false"#);
    let a = auth(&rp(), UP | UV | AT, 5, &attested(ID, &cose(&xy(&k))));
    let att = none(&a);
    let r = verify_registration(&c, &att, &with(|e| e.device_bound = true)).unwrap();
    assert_eq!(r, Registration { credential: stored(&k), aaguid: [9; 16], user_verified: true, backed_up: false });
    assert_eq!(verify_registration(&c, &packed(&a, &sign(&k, &a, &c)), &with(|_| ())).unwrap().credential.id, ID);
    assert_eq!(go(&get(""), &auth(&rp(), UP | UV, 6, &[])), Ok(SignIn { counter: 6, user_verified: true, backed_up: false }));
}

#[test]
fn replay_and_mixed_up_messages() {
    let a = auth(&rp(), UP | UV, 6, &[]);
    assert_eq!(go(&client("webauthn.get", &[8; 32], ORIGIN, ""), &a), Err(Refused::Challenge)); // yesterday's
    assert_eq!(go(&client("webauthn.get", &CH[..31], ORIGIN, ""), &a), Err(Refused::Challenge)); // a part of it
    assert_eq!(go(&client("webauthn.get", &[7; 33], ORIGIN, ""), &a), Err(Refused::Challenge)); // more than it
    assert_eq!(go(&client("webauthn.create", &CH, ORIGIN, ""), &a), Err(Refused::WrongType));
    let k = key(1);
    let att = none(&auth(&rp(), UP | UV | AT, 0, &attested(ID, &cose(&xy(&k)))));
    assert_eq!(verify_registration(&get(""), &att, &with(|_| ())).err(), Some(Refused::WrongType));
}

#[test]
fn foreign_sites() {
    let a = auth(&rp(), UP | UV, 6, &[]);
    for o in ["https://hookprobe.example.evil.example", "https://evil.example", "http://hookprobe.example", "https://hookprobe.example:444", "https://Hookprobe.example", "https://hookprobe.example/", ""] {
        assert_eq!(go(&client("webauthn.get", &CH, o, ""), &a), Err(Refused::Origin), "{o}");
    }
    assert_eq!(go(&get(r#","crossOrigin":true"#), &a), Err(Refused::CrossOrigin));
    assert_eq!(go(&get(r#","topOrigin":"https://evil.example""#), &a), Err(Refused::CrossOrigin));
    assert_eq!(go(&get(""), &auth(&Sha256::digest(b"evil.example").into(), UP | UV, 6, &[])), Err(Refused::RelyingParty));
}

#[test]
fn another_person() {
    let (ana, bob) = (key(1), key(2));
    let (c, a) = (get(""), auth(&rp(), UP | UV, 6, &[]));
    // Bob signs with his own key for Ana's credential, and Ana's signature for a credential id that is not hers.
    assert_eq!(verify_sign_in(&stored(&ana), ID, &c, &a, &sign(&bob, &a, &c), &with(|_| ())), Err(Refused::Signature));
    assert_eq!(verify_sign_in(&stored(&ana), b"credential-of-bob", &c, &a, &sign(&ana, &a, &c), &with(|_| ())), Err(Refused::CredentialId));
    let empty = Credential { id: &[], ..stored(&ana) };
    assert_eq!(verify_sign_in(&empty, &[], &c, &a, &sign(&ana, &a, &c), &with(|_| ())), Err(Refused::CredentialId));
}

#[test]
fn touch_person_and_kind_of_key() {
    let c = get("");
    assert_eq!(go(&c, &auth(&rp(), UV, 6, &[])), Err(Refused::NotPresent));
    assert_eq!(go(&c, &auth(&rp(), UP, 6, &[])), Err(Refused::NotVerified));
    let (other, k) = (auth(&rp(), UP | UV | BE, 6, &[]), key(1));
    assert_eq!(go(&c, &other), Err(Refused::CredentialChanged));
    // an alarm that only the passkey itself can cause
    assert_eq!(verify_sign_in(&stored(&k), ID, &c, &other, &sign(&key(2), &other, &c), &with(|_| ())), Err(Refused::Signature));
    let old = auth(&rp(), UP | UV, 1, &[]);
    assert_eq!(verify_sign_in(&stored(&k), ID, &c, &old, &sign(&key(2), &old, &c), &with(|_| ())), Err(Refused::Signature));
    assert_eq!(go(&c, &auth(&rp(), UP | UV | BS, 6, &[])), Err(Refused::AuthData)); // backed up, yet not able to be
    let k = key(1);
    let (cr, a) = (client("webauthn.create", &CH, ORIGIN, ""), auth(&rp(), UP | UV | AT | BE | BS, 0, &attested(ID, &cose(&xy(&k)))));
    assert_eq!(verify_registration(&cr, &none(&a), &with(|e| e.device_bound = true)).err(), Some(Refused::NotDeviceBound));
    let att = none(&a);
    let synced = verify_registration(&cr, &att, &with(|_| ())).unwrap();
    assert!(synced.backed_up && synced.credential.backup_eligible);
    let s = auth(&rp(), UP | UV | BE | BS, 0, &[]);
    let r = |bound| verify_sign_in(&synced.credential, ID, &c, &s, &sign(&k, &s, &c), &with(|e| e.device_bound = bound));
    assert!(r(false).is_ok());
    assert_eq!(r(true), Err(Refused::NotDeviceBound));
    // without the PIN when the server does not ask for it
    let touch = auth(&rp(), UP, 6, &[]);
    let r = verify_sign_in(&stored(&k), ID, &c, &touch, &sign(&k, &touch, &c), &with(|e| e.user_verification = false));
    assert_eq!(r, Ok(SignIn { counter: 6, user_verified: false, backed_up: false }));
}

#[test]
fn copied_key() {
    for (n, want) in [(4, Err(Refused::Counter)), (5, Err(Refused::Counter)), (0, Err(Refused::Counter)), (6, Ok(6)), (u32::MAX, Ok(u32::MAX))] {
        assert_eq!(go(&get(""), &auth(&rp(), UP | UV, n, &[])).map(|s| s.counter), want);
    }
    let (k, c, a) = (key(1), get(""), auth(&rp(), UP | UV, 0, &[]));
    let no_counter = Credential { counter: 0, ..stored(&k) };
    assert!(verify_sign_in(&no_counter, ID, &c, &a, &sign(&k, &a, &c), &with(|_| ())).is_ok());
}

#[test]
fn tricky_client_data() {
    let a = auth(&rp(), UP | UV, 6, &[]);
    let ch = b64(&CH);
    let raw = |s: &str| go(s.replace("CH", &ch).as_bytes(), &a);
    let ok = r#"{"type":"webauthn.get","challenge":"CH","origin":"https://hookprobe.example"}"#;
    assert!(raw(ok).is_ok());
    for good in [
        r#" { "origin" : "https://hookprobe.example" , "challenge":"CH","type":"webauthn.get" } "#,
        r#"{"type":"webauthn.get","challenge":"CH","origin":"https://hookprobe.example","new":"say \"hi\" \u00e9","n":[1,-2.5e3,{"a":null}],"t":{"status":"supported"},"e":{},"l":[]}"#,
    ] {
        assert!(raw(good).is_ok(), "{good}");
    }
    // Android 13 and older writes `\/` for `/`. No other escape is taken, also not one that means the same.
    let origin = |o: &str| raw(&ok.replace("https://hookprobe.example", o));
    for good in [r"https:\/\/hookprobe.example", r"https:/\/hookprobe.example"] {
        assert!(origin(good).is_ok(), "{good}");
    }
    for bad in [
        r"https:\u002f\u002fhookprobe.example", r"https:\/\/hookprobe\u002eexample", r"https:\/\/\hookprobe.example", r"https:\\/hookprobe.example",
        r"https:\/\/hookprobe.example\/", r"https:\/\/hookprobe.exampl", r"https:\/\/evil.example", r"https:\/\/hookprobe.example.evil.example",
        r"https:\/hookprobe.example", r#"https:\/\/hookprobe.example\""#, "",
    ] {
        assert!(matches!(origin(bad), Err(Refused::Origin | Refused::ClientData)), "{bad}");
    }
    // only in the origin
    assert_eq!(raw(&ok.replace("webauthn.get", r"webauthn\/get")), Err(Refused::ClientData));
    let base = r#""type":"webauthn.get","challenge":"CH","origin":"https://hookprobe.example""#;
    for bad in [
        format!(r#"{{{base},"origin":"https://evil.example"}}"#),            // said twice: which one counts?
        format!(r#"{{"origin":"https://evil.example",{base}}}"#),
        format!(r#"{{{base},"type":"webauthn.get"}}"#),
        format!(r#"{{{base},"challenge":"CH"}}"#),
        format!(r#"{{{base},"crossOrigin":false,"crossOrigin":true}}"#),
        format!(r#"{{{base},"\u006frigin":"https://evil.example"}}"#),       // the same name, disguised
        format!(r#"{{{base}}}{{{base}}}"#),
        format!(r#"{{{base}}} x"#),
        format!(r#"{{{base},}}"#),
        format!(r#"{{{base}"#),
        format!(r#"[{{{base}}}]"#),
        format!(r#"{{{base},"crossOrigin":"false"}}"#),
        format!(r#"{{{base},"x":01}}"#),
        format!(r#"{{{base},"x":}}"#),
        format!(r#"{{{base},"x":nul}}"#),
        format!(r#"{{{base},"x":[[[[[1]]]]]}}"#),
        format!("{{{base},\"x\":\"\n\"}}"),
        format!("\u{feff}{{{base}}}"),
        r#"{"type":"webauthn.get","challenge":"CH"}"#.into(),
        r#"{"challenge":"CH","origin":"https://hookprobe.example"}"#.into(),
        r#"{"type":"webauthn.get","origin":"https://hookprobe.example"}"#.into(),
        "{}".into(),
        String::new(),
    ] {
        assert_eq!(raw(&bad), Err(Refused::ClientData), "{bad}");
    }
    assert_eq!(raw(&ok.replace("CH", "CH=")), Err(Refused::Challenge)); // padding
    assert_eq!(go(&get(&format!(r#","x":"{}""#, "y".repeat(MAX_CLIENT_DATA))), &a), Err(Refused::TooLong));
    let mut not_utf8 = get(r#","x":"é""#);
    let n = not_utf8.len();
    not_utf8.remove(n - 3);
    assert_eq!(go(&not_utf8, &a), Err(Refused::ClientData));
}

#[test]
fn tricky_authenticator_data() {
    let c = get("");
    let ok = auth(&rp(), UP | UV, 6, &[]);
    assert_eq!(go(&c, &ok[..36]), Err(Refused::AuthData));
    assert_eq!(go(&c, &[]), Err(Refused::AuthData));
    assert_eq!(go(&c, &auth(&rp(), UP | UV, 6, &[0])), Err(Refused::AuthData));
    assert_eq!(go(&c, &auth(&rp(), UP | UV, 6, &[0; 1024])), Err(Refused::TooLong));
    // a credential has no place in a sign-in
    let k = key(1);
    assert_eq!(go(&c, &auth(&rp(), UP | UV | AT, 6, &attested(ID, &cose(&xy(&k))))), Err(Refused::AuthData));
    let ext = |e: &[u8]| go(&c, &auth(&rp(), UP | UV | ED, 6, e)).map(|s| s.counter);
    assert_eq!(ext(b"\xa1\x6bcredProtect\x02"), Ok(6));
    assert_eq!(ext(b"\xa1\x61a\x82\xf5\x42hi"), Ok(6));
    for bad in [&b""[..], b"\x01", b"\xa1\x61a", b"\xa1\x61a\x02\x00", b"\xbf\xff", b"\xa1\x18\x01\x02", b"\xa1\x01\xc0\x01", b"\xa1\x01\xfb\0\0\0\0\0\0\0\0", b"\xa1\x01\xe0",
        b"\xbb\xff\xff\xff\xff\xff\xff\xff\xff", b"\xa1\x01\x9b\xff\xff\xff\xff\xff\xff\xff\xff", b"\xa1\x01\x5b\xff\xff\xff\xff\xff\xff\xff\xff", b"\xa1\x01\x81\x81\x81\x81\x01"] {
        assert_eq!(ext(bad), Err(Refused::AuthData), "{bad:x?}");
    }
}

#[test]
fn tricky_registrations() {
    let k = key(1);
    let full = |id: &[u8], cose: &[u8]| auth(&rp(), UP | UV | AT, 0, &attested(id, cose));
    let good = full(ID, &cose(&xy(&k)));
    assert_eq!(reg(&none(&good)), Ok((xy(&k), ID.len())));
    // any order of the three members, each once
    let swapped = [b"\xa3\x68authData".as_slice(), &cbor_bytes(&good), b"\x67attStmt\xa0\x63fmt\x64none"].concat();
    assert!(reg(&swapped).is_ok());
    let c = client("webauthn.create", &CH, ORIGIN, "");
    assert!(reg(&packed(&good, &sign(&k, &good, &c))).is_ok());
    assert_eq!(reg(&packed(&good, &sign(&key(2), &good, &c))), Err(Refused::Signature));
    for bad in [
        [none(&good), vec![0]].concat(),
        [b"\xa3\x63fmt\x64none\x63fmt\x64none\x68authData".as_slice(), &cbor_bytes(&good)].concat(),
        [b"\xa2\x63fmt\x64none\x68authData".as_slice(), &cbor_bytes(&good)].concat(),
        [b"\xa3\x63fmt\x66packed\x67attStmt\xa0\x68authData".as_slice(), &cbor_bytes(&good)].concat(),
        [b"\xa3\x63fmt\x64none\x67attStmt\xa2\x63alg\x26\x63sig\x41\0\x68authData".as_slice(), &cbor_bytes(&good)].concat(),
        [b"\xa3\x63fmt\x63tpm\x67attStmt\xa0\x68authData".as_slice(), &cbor_bytes(&good)].concat(),
        vec![],
    ] {
        assert_eq!(reg(&bad), Err(Refused::Attestation));
    }
    assert_eq!(reg(&[0; MAX_ATTESTATION + 1]), Err(Refused::TooLong));
    assert_eq!(reg(&none(&auth(&rp(), UP | UV, 0, &[]))), Err(Refused::AuthData)); // no credential in it
    assert_eq!(reg(&none(&full(b"", &cose(&xy(&k))))), Err(Refused::AuthData));
    assert_eq!(reg(&none(&full(&[1; MAX_CREDENTIAL_ID], &cose(&xy(&k))))), Ok((xy(&k), MAX_CREDENTIAL_ID)));
    assert_eq!(reg(&none(&full(&[1; MAX_CREDENTIAL_ID + 1], &cose(&xy(&k))))), Err(Refused::AuthData));
    let mut off = xy(&k);
    off[63] ^= 1; // not on the curve
    assert_eq!(reg(&none(&full(ID, &cose(&off)))), Err(Refused::Key));
    assert_eq!(reg(&none(&full(ID, &cose(&[0; 64])))), Err(Refused::Key));
    let mut rs256 = cose(&xy(&k));
    rs256[4] = 0x27; // another algorithm
    assert_eq!(reg(&none(&full(ID, &rs256))), Err(Refused::Key));
}

#[test]
fn unusable_expectation() {
    let (k, c, a) = (key(1), get(""), auth(&rp(), UP | UV, 6, &[]));
    let r = |f: fn(&mut Expect)| verify_sign_in(&stored(&k), ID, &c, &a, &sign(&k, &a, &c), &with(f));
    assert_eq!(r(|e| e.challenge = &[]), Err(Refused::Caller));
    assert_eq!(r(|e| e.challenge = &[7; 15]), Err(Refused::Caller));
    assert_eq!(r(|e| e.origin = "http://hookprobe.example"), Err(Refused::Caller));
    assert_eq!(r(|e| e.origin = "https://"), Err(Refused::Caller));
}

/// Every single changed bit and every cut in any part of a sign-in is refused.
#[test]
fn every_changed_bit_and_every_cut() {
    let (k, c, a) = (key(1), get(""), auth(&rp(), UP | UV, 6, &[]));
    let s = sign(&k, &a, &c);
    let e = with(|_| ());
    let check = |c: &[u8], a: &[u8], s: &[u8]| verify_sign_in(&stored(&k), ID, c, a, s, &e).is_ok();
    assert!(check(&c, &a, &s));
    let parts = [c.clone(), a.clone(), s.clone()];
    let mut n = 0;
    for part in 0..3 {
        for i in 0..parts[part].len() {
            let mut p = parts.clone();
            p[part].truncate(i);
            assert!(!check(&p[0], &p[1], &p[2]), "cut {part} at {i}");
            for bit in 0..8 {
                let mut p = parts.clone();
                p[part][i] ^= 1 << bit;
                assert!(!check(&p[0], &p[1], &p[2]), "part {part} byte {i} bit {bit}");
                n += 1;
            }
        }
        let mut p = parts.clone();
        p[part].push(b'x');
        assert!(!check(&p[0], &p[1], &p[2]), "one byte more in {part}");
    }
    assert!(n > 1500);
}

/// Damaged input of any kind: an answer, never a crash, and never a sign-in that differs from the honest one.
#[test]
fn random_damage() {
    let (k, c, a) = (key(1), get(r#","n":[1,{"a":null}]"#), auth(&rp(), UP | UV | ED, 6, b"\xa1\x6bcredProtect\x02"));
    let (s, e) = (sign(&k, &a, &c), with(|_| ()));
    let att = none(&auth(&rp(), UP | UV | AT | ED, 0, &[&attested(ID, &cose(&xy(&k)))[..], b"\xa1\x61a\x02"].concat()));
    let cr = client("webauthn.create", &CH, ORIGIN, r#","x":"\u00e9""#);
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut rnd = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 16) as usize % n.max(1)
    };
    for _ in 0..30_000 {
        let mut p = [c.clone(), a.clone(), s.clone(), cr.clone(), att.clone()];
        for _ in 0..=rnd(3) {
            let v = &mut p[rnd(5)];
            let i = rnd(v.len());
            match rnd(4) {
                0 if !v.is_empty() => v[i] = rnd(256) as u8,
                1 if !v.is_empty() => { v.remove(i); }
                2 => v.insert(i, rnd(256) as u8),
                _ => v.truncate(i),
            }
        }
        if verify_sign_in(&stored(&k), ID, &p[0], &p[1], &p[2], &e).is_ok() {
            assert!(p[0] == c && p[1] == a && p[2] == s);
        }
        if let Ok(r) = verify_registration(&p[3], &p[4], &e) {
            assert!(!r.credential.id.is_empty() && r.credential.id.len() <= MAX_CREDENTIAL_ID && r.user_verified);
        }
    }
}
