// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Compared with what OpenSSL 3 made for the same key and names (`tests/data`, made once; the private key was not kept).
use heqk_certreq::*;

const REQUEST: &[u8] = include_bytes!("data/openssl.csr");
const TEXT: &str = include_str!("data/openssl-request.txt");
const CERTIFICATE: &[u8] = include_bytes!("data/openssl.crt");
const ISSUED: &str = include_str!("data/openssl-certificate.txt");
const RSA: &[u8] = include_bytes!("data/rsa.crt");
const PUBLIC: &[u8; 65] = include_bytes!("data/openssl.pub");
const LONG: &str = "a-name-that-makes-the-list-of-names-longer-than-127-characters.example.org";
const NAMES: [&str; 4] = ["example.org", "*.example.org", LONG, "www.example.org"];

/// One element and what follows it. DER allows only the shortest form of a length.
fn one(b: &[u8]) -> (&[u8], &[u8]) {
    let (head, n, least) = match b[1] {
        0x81 => (3, b[2] as usize, 0x80),
        0x82 => (4, (b[2] as usize) << 8 | b[3] as usize, 0x100),
        n => (2, n as usize, 0),
    };
    assert!(b[1] <= 0x82 && b[1] != 0x80 && n >= least, "length not in its shortest form");
    b.split_at(head + n)
}

/// Reads every layer; panics at a length that is wrong or not in its shortest form.
fn walk(mut b: &[u8]) {
    while !b.is_empty() {
        let (first, rest) = one(b);
        let head = match first[1] {
            0x81 => 3,
            0x82 => 4,
            _ => 2,
        };
        if matches!(first[0], 0x30 | 0x31 | 0xa0 | 4) {
            walk(&first[head..]);
        }
        b = rest;
    }
}

/// r and s out of the signature at the end of OpenSSL's request, and the part that was signed.
fn openssl() -> (&'static [u8], [u8; 64]) {
    let (signed, rest) = one(&REQUEST[4..]);
    let bits = one(rest).1;
    let mut numbers = &bits[5..];
    let mut out = [0; 64];
    for half in 0..2 {
        let (n, rest) = one(numbers);
        let n = &n[2..];
        let n = &n[n.len().saturating_sub(32)..];
        out[32 * half + 32 - n.len()..32 * half + 32].copy_from_slice(n);
        numbers = rest;
    }
    (signed, out)
}

fn make(names: &[&str], signature: [u8; 64]) -> Option<Vec<u8>> {
    request(names, PUBLIC, |_| Some(signature), &mut [0; OUT]).map(<[u8]>::to_vec)
}

#[test]
fn the_same_bytes_as_openssl() {
    let (signed, signature) = openssl();
    let mut out = [0; OUT];
    let ours = request(&NAMES, PUBLIC, |b| (b == signed).then_some(signature), &mut out).expect("OpenSSL signed other bytes");
    assert_eq!(ours, REQUEST);
    assert_eq!(pem(ours, &mut [0; PEM_OUT]), Some(TEXT));
}

#[test]
fn text_for_every_length_of_the_last_line() {
    // RFC 4648, section 10, and a full line of 48 bytes
    for (bytes, text) in [("", ""), ("f", "Zg==\n"), ("fo", "Zm8=\n"), ("foo", "Zm9v\n"), ("foob", "Zm9vYg==\n")] {
        let whole = format!("-----BEGIN CERTIFICATE REQUEST-----\n{text}-----END CERTIFICATE REQUEST-----\n");
        assert_eq!(pem(bytes.as_bytes(), &mut [0; PEM_OUT]), Some(&whole[..]));
    }
    let two = pem(&[0xff; 49], &mut [0; PEM_OUT]).unwrap().to_string();
    assert_eq!(two.lines().nth(1), Some(&"/".repeat(64)[..]));
    assert_eq!(two.lines().nth(2), Some("/w=="));
    assert!(pem(&[0; OUT], &mut [0; PEM_OUT]).is_some(), "the largest request has room");
    assert_eq!(pem(&[0; 2 * OUT], &mut [0; PEM_OUT]), None);
}

#[test]
fn the_numbers_of_a_signature_are_in_their_shortest_form() {
    let mut s = [0x11; 64];
    let end = |s| make(&NAMES[..1], s).map(|r| r[r.len() - 24..].to_vec());
    s[32..].fill(0);
    assert_eq!(end(s), None, "zero is not a signature");
    s[63] = 0x7f;
    assert_eq!(end(s).unwrap()[21..], [2, 1, 0x7f]);
    s[63] = 0x80;
    assert_eq!(end(s).unwrap()[20..], [2, 2, 0, 0x80]);
    s[62] = 1;
    s[63] = 0;
    assert_eq!(end(s).unwrap()[20..], [2, 2, 1, 0]);
    s[..32].fill(0);
    assert_eq!(end(s), None);
}

#[test]
fn only_names_that_a_public_machine_can_have() {
    for good in ["example.org", "*.example.org", "a.b", "x-1.example.org", "1.example.org", LONG] {
        assert!(is_name(good), "{good}");
    }
    let part = "a".repeat(63);
    let longest = format!("{part}.{part}.{part}.{}", "a".repeat(61));
    assert_eq!(longest.len(), 253);
    assert!(is_name(&longest));
    for bad in [
        "", "localhost", "*", "*.", "*.org", ".example.org", "example.org.", "a..b", "-a.org", "a-.org", "Example.org", "a_b.org", "a b.org",
        "a.*.org", "**.example.org", "www*.example.org", "ex\u{e4}mple.org", "a\0.org", "a,DNS:b.org", &format!("{part}a.org"), &format!("{longest}a"),
    ] {
        assert!(!is_name(bad), "{bad}");
    }
}

#[test]
fn what_gives_no_request() {
    let sig = [1; 64];
    assert!(make(&NAMES, sig).is_some());
    assert_eq!(make(&[], sig), None);
    assert_eq!(make(&["example.org", "bad name"], sig), None);
    assert_eq!(make(&["a.b"; NAMES_MAX + 1], sig), None);
    assert!(make(&["a.b"; NAMES_MAX], sig).is_some());
    // the first name is also the subject, with its own limit
    let of = |n: usize| format!("{}.{}", "a".repeat(40), "b".repeat(n - 41));
    assert!(make(&[&of(FIRST_MAX)], sig).is_some());
    assert_eq!(make(&[&of(FIRST_MAX + 1)], sig), None);
    assert!(make(&["a.b", &of(FIRST_MAX + 1)], sig).is_some());
    // more names than fit: told, not cut
    let part = "a".repeat(63);
    let long = format!("{part}.{part}.{part}.{}", "a".repeat(61));
    assert_eq!(make(&["a.b", &long, &long, &long, &long, &long, &long, &long], sig), None);
    // a compressed key, and no signature
    let mut key = *PUBLIC;
    key[0] = 2;
    assert_eq!(request(&NAMES, &key, |_| Some(sig), &mut [0; OUT]), None);
    assert_eq!(request(&NAMES, PUBLIC, |_| None, &mut [0; OUT]), None);
}

#[test]
fn every_length_of_the_list_is_written_right() {
    // one name of every length: the lengths around 127 and 255 change their form
    for n in 3..=200 {
        let name = (0..n).map(|i| if i % 60 == 1 { '.' } else { 'a' }).collect::<String>();
        let name = if name.ends_with('.') { format!("{name}a") } else { name };
        let r = make(&["a.b", &name], [1; 64]).unwrap();
        walk(&r);
        let (all, rest) = one(&r);
        assert!(rest.is_empty());
        let head = if r[1] == 0x82 { 4 } else if r[1] == 0x81 { 3 } else { 2 };
        let (signed, rest) = one(&all[head..]);
        let (kind, bits) = one(rest);
        assert_eq!((kind.len(), one(bits).1.len()), (12, 0), "{n}");
        assert!(signed.ends_with(name.as_bytes()));
    }
}

#[test]
fn the_key_of_a_certificate() {
    assert_eq!(key_of(CERTIFICATE), Some(PUBLIC));
    assert_eq!(key_of(RSA), None, "another kind of key");
    assert_eq!(key_of(REQUEST), None, "a request is not a certificate");
    for n in 0..CERTIFICATE.len() {
        assert_eq!(key_of(&CERTIFICATE[..n]), None, "cut after {n}");
    }
    assert_eq!(key_of(&[CERTIFICATE, &[0]].concat()), None, "something behind it");
    // One byte changed anywhere never gives a key that is not in the file, and never a panic.
    for i in 0..CERTIFICATE.len() {
        for bit in 0..8 {
            let mut c = CERTIFICATE.to_vec();
            c[i] ^= 1 << bit;
            if let Some(k) = key_of(&c) {
                assert!(c.windows(65).any(|w| w == k) && k[0] == 4);
            }
        }
    }
}

#[test]
fn the_certificate_that_comes_back() {
    let read = |text: &str, key: &[u8; 65]| accept(text, key, &mut [0; CERTIFICATE_MAX]).map(<[u8]>::to_vec);
    let whole = |c: Option<Vec<u8>>| c.as_deref() == Some(CERTIFICATE);
    assert!(whole(read(ISSUED, PUBLIC)));
    // pasted by hand: Windows line ends, no line ends, spaces, words around it, the authority's own certificate behind it
    assert!(whole(read(&ISSUED.replace('\n', "\r\n"), PUBLIC)));
    assert!(whole(read(&ISSUED.replace('\n', " "), PUBLIC)));
    assert!(whole(read(&format!("Your certificate:\n{ISSUED}\n{ISSUED}"), PUBLIC)));
    // made for another key
    let mut other = *PUBLIC;
    other[64] ^= 1;
    assert_eq!(read(ISSUED, &other), None);
    // not whole, or something that does not belong there
    let at = ISSUED.find('\n').unwrap() + 1;
    for wrong in ["A", "AA", "AAA", "AAAA", "!", "-", "_", "=", "==", "\u{e4}", "\0"] {
        let mut t = ISSUED.to_string();
        t.insert_str(at, wrong);
        assert_eq!(read(&t, PUBLIC), None, "{wrong:?}");
    }
    assert_eq!(read(&ISSUED.replace("-----END", "=-----END"), PUBLIC), None);
    assert_eq!(read(&ISSUED.replace("-----END", "====-----END"), PUBLIC), None);
    assert_eq!(read(&ISSUED.replace("END", "ENDE"), PUBLIC), None);
    assert_eq!(read(&ISSUED[..ISSUED.len() / 2], PUBLIC), None);
    assert_eq!(read(TEXT, PUBLIC), None, "the request instead of the certificate");
    for text in ["", "-----BEGIN CERTIFICATE-----", "-----BEGIN CERTIFICATE----------END CERTIFICATE-----"] {
        assert_eq!(read(text, PUBLIC), None);
    }
    let much = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----", "A".repeat(8000));
    assert_eq!(read(&much, PUBLIC), None, "more than there is room for");
}

#[test]
fn all_three_endings_of_the_text() {
    // The same certificate with a longer signature: three lengths in a row end with no, one and two "=".
    let (inner, rest) = one(&CERTIFICATE[4..]);
    let mut seen = Vec::new();
    for more in 0..3 {
        let content = [inner, rest, &vec![0; more][..]].concat();
        let der = [&[0x30, 0x82, (content.len() >> 8) as u8, content.len() as u8], &content[..]].concat();
        // `pem` writes the same letters, only between other words
        let text = pem(&der, &mut [0; PEM_OUT]).unwrap().replace("CERTIFICATE REQUEST", "CERTIFICATE");
        assert_eq!(accept(&text, PUBLIC, &mut [0; CERTIFICATE_MAX]), Some(&der[..]));
        seen.push(text.matches('=').count());
    }
    seen.sort_unstable();
    assert_eq!(seen, [0, 1, 2]);
}

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let n = content.len();
    let head = match n {
        0..=0x7f => vec![tag, n as u8],
        0x80..=0xff => vec![tag, 0x81, n as u8],
        _ => vec![tag, 0x82, (n >> 8) as u8, n as u8],
    };
    [head, content].concat()
}

/// A certificate with nothing in it but what `key_of` looks at. `change` is given each part by name before it is put in.
fn by_hand(change: impl Fn(&str, Vec<u8>) -> Vec<u8>) -> Vec<u8> {
    let bits = change("bits", der(3, &[&[0], PUBLIC]));
    let kind = change("kind", CERTIFICATE[CERTIFICATE.windows(65).position(|w| w == PUBLIC).unwrap() - 24..][..21].to_vec());
    let parts = [
        change("version", der(0xa0, &[&[2, 1, 2]])),
        change("serial", vec![2, 1, 7]),
        change("algorithm", der(0x30, &[])),
        change("issuer", der(0x30, &[&[5; 0x90]])), // longer than 127, shorter than 256
        change("validity", der(0x30, &[])),
        change("subject", der(0x30, &[])),
        change("key", der(0x30, &[&kind, &bits, &change("after bits", vec![])])),
    ];
    let inner = change("inner", der(0x30, &[&parts.concat()]));
    change("all", der(0x30, &[&inner]))
}

#[test]
fn every_part_of_a_certificate_has_its_kind() {
    assert_eq!(key_of(&by_hand(|_, part| part)), Some(PUBLIC));
    assert_eq!(key_of(&by_hand(|name, part| if name == "version" { vec![] } else { part })), Some(PUBLIC), "version 1 names none");
    assert_eq!(key_of(&by_hand(|name, part| if name == "after bits" { vec![5, 0] } else { part })), None);
    for wrong in ["bits", "serial", "algorithm", "issuer", "validity", "subject", "key", "inner", "all"] {
        let changed = by_hand(|name, mut part| {
            if name == wrong {
                part[0] ^= 1;
            }
            part
        });
        assert_eq!(key_of(&changed), None, "{wrong}");
    }
}

#[test]
fn text_that_would_read_the_same_but_is_not_right() {
    let as_text = |der: &[u8]| pem(der, &mut [0; PEM_OUT]).unwrap().replace("CERTIFICATE REQUEST", "CERTIFICATE");
    let read = |text: &str| accept(text, PUBLIC, &mut [0; CERTIFICATE_MAX]).map(<[u8]>::to_vec);
    // three lengths in a row, ending in a zero byte: with "AA==", "AAA=" or without "="
    for more in 1..4 {
        let whole = by_hand(|name, part| if name == "issuer" { der(0x30, &[&vec![5; 0x90 + more]]) } else { part });
        let zero = der(0x30, &[&whole[3..], &[4, 1, 0]]);
        let zero = if whole[1] == 0x82 { der(0x30, &[&whole[4..], &[4, 1, 0]]) } else { zero };
        let text = as_text(&zero);
        assert_eq!(read(&text), Some(zero), "{more}");
        let (first, body) = text.split_once('\n').unwrap();
        assert_eq!(read(&format!("{first}\n{}", body.replacen('A', "!", 1))), None, "a letter that is none, in place of a zero");
        match text.matches('=').count() {
            0 => assert_eq!(read(&text.replace("\n-----END", "A===\n-----END")), None, "three signs stand for nothing"),
            2 => {
                assert!(text.contains("AA==\n"));
                assert_eq!(read(&text.replace("AA==\n", "A=A=\n")), None, "a letter behind the sign for the end");
            }
            _ => {}
        }
    }
    assert_eq!(CERTIFICATE_MAX, 4096 - 12, "the file on the device: 8 for its name, 2 for the number, 2 for the length");
}
