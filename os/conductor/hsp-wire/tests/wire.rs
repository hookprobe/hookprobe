// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The HSP control-message encoding (`hsp_wire`): RFC 8949's own examples, everything the profile refuses, the
//! writer, and arbitrary input.
use hsp_wire::{validate, Error, Item, Limits, Reader, Writer};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn items(msg: &[u8]) -> Vec<Item<'_>> {
    let mut r = Reader::new(msg, &Limits::CONTROL).unwrap();
    let mut v = vec![];
    while let Some(i) = r.next_item() {
        v.push(i);
    }
    v
}

/// Examples of RFC 8949 Appendix A that are in the profile (and deterministic).
#[test]
fn the_rfc_examples_in_the_profile_are_read_as_the_rfc_says() {
    let cases: Vec<(&str, Vec<Item>)> = vec![
        ("00", vec![Item::Uint(0)]),
        ("17", vec![Item::Uint(23)]),
        ("1818", vec![Item::Uint(24)]),
        ("1864", vec![Item::Uint(100)]),
        ("1903e8", vec![Item::Uint(1000)]),
        ("1a000f4240", vec![Item::Uint(1_000_000)]),
        ("1b000000e8d4a51000", vec![Item::Uint(1_000_000_000_000)]),
        ("1bffffffffffffffff", vec![Item::Uint(u64::MAX)]),
        ("20", vec![Item::Nint(0)]),
        ("29", vec![Item::Nint(9)]),
        ("3863", vec![Item::Nint(99)]),
        ("3903e7", vec![Item::Nint(999)]),
        ("f4", vec![Item::Bool(false)]),
        ("f5", vec![Item::Bool(true)]),
        ("f6", vec![Item::Null]),
        ("40", vec![Item::Bytes(&[])]),
        ("4401020304", vec![Item::Bytes(&[1, 2, 3, 4])]),
        ("60", vec![Item::Text("")]),
        ("6161", vec![Item::Text("a")]),
        ("6449455446", vec![Item::Text("IETF")]),
        ("62225c", vec![Item::Text("\"\\")]),
        ("62c3bc", vec![Item::Text("\u{00fc}")]),
        ("63e6b0b4", vec![Item::Text("\u{6c34}")]),
        ("80", vec![Item::Array(0)]),
        ("83010203", vec![Item::Array(3), Item::Uint(1), Item::Uint(2), Item::Uint(3)]),
        ("8301820203820405", vec![Item::Array(3), Item::Uint(1), Item::Array(2), Item::Uint(2), Item::Uint(3), Item::Array(2), Item::Uint(4), Item::Uint(5)]),
        ("a0", vec![Item::Map(0)]),
        ("a201020304", vec![Item::Map(2), Item::Uint(1), Item::Uint(2), Item::Uint(3), Item::Uint(4)]),
        ("a26161016162820203", vec![Item::Map(2), Item::Text("a"), Item::Uint(1), Item::Text("b"), Item::Array(2), Item::Uint(2), Item::Uint(3)]),
        ("826161a161626163", vec![Item::Array(2), Item::Text("a"), Item::Map(1), Item::Text("b"), Item::Text("c")]),
    ];
    for (h, want) in cases {
        assert_eq!(items(&hex(h)), want, "{h}");
    }
}

#[test]
fn everything_outside_the_profile_is_refused() {
    let c = Limits::CONTROL;
    let cases: &[(&str, Error)] = &[
        ("", Error::Truncated),
        ("1805", Error::NotShortest),           // 5 in two bytes
        ("190005", Error::NotShortest),
        ("1a0000ffff", Error::NotShortest),
        ("1b00000000ffffffff", Error::NotShortest),
        ("5f42010243030405ff", Error::Indefinite), // indefinite byte string
        ("9fff", Error::Indefinite),
        ("bfff", Error::Indefinite),
        ("c11a514b67b0", Error::Unsupported),   // a tag
        ("f93c00", Error::Unsupported),          // a half-precision float
        ("fb3ff199999999999a", Error::Unsupported),
        ("f7", Error::Unsupported),              // undefined
        ("f0", Error::Unsupported),              // simple value 16
        ("1c", Error::Unsupported),              // reserved additional information
        ("a203040102", Error::KeyOrder),         // {3:4, 1:2}
        ("a201020103", Error::KeyOrder),         // {1:2, 1:3}
        ("a2616201616102", Error::KeyOrder),     // {"b":1, "a":2}
        ("a1400a", Error::KeyType),              // a byte-string key
        ("a1800a", Error::KeyType),              // an array as a key
        ("a1f50a", Error::KeyType),              // true as a key
        ("62c328", Error::Utf8),
        ("0000", Error::Trailing),
        ("4401020", Error::Truncated),
        ("5a7fffffff00", Error::Truncated),      // a length far past the input: nothing is sized from it
        ("9b7fffffffffffffff", Error::Truncated),
        ("bb7fffffffffffffff", Error::Truncated),
        ("8201", Error::Truncated),
        ("a10a", Error::Truncated),
    ];
    for (h, want) in cases {
        let b = if h.len() % 2 == 1 { let mut s = h.to_string(); s.push('0'); hex(&s)[..h.len() / 2].to_vec() } else { hex(h) };
        assert_eq!(validate(&b, &c), Err(*want), "{h}");
    }
    // Text keys in the order of their encodings: the shorter key sorts first ("b" before "aa").
    assert_eq!(validate(&hex("a261620162616102"), &c), Ok(()));
    assert_eq!(validate(&hex("a262616101616202"), &c), Err(Error::KeyOrder));
}

#[test]
fn the_limits_hold() {
    let small = Limits { size: 8, depth: 2, items: 5 };
    assert_eq!(validate(&[0x40 | 9, 1, 2, 3, 4, 5, 6, 7, 8, 9], &small), Err(Error::TooLarge), "size");
    assert_eq!(validate(&hex("818180"), &small), Err(Error::TooDeep));
    assert_eq!(validate(&hex("8180"), &small), Ok(()));
    assert_eq!(validate(&hex("850102030405"), &small), Err(Error::TooLarge), "items");
    // Nesting to the profile's depth and one past it.
    let deep = |n: usize| { let mut v = vec![0x81u8; n]; v.push(0); v };
    assert_eq!(validate(&deep(8), &Limits::CONTROL), Ok(()));
    assert_eq!(validate(&deep(9), &Limits::CONTROL), Err(Error::TooDeep));
}

#[test]
fn the_writer_writes_the_profile_and_refuses_keys_out_of_order() {
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    w.map(3);
    w.uint(1);
    w.text("hsp");
    w.uint(2);
    w.array(2);
    w.nint(0);
    w.bytes(&[1, 2]);
    w.text("x");
    w.map(0);
    let out = w.finish().unwrap().to_vec();
    assert_eq!(out, hex("a301636873700282204201026178a0"));
    assert_eq!(validate(&out, &Limits::CONTROL), Ok(()));
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    w.map(2);
    w.uint(2);
    w.null();
    w.uint(1);
    w.null();
    assert_eq!(w.finish().err(), Some(Error::KeyOrder));
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    w.map(1);
    w.bytes(&[1]);
    assert_eq!(w.finish().err(), Some(Error::KeyType));
    let mut small = [0u8; 3];
    let mut w = Writer::new(&mut small);
    w.text("four");
    assert_eq!(w.finish().err(), Some(Error::Full));
    let mut buf = [0u8; 8];
    let mut w = Writer::new(&mut buf);
    w.array(2);
    w.uint(1);
    assert_eq!(w.finish().err(), Some(Error::Truncated), "an array left open");
}

/// Re-encode what a reader gives, with the writer: a deterministic message must come out byte for byte.
fn reencode(msg: &[u8]) -> Vec<u8> {
    let mut r = Reader::new(msg, &Limits::CONTROL).unwrap();
    let mut buf = vec![0u8; msg.len() + 16];
    let mut w = Writer::new(&mut buf);
    while let Some(i) = r.next_item() {
        match i {
            Item::Uint(v) => w.uint(v),
            Item::Nint(v) => w.nint(v),
            Item::Bytes(b) => w.bytes(b),
            Item::Text(s) => w.text(s),
            Item::Array(n) => w.array(n),
            Item::Map(n) => w.map(n),
            Item::Bool(b) => w.bool(b),
            Item::Null => w.null(),
        }
    }
    w.finish().unwrap().to_vec()
}

#[test]
fn arbitrary_input_never_panics_and_what_is_accepted_has_one_encoding() {
    let mut s = 0x9e37_79b9_7f4a_7c15u64;
    let mut rnd = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    let (mut accepted, mut total) = (0u64, 0u64);
    for round in 0..300_000u64 {
        let len = (rnd() % 24) as usize;
        // Bias towards bytes that start small items, so that some inputs are valid.
        let msg: Vec<u8> = (0..len).map(|_| { let r = rnd(); if round % 2 == 0 { [0x00, 0x01, 0x17, 0x18, 0x20, 0x41, 0x61, 0x62, 0x81, 0x82, 0xa1, 0xa2, 0xf4, 0xf6, 0x40, 0x60][(r % 16) as usize] } else { r as u8 } }).collect();
        total += 1;
        if validate(&msg, &Limits::CONTROL).is_ok() {
            accepted += 1;
            assert_eq!(reencode(&msg), msg, "{msg:02x?}");
            let mut r = Reader::new(&msg, &Limits::CONTROL).unwrap();
            assert!(r.skip().is_some() && r.next_item().is_none());
        }
    }
    println!("arbitrary input: {total} messages, {accepted} accepted, all re-encoded byte for byte, none panicked");
    assert!(accepted > 1000);
}
