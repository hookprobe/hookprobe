// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A program's web page: everything a program or a visitor could get wrong on purpose.
extern crate std;
use super::*;
use std::string::{String, ToString};
use std::vec::Vec;

fn name(n: &str) -> [u8; 16] {
    let mut x = [0; 16];
    x[..n.len()].copy_from_slice(n.as_bytes());
    x
}
fn said(status: u8, kind: u8, len: u32, body: &[u8]) -> Vec<u8> {
    let mut v = std::vec![status, kind, 0, 0];
    v.extend(len.to_le_bytes());
    v.extend(body);
    v
}
const T: &str = "00112233445566778899aabbccddeeff";

#[test]
fn a_request_goes_over_whole_or_not_at_all() {
    let mut o = [0u8; 40];
    for (post, q, body) in [(false, "", &b""[..]), (false, "a=1", b""), (true, "", b"x=2"), (true, "a=1&b", b"\0\xff")] {
        let n = ask(post, "/list", q, body, &mut o).unwrap();
        let path = if q.is_empty() { "/list".to_string() } else { std::format!("/list?{q}") };
        assert_eq!(asked(&o[..n]), Some((if post { POST } else { GET }, &path[..], body)));
        // a program that reads less or more than was sent notices
        assert_eq!(asked(&o[..n - 1]), None);
        assert_eq!(asked(&o[..n + 1]), None);
        assert_eq!(ask(post, "/list", q, body, &mut [0; 40][..n - 1]), None);
    }
    assert_eq!(ask(false, &"/".repeat(70_000), "", b"", &mut std::vec![0; 80_000]), None);
}

#[test]
fn the_program_says_only_what_the_two_lists_have() {
    let good = said(0, 0, 5, b"hello");
    let (a, body) = Answer::read(&good, false, 1024).unwrap();
    assert_eq!((a.status.0, a.kind, a.len, body), (200, TYPES[0], 5, &b"hello"[..]));
    for (bad, more) in [
        (said(STATUS.len() as u8, 0, 5, b"hello"), false),
        (said(0, TYPES.len() as u8, 5, b"hello"), false),
        (said(0, 0, 4, b"hello"), false),
        (said(0, 0, 6, b"hello"), false),
        (said(0, 0, 5, b"hello"), true),
        (said(0, 0, 1025, b"hello"), true),
        (said(0, 0, u32::MAX, b""), true),
        (std::vec![0, 0, 1, 0, 0, 0, 0, 0], false),
        (good[..7].to_vec(), false),
    ] {
        assert_eq!(Answer::read(&bad, more, 1024), None, "{bad:?} {more}");
    }
    assert!(STATUS.iter().all(|s| !(300..400).contains(&s.0)), "no redirect");
}

#[test]
fn a_status_keeps_its_place_for_ever() {
    // a program that was built says a number, not a status: what 0 to 7 mean must never change
    let places: std::vec::Vec<u16> = STATUS.iter().map(|s| s.0).collect();
    assert_eq!(places, [200, 400, 403, 404, 405, 409, 413, 500, 201, 429, 503]);
    let words = ["OK", "Bad Request", "Forbidden", "Not Found", "Method Not Allowed", "Conflict", "Content Too Large", "Internal Server Error", "Created", "Too Many Requests", "Service Unavailable"];
    assert_eq!(STATUS.map(|s| s.1), words);
    for (place, (status, words)) in STATUS.iter().enumerate() {
        let (a, _) = Answer::read(&said(place as u8, 0, 2, b"ok"), false, 1024).unwrap();
        assert_eq!(a.status, (*status, *words));
        let mut out = [0; HEAD_MAX];
        let n = head(&a, "heqk.example", "shop", &[7; 16], &mut out).unwrap();
        let first = std::format!("HTTP/1.1 {status} {words}\r\n");
        assert!(out[..n].starts_with(first.as_bytes()), "{status}");
        assert!(!words.is_empty() && words.is_ascii() && STATUS.iter().filter(|s| s.0 == *status).count() == 1);
    }
}

#[test]
fn the_length_that_was_said_is_the_length_that_comes() {
    let first = said(0, 3, 10, b"abcd");
    let (a, _) = Answer::read(&first, true, 10).unwrap();
    let mut b = a;
    assert!(b.piece(b"efgh", true) && b.piece(b"ij", false));
    assert!(!a.clone().piece(b"efghijk", true), "too much");
    assert!(!a.clone().piece(b"efghij", true), "says there is more");
    assert!(!a.clone().piece(b"efg", false), "stops early");
}

#[test]
fn an_address_is_read_one_way_only() {
    let whole = std::format!("/app/pages/{T}/list/2");
    let (n, t, p) = address(&whole).unwrap();
    assert_eq!((n, t[0], t[15], p), (name("pages"), 0, 0xff, "/list/2"));
    assert_eq!(address(&std::format!("/app/pages/{T}/")).unwrap().2, "/");
    assert_eq!(address(&std::format!("/app/pages/{T}//../api")).unwrap().2, "//../api", "the program's own matter");
    for bad in [
        std::format!("/app/pages/{T}"),
        std::format!("/app/pages/{}/", &T[1..]),
        std::format!("/app/pages/{T}0/"),
        std::format!("/app/pages/{}/", T.to_uppercase()),
        std::format!("/app/pages/+{}/", &T[1..]),
        std::format!("/app/Pages/{T}/"),
        std::format!("/app//{T}/"),
        std::format!("/app/a-name-of-sixteen/{T}/"),
        std::format!("/app/a-name-of-16-byt/{T}/"),
        std::format!("/app/../{T}/"),
        std::format!("/app/p%61ges/{T}/"),
        std::format!("/apps/pages/{T}/"),
        String::from("/app/"),
        String::from("/app/pages/"),
    ] {
        assert_eq!(address(&bad), None, "{bad}");
    }
}

#[test]
fn the_browsers_mark_is_read_once_and_only_from_the_head() {
    let r = |h: &str| std::format!("GET / HTTP/1.1\r\nHost: a\r\n{h}\r\nSec-Fetch-Dest: iframe");
    assert_eq!(dest(r("sec-fetch-dest:  iframe \r\n").as_bytes()), "iframe");
    for none in ["", "X: Sec-Fetch-Dest: iframe\r\n", "Sec-Fetch-Dest: iframe\r\nSec-Fetch-Dest: iframe\r\n", "X: \u{fffd}\r\n"] {
        assert_eq!(dest(r(none).as_bytes()), "", "{none}");
    }
    assert_eq!(dest(b"\xff\r\nSec-Fetch-Dest: iframe\r\n\r\n"), "");
}

#[test]
fn only_the_frame_gets_an_answer() {
    assert!(["iframe", "script", "style", "image", "empty"].iter().all(|d| in_the_frame(d)));
    assert!(["", "document", "frame", "object", "embed", "worker", "serviceworker", "iframe, document"].iter().all(|d| !in_the_frame(d)));
}

#[test]
fn the_kernel_writes_every_line_of_the_head() {
    let first = said(3, 0, 5, b"hello");
    let (a, _) = Answer::read(&first, false, 10).unwrap();
    let mut o = [0u8; HEAD_MAX];
    let t = address(&std::format!("/app/pages/{T}/")).unwrap().1;
    let n = head(&a, "10.99.0.1", "pages", &t, &mut o).unwrap();
    let h = core::str::from_utf8(&o[..n]).unwrap();
    assert!(h.starts_with("HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 5\r\n") && h.ends_with("\r\n\r\n"));
    let csp = h.split("\r\n").find_map(|l| l.strip_prefix("Content-Security-Policy: ")).unwrap();
    assert!(csp.starts_with("sandbox allow-scripts allow-forms; default-src https://") && !h.contains("allow-same-origin") && !h.contains("'self'"));
    // every place it may load from or send to is its own address
    let here = std::format!("https://10.99.0.1/app/pages/{T}/");
    let own = csp.split("; ").filter(|d| d.contains("https://") && !d.starts_with("frame-ancestors"));
    assert_eq!((own.clone().count(), own.clone().all(|d| d.split(' ').nth(1) == Some(&here[..]) && d.matches("https://").count() == 1)), (2, true));
    assert!(csp.contains("; object-src 'none'; child-src 'none'; ") && csp.ends_with("frame-ancestors https://10.99.0.1") && h.contains("Referrer-Policy: no-referrer\r\n") && h.contains("Access-Control-Allow-Origin: null\r\n"));
    assert!(!h.to_lowercase().contains("set-cookie") && !h.to_lowercase().contains("location") && !h.to_lowercase().contains("allow-credentials"));
    assert_eq!(head(&a, "10.99.0.1", "pages", &t, &mut o[..n - 1]), None);
    // the longest that can be asked for still fits where the caller keeps it
    assert!(head(&a, &"h".repeat(64), "a-name-of-15-by", &t, &mut o).is_some());
}

#[test]
fn a_ticket_is_for_one_program_and_one_sign_in() {
    let mut k = Tickets::<3>::new();
    let (a, b, ana, bob) = (name("a"), name("b"), [1; 16], [2; 16]);
    assert_eq!(k.whose(&a, &[0; 16]), None);
    assert_eq!((k.open(&a, &ana, [10; 16]), k.open(&a, &ana, [11; 16])), ([10; 16], [10; 16]), "a second window");
    assert_eq!((k.open(&a, &bob, [12; 16]), k.open(&b, &ana, [13; 16])), ([12; 16], [13; 16]));
    assert_eq!((k.whose(&a, &[10; 16]), k.whose(&a, &[12; 16]), k.whose(&b, &[13; 16])), (Some(ana), Some(bob), Some(ana)));
    assert_eq!((k.whose(&b, &[10; 16]), k.whose(&a, &[11; 16])), (None, None), "another program, and one that was never given");
    let mut near = [10; 16];
    near[15] ^= 1;
    assert_eq!(k.whose(&a, &near), None);
    // full: the oldest ends
    assert_eq!(k.open(&b, &bob, [14; 16]), [14; 16]);
    assert_eq!((k.whose(&a, &[10; 16]), k.whose(&a, &[12; 16])), (None, Some(bob)));
    k.signed_out(&bob);
    assert_eq!((k.whose(&a, &[12; 16]), k.whose(&b, &[14; 16]), k.whose(&b, &[13; 16])), (None, None, Some(ana)));
    k.stopped(&b);
    assert_eq!(k.whose(&b, &[13; 16]), None);
}
