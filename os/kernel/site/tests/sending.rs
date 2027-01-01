// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A page on its way to a visitor, and which website a request asks for.
use heqk_site::{host, sending::Sending, Site, HEAD_MAX};
use sha2::{Digest, Sha256};

const GENERATION: u64 = 7;

/// Two pages, by hand from the table in the crate's description.
fn package() -> Vec<u8> {
    let pages: [(&str, Vec<u8>); 2] = [("/404.html", b"not here".to_vec()), ("/index.html", (0..3000u32).map(|i| (i * 7) as u8).collect())];
    let (mut table, mut text, mut all) = (vec![], vec![], vec![]);
    for (path, body) in &pages {
        table.extend((text.len() as u32).to_le_bytes());
        table.extend((path.len() as u16).to_le_bytes());
        text.extend(path.as_bytes());
        table.extend([0, 0, 1, 0, 0, 0]);
        table.extend((all.len() as u32).to_le_bytes());
        table.extend((body.len() as u32).to_le_bytes());
        all.extend(body);
        table.extend([0; 12]);
        table.extend(Sha256::digest(body));
    }
    let mut p = b"HQSITE1\0".to_vec();
    p.extend(GENERATION.to_le_bytes());
    p.extend(((64 + table.len() + text.len() + all.len()) as u64).to_le_bytes());
    p.extend(2u32.to_le_bytes());
    p.extend((text.len() as u32).to_le_bytes());
    p.extend([0; 32]);
    [p, table, text, all].concat()
}

/// Sends the page at `from` in pieces of at most `room` bytes. `None`: it was broken off. Always with what had gone out by then.
fn sent(disk: &[u8], s: &mut Sending, room: usize) -> (bool, Vec<u8>) {
    let mut out = vec![];
    while let Some((at, n)) = s.next(room) {
        assert!(n > 0 && n <= room);
        if !s.pass(&disk[at..at + n]) {
            return (false, out);
        }
        out.extend(&disk[at..at + n]);
    }
    (true, out)
}

#[test]
fn a_page_goes_out_whole_in_pieces_of_any_size() {
    let p = package();
    let site = Site::open(&p[..heqk_site::front(&p).unwrap()]).unwrap();
    for i in 0..2 {
        let page = site.page(i).unwrap();
        for room in [1, 7, 512, 2999, 3000, 3001] {
            let mut s = Sending::new(&site, page.at, page.len).unwrap();
            assert_eq!(sent(&p, &mut s, room), (true, p[page.at..page.at + page.len].to_vec()), "{room}");
            assert!(s.next(room).is_none() && !s.pass(b"x"), "nothing after the end");
        }
    }
}

#[test]
fn a_page_that_changed_on_the_disk_never_arrives_whole() {
    let p = package();
    let site = Site::open(&p[..heqk_site::front(&p).unwrap()]).unwrap();
    let page = site.find("/index.html").unwrap();
    for at in (0..page.len).step_by(97).chain([page.len - 1]) {
        let mut disk = p.clone();
        disk[page.at + at] ^= 0x10;
        for room in [1000, 1024, 5000] {
            let mut s = Sending::new(&site, page.at, page.len).unwrap();
            let (whole, out) = sent(&disk, &mut s, room);
            assert!(!whole && out.len() < page.len && page.len - out.len() <= room, "{at} {room}");
            assert!(s.next(room).is_some(), "broken off is not finished");
            if room >= page.len {
                assert!(out.is_empty(), "one piece: not a byte of it");
            }
        }
    }
}

#[test]
fn only_a_whole_page_is_sent() {
    let p = package();
    let front = heqk_site::front(&p).unwrap();
    let site = Site::open(&p[..front]).unwrap();
    let (a, b) = (site.page(0).unwrap(), site.page(1).unwrap());
    for (from, bytes) in [(a.at, a.len - 1), (a.at, a.len + 1), (a.at + 1, a.len - 1), (a.at, a.len + b.len), (b.at, a.len), (0, front), (a.at, 0), (p.len(), 0), (usize::MAX, 1)] {
        assert!(Sending::new(&site, from, bytes).is_none(), "{from} {bytes}");
    }
    // more than was asked for is never taken, and nothing at all is no progress
    let mut s = Sending::new(&site, a.at, a.len).unwrap();
    assert!(!s.pass(&p[a.at..a.at + a.len + 1]) && s.pass(b"") && s.next(100) == Some((a.at, a.len)));
}

#[test]
fn which_website_a_request_asks_for() {
    let ask = |lines: &str| host(format!("GET / HTTP/1.1\r\n{lines}\r\n").as_bytes()).map(str::to_owned);
    for (lines, name) in [
        ("Host: example.org\r\n", "example.org"), ("hOsT:example.org:443\r\nA: b\r\n", "example.org"), ("A: b\r\nHost:  Example.Org \r\n", "Example.Org"),
        ("Host: example.org:\r\n", "example.org"), ("Host: example.org:4x\r\n", "example.org:4x"), ("Host: [::1]:443\r\n", "[::1]"), ("Host: \r\n", ""),
    ] {
        assert_eq!(ask(lines).as_deref(), Some(name), "{lines}");
    }
    for lines in ["", "A: b\r\n", "Host: a\r\nHost: a\r\n", "Host: a\r\nHost: b\r\n", "Host: a\r\nTransfer-Encoding: chunked\r\n", "Host : a\r\n", "Host: a\x01b\r\n"] {
        assert_eq!(ask(lines), None, "{lines}");
    }
    assert_eq!(host(b"GET / HTTP/1.1\r\nHost: a\r\n"), None, "not complete");
    assert_eq!(host(b"GET / HTTP/1.0\r\n\r\n"), None, "none named");
    let long = format!("GET / HTTP/1.1\r\nHost: a\r\nA: {}\r\n\r\n", "b".repeat(HEAD_MAX));
    assert_eq!(host(long.as_bytes()), None, "too long");
}
