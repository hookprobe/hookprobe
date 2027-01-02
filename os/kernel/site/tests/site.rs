// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The packages here are built by hand from the table in the crate's description, not by `sitepack`: two readings of one format.
use heqk_site::{answer, are_lines, front, is_address, is_path, Kind, Refusal, Site, HEAD_MAX, OUT, TYPES};
use sha2::{Digest, Sha256};

const LINES: &str = "X-Content-Type-Options: nosniff\r\nStrict-Transport-Security: max-age=1\r\n";

struct E<'a>(&'a str, u8, u8, u8, u8, &'a [u8]); // path, kind, gzip, type, lasting, page or address

fn package(lines: &str, entries: &[E]) -> Vec<u8> {
    package_with(lines, "", entries)
}

fn package_with(lines: &str, list: &str, entries: &[E]) -> Vec<u8> {
    package_for("", lines, list, entries)
}

fn package_for(names: &str, lines: &str, list: &str, entries: &[E]) -> Vec<u8> {
    package_two(names, lines, list, "", "", entries)
}

fn package_two(names: &str, lines: &str, list: &str, other_names: &str, other_lines: &str, entries: &[E]) -> Vec<u8> {
    let (mut table, mut text, mut pages) = (vec![], [lines, list, names, other_names, other_lines].concat().into_bytes(), vec![]);
    for E(path, kind, gzip, content, lasting, body) in entries {
        table.extend((text.len() as u32).to_le_bytes());
        table.extend((path.len() as u16).to_le_bytes());
        text.extend(path.as_bytes());
        table.extend([*kind, *gzip, *content, *lasting, 0, 0]);
        let place = if *kind == 0 { &mut pages } else { &mut text };
        table.extend((place.len() as u32).to_le_bytes());
        table.extend((body.len() as u32).to_le_bytes());
        place.extend(*body);
        table.extend([0; 12]);
        table.extend(if *kind == 0 { Sha256::digest(body).to_vec() } else { vec![0; 32] });
    }
    let mut p = b"HQSITE1\0".to_vec();
    p.extend(7u64.to_le_bytes());
    p.extend(((64 + table.len() + text.len() + pages.len()) as u64).to_le_bytes());
    p.extend((entries.len() as u32).to_le_bytes());
    p.extend((text.len() as u32).to_le_bytes());
    p.extend((lines.len() as u32).to_le_bytes());
    p.extend((list.len() as u32).to_le_bytes());
    for words in [names, other_names, other_lines] {
        p.extend((words.len() as u32).to_le_bytes());
    }
    p.extend([0; 12]);
    [p, table, text, pages].concat()
}

fn pages() -> Vec<E<'static>> {
    vec![
        E("/", 0, 1, 1, 0, b"<front, zipped>"),
        E("/404.html", 0, 0, 1, 0, b"nothing here"),
        E("/_astro/a.css", 0, 0, 2, 1, b"css"),
        E("/blog/", 0, 0, 1, 0, b"blog"),
        E("/caf\u{e9}", 0, 0, 6, 0, b"coffee"),
        E("/empty.txt", 0, 0, 6, 0, b""),
        E("/gone/", 1, 0, 0, 0, b"/blog/"),
        E("/lent/", 2, 0, 0, 0, b"/"),
        E("/new", 2, 0, 0, 0, b"https://example.org/new"),
        E("/old", 1, 0, 0, 0, b"/blog/"),
    ]
}

fn open(p: &[u8]) -> Result<Site<'_>, Refusal> {
    Site::open(front(p).and_then(|n| p.get(..n)).ok_or(Refusal::Shape)?)
}

struct Got {
    status: u16,
    head: String,
    body: Vec<u8>,
    keep: bool,
    used: usize,
}

fn ask_in(p: &[u8], request: &[u8]) -> Option<Got> {
    let mut out = [0; OUT];
    let a = answer(&open(p).unwrap(), request, &mut out)?;
    let head = String::from_utf8(out[..a.head].to_vec()).unwrap();
    assert!(head.starts_with(&format!("HTTP/1.1 {} ", a.status)) && head.ends_with("\r\n\r\n") && head.matches("\r\n\r\n").count() == 1, "{head}");
    assert!(head.contains(if a.keep { "\r\nConnection: keep-alive\r\n" } else { "\r\nConnection: close\r\n" }), "{head}");
    assert_eq!(head.matches("Content-Length").count(), usize::from(a.status != 304), "{head}");
    Some(Got { status: a.status, head, body: p[a.from..a.from + a.bytes].to_vec(), keep: a.keep, used: a.used })
}

fn ask(request: &str) -> Got {
    ask_in(&package(LINES, &pages()), request.as_bytes()).expect("an answer")
}

fn get(path: &str) -> Got {
    ask(&format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n"))
}

fn with(line: &str) -> Got {
    ask(&format!("GET / HTTP/1.1\r\nHost: x\r\n{line}\r\n\r\n"))
}

#[test]
fn a_page_is_its_own_bytes() {
    let g = get("/");
    assert_eq!((g.status, g.body.as_slice(), g.keep, g.used), (200, b"<front, zipped>".as_slice(), true, 27));
    for line in ["Content-Type: text/html; charset=utf-8", "Content-Length: 15", "Content-Encoding: gzip", "Vary: Accept-Encoding", "X-Content-Type-Options: nosniff",
        "Cache-Control: public, max-age=0, s-maxage=60, stale-while-revalidate=300"] {
        assert!(g.head.contains(&format!("\r\n{line}\r\n")), "{line} in {}", g.head);
    }
    let g = get("/_astro/a.css");
    assert!(g.head.contains("Cache-Control: public, max-age=31536000, immutable\r\n") && !g.head.contains("gzip") && !g.head.contains("Vary"), "{}", g.head);
    assert_eq!((get("/empty.txt").status, get("/empty.txt").body.len()), (200, 0));
    assert_eq!(get("/?utm_source=a&b=/c?d").status, 200);
}

#[test]
fn head_is_the_answer_without_the_page() {
    let (h, g) = (ask("HEAD /blog/ HTTP/1.1\r\nHost: x\r\n\r\n"), get("/blog/"));
    assert_eq!((h.status, h.head, h.body.len()), (200, g.head, 0));
}

#[test]
fn what_is_not_there() {
    let g = get("/nope");
    assert_eq!((g.status, g.body.as_slice(), g.keep), (404, b"nothing here".as_slice(), true));
    let bare = package("", &[E("/", 0, 0, 1, 0, b"x")]);
    let g = ask_in(&bare, b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert_eq!((g.status, g.body.len(), g.keep), (404, 0, true));
    for p in ["/../etc/passwd", "/blog/../", "/blog//", "//example.org", "/%2e%2e/", "/blog%2f..%2f", "/\\", "/Blog/"] {
        assert_eq!(get(p).status, 404, "{p}");
    }
    // the page for it is no answer that a visitor may keep as "not changed"
    assert_eq!(ask("GET /nope HTTP/1.1\r\nHost: x\r\nIf-None-Match: *\r\n\r\n").status, 404);
}

#[test]
fn one_page_has_one_path() {
    assert_eq!((get("/caf%C3%A9").status, get("/caf%c3%a9").status, get("/%62log/").status), (200, 200, 200));
    for bad in ["/%", "/%4", "/%zz", "/%00", "/%0d%0aX:1", "/%7f", "/%ff"] {
        assert_eq!((get(bad).status, get(bad).keep), (400, false), "{bad}");
    }
    assert_eq!((get(&format!("/{}", "a".repeat(511))).status, get(&format!("/{}", "a".repeat(512))).status), (404, 414));
}

#[test]
fn a_host_that_is_no_text_is_no_host() {
    let bad = b"GET / HTTP/1.1\r\nHost: \xff.example\r\n\r\n";
    assert_eq!(heqk_site::host(bad), None);
    assert_eq!(ask_in(&package(LINES, &pages()), bad).map(|g| (g.status, g.keep)), Some((400, false)));
}

#[test]
fn a_website_is_shown_under_its_first_name() {
    let p = package_for("example.org\nwww.example.org\nexample.net\n", LINES, "", &pages());
    let site = open(&p).unwrap();
    let led = |request: &[u8]| {
        let mut out = [0; OUT];
        let a = heqk_site::first_name(&heqk_site::Served::from(site), request, &mut out)?;
        assert!(a.bytes == 0 && !a.added && a.form.is_none() && a.keep == (a.used > 0) && (a.used == 0 || a.used == request.len()));
        let head = std::str::from_utf8(&out[..a.head]).unwrap().to_owned();
        assert!(head.starts_with(&format!("HTTP/1.1 {} ", a.status)) && head.ends_with("\r\n\r\n") && head.matches("\r\n\r\n").count() == 1, "{head}");
        // asked again each time: with another order of the names, a browser that kept the old answer would go back and forth
        assert!(a.status != 301 || (head.contains(LINES) && head.contains("\r\nCache-Control: public, max-age=0, ")), "{head}");
        let to = head.lines().find_map(|l| l.strip_prefix("Location: ")).map(str::to_owned);
        Some((a.status, to, a.keep))
    };
    let get = |path: &str, host: &str| led(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes());
    let to = |at: &str| Some((301, Some(format!("https://example.org{at}")), true));
    for host in ["www.example.org", "WWW.Example.org", "www.example.org:443", "example.net"] {
        assert_eq!(get("/", host), to("/"), "{host}");
    }
    for at in ["/blog/", "/blog", "/no-such-page/?a=1&b=%20?", "/caf%C3%A9", "//elsewhere.example/", "/\\elsewhere.example", "/@elsewhere.example"] {
        assert_eq!(get(at, "www.example.org"), to(at), "{at}: as it was asked for, and always on this website");
    }
    assert_eq!(led(b"HEAD /blog/ HTTP/1.1\r\nHost: www.example.org\r\nConnection: close\r\n\r\n"), Some((301, Some("https://example.org/blog/".into()), false)));
    for host in ["example.org", "EXAMPLE.org:443", "elsewhere.example", "www.example.org.elsewhere.example", "", "www.example.org:x"] {
        assert_eq!(get("/", host), None, "{host}");
    }
    // not complete, no good request, or a form: somebody else answers
    for other in ["GET / HTTP/1.1\r\nHost: www.example.org\r\n", "GET /a#b HTTP/1.1\r\nHost: www.example.org\r\n\r\n", "GET / HTTP/1.1\r\nHost: www.example.org\r\nHost: example.org\r\n\r\n",
                  "GET / HTTP/1.1\r\nHost: www.example.org\r\nX: a\rLocation: b\r\n\r\n", "PUT / HTTP/1.1\r\nHost: www.example.org\r\n\r\n",
                  "POST /contact/send HTTP/1.1\r\nHost: www.example.org\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n"] {
        assert_eq!(led(other.as_bytes()), None, "{other}");
    }
    // one that does not fit into an answer
    assert_eq!(get(&format!("/{}", "a".repeat(OUT)), "www.example.org"), Some((414, None, false)));
    let nobody = package(LINES, &pages());
    assert!(heqk_site::first_name(&heqk_site::Served::from(open(&nobody).unwrap()), b"GET / HTTP/1.1\r\nHost: www.example.org\r\n\r\n", &mut [0; OUT]).is_none());
}

#[test]
fn redirects() {
    for (path, status, to) in [("/old", 301, "/blog/"), ("/old?a=1", 301, "/blog/"), ("/new", 302, "https://example.org/new"), ("/blog", 301, "/blog/"),
        ("/blog?utm=1", 301, "/blog/?utm=1"), ("/%62log", 301, "/blog/"),
        // Google knows old addresses without the slash: one step to the new one, not "not found"
        ("/gone/", 301, "/blog/"), ("/gone", 301, "/blog/"), ("/gone?a=1", 301, "/blog/"), ("/lent", 302, "/")] {
        let g = get(path);
        assert_eq!((g.status, g.body.len(), g.keep), (status, 0, true), "{path}");
        assert!(g.head.contains(&format!("\r\nLocation: {to}\r\n")), "{path}: {}", g.head);
    }
    let long = get(&format!("/blog?{}", "q".repeat(513)));
    assert!(long.status == 301 && long.head.contains("\r\nLocation: /blog/\r\n"));
    assert!(get(&format!("/blog?{}", "q".repeat(512))).head.contains("/blog/?q"));
}

#[test]
fn a_page_that_has_not_changed_is_not_sent_again() {
    let tag = get("/").head.split("ETag: ").nth(1).unwrap().split("\r\n").next().unwrap().to_string();
    assert_eq!(tag.len(), 34);
    for known in [tag.clone(), format!("W/{tag}"), format!("\"a\" , {tag}"), "*".into()] {
        let g = with(&format!("If-None-Match: {known}"));
        assert_eq!((g.status, g.body.len(), g.keep), (304, 0, true), "{known}");
        assert!(g.head.contains(&format!("ETag: {tag}\r\n")) && g.head.contains("Cache-Control"), "{}", g.head);
    }
    for other in ["\"a\"", &tag[..33], ""] {
        assert_eq!(with(&format!("If-None-Match: {other}")).status, 200, "{other}");
    }
}

#[test]
fn who_cannot_read_gzip_is_told() {
    for yes in ["gzip", "br, gzip;q=0.5", "GZIP", "*", "x-gzip", "deflate , gzip ; q=1", "*;q=0, gzip"] {
        assert_eq!(with(&format!("Accept-Encoding: {yes}")).status, 200, "{yes}");
    }
    for no in ["identity", "br", "gzip;q=0", "gzip; q=0.000", "*;q=0", "gzip;q=0, *", ""] {
        assert_eq!(with(&format!("Accept-Encoding: {no}")).status, 406, "{no}");
    }
    assert_eq!(ask("GET /blog/ HTTP/1.1\r\nHost: x\r\nAccept-Encoding: identity\r\n\r\n").status, 200);
}

#[test]
fn an_unclear_request_ends_the_connection() {
    let long = format!("GET / HTTP/1.1\r\nHost: x\r\nA: {}\r\n\r\n", "a".repeat(HEAD_MAX));
    for (status, request) in [
        (400, "GET / HTTP/1.1\r\n\r\n"), (400, "GET / HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n"), (400, "GET  / HTTP/1.1\r\nHost: x\r\n\r\n"),
        (400, "GET / HTTP/1.1 \r\nHost: x\r\n\r\n"), (400, "GET /\r\nHost: x\r\n\r\n"), (400, "GET http://x/ HTTP/1.1\r\nHost: x\r\n\r\n"),
        (400, "GET /#a HTTP/1.1\r\nHost: x\r\n\r\n"), (400, "GET /\t HTTP/1.1\r\nHost: x\r\n\r\n"), (400, "GET / FTP/1\r\nHost: x\r\n\r\n"),
        (400, "GET / HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n"), (400, "GET / HTTP/1.1\r\nHost : x\r\n\r\n"), (400, "GET / HTTP/1.1\r\nHost: x\r\nno colon\r\n\r\n"),
        (400, "GET / HTTP/1.1\r\nHost: x\r\n: x\r\n\r\n"), (400, "GET / HTTP/1.1\r\nHost: x\nA: b\r\n\r\n"), (400, "GET / HTTP/1.1\r\nHost: x\rA: b\r\n\r\n"),
        (400, "GET / HTTP/1.1\r\nHost: x\r\nA: \0\r\n\r\n"), (400, "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"),
        (400, "GET / HTTP/1.1\r\nHost: x\r\ntransfer-encoding: identity\r\nContent-Length: 0\r\n\r\n"), (400, "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: +0\r\n\r\n"),
        (400, "GET / HTTP/1.1\r\nHost: x\r\nContent-Length:\r\n\r\n"), (413, "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"),
        (413, "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 00\r\n\r\n"), (400, "\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n"),
        (405, "POST / HTTP/1.1\r\nHost: x\r\n\r\n"), (405, "get / HTTP/1.1\r\nHost: x\r\n\r\n"), (505, "GET / HTTP/2.0\r\nHost: x\r\n\r\n"), (431, &long),
    ] {
        let g = ask(request);
        assert_eq!((g.status, g.keep, g.body.len()), (status, false, 0), "{request:?}");
    }
    assert!(ask("POST / HTTP/1.1\r\nHost: x\r\n\r\n").head.contains("\r\nAllow: GET, HEAD\r\n"));
    assert_eq!(with("Content-Length: 0").status, 200);
    assert_eq!(with("A: \u{e9}\t b").status, 200);
}

#[test]
fn who_closes() {
    for (line, keep) in [("Connection: close", false), ("connection: Upgrade, Close", false), ("Connection: keep-alive", true), ("Connection: closer", true)] {
        assert_eq!((with(line).keep, with(line).status), (keep, 200), "{line}");
    }
    let old = ask("GET / HTTP/1.0\r\n\r\n");
    assert_eq!((old.status, old.keep), (200, false));
}

#[test]
fn read_in_pieces_and_two_at_once() {
    let p = package(LINES, &pages());
    let two = b"GET /blog/ HTTP/1.1\r\nHost: x\r\n\r\nHEAD / HTTP/1.1\r\nHost: x\r\n\r\n";
    for n in 0..32 {
        assert!(ask_in(&p, &two[..n]).is_none(), "{n}");
    }
    let first = ask_in(&p, two).unwrap();
    assert_eq!((first.used, first.body.as_slice()), (32, b"blog".as_slice()));
    assert_eq!(ask_in(&p, &two[32..]).unwrap().used, two.len() - 32);
    // what is no request at all is not waited for: a TLS greeting, a binary, a line without an end
    for junk in [b"\x16\x03\x01\x02\x00".as_slice(), b"\0", b"get / ", b"GETGETGETGETGETGET"] {
        assert_eq!(ask_in(&p, junk).map(|g| (g.status, g.keep)), Some((400, false)), "{junk:?}");
    }
    assert_eq!(ask_in(&p, &[b"GET /".as_slice(), &[b'a'; HEAD_MAX]].concat()).unwrap().status, 431);
}

#[test]
fn the_longest_head_of_an_answer_fits() {
    let lines = format!("A: {}\r\n", "b".repeat(2043));
    let to = format!("/{}", "c".repeat(511));
    let from = format!("/{}/", "d".repeat(510));
    let p = package(&lines, &[E(&from, 0, 1, 7, 1, b"x"), E("/z", 1, 0, 0, 0, to.as_bytes())]);
    let g = ask_in(&p, b"GET /z HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert!(g.status == 301 && g.head.contains(&to));
    // every letter of the path written as three, which a visitor may do
    let g = ask_in(&p, format!("GET /{}?{} HTTP/1.1\r\nHost: x\r\n\r\n", "%64".repeat(510), "q".repeat(512)).as_bytes()).unwrap();
    assert!(g.status == 301 && g.head.contains(&format!("\r\nLocation: {from}?q")), "{}", g.status);
    // and a path of letters that an address writes as three
    let long = format!("/{}/", "\u{e9}".repeat(255));
    let p2 = package(&lines, &[E(&long, 0, 1, 7, 1, b"x")]);
    let coded = format!("/{}", "%C3%A9".repeat(255));
    let g = ask_in(&p2, format!("GET {coded}?{} HTTP/1.1\r\nHost: x\r\n\r\n", "q".repeat(512)).as_bytes()).unwrap();
    assert!(g.status == 301 && g.head.contains(&format!("\r\nLocation: {coded}/?q")), "{}", g.status);
    assert_eq!(ask_in(&p, format!("GET {from} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).unwrap().status, 200);
}

#[test]
fn a_package_is_checked_to_the_last_byte() {
    let good = package(LINES, &pages());
    let site = open(&good).unwrap();
    assert_eq!((site.len(), site.is_empty(), site.generation(), site.holds(&good)), (10, false, 7, true));
    assert_eq!(site.find("/old").map(|p| (p.kind, p.to)), Some((Kind::Moved, "/blog/")));
    assert!(site.page(10).is_none() && site.find("/blog").is_none());
    let front = front(&good).unwrap();
    // one bit anywhere: refused, or another thing to sign, or not the pages that were packed
    for at in 0..good.len() {
        for bit in 0..8 {
            let mut bad = good.clone();
            bad[at] ^= 1 << bit;
            let same = heqk_site::front(&bad) == Some(front) && open(&bad).is_ok_and(|s| s.message() == site.message() && s.holds(&bad));
            assert!(!same, "byte {at}, bit {bit}");
        }
    }
    for n in 0..front {
        assert!(Site::open(&good[..n]).is_err(), "{n}");
    }
    assert!(Site::open(&good[..front + 1]).is_err() && !site.holds(&good[..good.len() - 1]) && !site.holds(&[good.as_slice(), b"x"].concat()));
}

#[test]
fn what_is_signed_can_be_read() {
    let good = package(LINES, &pages());
    let front = front(&good).unwrap();
    let m = open(&good).unwrap().message();
    assert_eq!((&m[..10], &m[10..18], &m[18..26]), (b"HQ-site-v1".as_slice(), 7u64.to_le_bytes().as_slice(), (good.len() as u64).to_le_bytes().as_slice()));
    assert_eq!(m[26..], Sha256::digest(&good[..front])[..]);
}

#[test]
fn the_pages_may_come_in_pieces_of_any_size() {
    let good = package(LINES, &pages());
    let (site, from) = (open(&good).unwrap(), front(&good).unwrap());
    let read = |bytes: &[u8], size: usize| {
        let mut pages = site.pages();
        let fed = bytes.chunks(size).fold(true, |_, piece| pages.feed(piece));
        (fed, pages.done())
    };
    let body = &good[from..];
    for size in 1..=body.len() + 1 {
        assert_eq!(read(body, size), (true, true), "{size}");
        assert!(!read(&body[..body.len() - 1], size).1 && !read(&[body, b"x"].concat(), size).1, "{size}");
        for at in 0..body.len() {
            let mut bad = body.to_vec();
            bad[at] ^= 1;
            assert!(!read(&bad, size).1, "{size}, {at}");
        }
    }
    // no pages at all, only empty ones, and an empty one at the end
    for (entries, body) in [(vec![], b"".as_slice()), (vec![E("/a", 0, 0, 1, 0, b""), E("/b", 0, 0, 1, 0, b"")], b""), (vec![E("/a", 0, 0, 1, 0, b"x"), E("/b", 0, 0, 1, 0, b"")], b"x")] {
        let p = package("", &entries);
        let site = open(&p).unwrap();
        let mut pages = site.pages();
        assert!(pages.feed(body) && pages.done() && site.holds(&p));
        assert!(!site.pages().feed(b"yy"));
    }
}

#[test]
fn what_is_no_package() {
    let why = |lines: &str, entries: &[E]| open(&package(lines, entries)).err();
    let page = |path| E(path, 0, 0, 1, 0, b"x");
    for path in ["", "a", "//", "/a//b", "/..", "/a/./b", "/a?b", "/a#b", "/a\\b", "/a\nb", "/a\x7fb"] {
        assert_eq!(why("", &[page(path)]), Some(Refusal::Path), "{path:?}");
        assert!(!is_path(path));
    }
    assert_eq!(why("", &[page("/a"), page("/a")]), Some(Refusal::Path));
    assert_eq!(why("", &[page("/b"), page("/a")]), Some(Refusal::Path));
    for to in ["", "blog", "//example.org", "http://example.org", "javascript:x", "https://", "https:///x", "/a b", "/a\r\nX: y", "/\u{e9}", "/a\\b", "/\"", "/<"] {
        assert_eq!(why("", &[E("/a", 1, 0, 0, 0, to.as_bytes())]), Some(Refusal::Address), "{to:?}");
        assert!(!is_address(to));
    }
    assert_eq!(why("", &[E("/a", 1, 1, 0, 0, b"/b")]), Some(Refusal::Address));
    for e in [E("/a", 3, 0, 1, 0, b""), E("/a", 0, 2, 1, 0, b""), E("/a", 0, 0, TYPES.len() as u8, 0, b""), E("/a", 0, 0, 1, 2, b"")] {
        assert_eq!(why("", &[e]), Some(Refusal::Unknown));
    }
    for lines in ["X", "X: y", "X: y\r\n\r\n", "X y\r\n", "X : y\r\n", "X: \r\n", "X: a\nb\r\n", "Content-Length: 5\r\n", "set-cookie: a=b\r\n", "X: y\r\nLOCATION: /\r\n", "X: \u{e9}\r\n"] {
        assert_eq!(why(lines, &[]), Some(Refusal::Line), "{lines:?}");
    }
    assert!(are_lines("") && !are_lines(&format!("A: {}\r\n", "b".repeat(2044))));
    assert!(open(&package("", &[])).unwrap().is_empty());
    // two pages over the same bytes, and a page behind the end
    for (at, to) in [(64 + 64 + 12, 0u32), (64 + 64 + 12, 2)] {
        let mut p = package("", &[page("/a"), page("/b")]);
        p[at..at + 4].copy_from_slice(&to.to_le_bytes());
        assert_eq!(open(&p).err(), Some(Refusal::Shape));
    }
}

#[test]
fn no_input_stops_it() {
    let (p, mut x) = (package(LINES, &pages()), 1u64);
    let site = open(&p).unwrap();
    let words: [&[u8]; 22] = [b"GET ", b"HEAD ", b"/", b"/blog", b"%", b"%2e", b"?", b" HTTP/1.1", b" HTTP/1.0", b"\r\n", b"\r", b"\n", b"\r\n\r\n", b"Host: x", b"Content-Length: ", b"0",
        b"If-None-Match: \"", b"Accept-Encoding: gzip;q=", b"Connection: close", b":", b"\xff", b","];
    let mut out = [0; OUT];
    let mut full = 0;
    for n in 0..200_000 {
        // every second one starts well, so that the later lines are reached too
        let mut request = if n % 2 == 0 { vec![] } else { b"GET /blog/ HTTP/1.1\r\nHost: x\r\n".to_vec() };
        for _ in 0..12 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            request.extend(words[(x >> 40) as usize % words.len()]);
        }
        if let Some(a) = answer(&site, &request, &mut out) {
            assert!(a.head <= OUT && a.from + a.bytes <= p.len() && a.used <= request.len() && a.keep == (a.used > 0));
            assert!(a.bytes == 0 || a.from >= front(&p).unwrap());
            full += usize::from(a.status == 200);
        }
    }
    assert!(full > 1000, "{full}");
}

mod exchange {
    use super::*;
    use heqk_site::exchange::{take, Server, SAID};
    use heqk_site::{Answer, Served};

    /// The same request answered directly, and through the exchange.
    #[test]
    fn nothing_is_lost_on_the_way() {
        let p = package(LINES, &pages());
        let n = front(&p).unwrap();
        let mut server = Server::new();
        assert_eq!(server.page(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut [0; SAID]), None, "before the start");
        assert!(server.start(&p[..n]));
        let site = open(&p).unwrap();
        for request in [
            "GET / HTTP/1.1\r\nHost: a\r\n\r\n", "HEAD / HTTP/1.1\r\nHost: a\r\n\r\n", "GET /blog/ HTTP/1.1\r\nHost: a\r\n\r\nGET /",
            "GET /none HTTP/1.1\r\nHost: a\r\n\r\n", "GET /old HTTP/1.1\r\nHost: a\r\n\r\n", "GET /empty.txt HTTP/1.0\r\n\r\n",
            "GET /blog?a=1&b HTTP/1.1\r\nHost: a\r\n\r\n", "HEAD /blog?a=1&b HTTP/1.1\r\nHost: a\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\nIf-None-Match: *\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: a\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", "nonsense\r\n\r\n",
        ] {
            let (mut head, mut mine, mut out) = ([0; OUT], [0xaa; OUT], [0xaa; SAID]);
            let a = answer(&site, request.as_bytes(), &mut head).unwrap();
            assert_eq!(server.page(request.as_bytes(), &mut out), Some(SAID), "{request}");
            let t = take(&out, &Served::from(site), request.as_bytes(), &mut mine).expect(request);
            assert_eq!((t.status, &mine[..t.head], t.from, t.bytes, t.keep, t.used), (a.status, &head[..a.head], a.from, a.bytes, a.keep, a.used), "{request}");
        }
        assert_eq!(server.page(b"GET / HTTP/1.1\r\n", &mut [0; SAID]), Some(0), "not complete");
        assert_eq!(server.page(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut [0; SAID - 1]), None, "no room");
        // a front that is none ends the service, also after a good one
        assert!(!server.start(&p[..n - 1]));
        assert_eq!(server.page(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", &mut [0; SAID]), None);
    }

    fn said(numbers: [u32; 6]) -> Vec<u8> {
        numbers.iter().flat_map(|n| n.to_le_bytes()).collect()
    }

    fn taken(p: &[u8], request: &[u8], out: &[u8]) -> Option<(Answer, String)> {
        let mut to = [0; OUT];
        let a = take(out, &Served::from(open(p).unwrap()), request, &mut to)?;
        let head = String::from_utf8(to[..a.head].to_vec()).unwrap();
        Some((a, head))
    }

    const NONE: u32 = u32::MAX;
    /// With a question that a stranger would like to see in another visitor's answer.
    const REQUEST: &[u8] = b"GET /?<b>\r\nX: y HTTP/1.1\r\nHost: a#b\r\n\r\n";

    #[test]
    fn what_is_no_answer_is_refused() {
        let p = package(LINES, &pages());
        let ok = |n: [u32; 6]| taken(&p, REQUEST, &said(n)).is_some();
        let all = REQUEST.len() as u32;
        // the numbers are those of `pages`: 0 the first page, 1 the one for what is missing, 3 /blog/, 6 moved, 7 lent
        for good in [
            [200, all, 0, 0, 0, 0], [200, 0, 0, 0, 0, 0], [200, 1, 5, 2, 0, 0], [304, all, 0, 0, 0, 0], [404, all, 1, 0, 0, 0], [404, all, NONE, 0, 0, 0],
            [301, all, 6, 0, 0, 0], [302, all, 7, 0, 0, 0], [301, all, 3, 0, 0, 0], [301, all, 3, 0, 6, 3], [405, 0, NONE, 0, 0, 0], [500, 0, NONE, 0, 0, 0],
        ] {
            assert!(ok(good), "{good:?}");
        }
        for (why, bad) in [
            ("no such page", [200, all, 10, 0, 0, 0]), ("a page without a number", [200, all, NONE, 0, 0, 0]), ("more than the request", [200, all + 1, 0, 0, 0, 0]),
            ("the second package, and there is none", [200, all, 0, 1, 0, 0]), ("the second package without a page", [405, 0, NONE, 1, 0, 0]), ("a flag nobody knows", [200, all, 0, 4, 0, 0]),
            ("the first page lacks no slash", [301, all, 0, 0, 0, 0]), ("a page that has none", [301, all, 2, 0, 0, 0]), ("a redirect that is a page", [200, all, 6, 0, 0, 0]),
            ("moved and lent are two things", [302, all, 6, 0, 0, 0]), ("the same the other way", [301, all, 7, 0, 0, 0]),
            ("another page as the one for what is missing", [404, all, 0, 0, 0, 0]), ("a redirect to nothing", [301, all, NONE, 0, 0, 0]),
            ("a question with a line end", [301, all, 3, 0, 6, 5]), ("a question with a space", [301, all, 3, 0, 11, 4]), ("one with a #", [301, all, 3, 0, 32, 3]),
            ("a question behind the request", [301, all, 3, 0, all, 1]), ("round the end of the numbers", [301, all, 3, 0, NONE, NONE]),
            ("a refusal that keeps the connection", [405, all, NONE, 0, 0, 0]), ("a status nobody uses", [204, 0, NONE, 0, 0, 0]), ("none at all", [0, 0, NONE, 0, 0, 0]),
            ("a status that only looks like one", [200 + (1 << 16), all, 0, 0, 0, 0]), ("421 is the kernel's own", [421, 0, NONE, 0, 0, 0]),
        ] {
            assert!(!ok(bad), "{why}");
        }
        for n in [0, SAID - 1] {
            assert!(taken(&p, REQUEST, &said([200, all, 0, 0, 0, 0])[..n]).is_none());
        }
        assert!(taken(&p, REQUEST, &[said([200, all, 0, 0, 0, 0]), b"<b>".to_vec()].concat()).is_none(), "and something behind it");
    }

    /// Whatever the server says: what a visitor gets is an answer of this website, and no word of it is the server's.
    #[test]
    fn a_server_that_lies_has_no_word_of_its_own() {
        let p = package(LINES, &pages());
        let (site, all) = (open(&p).unwrap(), REQUEST.len() as u32);
        let mut good = 0;
        for status in 0..1100 {
            for entry in (0..12).chain([NONE]) {
                for (used, flags, at, len) in [(all, 0, 0, 0), (0, 2, 6, 3), (all, 1, 0, 0), (1, 3, 0, 4), (all, 0, 4, 1)] {
                    let Some((a, head)) = taken(&p, REQUEST, &said([status, used, entry, flags, at, len])) else { continue };
                    good += 1;
                    assert!(head.starts_with(&format!("HTTP/1.1 {status} ")) && head.find("\r\n\r\n") == Some(head.len() - 4), "{head}");
                    assert_eq!(a.keep, used > 0, "{head}");
                    let page = (0..site.len()).filter_map(|i| site.page(i)).find(|p| p.kind == Kind::Page && (p.at, p.len) == (a.from, a.bytes));
                    assert!(a.bytes == 0 || page.is_some_and(|p| head.contains(&format!("Content-Type: {}\r\n", p.content_type))), "{head}");
                    let length = head.split("\r\nContent-Length: ").nth(1).map(|l| l.split("\r\n").next().unwrap().parse::<usize>().unwrap());
                    assert!(length == Some(a.bytes) || (length.is_none() && status == 304) || (a.bytes == 0 && flags & 2 != 0), "{head}");
                    assert_eq!(head.matches("Content-Length").count(), usize::from(status != 304), "{head}");
                    let to = head.split("\r\nLocation: ").nth(1).map(|l| l.split("\r\n").next().unwrap());
                    assert!(to.is_none_or(|t| ["/blog/", "/", "https://example.org/new", "/blog/?<b>", "/blog/?/"].contains(&t)), "{head}");
                }
            }
        }
        assert!(good > 30, "{good}");
    }
}

mod second {
    use super::*;
    use heqk_site::exchange::{take, Server, SAID};
    use heqk_site::{answer_from, is_list, Served, ADDED_FRONT_MAX, ADDED_MAX, LIST_LINES, LIST_MAX};

    const LIST: &str = "text/html /blog/*\napplication/xml /rss.xml\n";

    fn signed() -> Vec<u8> {
        let mut entries = pages();
        entries.insert(5, E("/blog/moved/", 1, 0, 0, 0, b"/blog/"));
        entries.sort_by_key(|e| e.0);
        package_with(LINES, LIST, &entries)
    }

    fn fresh() -> Vec<E<'static>> {
        vec![E("/blog/", 0, 0, 1, 0, b"blog, and a new one"), E("/blog/new/", 0, 1, 1, 0, b"<zipped>"), E("/rss.xml", 0, 0, 5, 0, b"<rss/>")]
    }

    fn both<'a>(signed: &'a [u8], second: &'a [u8]) -> Result<Served<'a>, Refusal> {
        let mut served = Served::from(open(signed).unwrap());
        served.add(front(second).and_then(|n| second.get(..n)).ok_or(Refusal::Shape)?).map(|()| served)
    }

    /// Status, head, page, and whether it came from the second package.
    fn get(p: &[u8], second: &[u8], request: &str) -> (u16, String, Vec<u8>, bool) {
        let mut out = [0; OUT];
        let a = answer_from(&both(p, second).unwrap(), format!("{request} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes(), &mut out).unwrap();
        let from = if a.added { second } else { p };
        (a.status, String::from_utf8(out[..a.head].to_vec()).unwrap(), from[a.from..a.from + a.bytes].to_vec(), a.added)
    }

    #[test]
    fn new_pages_stand_beside_the_signed_ones() {
        let (p, second) = (signed(), package("", &fresh()));
        for (request, status, body, added) in [
            ("GET /blog/new/", 200, b"<zipped>".as_slice(), true), ("GET /blog/", 200, b"blog, and a new one", true), ("GET /rss.xml", 200, b"<rss/>", true),
            ("GET /", 200, b"<front, zipped>", false), ("GET /nope", 404, b"nothing here", false), ("GET /blog/nope/", 404, b"nothing here", false),
            ("HEAD /blog/new/", 200, b"", false), ("GET /blog/new", 301, b"", false), ("GET /blog/moved/", 301, b"", false),
        ] {
            let got = get(&p, &second, request);
            assert_eq!((got.0, got.2.as_slice(), got.3), (status, body, added), "{request}");
            // the header lines are the signed ones, whichever package the page is from
            assert!(got.1.contains("\r\nX-Content-Type-Options: nosniff\r\nStrict-Transport-Security: max-age=1\r\n"), "{request}: {}", got.1);
        }
        assert!(get(&p, &second, "GET /blog/new/").1.contains("Content-Encoding: gzip"));
        assert!(get(&p, &second, "GET /blog/new").1.contains("Location: /blog/new/\r\n"));
        let served = both(&p, &second).unwrap();
        assert!(served.added().unwrap().holds(&second) && served.find("/rss.xml").unwrap().added && !served.find("/").unwrap().added);
        // the same website without it
        assert_eq!(ask_in(&p, b"GET /blog/ HTTP/1.1\r\nHost: x\r\n\r\n").unwrap().body, b"blog");
        assert_eq!(ask_in(&p, b"GET /blog/new/ HTTP/1.1\r\nHost: x\r\n\r\n").unwrap().status, 404);
    }

    #[test]
    fn it_brings_what_the_list_says_and_nothing_else() {
        let p = signed();
        let page = |path| E(path, 0, 0, 1, 0, b"x");
        assert!(both(&p, &package("", &[])).is_ok() && both(&p, &package("", &[page("/blog/a/b/")])).is_ok());
        for (why, e) in [
            ("the front page", page("/")), ("beside the folder", page("/blogs/")), ("the folder without its slash", page("/blog")), ("another file", page("/404.html")),
            ("a script where a page is meant", E("/blog/a.js", 0, 0, 3, 0, b"x")), ("a page where the feed is meant", page("/rss.xml")),
            ("the feed's type in the folder", E("/blog/a.xml", 0, 0, 5, 0, b"x")), ("below a single file", E("/rss.xml/a", 0, 0, 5, 0, b"x")),
            ("kept for a year", E("/blog/a/", 0, 0, 1, 1, b"x")), ("a redirect", E("/blog/a/", 1, 0, 0, 0, b"/blog/")), ("a short redirect", E("/blog/a/", 2, 0, 1, 0, b"/blog/")),
            ("over a signed redirect", page("/blog/moved/")),
        ] {
            assert_eq!(both(&p, &package("", &[e])).err(), Some(Refusal::Closed), "{why}");
        }
        // one that is not allowed refuses all of them, wherever it stands
        assert_eq!(both(&p, &package("", &[page("/"), page("/blog/a/")])).err(), Some(Refusal::Closed));
        assert_eq!(both(&p, &package("", &[page("/blog/a/"), page("/z")])).err(), Some(Refusal::Closed));
        for (lines, list) in [(LINES, ""), ("", LIST)] {
            assert_eq!(both(&p, &package_with(lines, list, &fresh())).err(), Some(Refusal::Closed));
        }
        // a signed package without a list allows nothing
        let shut = package(LINES, &pages());
        assert_eq!(both(&shut, &package("", &fresh())).err(), Some(Refusal::Closed));
        assert!(both(&shut, &package("", &[])).is_ok());
    }

    #[test]
    fn it_has_a_size() {
        let p = signed();
        let empty = package("", &[E("/blog/", 0, 0, 1, 0, b"")]).len();
        let body = vec![b'x'; ADDED_MAX - empty + 1];
        assert!(both(&p, &package("", &[E("/blog/", 0, 0, 1, 0, &body[1..])])).is_ok());
        assert_eq!(both(&p, &package("", &[E("/blog/", 0, 0, 1, 0, &body)])).err(), Some(Refusal::Closed));
        let paths: Vec<String> = (0..1000).map(|n| format!("/blog/{n:04}{}", "a".repeat(300))).collect();
        let many = |n: usize| package("", &paths[..n].iter().map(|p| E(p, 0, 0, 1, 0, b"")).collect::<Vec<_>>());
        let each = 64 + paths[0].len();
        let most = (ADDED_FRONT_MAX - 64) / each;
        assert!(both(&p, &many(most)).is_ok());
        assert_eq!(both(&p, &many(most + 1)).err(), Some(Refusal::Closed));
    }

    #[test]
    fn after_a_refusal_everything_is_as_it_was() {
        let (p, good, bad) = (signed(), package("", &fresh()), package("", &[E("/", 0, 0, 1, 0, b"x")]));
        let mut served = both(&p, &good).unwrap();
        assert_eq!(served.add(&bad[..front(&bad).unwrap()]), Err(Refusal::Closed));
        assert_eq!(served.add(&bad[..10]), Err(Refusal::Shape));
        assert!(served.find("/blog/new/").is_some_and(|page| page.added) && !served.find("/").unwrap().added);
    }

    #[test]
    fn what_is_no_list() {
        for good in ["", "text/html /\n", "text/html /a/*\n", "image/png /a b/*\n", LIST] {
            assert!(is_list(good) && open(&package_with("", good, &[])).is_ok(), "{good:?}");
        }
        let long = format!("text/html /{}\n", "a".repeat(400));
        assert!(!is_list(&long.repeat(LIST_MAX / long.len() + 1)) && is_list(&long.repeat(LIST_MAX / long.len())));
        let lines = |n: usize| "text/html /a\n".repeat(n);
        assert!(is_list(&lines(LIST_LINES)) && !is_list(&lines(LIST_LINES + 1)));
        for bad in ["\n", "text/html /a", "text/html\n", "/a\n", "text/html  /a\n", "text/html /*\n", "text/html *\n", "text/html /a*\n", "text/html /*/a\n", "text/html /a/**\n",
            "text/html a\n", "text/html /a/../b\n", "html /a\n", "text/html; charset=utf-8 /a\n", " /a\n", "text/html /a\r\n", "text/html /a\n\n", "text/html /a\ntext/html\n"] {
            assert!(!is_list(bad), "{bad:?}");
            assert_eq!(open(&package_with("", bad, &[])).err(), Some(Refusal::List), "{bad:?}");
        }
        // the list is signed: another one is another thing to sign
        assert_ne!(open(&package_with("", LIST, &[])).unwrap().message(), open(&package_with("", "text/html /blog/*\n", &[])).unwrap().message());
    }

    #[test]
    fn through_the_exchange() {
        let (p, second) = (signed(), package("", &fresh()));
        let (n, m) = (front(&p).unwrap(), front(&second).unwrap());
        let fronts = [&p[..n], &second[..m]].concat();
        let mut server = Server::new();
        assert!(server.start(&fronts));
        for (path, body, added) in [("/blog/new/", b"<zipped>".as_slice(), true), ("/", b"<front, zipped>", false)] {
            let (request, mut out, mut head) = (format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n"), [0xaa; SAID], [0; OUT]);
            assert_eq!(server.page(request.as_bytes(), &mut out), Some(SAID));
            let t = take(&out, &both(&p, &second).unwrap(), request.as_bytes(), &mut head).unwrap();
            let from = if t.added { &second } else { &p };
            assert_eq!((t.added, &from[t.from..t.from + t.bytes]), (added, body), "{path}");
            // a kernel that knows of no second package sends nothing from it
            assert_eq!(take(&out, &Served::from(open(&p).unwrap()), request.as_bytes(), &mut head).is_some(), !added, "{path}");
        }
        // a second front that is cut, longer, or not allowed: no start
        let starts = |fronts: &[u8]| Server::new().start(fronts);
        assert!(!starts(&fronts[..fronts.len() - 1]) && !starts(&[fronts.as_slice(), b"x"].concat()));
        let bad = package("", &[E("/", 0, 0, 1, 0, b"x")]);
        assert!(!starts(&[&p[..n], &bad[..front(&bad).unwrap()]].concat()) && starts(&p[..n]) && starts(&fronts));
    }

    #[test]
    fn every_bit_of_it_is_checked() {
        let (p, good) = (signed(), package("", &fresh()));
        let whole = both(&p, &good).unwrap().added().unwrap();
        for at in 0..good.len() {
            for bit in 0..8 {
                let mut bad = good.clone();
                bad[at] ^= 1 << bit;
                let same = both(&p, &bad).is_ok_and(|s| s.added().is_some_and(|a| a.message() == whole.message() && a.holds(&bad)));
                assert!(!same, "byte {at}, bit {bit}");
                if let Ok(served) = both(&p, &bad) {
                    assert!(!served.find("/").unwrap().added && served.find("/blog/moved/").unwrap().kind == Kind::Moved, "byte {at}, bit {bit}");
                }
            }
        }
    }
}

mod forms {
    use super::*;
    use heqk_site::exchange::{take, Server, SAID};
    use heqk_site::Served;
    use heqk_site::form::{is_half_done, lead, takes_forms, Became, FORM_MAX};

    const PAGES: [&str; 3] = ["/contact/sent/", "/contact/again/", "/contact/later/"];
    fn with_pages(n: usize) -> Vec<u8> {
        let mut all = pages();
        all.extend(PAGES[..n].iter().map(|p| E(p, 0, 0, 1, 0, b"a page")));
        all.sort_by_key(|e| e.0);
        package("X-Frame-Options: DENY\r\n", &all)
    }
    /// Through the exchange, as the kernel does it.
    fn asked(p: &[u8], request: &str) -> Option<(u16, usize, Option<usize>)> {
        let pages = heqk_site::front(p).unwrap();
        let (mut server, mut said, mut out) = (Server::new(), [0; SAID], [0; OUT]);
        assert!(server.start(&p[..pages]));
        if server.page(request.as_bytes(), &mut said)? == 0 {
            return None;
        }
        let a = take(&said, &Served::from(open(p).unwrap()), request.as_bytes(), &mut out).expect("a good answer");
        assert!(a.form.is_none() || (a.head == 0 && a.bytes == 0 && !a.keep));
        Some((a.status, a.used, a.form))
    }
    const TYPE: &str = "Content-Type: application/x-www-form-urlencoded\r\n";
    fn post(rest: &str) -> String {
        format!("POST /contact/send HTTP/1.1\r\nHost: x\r\n{rest}\r\nname=Ada")
    }

    #[test]
    fn a_form_comes_in_at_one_address() {
        let p = with_pages(3);
        let good = post(&format!("{TYPE}Content-Length: 8\r\n"));
        let head = good.len() - 8;
        assert_eq!(asked(&p, &good), Some((100, head, Some(8))));
        assert_eq!(asked(&p, &good[..head - 1]), None, "not all of the head is there");
        assert_eq!(asked(&p, &good[..head]), Some((100, head, Some(8))), "the form may come later");
        assert_eq!(asked(&p, &post("content-length: 25600\r\ncontent-type: Application/X-WWW-Form-Urlencoded ; charset=UTF-8\r\n")).unwrap().2, Some(FORM_MAX));
        let from = |origin: &str| post(&format!("{TYPE}Content-Length: 8\r\n{origin}"));
        assert_eq!(asked(&p, &from("Origin: https://X\r\n")).unwrap().0, 100, "from the website itself");
        assert_eq!(asked(&p, "GET / HTTP/1.1\r\nHost: x\r\nOrigin: https://y\r\n\r\n").unwrap().0, 200, "a page may be asked for from anywhere");
        for (status, request) in [
            (405, good.replace("/contact/send", "/contact/")), (405, good.replace("/contact/send", "/contact/send?x")), (405, good.replace("/contact/send", "/contact/send/")),
            (405, good.replace("/contact/send", "/contact/%73end")), (405, good.replace("POST", "PUT")), (400, good.replace("Host: x\r\n", "")),
            (413, post(&format!("{TYPE}Content-Length: 25601\r\n"))), (413, post(&format!("{TYPE}Content-Length: 99999999999999999999999\r\n"))), (413, post(&format!("{TYPE}Content-Length: 000008\r\n"))),
            (400, post(&format!("{TYPE}Content-Length: 8\r\nContent-Length: 8\r\n"))), (400, post(&format!("{TYPE}Content-Length: +8\r\n"))), (400, post(&format!("{TYPE}Content-Length:\r\n"))),
            (400, post(&format!("{TYPE}Content-Length: 8\r\nTransfer-Encoding: chunked\r\n"))), (411, post(TYPE)),
            (415, post("Content-Length: 8\r\n")), (415, post("Content-Type: multipart/form-data; boundary=x\r\nContent-Length: 8\r\n")), (415, post(&format!("{TYPE}{TYPE}Content-Length: 8\r\n"))),
            (413, good.replace("POST /contact/send", "GET /contact/send")),
            (403, from("Origin: https://y\r\n")), (403, from("Origin: http://x\r\n")), (403, from("Origin: null\r\n")), (403, from("Origin:\r\n")), (403, from("Origin: https://x:444\r\n")),
            (403, from("Origin: https://x.y\r\n")), (400, from("Origin: https://x\r\nOrigin: https://x\r\n")), (400, from("Origin: https://x\r\norigin: https://y\r\n")),
        ] {
            assert_eq!(asked(&p, &request), Some((status, 0, None)), "{request}");
        }
        assert_eq!(heqk_site::host(good.as_bytes()), Some("x"));
    }

    #[test]
    fn the_proxy_says_who_sends_it() {
        let who = |lines: &str| heqk_site::visitor(post(&format!("{TYPE}Content-Length: 8\r\n{lines}")).as_bytes()).map(|a| a.to_string());
        assert_eq!(who("CF-Connecting-IP: 203.0.113.7\r\n").as_deref(), Some("203.0.113.7"));
        assert_eq!(who("cf-connecting-ip:2001:db8::7\r\nX: y\r\n").as_deref(), Some("2001:db8::7"));
        for nobody in [
            "", "CF-Connecting-IP:\r\n", "CF-Connecting-IP: 203.0.113.7, 203.0.113.8\r\n", "CF-Connecting-IP: 203.0.113.7:80\r\n", "CF-Connecting-IP: 203.0.113.256\r\n",
            "CF-Connecting-IP: 203.0.113.7\r\ncf-connecting-ip: 203.0.113.7\r\n", "X-CF-Connecting-IP: 203.0.113.7\r\n", "X-Forwarded-For: 203.0.113.7\r\n",
        ] {
            assert_eq!(who(nobody), None, "{nobody}");
        }
        assert_eq!(heqk_site::visitor(b"POST /contact/send HTTP/1.1\r\nHost: x\r\nCF-Connecting-IP: 203.0.113.7\r\n"), None, "not all of the head is there");
    }

    #[test]
    fn without_all_three_pages_there_is_no_form() {
        for n in 0..=3 {
            let p = with_pages(n);
            let site = open(&p).unwrap();
            assert_eq!((takes_forms(&site), is_half_done(&site)), (n == 3, n == 1 || n == 2));
            assert_eq!(asked(&p, &post(&format!("{TYPE}Content-Length: 8\r\n"))).unwrap().0, if n == 3 { 100 } else { 405 });
        }
    }

    #[test]
    fn a_server_cannot_make_a_form_of_something_else() {
        let p = with_pages(3);
        let good = post(&format!("{TYPE}Content-Length: 8\r\n"));
        let said = |used: u32, flags: u32, entry: u32, len: u32| [100, used, entry, flags, 0, len].map(u32::to_le_bytes).concat();
        let taken = |p: &[u8], request: &str, said: &[u8]| take(said, &Served::from(open(p).unwrap()), request.as_bytes(), &mut [0; OUT]).map(|a| a.form);
        assert_eq!(taken(&p, &good, &said(50, 0, u32::MAX, 8)), Some(Some(8)));
        for (request, said) in [
            (good.replace("POST", "GET"), said(50, 0, u32::MAX, 8)), (good.replace("send", "sendx"), said(50, 0, u32::MAX, 8)), (good.clone(), said(0, 0, u32::MAX, 8)),
            (good.clone(), said(good.len() as u32 + 1, 0, u32::MAX, 8)), (good.clone(), said(50, 0, 0, 8)), (good.clone(), said(50, 2, u32::MAX, 8)), (good.clone(), said(50, 0, u32::MAX, 25601)),
        ] {
            assert_eq!(taken(&p, &request, &said), None, "{request} {said:?}");
        }
        assert_eq!(taken(&with_pages(2), &good, &said(50, 0, u32::MAX, 8)), None);
    }

    #[test]
    fn what_became_of_it_is_a_page_of_the_website() {
        let p = with_pages(3);
        let site = Served::from(open(&p).unwrap());
        for (became, to) in [(Became::Sent, "/contact/sent/"), (Became::Again("email"), "/contact/again/#email"), (Became::Later("full"), "/contact/later/#full")] {
            let mut out = [0; OUT];
            let a = lead(&site, became, &mut out).unwrap();
            let head = std::str::from_utf8(&out[..a.head]).unwrap();
            assert_eq!(head, format!("HTTP/1.1 303 See Other\r\nX-Frame-Options: DENY\r\nLocation: {to}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
            assert_eq!((a.status, a.bytes, a.keep, a.form), (303, 0, false, None));
        }
    }
}

/// Two websites in one package: each under its own names, with its own pages and header lines, and nothing of one under the name of the other.
mod two {
    use super::*;
    use heqk_site::exchange::{take, Server, SAID};
    use heqk_site::{first_name, Served};

    const NAMES: &str = "example.org\nwww.example.org\n";
    const OTHERS: &str = "docs.example.org\nhelp.example.org\n";
    const STRICT: &str = "Content-Security-Policy: default-src 'none'\r\n";

    fn entries() -> Vec<E<'static>> {
        let mut all = pages();
        all.extend([
            E("/contact/again/", 0, 0, 1, 0, b"again"), E("/contact/later/", 0, 0, 1, 0, b"later"), E("/contact/sent/", 0, 0, 1, 0, b"sent"),
            E("/~other/", 0, 0, 1, 0, b"the guide"), E("/~other/404.html", 0, 0, 1, 0, b"no such chapter"), E("/~other/_astro/b.css", 0, 0, 2, 1, b"other css"),
            E("/~other/moved", 1, 0, 0, 0, b"/start/"), E("/~other/start/", 0, 0, 1, 0, b"start here"),
        ]);
        all.sort_by_key(|e| e.0);
        all
    }

    fn both() -> Vec<u8> {
        package_two(NAMES, LINES, "text/html /blog/*\n", OTHERS, STRICT, &entries())
    }

    /// As the kernel does it: first the name, then the page server in its own process, then the answer from the kernel's own copy.
    fn from(host: &str, path: &str) -> Got {
        let (p, mut head, mut out) = (both(), [0; OUT], [0; SAID]);
        let (site, request) = (open(&p).unwrap(), format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        let served = Served::from(site);
        let a = first_name(&served, request.as_bytes(), &mut head).unwrap_or_else(|| {
            let mut server = Server::new();
            assert!(server.start(site.front()) && server.page(request.as_bytes(), &mut out) == Some(SAID));
            take(&out, &served, request.as_bytes(), &mut head).expect("an answer")
        });
        let head = String::from_utf8(head[..a.head].to_vec()).unwrap();
        Got { status: a.status, head, body: p[a.from..a.from + a.bytes].to_vec(), keep: a.keep, used: a.used }
    }

    fn led(g: &Got) -> Option<&str> {
        g.head.lines().find_map(|l| l.strip_prefix("Location: "))
    }

    #[test]
    fn each_has_its_own_pages_and_lines() {
        for host in ["docs.example.org", "DOCS.example.org:443"] {
            for (path, status, body) in [("/", 200, "the guide"), ("/start/", 200, "start here"), ("/_astro/b.css", 200, "other css"), ("/blog/", 404, "no such chapter"), ("/caf%C3%A9", 404, "no such chapter"),
                ("/contact/sent/", 404, "no such chapter"), ("/404.html", 200, "no such chapter")] {
                let g = from(host, path);
                assert_eq!((g.status, String::from_utf8_lossy(&g.body).as_ref(), g.keep), (status, body, true), "{host}{path}");
                assert!(g.head.contains(STRICT) && !g.head.contains("nosniff"), "{path}: {}", g.head);
            }
        }
        for (path, status, body) in [("/", 200, "<front, zipped>"), ("/blog/", 200, "blog"), ("/start/", 404, "nothing here"), ("/_astro/b.css", 404, "nothing here")] {
            let g = from("example.org", path);
            assert_eq!((g.status, String::from_utf8_lossy(&g.body).as_ref()), (status, body), "{path}");
            assert!(g.head.contains(LINES) && !g.head.contains("Content-Security-Policy"), "{path}: {}", g.head);
        }
        assert!(from("docs.example.org", "/_astro/b.css").head.contains("max-age=31536000, immutable"));
    }

    #[test]
    fn where_it_lies_in_the_package_is_no_address() {
        for host in ["example.org", "docs.example.org", "elsewhere.example"] {
            for path in ["/~other/", "/~other", "/~other/start/", "/~other/start", "/%7Eother/", "/%7eother%2Fstart/", "/~other/moved", "/~other/~other/", "/~other?a=1"] {
                let g = from(host, path);
                assert_eq!((g.status, led(&g)), (404, None), "{host}{path}");
            }
        }
        for path in ["/../", "/../blog/", "/..", "/%2e%2e/blog/", "//"] {
            assert_eq!(from("docs.example.org", path).status, 404, "{path}");
        }
        // as long as a path can be, with what is put in front of it
        let long = |n: usize| from("docs.example.org", &format!("/{}", "a".repeat(n))).status;
        assert_eq!((long(504), long(505)), (404, 414));
    }

    #[test]
    fn an_address_leads_to_the_same_website() {
        for (host, path, to) in [("docs.example.org", "/start", "/start/"), ("docs.example.org", "/start?a=1", "/start/?a=1"), ("docs.example.org", "/moved", "/start/"), ("example.org", "/blog?a=1", "/blog/?a=1"),
            ("help.example.org", "/start?a=1", "https://docs.example.org/start?a=1"), ("www.example.org", "/start", "https://example.org/start")] {
            let g = from(host, path);
            assert_eq!((g.status, led(&g)), (301, Some(to)), "{host}{path}");
            assert_eq!(g.head.contains(STRICT), host.starts_with("docs") || host.starts_with("help"), "{}", g.head);
        }
    }

    #[test]
    fn only_the_first_one_takes_a_form() {
        let p = both();
        for (host, want) in [("example.org", 100), ("docs.example.org", 405), ("docs.example.org:443", 405)] {
            let request = format!("POST /contact/send HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=b");
            let (site, mut out) = (open(&p).unwrap(), [0; SAID]);
            let mut server = Server::new();
            assert!(server.start(site.front()) && server.page(request.as_bytes(), &mut out) == Some(SAID));
            assert_eq!(u32::from_le_bytes(out[..4].try_into().unwrap()), want, "{host}");
            // and not because the page server says so
            let numbers: Vec<u8> = [100, request.len() as u32 - 3, u32::MAX, 0, 0, 3].iter().flat_map(|n: &u32| n.to_le_bytes()).collect();
            assert_eq!(take(&numbers, &Served::from(site), request.as_bytes(), &mut [0; OUT]).is_some(), want == 100, "{host}");
        }
    }

    /// Whatever the page server says: no page of the website that was not asked for.
    #[test]
    fn a_server_that_lies_shows_nothing_of_the_other_one() {
        let p = both();
        let site = open(&p).unwrap();
        let mut good = [0; 2];
        for (k, host) in ["example.org", "docs.example.org"].into_iter().enumerate() {
            let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            for (status, n) in [200, 301, 302, 304, 404].into_iter().flat_map(|s| (0..site.len()).map(move |n| (s, n))) {
                let numbers: Vec<u8> = [status, request.len() as u32, n as u32, 0, 0, 0].iter().flat_map(|n: &u32| n.to_le_bytes()).collect();
                let mut out = [0; OUT];
                let Some(a) = take(&numbers, &Served::from(site), request.as_bytes(), &mut out) else { continue };
                let head = std::str::from_utf8(&out[..a.head]).unwrap();
                assert!(site.page(n).unwrap().path.starts_with("/~other/") == (k == 1) && head.contains(STRICT) == (k == 1) && !head.contains("~other"), "{host} {n}: {head}");
                good[k] += 1;
            }
        }
        assert!(good[0] > 10 && good[1] > 5, "{good:?}");
    }

    #[test]
    fn what_is_no_package_of_two() {
        let all = entries();
        let refused = |names: &str, others: &str, lines: &str| open(&package_two(names, LINES, "", others, lines, &all)).err();
        assert_eq!(refused(NAMES, OTHERS, ""), None);
        assert_eq!(open(&both()).unwrap().names().collect::<Vec<_>>(), ["example.org", "www.example.org", "docs.example.org", "help.example.org"]);
        for (why, names, others) in [("the first one has no name", "", OTHERS), ("a name that leads to both", NAMES, "docs.example.org\nexample.org\n"), ("no names", NAMES, "docs\n"), ("no whole line", NAMES, "docs.example.org")] {
            assert_eq!(refused(names, others, ""), Some(Refusal::Name), "{why}");
        }
        let many = |n: usize| (0..n).map(|i| format!("n{i}.example.net\n")).collect::<String>();
        assert_eq!((refused(NAMES, &many(6), ""), refused(NAMES, &many(7), "")), (None, Some(Refusal::Name)));
        assert_eq!(refused(NAMES, OTHERS, "Set-Cookie: a=b\r\n"), Some(Refusal::Line));
        assert_eq!(refused(NAMES, "", STRICT), Some(Refusal::Line), "header lines for nobody");
        assert_eq!(refused(NAMES, "", ""), Some(Refusal::Path), "pages for nobody");
        // what a program brings is for the first one
        assert!(!heqk_site::is_list("text/html /~other/*\n") && !heqk_site::is_list("text/html /~other/start/\n") && heqk_site::is_list("text/html /~others/*\n"));
        let p = both();
        let second = |path| package("", &[E(path, 0, 0, 1, 0, b"new")]);
        let add = |second: &[u8]| Served::from(open(&p).unwrap()).add(&second[..front(second).unwrap()]).is_ok();
        assert!(add(&second("/blog/new/")) && !add(&second("/~other/blog/new/")) && !add(&package_two("", "", "", OTHERS, "", &[E("/blog/new/", 0, 0, 1, 0, b"new")])));
    }
}
