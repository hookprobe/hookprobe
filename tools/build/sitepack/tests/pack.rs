// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A folder in, the same pages out through the page server of heqk.
use heqk_site::{answer, Kind, OUT};
use sitepack::{open, open_both, pack, pack_for, pack_open, pack_two, read_folder, read_redirects, unzip, Other};
use std::path::PathBuf;

fn folder(name: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("sitepack-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    for (file, body) in files {
        let to = root.join(file);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::write(to, body).unwrap();
    }
    root
}

fn get(package: &[u8], path: &str) -> (u16, String, Vec<u8>) {
    let (site, mut out) = (open(package).unwrap(), [0; OUT]);
    let a = answer(&site, format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes(), &mut out).unwrap();
    let head = String::from_utf8(out[..a.head].to_vec()).unwrap();
    let body = &package[a.from..a.from + a.bytes];
    let body = if head.contains("Content-Encoding: gzip") { unzip(body).unwrap() } else { body.to_vec() };
    (a.status, head, body)
}

#[test]
fn a_folder_becomes_its_pages() {
    let long = "<p>the same words again</p>".repeat(100);
    let root = folder("pages", &[("index.html", long.as_bytes()), ("blog/a/index.html", b"<p>a"), ("404.html", b"none"), ("_astro/x.css", b"a{}"), ("health", b"OK"),
        ("a.png", b"\x89PNG"), (".well-known/security.txt", b"Contact"), ("myindex.html", b"mine")]);
    let mut items = read_folder(&root).unwrap();
    read_redirects(&mut items, "# remarks\n\n/old/ /blog/a/ 301\n/x https://example.org/ 302\n").unwrap();
    let package = pack(&items, "X-Frame-Options: DENY\r\n", 3).unwrap();
    assert_eq!(package, pack(&items, "X-Frame-Options: DENY\r\n", 3).unwrap());
    assert!(package.len() < long.len() + 1500, "{}", package.len());
    for (path, status, body, line) in [
        ("/", 200, long.as_bytes(), "Content-Type: text/html; charset=utf-8"), ("/blog/a/", 200, b"<p>a", "X-Frame-Options: DENY"), ("/blog/a", 301, b"", "Location: /blog/a/"),
        ("/none", 404, b"none", "Content-Length: 4"), ("/_astro/x.css", 200, b"a{}", "Cache-Control: public, max-age=31536000, immutable"),
        ("/health", 200, b"OK", "Content-Type: text/plain; charset=utf-8"), ("/a.png", 200, b"\x89PNG", "Content-Type: image/png"),
        ("/.well-known/security.txt", 200, b"Contact", "Content-Length: 7"), ("/myindex.html", 200, b"mine", "Content-Length: 4"),
        ("/old/", 301, b"", "Location: /blog/a/"), ("/x", 302, b"", "Location: https://example.org/"),
    ] {
        let got = get(&package, path);
        assert_eq!((got.0, got.2.as_slice()), (status, body), "{path}");
        assert!(got.1.contains(&format!("\r\n{line}\r\n")), "{path}: {}", got.1);
    }
    assert!(get(&package, "/").1.contains("gzip") && !get(&package, "/a.png").1.contains("gzip"));
    assert!(open(&package[..package.len() - 1]).is_err() && open(b"x").is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn nothing_is_left_out_in_silence() {
    for (name, file) in [("hidden", ".env"), ("hidden-below", "a/.git/config"), ("type", "a.php"), ("odd", "a?b.html")] {
        let root = folder(name, &[(file, b"x")]);
        assert!(read_folder(&root).is_err(), "{file}");
        std::fs::remove_dir_all(root).unwrap();
    }
    let root = folder("link", &[("a.html", b"x")]);
    std::os::unix::fs::symlink("/etc/hostname", root.join("b.txt")).unwrap();
    assert!(read_folder(&root).is_err());
    std::fs::remove_dir_all(root).unwrap();
    assert!(read_folder(&std::env::temp_dir().join("sitepack-not-there")).is_err());
}

#[test]
fn a_wrong_redirect_or_line_stops_it() {
    let root = folder("wrong", &[("a/index.html", b"x")]);
    let items = || read_folder(&root).unwrap();
    for bad in ["/b /c", "/b /c 307", "b /c 301", "/b //example.org 301", "/b http://example.org 301", "/a/ /c 301", "/b /c 301\n/b /d 301"] {
        assert!(read_redirects(&mut items(), bad).is_err(), "{bad}");
    }
    assert!(pack(&items(), "Set-Cookie: a=b\r\n", 1).is_err());
    let mut item = items();
    item.get_mut("/a/").unwrap().kind = Kind::Moved;
    assert!(pack(&item, "", 1).is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_package_says_which_website_it_is() {
    let dir = folder("names", &[("index.html", b"<p>one</p>")]);
    let items = read_folder(&dir).unwrap();
    let p = pack_for("example.org\nwww.example.org\n", &items, "X-Frame-Options: DENY\r\n", "text/html /blog/*\n", 1).unwrap();
    let site = open(&p).unwrap();
    assert_eq!(site.names().collect::<Vec<_>>(), ["example.org", "www.example.org"]);
    assert!(site.is_for("WWW.Example.org") && !site.is_for("") && !site.is_for("ample.org") && !site.is_for("example.org.") && get(&p, "/").0 == 200);
    assert!(open(&pack(&items, "", 1).unwrap()).unwrap().names().next().is_none(), "none is named, so it is for nobody");
    for bad in ["example.org", "localhost\n", "*.example.org\n", "Example.org\n", "a..b\n", "-a.b\n", "a.b-\n", "a.b\n\n", "a.b:443\n", "a b.c\n"] {
        assert!(pack_for(bad, &items, "", "", 1).is_err(), "{bad:?}");
    }
    let long = |n: usize| format!("{}.org\n", "a".repeat(n - 4));
    assert!(pack_for(&long(63), &items, "", "", 1).is_ok() && pack_for(&long(64), &items, "", "", 1).is_err());
    assert!(pack_for(&"a.b\n".repeat(8), &items, "", "", 1).is_ok() && pack_for(&"a.b\n".repeat(9), &items, "", "", 1).is_err());
    // only the signed package says it
    assert!(open_both(&p, &pack_for("other.org\n", &pack_items(), "", "", 1).unwrap()).is_err());
    assert!(open_both(&p, &pack(&pack_items(), "", 1).unwrap()).is_ok());
}

fn pack_items() -> sitepack::Items {
    read_folder(&folder("names-blog", &[("blog/new/index.html", b"<p>new</p>")])).unwrap()
}

#[test]
fn a_second_package_beside_the_signed_one() {
    let root = folder("second", &[("blog/new/index.html", "<p>new</p>".repeat(50).as_bytes()), ("rss.xml", b"<rss/>")]);
    let items = read_folder(&root).unwrap();
    let list = "text/html /blog/*\napplication/xml /rss.xml\n";
    let (signed, second) = (pack_open(&items, "X-Frame-Options: DENY\r\n", list, 1).unwrap(), pack(&items, "", 1).unwrap());
    assert_eq!(open_both(&signed, &second).unwrap().added().unwrap().len(), 2);
    assert!(open_both(&pack(&items, "", 1).unwrap(), &second).is_err(), "no list");
    assert!(open_both(&signed, &second[..second.len() - 1]).is_err() && open_both(&signed, b"x").is_err());
    let mut bad = second.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(open_both(&signed, &bad).is_err());
    assert!(pack_open(&items, "", "text/html /*\n", 1).is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_second_website_in_the_same_package() {
    let roots = [folder("one-site", &[("index.html", b"<p>one</p>"), ("404.html", b"none"), ("zoo/index.html", b"z")]), folder("other-site", &[("index.html", b"<p>guide</p>"), ("404.html", b"no chapter"), ("_astro/b.css", b"b{}")])];
    let [first, mut items] = [0, 1].map(|i| read_folder(&roots[i]).unwrap());
    read_redirects(&mut items, "/old /start/ 301\n").unwrap();
    let pack = |names, lines, items| pack_two("example.org\n", &first, "X-Frame-Options: DENY\r\n", "", Some(Other { names, items, lines }), 1);
    let p = pack("docs.example.org\n", "X-Frame-Options: SAMEORIGIN\r\n", &items).unwrap();
    let (site, mut out) = (open(&p).unwrap(), [0; OUT]);
    assert_eq!((site.len(), site.names().collect::<Vec<_>>()), (7, vec!["example.org", "docs.example.org"]));
    for (host, path, status, body, line) in [
        ("example.org", "/", 200, "<p>one</p>", "X-Frame-Options: DENY"), ("docs.example.org", "/", 200, "<p>guide</p>", "X-Frame-Options: SAMEORIGIN"), ("docs.example.org", "/zoo/", 404, "no chapter", "X-Frame-Options: SAMEORIGIN"),
        ("docs.example.org", "/_astro/b.css", 200, "b{}", "Cache-Control: public, max-age=31536000, immutable"), ("docs.example.org", "/old", 301, "", "Location: /start/"), ("example.org", "/old", 404, "none", "X-Frame-Options: DENY"),
    ] {
        let a = answer(&site, format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(), &mut out).unwrap();
        let head = String::from_utf8(out[..a.head].to_vec()).unwrap();
        let got = &p[a.from..a.from + a.bytes];
        let got = if head.contains("Content-Encoding: gzip") { unzip(got).unwrap() } else { got.to_vec() };
        assert_eq!((a.status, got.as_slice()), (status, body.as_bytes()), "{host}{path}");
        assert!(head.contains(&format!("\r\n{line}\r\n")), "{host}{path}: {head}");
    }
    let same = "X-Frame-Options: DENY\r\n";
    assert!(pack("docs.example.org\n", same, &items).is_ok() && pack("docs.example.org\n", "", &items).is_err(), "nobody would be told that it goes out without any");
    assert!(pack("", same, &items).is_err() && pack("example.org\n", same, &items).is_err() && pack("docs.example.org\n", "Set-Cookie: a=b\r\n", &items).is_err());
    let odd = folder("odd-site", &[("~other/index.html", b"x")]);
    assert!(sitepack::pack(&read_folder(&odd).unwrap(), "", 1).is_err(), "an address that nobody could open");
    for root in roots.into_iter().chain([odd]) {
        std::fs::remove_dir_all(root).unwrap();
    }
}
