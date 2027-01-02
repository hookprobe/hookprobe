// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
// A package front that was signed by mistake or came from a broken tool. It is refused, or every page of it can be
// asked for: no panic, and every page is found under its own path. Random bytes are hardly ever a package, so most
// inputs are changes to a good one: three bytes each, where and what.
// A third of them is changed as a second package, which nobody has signed: it brings what the signed list allows, or nothing.
use heqk_site::{answer, front, Kind, Served, Site, OUT};
use libfuzzer_sys::fuzz_target;
use sitepack::{pack, pack_open, pack_two, Item, Other};
use std::sync::LazyLock;

static GOOD: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut items = std::collections::BTreeMap::new();
    for (path, kind, body) in [("/", Kind::Page, "front"), ("/a/", Kind::Page, "a"), ("/old", Kind::Moved, "/a/"), ("/x", Kind::Found, "https://example.org/")] {
        items.insert(path.to_string(), Item { kind, content_type: u8::from(kind == Kind::Page), body: body.into() });
    }
    let mut package = pack_open(&items, "X-Frame-Options: DENY\r\n", "text/html /a/*\napplication/xml /rss.xml\n", 1).unwrap();
    package.truncate(front(&package).unwrap());
    package
});

/// One with two websites.
static TWO: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let page = |path: &str| (path.to_string(), Item { kind: Kind::Page, content_type: 1, body: path.into() });
    let other = Other { names: "d.example\n", items: &[page("/"), page("/b/")].into(), lines: "X-A: b\r\n" };
    let mut package = pack_two("a.example\n", &[page("/"), page("/a/")].into(), "X-C: d\r\n", "", Some(other), 1).unwrap();
    package.truncate(front(&package).unwrap());
    package
});

static SECOND: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let items = [("/a/new/", 1), ("/rss.xml", 5)].map(|(path, content_type)| (path.to_string(), Item { kind: Kind::Page, content_type, body: path.into() }));
    let mut package = pack(&items.into(), "", 1).unwrap();
    package.truncate(front(&package).unwrap());
    package
});

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else { return };
    let bytes = if pick == 0 {
        rest.to_vec()
    } else {
        let mut bytes = match pick % 3 { 0 => TWO.clone(), 1 => GOOD.clone(), _ => SECOND.clone() };
        for change in rest.chunks_exact(3) {
            let at = usize::from(u16::from_le_bytes([change[0], change[1]])) % bytes.len();
            bytes[at] = change[2];
        }
        bytes
    };
    let mut both = Served::from(Site::open(&GOOD).unwrap());
    if both.add(&bytes).is_ok() {
        let second = both.added().unwrap();
        for page in (0..second.len()).map(|n| second.page(n).unwrap()) {
            let allowed = if page.path == "/rss.xml" { page.content_type.starts_with("application/xml") } else { page.path.starts_with("/a/") && page.content_type.starts_with("text/html") };
            assert!(allowed && page.kind == Kind::Page && !page.lasting && both.find(page.path).is_some_and(|p| p.added));
        }
    }
    assert!(!both.find("/").unwrap().added && both.find("/old").is_some_and(|p| p.kind == Kind::Moved));
    let Ok(site) = Site::open(&bytes) else { return };
    let mut out = [0; OUT];
    for n in 0..site.len() {
        let page = site.page(n).unwrap();
        assert!(site.find(page.path).is_some_and(|found| found.path == page.path));
        for host in site.names().chain(["x"]) {
            let _ = answer(&site, format!("GET {} HTTP/1.1\r\nHost: {host}\r\n\r\n", page.path.strip_prefix("/~other").unwrap_or(page.path)).as_bytes(), &mut out);
        }
    }
});
