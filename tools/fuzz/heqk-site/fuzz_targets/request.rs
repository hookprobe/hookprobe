// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
// What anybody on the internet can send to the page server. Whatever it is: an answer inside its buffer, only bytes of
// a page of the package, one answer for one request, and no address in the answer that leads to another website.
// The package holds two websites: nothing of one under a name of the other.
// The same holds when the page server itself lies: then the first bytes are what it says.
use heqk_site::exchange::{take, SAID};
use heqk_site::{answer, first_name, front, visitor, Answer, Kind, Served, Site, OUT};
use libfuzzer_sys::fuzz_target;
use sitepack::{pack_two, Item, Other};
use std::sync::LazyLock;

static PACKAGE: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut items = std::collections::BTreeMap::new();
    for (path, content) in [("/", 1), ("/404.html", 1), ("/a.css", 2), ("/blog/", 1), ("/blog/one/", 1), ("/contact/sent/", 1), ("/contact/again/", 1), ("/contact/later/", 1)] {
        items.insert(path.to_string(), Item { kind: Kind::Page, content_type: content, body: path.repeat(60).into_bytes() });
    }
    items.insert("/old".to_string(), Item { kind: Kind::Moved, content_type: 0, body: b"/blog/".to_vec() });
    let others = [("/", 1), ("/404.html", 1), ("/start/", 1)].map(|(path, content)| (path.to_string(), Item { kind: Kind::Page, content_type: content, body: path.repeat(70).into_bytes() }));
    let other = Other { names: "docs.example\nhelp.docs.example\n", items: &others.into(), lines: "X-Other: yes\r\n" };
    pack_two("site.example\nwww.site.example\n", &items, "X-Frame-Options: DENY\r\n", "", Some(other), 1).unwrap()
});

fuzz_target!(|data: &[u8]| {
    let pages = front(&PACKAGE).unwrap();
    let site = Site::open(&PACKAGE[..pages]).unwrap();
    let mut out = [0; OUT];
    assert!(visitor(data).is_none() || data.to_ascii_lowercase().windows(18).any(|w| w == b"\ncf-connecting-ip:"));
    if let Some(a) = answer(&site, data, &mut out) {
        good(&a, &out, data);
    }
    if let Some(a) = first_name(&Served::from(site), data, &mut out) {
        let head = std::str::from_utf8(&out[..a.head]).unwrap();
        assert!(head.find("\r\n\r\n") == Some(head.len() - 4) && a.bytes == 0 && a.used <= data.len() && a.keep == (a.used > 0));
        assert!(a.status == 414 || (a.status == 301 && head.contains(if head.contains("\r\nX-Other: yes\r\n") { "\r\nLocation: https://docs.example/" } else { "\r\nLocation: https://site.example/" })));
    }
    let Some((said, data)) = data.split_at_checked(SAID) else { return };
    if let Some(a) = take(said, &Served::from(site), data, &mut out) {
        good(&a, &out, data);
    }
});

fn good(a: &Answer, out: &[u8; OUT], data: &[u8]) {
    let pages = front(&PACKAGE).unwrap();
    if let Some(form) = a.form {
        assert!(a.status == 100 && a.head == 0 && a.bytes == 0 && !a.keep && a.used <= data.len() && form <= heqk_site::form::FORM_MAX && data.starts_with(b"POST /contact/send "));
        return;
    }
    assert_ne!(a.status, 100);
    let head = std::str::from_utf8(&out[..a.head]).unwrap();
    assert!(head.starts_with("HTTP/1.1 ") && head.find("\r\n\r\n") == Some(head.len() - 4));
    assert!(a.bytes == 0 || (a.from >= pages && a.from + a.bytes <= PACKAGE.len()));
    assert!(a.used <= data.len() && a.keep == (a.used > 0));
    // which website it is, its lines say; then the page is one of it, and only who names the other one gets it
    let other = head.contains("\r\nX-Other: yes\r\n");
    assert!(!(other && head.contains("X-Frame-Options")));
    assert!(!other || data.windows(12).any(|w| w.eq_ignore_ascii_case(b"docs.example")));
    if a.bytes > 0 {
        let site = Site::open(&PACKAGE[..pages]).unwrap();
        let page = (0..site.len()).filter_map(|n| site.page(n)).find(|p| (p.at, p.len) == (a.from, a.bytes)).unwrap();
        assert_eq!(page.path.starts_with("/~other/"), other);
    }
    if let Some(to) = head.split("\r\nLocation: ").nth(1) {
        assert!(to.starts_with('/') && !to.starts_with("//") && !to.starts_with("/\\"));
        // what follows a `?` is the visitor's own, and goes along
        assert!(!to.split(['?', '\r']).next().unwrap().contains("~other"));
    }
}
