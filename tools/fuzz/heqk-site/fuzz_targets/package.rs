// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
// A package front that was signed by mistake or came from a broken tool. It is refused, or every page of it can be
// asked for: no panic, and every page is found under its own path. Random bytes are hardly ever a package, so most
// inputs are changes to a good one: three bytes each, where and what.
use heqk_site::{answer, front, Kind, Site, OUT};
use libfuzzer_sys::fuzz_target;
use sitepack::{pack, Item};
use std::sync::LazyLock;

static GOOD: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut items = std::collections::BTreeMap::new();
    for (path, kind, body) in [("/", Kind::Page, "front"), ("/a/", Kind::Page, "a"), ("/old", Kind::Moved, "/a/"), ("/x", Kind::Found, "https://example.org/")] {
        items.insert(path.to_string(), Item { kind, content_type: u8::from(kind == Kind::Page), body: body.into() });
    }
    let mut package = pack(&items, "X-Frame-Options: DENY\r\n", 1).unwrap();
    package.truncate(front(&package).unwrap());
    package
});

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else { return };
    let bytes = if pick == 0 {
        rest.to_vec()
    } else {
        let mut bytes = GOOD.clone();
        for change in rest.chunks_exact(3) {
            let at = usize::from(u16::from_le_bytes([change[0], change[1]])) % bytes.len();
            bytes[at] = change[2];
        }
        bytes
    };
    let Ok(site) = Site::open(&bytes) else { return };
    let mut out = [0; OUT];
    for n in 0..site.len() {
        let page = site.page(n).unwrap();
        assert!(site.find(page.path).is_some_and(|found| found.path == page.path));
        let _ = answer(&site, format!("GET {} HTTP/1.1\r\nHost: x\r\n\r\n", page.path).as_bytes(), &mut out);
    }
});
