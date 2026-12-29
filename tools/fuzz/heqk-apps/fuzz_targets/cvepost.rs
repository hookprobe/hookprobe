// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
// CISA's list gives the same entries in any pieces. Whatever a model writes into the text of a post: no panic, and in a post that is
// taken nothing of it can run a script or link to anywhere.
use cvepost::{finish, prompt, Feed};
use libfuzzer_sys::fuzz_target;

const FLAW: &str = r#"{"a": [{"cveID": "CVE-2030-12345", "vendorProject": "Acme", "product": "Gate", "dateAdded": "2030-01-05", "shortDescription": "x"}]}"#;

fn read(bytes: &[u8], piece: usize) -> Option<cvepost::Recent> {
    let mut feed = Feed::new("2030-01-01").ok()?;
    bytes.chunks(piece).try_for_each(|b| feed.push(b)).ok()?;
    feed.end().ok()
}

fuzz_target!(|data: &[u8]| {
    let piece = data.first().map_or(1, |b| usize::from(*b) + 1);
    let whole = read(data, usize::MAX);
    assert_eq!(whole, read(data, piece));
    let known = read(FLAW.as_bytes(), 9).unwrap().entries.remove(0);
    let text = String::from_utf8_lossy(data);
    for e in whole.iter().flat_map(|r| &r.entries).chain([&known]) {
        assert!(prompt(e, None).contains(&e.cve));
        let _ = finish(e, &text);
        let content = format!("{text}<p>Update{}</p>", " word".repeat(400));
        let answer = serde_json::json!({ "title": "x", "excerpt": "x", "content": content, "seo_title": "x", "seo_description": "x" }).to_string();
        if let Ok(p) = finish(e, &answer) {
            let theirs = p.content.split_once("</ul></div>").unwrap().1.rsplit_once("<h2>Sources</h2>").unwrap().0;
// what stands before the first `<` is text
            let mut tags = theirs.split('<').skip(1).filter(|t| t.starts_with(|c: char| c.is_ascii_alphabetic()));
            assert!(tags.all(|t| t.split_once('>').is_some_and(|(tag, _)| tag.bytes().all(|b| b.is_ascii_alphanumeric()))));
            assert!(p.address.len() <= 80 && p.title.contains(&e.cve));
        }
    }
});
