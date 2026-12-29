// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
// Whatever the text of an article holds: no panic, only elements from the list, each one closed, no address that runs something, and
// a second time through changes nothing. A template that nobody checked does not panic either.
use libfuzzer_sys::fuzz_target;
use press::{fill, page, place, Article, Folder, Library, Time, Topics};
use std::collections::BTreeMap;

const ALLOWED: &str = " p li strong h2 h3 h4 code a ul ol pre b i em div aside section hr br table thead tbody tr td th dl dt dd blockquote ";

fuzz_target!(|data: &[u8]| {
    let _ = Article::read(Folder::Blog, data, &Topics::default());
    let text = String::from_utf8_lossy(data);
    if let Some(t) = Time::read(&text) {
        assert_eq!(Time::read(&t.iso()), Some(t));
    }
    let read = |content: &str| {
        let all = serde_json::json!({
            "slug": "a", "title": content, "meta_title": null, "excerpt": content, "meta_description": null, "content": content, "author": content,
            "published_at": "2030-01-01T00:00:00Z", "updated_at": "2030-01-01T00:00:00Z", "noindex": false, "categories": [], "tags": [content],
            "og_image": null, "featured_image": null, "featured_image_alt": null, "canonical_url": null, "image": null, "is_featured": false,
            "meta_keywords": null, "video": null,
        });
        Article::read(Folder::Blog, all.to_string().as_bytes(), &Topics::default()).ok()
    };
    let Some(a) = read(&text) else { return };
    let library = Library::new([&a].into_iter(), &Topics::default(), &BTreeMap::new(), text.lines()).unwrap();
    let safe = library.safe(&a);
    let mut open = Vec::new();
    for part in safe.split('<').skip(1) {
        let (tag, _) = part.split_once('>').expect("every < in it begins a tag");
        let name = tag.trim_start_matches('/').split(' ').next().unwrap();
        assert!(!name.is_empty() && ALLOWED.contains(&format!(" {name} ")), "{tag}");
        if tag.starts_with('/') {
            assert_eq!(open.pop(), Some(name));
        } else if name != "br" && name != "hr" {
            open.push(name);
        }
        let parts: Vec<&str> = tag.split('"').collect();
        for pair in parts.chunks_exact(2) {
            let key = pair[0].trim_end_matches('=').rsplit(' ').next().unwrap();
            assert!(["href", "rel", "target", "class", "start"].contains(&key), "{tag}");
            let to = pair[1].to_ascii_lowercase();
            let fine = ["https://", "http://", "mailto:", "/", "#"].iter().any(|s| to.starts_with(s)) && !to.starts_with("//");
            assert!(key != "href" || fine, "{tag}");
        }
    }
    assert!(open.is_empty());
    if let Some(again) = read(&safe) {
        assert_eq!(library.safe(&again), safe);
    }
    let _ = place(&a, &[], Time(0));
    let values = page(&a, &library, "/x.png").unwrap();
    let _ = fill(&text, &values);
    let whole = fill("{{schemas}}", &values).unwrap();
    assert_eq!(whole.matches('<').count(), 2 * whole.matches("</script>").count(), "nothing in a script looks like a tag");
    let one = fill("{{title}}{{author}}{{description}}", &values).unwrap();
    assert!(!one.contains(['<', '>', '"', '\'']));
    for xml in [press::rss(&library), press::sitemap_articles(&library)] {
        assert!(!xml.contains("<script"));
    }
});
