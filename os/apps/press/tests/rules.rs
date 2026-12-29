// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

use press::*;
use serde_json::{json, Value as Json};
use std::collections::BTreeMap;

fn topics() -> Topics {
    let topic = |slug: &str, name: &str| Topic { slug: slug.into(), name: name.into() };
    Topics {
        all: vec![topic("security", "Security"), topic("guides", "Guides")],
        sorted: BTreeMap::from([("by-hand".to_string(), "guides".to_string())]),
    }
}

fn raw(slug: &str) -> Json {
    json!({
        "slug": slug, "title": "A garden wall", "meta_title": null, "excerpt": "About walls.", "meta_description": "How to build a wall.",
        "content": "<p>Text.</p>", "author": null, "published_at": "2030-03-04T05:06:07.891234+00:00", "updated_at": "2030-04-01T00:00:00Z",
        "noindex": false, "categories": [], "tags": ["Walls"], "og_image": null, "featured_image": null, "featured_image_alt": null,
        "canonical_url": null, "image": null, "is_featured": false, "meta_keywords": null, "video": null,
    })
}

fn with(slug: &str, change: Json) -> Result<Article, BadArticle> {
    let mut all = raw(slug);
    for (k, v) in change.as_object().unwrap() {
        all[k] = v.clone();
    }
    Article::read(Folder::Blog, all.to_string().as_bytes(), &topics())
}

fn article(slug: &str, change: Json) -> Article {
    with(slug, change).unwrap()
}

fn guide(slug: &str) -> Article {
    let all = json!({
        "slug": slug, "title": "A guide to walls", "meta_title": null, "meta_description": null, "content": "<p>Text.</p>",
        "published_at": "2030-01-01T00:00:00Z", "updated_at": "2030-01-02T00:00:00Z", "target_keywords": ["walls"],
        "schema_markup": null, "template_type": "guide",
    });
    Article::read(Folder::Guide, all.to_string().as_bytes(), &topics()).unwrap()
}

fn library(all: &[Article]) -> Library {
    Library::new(all.iter(), &topics(), &BTreeMap::new(), [].into_iter()).unwrap()
}

/// `content` as it stands in a page. The articles `new` and `old` are written, and `old` leads to `new`.
fn made(content: &str) -> String {
    let a = article("this", json!({ "content": content }));
    library(&[article("new", json!({})), article("old", json!({ "canonical_url": "https://hookprobe.com/blog/new" })), a.clone()]).safe(&a)
}

fn text(v: &Values, name: &str) -> String {
    match v.get(name) {
        Some(Value::Text(s) | Value::Markup(s)) => s.clone(),
        other => panic!("{name}: {other:?}"),
    }
}

fn list<'a>(v: &'a Values, name: &str) -> &'a [Values] {
    match v.get(name) {
        Some(Value::List(l)) => l,
        other => panic!("{name}: {other:?}"),
    }
}

#[test]
fn an_article_is_read_strictly() {
    let a = article("a-wall", json!({ "excerpt": "", "author": "A Person" }));
    assert_eq!((a.path().as_str(), a.excerpt.as_deref(), a.author.as_deref()), ("/blog/a-wall/", None, Some("A Person")));
    assert_eq!(a.published.iso(), "2030-03-04T05:06:07.891Z");
    for (field, value) in [
        ("slug", json!("A wall")), ("slug", json!("a--wall")), ("slug", json!("../wall")), ("slug", json!("")), ("title", json!("")), ("title", json!(7)),
        ("content", json!(null)), ("content", json!("x".repeat(256 * 1024 + 1))), ("published_at", json!("yesterday")), ("noindex", json!("no")),
        ("tags", json!([1])), ("tags", json!("one")), ("categories", json!(null)), ("categories", json!([{ "slug": "x" }])),
        ("categories", json!([{ "slug": "../x", "name": "X" }])), ("og_image", json!("javascript:alert(1)")), ("featured_image", json!("http://a.example/x.png")),
    ] {
        assert_eq!(with("a-wall", json!({ field: value.clone() })), Err(BadArticle::Form(field)), "{field} {value:.40}");
    }
    article("a-wall", json!({ "content": "x".repeat(256 * 1024) }));
    assert_eq!(with("a-wall", json!({ "status": "draft" })), Err(BadArticle::Unknown("status".into())));
    let mut less = raw("a-wall");
    less.as_object_mut().unwrap().remove("noindex");
    assert_eq!(Article::read(Folder::Blog, less.to_string().as_bytes(), &topics()), Err(BadArticle::Missing("noindex")));
    assert_eq!(Article::read(Folder::Guide, raw("a-wall").to_string().as_bytes(), &topics()).map(|_| ()), Err(BadArticle::Unknown("author".into())));
    assert_eq!(Article::read(Folder::Blog, b"{", &topics()), Err(BadArticle::Json));
    assert_eq!(guide("walls").keywords, ["walls"]);
    let none = json!({
        "slug": "a", "title": "A", "meta_title": null, "meta_description": null, "content": "A", "published_at": "2030-01-01T00:00:00Z",
        "updated_at": "2030-01-01T00:00:00Z", "target_keywords": null, "schema_markup": null, "template_type": null,
    });
    assert_eq!(Article::read(Folder::Compare, none.to_string().as_bytes(), &topics()).map(|a| (a.path(), a.keywords)), Ok(("/compare/a/".into(), vec![])));
}

#[test]
fn an_article_without_a_topic_gets_one() {
    let topic = |slug: &str, own: Json| article(slug, json!({ "categories": own })).topics.first().map(|t| t.slug.clone());
    assert_eq!(topic("cve-2030-1234", json!([])).as_deref(), Some("security"));
    assert_eq!(topic("what-cve-2030-1234-does", json!([])).as_deref(), Some("security"));
    assert_eq!(topic("by-hand", json!([])).as_deref(), Some("guides"));
    assert_eq!(topic("cve-2030-1234", json!([{ "slug": "own", "name": "Own" }])).as_deref(), Some("own"));
    assert_eq!(topic("a-wall", json!([])), None);
}

#[test]
fn time() {
    let t = |s| Time::read(s).unwrap();
    assert_eq!(t("1970-01-01T00:00:00Z"), Time(0));
    assert_eq!(t("2026-12-29T08:09:10Z"), Time(1_798_531_750_000));
    assert_eq!(t("2026-12-29T08:09:10.5+02:30").iso(), "2026-12-29T05:39:10.500Z");
    assert_eq!(t("2026-12-29T23:09:10-02:00").day(), "2026-12-30");
    assert_eq!(t("2028-02-29T00:00:00Z").long(), "February 29, 2028");
    assert_eq!(t("2000-02-29T23:59:59.123456789Z").iso(), "2000-02-29T23:59:59.123Z");
    assert_eq!(t("2100-03-01T00:00:00Z").0 - t("2100-02-28T00:00:00Z").0, 86_400_000);
    assert_eq!(t("2026-12-09T08:09:10Z").long_day_first(), "9 December 2026");
    assert_eq!(t("2026-12-09T08:09:10Z").rfc822(), "Wed, 09 Dec 2026 08:09:10 GMT");
    for bad in [
        "", "2026-12-29", "2026-02-29T00:00:00Z", "2026-13-01T00:00:00Z", "2026-00-01T00:00:00Z", "2026-12-29T24:00:00Z", "2026-12-29T00:60:00Z",
        "2026-12-29T00:00:00", "2026-12-29T00:00:00.Z", "2026-12-29T00:00:00.1234567890Z", "2026-12-29T00:00:00+0200", "2026-12-29T00:00:00+0a:00", "2026-12-29T00:00:60Z", "2026-12-29T00:00:00Zx",
        "2026/12/29T00:00:00Z", "2026-12-29 00:00:00Z", "1969-12-31T23:59:59Z", "+026-12-29T00:00:00Z", "2026-12-29T00:00:0é",
    ] {
        assert_eq!(Time::read(bad), None, "{bad}");
    }
}

#[test]
fn nothing_but_plain_markup_gets_into_a_page() {
    for (from, to) in [
        ("<p>a &amp; b</p>", "<p>a &amp; b</p>"),
        ("<h1>Title</h1>", "<h2>Title</h2>"),
        ("<p style=\"color:red\" onclick=\"x()\" class=\"note\">a</p>", "<p class=\"note\">a</p>"),
        ("a<script>x('</p>')</script >b", "ab"),
        ("a<SCRIPT src=x>b", "a&lt;SCRIPT src=x>b"),
        ("<style>p{}</style><title>t</title>a", "a"),
        ("<svg/onload=x()>", "&lt;svg/onload=x()>"),
        ("<img src=x onerror=x()>", "&lt;img src=x onerror=x()>"),
        ("<iframe src=\"https://a.example\"></iframe>", "&lt;iframe src=\"https://a.example\">&lt;/iframe>"),
        ("<!DOCTYPE html><html><head><meta charset=x></head><body><article><p>a</p></article></body></html>", "<p>a</p>"),
        ("a<!-- <p> -->b", "ab"),
        ("a<!-- b", "a&lt;!-- b"),
        ("<code>ethtool -i <interface></code>", "<code>ethtool -i &lt;interface></code>"),
        ("cat <<EOF", "cat &lt;&lt;EOF"),
        ("if a < b", "if a &lt; b"),
        ("<p", "&lt;p"),
        ("<p title=\"a", "&lt;p title=\"a"),
        ("<ol start=\"3\"><li>a</li></ol>", "<ol start=\"3\"><li>a</li></ol>"),
        ("<ol start=\"3;x\"></ol>", "<ol></ol>"),
        ("<p class='a\"b'>a</p>", "<p>a</p>"),
        ("<a rel='a\"b' target=\"_top\">a</a>", "<a>a</a>"),
        ("<p class=\"a b>c", "&lt;p class=\"a b>c"),
        ("<p class=a class=b>a</p>", "<p class=\"a\">a</p>"),
    ] {
        assert_eq!(made(from), to, "{from}");
    }
}

#[test]
fn every_element_ends() {
    for (from, to) in [
        ("<p>a<strong>b", "<p>a<strong>b</strong></p>"),
        ("a</p></div>", "a"),
        ("<strong><code>a</strong> b</code>", "<strong><code>a</code></strong> b"),
        ("<p>a<ul><li>b<li>c</ul></p>", "<p>a</p><ul><li>b</li><li>c</li></ul>"),
        ("<ul><li>a<ul><li>b</ul><li>c</ul>", "<ul><li>a<ul><li>b</li></ul></li><li>c</li></ul>"),
        ("<p>a<p>b", "<p>a</p><p>b</p>"),
        ("<p>a<br>b<hr>c", "<p>a<br>b</p><hr>c"),
        ("<ul><li><p>a<li>b</ul>", "<ul><li><p>a</p></li><li>b</li></ul>"),
        ("<dl><dt>a<dd>b<dt>c</dl>", "<dl><dt>a</dt><dd>b</dd><dt>c</dt></dl>"),
        ("<table><thead><tr><th>a<th>b<tbody><tr><td>c<tr><td>d</table>",
         "<table><thead><tr><th>a</th><th>b</th></tr></thead><tbody><tr><td>c</td></tr><tr><td>d</td></tr></tbody></table>"),
        ("<p><a href=\"#a\">a<a href=\"#b\">b</a></p>", "<p><a href=\"#a\">a</a><a href=\"#b\">b</a></p>"),
    ] {
        assert_eq!(made(from), to, "{from}");
    }
}

#[test]
fn no_text_takes_long() {
    let time = std::time::Instant::now();
    for part in ["<a b=\"", "<x ", "<!--", "<!", "<script>", "</script", "<div>", "<h2>", "<ul><li>", "<b></i>", "<h2>a</h2>"] {
        let a = article("a-wall", json!({ "content": part.repeat(256 * 1024 / part.len()) }));
        assert!(page(&a, &library(std::slice::from_ref(&a)), "/x.png").is_some(), "{part}");
    }
    assert!(time.elapsed().as_secs() < 30, "{:?}", time.elapsed());
    let deep = made(&"<div>".repeat(100));
    assert_eq!((deep.matches("<div>").count(), deep.matches("</div>").count()), (32, 32));
    let tag = |len: usize| format!("<p title=\"{}\">", "ä".repeat(len));
    assert_eq!(made(&tag(1000)), "<p></p>");
    assert!(made(&tag(1100)).starts_with("&lt;p title"), "a tag as long as this is text");
}

#[test]
fn links() {
    for (from, to) in [
        ("https://a.example/x?a=1&amp;b=2", Some("https://a.example/x?a=1&amp;b=2")),
        ("HTTP://a.example", Some("HTTP://a.example")),
        ("mailto:a@a.example", Some("mailto:a@a.example")),
        ("#part", Some("#part")),
        ("/", Some("/")),
        ("/pricing", Some("/pricing/")),
        ("/pricing/?a=1#b", Some("/pricing/?a=1#b")),
        ("/how-to/a_b", Some("/how-to/a_b/")),
        ("/rss.xml", Some("/rss.xml")),
        ("/blog/old", Some("/blog/new/")),
        ("/blog/old/#part", Some("/blog/new/#part")),
        ("old", Some("/blog/new/")),
        ("new", Some("/blog/new/")),
        ("never-written", None),
        ("other.example", None),
        ("", None),
        ("//other.example/x", None),
        ("/\\other.example", None),
        ("/x>.png", None),
        ("javascript:alert(1)", None),
        ("JaVaScRiPt:alert(1)", None),
        ("java&#115;cript:alert(1)", None),
        (" javascript:alert(1)", None),
        ("/&#47;other.example", None),
        ("data:text/html,x", None),
    ] {
        let want = to.map_or("<a>x</a>".to_string(), |to| format!("<a href=\"{to}\">x</a>"));
        assert_eq!(made(&format!("<a href=\"{from}\">x</a>")), want, "{from}");
    }
    assert_eq!(made(r#"<a href=\"/pricing\" target=\"_blank\" rel=\"noopener\">x</a>"#), r#"<a href="/pricing/" target="_blank" rel="noopener">x</a>"#);
    assert_eq!(made("<a href='https://a.example/\"onclick=x'>x</a>"), "<a href=\"https://a.example/&quot;onclick=x\">x</a>");
    assert_eq!(made("<a href=/\"x\">x</a>"), "<a>x</a>");
}

#[test]
fn an_article_goes_online_only_when_all_is_well() {
    let file = truth::list(&"a".repeat(40), ["HookProbe watches your network."]).unwrap();
    let approved = truth::Approved::read(&file).unwrap();
    let a = |content: &str| article("a-wall", json!({ "content": content }));
    assert_eq!(ready(&a("<p>A wall.</p>"), &approved, true), Ok(()));
    assert_eq!(ready(&a("<p>HookProbe watches your network.</p>"), &approved, true), Ok(()));
    assert_eq!(ready(&a("<p>A wall.</p>"), &approved, false), Err(vec![Held::Picture]));
    let held = ready(&a("<p>HookProbe stops every attack.</p>"), &approved, false).unwrap_err();
    assert!(matches!(held.first(), Some(Held::Unapproved(f)) if f.sentence.contains("every attack")), "{held:?}");
    assert_eq!(held.last(), Some(&Held::Picture));
    for hidden in ["<p><HookProbe stops every attack></p>", "<p>HookProbe <always> stops every attack.</p>"] {
        let held = ready(&a(hidden), &approved, true).unwrap_err();
        assert!(held.iter().any(|h| matches!(h, Held::Unapproved(f) if f.sentence.contains("every attack"))), "{hidden}: {held:?}");
    }
    let title = article("a-wall", json!({ "title": "<HookProbe stops every attack>" }));
    assert!(ready(&title, &approved, true).is_err(), "a title is shown as it stands there");
    let held = ready(&a("<p>A wall &nonsense; b</p>"), &approved, true).unwrap_err();
    assert!(matches!(held.as_slice(), [Held::Unreadable(_)]), "the reason is told once: {held:?}");
}

#[test]
fn the_hour_of_an_article() {
    const HOUR: i64 = 3_600_000;
    let now = Time(1_900_000_000_000);
    let at = |hours: i64| Time(now.0 + hours * HOUR);
    let (calm, urgent) = (article("a-wall", json!({})), article("cve-2030-12345", json!({})));
    let place = |a: &Article, planned: &[Time]| press::place(a, planned, now);
    let alone = |t| Place { at: t, others_wait: false };
    assert_eq!(place(&calm, &[]), alone(Time(now.0 + HOUR / 4)));
    assert_eq!(place(&calm, &[at(48), at(24)]), alone(at(72)));
    assert_eq!(place(&calm, &[now]), alone(Time(now.0 + HOUR / 4)));
    assert_eq!(place(&calm, &[at(-5)]), alone(Time(now.0 + HOUR / 4)), "one that is late is no measure");
    assert_eq!(place(&urgent, &[at(48), at(24)]), Place { at: at(24), others_wait: true });
    assert_eq!(place(&urgent, &[at(1), at(24)]), Place { at: at(24), others_wait: true }, "the next one keeps its hour");
    assert_eq!(place(&urgent, &[at(1)]), alone(at(25)));
    assert_eq!(place(&urgent, &[]), alone(Time(now.0 + HOUR / 4)));
    for (title, is) in [
        ("Zero-day in a wall", true), ("A zero\u{2011}day", true), ("Zero days", true), ("Threat landscape", true), ("The threat-landscape of May", true),
        ("Actively exploited: walls", true), ("About CVE-2030-1234567", true), ("About CVE-2030-123", false), ("About CVE-2030-12345678", false),
        ("Zero trust, day one", false), ("A landscape", false),
    ] {
        assert_eq!(place(&article("a-wall", json!({ "title": title })), &[at(24)]).others_wait, is, "{title}");
    }
}

#[test]
fn a_page() {
    let content = "<h2>What is a <em>wall</em>?</h2><p>A wall is made of stones, and it stands between two gardens for years.</p>\
        <h2>Stones &amp; sand</h2><p>x</p><h2>Stones &amp; sand</h2><h2>FAQ</h2><h3>Can I build one?</h3><p class=\"a\">Yes. Take stones and sand, wait for a \
        dry day, and begin at the bottom.</p><h3>Short?</h3><p>No.</p>";
    let a = article("a-wall", json!({
        "content": content, "title": "Walls \"and\" </script> more", "tags": ["Dry Walls", "dry-walls", "!"],
        "categories": [{ "slug": "guides", "name": "Guides" }],
    }));
    let all = [a.clone(), article("other", json!({ "tags": ["Dry walls"], "title": "Dry walls" })), guide("walls")];
    let v = page(&a, &library(&all), "/images/cards/a.png").unwrap();
    assert_eq!(text(&v, "head_title"), "Walls \"and\" </script> more | HookProbe");
    assert_eq!(text(&v, "description"), "How to build a wall.");
    assert_eq!((text(&v, "image"), text(&v, "image_type")), ("https://hookprobe.com/images/cards/a.png".into(), "image/png".into()));
    assert_eq!((text(&v, "day"), text(&v, "minutes"), text(&v, "robots")), ("March 4, 2030".into(), "1".into(), "index, follow".into()));
    assert_eq!(text(&v, "address_code"), "https%3A%2F%2Fhookprobe.com%2Fblog%2Fa-wall%2F");
    assert_eq!(text(&v, "keywords"), "Dry Walls, dry-walls, !, cybersecurity, HookProbe, edge security");
    assert!(text(&v, "body").starts_with("<h2 id=\"what-is-a-wall\">What is a <em>wall</em>?</h2>"));
    let ids: Vec<String> = list(&v, "contents").iter().map(|c| text(c, "id")).collect();
    assert_eq!(ids, ["what-is-a-wall", "stones-amp-sand", "faq"], "the second of two equal headings has no address");
    assert_eq!(text(&v, "body").matches(" id=").count(), 3);
    assert_eq!(list(&v, "tags").iter().map(|t| text(t, "path")).collect::<Vec<_>>(), ["/blog/tag/dry-walls/"], "each tag once");
    assert_eq!(list(&v, "read_next").iter().map(|t| text(t, "path")).collect::<Vec<_>>(), ["/blog/other/", "/s/walls/"]);

    let schemas = text(&v, "schemas");
    assert_eq!(schemas.matches("</script>").count(), 3, "the title does not end the script");
    let schemas: Vec<Json> = schemas.split("</script>").filter(|s| !s.is_empty()).map(|s| serde_json::from_str(s.split_once('>').unwrap().1).unwrap()).collect();
    assert_eq!(schemas[0]["headline"], a.title.as_str());
    assert_eq!(schemas[0]["description"], "About walls.");
    assert_eq!(schemas[0]["author"]["@type"], "Organization");
    let asked: Vec<&Json> = schemas[1]["mainEntity"].as_array().unwrap().iter().map(|q| &q["name"]).collect();
    assert_eq!(asked, ["What is a wall?", "Can I build one?"], "an answer has at least 50 letters");
    assert_eq!(schemas[2]["itemListElement"].as_array().unwrap().len(), 4);
    assert!(page(&guide("walls"), &library(&all), "/x.png").is_none());
}

#[test]
fn a_page_of_an_article_with_little() {
    let a = article("a-wall", json!({
        "meta_description": null, "excerpt": null, "tags": [], "author": "A Person", "noindex": true, "og_image": "https://a.example/x.webp",
        "title": "A title that has just as many letters as fit into a line", "content": "<h2>One</h2><h2>Two</h2><p>a b\u{a0}c</p>",
    }));
    let mut library = library(std::slice::from_ref(&a));
    library.people.insert("A Person".into(), json!({ "jobTitle": "Mason" }).as_object().unwrap().clone());
    let v = page(&a, &library, "/x.png").unwrap();
    assert_eq!(text(&v, "head_title"), a.title, "no room for the name of the site");
    assert_eq!(text(&v, "robots"), "noindex, follow");
    assert_eq!(text(&v, "description"), "Read this article on HookProbe");
    assert_eq!((text(&v, "image"), text(&v, "image_type")), ("https://a.example/x.webp".into(), "image/webp".into()));
    assert!(["has_contents", "contents", "tags", "has_tags", "topic", "read_next"].iter().all(|k| list(&v, k).is_empty()));
    let schemas = text(&v, "schemas");
    assert!(schemas.contains("\"jobTitle\":\"Mason\"") && schemas.contains("\"@type\":\"Person\"") && !schemas.contains("FAQPage"));
}

#[test]
fn what_counts_as_a_question() {
    let (long, short) = ("a".repeat(50), "a".repeat(49));
    let part = |heading: &str, answer: &str| format!("<h2>{heading}</h2><p>{answer}</p>");
    let content = [part("Green walls?", &long), part("How to build", &long), part("Walls", &long), part("Is a > b?", &long), part("Is it short?", &short)];
    let a = article("a-wall", json!({ "content": content.concat() }));
    let schemas = text(&page(&a, &library(std::slice::from_ref(&a)), "/x.png").unwrap(), "schemas");
    let faq: Json = serde_json::from_str(schemas.split("</script>").nth(1).unwrap().split_once('>').unwrap().1).unwrap();
    let asked: Vec<&Json> = faq["mainEntity"].as_array().unwrap().iter().map(|q| &q["name"]).collect();
    assert_eq!(asked, ["Green walls?", "How to build", "Is a > b?"]);
}

#[test]
fn exact_lengths() {
    let make = |change: Json| {
        let a = article("a-wall", change);
        page(&a, &library(std::slice::from_ref(&a)), "/x.png").unwrap()
    };
    assert_eq!(text(&make(json!({ "title": "a".repeat(48) })), "head_title").len(), 60);
    assert_eq!(text(&make(json!({ "title": "a".repeat(49) })), "head_title").len(), 49);
    assert!(text(&make(json!({ "content": "<p>a  b\n c</p> " })), "schemas").contains("\"wordCount\":3}"));
    assert_eq!(text(&make(json!({ "content": "a ".repeat(238) })), "minutes"), "1");
    assert_eq!(text(&make(json!({ "content": "a ".repeat(239) })), "minutes"), "2");
}

#[test]
fn a_long_answer_is_cut_and_eight_are_enough() {
    let one = |n: usize| format!("<h2>Is it {n}?</h2><p>{}</p>", "ab😀".repeat(200));
    let a = article("a-wall", json!({ "content": (0..12).map(one).collect::<String>() }));
    let v = page(&a, &library(std::slice::from_ref(&a)), "/x.png").unwrap();
    let schemas = text(&v, "schemas");
    let faq: Json = serde_json::from_str(schemas.split("</script>").nth(1).unwrap().split_once('>').unwrap().1).unwrap();
    let all = faq["mainEntity"].as_array().unwrap();
    assert_eq!(all.len(), 8);
    assert_eq!(all[0]["acceptedAnswer"]["text"].as_str().unwrap().encode_utf16().count(), 500);
}

#[test]
fn a_template() {
    let one = |k, v: &str| Values::from([(k, Value::Text(v.into()))]);
    let mut v = one("title", "a <b> & \"c\" {{x}}");
    v.insert("body", Value::Markup("<p>x</p>".into()));
    v.insert("tags", Value::List(vec![one("name", "1"), one("name", "2")]));
    v.insert("none", Value::List(vec![]));
    let fill = |t: &str| press::fill(t, &v);
    assert_eq!(fill("<h1>{{title}}</h1>{{body}}").unwrap(), "<h1>a &lt;b&gt; &amp; &quot;c&quot; {{x}}</h1><p>x</p>");
    assert_eq!(fill("{{#tags}}<i>{{name}}{{body}}</i>{{/tags}}.{{#none}}a{{/none}}").unwrap(), "<i>1<p>x</p></i><i>2<p>x</p></i>.");
    let bad = |t: &str, why: BadTemplate| assert_eq!(fill(t), Err(why), "{t}");
    bad("{{name}}", BadTemplate::Unknown("name".into()));
    bad("{{tags}}", BadTemplate::Kind("tags".into()));
    bad("{{#title}}{{/title}}", BadTemplate::Kind("title".into()));
    bad("{{#body}}{{/body}}", BadTemplate::Kind("body".into()));
    assert_eq!(fill("{{#none}}{{name}}{{/none}}").unwrap(), "");
    bad("{{#tags}}", BadTemplate::Open("tags".into()));
    bad("{{/tags}}", BadTemplate::Open("/tags".into()));
    bad("{{title", BadTemplate::Open("title".into()));
    bad("{{#none}}{{#tags}}{{/none}}", BadTemplate::Open("tags".into()));
    bad("{{#none}}{{/tags}}{{/none}}", BadTemplate::Open("/tags".into()));
    bad("{{#tags}}{{#tags}}{{/tags}}{{/tags}}", BadTemplate::Open("tags".into()));
    let deep = |v: Values, k| Values::from([(k, Value::List(vec![v]))]);
    let v = deep(deep(deep(deep(Values::new(), "d"), "c"), "b"), "a");
    assert_eq!(press::fill("{{#a}}{{#b}}{{#c}}x{{/c}}{{/b}}{{/a}}", &v).unwrap(), "x");
    assert_eq!(press::fill("{{#a}}{{#b}}{{#c}}{{#d}}x{{/d}}{{/c}}{{/b}}{{/a}}", &v), Err(BadTemplate::Kind("d".into())), "at most three lists in each other");
}

#[test]
fn lists() {
    let mut all: Vec<Article> = (1..=13)
        .map(|n| article(&format!("wall-{n}"), json!({ "published_at": format!("2030-01-{n:02}T00:00:00Z"), "tags": ["Walls", "walls"] })))
        .collect();
    all.push(article("feb", json!({ "published_at": "2029-02-01T00:00:00Z", "tags": ["walls", "Zebra", "apple"] })));
    all.push(article("hidden", json!({ "noindex": true, "tags": ["Secret"] })));
    all.push(article("moved", json!({ "canonical_url": "/blog/wall-1", "tags": ["Old"], "categories": [{ "slug": "guides", "name": "Guides" }] })));
    all.push(guide("walls"));
    let known = "/blog/page/2/\n/blog/page/3/\n/blog/tag/walls/page/9\n/blog/tag/apple/page/2/\n/about/\n/blog/page/x/";
    let l = Library::new(all.iter(), &topics(), &BTreeMap::from([("/old/".into(), "/blog/moved/".into())]), known.lines()).unwrap();
    let got: Vec<(String, String, usize, usize)> = l.lists().into_iter().map(|x| (x.path.clone(), x.name.clone(), x.len(), x.pages())).collect();
    let want = [
        ("/blog/", "Blog", 14, 2), ("/blog/tag/walls/", "walls", 14, 2), ("/blog/tag/apple/", "apple", 1, 1), ("/blog/tag/zebra/", "Zebra", 1, 1),
        ("/blog/archive/2030/01/", "January 2030", 13, 2), ("/blog/archive/2030/", "2030", 13, 2),
        ("/blog/archive/2029/02/", "February 2029", 1, 1), ("/blog/archive/2029/", "2029", 1, 1),
    ];
    assert_eq!(got, want.map(|(p, n, a, b)| (p.to_string(), n.to_string(), a, b)));
    let moved = |from: &str| l.moved.get(from).map(String::as_str);
    assert_eq!(moved("/blog/moved/"), Some("/blog/wall-1/"));
    assert_eq!(moved("/old/"), Some("/blog/wall-1/"), "in one step");
    for list in ["/blog/tag/old/", "/blog/tag/secret/", "/blog/category/guides/", "/blog/page/3/"] {
        assert_eq!(moved(list), Some("/blog/"), "{list}");
    }
    assert_eq!(moved("/blog/tag/walls/page/9/"), Some("/blog/tag/walls/"));
    assert_eq!(moved("/blog/tag/apple/page/2/"), Some("/blog/tag/apple/"));
    assert_eq!(l.moved.len(), 8);
}

#[test]
fn addresses_that_lead_in_a_circle_are_an_error() {
    let to = |slug: &str, to: &str| article(slug, json!({ "canonical_url": format!("https://hookprobe.com/blog/{to}/") }));
    let new = |all: &[Article]| Library::new(all.iter(), &topics(), &BTreeMap::new(), [].into_iter()).map(|l| l.moved.len());
    assert_eq!(new(&[to("a", "a")]), Ok(0), "an article may name itself");
    assert_eq!(new(&[to("a", "b"), to("b", "a")]), Err(Circle("/blog/a/".into())));
}

#[test]
fn feeds_and_maps() {
    let all = [
        article("cve-2030-1234", json!({ "title": "A & B", "excerpt": null, "author": "P & Q", "featured_image": "https://a.example/x.jpg?a=1&b=2" })),
        article("older", json!({ "published_at": "2029-01-01T00:00:00Z" })),
        article("hidden", json!({ "noindex": true })),
        guide("walls"),
    ];
    let l = library(&all);
    let feed = rss(&l);
    assert!(feed.contains("<lastBuildDate>Mon, 04 Mar 2030 05:06:07 GMT</lastBuildDate>"));
    assert!(feed.contains("<title>A &amp; B</title>\n      <link>https://hookprobe.com/blog/cve-2030-1234/</link>"));
    assert!(feed.contains("<description>A &amp; B</description>\n      <author>P &amp; Q</author>\n      <category>Security</category>\n      <enclosure url=\"https://a.example/x.jpg?a=1&amp;b=2\""));
    assert_eq!(feed.matches("<item>").count(), 2);
    let map = sitemap_articles(&l);
    assert_eq!((map.matches("<url>").count(), map.matches("<image:image>").count()), (2, 1));
    assert!(map.contains("<loc>https://hookprobe.com/blog/older/</loc>\n    <lastmod>2030-04-01</lastmod>") && !map.contains("hidden"));
    let map = sitemap_guides(&l);
    assert!(map.contains("<loc>https://hookprobe.com/s/walls/</loc>\n    <lastmod>2030-01-02</lastmod>\n    <changefreq>weekly</changefreq>\n    <priority>0.7</priority>"));
    let search: Json = serde_json::from_str(&search_list(&l)).unwrap();
    assert_eq!(search[0], json!({ "slug": "cve-2030-1234", "title": "A & B", "excerpt": "", "at": "2030-03-04T05:06:07.891Z", "topic": "security", "name": "Security", "tags": "Walls" }));
    assert_eq!(search.as_array().unwrap().len(), 2);
    let many: Vec<Article> = (0..60).map(|n| article(&format!("wall-{n}"), json!({}))).collect();
    assert_eq!(rss(&library(&many)).matches("<item>").count(), 50);
    let none = library(&[guide("walls")]);
    assert!(rss(&none).contains("<lastBuildDate></lastBuildDate>") && search_list(&none) == "[]");
}

#[test]
fn a_rare_word_says_more() {
    let tagged = |slug: &str, tags: &[&str]| article(slug, json!({ "title": "x", "tags": tags }));
    let mut all = vec![tagged("me", &["common", "rare"]), tagged("near", &["rare", "one"]), tagged("both", &["common", "rare"])];
    all.extend((0..5).map(|n| tagged(&format!("far-{n}"), &["common", "one"])));
    let l = library(&all);
    let next: Vec<String> = l.related(&all[0]).into_iter().map(|(p, _)| p).collect();
    assert_eq!(next, ["/blog/both/", "/blog/near/", "/blog/far-0/", "/blog/far-1/"]);
}

#[test]
fn many_other_words_say_less() {
    let tagged = |slug: &str, tags: &[&str]| article(slug, json!({ "title": "x", "tags": tags }));
    let all = [
        tagged("me", &["wall", "sand"]),
        tagged("much", &["wall", "one", "two", "three", "four"]),
        tagged("one", &["wall"]),
        tagged("two", &["wall", "sand", "five"]),
        tagged("more", &["sand", "one", "two", "three", "four", "five"]),
        tagged("last", &["sand", "one", "two", "three", "four", "five", "six"]),
    ];
    let next: Vec<String> = library(&all).related(&all[0]).into_iter().map(|(p, _)| p).collect();
    assert_eq!(next, ["/blog/two/", "/blog/one/", "/blog/much/", "/blog/more/"]);
    let all = [
        tagged("me", &["wall", "sand"]),
        tagged("wide", &["wall", "sand", "one", "two", "three"]),
        tagged("near", &["wall"]),
        tagged("last", &["sand", "one", "two", "three", "four", "five", "six"]),
    ];
    assert_eq!(library(&all).related(&all[0])[0].0, "/blog/near/", "two words of five are less than one of one");
}

#[test]
fn lists_of_topics() {
    let all = [article("cve-2030-1234", json!({})), article("by-hand", json!({})), article("cve-2030-1235", json!({}))];
    let got: Vec<(String, usize)> = library(&all).lists().iter().filter(|l| l.path.contains("category")).map(|l| (l.path.clone(), l.len())).collect();
    assert_eq!(got, [("/blog/category/security/".to_string(), 2), ("/blog/category/guides/".to_string(), 1)]);
    assert!(library(&all).lists().iter().all(|l| !l.is_empty()));
    assert!(library(&[]).lists().iter().all(|l| l.is_empty() && l.pages() == 1));
}
