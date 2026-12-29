// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The values of an article's page.

use crate::markup::untagged;
use crate::{Article, Library, Value, Values, SITE};
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde_json::json;

const TEAM: &str = "HookProbe Team";

/// All marks that the template of an article may hold. `card` is the address of the picture for sharing that was drawn for it,
/// `/images/cards/some-article.png`; a picture that a person chose goes first. None for a guide or a comparison: their page
/// has other parts.
pub fn page(a: &Article, library: &Library, card: &str) -> Option<Values> {
    if a.folder != crate::Folder::Blog {
        return None;
    }
    let text = library.safe(a);
    let description = a.meta_description.as_ref().or(a.excerpt.as_ref()).map_or("Read this article on HookProbe", String::as_str);
    let summary = a.excerpt.as_deref().unwrap_or(description);
    let image = a.share.clone().unwrap_or_else(|| format!("{SITE}{card}"));
    let address = format!("{SITE}{}", a.path());
    let author = a.author.as_deref().unwrap_or(TEAM);
    let topic = a.topics.first();
    let words = text.split(char::is_whitespace).filter(|w| !w.is_empty()).count();
    let keywords: Vec<&str> = a.tags.iter().map(String::as_str).chain(["cybersecurity", "HookProbe", "edge security"]).collect();
    let (body, contents) = contents(&text);

    let mut out = Values::new();
    let mut put = |name, value: &str| {
        out.insert(name, Value::Text(value.into()));
    };
    put("head_title", &head_title(a.meta_title.as_deref().unwrap_or(&a.title)));
    put("image_words", a.meta_title.as_deref().unwrap_or(&a.title));
    put("title", &a.title);
    put("description", description);
    put("robots", if a.noindex { "noindex, follow" } else { "index, follow" });
    put("keywords", &keywords.join(", "));
    put("author", author);
    put("address", &address);
    put("image", &image);
    put("image_type", image_type(&image));
    put("published", &a.published.iso());
    put("modified", &a.updated.iso());
    put("day", &a.published.long());
    put("minutes", &format!("{}", words.div_ceil(238).max(1)));
    put("section", topic.map_or("Technology", |t| &t.name));
    put("address_code", &code(&address));
    put("title_code", &code(&a.title));

    let list = |all: Vec<Values>| Value::List(all);
    let one = |name, value: &str| Values::from([(name, Value::Text(value.into()))]);
    let pair = |path: &str, name: &str| Values::from([("path", Value::Text(path.into())), ("name", Value::Text(name.into()))]);
    out.insert("keyword_list", list(keywords.iter().map(|k| one("keyword", k)).collect()));
    out.insert("topic", list(topic.iter().map(|t| pair(&format!("/blog/category/{}/", t.slug), &t.name)).collect()));
    let shown: Vec<Values> = if contents.len() > 2 {
        contents.iter().map(|(id, name)| Values::from([("id", Value::Text(id.clone())), ("heading", Value::Markup(name.clone()))])).collect()
    } else {
        Vec::new()
    };
    out.insert("has_contents", list(if shown.is_empty() { Vec::new() } else { alloc::vec![Values::new()] }));
    out.insert("contents", list(shown));
    out.insert("read_next", list(library.related(a).into_iter().map(|(path, title)| pair(&path, title)).collect()));
    let tags: Vec<Values> = library.tags_of(a).iter().map(|(path, name)| pair(path, name)).collect();
    out.insert("has_tags", list(if tags.is_empty() { Vec::new() } else { alloc::vec![Values::new()] }));
    out.insert("tags", list(tags));

    let us = json!({ "@type": "Organization", "name": "HookProbe", "logo": { "@type": "ImageObject", "url": format!("{SITE}/images/hookprobe-logo-ink.svg") } });
    let mut schemas = script(&json!({
        "@context": "https://schema.org", "@type": "BlogPosting", "headline": a.title, "description": summary, "image": image,
        "datePublished": a.published.iso(), "dateModified": a.updated.iso(), "author": who(author, library), "publisher": us,
        "mainEntityOfPage": { "@type": "WebPage", "@id": address }, "keywords": keywords.join(", "),
        "articleSection": topic.map_or("Technology", |t| &t.name), "wordCount": words,
    }));
    let questions: Vec<serde_json::Value> = questions(&body)
        .into_iter()
        .map(|(q, answer)| json!({ "@type": "Question", "name": q, "acceptedAnswer": { "@type": "Answer", "text": answer } }))
        .collect();
    if !questions.is_empty() {
        schemas.push_str(&script(&json!({ "@context": "https://schema.org", "@type": "FAQPage", "mainEntity": questions })));
    }
    let mut trail = alloc::vec![("Home", Some(format!("{SITE}/"))), ("Blog", Some(format!("{SITE}/blog/")))];
    trail.extend(topic.map(|t| (t.name.as_str(), Some(format!("{SITE}/blog/category/{}/", t.slug)))));
    trail.push((&a.title, None));
    let trail: Vec<serde_json::Value> = (1..)
        .zip(trail)
        .map(|(n, (name, item))| match item {
            Some(item) => json!({ "@type": "ListItem", "position": n, "name": name, "item": item }),
            None => json!({ "@type": "ListItem", "position": n, "name": name }),
        })
        .collect();
    schemas.push_str(&script(&json!({ "@context": "https://schema.org", "@type": "BreadcrumbList", "itemListElement": trail })));
    out.insert("schemas", Value::Markup(schemas));
    out.insert("body", Value::Markup(body));
    Some(out)
}

fn script(json: &serde_json::Value) -> String {
    // inside a script nothing may look like its end
    format!("<script type=\"application/ld+json\">{}</script>", json.to_string().replace('<', "\\u003c"))
}

fn who(author: &str, library: &Library) -> serde_json::Value {
    let low = author.to_lowercase();
    if low.split(|c: char| !c.is_alphanumeric()).any(|w| w == "team" || w == "hookprobe") {
        json!({
            "@type": "Organization", "name": "HookProbe", "url": format!("{SITE}/about/"),
            "logo": format!("{SITE}/images/hookprobe-logo-ink.svg"), "sameAs": ["https://github.com/hookprobe"],
        })
    } else {
        let mut one = json!({ "@type": "Person", "name": author, "url": format!("{SITE}/about/") });
        if let (Some(one), Some(more)) = (one.as_object_mut(), library.people.get(author)) {
            one.extend(more.clone());
        }
        one
    }
}

/// The name of the site stands behind a title that has room for it: a search engine shows about 60 characters.
fn head_title(title: &str) -> String {
    let end = " | HookProbe";
    if title.contains("HookProbe") || title.encode_utf16().count() + end.len() > 60 {
        title.into()
    } else {
        format!("{title}{end}")
    }
}

fn image_type(image: &str) -> &'static str {
    if image.ends_with(".png") {
        "image/png"
    } else if image.ends_with(".webp") {
        "image/webp"
    } else {
        "image/jpeg"
    }
}

/// For a value in an address: everything but letters, digits and a few signs as `%20`.
fn code(s: &str) -> String {
    s.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
        out
    })
}

/// Gives each `h2` an address of its own, and lists them. A second one with the same words gets none.
fn contents(text: &str) -> (String, Vec<(String, String)>) {
    let mut out = String::with_capacity(text.len());
    let mut all: Vec<(String, String)> = Vec::new();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("<h2") {
        let Some((attributes, inner)) = after.split_once('>') else { break };
        let Some((inner, further)) = inner.split_once("</h2>") else { break };
        let name = untagged(inner);
        let id = crate::words(&name);
        out.push_str(before);
        out.push_str("<h2");
        out.push_str(attributes);
        if !id.is_empty() && ids.insert(id.clone()) {
            out.push_str(&format!(" id=\"{id}\""));
            all.push((id, name));
        }
        out.push('>');
        out.push_str(inner);
        out.push_str("</h2>");
        rest = further;
    }
    out.push_str(rest);
    (out, all)
}

const QUESTIONS: usize = 8;

/// Headings that ask something, with the first paragraph below them. At most [`QUESTIONS`].
fn questions(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (heading, below) in sections(text, "h2") {
        let low = heading.to_lowercase();
        if low.split(|c: char| !c.is_alphanumeric()).any(|w| w == "faq") || low.contains("frequently asked") {
            sections(below, "h3").into_iter().for_each(|(q, below)| ask(&mut out, q, below));
        } else {
            ask(&mut out, heading, below);
        }
    }
    out
}

fn ask(out: &mut Vec<(String, String)>, question: String, below: &str) {
    const FIRST: &[&str] =
        &["what", "how", "why", "when", "where", "who", "should", "can", "is", "are", "does", "do", "will", "would", "could"];
    let low = question.to_lowercase();
    let first = low.split(|c: char| !c.is_alphanumeric()).next().unwrap_or("");
    if out.len() == QUESTIONS {
        return;
    }
    if !question.ends_with('?') && !FIRST.contains(&first) {
        return;
    }
    let paragraph = below.match_indices("<p").find_map(|(at, _)| {
        let (tag, inner) = below[at + 2..].split_once('>')?;
        (tag.is_empty() || tag.starts_with(' ')).then(|| inner.split("</p>").next())?
    });
    let mut answer = paragraph.map(untagged).unwrap_or_default();
    let units = |s: &str| s.encode_utf16().count();
    if units(&answer) < 50 || out.iter().any(|(q, _)| *q == question) {
        return;
    }
    while units(&answer) > 500 {
        answer.pop();
    }
    out.push((question, answer));
}

/// Each heading of this kind without its tags, and the markup below it up to the next one.
fn sections<'a>(text: &'a str, kind: &str) -> Vec<(String, &'a str)> {
    let (begin, end) = (format!("<{kind}"), format!("</{kind}>"));
    text.split(&begin)
        .skip(1)
        .filter_map(|part| {
            let (heading, below) = part.split_once('>')?.1.split_once(&end)?;
            Some((untagged(heading).to_string(), below))
        })
        .collect()
}
