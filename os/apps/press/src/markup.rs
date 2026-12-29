// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! From the text of an article to markup that may stand in a page. Written new from a list of what is allowed, so that a trick
//! nobody thought of comes out as text.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

const ALLOWED: &[&str] = &[
    "p", "li", "strong", "h2", "h3", "h4", "code", "a", "ul", "ol", "pre", "b", "i", "em", "div", "aside", "section", "hr", "br", "table", "thead",
    "tbody", "tr", "td", "th", "dl", "dt", "dd", "blockquote",
];
const SINGLE: &[&str] = &["br", "hr"];
/// The frame of a page. An article has none, some were written with one.
const FRAME: &[&str] = &["html", "head", "body", "meta", "article"];
/// These go with all they hold.
const GONE: &[&str] = &["script", "style", "title"];

/// So that no text takes long: a longer tag is text, and deeper than this no element begins.
const TAG: usize = 2048;
const DEEP: usize = 32;

/// What is known about the addresses of our own site.
#[derive(Clone, Copy)]
pub struct Links<'a> {
    /// Whether somebody wrote the article with this address, `some-article`.
    pub written: &'a dyn Fn(&str) -> bool,
    /// `/blog/old/` leads to `/blog/new/`.
    pub moved: &'a BTreeMap<String, String>,
}

/// Markup of the allowed elements only, every one closed again, and every other `<` as a character. The page has a title of its
/// own, so `h1` becomes `h2`. Links into our site lead straight to the page they mean.
pub fn safe(text: &str, links: &Links) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 16);
    let mut open: Vec<&str> = Vec::new();
    let mut rest = text;
    // an end that is not found once is not there further on either
    let mut missing: Vec<&str> = Vec::new();
    while let Some(at) = rest.find('<') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some((tag, after)) = Tag::read(rest) else {
            let end = if rest.starts_with("<!--") {
                Some("-->")
            } else if rest.starts_with("<!") || rest.starts_with("<?") {
                Some(">")
            } else {
                None
            };
            let end = end.filter(|end| !missing.contains(end));
            match end.and_then(|end| rest.split_once(end)) {
                Some((_, after)) => rest = after,
                None => {
                    missing.extend(end);
                    out.push_str("&lt;");
                    rest = &rest[1..];
                }
            }
            continue;
        };
        let lower = tag.name.to_ascii_lowercase();
        if FRAME.contains(&lower.as_str()) {
            rest = after;
            continue;
        }
        if let Some(name) = GONE.iter().find(|g| **g == lower) {
            if tag.ends {
                rest = after;
                continue;
            }
            if !missing.contains(name) {
                if let Some(end) = end_of(after, name) {
                    rest = end;
                    continue;
                }
                missing.push(name);
            }
        }
        let name = if lower == "h1" { "h2" } else { &lower };
        let Some(name) = ALLOWED.iter().find(|a| **a == name) else {
            out.push_str("&lt;"); // a word of an example, such as <interface>
            rest = &rest[1..];
            continue;
        };
        rest = after;
        if !tag.ends {
            begin(&mut out, &mut open, name);
            if open.len() == DEEP {
                continue;
            }
            write(&mut out, name, &tag, links);
            if !SINGLE.contains(name) {
                open.push(name);
            }
        } else if let Some(at) = open.iter().rposition(|o| o == name) {
            for name in open.drain(at..).rev() {
                close(&mut out, name);
            }
        }
    }
    out.push_str(rest);
    for name in open.into_iter().rev() {
        close(&mut out, name);
    }
    out
}

/// HTML ends some elements by itself when another one begins: a paragraph at a list, an item at the next one. Some articles rely on
/// it. Here it is written out, so that every end in the page has its beginning.
fn begin(out: &mut String, open: &mut Vec<&str>, name: &str) {
    let (ends, not_beyond): (&[&str], &[&str]) = match name {
        "strong" | "b" | "i" | "em" | "code" | "br" => return,
        "a" => (&["a"], &["td", "th"]),
        "li" => (&["li"], &["ul", "ol"]),
        "dt" | "dd" => (&["dt", "dd"], &["dl"]),
        "td" | "th" => (&["td", "th"], &["table"]),
        "tr" => (&["tr"], &["table"]),
        "thead" | "tbody" => (&["thead", "tbody"], &["table"]),
        _ => (&[], &[]),
    };
    let found = open.iter().rposition(|o| ends.contains(o) || not_beyond.contains(o)).filter(|at| open.get(*at).is_some_and(|o| ends.contains(o)));
    let paragraph = open.iter().rposition(|o| matches!(*o, "p" | "td" | "th")).filter(|at| name != "a" && open.get(*at) == Some(&"p"));
    let first = match (found, paragraph) {
        (Some(a), Some(b)) => a.min(b),
        (a, b) => match a.or(b) {
            Some(at) => at,
            None => return,
        },
    };
    for name in open.drain(first..).rev() {
        close(out, name);
    }
}

fn close(out: &mut String, name: &str) {
    out.push_str("</");
    out.push_str(name);
    out.push('>');
}

fn write(out: &mut String, name: &str, tag: &Tag, links: &Links) {
    out.push('<');
    out.push_str(name);
    let mut seen: Vec<&str> = Vec::new();
    for (key, value) in &tag.values {
        let key = key.to_ascii_lowercase();
        let simple = |extra: &str| value.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c));
        let kept = match (name, key.as_str()) {
            ("a", "href") => link(value, links).map(|v| ("href", v)),
            ("a", "rel") if simple(" ") => Some(("rel", value.to_string())),
            ("a", "target") if *value == "_blank" => Some(("target", value.to_string())),
            ("ol", "start") if simple("") => Some(("start", value.to_string())),
            (_, "class") if simple(" -_") => Some(("class", value.to_string())),
            _ => None,
        };
        if let Some((key, value)) = kept.filter(|(key, _)| !seen.contains(key)) {
            seen.push(key);
            out.push_str(&format!(" {key}=\"{}\"", value.replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;")));
        }
    }
    out.push('>');
}

/// Where a link may lead, or None for one that is none.
fn link(to: &str, links: &Links) -> Option<String> {
    let begins = |s: &str| to.get(..s.len()).is_some_and(|t| t.eq_ignore_ascii_case(s));
    if begins("https://") || begins("http://") || begins("mailto:") || to.starts_with('#') {
        return Some(to.into());
    }
    let (path, rest) = to.split_at(to.find(['?', '#']).unwrap_or(to.len()));
    let path = path.strip_suffix('/').unwrap_or(path);
    if path.is_empty() {
        return to.starts_with('/').then(|| to.into());
    }
    let parts = path.strip_prefix('/').unwrap_or(path);
    let word = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !parts.split('/').all(word) {
        // a file such as /rss.xml. `//other.example` is another site and none of ours
        return (path.starts_with('/') && parts.split('/').all(|p| !p.is_empty() && !p.contains([':', '\\', '&', '"', '<', '>']))).then(|| to.into());
    }
    let full = if path.starts_with('/') {
        format!("{path}/")
    } else if (links.written)(path) {
        format!("/blog/{path}/")
    } else {
        return None;
    };
    Some(format!("{}{rest}", links.moved.get(&full).unwrap_or(&full)))
}

/// Behind the end of the element `name`.
fn end_of<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    s.match_indices("</").find_map(|(at, _)| {
        let (tag, after) = Tag::read(&s[at..])?;
        tag.name.eq_ignore_ascii_case(name).then_some(after)
    })
}

/// One tag, as a browser reads it.
struct Tag<'a> {
    name: &'a str,
    ends: bool,
    values: Vec<(&'a str, &'a str)>,
}

impl<'a> Tag<'a> {
    /// `s` begins with `<`. None when that is no tag or it does not end soon.
    fn read(s: &'a str) -> Option<(Tag<'a>, &'a str)> {
        let near = (0..=TAG.min(s.len())).rev().find_map(|end| s.get(..end))?;
        let (tag, after) = Tag::read_all(near)?;
        Some((tag, s.get(near.len() - after.len()..)?))
    }

    fn read_all(s: &'a str) -> Option<(Tag<'a>, &'a str)> {
        let gap = |c: char| c.is_ascii_whitespace() || c == '/';
        let s = s.strip_prefix('<')?;
        let (ends, s) = s.strip_prefix('/').map_or((false, s), |s| (true, s));
        if !s.starts_with(|c: char| c.is_ascii_alphabetic()) {
            return None;
        }
        let (name, mut rest) = s.split_at(s.find(|c| gap(c) || c == '>')?);
        let mut values = Vec::new();
        loop {
            rest = rest.trim_start_matches(gap);
            if let Some(after) = rest.strip_prefix('>') {
                return Some((Tag { name, ends, values }, after));
            }
            let len = rest.char_indices().skip(1).find(|(_, c)| gap(*c) || matches!(c, '=' | '>')).map(|(i, _)| i)?;
            let (key, after) = rest.split_at(len);
            rest = after.trim_start();
            let Some(value) = rest.strip_prefix('=') else { continue };
            let value = value.trim_start();
            // some texts came with the escapes of the JSON they were cut from: href=\"/pricing\"
            let value = value.trim_start_matches('\\');
            let quoted = ['"', '\''].into_iter().find_map(|q| value.strip_prefix(q)?.split_once(q));
            let (value, after) = match quoted {
                Some((value, after)) => (value.trim_end_matches('\\'), after),
                None if value.starts_with(['"', '\'']) => return None,
                None => value.split_at(value.find(|c: char| c.is_ascii_whitespace() || c == '>')?),
            };
            values.push((key, value));
            rest = after;
        }
    }
}

/// `text` without its tags. For markup that [`safe`] has made: there every `<` begins one.
pub(crate) fn untagged(markup: &str) -> String {
    let mut out = String::with_capacity(markup.len());
    let mut inside = false;
    for c in markup.chars() {
        match c {
            '<' => inside = true,
            '>' if inside => inside = false,
            c if !inside => out.push(c),
            _ => {}
        }
    }
    out.trim().into()
}
