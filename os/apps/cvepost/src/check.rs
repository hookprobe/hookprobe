// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! What a model's answer about a flaw must not hold.

use crate::Entry;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// The tags of a post, and nothing in them. All others are refused, so a new way to run a script needs no new rule.
const TAGS: &[&str] = &["p", "h2", "h3", "h4", "ul", "ol", "li", "strong", "b", "em", "i"];
/// "Our system" on our own page is a system of HookProbe.
const OURS: &[&str] = &["system", "platform", "product", "solution", "engine", "device", "team", "network", "own"];
const FIX: &[&str] = &["patch", "update", "upgrade", "fix"];

/// The reasons against an answer: `heads` are its titles and summaries, `body` its text.
pub(crate) fn answer(e: &Entry, heads: &[&str; 4], body: &str) -> Vec<String> {
    let mut why = Vec::new();
    if heads.iter().any(|h| h.contains(['<', '>'])) {
        why.push("a title or a summary holds markup".into());
    }
    if let Err(tag) = tags(body) {
        why.push(format!("only <{}> without anything in them are allowed, each closed again: {tag}", TAGS.join("> <")));
    }
    // what cannot be read is refused by the last look
    let text = truth::text(body).unwrap_or_default();
    let mut all = heads.join(" . ");
    all.push_str(" . ");
    all.push_str(&text);
    if let Some(said) = speaks_as_us(&all) {
        why.push(format!("it says \"{said}\": on our page that means us"));
    }
    let known: Vec<&str> = [e.product.as_str(), &e.vendor, &e.description, &e.notes].into_iter().flat_map(versions).collect();
    why.extend(once(versions(&all).filter(|v| !known.contains(v))).iter().map(|v| format!("{v} is not in the facts")));
    let upper = all.to_ascii_uppercase();
    why.extend(once(cves(&upper).filter(|c| *c != e.cve)).iter().map(|c| format!("{c} is another CVE")));
    if !words(&text).any(|w| FIX.iter().any(|f| w.to_lowercase().starts_with(f))) {
        why.push("it does not tell the reader to install the fix".into());
    }
    let count = text.split_whitespace().count();
    if !(350..=1100).contains(&count) {
        why.push(format!("it has {count} words; 500 to 800 were asked for"));
    }
    why
}

fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !c.is_alphanumeric() && c != '_').filter(|w| !w.is_empty())
}

/// Sorted, each once, and at most ten: they go into the next prompt.
fn once<'a>(found: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut out: Vec<&str> = found.collect();
    out.sort_unstable();
    out.dedup();
    out.truncate(10);
    out
}

fn speaks_as_us(s: &str) -> Option<String> {
    let mut before = "";
    for w in words(s) {
        let is = |x: &str| w.eq_ignore_ascii_case(x);
        if is("we") {
            return Some(w.into());
        }
        if before.eq_ignore_ascii_case("our") && OURS.iter().any(|o| is(o) || w.strip_suffix(['s', 'S']).is_some_and(|w| w.eq_ignore_ascii_case(o))) {
            return Some(format!("{before} {w}"));
        }
        before = w;
    }
    None
}

/// Whole versions such as `11.25` or `7.4.x`: `1.2` is not a part of the first one. A score such as 9.8 looks the same.
fn versions(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '.')).filter_map(|w| {
        let w = w.trim_matches('.');
        let w = w.strip_prefix(['v', 'V']).unwrap_or(w);
        let numbers = w.starts_with(|c: char| c.is_ascii_digit()) && w.as_bytes().windows(3).any(|b| b[0].is_ascii_digit() && b[1] == b'.' && b[2].is_ascii_digit());
        numbers.then_some(w)
    })
}

/// The CVE numbers in a text of capital letters.
pub(crate) fn cves(s: &str) -> impl Iterator<Item = &str> {
    s.match_indices("CVE-").filter_map(|(at, _)| {
        let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
        let after = &s[at + 4..];
        let (year, rest) = (digits(after), after.get(4..)?.strip_prefix('-')?);
        let number = digits(rest);
        (year == 4 && (4..=7).contains(&number)).then(|| &s[at..at + 9 + number])
    })
}

/// Every tag is one of [`TAGS`], holds nothing else, and is closed in its turn. Otherwise: the place where it is not so.
fn tags(body: &str) -> Result<(), &str> {
    let mut open: Vec<&str> = Vec::new();
    for (at, _) in body.match_indices('<') {
        let rest = &body[at + 1..];
        // as in a browser: before anything else, `<` is a character
        if !rest.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?')) {
            continue;
        }
        let here = rest.find('>').map_or(rest, |end| &rest[..end]);
        let bad = here.char_indices().nth(40).map_or(here, |(i, _)| &here[..i]);
        if !rest[here.len()..].starts_with('>') {
            return Err(bad);
        }
        match here.strip_prefix('/') {
            Some(name) if open.pop() == Some(name) => {}
            None if TAGS.contains(&here) => open.push(here),
            _ => return Err(bad),
        }
    }
    open.last().map_or(Ok(()), |tag| Err(tag))
}
