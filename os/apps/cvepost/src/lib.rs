// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The post about a flaw that attackers already use.
//!
//! [`Feed`] reads CISA's list of exploited flaws, [`choose`] picks one that has no post yet, [`prompt`] asks a model to explain
//! it, and [`finish`] checks the answer and makes the post. The model explains; it never writes about HookProbe. Dates, links
//! and our closing words come from this crate and from CISA's entry.
//!
//! No clock, no network: the caller says which day counts as recent, and brings the bytes. No input makes the crate panic.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod check;
mod feed;

pub use feed::{BadList, Entry, Feed, Recent};

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use truth::{last_look, Refusal, Text, CLOSING};

/// A post that may go on to the check of the whole site ([`truth::findings`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Post {
    /// The last part of its address.
    pub address: String,
    pub title: String,
    pub excerpt: String,
    pub content: String,
    pub seo_title: String,
    pub seo_description: String,
}

/// The first entry whose flaw has no post yet. `written` gets the CVE number in capital letters and has to look at the address
/// and the title of every article, whatever its state. None: no post today.
pub fn choose(entries: &[Entry], written: impl Fn(&str) -> bool) -> Option<&Entry> {
    entries.iter().find(|e| !written(&e.cve))
}

/// The question to a model. `refused_because` holds the reasons for which [`finish`] refused its last answer.
pub fn prompt(e: &Entry, refused_because: Option<&str>) -> String {
    let ransom = if e.ransomware { "Known: say so early" } else { "nothing known: do not mention it" };
    let weakness = if e.weaknesses.is_empty() { "not given".into() } else { e.weaknesses.join(", ") };
    let again = refused_because.map(|r| format!("YOUR LAST ANSWER WAS REFUSED. Correct this: {r}")).unwrap_or_default();
    let (cve, name, flaw, added, due) = (&e.cve, e.name(), &e.description, &e.added, &e.due);
    format!(
        r#"Write an urgent, clear blog post about {cve} for people who run {name}.

FACTS (the only ones you have)
- Flaw: {flaw}
- Attackers already use it: CISA added it to its list of exploited flaws on {added}
- US federal agencies must fix it by {due}
- Ransomware use: {ransom}
- Weakness types: {weakness}

WRITE
- A title that makes an owner of this product stop: {cve}, the product, and that attackers use it now
- First paragraph: what is wrong, who is affected, what to do today
- Then: what an attacker gains, how this type of flaw works in general, what to do now (the vendor's update first, then
  limiting access), what to look for in the product's own logs, and an FAQ as <h2>FAQ</h2> with three <h3> questions
- 500 to 800 words, short sentences, HTML with <h2>, <h3>, <p>, <ul>. Strong words are fine when the facts carry them

NEVER
- Name HookProbe or any security product. Our own text is added later
- Give a version number, a score, a link, a file path, an endpoint, a date or another CVE number that is not in the facts.
  Say that the vendor's advisory has it
- Write "we", "our" or "us", not even in the questions of the FAQ: ask "Is an internal system safe?", not "Our system is internal"
- Give code, rules or configuration
- Present a workaround as a fix. It only buys time: the update is still needed
{again}
Return ONLY valid JSON: {{"title": "...", "excerpt": "...", "content": "...", "seo_title": "at most 60 characters, starts with {cve}", "seo_description": "at most 155 characters"}}"#
    )
}

/// The post out of a model's answer, or every reason against it. The reasons go into the next [`prompt`].
pub fn finish(e: &Entry, answer: &str) -> Result<Post, Vec<String>> {
    let [mut title, excerpt, body, mut seo_title, seo_description] =
        fields(answer).ok_or_else(|| Vec::from(["the answer is not the JSON that was asked for".to_string()]))?;
    let mut why = check::answer(e, &[&title, &excerpt, &seo_title, &seo_description], &body);
    for t in [&mut title, &mut seo_title] {
        if !t.contains(&e.cve) {
            *t = format!("{}: {t}", e.cve);
        }
    }
    let content = [&facts(e), &body, &sources(e), CLOSING].concat();
    let post = Post { address: address(e), title, excerpt, content, seo_title, seo_description };
    let text = Text {
        address: &post.address,
        title: &post.title,
        meta_title: Some(&post.seo_title),
        excerpt: Some(&post.excerpt),
        meta_description: Some(&post.seo_description),
        content: &post.content,
        ..Text::default()
    };
    match last_look(&text) {
        Err(_) => why.push("it holds a character code that cannot be read: write the character itself".into()),
        Ok(refused) => why.extend(refused.into_iter().map(|r| match r {
            Refusal::PatchCanWait(s) => format!("it tells the reader that a patch can wait: \"{s}\""),
            Refusal::OpenSource(s) | Refusal::NamesUs(s) | Refusal::ClaimsProtection(s) => format!("it names us: \"{s}\""),
        })),
    }
    if why.is_empty() {
        Ok(post)
    } else {
        Err(why)
    }
}

/// Title, excerpt, content, title and description for search engines: each there and not empty.
fn fields(answer: &str) -> Option<[String; 5]> {
    let read: serde_json::Value = serde_json::from_str(&ask::object(answer)?).ok()?;
    let field = |k: &str| {
        // Models like hyphens and spaces that do not break; nobody searches for `zero-day` with one of them.
        let s = read[k].as_str()?.replace(['\u{2010}', '\u{2011}'], "-").replace(['\u{a0}', '\u{202f}'], " ");
        let s = s.trim();
        (!s.is_empty()).then(|| s.to_string())
    };
    Some([field("title")?, field("excerpt")?, field("content")?, field("seo_title")?, field("seo_description")?])
}

/// The box at the top. Every word comes from CISA's entry.
fn facts(e: &Entry) -> String {
    let row = |name: &str, value: &str| if value.is_empty() { String::new() } else { format!("<li><strong>{name}:</strong> {}</li>", escape(value)) };
    [
        "<div class=\"cve-facts\"><ul>",
        &row("Status", &format!("Exploited in real attacks, on CISA's list since {}", e.added)),
        &row("Product", &e.name()),
        &row("Fix deadline for US federal agencies", &e.due),
        &row("Ransomware", if e.ransomware { "Used in ransomware attacks, according to CISA" } else { "" }),
        "</ul></div>",
    ]
    .concat()
}

fn sources(e: &Entry) -> String {
    let links: String =
        e.links().iter().map(|(url, host)| format!("<li><a href=\"{}\" rel=\"nofollow noopener\">{}</a></li>", escape(url), escape(host))).collect();
    format!(
        "<h2>Sources</h2><ul>{links}<li><a href=\"https://www.cisa.gov/known-exploited-vulnerabilities-catalog\" \
         rel=\"nofollow noopener\">CISA: Known Exploited Vulnerabilities</a></li></ul>"
    )
}

/// `cve-2026-12345-vendor-product-exploited`, at most 80 characters.
fn address(e: &Entry) -> String {
    let mut out = String::new();
    for c in format!("{} {} exploited", e.cve, e.name()).chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.truncate(80); // ASCII only
    out.trim_end_matches('-').into()
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}
