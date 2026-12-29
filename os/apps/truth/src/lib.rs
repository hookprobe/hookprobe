// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! May this text go online?
//!
//! A list of forbidden words is never complete, so the rule is the other way round: **a sentence that speaks of
//! HookProbe passes only when somebody approved it.** [`findings`] names the sentences nobody approved, and
//! [`last_look`] refuses what no text may say, approved or not. Both must be empty.
//!
//! What cannot be read is refused: an error is never "yes". Without a list of approved sentences there is no
//! [`Approved`], and so nothing can be checked and nothing can go.
//!
//! The crate has no clock, no network and no files, and no input makes it panic. It cannot see a claim that names
//! nobody, and it does not judge what a text says about others. See the README for the limits.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod approved;
mod last_look;
mod markup;
mod pattern;
mod words;

pub use approved::{list, Approved, BadList};
pub use last_look::{last_look, Refusal, CLOSING};

use alloc::string::String;
use alloc::vec::Vec;
use markup::{text_of, Read};
use pattern::{letter, Line};

/// An article or a page, as far as a reader or a search engine gets to see it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Text<'a> {
    /// The last part of its address. A CVE number there makes the text one about a flaw.
    pub address: &'a str,
    pub title: &'a str,
    pub meta_title: Option<&'a str>,
    pub excerpt: Option<&'a str>,
    pub meta_description: Option<&'a str>,
    pub content: &'a str,
    pub featured_image_alt: Option<&'a str>,
    /// Structured data as JSON.
    pub schema_markup: Option<&'a str>,
}

/// A part of a [`Text`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Title,
    MetaTitle,
    Excerpt,
    MetaDescription,
    Content,
    FeaturedImageAlt,
    SchemaMarkup,
}

/// A sentence about us that nobody approved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub field: Field,
    pub sentence: String,
}

/// The text cannot be read for certain. That means no.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// An entity that this crate does not know, or one without its semicolon.
    Entity,
    /// A control character.
    Control,
    /// The structured data is no JSON.
    Json,
}

impl<'a> Text<'a> {
    /// The parts that hold markup, in the order of the page's record.
    fn parts(&self) -> [(Field, &'a str); 6] {
        [
            (Field::Title, self.title),
            (Field::MetaTitle, self.meta_title.unwrap_or("")),
            (Field::Excerpt, self.excerpt.unwrap_or("")),
            (Field::MetaDescription, self.meta_description.unwrap_or("")),
            (Field::Content, self.content),
            (Field::FeaturedImageAlt, self.featured_image_alt.unwrap_or("")),
        ]
    }
}

/// The text of a page as a reader sees it, with single spaces: each tag is a space.
pub fn text(markup: &str) -> Result<String, Unreadable> {
    text_of(markup, Read::Everything)
}

/// The sentences that say something about us and that nobody approved. Empty: as far as this goes, the text may go online.
pub fn findings(text: &Text, approved: &Approved) -> Result<Vec<Finding>, Unreadable> {
    let mut out = Vec::new();
    for (field, markup) in text.parts() {
        unapproved(field, markup, approved, &mut out)?;
    }
    if let Some(json) = text.schema_markup {
        for said in strings(json)? {
            if said.trim().contains(char::is_whitespace) {
                // a single word says nothing
                unapproved(Field::SchemaMarkup, &said, approved, &mut out)?;
            }
        }
    }
    Ok(out)
}

fn unapproved(field: Field, markup: &str, approved: &Approved, out: &mut Vec<Finding>) -> Result<(), Unreadable> {
    let text = text_of(markup, Read::Sentences)?;
    for sentence in sentences(without_site_name(&text)) {
        if Line::new(sentence).has(words::OURS) && !approved.has(&plain(sentence)) {
            out.push(Finding { field, sentence: sentence.into() });
        }
    }
    Ok(())
}

/// The site's name behind a title says nothing: `Zeek for pfSense | HookProbe Blog`.
fn without_site_name(text: &str) -> &str {
    let text = text.trim_end_matches([' ', '.']);
    let name = text.strip_suffix(" Blog").or_else(|| text.strip_suffix(" OS")).unwrap_or(text);
    let before = name.strip_suffix("HookProbe").map(str::trim_end);
    before.and_then(|t| t.strip_suffix(['|', '-', '\u{2013}', '\u{2014}'])).and_then(|t| t.strip_suffix(' ')).unwrap_or(text)
}

/// The sentences of a text: each ends at `.`, `!` or `?` with white space behind it. Those without a word are left out.
fn sentences(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    core::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let end = rest.char_indices().zip(rest.chars().skip(1)).find(|((_, c), next)| matches!(c, '.' | '!' | '?') && next.is_whitespace());
        let (sentence, after) = rest.split_at(end.map_or(rest.len(), |((i, c), _)| i + c.len_utf8()));
        rest = after.trim_start();
        Some(sentence)
    })
    .filter(|s| !plain(s).is_empty())
}

/// The form in which two sentences are compared: small letters, one space for everything that is no letter, digit, `_`, `%`,
/// `$`, `€` or `.`, and neither a space nor a full stop at the ends.
fn plain(sentence: &str) -> String {
    let mut out = String::with_capacity(sentence.len());
    let mut space = false;
    for c in sentence.chars().flat_map(char::to_lowercase) {
        if letter(c) || matches!(c, '%' | '$' | '€' | '.') {
            if core::mem::take(&mut space) {
                out.push(' ');
            }
            out.push(c);
        } else {
            space = true;
        }
    }
    out.trim_matches([' ', '.']).into()
}

/// Every text in structured data. The names of the fields are not read, a field that is there twice is read twice.
fn strings(json: &str) -> Result<Vec<String>, Unreadable> {
    let mut out = Vec::new();
    let mut reader = serde_json::Deserializer::from_str(json);
    serde::de::DeserializeSeed::deserialize(Collect(&mut out), &mut reader).and_then(|()| reader.end()).map_err(|_| Unreadable::Json)?;
    Ok(out)
}

struct Collect<'v>(&'v mut Vec<String>);

impl<'de> serde::de::DeserializeSeed<'de> for Collect<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Collect<'_> {
    type Value = ();
    fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_str<E>(self, s: &str) -> Result<(), E> {
        self.0.push(s.into());
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(Collect(self.0))?.is_some() {}
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_key::<serde::de::IgnoredAny>()?.is_some() {
            map.next_value_seed(Collect(self.0))?;
        }
        Ok(())
    }
}
