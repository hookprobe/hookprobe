// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! What may go online, and when.

use crate::{escape, safe, Article, Links, Time};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use truth::{findings, last_look, Approved, Finding, Refusal, Text, Unreadable};

/// Why an article does not go online.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// A sentence about us that nobody approved.
    Unapproved(Finding),
    /// What no text may say.
    Refused(Refusal),
    /// The check cannot read the text for certain.
    Unreadable(Unreadable),
    /// Its picture is not there.
    Picture,
}

/// Whether an article may go online. Every reason against it, or none.
///
/// It is looked at twice: as it was written, and as readers will see it. To the check `<our claim>` is a tag, and in the page it is
/// text.
pub fn ready(a: &Article, approved: &Approved, picture_is_there: bool) -> Result<(), Vec<Held>> {
    let written = Text {
        address: &a.slug,
        title: &a.title,
        meta_title: a.meta_title.as_deref(),
        excerpt: a.excerpt.as_deref(),
        meta_description: a.meta_description.as_deref(),
        content: &a.content,
        featured_image_alt: a.picture_alt.as_deref(),
        schema_markup: None,
    };
    let content = safe(&a.content, &Links { written: &|_| true, moved: &BTreeMap::new() });
    let title = escape(&a.title);
    let [meta_title, excerpt, meta_description, alt] =
        [&a.meta_title, &a.excerpt, &a.meta_description, &a.picture_alt].map(|s| s.as_deref().map(escape));
    let shown = Text {
        address: &a.slug,
        title: &title,
        meta_title: meta_title.as_deref(),
        excerpt: excerpt.as_deref(),
        meta_description: meta_description.as_deref(),
        content: &content,
        featured_image_alt: alt.as_deref(),
        schema_markup: None,
    };
    let mut held = Vec::new();
    let mut add = |why: Held| {
        if !held.contains(&why) {
            held.push(why);
        }
    };
    for text in [&written, &shown] {
        match findings(text, approved) {
            Ok(found) => found.into_iter().map(Held::Unapproved).for_each(&mut add),
            Err(e) => add(Held::Unreadable(e)),
        }
        match last_look(text) {
            Ok(refused) => refused.into_iter().map(Held::Refused).for_each(&mut add),
            Err(e) => add(Held::Unreadable(e)),
        }
    }
    if !picture_is_there {
        add(Held::Picture);
    }
    if held.is_empty() {
        Ok(())
    } else {
        Err(held)
    }
}

/// The hour of an article.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub at: Time,
    /// Every other article that is planned for this moment or later goes back by [`Place::DAY`].
    pub others_wait: bool,
}

impl Place {
    /// One article a day.
    pub const DAY: i64 = 86_400_000;
    /// The first one of an empty queue goes online after a quarter of an hour.
    const SOON: i64 = 900_000;
    /// The one that is about to go online keeps its place.
    const NEAR: i64 = 3_600_000;
}

/// The hour for a new article: a day after the last one that is planned. One about an attack that runs now takes the first place.
pub fn place(a: &Article, planned: &[Time], now: Time) -> Place {
    if urgent(a) {
        if let Some(first) = planned.iter().filter(|t| t.0 > now.0 + Place::NEAR).min() {
            return Place { at: *first, others_wait: true };
        }
    }
    let last = planned.iter().filter(|t| **t > now).max();
    Place { at: Time(last.map_or(now.0 + Place::SOON, |t| t.0 + Place::DAY)), others_wait: false }
}

/// A CVE number, a zero-day, a flaw under attack or the state of the threats.
fn urgent(a: &Article) -> bool {
    [&a.title, &a.slug].into_iter().any(|s| {
        let s = s.to_lowercase().replace(['\u{2010}', '\u{2011}', '-'], " ");
        let words: Vec<&str> = s.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
        let digits = |w: &str, from: usize, to: usize| (from..=to).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_digit());
        words.windows(3).any(|w| matches!(w, ["cve", year, n] if digits(year, 4, 4) && digits(n, 4, 7)))
            || words.windows(2).any(|w| matches!(w, ["threat", "landscape"] | ["zero", "day" | "days"] | ["actively", "exploited"]))
    })
}
