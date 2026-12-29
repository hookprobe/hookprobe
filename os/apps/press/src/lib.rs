// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! Articles and their pages.
//!
//! [`Article::read`] reads one strictly. [`ready`] says whether it may go online, and [`place`] at which hour. [`page`] gives the
//! values of its page, and [`fill`] puts them into a template that the website's build has written: the design is not in here.
//! [`Library`] knows of every article only what lists need, and makes the lists, the feed, the maps and the addresses that lead on.
//!
//! No clock, no network, no files. No input makes the crate panic.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod article;
mod feeds;
mod library;
mod markup;
mod page;
mod queue;
mod template;
mod time;

pub use article::{Article, BadArticle, Folder, Topic, Topics};
pub use feeds::{rss, search_list, sitemap_articles, sitemap_guides};
pub use library::{words, Circle, Library, List, PER_PAGE};
pub use markup::{safe, Links};
pub use page::page;
pub use queue::{place, ready, Held, Place};
pub use template::{fill, BadTemplate, Value, Values};
pub use time::Time;

/// The website. Every address that leaves it is written in full.
pub const SITE: &str = "https://hookprobe.com";

/// For the text and the attributes of HTML and XML.
pub(crate) fn escape(s: &str) -> alloc::string::String {
    let mut out = alloc::string::String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}
