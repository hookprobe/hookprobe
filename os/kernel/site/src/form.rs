// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The one form that a website can have (ADR 0097 A2): a visitor sends it to [`SEND`], and is led to a page of the signed package that says
//! what became of it. Here is only the way in and out; what the form says, somebody else reads.
//!
//! **Only from the website itself:** a request whose `Origin` is another one than `https://` and its `Host` is refused (403), also `null`. So the
//! website must not ask its visitors' browsers to keep quiet about it (`Referrer-Policy: no-referrer` makes it `null`).
//!
//! A website takes forms if its signed package has all three pages; of two websites in one package only the first does. Then a request for [`SEND`] is answered with status 100: the head is good,
//! and [`Answer::form`] says how many bytes of the form follow it. The caller reads them, and answers with [`lead`].

use crate::http::{written, Answer, OUT};
use crate::{Kind, Served, Site};

/// Where the form is sent to. Nothing else takes a `POST`.
pub const SEND: &str = "/contact/send";
/// The most bytes of a form.
pub const FORM_MAX: usize = 25 * 1024;

const SENT: &str = "/contact/sent/";
const AGAIN: &str = "/contact/again/";
const LATER: &str = "/contact/later/";
const PAGES: [&str; 3] = [SENT, AGAIN, LATER];

/// What became of a form. The word is the part of the page that the browser goes to, so a page can say what exactly is wrong without a script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Became {
    /// It is stored, and the page says so.
    Sent,
    /// The visitor has to correct something: `name`, `email`, `topic`, `message`, `long`, `form`.
    Again(&'static str),
    /// Nothing is wrong with it, but it was not stored: `limit`, `full`, `busy`, or `off` (the owner has not set it up). The page says that it was **not** received.
    Later(&'static str),
}

/// Whether the signed package has every page that a form can lead to. One or two of them are a mistake of whoever made it.
pub fn takes_forms(site: &Site<'_>) -> bool {
    PAGES.iter().all(|p| has(site, p))
}

/// Some of the pages but not all: nobody could send the form, and it would not say why.
pub fn is_half_done(site: &Site<'_>) -> bool {
    !takes_forms(site) && PAGES.iter().any(|p| has(site, p))
}

fn has(site: &Site<'_>, path: &str) -> bool {
    site.find(path).is_some_and(|p| p.kind == Kind::Page)
}

/// The answer to a form that came in. The browser then asks for that page, so a reload does not send the form again. The connection ends.
pub fn lead(site: &Served<'_>, became: Became, out: &mut [u8; OUT]) -> Option<Answer> {
    let (page, part) = match became {
        Became::Sent => (SENT, ""),
        Became::Again(part) => (AGAIN, part),
        Became::Later(part) => (LATER, part),
    };
    let hash = if part.is_empty() { "" } else { "#" };
    written(out, 303, format_args!("HTTP/1.1 303 See Other\r\n{}Location: {page}{hash}{part}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", site.lines(false)))
}
