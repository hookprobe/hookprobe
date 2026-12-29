// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! From markup to the text a reader sees.

use crate::Unreadable;
use alloc::string::String;
use alloc::vec::Vec;

/// The entities the articles use. Any other named one is [`Unreadable::Entity`]: what we cannot read, we do not let through.
const ENTITIES: [(&str, char); 8] = [
    ("amp", '&'), ("apos", '\''), ("gt", '>'), ("lt", '<'), ("mdash", '\u{2014}'), ("nbsp", '\u{a0}'), ("quot", '"'),
    ("rarr", '\u{2192}'),
];

/// Names that a browser reads also without the semicolon, and as the beginning of a longer word (HTML standard, 13.5).
#[rustfmt::skip]
const WITHOUT_SEMICOLON: [&str; 106] = [
    "AElig", "AMP", "Aacute", "Acirc", "Agrave", "Aring", "Atilde", "Auml", "COPY", "Ccedil", "ETH", "Eacute",
    "Ecirc", "Egrave", "Euml", "GT", "Iacute", "Icirc", "Igrave", "Iuml", "LT", "Ntilde", "Oacute", "Ocirc",
    "Ograve", "Oslash", "Otilde", "Ouml", "QUOT", "REG", "THORN", "Uacute", "Ucirc", "Ugrave", "Uuml", "Yacute",
    "aacute", "acirc", "acute", "aelig", "agrave", "amp", "aring", "atilde", "auml", "brvbar", "ccedil", "cedil",
    "cent", "copy", "curren", "deg", "divide", "eacute", "ecirc", "egrave", "eth", "euml", "frac12", "frac14",
    "frac34", "gt", "iacute", "icirc", "iexcl", "igrave", "iquest", "iuml", "laquo", "lt", "macr", "micro",
    "middot", "nbsp", "not", "ntilde", "oacute", "ocirc", "ograve", "ordf", "ordm", "oslash", "otilde", "ouml",
    "para", "plusmn", "pound", "quot", "raquo", "reg", "sect", "shy", "sup1", "sup2", "sup3", "szlig", "thorn",
    "times", "uacute", "ucirc", "ugrave", "uml", "uuml", "yacute", "yen", "yuml",
];

/// The end of one of these ends a sentence.
const BLOCKS: [&str; 18] = [
    "p", "li", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "td", "th", "pre", "div", "blockquote", "figcaption", "summary", "dt", "dd",
];

/// What to do with the parts of a page that are not running text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Read {
    /// For the approved sentences: no `script` and `style`; the end of a block ends a sentence; `alt` and `title` are read too.
    Sentences,
    /// For the last look: every tag is a space and nothing else is left out.
    Everything,
}

/// The text of a page, with single spaces.
pub(crate) fn text_of(markup: &str, how: Read) -> Result<String, Unreadable> {
    let mut out = Text::default();
    let mut said: Vec<&str> = Vec::new();
    // Once an end was not found it is not looked for again, so a page of nothing but `<a` costs no more than any other.
    let (mut tags, mut scripts, mut styles) = (true, true, true);
    let mut rest = markup;
    while let Some(at) = rest.find(['<', '&']) {
        out.push_str(&rest[..at])?;
        rest = &rest[at..];
        if rest.starts_with('&') {
            rest = out.entity(rest)?;
            continue;
        }
        if how == Read::Sentences {
            if let Some(after) = behind(rest, "script", &mut scripts).or_else(|| behind(rest, "style", &mut styles)) {
                out.space = true;
                rest = after;
                continue;
            }
        }
        // As in a browser, `<` begins a tag only before one of these. In `rc < 0` it is a character, and what follows is text.
        let tag = tags && rest[1..].starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'));
        let end = if tag { rest.find('>') } else { None };
        let Some(end) = end else {
            tags &= !tag;
            out.push('<')?;
            rest = &rest[1..];
            continue;
        };
        let inside = &rest[1..end];
        out.space = true;
        if how == Read::Sentences {
            if ends_sentence(inside) {
                out.push_str(" . ")?;
            }
            spoken(inside, &mut said);
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest)?;
    for value in said {
        out.push_str(" . ")?;
        let mut rest = value;
        while let Some(at) = rest.find('&') {
            out.push_str(&rest[..at])?;
            rest = out.entity(&rest[at..])?;
        }
        out.push_str(rest)?;
    }
    Ok(out.text)
}

/// Text as it is seen: one space for any white space, none at the beginning, and no character that nobody sees.
#[derive(Default)]
struct Text {
    text: String,
    space: bool,
}

impl Text {
    fn push(&mut self, c: char) -> Result<(), Unreadable> {
        if c.is_whitespace() {
            self.space = true;
        } else if c.is_control() {
            return Err(Unreadable::Control);
        } else if !unseen(c) {
            if self.space && !self.text.is_empty() {
                self.text.push(' ');
            }
            self.space = false;
            self.text.push(c);
        }
        Ok(())
    }

    fn push_str(&mut self, s: &str) -> Result<(), Unreadable> {
        s.chars().try_for_each(|c| self.push(c))
    }

    /// `s` begins with `&`. Returns what follows the entity, or what follows the `&` when it is only that character.
    fn entity<'a>(&mut self, s: &'a str) -> Result<&'a str, Unreadable> {
        let after = &s[1..];
        if let Some(number) = after.strip_prefix('#') {
            let (digits, radix) = match number.strip_prefix(['x', 'X']) {
                Some(hex) => (hex, 16),
                None => (number, 10),
            };
            let len = digits.bytes().take_while(|b| char::from(*b).is_digit(radix)).count();
            if len == 0 {
                self.push('&')?;
                return Ok(after);
            }
            let c = u32::from_str_radix(&digits[..len], radix).ok().and_then(char::from_u32).filter(|c| *c != '\0');
            return match (c, digits[len..].strip_prefix(';')) {
                (Some(c), Some(rest)) => self.push(c).map(|()| rest),
                _ => Err(Unreadable::Entity),
            };
        }
        let len = after.bytes().take_while(u8::is_ascii_alphanumeric).count();
        let name = &after[..len];
        if len > 0 && after[len..].starts_with(';') {
            let known = ENTITIES.iter().find(|(n, _)| *n == name).ok_or(Unreadable::Entity)?;
            self.push(known.1)?;
            return Ok(&after[len + 1..]);
        }
        if WITHOUT_SEMICOLON.iter().any(|n| name.starts_with(n)) {
            return Err(Unreadable::Entity);
        }
        self.push('&')?;
        Ok(after)
    }
}

/// Characters that take no room on the screen. `Hook`, one of these and `Probe` is our name to a reader.
fn unseen(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}' | '\u{ffa0}' | '\u{e0000}'..='\u{e0fff}')
}

/// Whether `s` begins with `name`, in small or capital letters.
fn begins(s: &str, name: &str) -> bool {
    s.as_bytes().get(..name.len()).is_some_and(|b| b.eq_ignore_ascii_case(name.as_bytes()))
}

/// Behind `</name>`, when `s` begins with the element `name` and the element ends. `look` turns false when no end is left.
fn behind<'a>(s: &'a str, name: &str, look: &mut bool) -> Option<&'a str> {
    let after = s[1..].get(name.len()..).filter(|_| *look && begins(&s[1..], name))?;
    if !after.starts_with(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>')) {
        return None;
    }
    let mut rest = after;
    while let Some(at) = rest.find("</") {
        rest = &rest[at + 2..];
        if begins(rest, name) {
            if let Some(out) = rest[name.len()..].trim_start().strip_prefix('>') {
                return Some(out);
            }
        }
    }
    *look = false;
    None
}

/// `</p>` and the like, and `<br>`.
fn ends_sentence(tag: &str) -> bool {
    match tag.strip_prefix('/') {
        Some(name) => BLOCKS.iter().any(|b| name.trim_end().eq_ignore_ascii_case(b)),
        None => tag.trim_end_matches(|c: char| c == '/' || c.is_whitespace()).eq_ignore_ascii_case("br"),
    }
}

/// The values of `alt` and `title` in a tag, with any kind of quotes or none.
fn spoken<'a>(tag: &'a str, said: &mut Vec<&'a str>) {
    let gap = |c: char| c.is_whitespace() || c == '/';
    let mut rest = tag.trim_start_matches(|c| !gap(c));
    loop {
        rest = rest.trim_start_matches(gap);
        if rest.is_empty() {
            return;
        }
        // an `=` in front of a name belongs to the name
        let len = rest.char_indices().skip(1).find(|(_, c)| gap(*c) || *c == '=').map_or(rest.len(), |(i, _)| i);
        let (name, after) = rest.split_at(len);
        rest = after;
        let Some(value) = after.trim_start().strip_prefix('=') else { continue };
        let value = value.trim_start();
        let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''));
        let value = if quote.is_some() { &value[1..] } else { value };
        let end = match quote {
            Some(q) => value.find(q),
            None => value.find(char::is_whitespace),
        };
        let end = end.unwrap_or(value.len());
        if name.eq_ignore_ascii_case("alt") || name.eq_ignore_ascii_case("title") {
            said.push(&value[..end]);
        }
        rest = value[end..].strip_prefix(['"', '\'']).unwrap_or(&value[end..]);
    }
}
