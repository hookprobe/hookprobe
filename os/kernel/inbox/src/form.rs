// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! What the browser sends, read strictly.

use alloc::string::String;
use alloc::vec::Vec;

/// The body of a form has at most so many bytes. A letter outside of a-z takes 6 to 12 of them,
/// so 2,000 characters fit in every alphabet.
pub const FORM: usize = 25 * 1024;
/// The field that people do not see. No browser fills it in by itself, as it does with "company" or "website".
pub const HIDDEN: &str = "more";
const NAME: core::ops::RangeInclusive<usize> = 2..=100;
const TOPIC: core::ops::RangeInclusive<usize> = 1..=40;
const MESSAGE: core::ops::RangeInclusive<usize> = 10..=2000;
const EMAIL: usize = 254;
/// The longest message as bytes: a character takes 4 at most, and each of the four fields has its length in front.
pub const MOST: usize = 4 * (100 + 40 + 2000) + EMAIL + 4 * 2;

/// What has to be corrected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Field {
    /// More than [`FORM`] bytes. The message has to be shorter.
    Long,
    /// Not what our form sends: a field too many, twice or missing, or broken letters.
    Form,
    Name,
    Email,
    Topic,
    Message,
}

/// A message as it was typed. Whoever wrote it may be hostile: show it as text only, and escape it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Message {
    pub name: String,
    pub email: String,
    /// The field "subject". Which ones there are, only the page with the form says.
    pub topic: String,
    pub text: String,
}

impl Message {
    /// `None`: a robot filled in the hidden field.
    fn from_form(form: &[u8]) -> Result<Option<Self>, Field> {
        if form.len() > FORM {
            return Err(Field::Long);
        }
        let mut fields: [Option<String>; 5] = Default::default();
        for pair in form.split(|b| *b == b'&') {
            let mut parts = pair.splitn(2, |b| *b == b'=');
            let (name, value) = (parts.next().and_then(decode), parts.next().and_then(decode));
            let (Some(name), Some(value)) = (name, value) else { return Err(Field::Form) };
            let place = ["name", "email", "subject", "message", HIDDEN].iter().position(|n| *n == name).ok_or(Field::Form)?;
            let field = fields.get_mut(place).ok_or(Field::Form)?;
            if field.replace(value).is_some() {
                return Err(Field::Form);
            }
        }
        let [Some(name), Some(email), Some(topic), Some(text), hidden] = fields else { return Err(Field::Form) };
        if hidden.is_some_and(|h| !h.is_empty()) {
            return Ok(None);
        }
        let m = Message { name: clean(&name), email: clean(&email), topic: clean(&topic), text: clean(&text) };
        m.check().map(|()| Some(m))
    }

    fn check(&self) -> Result<(), Field> {
        let line = |text: &str, most: core::ops::RangeInclusive<usize>| most.contains(&text.chars().count()) && !text.contains(['\n', '\t']);
        if !line(&self.name, NAME) {
            return Err(Field::Name);
        }
        if !address(&self.email) {
            return Err(Field::Email);
        }
        if !line(&self.topic, TOPIC) {
            return Err(Field::Topic);
        }
        if !MESSAGE.contains(&self.text.chars().count()) {
            return Err(Field::Message);
        }
        Ok(())
    }

    /// The bytes that are sealed: each field with its length in front. At most [`MOST`].
    pub fn write(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for field in [&self.name, &self.email, &self.topic, &self.text] {
            out.extend(u16::try_from(field.len()).unwrap_or(u16::MAX).to_le_bytes());
            out.extend(field.as_bytes());
        }
        out
    }

    /// From the bytes of [`Message::write`]. `None`: these are not such bytes, or [`Said::read`] would never have let this message through.
    pub fn read(mut bytes: &[u8]) -> Option<Self> {
        let mut field = || {
            let (len, rest) = bytes.split_first_chunk::<2>()?;
            let (field, rest) = rest.split_at_checked(usize::from(u16::from_le_bytes(*len)))?;
            bytes = rest;
            core::str::from_utf8(field).ok()
        };
        let (name, email, topic, text) = (field()?, field()?, field()?, field()?);
        let m = Message { name: name.into(), email: email.into(), topic: topic.into(), text: text.into() };
        let same = [&m.name, &m.email, &m.topic, &m.text].into_iter().all(|f| clean(f) == *f);
        (bytes.is_empty() && same && m.check().is_ok()).then_some(m)
    }
}

/// What a form says. It is read where a mistake costs nothing, in a process that has nothing but this one form, and goes to the keeper of the
/// messages as bytes: [`Said::read`] and [`Said::write`] there, [`Said::take`] here. **Who takes them over gains nothing:** every message that
/// `take` lets through, a stranger could have sent as a form too.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Said {
    Message(Message),
    /// The hidden field is filled in: say thanks, and keep nothing.
    Robot,
    Wrong(Field),
}

const FIELDS: [Field; 6] = [Field::Long, Field::Form, Field::Name, Field::Email, Field::Topic, Field::Message];

impl Said {
    /// The body of the form as the browser sent it.
    pub fn read(form: &[u8]) -> Self {
        match Message::from_form(form) {
            Ok(Some(message)) => Said::Message(message),
            Ok(None) => Said::Robot,
            Err(field) => Said::Wrong(field),
        }
    }

    /// At most [`MOST`] bytes and one more.
    pub fn write(&self) -> Vec<u8> {
        match self {
            Said::Message(m) => [&b"m"[..], &m.write()].concat(),
            Said::Robot => Vec::from(*b"r"),
            Said::Wrong(field) => Vec::from([b'0'.saturating_add(FIELDS.iter().zip(0..).find_map(|(f, n)| (f == field).then_some(n)).unwrap_or(0))]),
        }
    }

    /// `None`: nothing that `write` writes.
    pub fn take(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [b'm', message @ ..] => Message::read(message).map(Said::Message),
            [b'r'] => Some(Said::Robot),
            [n] => FIELDS.get(usize::from(n.checked_sub(b'0')?)).map(|f| Said::Wrong(*f)),
            _ => None,
        }
    }
}

/// `application/x-www-form-urlencoded`. `None`: a `%` without two digits behind it, or no UTF-8.
fn decode(raw: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.iter();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'+' => b' ',
            b'%' => hex(*bytes.next()?)? << 4 | hex(*bytes.next()?)?,
            _ => *b,
        });
    }
    String::from_utf8(out).ok()
}

fn hex(b: u8) -> Option<u8> {
    char::from(b).to_digit(16).and_then(|d| u8::try_from(d).ok())
}

/// One kind of line end, as a person counts it: a browser sends two characters for it. Without what cannot be seen and only confuses: control
/// characters, and the marks that turn the direction of the text around them.
fn clean(text: &str) -> String {
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let odd = |c: char| (c.is_control() && !matches!(c, '\n' | '\t')) || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    String::from(text.replace(odd, "").trim())
}

/// `x@y.z`, and nothing that means something in an address line or on a page.
fn address(email: &str) -> bool {
    let Some((who, host)) = email.split_once('@') else { return false };
    email.len() <= EMAIL
        && !email.contains(|c: char| c.is_whitespace() || "<>()[]\\,;:\"".contains(c))
        && !who.is_empty()
        && !host.contains('@')
        && host.contains('.')
        && host.split('.').all(|part| !part.is_empty())
}
