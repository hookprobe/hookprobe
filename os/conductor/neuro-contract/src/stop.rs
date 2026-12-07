// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The stop rule of an investigation, scoped by sign (the device side of Neuro's `stop91.py`).
//!
//! Every evidence card of the job's context (a line `F<n> ...`) is one sign. A result typed `clears` explains
//! a card when its alias is on that card, outside quoted text, and its tool answers the card's kind:
//! - a connection or fan-out card: `lookup_reputation` on a remote (`R`) or a domain (`D`) of the card, or
//!   `query_flows` on an inside host (`H`) of the card;
//! - a DNS card (`F<n> <host> dns <domain> ...`): `query_dns` on the host, or `lookup_reputation` on the
//!   domain;
//! - `lookup_exposure` explains nothing.
//!
//! The investigation stops, with no further model call, exactly when no result is typed `supports`, every
//! card is explained, and no card was left out of the context (`REST k` with `k > 0` means `k` signs no
//! model saw). The rule before it stopped on the first result typed `clears`, whatever it was about.
//!
//! **Gated.** Neuro's doc 91 (2026-12-07) passed with this rule, the tables of [`crate::results`] and the
//! model ftN. On its set the earlier rule with the same tables stopped 27 windows of several cards wrongly
//! and this one stopped 1.
//!
//! **Drift gate.** `tests/stop91.rs` reproduces every vector of
//! `docs/research/neuro/data/stop91-vectors.jsonl`: the cards read, the omitted count, the cards explained
//! and the decision.
//!
//! **Where this is stricter than the reference.** The reference reads text with Unicode classes (a digit, a
//! space and a word character may be non-ASCII); this reads ASCII, which is all `crate::cards` writes
//! outside quotes. So that the two cannot disagree in the direction that matters, a card or `REST` line with
//! a non-ASCII byte outside quotes makes the context unreadable here, and an unreadable context never stops.
//! A stop hides what follows from the owner; going on does not.
//!
//! A backslash does not escape a quote, here or in guard A: `"a\"` is a whole quoted value.

use crate::results::Meaning;

/// A read tool, as the rule knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Reputation,
    Flows,
    Dns,
    Exposure,
}

impl Tool {
    /// From the tool's name in Neuro's contract; `None` for any other name (it explains nothing).
    pub fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"lookup_reputation" => Some(Tool::Reputation),
            b"query_flows" => Some(Tool::Flows),
            b"query_dns" => Some(Tool::Dns),
            b"lookup_exposure" => Some(Tool::Exposure),
            _ => None,
        }
    }
}

/// What a card is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A connection or a fan-out.
    Conn,
    Dns,
}

/// One tool result of the investigation: the tool, the alias it was asked about, what the result was typed.
#[derive(Clone, Copy, Debug)]
pub struct Res<'a> {
    pub tool: Tool,
    pub alias: &'a [u8],
    pub meaning: Meaning,
}

/// The context has a card or `REST` line this module will not read (see the module's header).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

/// The reference's `\s` within ASCII.
fn space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | 0x1c..=0x1f)
}

/// The reference's `\w` within ASCII.
fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// A card line as the rule reads it: the quoted values emptied (`"..."` becomes `""`), pair by pair from the
/// left; a last quote with no partner stays, with the text after it.
#[derive(Clone)]
struct Bare<'a> {
    line: &'a [u8],
    at: usize,
    /// The closing quote to give next, when the last byte given opened a pair.
    close: bool,
}

impl<'a> Bare<'a> {
    fn new(line: &'a [u8]) -> Self {
        Self { line, at: 0, close: false }
    }
}

impl Iterator for Bare<'_> {
    type Item = u8;
    fn next(&mut self) -> Option<u8> {
        if self.close {
            self.close = false;
            return Some(b'"');
        }
        let b = *self.line.get(self.at)?;
        self.at += 1;
        if b == b'"' {
            if let Some(n) = self.line.get(self.at..).and_then(|rest| rest.iter().position(|c| *c == b'"')) {
                self.at += n + 1;
                self.close = true;
            }
        }
        Some(b)
    }
}

/// One evidence card of a context.
#[derive(Clone, Copy, Debug)]
pub struct Card<'a> {
    line: &'a [u8],
    pub kind: Kind,
}

impl<'a> Card<'a> {
    /// `F<n>`.
    pub fn id(&self) -> &'a [u8] {
        let n = self.line.iter().skip(1).take_while(|b| b.is_ascii_digit()).count();
        self.line.get(..1 + n).unwrap_or(&[])
    }

    /// Every alias on the card outside quoted text (`H`, `R` or `D` and digits, as a whole word), in order;
    /// one that stands twice is given twice.
    pub fn aliases(&self, mut f: impl FnMut(&[u8])) {
        let mut tok = [0u8; ALIAS_MAX];
        let (mut n, mut prev_word, mut live) = (0usize, false, false);
        // `live`: a token is open (a letter of the three at a word's start, then digits only so far).
        for b in Bare::new(self.line).chain(core::iter::once(b' ')) {
            if live && b.is_ascii_digit() {
                if let Some(s) = tok.get_mut(n) {
                    *s = b;
                }
                n += 1;
            } else {
                if live && !word(b) && n >= 2 && n <= ALIAS_MAX {
                    f(tok.get(..n).unwrap_or(&[]));
                }
                live = !prev_word && matches!(b, b'H' | b'R' | b'D');
                n = 0;
                if live {
                    if let Some(s) = tok.first_mut() {
                        *s = b;
                    }
                    n = 1;
                }
            }
            prev_word = word(b);
        }
    }

    pub fn has(&self, alias: &[u8]) -> bool {
        let mut found = false;
        self.aliases(|a| found |= a == alias);
        found
    }

    /// Does a result of `tool` about `alias`, typed `clears`, explain this card?
    pub fn explained_by(&self, tool: Tool, alias: &[u8]) -> bool {
        let Some(&letter) = alias.first() else { return false };
        if !self.has(alias) {
            return false;
        }
        match self.kind {
            Kind::Conn => (tool == Tool::Reputation && matches!(letter, b'R' | b'D')) || (tool == Tool::Flows && letter == b'H'),
            Kind::Dns => (tool == Tool::Dns && letter == b'H') || (tool == Tool::Reputation && letter == b'D'),
        }
    }
}

/// The longest alias the rule reads, the harness's own bound for one. A longer run of digits is no alias
/// here (the reference has no bound); no result can name it, so its card stays unexplained.
pub const ALIAS_MAX: usize = crate::ID_MAX;

/// Is this line a card (`F`, digits, a space)?
fn card_line(line: &[u8]) -> bool {
    let digits = line.iter().skip(1).take_while(|b| b.is_ascii_digit()).count();
    line.first() == Some(&b'F') && digits > 0 && line.get(1 + digits).is_some_and(|b| space(*b))
}

/// `F<n> <one word> dns <...>`, read on the line with its quoted values emptied.
fn dns_card(line: &[u8]) -> bool {
    let mut it = Bare::new(line).skip(1).skip_while(u8::is_ascii_digit).peekable();
    let mut run = |want_space: bool| {
        let mut n = 0usize;
        while it.peek().is_some_and(|b| space(*b) == want_space) {
            it.next();
            n += 1;
        }
        n > 0
    };
    if !(run(true) && run(false) && run(true)) {
        return false;
    }
    it.next() == Some(b'd') && it.next() == Some(b'n') && it.next() == Some(b's') && it.next().is_some_and(space)
}

/// The count of a `REST <k> ...` line; `None` if the line is not one.
fn rest_line(line: &[u8]) -> Option<u32> {
    let after = line.strip_prefix(b"REST")?;
    let spaces = after.iter().take_while(|b| space(**b)).count();
    let digits = after.get(spaces..)?;
    let n = digits.iter().take_while(|b| b.is_ascii_digit()).count();
    if spaces == 0 || n == 0 {
        return None;
    }
    Some(digits.iter().take(n).fold(0u32, |k, d| k.saturating_mul(10).saturating_add(u32::from(*d - b'0'))))
}

/// A byte outside quoted text that the reference might read differently than this module does.
fn foreign(line: &[u8]) -> bool {
    Bare::new(line).any(|b| !b.is_ascii())
}

/// Read a context: every card in order to `f`, and the number of cards left out of it (the sum of its `REST`
/// counts).
pub fn cards<'a>(context: &'a [u8], mut f: impl FnMut(Card<'a>)) -> Result<u32, Unreadable> {
    let mut rest = 0u32;
    for line in context.split(|b| *b == b'\n') {
        let (first_f, first_rest) = (line.first() == Some(&b'F'), line.starts_with(b"REST"));
        if (first_f || first_rest) && foreign(line) {
            return Err(Unreadable);
        }
        if card_line(line) {
            f(Card { line, kind: if dns_card(line) { Kind::Dns } else { Kind::Conn } });
        }
        if let Some(k) = rest_line(line) {
            rest = rest.saturating_add(k);
        }
    }
    Ok(rest)
}

/// Does the investigation stop here? `results` are all its tool results so far, the newest included.
pub fn scoped_stop(context: &[u8], results: &[Res<'_>]) -> bool {
    scoped_stop_in(&[context], results)
}

/// [`scoped_stop`] for a context held in pieces, each a run of whole lines (the cards, then the `REST` line).
pub fn scoped_stop_in(parts: &[&[u8]], results: &[Res<'_>]) -> bool {
    if results.iter().any(|r| r.meaning == Meaning::Supports) {
        return false;
    }
    let (mut n, mut all) = (0usize, true);
    for part in parts {
        let rest = cards(part, |c| {
            n += 1;
            all &= results.iter().any(|r| r.meaning == Meaning::Clears && c.explained_by(r.tool, r.alias));
        });
        if rest != Ok(0) {
            return false;
        }
    }
    n > 0 && all
}
