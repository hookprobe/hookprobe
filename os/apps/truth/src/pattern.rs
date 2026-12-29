// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The word lists as data, and the few lines that look for them. A crate for regular expressions would be the larger part of an app.

use alloc::vec::Vec;

/// One step of a rule. Letters are compared as small ones, except in [`Step::Exact`].
pub(crate) enum Step {
    /// Here a word begins.
    Start,
    /// Here a word ends.
    End,
    /// One of these.
    One(&'static [&'static str]),
    /// One of these, or nothing.
    May(&'static [&'static str]),
    /// One of these, written exactly so.
    Exact(&'static [&'static str]),
    /// The rest of the word.
    Rest,
    /// Up to so many words, each with one space behind it.
    Words(u8),
    /// The same, and a word may hold `-`.
    Joined(u8),
    /// Up to so many words, with spaces, commas or `-` between them.
    Listed(u8),
    /// From so many to so many digits.
    Digits(usize, usize),
    /// Not right behind this.
    NotAfter(&'static str),
}

pub(crate) type Rule = &'static [Step];

/// A text prepared for looking: as it is, and in small letters, character for character.
pub(crate) struct Line {
    raw: Vec<char>,
    low: Vec<char>,
}

impl Line {
    pub(crate) fn new(text: &str) -> Self {
        let raw: Vec<char> = text.chars().collect();
        let low = raw.iter().map(|c| small(*c)).collect();
        Line { raw, low }
    }

    /// The first place where one of the rules fits, from `from` on.
    pub(crate) fn find(&self, rules: &[Rule], from: usize) -> Option<(usize, usize)> {
        (from..self.low.len()).find_map(|at| rules.iter().find_map(|r| self.fits(at, r)).map(|end| (at, end)))
    }

    pub(crate) fn has(&self, rules: &[Rule]) -> bool {
        self.find(rules, 0).is_some()
    }

    pub(crate) fn part(&self, (from, to): (usize, usize)) -> alloc::string::String {
        self.raw.iter().skip(from).take(to.saturating_sub(from)).collect()
    }

    fn word(&self, at: usize) -> bool {
        self.low.get(at).is_some_and(|c| letter(*c))
    }

    fn edge(&self, at: usize) -> bool {
        self.word(at) != (at > 0 && self.word(at - 1))
    }

    fn literal(of: &[char], at: usize, want: &str) -> Option<usize> {
        let mut end = at;
        for c in want.chars() {
            if of.get(end) != Some(&c) {
                return None;
            }
            end += 1;
        }
        Some(end)
    }

    /// Behind the run of characters that `is` accepts; None when there is none.
    fn run(&self, at: usize, is: impl Fn(char) -> bool) -> Option<usize> {
        let len = self.low.iter().skip(at).take_while(|c| is(**c)).count();
        (len > 0).then_some(at + len)
    }

    /// Up to `most` times `one`, the fewest first, and then the rest of the rule.
    fn repeat(&self, mut at: usize, most: u8, rest: Rule, one: impl Fn(usize) -> Option<usize>) -> Option<usize> {
        for _ in 0..most {
            if let Some(end) = self.fits(at, rest) {
                return Some(end);
            }
            at = one(at)?;
        }
        self.fits(at, rest)
    }

    fn fits(&self, at: usize, rule: Rule) -> Option<usize> {
        let Some((step, rest)) = rule.split_first() else { return Some(at) };
        match step {
            Step::Start | Step::End => self.edge(at).then(|| self.fits(at, rest))?,
            Step::One(list) => list.iter().find_map(|w| Self::literal(&self.low, at, w).and_then(|end| self.fits(end, rest))),
            Step::Exact(list) => list.iter().find_map(|w| Self::literal(&self.raw, at, w).and_then(|end| self.fits(end, rest))),
            Step::May(list) => {
                list.iter().find_map(|w| Self::literal(&self.low, at, w).and_then(|end| self.fits(end, rest))).or_else(|| self.fits(at, rest))
            }
            Step::Rest => self.fits(self.run(at, letter).unwrap_or(at), rest),
            Step::Words(most) => self.repeat(at, *most, rest, |i| Self::literal(&self.low, self.run(i, letter)?, " ")),
            Step::Joined(most) => self.repeat(at, *most, rest, |i| Self::literal(&self.low, self.run(i, |c| letter(c) || c == '-')?, " ")),
            Step::Listed(most) => self.repeat(at, *most, rest, |i| self.run(self.run(i, letter)?, |c| matches!(c, '-' | ' ' | ','))),
            Step::Digits(least, most) => {
                let len = self.low.iter().skip(at).take(*most).take_while(|c| c.is_ascii_digit()).count();
                (len >= *least).then(|| self.fits(at + len, rest))?
            }
            Step::NotAfter(word) => {
                let before = at.checked_sub(word.chars().count()).and_then(|i| Self::literal(&self.low, i, word));
                before.is_none().then(|| self.fits(at, rest))?
            }
        }
    }
}

/// A letter, a digit or `_`.
pub(crate) fn letter(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// One small letter for each character, and one kind of hyphen and apostrophe: models like to write the ones that do not break.
fn small(c: char) -> char {
    match c {
        '\u{17f}' => 's',
        '\u{131}' => 'i',
        '\u{2010}' | '\u{2011}' => '-',
        '\u{2019}' => '\'',
        _ => c.to_lowercase().next().unwrap_or(c),
    }
}
