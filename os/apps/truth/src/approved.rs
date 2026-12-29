// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The list of approved sentences: one file, written on the build host.

use crate::{plain, sentences};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

/// The approved sentences. There is no empty one: without a list nothing can be checked, so nothing can go online.
#[derive(Debug, Clone)]
pub struct Approved<'a> {
    commit: &'a str,
    sentences: Vec<&'a str>,
}

/// The list is not one that [`list`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadList {
    /// The first line is no commit.
    Commit,
    /// It holds no sentence.
    Empty,
    /// This line is not in the compared form, or not in its order.
    Line(usize),
}

impl<'a> Approved<'a> {
    /// Reads the file: the commit of the claims in the first line, then one sentence a line in the compared form, sorted.
    pub fn read(file: &'a str) -> Result<Self, BadList> {
        let mut lines = file.lines();
        let commit = lines.next().filter(|c| is_commit(c)).ok_or(BadList::Commit)?;
        let mut sentences: Vec<&str> = Vec::new();
        for (i, line) in lines.enumerate() {
            if line.is_empty() || plain(line) != line || sentences.last().is_some_and(|before| *before >= line) {
                return Err(BadList::Line(i + 2));
            }
            sentences.push(line);
        }
        if sentences.is_empty() {
            return Err(BadList::Empty);
        }
        Ok(Approved { commit, sentences })
    }

    /// The commit whose claims these are.
    pub fn commit(&self) -> &'a str {
        self.commit
    }

    pub(crate) fn has(&self, plain: &str) -> bool {
        self.sentences.binary_search(&plain).is_ok()
    }
}

fn is_commit(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Writes the file that [`Approved::read`] reads, from texts in which every sentence is approved.
pub fn list<'t>(commit: &str, texts: impl IntoIterator<Item = &'t str>) -> Result<String, BadList> {
    if !is_commit(commit) {
        return Err(BadList::Commit);
    }
    let all: BTreeSet<String> = texts.into_iter().flat_map(sentences).map(plain).collect();
    if all.is_empty() {
        return Err(BadList::Empty);
    }
    let mut out = String::from(commit);
    for sentence in all {
        out.push('\n');
        out.push_str(&sentence);
    }
    out.push('\n');
    Ok(out)
}
