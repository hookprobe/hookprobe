// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! CISA's list of exploited flaws. It has 2 MB and a program on heqk gets at most 64 KiB at once, so it is read in pieces and
//! only the recent entries are kept.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::{borrow::Cow, format};
use serde_json::Value;

/// The longest entry in bytes. The longest of December 2026 has 2,400.
const MOST_ENTRY: usize = 16 * 1024;

/// One flaw, as CISA describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// `CVE-2026-12345`
    pub cve: String,
    pub vendor: String,
    pub product: String,
    pub description: String,
    /// The day it came on the list, `2026-12-29`.
    pub added: String,
    /// The day until which US federal agencies must fix it. May be empty.
    pub due: String,
    /// CISA knows of its use in ransomware attacks.
    pub ransomware: bool,
    /// Links, mostly. May be empty.
    pub notes: String,
    /// `CWE-79` and the like.
    pub weaknesses: Vec<String>,
}

impl Entry {
    /// None when a field is missing without which there is no post.
    fn read(json: &[u8]) -> Option<Entry> {
        let v: Value = serde_json::from_slice(json).ok()?;
        let may = |k: &str| v[k].as_str().unwrap_or("").trim().to_string();
        let must = |k: &str| Some(may(k)).filter(|s| !s.is_empty());
        let e = Entry {
            cve: must("cveID")?.to_ascii_uppercase(),
            vendor: must("vendorProject")?,
            product: must("product")?,
            description: must("shortDescription")?,
            added: must("dateAdded")?,
            due: may("dueDate"),
            ransomware: v["knownRansomwareCampaignUse"] == "Known",
            notes: may("notes"),
            weaknesses: v["cwes"].as_array().into_iter().flatten().filter_map(|c| c.as_str().map(Into::into)).collect(),
        };
        (crate::check::cves(&e.cve).eq([e.cve.as_str()]) && day(&e.added)).then_some(e)
    }

    /// Vendor and product, without saying the vendor twice.
    pub fn name(&self) -> Cow<'_, str> {
        if self.product.to_lowercase().starts_with(&self.vendor.to_lowercase()) {
            Cow::Borrowed(&self.product)
        } else {
            Cow::Owned(format!("{} {}", self.vendor, self.product))
        }
    }

    /// At most four links out of the notes with their host, without those to CISA's directives.
    pub(crate) fn links(&self) -> Vec<(&str, &str)> {
        let mut out: Vec<(&str, &str)> = Vec::new();
        for word in self.notes.split(|c: char| c.is_whitespace() || matches!(c, ';' | '<' | '>' | '"' | '\'')) {
            let Some(url) = word.find("https://").or_else(|| word.find("http://")).map(|at| &word[at..]) else { continue };
            let host = url.split('/').nth(2).unwrap_or("");
            if !host.is_empty() && !url.contains("/bod-") && out.iter().all(|(u, _)| *u != url) {
                out.push((url, host));
            }
        }
        out.truncate(4);
        out
    }
}

/// `2026-12-29`. Two such days compare like their text.
fn day(s: &str) -> bool {
    s.len() == 10 && s.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() })
}

/// The list cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadList {
    /// The first day is not written like `2026-12-29`.
    Day,
    /// It is not CISA's list, or an entry is far too long.
    Broken,
    /// It ends in the middle.
    Cut,
}

/// What the list holds since the first day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recent {
    /// The newest day first; within a day in CISA's order.
    pub entries: Vec<Entry>,
    /// So many entries of the whole list could not be read. More than none is worth a word to a person.
    pub unread: usize,
}

/// Reads the list in pieces of any size.
#[derive(Debug)]
pub struct Feed {
    since: String,
    recent: Recent,
    entry: Vec<u8>,
    /// How many `{` and `[` are open. The entries stand at 2: in the list of the outer object.
    depth: usize,
    inside: bool,
    escaped: bool,
    entries: usize,
}

const LIST: usize = 2;

impl Feed {
    /// `since` is the first day that counts as recent.
    pub fn new(since: &str) -> Result<Feed, BadList> {
        if !day(since) {
            return Err(BadList::Day);
        }
        let recent = Recent { entries: Vec::new(), unread: 0 };
        Ok(Feed { since: since.into(), recent, entry: Vec::new(), depth: 0, inside: false, escaped: false, entries: 0 })
    }

    /// The next piece. After an error the list is of no use.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), BadList> {
        for b in bytes {
            let before = self.depth;
            if self.inside {
                match b {
                    _ if self.escaped => self.escaped = false,
                    b'\\' => self.escaped = true,
                    b'"' => self.inside = false,
                    _ => {}
                }
            } else {
                match b {
                    b'"' => self.inside = true,
                    b'{' | b'[' => self.depth += 1,
                    b'}' | b']' => self.depth = self.depth.checked_sub(1).ok_or(BadList::Broken)?,
                    _ => {}
                }
            }
            if before > LIST || self.depth > LIST {
                if self.entry.len() == MOST_ENTRY {
                    return Err(BadList::Broken);
                }
                self.entry.push(*b);
                if self.depth == LIST {
                    self.take();
                }
            }
        }
        Ok(())
    }

    /// One entry is complete.
    fn take(&mut self) {
        self.entries += 1;
        match Entry::read(&self.entry) {
            Some(e) if e.added >= self.since => self.recent.entries.push(e),
            Some(_) => {}
            None => self.recent.unread += 1,
        }
        self.entry.clear();
    }

    /// The end of the list. Nothing is used of one that is cut off: it has to be fetched again.
    pub fn end(mut self) -> Result<Recent, BadList> {
        if self.depth > 0 {
            return Err(BadList::Cut);
        }
        if self.entries == self.recent.unread {
            return Err(BadList::Broken);
        }
        self.recent.entries.sort_by(|a, b| b.added.cmp(&a.added));
        Ok(self.recent)
    }
}
