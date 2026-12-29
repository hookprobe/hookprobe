// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! What no text may say, whoever wrote it. The last look before a text goes online.

use crate::markup::{text_of, Read};
use crate::pattern::Line;
use crate::{sentences, words, Text, Unreadable};
use alloc::string::String;
use alloc::vec::Vec;

/// Our own words at the end of a post about a flaw. Nowhere else in such a post may we be named.
pub const CLOSING: &str = concat!(
    "<h2>See what your network is doing while you patch</h2>",
    "<p>Patch first: no network tool replaces the fix. HookProbe OS is a security operating system that turns ",
    "one device into a local SOC, with the evidence behind its alerts. We have not tested it against this flaw. ",
    "<a href=\"/pricing/\">See the plans</a> or <a href=\"https://docs.hookprobe.com\">read the documentation</a>.</p>",
);

/// Why a text may not go online, with the words that say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// It has a CVE number and tells the reader that a patch can wait.
    PatchCanWait(String),
    /// It calls HookProbe open source. HookProbe is source-available.
    OpenSource(String),
    /// It is about a flaw and names us outside [`CLOSING`]. No test shows that we help against that flaw.
    NamesUs(String),
    /// A sentence with a CVE number, our name and a word such as "detects".
    ClaimsProtection(String),
}

/// The reasons why the text may not go online. Empty: as far as this goes, it may.
pub fn last_look(text: &Text) -> Result<Vec<Refusal>, Unreadable> {
    let content = text.content.replace(CLOSING, " ");
    // One string for all parts, so that a number in the title counts for advice in the summary.
    let mut all = String::from(text.address);
    all.push_str(" . ");
    for (_, part) in (Text { content: &content, ..*text }).parts() {
        all.push_str(&text_of(part, Read::Everything)?);
        all.push_str(" . ");
    }
    if let Some(json) = text.schema_markup {
        for said in crate::strings(json)? {
            all.push_str(&text_of(&said, Read::Everything)?);
            all.push_str(" . ");
        }
    }
    let line = Line::new(&all);
    let about_a_flaw = [text.address, text.title, text.meta_title.unwrap_or("")].iter().any(|t| Line::new(t).has(words::CVE));
    let mut out = Vec::new();
    if about_a_flaw || line.has(words::CVE) {
        // elsewhere it is about patches of a kernel
        out.extend(line.find(words::NO_PATCH, 0).map(|at| Refusal::PatchCanWait(line.part(at))));
    }
    out.extend(calls_us_open_source(&line).map(Refusal::OpenSource));
    if about_a_flaw {
        out.extend(line.find(words::NAMES, 0).map(|at| Refusal::NamesUs(line.part(at))));
    } else {
        let claims = |s: &&str| {
            let s = Line::new(s);
            s.has(words::CVE) && s.has(words::NAMES) && s.has(words::PROTECTS)
        };
        out.extend(sentences(&all).find(claims).map(|s| Refusal::ClaimsProtection(s.into())));
    }
    Ok(out)
}

/// "HookProbe is open source" and the like, but not "HookProbe is not open source".
fn calls_us_open_source(line: &Line) -> Option<String> {
    let mut from = 0;
    while let Some(at) = line.find(words::OPEN_SOURCE, from) {
        let said = line.part(at);
        let words: Vec<&str> = said.split([' ', ',', '-']).filter(|w| !w.is_empty()).collect();
        let before = words.get(..words.len().saturating_sub(2)).unwrap_or(&[]); // without "open" and "source"
        let denied = matches!(before, [.., "not" | "never"] | [.., "not" | "never", "an"] | [.., "no", "longer"]);
        if !denied {
            return Some(said);
        }
        from = at.1;
    }
    None
}
