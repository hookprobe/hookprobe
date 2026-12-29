// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! Is this the answer, or the model talking to itself? Some models write their plan where the answer belongs, and one of those
//! plans is easily taken for a post.

use alloc::string::String;

/// The first line of a plan begins so.
const BEGINS: &[&str] = &[
    "<think", "analyze the ", "analyse the ", "analyzing the ", "understand the ", "understanding the ", "deconstruct", "breakdown", "step 1",
    "thinking", "plan:", "draft:", "draft 1", "role:", "platform:", "topic:", "goal:", "source material:", "task:", "constraints:", "we need to ",
    "we need a ", "we must ", "we should ", "we are writing", "we are creating", "we're writing", "we're creating", "okay, ", "ok, ", "okay. ",
    "alright, ", "alright. ", "the user wants", "the user is asking", "the user asked", "the task is", "the goal is to", "let's ", "lets ", "let me ",
    "first, ", "first i ", "i need to ", "i will ", "i'll ", "i should ", "i must ", "here is a ", "here's a ", "here is the ", "here's the ",
    "sure, here", "sure! here", "as an ai", "user safety:", "safety:",
];
/// These stand nowhere at the beginning of a finished text.
const HOLDS: &[&str] = &[
    "analyze the request", "analyse the request", "analyze the prompt", "analyse the prompt", "analyze the task", "analyse the task",
    "deconstruct the request", "deconstruct the prompt", "thinking process:",
];
/// Nor does a line that begins with one of these and a colon.
const LABELS: &[&str] = &["role", "platform", "tone", "audience", "constraint", "constraints", "source material", "goal"];
/// So many characters are "the beginning".
const BEGINNING: usize = 800;

/// Whether the text begins like a plan and not like an answer.
pub fn thinking(text: &str) -> bool {
    // small letters, and one kind of apostrophe
    let start: String = text.trim_start().chars().take(BEGINNING).map(|c| if c == '\u{2019}' { '\'' } else { c.to_ascii_lowercase() }).collect();
    if HOLDS.iter().any(|h| start.contains(h)) || start.lines().any(label) {
        return true;
    }
    let first = start.lines().next().unwrap_or("").replace("**", "");
    let first = marks(&first);
    let first = first.trim_start_matches(|c: char| c.is_ascii_digit()).strip_prefix(['.', ')']).map_or(first, marks);
    BEGINS.iter().any(|b| first.starts_with(b) || first == b.trim_end())
}

/// `- **Role:** ...`
fn label(line: &str) -> bool {
    let line = line.trim_start_matches(|c: char| c.is_whitespace() || c == '-').trim_start_matches('*');
    LABELS.iter().any(|l| line.strip_prefix(l).is_some_and(|rest| rest.trim_start_matches('*').starts_with(':')))
}

/// Without the signs of a list, a heading or a quotation in front.
fn marks(line: &str) -> &str {
    line.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '#' | '*' | '>' | '_' | '-'))
}
