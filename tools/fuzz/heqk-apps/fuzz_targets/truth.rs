// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
// Any text, in every part of an article and as a list of approved sentences: an answer, never a panic. A sentence about us
// that was put behind it as a paragraph of its own to a text without markup is found, or the text is refused as unreadable.
use libfuzzer_sys::fuzz_target;
use truth::{findings, last_look, list, Approved, Text};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else { return };
    let _ = Approved::read(text);
    if let Ok(file) = list(COMMIT, [text]) {
        assert!(Approved::read(&file).is_ok(), "a list we wrote is a list we read");
    }
    let file = list(COMMIT, ["HookProbe OS observes by default."]).unwrap();
    let approved = Approved::read(&file).unwrap();
    let all = Text { address: text, title: text, meta_title: Some(text), excerpt: Some(text), content: text, schema_markup: Some(text), ..Text::default() };
    let _ = (findings(&all, &approved), last_look(&all));
    // Behind text without markup nothing can hide it.
    if !text.contains(['<', '&']) {
        let content = format!("{text}<p>NAPSE wins the day.</p>");
        assert!(!findings(&Text { content: &content, ..Text::default() }, &approved).is_ok_and(|f| f.is_empty()));
    }
});
