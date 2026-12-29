// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The JSON object in an answer.

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::fmt::Write;

/// So many places are tried. A real answer has its object at the first or second brace.
const TRIES: usize = 32;

/// The first whole JSON object with something in it, also behind other words or in a code fence. Only this one: objects
/// inside it are part of it. Models write line breaks into a text as they are, which JSON does not allow; they come back escaped.
pub fn object(text: &str) -> Option<String> {
    text.match_indices('{').take(TRIES).find_map(|(at, _)| whole(&text[at..]))
}

/// The object that `s` begins with.
fn whole(s: &str) -> Option<String> {
    let mut out = String::new();
    let (mut depth, mut inside, mut escaped) = (0_u32, false, false);
    for c in s.chars() {
        if inside {
            match c {
                _ if escaped && c.is_ascii_control() => return None, // no escape that JSON knows
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => inside = false,
                _ => {}
            }
            if c.is_ascii_control() {
                write!(out, "\\u{:04x}", u32::from(c)).ok()?;
                continue;
            }
        } else {
            match c {
                '"' => inside = true,
                '{' => depth += 1,
                '}' => depth = depth.checked_sub(1)?,
                _ => {}
            }
        }
        out.push(c);
        if depth == 0 {
            let read: BTreeMap<String, serde::de::IgnoredAny> = serde_json::from_str(&out).ok()?;
            return (!read.is_empty()).then_some(out);
        }
    }
    None
}
