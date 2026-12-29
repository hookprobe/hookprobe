// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! A page with marked places, and the values for them.
//!
//! `{{title}}` is one value. `{{#tags}}<a href="{{path}}">{{name}}</a>{{/tags}}` stands there once for each tag, and not at all when
//! there is none. The template cannot say that a value is markup: only this crate decides that, everything else is escaped.

use crate::escape;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// It is escaped.
    Text(String),
    /// It is markup that this crate made.
    Markup(String),
    /// One set of values for each time.
    List(Vec<Values>),
}

pub type Values = BTreeMap<&'static str, Value>;

/// The template cannot be used. It names the mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BadTemplate {
    /// There is no such value.
    Unknown(String),
    /// A list stands where one value should, or one value where a list should.
    Kind(String),
    /// A part does not end, or ends without a beginning.
    Open(String),
}

/// The page's own values and three lists in each other.
const DEEP: usize = 4;

pub fn fill(template: &str, values: &Values) -> Result<String, BadTemplate> {
    let mut out = String::with_capacity(template.len() * 2);
    part(template, &mut alloc::vec![values], &mut out)?;
    Ok(out)
}

fn part<'a>(mut rest: &str, values: &mut Vec<&'a Values>, out: &mut String) -> Result<(), BadTemplate> {
    while let Some((before, after)) = rest.split_once("{{") {
        out.push_str(before);
        let (mark, after) = after.split_once("}}").ok_or_else(|| BadTemplate::Open(after.chars().take(20).collect()))?;
        rest = after;
        let (name, list) = mark.strip_prefix('#').map_or((mark, false), |name| (name, true));
        if name.starts_with('/') {
            return Err(BadTemplate::Open(name.to_string()));
        }
        let value: &'a Value = values.iter().rev().find_map(|v| v.get(name)).ok_or_else(|| BadTemplate::Unknown(name.to_string()))?;
        match value {
            Value::Text(s) if !list => out.push_str(&escape(s)),
            Value::Markup(s) if !list => out.push_str(s),
            Value::List(all) if list && values.len() < DEEP => {
                let end = ["{{/", name, "}}"].concat();
                let (inner, after) = rest.split_once(&end).ok_or_else(|| BadTemplate::Open(name.to_string()))?;
                for one in all {
                    values.push(one);
                    let done = part(inner, values, out);
                    values.pop();
                    done?;
                }
                if all.is_empty() {
                    // a mistake in a part that is not used today is a mistake too
                    check(inner)?;
                }
                rest = after;
            }
            _ => return Err(BadTemplate::Kind(name.to_string())),
        }
    }
    out.push_str(rest);
    Ok(())
}

/// Whether every part ends.
fn check(mut rest: &str) -> Result<(), BadTemplate> {
    while let Some((_, after)) = rest.split_once("{{") {
        let (mark, after) = after.split_once("}}").ok_or_else(|| BadTemplate::Open(after.chars().take(20).collect()))?;
        rest = match mark.strip_prefix('#') {
            Some(name) => {
                let (inner, after) = after.split_once(&["{{/", name, "}}"].concat()).ok_or_else(|| BadTemplate::Open(name.to_string()))?;
                check(inner)?;
                after
            }
            None if mark.starts_with('/') => return Err(BadTemplate::Open(mark.to_string())),
            None => after,
        };
    }
    Ok(())
}
