// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! Ask a language model and read its answer.
//!
//! The crate has no network and no key. [`request`] makes the bytes that a caller sends, [`answer`] reads the bytes that came
//! back, and [`next`] says who is asked after a failure. Whether the text may go online is not decided here: that is `truth`.
//!
//! What comes back is written by a stranger. Any bytes give an [`Answer`] or a [`Failed`], never a panic. An answer that was
//! cut off, filtered, or that is the model talking to itself is a failure, not a short answer.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod object;
mod thinking;

pub use object::object;
pub use thinking::thinking;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde_json::{json, Value};

/// Who runs the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Gemini,
    OpenRouter,
}

/// A model, by its service and its name there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Model {
    pub service: Service,
    pub id: &'static str,
}

/// The models we ask, in their order. There is no search for others: a new one is a change to this list that somebody reads.
pub const MODELS: [Model; 3] = [
    Model { service: Service::Gemini, id: "gemini-2.5-flash" },
    Model { service: Service::OpenRouter, id: "google/gemma-4-26b-a4b-it:free" },
    Model { service: Service::OpenRouter, id: "openai/gpt-oss-20b:free" },
];

/// Stands behind every prompt, so that no caller can forget it.
pub const LAST_RULE: &str = "\n\nLAST RULE, stronger than all others: do not write about HookProbe or its parts (NAPSE, HYDRA, AEGIS, QSecBit, \
Neural-Kernel, 7-POD), and do not write \"we\" or \"our product\". Not in the title, the summary or the text. Our own text is added afterwards. \
Do not invent figures, tests, customers or quotes.";

/// The longest prompt, in bytes: one input of an app on heqk.
pub const MOST_PROMPT: usize = 32_736;
/// The longest reply that is read, in bytes. A caller stops receiving there.
pub const MOST_REPLY: usize = 128 * 1024;

/// How long and how free an answer may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// 1 to 8,192. An answer that needs more is [`Failed::Cut`].
    pub tokens: u16,
    /// 0 to 20 tenths: 7 is a temperature of 0.7.
    pub tenths: u8,
}

/// What a caller sends by HTTPS as a `POST`, with `Content-Type: application/json` and the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub host: &'static str,
    pub path: String,
    /// The head line that takes the key, and what stands before the key in it. The key is in no other place: not in the
    /// address, which ends up in logs.
    pub key_header: (&'static str, &'static str),
    pub body: Vec<u8>,
}

/// The question cannot be asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadQuestion {
    Empty,
    TooLong,
    Limits,
}

/// The answer, and which model wrote it. The two belong together: store both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub model: Model,
    pub text: String,
}

/// Why there is no answer. It holds nothing of the reply and nothing of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed {
    /// Too many requests, or the money is used up.
    Limit,
    /// The service does not take our key.
    Key,
    /// The service refuses the request, or does not know the model.
    Refused,
    /// The service has a fault of its own, or gave no reply at all.
    Down,
    /// The answer ends in the middle.
    Cut,
    /// The service held the answer back.
    Filtered,
    /// The text is the model talking to itself.
    Thinking,
    /// There is no text in the answer.
    Empty,
    /// The reply is not what the service promises, or too long.
    Broken,
}

/// The request for one question.
pub fn request(model: Model, prompt: &str, limits: Limits) -> Result<Request, BadQuestion> {
    if prompt.trim().is_empty() {
        return Err(BadQuestion::Empty);
    }
    if prompt.len() > MOST_PROMPT {
        return Err(BadQuestion::TooLong);
    }
    if !(1..=8192).contains(&limits.tokens) || limits.tenths > 20 {
        return Err(BadQuestion::Limits);
    }
    let prompt = [prompt, LAST_RULE].concat();
    let temperature = f64::from(limits.tenths) / 10.0;
    Ok(match model.service {
        Service::Gemini => Request {
            host: "generativelanguage.googleapis.com",
            path: ["/v1beta/models/", model.id, ":generateContent"].concat(),
            key_header: ("x-goog-api-key", ""),
            // Without a budget for thinking, all tokens go to the answer.
            body: json!({
                "contents": [{ "parts": [{ "text": prompt }] }],
                "generationConfig": { "temperature": temperature, "maxOutputTokens": limits.tokens, "thinkingConfig": { "thinkingBudget": 0 } },
            })
            .to_string()
            .into_bytes(),
        },
        Service::OpenRouter => Request {
            host: "openrouter.ai",
            path: "/api/v1/chat/completions".into(),
            key_header: ("Authorization", "Bearer "),
            body: json!({
                "model": model.id,
                "messages": [{ "role": "user", "content": prompt }],
                "max_tokens": limits.tokens,
                "temperature": temperature,
            })
            .to_string()
            .into_bytes(),
        },
    })
}

/// Reads a reply: its HTTP status and its whole body. A caller without any reply says [`Failed::Down`] itself.
pub fn answer(model: Model, status: u16, body: &[u8]) -> Result<Answer, Failed> {
    if status != 200 {
        return Err(by_status(status.into()));
    }
    if body.len() > MOST_REPLY {
        return Err(Failed::Broken);
    }
    let reply: Value = serde_json::from_slice(body).map_err(|_| Failed::Broken)?;
    // OpenRouter also reports a fault of the model behind it with the status 200
    for error in [&reply["error"], &reply["choices"][0]["error"]] {
        if !error.is_null() {
            return Err(by_status(error["code"].as_u64().unwrap_or(500)));
        }
    }
    let text = match model.service {
        Service::Gemini => gemini(&reply)?,
        Service::OpenRouter => openrouter(&reply)?,
    };
    let text = text.trim();
    if text.is_empty() {
        return Err(Failed::Empty);
    }
    if thinking(text) {
        return Err(Failed::Thinking);
    }
    Ok(Answer { model, text: text.into() })
}

fn by_status(status: u64) -> Failed {
    match status {
        402 | 429 => Failed::Limit,
        401 | 403 => Failed::Key,
        400..=499 => Failed::Refused,
        500..=599 => Failed::Down,
        _ => Failed::Broken,
    }
}

fn gemini(reply: &Value) -> Result<String, Failed> {
    if !reply["promptFeedback"]["blockReason"].is_null() {
        return Err(Failed::Filtered);
    }
    let first = reply["candidates"].get(0).ok_or(Failed::Broken)?;
    match first["finishReason"].as_str() {
        Some("STOP") => {}
        Some("MAX_TOKENS") | None => return Err(Failed::Cut),
        Some(_) => return Err(Failed::Filtered),
    }
    // A long answer comes in several parts. One that is marked as a thought is none of it.
    let parts = first["content"]["parts"].as_array().ok_or(Failed::Empty)?;
    Ok(parts.iter().filter(|p| p["thought"] != true).filter_map(|p| p["text"].as_str()).collect())
}

fn openrouter(reply: &Value) -> Result<String, Failed> {
    let first = reply["choices"].get(0).ok_or(Failed::Broken)?;
    match first["finish_reason"].as_str() {
        Some("stop") => {}
        Some("content_filter") => return Err(Failed::Filtered),
        Some("error") => return Err(Failed::Down),
        _ => return Err(Failed::Cut),
    }
    // `reasoning` stands beside it and is never read: it is not the answer.
    Ok(first["message"]["content"].as_str().ok_or(Failed::Empty)?.to_string())
}

/// Who is asked next: the first model in `order` that has not failed yet. After [`Failed::Key`] nobody of that service is.
/// None: there is no text this time.
pub fn next(order: &[Model], failed: &[(Model, Failed)]) -> Option<Model> {
    let out = |m: &Model| failed.iter().any(|(f, why)| f == m || (*why == Failed::Key && f.service == m.service));
    order.iter().find(|m| !out(m)).copied()
}
