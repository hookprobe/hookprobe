// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! What is sent, and what is taken from a reply. All texts are made up.

use ask::{answer, next, object, request, thinking, BadQuestion, Failed, Limits, Model, Service, LAST_RULE, MODELS, MOST_PROMPT, MOST_REPLY};
use serde_json::{json, Value};

const GEMINI: Model = MODELS[0];
const ROUTER: Model = MODELS[1];
const LIMITS: Limits = Limits { tokens: 8000, tenths: 7 };

fn read(model: Model, reply: Value) -> Result<String, Failed> {
    answer(model, 200, reply.to_string().as_bytes()).map(|a| {
        assert_eq!(a.model, model, "the answer says who wrote it");
        a.text
    })
}

fn gemini(parts: Value, finish: &str) -> Result<String, Failed> {
    read(GEMINI, json!({ "candidates": [{ "content": { "parts": parts }, "finishReason": finish }] }))
}

fn router(content: Value, finish: Value) -> Result<String, Failed> {
    read(ROUTER, json!({ "choices": [{ "message": { "content": content, "reasoning": "We need to write a post." }, "finish_reason": finish }] }))
}

#[test]
fn what_is_sent() {
    let r = request(GEMINI, "Say \"hi\"\n", LIMITS).unwrap();
    assert_eq!((r.host, r.path.as_str()), ("generativelanguage.googleapis.com", "/v1beta/models/gemini-2.5-flash:generateContent"));
    assert_eq!(r.key_header, ("x-goog-api-key", ""));
    let sent: Value = serde_json::from_slice(&r.body).unwrap();
    let prompt = format!("Say \"hi\"\n{LAST_RULE}");
    let config = json!({ "temperature": 0.7, "maxOutputTokens": 8000, "thinkingConfig": { "thinkingBudget": 0 } });
    assert_eq!(sent, json!({ "contents": [{ "parts": [{ "text": prompt }] }], "generationConfig": config }));

    let r = request(ROUTER, "Say \"hi\"\n", LIMITS).unwrap();
    assert_eq!((r.host, r.path.as_str(), r.key_header), ("openrouter.ai", "/api/v1/chat/completions", ("Authorization", "Bearer ")));
    let sent: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(sent, json!({ "model": ROUTER.id, "messages": [{ "role": "user", "content": prompt }], "max_tokens": 8000, "temperature": 0.7 }));
}

#[test]
fn what_is_not_sent() {
    assert_eq!(request(GEMINI, " \n", LIMITS), Err(BadQuestion::Empty));
    assert!(request(GEMINI, &"a".repeat(MOST_PROMPT), LIMITS).is_ok());
    assert_eq!(request(GEMINI, &"a".repeat(MOST_PROMPT + 1), LIMITS), Err(BadQuestion::TooLong));
    for (tokens, tenths, good) in [(1, 0, true), (8192, 20, true), (0, 7, false), (8193, 7, false), (100, 21, false)] {
        assert_eq!(request(ROUTER, "a", Limits { tokens, tenths }).err(), (!good).then_some(BadQuestion::Limits), "{tokens} {tenths}");
    }
}

#[test]
fn a_whole_answer_is_taken() {
    assert_eq!(gemini(json!([{ "text": " One, " }, { "text": "I wonder.", "thought": true }, { "text": "two.\n" }]), "STOP").unwrap(), "One, two.");
    assert_eq!(router(json!("Zeek writes logs."), json!("stop")).unwrap(), "Zeek writes logs.");
}

#[test]
fn half_an_answer_is_none() {
    let text = json!([{ "text": "<p>Zeek writes" }]);
    for (finish, why) in [("MAX_TOKENS", Failed::Cut), ("SAFETY", Failed::Filtered), ("RECITATION", Failed::Filtered), ("SOMETHING_NEW", Failed::Filtered)] {
        assert_eq!(gemini(text.clone(), finish), Err(why), "{finish}");
    }
    for (finish, why) in [
        (json!("length"), Failed::Cut),
        (json!("tool_calls"), Failed::Cut),
        (Value::Null, Failed::Cut),
        (json!("content_filter"), Failed::Filtered),
        (json!("error"), Failed::Down),
    ] {
        assert_eq!(router(json!("Zeek writes"), finish.clone()), Err(why), "{finish}");
    }
    assert_eq!(read(GEMINI, json!({ "candidates": [{ "content": { "parts": text } }] })), Err(Failed::Cut));
}

#[test]
fn an_empty_answer_never_becomes_the_thinking() {
    for content in [json!(""), json!(" \n"), Value::Null, json!(7)] {
        assert_eq!(router(content, json!("stop")), Err(Failed::Empty));
    }
    assert_eq!(gemini(json!([]), "STOP"), Err(Failed::Empty));
    assert_eq!(gemini(json!([{ "text": "I wonder.", "thought": true }]), "STOP"), Err(Failed::Empty));
    assert_eq!(gemini(Value::Null, "STOP"), Err(Failed::Empty));
    assert_eq!(router(json!("We need to produce an announcement."), json!("stop")), Err(Failed::Thinking));
}

#[test]
fn what_a_service_says_when_it_cannot() {
    for (status, why) in [
        (429, Failed::Limit), (402, Failed::Limit), (401, Failed::Key), (403, Failed::Key), (400, Failed::Refused), (404, Failed::Refused),
        (500, Failed::Down), (503, Failed::Down), (0, Failed::Broken), (204, Failed::Broken), (302, Failed::Broken), (600, Failed::Broken),
    ] {
        assert_eq!(answer(ROUTER, status, b"{}"), Err(why), "{status}");
    }
    assert_eq!(read(ROUTER, json!({ "error": { "code": 429, "message": "x" } })), Err(Failed::Limit));
    assert_eq!(read(ROUTER, json!({ "error": "x" })), Err(Failed::Down));
    assert_eq!(read(ROUTER, json!({ "choices": [{ "error": { "code": 502 }, "finish_reason": "stop", "message": { "content": "Half" } }] })), Err(Failed::Down));
    assert_eq!(read(GEMINI, json!({ "promptFeedback": { "blockReason": "SAFETY" } })), Err(Failed::Filtered));
    for model in [GEMINI, ROUTER] {
        for body in ["", "{}", "[]", "null", "{\"choices\": [], \"candidates\": []}", "<html>", "\u{0}"] {
            assert_eq!(answer(model, 200, body.as_bytes()), Err(Failed::Broken), "{body}");
        }
        assert_eq!(answer(model, 200, &[0xff, 0xfe]), Err(Failed::Broken));
        assert_eq!(answer(model, 200, "[".repeat(100_000).as_bytes()), Err(Failed::Broken));
    }
}

#[test]
fn a_reply_has_a_longest_size() {
    assert_eq!(MOST_REPLY, 131_072);
    let reply = json!({ "choices": [{ "message": { "content": "Yes." }, "finish_reason": "stop" }] }).to_string();
    let filled = |n: usize| format!("{reply}{}", " ".repeat(n - reply.len()));
    assert!(answer(ROUTER, 200, filled(MOST_REPLY).as_bytes()).is_ok());
    assert_eq!(answer(ROUTER, 200, filled(MOST_REPLY + 1).as_bytes()), Err(Failed::Broken));
}

#[test]
fn a_plan_is_no_answer() {
    for text in [
        "We need to produce an announcement.", "Okay, the user wants a post.", "\n\n  Let's write it.", "1. **Analyze the Request:** * Role: writer",
        "## Thinking about it", "> *Draft 1*: x", "2) Draft: x", "**Plan:** x", "Here\u{2019}s the caption:", "I'll write", "<think>hm</think> Yes.",
        "Zeek.\nThinking process: x", "Zeek.\n  - **Role:** writer", "Zeek.\nTone: calm", "Zeek.\n**Constraints**: none", "Zeek. Deconstruct the prompt.",
        "Breakdown", "ok, fine", "**Source material:** x", "3. Topic: x", "First, I read it.", "alright. go",
    ] {
        assert!(thinking(text), "{text}");
    }
    for text in [
        "Zeek writes logs.", "", "<p>First, install the update.</p>", "{\"title\": \"We need to talk\"}", "We needed it.", "1.5 million devices", "Okayama",
        "The roles: x", "The goal: safety", "Goals and roles", "Your role is this", "2026 was a year", "- Patch today", "Plans and drafts",
    ] {
        assert!(!thinking(text), "{text}");
    }
    let late = |n: usize| format!("{}\nRole: writer", "a".repeat(n));
    assert!(thinking(&late(780)));
    assert!(!thinking(&late(800)));
}

#[test]
fn the_first_whole_object() {
    let some = |s: &str| Some(s.to_string());
    for (text, want) in [
        ("{\"a\": 1}", some("{\"a\": 1}")),
        ("```json\n{\"a\": {\"b\": [1, {\"c\": 2}]}}\n```", some("{\"a\": {\"b\": [1, {\"c\": 2}]}}")),
        ("Here {it} is, {}: {\"a\": \"}\\\"{\"} {\"b\": 2}", some("{\"a\": \"}\\\"{\"}")),
        ("{\"a\": \"one\ntwo\\n\tthree\"}", some("{\"a\": \"one\\u000atwo\\n\\u0009three\"}")),
        ("{\n\"a\":\n1}", some("{\n\"a\":\n1}")),
        ("{\"a\": \"x\\\ny\"}", None),
        ("{\"a\": 1", None),
        ("{\"a\": \"x}", None),
        ("{'a': 1}", None),
        ("{\"a\": 1,}", None),
        ("}{", None),
        ("none", None),
        ("", None),
    ] {
        assert_eq!(object(text), want, "{text}");
    }
    assert!(object(&format!("{}{{\"a\": 1}}", "{} ".repeat(31))).is_some());
    assert!(object(&format!("{}{{\"a\": 1}}", "{} ".repeat(32))).is_none());
}

#[test]
fn who_is_asked_next() {
    let [a, b, c] = MODELS;
    assert_eq!(next(&MODELS, &[]), Some(a));
    assert_eq!(next(&MODELS, &[(a, Failed::Limit)]), Some(b));
    assert_eq!(next(&MODELS, &[(a, Failed::Limit), (b, Failed::Cut)]), Some(c));
    assert_eq!(next(&MODELS, &[(b, Failed::Key)]), Some(a));
    assert_eq!(next(&MODELS, &[(a, Failed::Limit), (b, Failed::Key)]), None, "the same key opens nothing for the other model");
    assert_eq!(next(&MODELS, &MODELS.map(|m| (m, Failed::Down))), None);
    assert_eq!(next(&[], &[]), None);
    assert!(MODELS.iter().any(|m| m.service == Service::Gemini) && a != b && b != c);
}
