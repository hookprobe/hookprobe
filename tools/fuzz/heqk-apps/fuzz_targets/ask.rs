// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
// Whatever a service sends: an answer or a reason, never a panic. An answer is never empty and never the model's own plan. The
// same bytes as the text of a good reply come back as they are, and an object taken out of them is JSON.
use ask::{answer, object, request, thinking, Failed, Limits, MODELS};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for model in MODELS {
        if let Ok(a) = answer(model, 200, data) {
            assert!(!a.text.trim().is_empty() && !thinking(&a.text));
        }
    }
    let Ok(text) = core::str::from_utf8(data) else { return };
    let reply = serde_json::json!({ "choices": [{ "message": { "content": text }, "finish_reason": "stop" }] }).to_string();
    match answer(MODELS[1], 200, reply.as_bytes()) {
        Ok(a) => assert_eq!(a.text, text.trim()),
        Err(why) => assert!(matches!(why, Failed::Empty | Failed::Thinking)),
    }
    if let Some(found) = object(text) {
        assert!(serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&found).is_ok_and(|m| !m.is_empty()));
    }
    if let Ok(r) = request(MODELS[0], text, Limits { tokens: 100, tenths: 7 }) {
        assert!(serde_json::from_slice::<serde_json::Value>(&r.body).is_ok());
    }
});
