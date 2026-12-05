// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The heqk-native engine behind an OpenAI-compatible `POST /v1/chat/completions`, on the build host, so that
//! Neuro's own harness and scorers can run their gates on the engine's answers (Neuro's request of 2026-12-05,
//! for the gate run on the cheaper matrix product). Loopback only: it binds 127.0.0.1 and nothing else. It is
//! a measuring tool; no device runs it.
//!
//! One model per process and one matrix product per process: run it twice (two ports) to have the exact and
//! the cheaper product side by side. It serves one request at a time, greedily (temperature 0 only), and the
//! same request gives the same bytes on every run.
//!
//! What a request may ask for, and what is refused instead of approximated:
//! - `messages`: one `system` and one `user` message, rendered with `neuro_contract`'s chat template with
//!   reasoning off (the rendering that equalled llama-server's on every case of the fidelity runs). Any other
//!   shape is refused (400).
//! - `temperature`: must be 0. `max_tokens` (or `max_completion_tokens`, `n_predict`): default 700.
//! - `response_format` with a JSON schema: only the closed schema `neuro_contract::write_schema` derives from
//!   the ids of the context in the user message. The request's schema is compared with it, as JSON values; if
//!   they differ the request is refused. Decoding is then `neuro_lm::decode::generate_closed` under
//!   `neuro_contract::Machine`, as on a device (pruned head, no drafts).
//! - `tools`: only the contract's five tools, in the contract's order (compared as JSON values). Decoding is
//!   `generate_tool` under `neuro_contract::inv::ToolMachine`; the reply carries `tool_calls` (one or none).
//! - neither: free greedy decoding until the end-of-turn token.
//!
//! It applies no guard (A or E): it decodes the messages it is given, as llama-server does, so the harness
//! around it stays the same for every runtime. It logs sizes and times, never message text.
//!
//! usage:
//!   gate-serve --dir DIR --model FILE.gguf --port PORT [--coarse] [--scalar]
//!   gate-serve --request CONTEXT.txt [--ask QUESTION] [--guard-a] [--tools]
//!
//! The second form loads no model: it prints the request body the contract implies for one context (the
//! system and user messages, and the closed schema or, with `--tools`, the five tools), so that a client's own
//! requests can be compared with it and the endpoint tried with `curl`.
use neuro_contract::inv;
use neuro_contract::{context_ids, guard, system_prompt, write_schema, write_system, write_user, Allowed, IdList, Lang, Machine, Out, CHAT_ASSISTANT, CHAT_SYSTEM, CHAT_USER, USER_HEAD, USER_MID};
use neuro_gguf::{qwen3 as bind, Gguf};
use neuro_kernels::Simd;
use neuro_lm::decode::{generate_closed, generate_tool, Options};
use neuro_lm::qwen3::{Kv, Model, Work};
use neuro_lm::tok::Tokenizer;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::time::Instant;

const CTX: usize = 4096;
const BATCH: usize = 16;
const DEFAULT_MAX_TOKENS: usize = 700;
const MAX_BODY: usize = 4 << 20;

fn die(m: &str) -> ! {
    eprintln!("gate-serve: {m}");
    std::process::exit(1);
}

fn simd(scalar: bool) -> Simd {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if !scalar && std::arch::is_aarch64_feature_detected!("dotprod") {
        // SAFETY: the CPU reports AdvSIMD (compile-time target feature) and DotProd (runtime check above), and
        // FP/SIMD is always enabled for a user process on the host OS.
        return unsafe { Simd::neon_dot() };
    }
    let _ = scalar;
    Simd::SCALAR
}

/// A request the endpoint will not serve: the HTTP status and why.
struct Refused(u16, String);

fn bad(m: impl Into<String>) -> Refused {
    Refused(400, m.into())
}

/// A message's text: a string, or an array of `{"type": "text", "text": …}` parts.
fn content(m: &Value) -> Result<String, Refused> {
    match &m["content"] {
        Value::String(s) => Ok(s.clone()),
        Value::Array(parts) => parts.iter().map(|p| p["text"].as_str().filter(|_| p["type"] == "text").map(str::to_owned).ok_or_else(|| bad("a content part that is not text"))).collect(),
        _ => Err(bad("a message without text content")),
    }
}

/// How the answer is decoded.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Free,
    Closed,
    Tools,
}

/// The JSON schema a request asks for, wherever a client puts it; `None` if it asks for none.
fn asked_schema(body: &Value) -> Option<&Value> {
    let rf = &body["response_format"];
    [&rf["json_schema"]["schema"], &rf["schema"], &body["json_schema"]].into_iter().find(|v| v.is_object())
}

/// The context of a contract user message: what lies between its head and its last "QUESTION:" separator.
fn context_of(user: &str) -> Option<&str> {
    let rest = user.strip_prefix(USER_HEAD)?;
    rest.rfind(USER_MID).map(|i| &rest[..i])
}

/// The prompt text and the decoding mode of a request, or why it is refused.
fn plan(body: &Value) -> Result<(String, Mode, IdList, IdList), Refused> {
    if body["temperature"].as_f64() != Some(0.0) {
        return Err(bad("temperature must be 0: this endpoint decodes greedily and nothing else"));
    }
    if body["stream"] == json!(true) {
        return Err(bad("stream is not served"));
    }
    if body["n"].as_u64().is_some_and(|n| n != 1) {
        return Err(bad("n must be 1"));
    }
    let msgs = body["messages"].as_array().ok_or_else(|| bad("no messages"))?;
    let [sys, usr] = msgs.as_slice() else { return Err(bad("messages must be one system and one user message; other shapes are not served")) };
    if sys["role"] != "system" || usr["role"] != "user" {
        return Err(bad("messages must be one system and one user message, in that order"));
    }
    let (system, user) = (content(sys)?, content(usr)?);
    let (mut facts, mut ents) = (IdList::new(), IdList::new());
    let tools = body["tools"].as_array().filter(|t| !t.is_empty());
    let schema = asked_schema(body);
    if tools.is_some() && schema.is_some() {
        return Err(bad("tools and a response schema in one request are not served"));
    }
    let mut text = String::with_capacity(system.len() + user.len() + 8192);
    text.push_str(CHAT_SYSTEM);
    text.push_str(&system);
    let mode = if let Some(tools) = tools {
        let ours: Vec<Value> = inv::TOOLS.iter().map(|t| serde_json::from_str(t.json).unwrap_or(Value::Null)).collect();
        if tools.as_slice() != ours.as_slice() {
            return Err(bad("tools are not the investigation contract's five tools in its order (neuro_contract::inv::TOOLS)"));
        }
        if body["tool_choice"].as_str().is_some_and(|c| c != "auto") {
            return Err(bad("tool_choice must be auto"));
        }
        text.push_str(inv::TOOLS_HEAD);
        for t in &inv::TOOLS {
            text.push('\n');
            text.push_str(t.json);
        }
        text.push_str(inv::TOOLS_TAIL);
        Mode::Tools
    } else if let Some(schema) = schema {
        let ctx = context_of(&user).ok_or_else(|| bad("a response schema needs the contract's user message (CONTEXT block, then QUESTION)"))?;
        context_ids(ctx.as_bytes(), &mut facts, &mut ents).map_err(|e| bad(format!("the context's ids: {e:?}")))?;
        let mut buf = vec![0u8; 65536];
        let mut o = Out::new(&mut buf);
        write_schema(&facts, &ents, true, &mut o).map_err(|e| bad(format!("schema: {e:?}")))?;
        let n = o.n;
        let ours: Value = serde_json::from_slice(buf.get(..n).unwrap_or(&[])).map_err(|e| Refused(500, format!("own schema: {e}")))?;
        if *schema != ours {
            return Err(bad("the response schema is not the closed schema of this context (neuro_contract::write_schema); this engine decodes under that schema only"));
        }
        Mode::Closed
    } else {
        Mode::Free
    };
    text.push_str(CHAT_USER);
    text.push_str(&user);
    text.push_str(CHAT_ASSISTANT);
    Ok((text, mode, facts, ents))
}

/// The assistant message for generated text: a tool call if the text holds one, else the text.
fn message(text: &str, mode: Mode) -> (Value, bool) {
    if mode == Mode::Tools {
        if let Some((before, rest)) = text.split_once(inv::TOOL_CALL_OPEN) {
            let inner = rest.split_once(inv::TOOL_CALL_CLOSE).map_or(rest, |p| p.0);
            if let Ok(call) = serde_json::from_str::<Value>(inner.trim()) {
                if let Some(name) = call["name"].as_str() {
                    let args = serde_json::to_string(&call["arguments"]).unwrap_or_else(|_| "{}".into());
                    let before = before.trim();
                    let content = if before.is_empty() { Value::Null } else { json!(before) };
                    return (json!({"role": "assistant", "content": content, "tool_calls": [{"id": "call_0", "type": "function", "function": {"name": name, "arguments": args}}]}), true);
                }
            }
        }
    }
    (json!({"role": "assistant", "content": text}), false)
}

struct Engine<'a> {
    model: Model<'static>,
    tok: Tokenizer<'a>,
    sd: Simd,
    eog: [u32; 2],
    preserved: Vec<u32>,
    vals: Vec<i16>,
    shifts: Vec<u8>,
    wa: Vec<i64>,
    wb: Vec<i8>,
    wc: Vec<(i32, i32)>,
    we: Vec<i32>,
    name: String,
    product: &'static str,
}

impl Engine<'_> {
    /// Serve one request body: the reply, or why not.
    fn complete(&mut self, body: &Value) -> Result<Value, Refused> {
        let (text, mode, facts, ents) = plan(body)?;
        let max_new = ["max_tokens", "max_completion_tokens", "n_predict"].iter().find_map(|k| body[*k].as_u64()).map_or(DEFAULT_MAX_TOKENS, |v| v as usize).clamp(1, CTX);
        let mut ids = vec![0u32; CTX];
        let (mut cps, mut buf) = (vec![0u32; 1 << 17], vec![0u8; 1 << 17]);
        let np = self.tok.encode_nfc(text.as_bytes(), &mut ids, &mut cps, &mut buf).map_err(|e| bad(format!("the prompt does not fit or does not encode: {e:?}")))?;
        let prompt = ids.get(..np).unwrap_or(&[]);
        if np == 0 || np + max_new > CTX {
            return Err(bad(format!("prompt of {np} tokens and max_tokens {max_new} exceed the context of {CTX}")));
        }
        let d = self.model.dims;
        let mut w = Work::new(&d, BATCH, &mut self.wa, &mut self.wb, &mut self.wc, &mut self.we).ok_or_else(|| Refused(500, "work buffers".into()))?;
        let mut kv = Kv { vals: &mut self.vals, shifts: &mut self.shifts };
        let mut out = vec![0u32; max_new];
        let t0 = Instant::now();
        let fail = |e| Refused(500, format!("generate: {e:?}"));
        let n = match mode {
            Mode::Closed => {
                let opts = Options { prune_max: 8192, draft_max: 0, max_new };
                let (mut hist, mut list) = (vec![0u32; np + max_new], vec![0u32; opts.prune_max]);
                let m = Machine::new(Allowed { facts: &facts, entities: &ents, closed: true });
                generate_closed(&self.model, self.sd, &self.tok, prompt, &self.eog, m, &mut kv, &mut w, &mut hist, &mut list, opts, &mut out).map_err(fail)?.0
            }
            Mode::Tools => generate_tool(&self.model, self.sd, &self.tok, prompt, &self.eog, &self.preserved, &mut kv, &mut w, max_new, &mut out).map_err(fail)?,
            Mode::Free => self.model.generate(self.sd, prompt, &self.eog, &mut kv, &mut w, &mut out).map_err(fail)?,
        };
        let secs = t0.elapsed().as_secs_f64();
        let gen = out.get(..n).unwrap_or(&[]);
        let stopped = gen.last().is_some_and(|t| self.eog.contains(t));
        let shown: Vec<u32> = gen.iter().copied().filter(|t| !self.eog.contains(t)).collect();
        let mut bytes = vec![0u8; 16 * shown.len() + 64];
        let nb = self.tok.decode(&shown, &mut bytes).map_err(|e| Refused(500, format!("decode: {e:?}")))?;
        let answer = String::from_utf8_lossy(bytes.get(..nb).unwrap_or(&[])).into_owned();
        let (msg, called) = message(&answer, mode);
        let finish = if !stopped { "length" } else if called { "tool_calls" } else { "stop" };
        eprintln!("{}: {} decoding, prompt {np} tokens, answer {n} tokens, {secs:.1} s, {finish}", self.product, match mode { Mode::Closed => "closed-schema", Mode::Tools => "tool", Mode::Free => "free" });
        Ok(json!({
            "id": "chatcmpl-heqk", "object": "chat.completion", "created": 0, "model": self.name, "system_fingerprint": self.product,
            "choices": [{"index": 0, "message": msg, "finish_reason": finish}],
            "usage": {"prompt_tokens": np, "completion_tokens": n, "total_tokens": np + n},
            "timings": {"total_ms": secs * 1000.0}
        }))
    }
}

/// Read one HTTP request: method, path and body. `None` if it is not one we can read.
fn read_request(s: &mut std::net::TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = s.read(&mut chunk).ok()?;
        if n == 0 || buf.len() > 65536 {
            return None;
        }
        buf.extend_from_slice(chunk.get(..n)?);
    };
    let head = String::from_utf8_lossy(buf.get(..head_end)?).into_owned();
    let mut lines = head.lines();
    let mut first = lines.next()?.split_whitespace();
    let (method, path) = (first.next()?.to_string(), first.next()?.to_string());
    let len: usize = lines.filter_map(|l| l.split_once(':')).find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse().ok()).unwrap_or(0);
    if len > MAX_BODY {
        return None;
    }
    if head.to_ascii_lowercase().contains("expect: 100-continue") {
        let _ = s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let mut body = buf.get(head_end..)?.to_vec();
    while body.len() < len {
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(chunk.get(..n)?);
    }
    body.truncate(len);
    Some((method, path, body))
}

fn reply(s: &mut std::net::TcpStream, status: u16, body: &Value) {
    let text = body.to_string();
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let _ = write!(s, "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
    let _ = s.flush();
}

/// The request body the contract implies for one context: what `--request` prints.
fn request_for(context: &str, question: &str, guard_a: bool, tools: bool) -> Value {
    let text = |f: &mut dyn FnMut(&mut Out) -> bool| -> String {
        let mut buf = vec![0u8; 4 * context.len() + 65536];
        let mut o = Out::new(&mut buf);
        if !f(&mut o) {
            die("the context does not fit the contract");
        }
        let n = o.n;
        String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).into_owned()
    };
    let shown = if guard_a { text(&mut |o| guard::guard_a(context.as_bytes(), o).is_ok()) } else { context.to_string() };
    let (mut facts, mut ents) = (IdList::new(), IdList::new());
    if context_ids(shown.as_bytes(), &mut facts, &mut ents).is_err() {
        die("the context's ids do not fit the contract");
    }
    let user = text(&mut |o| write_user(shown.as_bytes(), question.as_bytes(), o).is_ok());
    if tools {
        let list: Vec<Value> = inv::TOOLS.iter().map(|t| serde_json::from_str(t.json).unwrap_or(Value::Null)).collect();
        return json!({"messages": [{"role": "system", "content": system_prompt(Lang::En)}, {"role": "user", "content": user}], "temperature": 0, "max_tokens": inv::MAX_TOKENS, "tools": list});
    }
    let system = text(&mut |o| write_system(Lang::En, &facts, &ents, true, o).is_ok());
    let schema: Value = serde_json::from_str(&text(&mut |o| write_schema(&facts, &ents, true, o).is_ok())).unwrap_or(Value::Null);
    json!({"messages": [{"role": "system", "content": system}, {"role": "user", "content": user}], "temperature": 0, "max_tokens": 320, "response_format": {"type": "json_schema", "json_schema": {"name": "answer", "strict": true, "schema": schema}}})
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(i) = args.iter().position(|a| a == "--request") {
        let path = args.get(i + 1).unwrap_or_else(|| die("--request CONTEXT.txt"));
        let context = std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("read {path}: {e}")));
        let ask = args.iter().position(|a| a == "--ask").and_then(|i| args.get(i + 1)).map_or("Assess this window.", String::as_str);
        println!("{}", request_for(context.trim_end_matches('\n'), ask, args.iter().any(|a| a == "--guard-a"), args.iter().any(|a| a == "--tools")));
        return;
    }
    let (mut dir, mut model_name, mut port, mut coarse, mut scalar) = (String::new(), String::new(), 0u16, false, false);
    let mut it = args.into_iter();
    while let Some(k) = it.next() {
        match k.as_str() {
            "--dir" => dir = it.next().unwrap_or_default(),
            "--model" => model_name = it.next().unwrap_or_default(),
            "--port" => port = it.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            "--coarse" => coarse = true,
            "--scalar" => scalar = true,
            _ => die("usage: gate-serve --dir DIR --model FILE.gguf --port PORT [--coarse] [--scalar]"),
        }
    }
    if dir.is_empty() || model_name.is_empty() || port == 0 {
        die("usage: gate-serve --dir DIR --model FILE.gguf --port PORT [--coarse] [--scalar]");
    }
    let dirp = std::path::Path::new(&dir);
    // The model must be the file SHA256SUMS names, as for the fidelity runs.
    let sums = std::fs::read_to_string(dirp.join("SHA256SUMS")).unwrap_or_else(|e| die(&format!("{dir}/SHA256SUMS: {e}")));
    let want = sums
        .lines()
        .find_map(|l| {
            let (h, n) = l.split_once(char::is_whitespace)?;
            (n.trim().trim_start_matches('*') == model_name).then(|| h.to_ascii_lowercase())
        })
        .unwrap_or_else(|| die(&format!("{model_name} is not listed in SHA256SUMS")));
    let bytes: &'static [u8] = std::fs::read(dirp.join(&model_name)).unwrap_or_else(|e| die(&format!("read {model_name}: {e}"))).leak();
    let got: String = Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect();
    if got != want {
        die(&format!("{model_name}: SHA-256 {got} does not match SHA256SUMS {want}"));
    }
    let t0 = Instant::now();
    let g = Gguf::open(bytes).unwrap_or_else(|e| die(&format!("GGUF: {e:?}")));
    let h = bind::hparams(&g, CTX).unwrap_or_else(|e| die(&format!("hparams: {e:?}")));
    let layers: &'static [_] = (0..h.dims.n_layers).map(|i| bind::layer(&g, &h, i).unwrap_or_else(|e| die(&format!("layer {i}: {e:?}")))).collect::<Vec<_>>().leak();
    let rope: &'static [(i32, i32)] = neuro_build::rope_neox_table(CTX, h.dims.head_dim, f32::from_bits(h.rope_base) as f64).leak();
    let gm = bind::model(&g, &h, layers, rope).unwrap_or_else(|e| die(&format!("bind: {e:?}")));
    // The packed layout, as on a device.
    let pk = |m: &neuro_lm::qwen3::Mat<'static>| m.pack_into(vec![0u8; m.packed_bytes()].leak()).unwrap_or_else(|| die("pack: this model is not all Q4_K / Q6_K or Q8_0"));
    let pl: Vec<_> = layers.iter().map(|l| neuro_lm::qwen3::Layer { wq: pk(&l.wq), wk: pk(&l.wk), wv: pk(&l.wv), wo: pk(&l.wo), w_gate: pk(&l.w_gate), w_up: pk(&l.w_up), w_down: pk(&l.w_down), ..*l }).collect();
    let model = Model { embed: pk(&gm.embed), layers: pl.leak(), coarse, ..gm };
    model.check().unwrap_or_else(|e| die(&format!("model check: {e:?}")));
    let tb: &'static [u8] = tok_build::blob(&tok_build::from_gguf(&g).unwrap_or_else(|e| die(&format!("tokenizer: {e:?}"))), &tok_build::unicode_ranges(), &tok_build::nfc_tables()).unwrap_or_else(|e| die(&format!("tokenizer blob: {e:?}"))).leak();
    let tok = Tokenizer::new(tb).unwrap_or_else(|e| die(&format!("tokenizer: {e:?}")));
    let added = |t: &str| tok.added_id(t.as_bytes()).unwrap_or_else(|| die(&format!("{t} is not an added token of this model")));
    let eog = [added("<|im_end|>"), added("<|endoftext|>")];
    let preserved: Vec<u32> = inv::PRESERVED_TOKENS.iter().map(|t| added(t)).collect();
    let d = model.dims;
    let (kvn, kvs) = d.kv_len();
    let (wa, wb, wc, we) = Work::lens(&d, BATCH);
    let product = if coarse { "heqk-engine/cheaper-product" } else { "heqk-engine/exact-product" };
    let sd = simd(scalar);
    let mut engine = Engine { model, tok, sd, eog, preserved, vals: vec![0; kvn], shifts: vec![0; kvs], wa: vec![0; wa], wb: vec![0; wb], wc: vec![(0, 0); wc], we: vec![0; we], name: model_name.clone(), product };
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| die(&format!("bind 127.0.0.1:{port}: {e}")));
    eprintln!("gate-serve: {model_name} ({}…), {product}, {}, context {CTX}, ready in {:.1} s on http://127.0.0.1:{port}", got.get(..8).unwrap_or(""), sd.name(), t0.elapsed().as_secs_f64());
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let Some((method, path, body)) = read_request(&mut s) else {
            reply(&mut s, 400, &json!({"error": {"message": "not a readable HTTP request"}}));
            continue;
        };
        let path = path.split('?').next().unwrap_or("");
        match (method.as_str(), path) {
            ("GET", "/health") => reply(&mut s, 200, &json!({"status": "ok"})),
            ("GET", "/v1/models") => reply(&mut s, 200, &json!({"object": "list", "data": [{"id": engine.name, "object": "model", "owned_by": engine.product}]})),
            ("POST", "/v1/chat/completions" | "/chat/completions") => match serde_json::from_slice::<Value>(&body).map_err(|e| bad(format!("the body is not JSON: {e}"))).and_then(|b| engine.complete(&b)) {
                Ok(v) => reply(&mut s, 200, &v),
                Err(Refused(status, why)) => {
                    eprintln!("{product}: refused ({status}): {why}");
                    reply(&mut s, status, &json!({"error": {"message": why, "type": "invalid_request_error"}}));
                }
            },
            _ => reply(&mut s, 404, &json!({"error": {"message": "only GET /health, GET /v1/models and POST /v1/chat/completions"}})),
        }
    }
}
