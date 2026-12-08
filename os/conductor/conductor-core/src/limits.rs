// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Every size and budget in one place. All buffers are fixed; nothing grows at run time.

/// Evidence items one job may reference.
pub const MAX_EVIDENCE: usize = 32;
/// Bytes of one evidence card's text.
pub const MAX_CARD: usize = 256;
/// Bytes of a window's context: Neuro's 512-token budget is about 2,048 bytes, plus the `REST` line.
pub const MAX_CONTEXT: usize = 2560;
/// Bytes of the operator's intent.
pub const MAX_INTENT: usize = 512;
/// Bytes of the prompt sent to a worker (intent + cards + tool results + instructions).
pub const MAX_PROMPT: usize = 8192;
/// Bytes of one model output (the whole answer of one call).
pub const MAX_OUTPUT: usize = 4096;
/// Bytes of one response CHUNK frame's payload.
pub const MAX_CHUNK: usize = 1024;
/// Bytes of one tool result returned by the device. 640 since 2026-12-08 (it was 512): the longest result
/// `neuro_contract::results` can write is `EXPOSURE_MAX` = 572, so a tool's own sentence is never refused for
/// its size. Eight results of this size, their heads and the cards still fit `MAX_PROMPT`.
pub const MAX_TOOL_RESULT: usize = 640;
/// Model calls per job (each call is a new single-use capability).
pub const MAX_STEPS: u8 = 8;
/// Refused tool calls before the job is rejected (stops injection loops).
pub const MAX_TOOL_REFUSALS: u8 = 2;
/// Citations in one answer.
pub const MAX_CITES: usize = 16;
/// Bytes of the answer's summary text.
pub const MAX_SUMMARY: usize = 2400;
/// Longest a capability may live (device lease and token expiry), in ms: 15 minutes, for every tier (the
/// operator's decision of 2026-12-03; it was 5 minutes).
///
/// It equals [`MAX_COMPUTE_MS`] on purpose: the harness ends a call when its capability expires, so a shorter
/// lifetime would cut a call its compute budget allows. A longer lifetime keeps a leaked or stale capability
/// usable for longer; what does not depend on it: a capability is single-use and bound to one worker key, one
/// session and one request hash, and the revocation epoch ends every capability at once.
pub const MAX_TTL_MS: u64 = 15 * 60 * 1000;
/// Ceiling for any single call's compute budget, in ms: 15 minutes (the operator's decision of 2026-12-03).
///
/// Set from the first real model on a CM5 worker core (`[P-model-real]`, A76 at 2.4 GHz, 2026-12-02): 5,024 ms
/// per prompt pass and 767 ms per answer token, 493 s for the reference window. The longest explainer call
/// planned for is 75 prompt passes and a 320-token answer, about 622 s; this leaves about 45% above it.
/// It is a ceiling, not a budget: the issuer still sets each job's own `per_call_compute_ms` below it.
///
/// A call cannot outlive its capability, so [`MAX_TTL_MS`] is kept equal to this ceiling.
pub const MAX_COMPUTE_MS: u32 = 900_000;
/// Ceiling for input / output units of one call. A unit is 4 bytes of UTF-8 (see [`units`]); the worker's
/// real tokenizer may count differently, so the device enforces its own count as well as the worker's.
#[allow(clippy::cast_possible_truncation)] // 2048 and 1024: far below u32::MAX
pub const MAX_IN_UNITS: u32 = (MAX_PROMPT / 4) as u32;
#[allow(clippy::cast_possible_truncation)]
pub const MAX_OUT_UNITS: u32 = (MAX_OUTPUT / 4) as u32;

/// Deterministic size measure the device can compute without a tokenizer: ceil(bytes / 4).
pub fn units(bytes: usize) -> u32 {
    let u = bytes.div_ceil(4);
    u32::try_from(u).unwrap_or(u32::MAX)
}

// A call's compute ceiling never exceeds the longest capability lifetime (see `MAX_TTL_MS`).
const _: () = assert!(MAX_COMPUTE_MS as u64 <= MAX_TTL_MS);
