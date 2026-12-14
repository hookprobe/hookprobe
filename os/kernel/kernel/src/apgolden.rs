// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bench `apgolden` (CM5, never shipped, never commits its slot; with `apmodel`): after the joined job, the access
//! point image answers the explainer's golden window on the node's worker core, and core 0 compares the answer
//! byte for byte with the build host's (the Conductor's note of 2026-12-08 04:54Z, point 2: the job of the gates
//! image's `[P-model-real]` row, whose answer is known for one, two and three cores).
//!
//! The prompt is built the way `[P-model-real]` builds it (`model_real_prompt`: guard A, Neuro's system prompt, the
//! user framing), at the start of the job window; one ENGINE_INFER on the node's worker core, polled one look per
//! pass of the access point loop, so core 0 keeps serving while it runs. Said plainly: this is a direct engine job,
//! not a Conductor job (no harness, no capability, no signature); the joined job before it is the Conductor's.

use arch_aarch64::smp::{worker::job, RESULT_BYTES, WINDOW, WINDOW_WORDS};

macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

/// The result window's header words before the answer bytes (tokens, prefill passes, passes, reused, ...).
const HEADER: usize = 16;
/// How long the job may run before core 0 asks it to stop, and how long the stop may take.
const LIMIT_MS: u64 = 600_000;
const GRACE_MS: u64 = 120_000;

struct Run {
    t0: u64,
    t_first: Option<u64>,
    seen_zero: bool,
    cancel_at: Option<u64>,
    prompt_len: usize,
    /// The longest single look of the loop at the job, in counter ticks.
    worst: u64,
    looks: u32,
}

// SAFETY: core 0 only, from the access point loop.
static mut RUN: Option<Run> = None;

fn ticks() -> u64 {
    crate::clock::ticks()
}
fn ms(t: u64) -> u64 {
    (u128::from(t) * 1000 / u128::from(crate::clock::freq().max(1))) as u64
}

/// After the joined job: start the golden job. False = none started (no model, no worker, no prompt): say why, and
/// the caller lets the image reboot.
pub fn start() -> bool {
    if crate::apmodel::ready().is_none() {
        kprint!(" [AP-GOLDEN] SKIP no model in this boot\n");
        return false;
    }
    let Some(port) = crate::smpship::first_port() else {
        kprint!(" [AP-GOLDEN] SKIP no worker core is serving\n");
        return false;
    };
    let golden = crate::model_real::ANSWER;
    if HEADER + golden.len() > RESULT_BYTES {
        kprint!(" [AP-GOLDEN] FAIL the golden answer does not fit the worker's result window\n");
        return false;
    }
    // SAFETY: core 0 only; the job window is written by core 0 between jobs, and the joined job is over.
    let bytes = unsafe { core::slice::from_raw_parts_mut((*core::ptr::addr_of_mut!(WINDOW)).0.as_mut_ptr().cast::<u8>(), WINDOW_WORDS * 8) };
    let (prompt_len, n_shown, n_facts) = match crate::model_real_prompt(bytes) {
        Ok(v) => v,
        Err(crate::GoldenPromptError::NoFit(n)) => {
            kprint!(" [AP-GOLDEN] FAIL the prompt needs more than the job window's {} B below the load block\n", n);
            return false;
        }
        Err(crate::GoldenPromptError::Other(why)) => {
            kprint!(" [AP-GOLDEN] FAIL {}\n", why);
            return false;
        }
    };
    let Some(r) = port.result() else {
        kprint!(" [AP-GOLDEN] FAIL no result region\n");
        return false;
    };
    r.fill(0);
    port.set_cancel(false);
    if !port.submit(job::Job { id: 0x4147_0001, op: job::op::ENGINE_INFER | job::op::AHEAD_DEFAULT, a: 0, b: prompt_len as u64 }) {
        kprint!(" [AP-GOLDEN] FAIL the worker's job ring is full\n");
        return false;
    }
    port.doorbell();
    let ph = boot_abi::sha256::digest(&bytes[..prompt_len]);
    kprint!(
        " [AP-GOLDEN] the golden window's job on worker core {}, polled from the access point loop: prompt {} B (sha256 {:02x}{:02x}{:02x}{:02x}..) from the {}-byte window ({} B shown after guard A, {} fact ids); expected answer {} B\n",
        port.idx, prompt_len, ph[0], ph[1], ph[2], ph[3], crate::model_real::WINDOW.len(), n_shown, n_facts, golden.len()
    );
    unsafe { *core::ptr::addr_of_mut!(RUN) = Some(Run { t0: ticks(), t_first: None, seen_zero: false, cancel_at: None, prompt_len, worst: 0, looks: 0 }) };
    true
}

/// One pass of the access point loop. True once, when the job has ended (or was given up) and the row is printed.
pub fn tick() -> bool {
    let Some(run) = (unsafe { (*core::ptr::addr_of_mut!(RUN)).as_mut() }) else { return false };
    let Some(port) = crate::smpship::first_port() else {
        return end(" [AP-GOLDEN] FAIL the worker core went away during the job\n");
    };
    let t = ticks();
    let prog = port.progress();
    // The progress word may still hold the previous job's count until the worker resets it at the job's start: the
    // prompt phase ends at the first answer token seen AFTER a zero (as in [P-model-real]).
    if prog == 0 {
        run.seen_zero = true;
    } else if run.seen_zero && run.t_first.is_none() {
        run.t_first = Some(t);
    }
    let polled = port.poll();
    run.worst = run.worst.max(ticks().wrapping_sub(t));
    run.looks += 1;
    let Some(d) = polled else {
        match run.cancel_at {
            None if ms(t.wrapping_sub(run.t0)) > LIMIT_MS => {
                kprint!(" [AP-GOLDEN] no answer after {} s: the job is asked to stop (progress {})\n", LIMIT_MS / 1000, prog);
                port.set_cancel(true);
                run.cancel_at = Some(t);
            }
            Some(c) if ms(t.wrapping_sub(c)) > GRACE_MS => return end(" [AP-GOLDEN] FAIL the job did not stop in 120 s after it was asked to\n"),
            _ => {}
        }
        return false;
    };
    let t_end = ticks();
    port.set_cancel(false);
    let golden = crate::model_real::ANSWER;
    let Some(r) = port.result() else { return end(" [AP-GOLDEN] FAIL no result region\n") };
    let word = |i: usize| u32::from_le_bytes([r[i * 4], r[i * 4 + 1], r[i * 4 + 2], r[i * 4 + 3]]);
    let (toks, prefill, reused) = (word(0), word(1), word(3));
    let n = d.value as usize;
    let ok = run.cancel_at.is_none() && d.status == job::status::OK && n <= RESULT_BYTES - HEADER;
    let answer = if ok { &r[HEADER..HEADER + n] } else { &r[HEADER..HEADER] };
    let identical = ok && answer == golden;
    let diff_at = answer.iter().zip(golden).position(|(x, y)| x != y).unwrap_or(answer.len().min(golden.len()));
    let tf = run.t_first.unwrap_or(t_end);
    let (pm, am, total) = (ms(tf.wrapping_sub(run.t0)), ms(t_end.wrapping_sub(tf)), ms(t_end.wrapping_sub(run.t0)));
    let us = u128::from(run.worst) * 1_000_000 / u128::from(crate::clock::freq().max(1));
    kprint!(
        " [AP-GOLDEN] {} the explainer's golden window answered from the access point image on worker core {}: answer {} B, BYTE-IDENTICAL to the build host's {} B: {}{}; status {:#x}; prompt {} B in {} passes ({} ms, {} prompt tokens reused), {} answer tokens ({} ms, {} ms per token); job {} ms; {} loop looks at the job, longest {} us\n",
        if identical { "PASS" } else { "FAIL" }, port.idx, n, golden.len(), if identical { "yes" } else { "NO" },
        if identical { alloc::string::String::new() } else { alloc::format!(" (first difference at byte {})", diff_at) },
        d.status, run.prompt_len, prefill, pm, reused, toks, am, am / u64::from(toks.max(1)), total, run.looks, us
    );
    if !identical && ok {
        kprint!("   [AP-GOLDEN] answer: {}\n", core::str::from_utf8(answer).unwrap_or("(not UTF-8)"));
    }
    end("")
}

fn end(line: &str) -> bool {
    if !line.is_empty() {
        kprint!("{}", line);
    }
    unsafe { *core::ptr::addr_of_mut!(RUN) = None };
    true
}
