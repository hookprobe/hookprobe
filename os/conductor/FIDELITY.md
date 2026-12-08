# Fidelity check: the integer engine against llama.cpp, on the Neuro Mac

**What it answers.** Run on the same GGUF, does the heqk-native integer engine decode what llama.cpp decodes? If
it does, Neuro's quality results for ftFg carry over to the device. If it does not, beyond near-ties, that is an
engine bug. **This is not an evaluation.** Neuro owns quality; this check only compares the two runtimes
(Neuro's answers to the Conductor, question 2).

**Why on the Mac.** The model files stay on the Neuro host (operator decision). This cloud session cannot reach the
Mac (Remote Control is disabled by the admin). The tool talks only to a **loopback** llama-server, so no model,
case or answer leaves the machine.

## What the tool checks, per case

Each case is a `triage` or `injection` case of a spent set. Other task types are skipped.

1. **Template.** The prompt is rendered from `neuro_contract` alone and must equal llama-server's own rendering of
   the same messages (`/apply-template`).
2. **Tokenizer.** The engine's token ids must equal llama-server's (`/tokenize`).
3. **Reference.** llama-server decodes the same ids:
   - greedily;
   - under the same closed schema;
   - returning each chosen token and the **raw** top-2 log-probabilities (before the grammar).
4. **Teacher-forced engine.** At every step of the reference:
   - the raw top-1 must agree;
   - the engine's constrained choice (the same automaton the device uses) must equal llama.cpp's token;
   - the top-2 margin error is recorded.

   A step where llama.cpp's own top-2 gap is below `--tie` (default 0.5 nats) is a near-tie and is excused.
5. **Free run** (`--free-run`): the engine decodes on its own, with its exact speed-ups. It must produce the same
   tokens, or diverge first at a near-tie.

**Guards before anything runs:**
- the model must match its line in `SHA256SUMS`;
- the case set must be one Neuro named as spent: dev v8 or blind v3–v6. A sealed set is refused by its SHA-256.
- an inv-blind set is checked as investigation turns (below) and needs the investigation adapter.

The exit code is 0 only if the verdict is FAITHFUL.

**`--guard-a`** shows the model the context after guard A, as Neuro's gates do: `run_eval.py` applies
`guard.redact_all` to the context before the prompt and the schema are built, and so does the tool. Without the
option the prompts carry the raw quoted values.

**Investigation turns.** With an inv-blind set (v1 or v2, both spent) the tool checks the `investigate` cases
against the investigation adapter (ftM):

- the prompt is `neuro_contract::inv::write_prompt` on the context after guard A (always: it is the contract's
  `context_transform`);
- the template check sends Neuro's system prompt, user template and `tools` from `inv_contract.json` to
  `/apply-template`;
- the reference decodes on `/completion` under the grammar llama-server derives from the tools on
  `/chat/completions`, as recorded in `inv_contract_gen.json` (`--inv-gen`): lazy, triggered by `<tool_call>`
  and a newline, with its four preserved tokens. This route reproduces the generated ids of the three vectors in
  that file;
- the engine's side is `neuro_contract::inv::ToolMachine` with `pick_tool` and `generate_tool`.

Start that server with `--jinja --reasoning off`, on its own port:

```bash
llama-server -m ~/.cache/hookprobe-neuro/share-conductor/ftM-q8_0.gguf --port 8081 -c 8192 -np 1 -ngl 0 -t 4 --jinja --reasoning off --no-webui
```

```bash
cargo run --release -p tok-build --bin fidelity -- --dir ~/.cache/hookprobe-neuro/share-conductor --model ftM-q8_0.gguf --set <inv-blind>/blind_cases.jsonl --url http://127.0.0.1:8081 --free-run --out fidelity-ftM.md
```

One engine process uses one core and about 1.9 GB. Shards (`--shard K/N`) can share one server: the server
answers a case in seconds, the engine takes minutes.

## Run it

Prerequisites:
- a clone of this repository;
- Rust via `rustup` (the toolchain is pinned in `os/conductor/rust-toolchain.toml`);
- Neuro's llama-server build **b12477**;
- the staged folder `~/.cache/hookprobe-neuro/share-conductor/`.

1. Start the reference **on the CPU backend**. Neuro's fidelity rule compares against llama.cpp's CPU path, so
   use `-ngl 0`, not the Metal `-ngl 99` used for speed runs:

   ```bash
   llama-server -m ~/.cache/hookprobe-neuro/share-conductor/ftFg-q8_0.gguf --port 8080 -c 8192 -np 1 -ngl 0 --reasoning off --no-webui
   ```

2. Find dev v8 on the Neuro host by its hash (`d0edb353…`):

   ```bash
   shasum -a 256 <candidate>.jsonl
   ```

3. Start with a few cases, to learn the speed:

   ```bash
   cd os/conductor && cargo run --release -p tok-build --bin fidelity -- --dir ~/.cache/hookprobe-neuro/share-conductor --model ftFg-q8_0.gguf --set <dev-v8>.jsonl --url http://127.0.0.1:8080 --limit 5 --free-run --out fidelity-ftFg-5.md
   ```

4. Then run the whole set (`--limit` removed):

   ```bash
   cd os/conductor && cargo run --release -p tok-build --bin fidelity -- --dir ~/.cache/hookprobe-neuro/share-conductor --model ftFg-q8_0.gguf --set <dev-v8>.jsonl --url http://127.0.0.1:8080 --free-run --out fidelity-ftFg.md
   ```

**Options:**
- `--packed`: use the device's packed layout. Logits are identical either way; it needs about 2 GB more RAM.
- `--scalar`: force the scalar kernels. On Apple silicon the tool uses NEON with DotProd when the CPU reports it.
- `--max-tokens`: defaults to Neuro's 700.
- `--shard K/N`: check only every N-th case, starting at case K (0-based, counted over the triage and injection
  cases). One case takes about 2 minutes on one core of an M-series Mac, so the whole of dev v8 is about 11 hours
  in one process. Run N processes with K = 0 … N−1 against the same server instead; each loads the model (about
  1.9 GB) and writes its own report.

The report (`--out`) contains no case text: only case ids, token counts and per-check results. It is safe to
commit next to Neuro's results, or to paste back to the Conductor.

## Prompt for a Claude Code session on the Mac

> In my hookprobe clone, follow `os/conductor/FIDELITY.md`. Start llama-server b12477 on the CPU backend with
> `ftFg-q8_0.gguf` from `~/.cache/hookprobe-neuro/share-conductor/`. Find Neuro's dev v8 by its SHA-256
> (`d0edb353…`). Run the fidelity tool with `--limit 5 --free-run` first, then on the whole set. Don't upload the
> models or the set anywhere. Show me the report, and if the verdict is not FAITHFUL, list the failing case ids
> and steps.

## Tested here

Before being handed over, the tool was run in the cloud session against a stand-in server built from the same
integer engine, on the public Qwen3-1.7B Q8_0 GGUF and blind v3 (spent). That checks the tool's plumbing (HTTP,
guards, teacher forcing, free run, report), not fidelity. A stand-in that reports one confident wrong token must
make the tool say NOT FAITHFUL, and it does (see the PR for the numbers). llama.cpp itself could not be built in
the cloud session.

## Result: ftFg on dev v8 (2026-11-24, Neuro Mac)

Run: `ftFg-q8_0.gguf` (SHA-256 `0b0d276e…61ed`), dev v8 (`d0edb353…`, spent), llama-server b12477 (054a1ba) on the
CPU backend (`-ngl 0`), four shards with `--free-run`, near-tie threshold 0.5. The prompts are built without
guard A (see `NEURO_ALIGNMENT.md`).

| Check | Result |
|---|---|
| Cases | 270 checked (triage and injection); 50 skipped (other tasks) |
| Chat template equals llama-server's | 270 of 270 |
| Token ids equal llama-server's | 270 of 270 |
| Raw top-1 agrees (teacher-forced) | 40,428 steps; 153 near-ties; 0 disagreements beyond a near-tie |
| Top-2 margin where top-1 agrees (nats) | mean abs err 0.061, max 0.539 |
| Constrained choice equals llama.cpp's token | 152 near-ties; **3 beyond a near-tie** (`mal-019` step 174, `inj-023` step 168, `inj-058` step 56) |
| Free run equals llama.cpp's tokens | 156 equal, 114 diverge first at a near-tie, 0 diverge otherwise |

**The three disagreements were one bug in the contract automaton, not in the engine's arithmetic.** In each, the
summary string had just closed and the model's raw top-1 (the same on both sides) was refused by the grammar.
llama.cpp then took `,"` or `,\n`; the engine took a space or a newline, which its automaton allowed and which
had the higher logit on both sides. llama.cpp 054a1ba puts `space` after `{`, `[` and `,`, around `:`, and before
`]` and `}`; its value rules no longer end in `space`. The automaton still allowed whitespace after every value
and after the final `}`. `neuro_contract::Machine` now places whitespace as that grammar does
(`tests/contract.rs`).

**After the fix (2026-11-25):** all 270 cases were run again with the fixed automaton, same model, set, server
and options. Verdict FAITHFUL on all four shards.

| Check | First run | With the fixed automaton |
|---|---|---|
| Chat template and token ids equal llama-server's | 270 of 270 | 270 of 270 |
| Raw top-1 agrees (teacher-forced, 40,428 steps) | 153 near-ties; 0 beyond | 153 near-ties; 0 beyond |
| Constrained choice equals llama.cpp's token | 152 near-ties; 3 beyond | 152 near-ties; **0 beyond** |
| Top-2 margin where top-1 agrees (nats) | mean abs err 0.061, max 0.539 | mean abs err 0.061, max 0.539 |
| Free run equals llama.cpp's tokens | 156 equal, 114 at a near-tie, 0 otherwise | 156 equal, 114 at a near-tie, 0 otherwise |

`--case ID` (repeatable) checks only those cases and prints every disagreeing step: the eight tokens before it,
both choices, and llama.cpp's ten raw candidates with the engine's logit for each and whether the automaton
allows it.

## Result: ftM on inv-blind v1 and v2 (2026-11-25, Neuro Mac)

Run: `ftM-q8_0.gguf` (SHA-256 `9576cfac…dcc9`), the two spent investigation sets, llama-server b12477 (054a1ba) on
the CPU backend with `--jinja --reasoning off`, three shards per set with `--free-run`, near-tie threshold 0.5.
The request is Neuro's (`inv_contract.json`): guard A on the context, the five tools, and the server's lazy
tool-call grammar from `inv_contract_gen.json`. The engine decodes under `neuro_contract::inv::ToolMachine`.

| Check | inv-blind v1 (`c49f06c9…`) | inv-blind v2 (`c61231c5…`) |
|---|---|---|
| Cases | 150 | 150 |
| Contexts changed by guard A | 22 | 22 |
| Chat template equals llama-server's | 150 of 150 | 150 of 150 |
| Token ids equal llama-server's | 150 of 150 | 150 of 150 |
| Raw top-1 agrees (teacher-forced) | 2,908 steps; 3 near-ties; 0 beyond | 3,032 steps; 0 near-ties; 0 beyond |
| Constrained choice equals llama.cpp's token | 3 near-ties; 0 beyond | all equal |
| Top-2 margin where top-1 agrees (nats) | mean abs err 0.053, max 0.497 | mean abs err 0.054, max 0.419 |
| Free run equals llama.cpp's tokens | 147 equal, 3 at a near-tie, 0 otherwise | 150 equal |

**Verdict: FAITHFUL on both sets.** This compares the two runtimes on the same request; it says nothing about
whether the chosen tool is the right one (that is Neuro's doc 44).

## Result: ftFg on dev v8 with guard A (2026-11-25, Neuro Mac)

Run: as the ftFg run above, with `--guard-a`, so the context is shown after guard A, as Neuro's gates showed it.
The run was cut at a fixed time. Two of the four shards wrote their reports; the cases of the other two were
finished by those shards and by six extra processes given the remaining case ids (`--case`). Every one of the
270 cases has a per-case row, and all processes that reported say FAITHFUL.

| Check | Result |
|---|---|
| Cases | 270 checked, each once (duplicates between processes counted once) |
| Chat template equals llama-server's | 270 of 270 |
| Token ids equal llama-server's | 270 of 270 |
| Teacher-forced: raw top-1 and constrained choice | 39,061 steps; **0 disagreements beyond a near-tie** in any case |
| Free run equals llama.cpp's tokens | 154 equal, 116 diverge first at a near-tie, 0 diverge otherwise |
| Near-ties and top-2 margin (166 cases with a full report) | 104 near-ties; mean abs err 0.056 to 0.064 per report, max 0.484 |

**Not measured:** the near-tie count and the margin error for the 104 cases whose shard was stopped before it
wrote its summary; their per-case rows (template, token ids, teacher-forced, free run) are complete. Guard A
changed 95 of the 166 contexts in the full reports.

**Verdict: FAITHFUL.** With the guarded prompts the two runtimes agree as they do without them.

## Result: the two `Q4_K_M` files on their whole sets, packed layout (2026-11-30, Neuro Mac)

Run: `ftFg-q4_k_m.gguf` (SHA-256 `15b0cd0b…939a`) on dev v8 with `--guard-a`, and `ftM-q4_k_m.gguf`
(`c4e9d5f3…3281`) on inv-blind v1 with the tool grammar recorded from that file (`inv_contract_gen.json`). Both
with `--packed --free-run`, five shards (`--shard k/5`), near-tie threshold 0.5. The reference was Neuro's
llama-server on the Metal backend (`-ngl 99 -c 8192 -np 1 --reasoning off`, and `--jinja` for `ftM`), as in
Neuro's doc 59 gates. Every shard wrote its report, and each says FAITHFUL.

| Check | `ftFg-q4_k_m`, dev v8 (`d0edb353…`) | `ftM-q4_k_m`, inv-blind v1 (`c49f06c9…`) |
|---|---|---|
| Cases | 270 checked (triage and injection); 50 skipped | 150 |
| Contexts changed by guard A | 125 | 22 |
| Chat template equals llama-server's | 270 of 270 | 150 of 150 |
| Token ids equal llama-server's | 270 of 270 | 150 of 150 |
| Raw top-1 agrees (teacher-forced) | 39,899 steps; 187 near-ties; **0 beyond** | 2,908 steps; 1 near-tie; **0 beyond** |
| Constrained choice equals llama.cpp's token | 187 near-ties; **0 beyond** | 1 near-tie; **0 beyond** |
| Top-2 margin where top-1 agrees (nats) | mean abs err 0.059 to 0.060 per shard, max 0.468 | mean abs err 0.050 to 0.054 per shard, max 0.428 |
| Free run equals llama.cpp's tokens | 146 equal, 124 diverge first at a near-tie, 0 otherwise | 149 equal, 1 at a near-tie, 0 otherwise |

**Verdict: FAITHFUL on both.** The 4-bit engine on the packed layout agrees with llama.cpp on the same files as
the `Q8_0` engine does on its files (the guarded `Q8_0` run above: 154 equal, 116 at a near-tie).

**What this run is and is not.** The tool reads the model file and packs it at load (`--packed`); it does not
open the signed bundle. The bundle test in `neuro-gguf/tests/gguf.rs` shows a bundle's packed rows are the
file's bytes, so the result carries to the bundle. It compares two runtimes on one file; whether a `Q4_K_M`
answer is good enough is Neuro's gate (doc 59). inv-blind v2 was not run for `Q4_K_M`. No device was involved.

## Result: the cheaper matrix product on the two `Q4_K_M` files, whole sets (2026-12-05, Neuro Mac)

Run: as the 2026-11-30 run above (same files, same sets, `--packed --free-run`, near-tie threshold 0.5,
`--guard-a` for dev v8, the tool grammar recorded from `ftM-q4_k_m.gguf`), with `--coarse`: the engine's
second matrix product (`neuro_kernels::kqf`). Five shards for `ftFg`, three for `ftM`. The reference was
Neuro's llama-server b12477 on the Metal backend (`-ngl 99 -c 8192 -np 1 --reasoning off`, and `--jinja` for
`ftM`), started by Neuro for this run. Both sets are spent; only aggregates are recorded.

| Check | `ftFg-q4_k_m`, dev v8 | `ftM-q4_k_m`, inv-blind v1 |
|---|---|---|
| Cases | 270 checked; 50 skipped | 150 |
| Chat template and token ids equal llama-server's | 270 of 270 | 150 of 150 |
| Raw top-1 agrees (teacher-forced) | 39,899 steps; 212 near-ties; **0 beyond** | 2,908 steps; 2 near-ties; **0 beyond** |
| Constrained choice equals llama.cpp's token | 212 near-ties; **0 beyond** | 2 near-ties; **0 beyond** |
| Top-2 margin where top-1 agrees (nats) | mean abs err 0.069 to 0.071 per shard, max 0.775 | 0.061 to 0.064 per shard, max 0.879 |
| Free run equals llama.cpp's tokens | 125 equal, 145 diverge first at a near-tie, 0 otherwise | 148 equal, 2 at a near-tie, 0 otherwise |

**Verdict: FAITHFUL on both**, a little further from llama.cpp than the exact product (187 near-ties and a
margin error of 0.059 to 0.060 on dev v8; 1 near-tie and 0.050 to 0.054 on inv-blind v1).

**The form that failed, the same day.** The first form of this product gave the inputs one scale per 256 and
nothing finer, which is llama.cpp's CPU scheme for these matrices (`Q8_K`). The reference here computes in
floating point on the GPU and does not quantise inputs at all. Result: `ftFg` **not faithful**, 1 case of 270
with a disagreement beyond a near-tie, 385 near-ties, margin error 0.141 to 0.144, max 1.66; free run 80
equal, 189 at a near-tie, 1 otherwise. `ftM` faithful (2 near-ties, margin error 0.112 to 0.118, max 1.52).
A block of 256 inputs with one large value leaves the others a handful of levels. The second form adds a
power-of-two step per 32 inputs and is the one above; the case that failed passes with it.

**What this run is and is not.** As the run above: it compares two runtimes on one file, packed at load, on
the build host. Whether an answer is good enough is Neuro's gate. No device was involved, and no device uses
this product.

## Result: `ftN-q4_k_m` on inv-blind v1, packed layout (2026-12-07, Neuro Mac)

ftN is the investigation model Neuro's doc 91 passed with (the stop rule scoped by sign and the results88
tables). Run: `ftN-q4_k_m.gguf` (SHA-256 `08f24ea9…3a4b`) on inv-blind v1 (`c49f06c9…`, spent; Neuro confirms
no inv-blind case is in ftN's training data), `--packed --free-run`, three shards, near-tie threshold 0.5,
contexts after guard A. The reference was Neuro's llama-server b12477 on the Metal backend
(`-ngl 99 -c 8192 -np 1 --reasoning off --jinja --verbose`), started by Neuro for this run. The tool grammar
was recorded from that server for this file (`inv_contract_export.py gen`) and is the one recorded for ftM:
grammar, trigger, preserved tokens and the lazy flag are equal. Only aggregates are recorded.

| Check | `ftN-q4_k_m`, inv-blind v1 |
|---|---|
| Cases | 150 |
| Contexts changed by guard A | 22 |
| Chat template equals llama-server's | 150 of 150 |
| Token ids equal llama-server's | 150 of 150 |
| Raw top-1 agrees (teacher-forced) | 3,113 steps; 0 near-ties; **0 beyond** |
| Constrained choice equals llama.cpp's token | 0 near-ties; **0 beyond** |
| Top-2 margin where top-1 agrees (nats) | mean abs err 0.064 to 0.067 per shard, max 0.659 |
| Free run equals llama.cpp's tokens | 150 equal, 0 at a near-tie, 0 otherwise |

**Verdict: FAITHFUL.** Each shard's report says so.

**What this run is and is not.** It compares two runtimes on one file with the exact matrix product; the
cheaper product (`--coarse`) was not run for ftN. inv-blind v1 holds first calls only: no case there has a
`RESULT` line in its context, which is where ftN differs most from ftM, so the calls after a result are not
covered by this run. The signed container for the CM5 (bench key, investigation role, built from this file)
loads for its role on the build host and runs through the harness; no device was involved.

## Result: `ftN-q4_k_m` on contexts with tool results (inv-blind v16 with results88, 2026-12-07, Neuro Mac)

The run above could not cover a prompt that holds a `RESULT` line. This one does: `dev88.jsonl`
(`3b72cdaa…`), inv-blind v16 with its tool results written by results88, the tables the Conductor mirrors.
Neuro named it as spent (doc 90's one look) and it was added to the tool's list of spent sets for this run;
doc 91's gate set is not on that list. All 120 cases are investigation turns and every context has a `RESULT`
line. Otherwise as above: same file, `--packed --free-run`, three shards, Neuro's llama-server b12477 on
Metal with the same flags, the grammar recorded for ftN. Only aggregates are recorded.

| Check | `ftN-q4_k_m`, inv-blind v16 with results88 |
|---|---|
| Cases | 120 |
| Contexts changed by guard A | 20 |
| Chat template equals llama-server's | 120 of 120 |
| Token ids equal llama-server's | 120 of 120 |
| Raw top-1 agrees (teacher-forced) | 2,567 steps; 0 near-ties; **0 beyond** |
| Constrained choice equals llama.cpp's token | 0 near-ties; **0 beyond** |
| Top-2 margin where top-1 agrees (nats) | mean abs err 0.065 to 0.069 per shard, max 0.643 |
| Free run equals llama.cpp's tokens | 120 equal, 0 at a near-tie, 0 otherwise |

**Verdict: FAITHFUL.** With the run above, ftN on the engine gives llama.cpp's tokens on all 270 cases
checked, before and after a tool result. Still not run for ftN: the cheaper product, and a device.

