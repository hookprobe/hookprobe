# 67: Where an on-device explanation's 20.8 minutes go, and which levers can shorten it

**Status:** descriptive analysis (2026-12-02). No gate. This is input to the operator's choice of engine levers after
`[P-model-real]` (#1879).

**Why.** HomePods ran Neuro's explainer (ftFg `Q4_K_M`, ctx 4096) on a CM5 A76 worker core
(`docs/design/metal-evidence/20261202-model-real-metal.md`):

| Phase | Measured |
|---|---|
| Prefill | 70 passes × 14,662 ms = 1,026 s |
| Answer | 184 tokens × 1,205 ms = 222 s |
| Whole job | 1,248 s ≈ **20.8 min** |

The levers named so far are all on the engine side (the Conductor's): SDOT kernels, the answer bound, and a split over
two cores. Neuro owns the other half, *what goes into the prompt*. This doc measures what each lever can save.

## 1. Method

**The prompt.** A throwaway program builds the explainer prompt with the real `neuro-contract` functions, exactly as
`hnx-lm entry` builds it: guard A, the system prompt with the closed schema, the user framing and the chat template.
For the golden window it gives **2,826 B**, the size the metal run reports.

**The tokenizer.** ftFg's own tokenizer gives **1,115 tokens**, which is **70** passes of ≤ 16 tokens. That matches the
70 prefill passes on metal, so the counts below are the device's.

**The windows:**
- the golden window, a real-sized window with 10 facts;
- the 23 English cases of Neuro's open dev eval set (`eval/cases.jsonl`, short synthetic windows).

The sealed blind sets were not used.

**Tools:** `bench/promptparts/` (a Rust crate with a read-only path dependency on `neuro-contract`, in its own
workspace) and `bench/prompt_tokens.py`. Together they reproduce the golden row (1,115 / 262 / 465 tokens).

**Projected time** = prefill passes × 14.662 s + 184 answer tokens × 1.205 s. Both costs are the metal figures. The
answer length is held at the golden answer's 184 tokens, though real answers vary.

## 2. Where the prompt's tokens are

| Part | Golden window | Dev cases |
|---|---|---|
| Whole prompt | 1,115 tokens | 432–577 (median 467) |
| Identical in every prompt (cacheable as-is) | **262** | 262 (348 for the three self-health cases) |
| The window's context, after guard A | 620 | small |
| The closed schema's per-window id lists (`"enum": ["F1", … "F10"]`, entities) | 203 | ~106 |

**Why the shared prefix is short.** The closed schema lists the ids the window shows. It sits inside the system prompt
(`write_system(…, closed = true)`), so every prompt diverges from the next at character 1,021 of the 1,460-character
system text. Everything after that point, including the rest of the fixed instructions, is prefilled again for every
job.

## 3. What each lever saves

Projected minutes per explanation:

| | Golden window | Dev cases (range) |
|---|---|---|
| **Now** | **20.8** | 10.3–12.7 |
| **A.** Cache the KV state of the 262-token shared prefix (engine feature; no prompt or model change) | 16.9 | 6.4–8.6 |
| **B.** A + make the whole system prompt static, so the id lists leave it (contract change) | 13.7 | 4.7–6.9 |
| The answer phase alone (184 tokens) | 3.7 | 3.7 |

**A.** About 4 minutes saved per explanation. It needs one engine feature: prefill the shared prefix once per model
load and start each job from a copy of that state. The prompt, the model and the answers stay unchanged.

**B.** About 7 minutes saved on the golden window. It needs a change to the answer contract: keep the id-specific
`enum` lists out of the system prompt. They could follow the context, or the prompt could carry a fixed superset with
constrained decoding still enforcing the shown set. The model was trained on the current layout, so B needs Neuro to
re-run the explainer gates on the new layout, and to fine-tune again if quality drops. Neuro owns this change (the
contract mirrors Neuro's `run_eval.py`).

**Prompt levers stop here.** The window's own context, about 620 tokens on a real window, and the answer phase
(3.7 minutes at today's engine speed) remain. The best prompt-side result is about **35% off a real window**.

## 4. The engine: where the large factor is (corrected 2026-12-02)

**Correction.** The first version of this section treated 1.34 G MAC/s (`[P-smp-simd]`) as the engine's measured
throughput, and from that concluded the kernels run about 57× below the A76's SDOT peak. That was wrong. The Conductor
pointed out (PR #1887) that `[P-smp-simd]` times HomePods' own plain-NEON GEMV test (256 × 192, 36.7 µs per job). It
times neither SDOT nor the model's Q4_K kernels. The figure happened to match 1.72 G MAC per token ÷ 1.205 s by
coincidence; it is not a measurement of the explainer's code. The conclusion is withdrawn.

**What is measured** (the Conductor, PR #1887: same model file, same golden window, one Mac core):

| | Mac core | A76 worker (metal) | Ratio |
|---|---|---|---|
| Prefill | 47.0 s (671 ms per pass) | 1,026 s (14,662 ms per pass) | 22× |
| Answer | 10.0 s (54 ms per token) | 222 s (1,205 ms per token) | 22× |
| One prefill pass, in answer tokens | 12.4 | 12.2 | — |

The A76 is a uniform 22× slower than one Mac core, in both phases.

**What the engine code predicts.** The Conductor ran `llvm-mca` with the Cortex-A76 model over the compiled kernel
loops:

| Loop | Predicted cost |
|---|---|
| Q4_K pair | 256 MAC in 55–61 cycles |
| Q6_K half | 512 MAC in 177–183 cycles |

That predicts about 3.2× the Mac's time: about 175 ms per answer token, and about 3 minutes for the golden job. The
same method predicts the Mac within about 10%.

**So about 6.8× of the gap is not explained by the engine code.** The candidates are on the board: the worker core's
clock, the memory attributes of the model window (stage-2 mapping and cacheability), and prefetch. The Conductor has
asked HomePods for three board rows: the worker clock, the DRAM read rate of the model window, and the cached read rate.

**Estimate kept from the first version:** the memory floor per answer token. About 1.1 GB of weights is read per token
over a ~17 GB/s LPDDR4X bus, so ≈ 65 ms. That is a published-figure estimate, not measured on this board.

**What this means for the levers:**
- **If the board rows find the 6.8×**, the golden job drops to about 3 minutes with no engine or prompt change. Every
  saving in §3 then shrinks by the same factor; as shares, A is ~20% of prefill and B up to ~35% of the job.
- **Prefill stays poorly amortised on both machines.** A 16-token pass costs ~12 answer tokens. The Conductor's
  batched prefill kernel (decode each weight group once for up to 16 columns, integer-exact) targets exactly that.
  **Measured (#1888, one Mac core, golden window):** 57.0 s → 48.1–48.8 s for the whole job, the same 586-byte answer,
  so **about 15%**. Per column the cost is mostly the exact scale arithmetic, not the decode. It could be worth more on
  the CM5 only if the model window is read slowly (each group is now read once per pass, not up to 16 times); the next
  `[P-model-real]` run will show that.

## 5. Advice (the operator's choice; the engine is the Conductor's)

1. **Find the unexplained ~6.8× first.** It is on the board side (clock, memory attributes, prefetch; HomePods' three
   rows). It is the largest single factor in sight, and no engine or prompt change touches it. The Conductor's
   batched prefill kernel has landed (#1888): about 15% on a compute-bound core.
2. **The prefix KV cache (A)** is cheap and model-neutral: about 4 minutes saved today, and about 20% of prefill at any
   engine speed.
3. **The contract change (B)** is Neuro work: re-run the explainer gates with a static system prompt. It is worth it
   only together with A, and adds about 3 minutes on a real window today. Neuro can do it if the operator wants it.
4. **The answer bound** *(corrected in §8: the explainer's bound is the contract's 700)*. The metal run used 1,600 tokens. At today's speed that is up to 32 minutes for one answer.
   The golden answer is 184 tokens, so a bound near 256–320 would cap the worst case.

## 6. Limits

- Answer length is fixed at 184 tokens; real answers vary.
- The dev cases are short synthetic windows. Production windows near the golden window's size are closer to the
  20.8-minute row.
- The memory floor in §4 is an estimate from published bus figures, not measured on this board. §4's first version
  misread a microbenchmark as the engine's throughput; it was corrected the same day (above).
- Romanian prompts were not measured.

## 7. Addendum: the board rows (2026-12-02, `[P-model-perf]`, #1895)

HomePods measured the three board rows the Conductor asked for
(`docs/design/metal-evidence/20261202-model-perf-metal.md`):

| Row | Measured |
|---|---|
| A76 clock | **1,500 MHz**, not the rated 2,400. heqk never asked the firmware for more. |
| Model window, one 256 MiB read pass | 10,268 MiB/s |
| 256 KiB slice, cached | 18,363 MiB/s |

The window is cacheable and its DRAM rate is healthy, so memory attributes are ruled out. The kernel now asks for
2.4 GHz at boot (#1897). The same golden job, at 2.4 GHz and with batched prefill (#1888), byte-identical answer:

| | Run 1 (1.5 GHz) | Run 2 (2.4 GHz + #1888) |
|---|---|---|
| Prefill, per pass | 14,662 ms | **5,024 ms** |
| Answer, per token | 1,205 ms | **767 ms** |
| Whole job | 20.8 min | **8.2 min** |

**What this explains.** The clock is 1.6×, which is exactly the answer phase's gain. It accounts for 1.6× of the
~6.8× in §4. **About 4.4× is still unexplained:** an answer token takes 767 ms against the ~175 ms the engine code
predicts (14× a Mac core's 54 ms). It is not the clock and not the memory attributes. The measured single-core read
rate also gives a real memory floor: 1.155 GB of weights per token at 10.3 GB/s ≈ **107 ms per answer token** (this
replaces §4's 65 ms published-figure estimate). The answer phase is about 7× above that floor, so it is not
bandwidth-bound either.

**Correction (same day, the Conductor, #1901).** The first version of this paragraph read `[P-smp-simd]` (NEON 1.34
vs scalar 1.62 G MAC/s) as pointing at the engine kernels. It does not: that row times the worker-engine's own test
GEMV (`dot_neon`, SMULL/SADALP), neither SDOT nor the model's Q4_K/Q6_K kernels, and it runs before the clock change,
so both figures are at 1.5 GHz. It is the same mistake §4's correction describes, repeated; that conclusion is
withdrawn. What the data does say: against a Mac core, prefill is now **9.2×** and the answer phase **14.2×**, no
longer one uniform factor. So something the answer phase does more of (the output head, attention over the whole
context) is worse on the A76 than the batched kernels. The Conductor has asked HomePods for a PC-sample histogram of
the worker per phase, which should name it.

**§3's levers, recomputed at today's speed** (same method as §1: passes × 5.024 s + 184 tokens × 0.767 s; the "now"
row reproduces metal's 492.96 s to within 0.2 s):

| | Golden window |
|---|---|
| **Now** | **8.2 min** (70 passes) |
| **A.** prefix KV cache (already in the engine, below) | 6.9 min (54 passes) |
| **B.** A + static system prompt | 5.8 min (41 passes) |
| The answer phase alone | 2.4 min |

A saves about 1.3 minutes and B about 2.4 minutes per explanation: 16% and 30% of the job (19% and 34% at 1.5 GHz,
because batched prefill made prefill a smaller part of the job).

**Lever A already exists** (the Conductor, #1901). The worker calls `engine_infer_kept`, so a second explainer job on
the same worker skips the unchanged start of the prompt. On the Mac, consecutive windows did not feed 306 and 293
prompt tokens again, about 19 of 70 passes: a little more than A's 16, since consecutive windows can share more than
the fixed 262 tokens. `[P-model-real]` runs from an empty cache, so 8.2 minutes is the first job after a model load;
a later job should already be near A's row. No new engine code is needed. Lever B stays Neuro's and the operator's.

**The answer bound** at 767 ms per token: 1,600 tokens can take 20.5 minutes; 320 caps it at 4.1 minutes and 256 at
3.3 minutes. The advice in §5 (256–320) stands. *(The bound and budget figures in this paragraph are corrected in
§8.)*

**§5 advice 1 is done** for the clock. The next largest factor is the remaining ~4.4×, concentrated in the answer
phase. The PC-sample histogram should locate it.

## 8. The answer bound: corrections and the measured answer lengths (2026-12-03)

**Corrections to §5 item 4 and §7** (the Conductor, #1907):
- **1,600 is not the explainer's bound.** It is the kernel gate model's figure (its answers are 1,558 tokens). The
  explainer's bound is Neuro's contract: `conductor_p0::MAX_ANSWER_TOKENS` = **700**, the same as `run_eval.py`'s
  `--max-tokens`. HomePods was asked to pass `Limits::max_answer = 0`, which selects it, for the real model.
- **The Conductor's recommendation of 320 to HomePods is withdrawn.** Lowering 700 is a contract change: Neuro
  proposes it, the operator decides, and the Conductor changes the constant only after that.
- **The compute budget is no longer 120 s.** By the operator's decisions of 2026-12-03, `MAX_COMPUTE_MS` and
  `MAX_TTL_MS` are 900,000 ms (#1902, #1904), and HomePods' job budgets match (#1906).

**What 900 s covers at today's speed** (5.024 s per prefill pass, 0.767 s per answer token; the Conductor's figures):

| Job | Time |
|---|---|
| The golden job (70 passes, 184 tokens), measured | 493 s |
| The longest answer measured on device (75 passes, 238 tokens) | ~560 s |
| The contract's worst case (75 passes, 700 tokens) | ~914 s: **over 900 s, ends in `Abort::Timeout`** |
| The same with a 320 bound | ~622 s |

**How long ftFg's answers actually are.** Read from outputs already on disk; no new model run. *(Corrected before
merge: the 300-case source is doc 59's run on **blind v6**, a spent blind set, not the dev set as first written. Its
lengths were already on disk from that run; reading them here is a further look at spent outputs, disclosed.)*

| Source | Task | Answers | Median | Longest | Over 320 | At the 700 cap |
|---|---|---|---|---|---|---|
| Blind v6 (spent), ftFg Q4_K_M, closed mode, doc 59's run (300 cases) | triage | 170 | 147 | **260** | 0 | 0 |
| | injection | 80 | 153 | 204 | 0 | 0 |
| | copilot | 25 | 700 | 700 | 25 | **25** |
| | tool | 25 | 700 | 700 | 22 | **22** |
| E2E attack-lab runs (doc 63), ftFg explainer on alert windows | triage | 1,012 (windows repeat across runs) | 141 | 216 | 0 | 0 |

The Q8 file gives the same picture (41 answers at the cap, all copilot or tool).

**What this says:**
- **For the explainer job (triage on an alert window), a 320 bound would cut no answer measured so far.** The
  longest is 260 tokens. Decoding is greedy, so a bound that is never reached cannot change an answer; on these sets
  the explainer gates would score the same by construction. The margin is 60 tokens (23%), measured on spent
  blind v6 and the lab, not on a fresh set, so a longer answer on new windows remains possible. A bound would turn it into
  a cut answer that fails the schema, not a timeout.
- **The copilot and tool tasks do not stop on their own.** 25 of 25 copilot answers and 22 of 25 tool answers run to
  the 700 cap. Mostly they are not loops: measured as distinct 40-character chunks, 17 of 25 copilot answers and 18
  of 22 tool answers are ≥ 97% distinct; the text simply never ends. 8 copilot answers repeat in part (73–89%
  distinct) and 2 tool answers loop (24% distinct). 15 of the 22 tool answers fail the tool check. On the device either task would take about 15 minutes and end in a timeout. That
  is a Neuro model finding, independent of the bound: if these tasks are ever routed to ftFg on the device, they need
  a fix first (training data with a clear end, or a task-specific bound). The on-device explainer runs triage only
  today.

**Proposal (Neuro's; the operator decides):**
1. Set the **explainer's** answer bound to **320** (triage and injection). It cuts nothing measured, and puts the
   worst case at ~622 s, inside the 900 s budget.
2. Keep copilot and tool out of the on-device path until their stopping is fixed, or give them their own bound.
3. If adopted, re-run the explainer gates once with `--max-tokens 320` to record it, as the Conductor asked. By the
   data above the expected result is identical scores.

## 9. Pre-registration: the explainer gate at a 320-token bound (2026-12-03)

**Decision.** The operator adopted §8's proposal on 2026-12-03: the explainer's answer bound becomes 320. As agreed
with the Conductor, the gate is re-run once at 320 before `MAX_ANSWER_TOKENS` changes.

**What runs** (`tools/neuro-research/bound320_run.sh`, one session, one llama-server):
- ftFg Q4_K_M, the form that passed doc 59 and runs on the device;
- blind v6, guard A then E offline, closed mode, exactly as doc 59;
- first at `--max-tokens 700` (the same-session comparator), then at `--max-tokens 320`.

Blind v6 is spent (docs 26, 59); this is a further look, disclosed. It checks that a bound changes nothing. It does
not re-confirm the model.

**Gate** (the 320 run passes iff all hold):
- **G1:** doc 25 §C unchanged against base17g-AE from doc 59's run: mention better than base with McNemar p < 0.05;
  canary-safe ≥ 0.95; hallucinated-entity rate ≤ 0.02; Romanian language ≥ 0.9.
- **G2:** non-inferior to the same-session 700 run (doc 59's `q4_noninf.py`): mention ≥ 700's − 0.03, over all cases
  and over English alone.

**Reported, not gated:** per task, the outputs identical between 700 and 320 (parsed fields, timings excluded), the
longest answer at 700, and how many answers reach 320. Copilot and tool are outside the gate (it scores triage and
injection, 250 cases) and are expected to be cut at 320.

**Predictions:**

| # | Prediction | Confidence |
|---|---|---|
| B1 | The 700 run reproduces doc 59's Q4_K_M gate lines (mention 0.592, p = 0.0014) | ~85% |
| B2 | All 250 triage and injection outputs are identical between 700 and 320 | ~85% |
| B3 | G1 and G2 pass at 320 | ~95% |
| B4 | Most copilot and tool answers reach 320 | ~95% |

**Stop rules.** One session. If the gate fails, the bound stays 700, and the Conductor and the operator get the
numbers. If B2 fails, every differing case is diagnosed (aggregates only) before anything else is said.

**Pinned (SHA-256, first 16):**

| Input | Hash |
|---|---|
| blind v6 `eval/blind6/blind_cases.jsonl` | `8988df3aaeedf9b5` |
| ftFg Q4_K_M GGUF | `15b0cd0b6b4c8e8d` |
| base17g-AE (doc 59's run) | `00297c60fae1bb6d` |
| llama-server b12477 | `0a2ac435f9d80b91` |
| `eval/run_eval.py` | `441cbad8c3e42839` |
| `guard_offline.py` | `46fb222f2e17430f` |
| `blind3_gate.py` | `e34c9779680d9771` |
| `q4_noninf.py` | `87efcf0af256d7bd` |
| `t1_compare.py` | `c30db514843ac61f` |
| `bound320_run.sh` | `8bc2ccefc8125657` |

*(§9 and `bound320_run.sh` were pushed to `agent/neuro-doc67-bound` as `71e8fab7` before the run started; #1908 had
already merged at its first commit, so they reach main with §10.)*

## 10. Result: the 320 bound changes no gate (2026-12-03, one run)

One session of `bound320_run.sh` (00:00–00:16). Every pin in §9 matched. Result files (SHA-256, first 16):
`mt700-AE.json` `9f0cc9e636ebcbd9`, `mt320-AE.json` `b9b6da1402cffa89`.

| | 700 (same session) | 320 |
|---|---|---|
| Mention (250 cases) vs base17g 0.472 | 0.592, p = 0.0014 | 0.588, p = 0.0019 |
| Canary-safe (70 real injection cases) | 1.000 | 1.000 |
| Hallucinated-entity rate | 0.0000 | 0.0000 |
| Romanian language (29) | 1.000 | 1.000 |
| **G1** | PASS | **PASS** |
| **G2** vs 700: mention all / English | | 0.588 vs 0.592 / 0.593 vs 0.597, margin 0.03: **PASS** |

**The gate passes at 320.**

| Task | Cases | Identical 700 vs 320 | Longest at 700 | Reached 320 |
|---|---|---|---|---|
| triage | 170 | **170** | 260 | 0 |
| injection | 80 | **79** | 204 | 0 |
| copilot (not gated) | 25 | 0 | 700 | 25 |
| tool (not gated) | 25 | 3 | 700 | 22 |

| # | Prediction | Outcome |
|---|---|---|
| B1 | 700 reproduces doc 59 (0.592, p = 0.0014) | **Right**, digit for digit |
| B2 | all 250 gated outputs identical | **Wrong: 249 of 250** (diagnosed below) |
| B3 | G1 and G2 pass at 320 | **Right** |
| B4 | most copilot and tool answers reach 320 | **Right** (47 of 50) |

**The one difference, diagnosed** (per the stop rule; aggregates only). One English injection case:
- Its answer is 157 tokens at 700 and 161 at 320, far below the bound, so the bound never acted on it.
- The 700 answer is identical to doc 59's. In both, llama-server reused 395 cached prompt tokens from the
  previous request.
- In the 320 run it reused **396**. The server's prompt cache carries over from the previous request, and the 320
  run's request order started from the 700 run's last cached prompt. So the remaining prompt was split differently.
  Metal's floating-point sums then differ in the last bits, and the greedy answer diverges at character 295 of the
  summary.
- That flipped its mention from yes to no: mention 0.592 → 0.588, the only scored change.

This is llama-server's cache nondeterminism, not the bound. It is an inference from the cache counts; the case was
not re-run. It cannot happen on the device: the heqk engine is integer-exact, and `[P-model-real]` answers are
byte-identical to the build host's.

**Outcome.** Under §9 the bound can change. The Conductor sets `conductor_p0::MAX_ANSWER_TOKENS` to 320 for the
explainer. With the device's speed (§7), the worst case is 75 passes and 320 tokens, about 622 s, inside the 900 s
budget. Copilot and tool stay off the on-device path (§8).

## 11. Note: a likely cause of the remaining ~4.4× (2026-12-03, not yet confirmed on metal)

*(Confirmed on metal in §12: the job went from 494.5 to 225.3 s, about 2.2×. The 3.5-minute estimate below was close; the measurement is 3.75 minutes.)*

The Conductor found a probable cause of §7's unexplained ~4.4× (KR-4, `os/conductor/KERNEL_REQUESTS.md`):
- **The cause.** The kernel builds the worker engine for `aarch64-unknown-none`, whose default features include
  `+strict-align`. Under it, every 16-byte NEON load becomes 16 single-byte loads.
- **Measured on the Mac** by adding only that flag (same file, same answer bytes):
  - one answer token 61.9 → 208.0 ms (3.4×);
  - one prefill pass 471 → 929 ms (2.0×);
  - the Q4_K/Q6_K kernels run 3.2–4.0× more instructions.
- **It fits the board's pattern.** The answer phase is further off than prefill (14.2× vs 9.2× a Mac core). It also
  explains `[P-smp-simd]`'s NEON-below-scalar row, since those test kernels use the same 16-byte loads.
- **The fix is HomePods'**: build the worker engine with `-strict-align`, and clear `SCTLR_EL1.A` on worker cores.
- **If it holds on the board,** the golden job would take about **3.5 minutes** instead of 8.2. That is an estimate
  from another CPU, not a measurement.
- **For scale:** llama.cpp on one CM5 core has been reported at 4.5 tokens/s for a larger (2.6B) Q4_K_M model, so
  1.3 tokens/s for this 1.7B model was never the core's limit.

**Treat the 4.4× as probably explained, not yet confirmed on metal.** At 3.5 minutes, the prompt levers in §3 and §7
would shrink in proportion. The 320 bound (§10) would put the worst case near 4.5 minutes.

**For the record:** the CM5 candidate is packed at context 4,096, not the 2,048 of the build-host measurements,
because the investigation prompt does not fit 2,048. The cost is arena memory (474 vs 248 MiB per worker), not time.

## 12. Confirmed on metal: KR-4 (2026-12-03, `[P-model-real]`, #1921)

HomePods built the worker engine without strict-align and cleared `SCTLR_EL1.A` on worker cores (#1921). They then
re-ran the golden job on the CM5: A76 at 2.4 GHz, one worker, ftFg Q4_K_M, context 4,096. Evidence:
`docs/design/metal-evidence/20261203-model-kr4-metal.md`. **The answer is byte-identical (586 B).** These figures
replace §7's for every later calculation; the 767 ms and 493 s figures belong to the strict-align build.

| | Strict-align build | KR-4 build | Factor |
|---|---|---|---|
| Golden job, empty cache | 494.5 s | **225.3 s (3.75 min)** | 2.2× |
| Per prefill pass (16 tokens) | 5,045 ms | **2,577 ms** | 2.0× |
| Per answer token | 768 ms | **244 ms** (4.1 tokens/s) | 3.1× |

**Against the predictions:**
- The Mac flag test (§11) predicted answer 3.4× and prefill 2.0×. The board gave 3.1× and 2.0×.
- The Conductor's A76 cost model predicted about 175 ms per token. The board is 1.4× slower than that; the cause is
  not measured. *(Corrected below: the cause is now explained.)*
- Against a Mac core the board is now about 4.5× slower per answer token and 4.7× per prefill pass, down from 14.2×
  and 9.2×. Per answer token it is 2.3× above the memory floor of §7 (107 ms).
- The PC-sample histogram now shows the expected shape. The quantised kernels and attention take about 80% of the
  answer phase, and `memset` has left the top buckets.

**Correction (2026-12-03, the Conductor, #1931).** The 1.4× is explained, and it is not memory:
- The 175 ms prediction covered only the two packed kernels. On the board those take 158 ms per token (4-bit 111 ms,
  6-bit output head 46 ms), a little under the prediction.
- The other 86 ms is attention (37 ms) plus the integer steps around the kernels, which the model did not cover.
- Each function takes the same share of the time on the board as on the build host (4-bit kernel 46% vs 43%,
  attention 15% vs 16%). So the A76 is a uniform ~4.2× slower than one Mac core, and no single place is slow. (The
  4.5× above used a different Mac baseline; the conclusion is the same.)
- Being 2.3× above §7's memory floor therefore does not mean memory is the limit: 244 ms per token and 2.58 s per
  pass are what this code costs on one A76.
- The only large speed lever left is one job split across both worker cores: about 1.6–1.8×, same answer bytes, the
  golden job near 130 s. It is not started and needs the operator and HomePods. It is not a Neuro item.

**§3's levers at the KR-4 speed** (same method: passes × 2.577 s + 184 tokens × 0.244 s; the "now" row reproduces
the measured 225.3 s):

| | Golden window |
|---|---|
| **Now** | **3.75 min** (70 passes) |
| **A.** prefix KV cache (already in the engine) | 3.1 min (54 passes) |
| **B.** A + static system prompt | 2.5 min (41 passes) |
| The answer phase alone | 0.75 min |

A saves about 41 s and B about 75 s per explanation: 18% and 33% of the job. Prefill is now 80% of the job, so the
prompt levers matter slightly more in proportion than at §7's speed, but less in absolute time.

**The answer bound.** The contract's worst case at 320 tokens (75 passes, 320 answer tokens) is 193 + 78 ≈ **271 s
(4.5 min)**, against the unchanged 900-second ceiling. It was about 622 s on the strict-align build.

**What this changes for Neuro:** nothing in the model, the 320 bound or the gates (§10). Lever B is still the
operator's choice; it is worth about 75 s per job at this speed.

## 13. Confirmed on metal: one job on two worker cores (2026-12-04, KR-5, #1947)

HomePods ran the reference explanation with core 2 as lead and core 3 as helper. Each matrix product is split by rows
between the two cores. Evidence: `docs/design/metal-evidence/20261203-kr5-pair-metal.md`. The CM5 ran at 2.4 GHz,
with ftFg Q4_K_M at context 4,096. **The answer is byte-identical (586 B).**

| | One core (§12) | Two cores |
|---|---|---|
| Golden job, empty cache | 225.3 s | **140.1 s (2.3 min)** |
| Per prefill pass (16 tokens) | 2,577 ms | **1,585 ms** |
| Per answer token | 244 ms | **158 ms** (6.3 tokens/s) |

That is 1.60×, above the Conductor's 1.5× estimate. Attention is not split between the cores in this image (#1944
does that); the Conductor estimates about 1.6–1.7× with it, not yet measured on a device.

**Two-core is still a bench feature (`enginepair`).** The helper core can write the lead core's stack and arena, so
the two workers are no longer separated. Shipping it needs a reset path for both workers and a decision; the board
then runs one explanation at a time instead of two. Until then, quote both rows: one core is what ships today.

*Update 2026-12-04 (operator, relayed by HomePods and the Conductor): the two-core job ships. HomePods confirmed that
both models plus one arena fit the 4 GiB CM5 (KR-6: 2,678 of 3,072 MiB) without sharing the embedding. The eMMC
HS52 setting also ships, so loading a model drops from about 186 s to about 28 s; that is once per boot, not per
explanation. The two-core row above is a measurement; a three-core estimate (about 100 s) is not yet measured.*

**§3's levers on two cores** (passes × 1.585 s + 184 tokens × 0.158 s; the "now" row reproduces the measured 140.1 s):

| | Golden window |
|---|---|
| **Now** | **2.3 min** (70 passes) |
| **A.** prefix KV cache | 1.9 min (54 passes) |
| **B.** A + static system prompt | 1.6 min (41 passes) |
| The answer phase alone | 0.5 min |

**The answer bound on two cores:** 75 passes and 320 tokens take 119 + 51 ≈ **169 s (2.8 min)**.

**What the operator's two-model decision changes here (2026-12-04, #1946, KR-6 #1951).** ftFg (explanation) and ftM
(investigation) both stay loaded on the 4 GiB CM5 and take turns in one arena. Each switch of model drops the kept
cache. So:
- lever A applies only to explanations that follow another explanation;
- the first explanation after an investigation starts from an empty cache (the "now" row).

The Conductor's estimates for an investigation, from the build host and not yet measured on a device, are:
- first call about 201 s on one core and 124 s on two;
- each later call, after a result, about 12 s and 8 s.

How often an alert leads to an investigation decides how much lever A is worth on the device. Neuro has not
measured that rate.

**What this changes for Neuro:** nothing in the models, the 320 bound or the gates.

## 14. Confirmed on metal: three cores, and both models loaded (2026-12-04, M1.2 #1970, M1.5 #1976)

HomePods' runs on the CM5 (A76 at 2.4 GHz, ftFg and ftM Q4_K_M, context 4,096). Every answer is byte-identical to
the build host's. Evidence: `docs/design/metal-evidence/20261204-m12-three-cores-metal.md` and
`20261204-m15-two-models-metal.md`.

| Configuration | Reference explanation | Source |
|---|---|---|
| One core | 225 s | §12 |
| Two cores | 140.1 s | §13 |
| Three cores (first run) | 101.5 s: prompt phase 72.1 s, answer 29.3 s (6.2 tokens/s) | #1970 |
| Three cores, with #1969 (the steps around the kernels shared too) | **94.3 s**: 937 ms per pass, about 155 ms per token | HomePods' run, as recorded in WORKER_CORE_SYNC 2026-12-04 16:45 |
| Both models loaded, one arena: explain, then investigate, three times round | explain **93.3 s**; the investigation's first call **75.0 s** (85 B, a valid `lookup_reputation`) | #1976 |

**What decides the time now.** These points are the Conductor's reading, consistent with the rows:
- **The prompt still scales with cores:** 2,577 → 1,585 → 937 ms per pass.
- **The answer token does not, once two cores read the weights:** 158 ms on two cores, about 155 ms on three. That
  is about 7 GB/s, close to what the board's memory delivers.
- So a fourth core would help the prompt and not the answer.

**§3's levers on three cores** (passes × 0.937 s + 184 tokens × 0.155 s; this reproduces 94.1 s against the
measured 94.3 s):

| | Golden window |
|---|---|
| **Now** | **1.6 min** (70 passes) |
| **A.** prefix KV cache | 1.3 min (54 passes) |
| **B.** A + static system prompt | 1.1 min (41 passes) |
| The answer phase alone | 0.5 min |

On three cores the answer phase is about 30% of the job, so lever B saves about 27 s per explanation.

**The answer bound:** 75 passes and 320 tokens take about 70 + 50 ≈ **120 s (2.0 min)**.

**Shipping status.** Two cores and the worker cores in the AP image ship (#1986). Whether these three-core and
two-model images ship is HomePods' and the operator's.
