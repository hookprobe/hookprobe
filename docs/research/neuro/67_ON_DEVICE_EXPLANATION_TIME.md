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
4. **The answer bound.** The metal run used 1,600 tokens. At today's speed that is up to 32 minutes for one answer.
   The golden answer is 184 tokens, so a bound near 256–320 would cap the worst case.

## 6. Limits

- Answer length is fixed at 184 tokens; real answers vary.
- The dev cases are short synthetic windows. Production windows near the golden window's size are closer to the
  20.8-minute row.
- The memory floor in §4 is an estimate from published bus figures, not measured on this board. §4's first version
  misread a microbenchmark as the engine's throughput; it was corrected the same day (above).
- Romanian prompts were not measured.
