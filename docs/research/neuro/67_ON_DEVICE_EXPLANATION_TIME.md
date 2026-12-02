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

## 4. The engine: where the large factor is

**The engine is compute-bound well below what the core can do:**

| | Figure |
|---|---|
| Multiply-accumulates per token (from ftFg's config: hidden 2,048, 28 layers, FFN 6,144, 8 KV heads, tied 151,936-word vocabulary; attention over the context excluded) | ≈ 1.72 G |
| Measured core throughput, NEON+SDOT (`[P-smp-simd]`) | 1.34 G MAC/s |
| Predicted time per token from those two | ≈ 1.28 s (measured 1.205 s) |

**What the hardware allows** (estimates; HomePods' note gives the same order for the memory floor):

| Bound | Figure |
|---|---|
| A76 SDOT peak (two 128-bit SIMD pipes × 16 int8 MACs × 2.4 GHz) | ≈ 77 G MAC/s, about 57× the measured figure |
| Memory floor per answer token (~1.1 GB of weights read per token, LPDDR4X on a 32-bit bus ≈ 17 GB/s) | ≈ 65 ms, about 18× under 1,205 ms |

**Prefill is not amortising.** A 16-token pass costs 12.2 answer tokens' worth of time, so prefill pays nearly full
price per token. With weight reuse across a pass, prefill should approach compute speed.

**If the kernels reached even a third of the SDOT peak:**

| | Figure |
|---|---|
| Throughput | ≈ 25 G MAC/s |
| Prefill, 1,115 tokens | ≈ 1.3 min |
| Answer, 184 tokens at the memory floor | ≈ 15–20 s |
| One explanation | **≈ 1.5–2 min** |

That is an order of magnitude more than every prompt lever together.

## 5. Advice (the operator's choice; the engine is the Conductor's)

1. **Engine kernels first** (int8/SDOT layout, prefill blocking). They are the only lever that can bring an explanation
   near the Conductor's existing budgets. HomePods named them the largest lever, and the figures above say the same.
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
- The peak and floor figures in §4 are estimates from published microarchitecture and bus figures, not measured on
  this board.
- Romanian prompts were not measured.
