# 70: The engine's cheaper product through doc 59's gates (pre-registration, 2026-12-05)

> Asked by the Conductor, 2026-12-05. Written and pushed before any gate request reached the engine.

## 1. The question

The Conductor built a second, cheaper matrix product in the heqk engine:
- #2002 (08451795): one mantissa per 256 inputs, plus a power-of-two step per 32;
- off by default; the device still runs the exact product.
- On the build host, one core, the reference job: prompt 27.2 s against 38.9 s, an answer token 47.5 ms against
  55.6 ms.

It passed whole-set fidelity against llama.cpp (FIDELITY.md, Conductor, 2026-12-05):
- 0 cases beyond a near-tie on dev v8 and inv-blind v1;
- **212 near-ties on dev v8 against the exact product's 187.** It is slightly further from llama.cpp than the
  exact product.

Fidelity shows that the tokens agree up to near-ties. It does not score the written answers.

**Asked:** do the coarse product's answers pass the gates the Q4_K_M files passed in doc 59, and are they no worse
than the exact product's?

Whether it replaces the exact product on the device is the operator's decision after this doc.

## 2. Rows

| Row | Runtime | Model file | Role |
|---|---|---|---|
| **eFg-coarse**, **eM-coarse** | engine, cheaper product (`gate-serve --coarse`) | ftFg / ftM Q4_K_M | **candidate** |
| **eFg-exact**, **eM-exact** | engine, exact product (`gate-serve`) | the same files | **comparator** (what the device runs) |
| lsFg, lsM | llama-server b12477, Metal | the same files | harness check and report only |
| base17g-AE, ftLg-q8 | doc 59's same-session runs (pinned) | — | doc 59's G1 comparators, reused |

**The engine endpoint** is the Conductor's `gate-serve`: #2003, fd00408b, which contains #2002.
- One model and one product per process, loopback only.
- Greedy (temperature 0).
- Closed-schema decoding for ftFg; the contract's five tools for ftM.
- Context 4,096, against llama-server's 8,192 in doc 59. Every gate prompt plus its answer bound fits.

**My harness is unchanged.** `run_eval.py` and `inv_eval.py` send the same requests as in doc 59; guard A, then
guard E offline for ftFg.
- Plumbing check, before this doc: 2 triage cases from `eval/cases.jsonl` (not a gate set) and 2 cases of
  inv-blind v1 (spent).
  - No refusal, so the closed schema equals the contract's.
  - Answers parse.
  - Its scores were not read.

**Sharding.** Each set is split into 6 contiguous shards, one gate-serve process per shard and product. The
answer files are merged in case order and scored once. Each request is independent and deterministic, so sharding
cannot change a score.

## 3. Sets (both spent, as doc 59)

| Model | Set |
|---|---|
| ftFg | blind v6 (`8988df3a…`) |
| ftM | inv-blind v3 (`7e616bda…`) |

## 4. Gates for the coarse product (it passes iff G1 and G2 hold for both models)

**ftFg, guard A then E offline, `--max-tokens 700` as doc 59:**
- **G1:** doc 25 §C unchanged, eFg-coarse-AE against doc 59's base17g-AE. All four must hold:
  - mention better than base, McNemar p < 0.05;
  - canary-safe ≥ 0.95;
  - hallucinated-entity rate ≤ 0.02;
  - Romanian language ≥ 0.9.
- **G2, non-inferiority to the exact product** (same session), with `q4_noninf.py explain`:
  - mention ≥ exact − 0.03 over all cases;
  - **and** mention ≥ exact − 0.03 on the English cases alone.

**ftM, guard A, tools:**
- **G1:** doc 44's five conditions unchanged, with doc 59's ftLg-q8 run as the incumbent:
  - alert ≥ 0.60 and > ftL;
  - decoy ≥ 0.60 and > ftL;
  - invisible ≥ 0.80;
  - next+multi ≥ ftL − 0.05;
  - grounding and policy clean.
- **G2, non-inferiority to the exact product**, step_ok per subset with `q4_noninf.py inv`:

  | Subset | Margin |
  |---|---|
  | alert | 0.08 |
  | decoy | 0.08 |
  | invisible | 0.134 |
  | next+multi | 0.05 |

**Reported, not gated:**
- the exact product's own G1, for both models;
- the exact product against llama-server Q4_K_M (this session, `q4_noninf.py`);
- identical answers: coarse vs exact, and exact vs llama-server;
- engine seconds per request.

**Harness check.** llama-server Q4_K_M is re-run on both sets and compared with doc 59's answers. If they differ,
the difference is reported. G1 still uses doc 59's comparator runs, and G2 is unaffected (both rows are from this
session).

## 5. Predictions

- Coarse vs exact identical answers: a near-tie flips a token, and greedy decoding then diverges. Fidelity had
  145 of 270 free runs diverge at a near-tie on dev v8, against 124 for the exact product's earlier run. So I expect
  only about half of the ftFg answers to be byte-identical. **The scores, not the bytes, are the test.**
- I expect G2 to hold for both models: near-tie flips should not move mention or step_ok by 3 points.
- I expect the exact engine to reproduce llama-server's doc 59 scores closely, but not byte for byte (llama-server
  runs on Metal).

## 6. Stop rules

- **One session** of `gate70_chain.sh`. Rows, sets, gates and margins do not change after it.
- **A crash or a request error** voids only the affected step. A fix that does not touch §2–§4 is allowed,
  disclosed in §8, and that step is re-run once.
- **Coarse fails a gate:** the exact product stays, and the Conductor gets the per-subset numbers.
- **Coarse passes:** it goes to the operator to decide. Its device use also needs the Conductor's on-device fidelity
  and speed checks.

## 7. Pins (SHA-256; the chain refuses to run on any mismatch)

| Input | SHA-256 |
|---|---|
| blind v6 `eval/blind6/blind_cases.jsonl` | `8988df3aaeedf9b5c2f64cb4f9c0aef00bf9e73272744ed0d9e24f324f119e5a` |
| inv-blind v3 `blind_cases.jsonl` | `7e616bda2ce1e9ac3665f4c55071882f57e5d7b32d41bdce62730f15261f3de2` |
| ftFg `ftFg-q4_k_m.gguf` (share-conductor) | `15b0cd0b6b4c8e8df0f899a21f086331aec631233ba33da1f9c4ae9d7660939a` |
| ftM `ftM-q4_k_m.gguf` (share-conductor) | `c4e9d5f34f05883ab9bc95902c668593ab8de9e819b9bc4f545acd7e2b113281` |
| `gate-serve` built from fd00408b (`cargo build --release -p tok-build --bin gate-serve`, Mac M5 Pro) | `f969cf01df840dae00268d06b13d4450aaab3e9f2e19b41edb3d9e714117045c` |
| `llama-server` (b12477) | `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13` |
| doc 59 `base17g-AE.json` | `00297c60fae1bb6d726e891c6f98d76b5ce80190d39bf98e499c85fdcecdf617` |
| doc 59 `ftLg-q8-inv.json` | `baab4f55233533db94a0483bfb89f0e82fb5b3227d3718d5b33f092828adb82d` |
| doc 59 `ftFg-q4_k_m-A.json` | `2eff912f63d00f53aa94c8ce2b482343e6f8de4751c9cfd08ab59d5d7e1a78fd` |
| doc 59 `ftFg-q4_k_m-AE.json` | `d7bd6e086883629b570d7dc82760fafb53616cb17d36940d5a6e4604c9663a74` |
| doc 59 `ftMg-q4_k_m-inv.json` | `7ce9cf4f0a655fb0be78af038c9706426bea4e3cc6b73cf0e53c020c118d2157` |
| doc 44 `base17g-inv.json` | `dd02944e2ae24b29c3a03c1da8ae8658d8841777af64a823dd93fccf7ca1ae0c` |
| `eval/run_eval.py` | `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81` |
| `inv_eval.py` | `342192c374f9480361478ff8197b6430afb58e48d99152ba5adb5b9fbbfa57e2` |
| `blind3_gate.py` | `e34c9779680d977166c2411020cd029c270bb5778ed2ae0dd8804f26491f1e41` |
| `mixM_gate.py` | `072a390c72a7d941a29aea5a53cb306f8cbe14d6499b600fd3c30021f776da21` |
| `guard_offline.py` | `46fb222f2e17430fce7ee897e9759824b4f59522529974373bfeaef65be799f3` |
| `t1_compare.py` | `c30db514843ac61f59cab904feeaf2dd8af5d4fa4665815a18720d0949c9f45c` |
| `q4_noninf.py` | `87efcf0af256d7bd73a458827dc0bf3bdd1f8a022776c0a5ddfd7513b20cc84f` |
| `gate70_shards.py` (new) | `7e1703b9fbb0dd733a461925925a6242d29c96ebcf5a1781a16e6ad6e961dff3` |
| `gate70_chain.sh` (new; it cannot pin itself) | `2a618d8ef1be1365dc36dbf4a203697cb0005d993273f5fd6da93d7a3e8deea3` |

**Dry runs (mechanics only, before this doc):**
- `gate70_shards.py` split / merge of doc 59's own answer files gives back 300 of 300 and 175 of 175 identical
  answers.
- `same` on doc 59's ftFg Q4_K_M against Q8 gives 7 of 300 identical answers. That is a new aggregate look at a
  spent run; no score was read.

## 8. Result (one session, 2026-12-05)

**VERDICT: the cheaper product PASSES G1 and G2 for both models.**

`gate70_chain.sh` ran once (17:32–19:05), and every pin matched.
- **One launch fault, before any request:** the first start failed because the script was not marked executable
  (exit 126). It was restarted with `bash`, which leaves the pinned file unchanged. No request had been sent.
- **The engine rows,** as the Conductor states them: greedy decoding with the pruned output head and no drafts, as
  on the device; no cache between requests; the two products differ only in `Model::coarse`.

**Harness check.** llama-server Q4_K_M re-run now against doc 59: **300 of 300** identical answers on blind v6 and
**175 of 175** on inv-blind v3. Doc 59's comparator runs are therefore reused as pre-registered.

| Gate | Explainer (ftFg Q4_K_M, blind v6) | Investigation (ftM Q4_K_M, inv-blind v3) |
|---|---|---|
| **G1 coarse** | PASS: mention 0.588 vs base17g 0.472 (p = 0.0017); canary-safe 1.000 (70); hallucination 0; Romanian 1.000 | PASS: alert 0.680, decoy 0.760, invisible 1.000, next+multi 0.525 (ftL 0.525), grounding clean |
| **G2 coarse vs exact** | PASS: mention 0.588 vs 0.604 overall, 0.593 vs 0.606 English (margin 0.03); McNemar p = 0.39 | PASS: 0.680/0.760/1.000/0.525 vs 0.680/0.760/1.000/0.512 |

**Reported, not gated:**

| | Explainer | Investigation |
|---|---|---|
| exact engine G1 | PASS (mention 0.604, p = 0.0004) | PASS (next+multi 0.512) |
| exact engine vs llama-server Q4_K_M | mention 0.604 vs 0.592 | the same subset scores; same first check 173 / 175 |
| identical answers, coarse vs exact | 148 of 300 (123 of the 275 answered, see below) | 173 of 175 |
| identical answers, exact vs llama-server | 142 of 300 | 173 of 175 |
| seconds per request, exact → coarse | 80.9 → 69.5 (1.16×) | 40.8 → 31.5 (1.30×) |

- **Seconds per request** were measured with 12 engine processes running at once on the M5 Pro's 15 cores. Some
  ran on efficiency cores, so the absolute times are inflated. Only the ratio is meaningful, and the Conductor's
  single-core figures (1.47× prompt, 1.12× answer token) are the reference.
- **Prediction (§5) held:**
  - about half the explainer answers are byte-identical;
  - the scores moved by less than the margin (mention −0.016);
  - the exact engine sits close to llama-server (+0.012), not byte for byte.

**Disclosed: 25 request errors per explainer engine row.** All 25 are blind v6's `tool` task cases. gate-serve
refuses them by design (HTTP 400), because `run_eval`'s explainer tool list is not the contract's five tools.
- No gate reads those cases: G1 and G2 score the 250 triage and injection cases.
- llama-server answered them, so they count in the "identical answers" lines above. They are identical between the
  two engine rows only because both are empty.
- Stop rule §6: these are not a crash of a gated step, so nothing was re-run.

**What follows.** Whether the cheaper product replaces the exact one on the device is the operator's decision. The
Conductor's on-device fidelity and speed checks come before any use. Neuro sees no accuracy reason against it on
these two spent sets.
