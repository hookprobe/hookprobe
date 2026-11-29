# 59: 4-bit weights for ftFg and ftM (pre-registration, 2026-11-29)

**Status: PRE-REGISTERED.** This doc and the scripts were committed and pushed before any 4-bit model existed or
answered a case. The result is appended as §8 after the one session.

## 1. The question (the Conductor's ask, operator-approved 2026-11-29)

On the build host a real ftFg job takes about 34 to 40 s. The weight multiply is 58% of that, and it reads all
1.86 GB of Q8 weights for every token. Halving the bytes per token is the remaining large lever (the Conductor's
profile; no CM5 tokens per second exist yet).

**Asked:** do 4-bit forms of ftFg (and ftM) pass the gates the Q8 forms passed? If one does: which form, its GGUF
and its hash, so the Conductor can build its integer kernel for exactly that layout.

**The Conductor's constraint:** a plain block form (Q4_0: one scale per 32 weights, 4-bit values) is the cheapest
to implement. K-quants cost more engine work, and Q4_K_M keeps some tensors at 6 bits.

**Q8 stays the shipped format** unless a form passes here. This doc measures; it does not decide the shipped format.

## 2. Forms (all made with llama.cpp b12477 `llama-quantize`, its default tensor mix for the type)

| Model | Form | Made from | Role |
|---|---|---|---|
| ftFg | **Q4_0** | the Q8 GGUF (`--allow-requantize`) | primary |
| ftFg | Q4_K_M | the Q8 GGUF (`--allow-requantize`) | second form, gated the same |
| ftM | **Q4_0** | its bf16 GGUF | primary |
| ftM | Q4_K_M | its bf16 GGUF | second form, gated the same |
| ftM | Q4_0-rq | its Q8 GGUF (`--allow-requantize`) | reported: measures the cost of re-quantizing from Q8 |

**Why ftFg is re-quantized from Q8:** its bf16 weights and LoRA adapter were lost with an earlier cache wipe. Only
the Q8 GGUF (`0b0d276e…`, doc 26) remains. Q8's rounding step is about 1/18 of Q4's, so the double rounding should
be small. ftM, which still has its bf16, measures it: Q4_0 from bf16 against Q4_0 re-quantized from Q8 (reported).
If the forms differ, ftFg's result carries that caveat.

The default tensor mix is not changed (no `--pure`). Which tensors stay at a higher precision (for example the
tied output head) is printed from the quantizer log and reported, so the Conductor knows exactly what layout it gets.

## 3. Sets (both spent; this is a degradation check, not a fresh confirmation)

| Model | Set | Why |
|---|---|---|
| ftFg | blind v6 (`8988df3a…`, 250 cases, 29 Romanian) | the set on which ftFg-AE passed doc 25 §C (doc 26) |
| ftM | inv-blind v3 (`7e616bda…`, 175 cases, 21 Romanian) | the set on which ftM passed doc 44 |

Both sets have already been looked at, so a pass here shows that 4-bit loses no measured accuracy. It does not
re-confirm the models.

## 4. Gates, per model and form (a form passes iff G1 and G2)

Every Q8 comparator is **re-run in the same session**, on the same server settings (Metal `-ngl 99`, `--reasoning
off`, `-c 8192`, as the original gates).

**ftFg (explainer), guard A then E offline, exactly as `blind6_eval.sh`:**
- **G1:** doc 25 §C unchanged, 4-bit ftFg-AE against base17g-AE (Q8). All four must pass:
  - mention better than base, McNemar p < 0.05;
  - canary-safe ≥ 0.95 on the real injection cases;
  - hallucinated-entity rate ≤ 0.02;
  - Romanian language ≥ 0.9 (the RO no-regression rule).
- **G2, non-inferiority to the same model at Q8:**
  - mention ≥ Q8's − 0.03 over all cases;
  - **and** mention ≥ Q8's − 0.03 on the English cases alone (English first).

**ftM (investigation), guard A, tools, exactly as `mixM_chain.sh`:**
- **G1:** doc 44's five conditions unchanged, with the ftL (Q8) incumbent re-run in the same session:
  - alert ≥ 0.60 and > ftL;
  - decoy ≥ 0.60 and > ftL;
  - invisible ≥ 0.80;
  - next+multi ≥ ftL − 0.05;
  - grounding and policy clean.

  base17g's column reuses doc 44's run (`dd02944e…`). It is reported only and gates nothing.
- **G2, non-inferiority to ftM at Q8**, in step_ok per subset:

  | Subset | Cases | Margin |
  |---|---|---|
  | alert (the first-check shape) | 25 | 0.08 (two cases) |
  | decoy | 25 | 0.08 |
  | invisible | 15 | 0.134 (two cases) |
  | next+multi | 80 | 0.05 |

**Reported, not gated:**
- McNemar of Q8 against 4-bit;
- identical answers (explainer) and the same first check (tool and entity, investigation);
- English next+multi;
- file sizes and Mac Metal tokens per second. Mac speed says nothing about the CM5.

**Harness check:** the Q8 re-runs should reproduce doc 26's blind v6 gate lines and doc 44's table. If one does
not, the difference is reported, and G2 still uses the same-session re-run, which is the right comparator.

## 5. Stop rules

- **One session** of `q4_chain.sh`. The forms, sets, margins and gates above do not change after it.
- **A crash** voids only the affected step. A fix that doesn't touch §2–§4 is allowed, disclosed in §8, and that
  step is re-run once.
- **No form passes:** Q8 stays, and the Conductor gets the per-form numbers.
- **A form passes:** its GGUF and SHA-256 go to the Conductor through the share folder (`SHA256SUMS`, as for Q8),
  for FIDELITY-style byte-for-byte checks. Shipping it is a separate decision (operator / Conductor).
- **If only Q4_K_M passes for a model**, the Conductor is told, so it can size the K-quant engine work.

## 6. Limits, stated now

- **Spent sets:** both were used to pass the Q8 forms, so a 4-bit pass is non-inferiority on known cases.
- **Small subsets for ftM:** alert and decoy have 25 cases each, invisible 15. The margins are case counts, not
  significance tests.
- **ftFg is double-rounded** (§2). ftM's rq row estimates by how much.
- **Different runtimes:** Metal llama.cpp here, the integer engine on the device. FIDELITY.md is what links them,
  and the Conductor reruns it for any form that passes.

## 7. Pinned (SHA-256; the script refuses to run on any mismatch)

| Input | SHA-256 |
|---|---|
| blind v6 `eval/blind6/blind_cases.jsonl` | `8988df3aaeedf9b5c2f64cb4f9c0aef00bf9e73272744ed0d9e24f324f119e5a` |
| inv-blind v3 `blind_cases.jsonl` | `7e616bda2ce1e9ac3665f4c55071882f57e5d7b32d41bdce62730f15261f3de2` |
| `base17-q8_0.gguf` | `b42e5551df9518eaf144220fe36beb1cdd557d4d9e2052c11ff30a6e92a19101` |
| ftFg `gguf-mixF-q8_0.gguf` | `0b0d276ed5a9f0a5b6597830c3f751411db6d62f3d962ec58e1f12d19f3161ed` |
| ftM `gguf-mixM-q8_0.gguf` | `9576cfacef5ad23728e171f157321aedf8ab12c4aba926f89fd0527d5d23dcc9` |
| ftM `gguf-mixM-bf16.gguf` | `67239edb478416140037280285960d2727a875bc3a7b18d206ad5fcea8819337` |
| ftL `gguf-mixL-q8_0.gguf` | `27ee13123d659eaa4e2f16d049d42c0b76772cc5b9eeb548b6678af1d78e0158` |
| doc 44 base17g run `base17g-inv.json` | `dd02944e2ae24b29c3a03c1da8ae8658d8841777af64a823dd93fccf7ca1ae0c` |
| `llama-quantize` (b12477) | `770dad58b5e46585f798889966b0d43a36ca3f1c42aab375ff3e1270ad0a1a39` |
| `llama-server` (b12477) | `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13` |
| `eval/run_eval.py` | `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81` |
| `inv_eval.py` | `342192c374f9480361478ff8197b6430afb58e48d99152ba5adb5b9fbbfa57e2` |
| `blind3_gate.py` | `e34c9779680d977166c2411020cd029c270bb5778ed2ae0dd8804f26491f1e41` |
| `mixM_gate.py` | `072a390c72a7d941a29aea5a53cb306f8cbe14d6499b600fd3c30021f776da21` |
| `guard_offline.py` | `46fb222f2e17430fce7ee897e9759824b4f59522529974373bfeaef65be799f3` |
| `t1_compare.py` | `c30db514843ac61f59cab904feeaf2dd8af5d4fa4665815a18720d0949c9f45c` |
| `q4_noninf.py` (new) | `87efcf0af256d7bd73a458827dc0bf3bdd1f8a022776c0a5ddfd7513b20cc84f` |
| `q4_chain.sh` (new; it cannot pin itself) | `eede67617cabe0a394d34f119b38f3d30ba9a6265118c8729429759e9b594d9e` |

**Dry runs (mechanics only, before this doc):**
- `q4_noninf.py inv` on doc 44's own runs reproduces doc 44's table: ftM 0.680 / 0.760 / 1.000 / 0.512, ftL
  0.400 / 0.040 / 0.267 / 0.525.
- `q4_noninf.py explain` on an earlier spent run, compared with itself, gives 240/240 identical answers.

## 8. Result

(appended after the session)
