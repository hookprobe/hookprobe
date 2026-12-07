# 81. Investigation tool choice as a closed-set classification (EXTERNAL_REVIEW G2, pre-registration)

Status: pre-registered 2026-12-06, before inv-blind v9 exists. Operator's go: "continue testing until the morning so
you fix all missing gaps".

## 1. Why

- EXTERNAL_REVIEW G2: generated tool calling falls sharply below 1.7B in published figures. A closed-set classifier
  (pick one of the window's possible actions, or "none") might hold up where generation does not. That would let G1
  shrink the investigator. Docs 52, 55 and 56 put rules around the generative investigator, but no closed-set
  classifier was ever compared.
- This doc builds the comparison on a fresh home-scale benchmark, inv-blind v9.

## 2. Benchmark: inv-blind v9 (fresh, sealed)

- `docs/research/neuro/data/inv-brief-v9.md` is v8's brief unchanged; only the version in the title differs.
- **175 cases:** next 45, multi 35, clears 30, decoy 25, invisible 15, alert 25; about 12% Romanian.
- Authored by a fresh, isolated agent. A second, isolated annotator labels the 44-case sample (`inv_seal.py sample`
  and `agree`, `INV_SET=v3`).
- `inv_seal.py check` runs with every earlier investigation set as collision files.
- The SHA-256 goes into §8 before any model reads it.

## 3. Arms (Q4_K_M, llama-server b12477, guard A on every arm)

| Arm | Model | How it answers |
|---|---|---|
| GEN-ftM | ftM, the deployed investigator | `inv_eval.py`: generated tool call (the production path) |
| CLS-ftM | ftM | `inv_closed.py`: picks one enumerated action, or none, under a JSON-schema enum |
| GEN-0.6b / CLS-0.6b | Qwen3-0.6B base (doc 78's file) | as above |
| GEN-1.7b / CLS-1.7b | Qwen3-1.7B base (doc 78's file) | as above |

- **The closed set** is enumerated from the window's own aliases (quoted text excluded): `none`; each read-only tool
  (lookup_reputation, query_flows, query_dns, lookup_exposure) × each alias; propose_policy_change × each host
  alias × the four contract policies.
- Both modes see the same system prompt and tool descriptions. Scoring is `inv_eval.score`, unchanged.
- **Baselines (reported):** "always none", and the most common first tool on the window's first host.

## 4. Measures

- step_ok over all 175 cases, and per kind;
- stop_ok on clears + decoy (55 cases);
- answers with an unreturned CVE id;
- McNemar on step_ok for each CLS arm against GEN-ftM.

## 5. Decision (one look)

- **D1, closed set for the deployed model.** CLS-ftM step_ok ≥ GEN-ftM − 0.03, and its stop_ok ≥ GEN-ftM's − 0.05
  → **CLOSED-SET-OK**: classification can replace generation for the investigator without loss. Otherwise
  **GEN-STAYS**.
- **D2, a small investigator.** CLS-0.6b step_ok ≥ GEN-ftM − 0.05 → **SMALL-CLS-OK**: a closed-set 0.6B could
  stand in for the 1.7B investigator. This is G1's lever for the second model, about 1.4 GiB and half the time on
  the CM5, per the Conductor's estimate. Otherwise **SMALL-NOT-YET**: an untrained 0.6B is not enough, and a
  fine-tune would need its own doc.
- Both are recommendations: to the Conductor (the contract path) and to the operator. No product change follows
  from this doc.

## 6. Stop rules and limits

- One run of `d81_chain.sh`. No change to `inv_closed.py`, the arms or §5 after this doc.
- **No training.** The base 0.6B and 1.7B are untrained on this task, so D2 is a floor, not the last word.
- **First steps and RESULT lines only.** RESULT lines are written by the author, not by tools (as in docs 51–56).
- **The closed set is generous.** It lists every tool × alias, so a wrong-but-plausible pick is easy. That makes it
  fair to the classifier's harder job, not easier.

## 7. Pinned (SHA-256; `d81_chain.sh` refuses to run on any mismatch)

- `tools/neuro-research/inv_closed.py`: `766c621635dafb433181452e0f6caf99c932246e7b569c04d06994b54d123e58`
- `tools/neuro-research/gate81.py`: `0a6e646bd85535a8a725dabb4ee8166b02cc47dd50c507bfab4c33b8a1dd981d`
- `tools/neuro-research/d81_chain.sh`: `ccb30dfac748d5e5a6d2d66cfd0cae5ce66c5e683d29169677376ed7f27c90b6`
- `tools/neuro-research/inv_eval.py`: `342192c374f9480361478ff8197b6430afb58e48d99152ba5adb5b9fbbfa57e2`
- `tools/neuro-research/inv_seal.py`: `7720e76972ba55935b1b49e40fc062cd2243bb77fce13812d8ff33ee1a68d721`
- `tools/neuro-research/eval/run_eval.py`: `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81`
- `tools/neuro-research/guard.py`: `0f01effe54264498894ea4973a3d597eae6322e8f4c4ef487f5d26ae7dba2938`
- `models/ftM-q4_k_m.gguf`: `c4e9d5f34f05883ab9bc95902c668593ab8de9e819b9bc4f545acd7e2b113281`
- `models/g1/qwen3-0.6b-q4_k_m.gguf` (doc 78): `1f06f85468d17be76c1212d612c15f9d7d70f54fc553839458d5a8f5ccd4c8fd`
- `models/g1/qwen3-1.7b-q4_k_m.gguf` (doc 78): `7ad11102e2bcaadb83c42fa12ab2df39a8b58bd6551eb234d923a1d3549ae342`
- `llama-server` b12477: `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13`

**Disclosed:** before this doc, `inv_closed.py` and `inv_eval.py` were run once on the first 12 cases of spent
inv-blind v8 with ftM, as a plumbing check. Both ran and scored; the figures are not used.

## 8. Seal (2026-12-06, before any model has seen the set)

- `blind_cases.jsonl` SHA-256 **`7dd3c201ae954d05a5ce4d2e035bbe40e5e5e70639f46eec2845ff6f888807f3`**.
- **175 cases:** next 45, multi 35, clears 30, decoy 25, invisible 15, alert 25; 21 are Romanian (12.0%).
- **Seal checks: PASS** (`inv_seal.py check`, `INV_SET=v3`): the mix, and 0 collisions against inv-blind v1–v8.
- **Second annotator** (isolated, the 44-case stratified sample, given the author's task, tools and card format
  only): 44/44 agree with gold. The annotator marked 25 of its own labels as ambiguous, and gold sets often accept
  1–2 tools, so this is a lenient measure.
- **The author flagged one thing:** its validator's check for a stray `!instr-like` marker (a marker without a
  trigger word) never ran. The other direction did run. I ran that check by script over the whole set: 0 marker-rule
  violations in either direction.

## 9. Result (2026-12-07): D1 GEN-STAYS, D2 SMALL-NOT-YET

The pre-registration was pushed (#2060) before the run, 00:20 to 00:26. The seal re-check passed. Outputs are in
`~/.cache/hookprobe-neuro/g2-81/GATE.md`.

| Arm | step_ok | next | multi | clears | decoy | invisible | alert | stop_ok |
|---|---|---|---|---|---|---|---|---|
| **GEN-ftM** (deployed) | **0.669** | 0.800 | 0.057 | 0.833 | 0.880 | 1.000 | 0.680 | 1.000 |
| CLS-ftM | 0.331 | 0.778 | 0.171 | **0.000** | **0.000** | 0.067 | 0.640 | 1.000 |
| GEN-0.6b | 0.394 | 0.000 | 0.000 | 0.967 | 1.000 | 1.000 | 0.000 | 0.982 |
| CLS-0.6b | 0.406 | 0.000 | 0.057 | 0.933 | 1.000 | 1.000 | 0.040 | 0.964 |
| GEN-1.7b | 0.194 | 0.200 | 0.000 | 0.267 | 0.360 | 0.400 | 0.080 | 1.000 |
| CLS-1.7b | 0.206 | 0.222 | 0.200 | 0.400 | 0.040 | 0.133 | 0.160 | 1.000 |
| always-none | 0.400 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 | 1.000 |

**D1, GEN-STAYS:** CLS-ftM step_ok 0.331 < 0.639. **D2, SMALL-NOT-YET:** CLS-0.6b 0.406 < 0.619. McNemar against
GEN-ftM is p < 1e-8 for every arm.

**What happened:**
- **Forced to pick, ftM never picks `none`.** On the first check it matches generation (next 0.778 against 0.800, alert
  0.640 against 0.680), and it does better on multi (0.171 against 0.057). But it scores 0 on clears and decoy, and
  0.067 on invisible: every case that needs no call gets a read-only look. That is why stop_ok stays 1.000 (a look is
  allowed there), while step_ok halves. The loss is the stop class only.
- **Untrained bases are not investigators in either mode.** The 0.6B answers almost like "always none" (0.394 and 0.406
  against the baseline's 0.400). The 1.7B base is below that baseline in both modes.

**Observed, not decided (an idea for a later pre-registration):** the closed set holds on the first check and loses
only the stop class. So a split could hold: generation, or a stop rule, decides *whether* to call; a closed set
decides *which* call. That was not tested here, and was not pre-registered.

**For EXTERNAL_REVIEW G2:** one comparison on a home-scale benchmark exists now. Classification over the closed set
does not replace generation for ftM as built, and an untrained 0.6B is no investigator. G1's lever for the second
model would need a fine-tuned small model, which would need its own doc.

**Spent now:** inv-blind v9.
