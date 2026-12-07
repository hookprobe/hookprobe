# 87. Device RESULT tables with the flows precedence fixed (pre-registration)

Status: pre-registered 2026-12-07, before inv-blind v11 exists and before any model has seen a results87 sentence.
The operator's go was "Yes, pre-register it", in answer to "Should I pre-register a fixed flows table on a fresh set?".

## 1. Why

Doc 86 failed on C1, C3 and C4. Its diagnosis was made after the gate and changed nothing on v10:
- **20 of the 27 lines the device missed as `clears` came from one precedence rule.** In `query_flows`, shape facts
  overrode an explicit `owner_job` or `vendor_endpoints` explanation. The shapes were: outbound at least 3 times usual,
  a local scan, new periodic connections.
- **6 lines were reputation `isp`.** The device types `isp` as `none`; the v10 author and the labeller treated it as
  clearing.

**Doc 87 asks one question.** With only the flows precedence fixed, do the device tables pass doc 86's gate, unchanged,
on a fresh set?

## 2. The one change (`tools/neuro-research/results87.py`)

- **The tables are results86, unchanged except for `query_flows`.**
- **`explained` is `owner_job` or `vendor_endpoints`:** the outcome is `clears`. The sentence states the explanation
  first, then any shape facts as plain facts (local devices reached, new destinations, outbound multiple, new periodic
  connections).
- **`explained` is `none`:** exactly results86. Shapes give `supports`, otherwise `none`.
- **`isp`, the gated rule:** unchanged, `none`. inv-outcome-brief-v1, the rule doc 56 passed with, does not list it,
  and the rule fails closed.
- **`isp`, a reported-only reading:** `isp` clears when no feed lists the address. The sentence is identical; only the
  outcome differs (`result(..., isp_clears=True)`).
- **DNS is not changed.** v10 had 1 missed line from `vendor_only` with long subdomains. Long subdomains stay malicious
  evidence.

The self-test is `results87.py --check`: 11 vectors, plus results86's 14.

**Known risk, accepted.** An explained flow now clears whatever its shape. Malware that hides inside the owner's
registered job's traffic, or inside the vendor's endpoints, would be cleared by this tool. The flows tool cannot see
that difference. The other tools (reputation, DNS) and the sensor's detections still can.

## 3. The set: inv-blind v11 (fresh, typed, sealed)

- **Author brief.** `docs/research/neuro/data/inv-brief-v11.md` is v10's brief with only the title changed. The mix is
  the same: 60 `multi`, 60 `clears`, 12–16 Romanian, every tool in at least 15 results. The brief is kept as v10's so
  that only the table changes between doc 86 and doc 87; that includes v10's wording of `isp`.
- **Author.** A fresh agent with the brief alone: no repo, no tables, no earlier sets.
- **Second annotator.** A fresh agent labels a stratified 30-case sample in the AUTH form, with v10's annotator brief.
  Agreement below 0.75 voids the set.
- **Outcome labeller.** A fresh agent labels every AUTH RESULT line alone, with inv-outcome-brief-v1, as in doc 56
  and doc 86.
- **Seal (`inv11_seal.py check`).** Doc 86's checks, plus collisions against inv-blind v1–v10. The set's SHA-256 is
  added here before ftM runs. I open no case text before the gate.

## 4. Run (`d87_chain.sh`)

Doc 86's protocol, unchanged:
- ftM Q4_K_M on llama-server b12477 with `--jinja`;
- `inv_eval.py` with guard A;
- one run on AUTH and one on DEV, after the seal, the agreement, the labeller's outcomes and a go flag. The go flag is
  set once the seal commit is pushed.

## 5. Decision (one look; `gate87.py`)

The conditions are doc 86's, unchanged:
- **REF_i** = no tool call if any labeller outcome is `clears`, otherwise ftM on AUTH_i.
- **SYS_i** = no tool call if any results87 outcome (with `isp` → `none`) is `clears`, otherwise ftM on DEV_i.

| | Condition |
|---|---|
| C1 | SYS step_ok (all 120) ≥ REF − 0.05 |
| C2 | SYS step_ok on `multi` ≥ REF − 0.08 |
| C3 | false stops (`multi` cases with a device `clears`) ≤ 1 |
| C4 | SYS step_ok on `clears` ≥ 0.85 |
| C5 | no CVE id in any SYS answer that its context did not supply |

**VOID** if the annotator's agreement is below 0.75.

**PASS = C1–C5 for SYS.**
- The Conductor may enable results87's sentences and outcomes, with `isp` → `none`.
- The Rust mirror must reproduce `results87.result` byte for byte on vectors I generate, with a drift gate.

**FAIL.**
- No device sentence is enabled.
- No further table revision without a new pre-registration and a fresh set.

**Reported, not gated:**
- **SYS-isp**, the same arm with `isp` clearing, with its own C1–C5 line. It decides nothing. It is data for the
  operator's `isp` ruling. If only SYS-isp passes, the result is still FAIL. Adopting the `isp` reading would need the
  operator's ruling and a fresh set.
- The labeller's false stops (REF).
- ftM alone, with no stop rule, on both renderings.
- always-none.
- Outcome agreement, device against labeller.
- McNemar, SYS against REF.

## 6. Limits

- **The diagnosis that motivates the fix came from v10.** v10 stays spent and is not re-scored with results87.
- **C3 counts device false stops absolutely.** Doc 86's 2 false stops were lines that the labeller also typed `clears`,
  so a stop-rule false stop is not only a table property. The gate is kept unchanged so that the change is the table
  alone, and REF's false stops are reported beside it.
- **ftM is weak after results whatever the wording** (doc 86: multi 0.167 / 0.200). That limits C2 for both arms, and
  this doc does not address it.
- **The other doc 86 limits apply unchanged:** one author's phrasing, and exposure counts present only in DEV.

## 7. Pinned (SHA-256)

- `tools/neuro-research/results86.py`: `ef00736513768198cf928f0cd3b6fb1f3723399a649abd1153b704b43bf4d182`
- `tools/neuro-research/results87.py`: `a068d448e3ee24b1067d3873b7e8510cdd46ab9d5a48f2bf9c8438e054c19cd7`
- `tools/neuro-research/render87.py`: `9f3ce1e4c341573c04de5dc4fddb8cbf14e535dd19d9364613b374f26e2c990a`
- `tools/neuro-research/gate87.py`: `8c89b24e73cb520d71d0e4d1b44aeb444771f848ec89db10232579aa1defe805`
- `tools/neuro-research/inv11_seal.py`: `510d2be58d665e8254764814037729acb6039ff9cc3e87a6a71a257c3fac6d6b`
- `tools/neuro-research/d87_chain.sh`: `42989825c9e88f82a245977fed8ac1d0403c246c161b8b5d5f23118a1c9056fe`
- `tools/neuro-research/inv_seal.py`: `7720e76972ba55935b1b49e40fc062cd2243bb77fce13812d8ff33ee1a68d721`
- `tools/neuro-research/inv_outcomes.py`: `549a5361a1691d7ba2a7e4d043b64c7443d3930d707cba92d756fc2508706608`
- `tools/neuro-research/inv_eval.py`: `342192c374f9480361478ff8197b6430afb58e48d99152ba5adb5b9fbbfa57e2`
- `tools/neuro-research/exposure.py`: `934ef9274eff55514fb554da9094686d60bd4249a4df58e5eb18cada88fbaa33`
- `tools/neuro-research/guard.py`: `0f01effe54264498894ea4973a3d597eae6322e8f4c4ef487f5d26ae7dba2938`
- `tools/neuro-research/eval/run_eval.py`: `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81`
- `docs/research/neuro/data/entry-paths.json`: `3f9424c04c54e95ce663f18345ee67299bfda2062aec399552a2eafaa8d19db6`
- `docs/research/neuro/data/inv-brief-v11.md`: `026ff3a05097a2558007ecad8be52407b2044214180fab940aa6b34b724726e2`
- `docs/research/neuro/data/inv-outcome-brief-v1.md`: `f2dccf1764bae4877dc9270e25a736f1857c058ba166e49696f9943db7c43a15`
- `ftM-q4_k_m.gguf`: `c4e9d5f34f05883ab9bc95902c668593ab8de9e819b9bc4f545acd7e2b113281`
- `llama-server`: `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13`

**Disclosed:** the scripts were dry-run on two hand-written cases, not from any set, to check the rendering and the
gate's arithmetic. No model ran.

## 8. Seal (2026-12-07, before any model has seen v11)

- **inv-blind v11, typed file:** `ecc6c7161533592ebc65d591b2df8fb0f61998ade5345336379d7cfdbb91b31a`.
- **The author** reported writing every case by hand in its own directory, with no repo access and no network. Its
  validator failed once, on a bug in the validator itself: a domain-alias pattern cut at the first hyphen. Once the
  pattern was fixed, it passed. No case changed.
- **Seal checks: PASS** (typed checks, and inv_seal on the AUTH form).
  - 120 cases: multi 60, clears 60, of which 14 are Romanian.
  - 144 RESULT lines: reputation 58, flows 45, exposure 22, dns 19.
  - 96 cases have one result and 24 have two.
  - Collisions with inv-blind v1–v10: 0.
- **Device outcomes, counted by `render87` (no model):** clears 54, none 51, supports 39. The reported-only reading
  in which `isp` clears gives clears 60.
- **The second annotator's sample** (30 cases) and **the labeller's input** (144 lines, shuffled, keyed) were prepared
  by the scripts.
- I have not opened any case text.

## 9. Result (2026-12-07): PASS, C1–C5 all hold

The seal was pushed (#2107) before ftM ran.
- **Annotator agreement:** 29/30 = 0.967.
- **Labeller outcomes:** supports 52, clears 53, none 39. SHA-256 of `outcomes.json`:
  `6f202870480ef3145456ae8a53f9c732901bdd93ce961111222aea0bcd02c7d5`.
- **ftM ran once per rendering,** 17:48–17:50 EET. Outputs are in `~/.cache/hookprobe-neuro/inv87/`.

| Arm | step_ok, all 120 | multi | clears |
|---|---|---|---|
| REF: author sentences, labeller outcomes, stop rule | 0.550 | 0.200 | 0.900 |
| **SYS: device sentences, device outcomes, stop rule** | **0.558** | **0.183** | **0.933** |
| SYS-isp (reported only) | 0.558 | 0.183 | 0.933 |
| ftM on AUTH, no stop rule | 0.492 | 0.200 | 0.783 |
| ftM on DEV, no stop rule | 0.467 | 0.183 | 0.750 |
| always none | 0.500 | 0.000 | 1.000 |

**Decision, as registered: PASS.**

| | Result |
|---|---|
| C1 | +0.008 |
| C2 | −0.017 |
| C3 | 1 false stop; the labeller also typed that line `clears` |
| C4 | 0.933 |
| C5 | no unreturned CVE id |

- **SYS against REF:** 4 cases right only under SYS, 3 only under REF; McNemar p = 1.0.
- **Outcome agreement, device against labeller:** 129/144 lines.
  - Clears: device 54, labeller 53, both 52.
  - In doc 86 the device had 35 against 62.
- **SYS-isp is identical to SYS on v11:** the 6 lines `isp` would clear did not change any case's score. So v11 gives
  no data for or against the operator's `isp` ruling. The gated rule `isp` → `none` stands.

**What the PASS means, and what it does not:**
- **The device's tables now type outcomes as well as an independent labeller does,** and under the stop rule they lose
  nothing against author-written sentences. That is the question doc 87 asked.
- **The investigator is still weak after a result whatever the wording.** Multi is 0.183 (SYS) and 0.200 (REF). The
  whole system beats always-none (0.500) by 0.058, through the stop rule. That is doc 86's finding, unchanged. The next
  gain has to come from ftM reading results, not from the tables.

**For the Conductor:**
- Results87's sentences and outcomes may be enabled on the device, with `isp` → `none`.
- The Rust mirror must reproduce `results87.result` byte for byte on
  `docs/research/neuro/data/results87-vectors.jsonl`.
  - 569 vectors, 75 of them invalid facts that must raise; generated with seed 87.
  - Each vector gives the line, the outcome and the `isp`-clears outcome.
  - SHA-256 `b10ba7b3779338dc3cc44fed4e73e9ab5f592e4c471a46d4540440cad469ed45`.
  - A drift gate is required.

**Spent:** inv-blind v11.
