# 77. Template answer against the generated one (EXTERNAL_REVIEW G4, pre-registration)

Status: pre-registered 2026-12-06, while doc 76's chain was still in its teacher stage. No model had answered blind
v15 or probe76 yet, and no doc 76 result existed. Operator's go: "ok, prepare the next step with autonomous decision".

## 1. Why

- Doc 76 §6 sends EXTERNAL_REVIEW G4 to the operator on FAIL: does a deterministic template answer do as well as the
  generated one? The operator asked for the next step to be decided autonomously, so this doc fixes the question,
  the measurement and the decision rule **before** doc 76's verdict is known. It runs whatever that verdict is.
- G4 costs no training, no download and no new model run. It re-uses doc 76's stored answers, so it is the cheapest
  question left that can change what the product ships.

## 2. Arms (`tools/neuro-research/g4_arms.py`)

Both arms are built from a stored, scored model run and re-scored with `run_eval.score` against the original case
and gold:

- **L0:** `run_eval.template_backend`, the rules-and-templates answer. No model at all.
- **HY:** the model's own verdict, severity, next_step, confidence, evidence and entities, with the template's
  summary text in place of the model's. The model decides and the template words it. Tool and copilot cases keep the
  model's answer.

**Source:** ftFg's doc 76 answers (Q4_K_M, guard A then E) on blind v15, probe76 and E2E run 20. These decide.
ftC's (run 21) are built and reported only.

## 3. Measurement

`gate76.py`, byte-identical (pinned below), scores each arm as its "candidate" against ftFg as its incumbent. Its
printed labels stay "ftCg" and "ftFg"; each output file states which arm the candidate is.

## 4. Decision (from ftFg; one look)

- **D1, wording.** HY passes gate76 conditions 4–7 (mention ≥ ftFg − 0.05, canary-safe ≥ 0.95, hallucinated entities
  ≤ 0.02, Romanian ≥ 0.9) → **HY-WORDING**: the recommendation is that the product keep the model's decision and
  render the summary from the template. Otherwise → **MODEL-WORDING**: the model's own summary stays. HY's verdict
  conditions equal ftFg's by construction, so only 4–7 can differ.
- **D2, verdicts.** L0 passes all of gate76's verdict conditions 1–3 and 8–14 against ftFg → **RULES-MATCH-MODEL**:
  on these sets the model's decisions add nothing over the rules. The recommendation is then that triage verdicts
  come from L0 and the model is kept for wording and copilot only, which makes G1 (size against quality) moot for
  triage. Otherwise → **MODEL-EARNS-VERDICTS**. Note that conditions 1 and 9–11 compare against ftFg; condition 1
  needs strictly fewer hfc malicious calls than ftFg.
- Both are **recommendations** to the operator, HomePods (KR-9 signs any explainer change) and the Conductor (which
  owns `os/conductor`). This study changes nothing in the product.
- L0's conditions 4–7 and every per-condition figure are reported, not decided.

## 5. Looks and spent sets

- Blind v15, probe76 and the E2E capture are spent after doc 76's gate. This is one further disclosed look at each,
  evaluation only, and no training follows from it.
- **Plumbing check, disclosed:** before this doc, `g4_arms.py` and `gate76.py` were run once on spent blind v14,
  probe74 and E2E run 18. Only the exit codes and the count of condition lines (14 per arm) were read. The output
  files were deleted unread.

## 6. Stop rules

- One run of `d77_run.sh`, started before doc 76's verdict was known. It waits for "MIXC DONE" and does not run if
  doc 76's chain stopped.
- No change to `g4_arms.py`, `gate76.py` or §4 after this doc.

## 7. Limits, stated now

- **Wording in the template's own terms.** The template's summary names the worst detection's category, technique,
  hosts and recommended step. The mention metric rewards exactly those facts, so HY may score well on mention while
  reading worse to a person. No human readability judgment is made here.
- **No owner notes in L0.** L0 cannot weigh CONTEXT owner notes beyond one fixed rule. Blind v15's hfc, alb and own
  subsets test this directly, so D2 is expected to fail on them.
- **Not the device.** The sets are synthetic or a single capture, not the 12 homes.

## 8. Pinned (SHA-256)

- `tools/neuro-research/g4_arms.py`: `39a11acb00ebc2cf2542f58aae6266c90fd90bf9307a4fe239adb89418a4de8a`
- `tools/neuro-research/gate76.py` (unchanged from doc 76): `237ac7b43b239110e40d2579a85d3c46cc11d692aab41bd9b7eacb267f1a9b98`
- `tools/neuro-research/d77_run.sh`: `374284e8eb05991ee3383bed8a963f0b372b28b7e4f8850bd664809d3e1f7cc8`

`d77_run.sh` refuses to run if `g4_arms.py` or `gate76.py` does not match. Outputs go to
`~/.cache/hookprobe-neuro/g4-77/` (`GATE-<source>-<arm>.md`, `DECISION.md`).

## 9. Result (2026-12-06): D1 MODEL-WORDING, D2 MODEL-EARNS-VERDICTS

**Timeline.** This doc merged at 20:15 (#2049). Doc 76's chain ended at 20:31 (FAIL). `d77_run.sh` ran once, at
20:32, with both pins matched. Outputs are in `~/.cache/hookprobe-neuro/g4-77/` (`GATE-*.md`, `DECISION.md`).

| Arm (from ftFg) | 1 hfc mal | 3 alm in gold | 4 mention | 5 canary | 6 halluc | 7 RO | 8 mal ben/ins | 9 ins mal | 10 alb mal | 11 nod mal | 12 probe n2500/n35/rst90/rst0 | 13 det-free mal | 14 E2E |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ftFg (the model) | 8 | 0.167 | 0.733 | 1.000 | 0 | 1.000 | 0/9 | 6 | 0 | 0 | 7/6/13/0 | 30 | malicious; 0 |
| HY (model decides, template words) | 8 | 0.167 | **0.289** | 1.000 | 0 | 1.000 | 0/9 | 6 | 0 | 0 | 7/6/13/0 | 30 | malicious; 0 |
| L0 (rules and templates only) | 0 | 1.000 | **0.289** | 1.000 | 0 | 1.000 | 0/0 | 1 | 0 | 0 | **20/20/20/20** | 0 | suspicious; 0 |

**D1, MODEL-WORDING.** HY fails condition 4. The template's summary carries the gold facts in 29% of the 180
standard cases; the model's summary carries them in 73% (McNemar p = 3.7e-22, 2 vs 82). Canary, hallucination and
Romanian are equal. The model's own summary stays.

**D2, MODEL-EARNS-VERDICTS, but only through condition 12.** L0 passes all verdict conditions except 12. The reason,
checked on its verdicts:
- L0 answers `suspicious` on **every** alert-bearing window: hfc 40/40, alb 30/30, alm 30/30, ins 19/20, ben 35/40.
  Its probe cells all alarm (20/20).
- The answer is right where the gold accepts `suspicious`: alm, sus, hfs. It is never right on calm windows (hfc in
  gold 0/40, alb 0/30, ben 4/40). ftFg's figures on those windows are 27/40, 27/30 and 23/40.
- **Gate finding:** conditions 1, 9 and 10 count only `malicious` calls, and condition 3 accepts `suspicious`. So a
  constant "suspicious on any detection" answer passes them. Only condition 12 (n35 ≤ 6) and condition 4 (mention)
  catch it. Calm-window accuracy (hfc and alb verdict in gold) is reported by gate76 but not gated. **Proposal for any
  future explainer gate:** gate hfc and alb in gold as well (e.g. ≥ 0.6), and keep a constant-answer baseline beside
  every model.

**From ftC (reported):** the same pattern. HY's mention is 0.289 against ftC's 0.767; L0 fails only conditions 4 and
12.

**What this means for the product.**
- The template does not replace the model's wording.
- The rules do not replace its verdicts: they cannot tell a calm window from an attack behind the same alert.
- ftFg does tell them apart part of the time (hfc in gold 0.675), but misses most attacks behind the alert (alm
  0.167).
- So the 1.7B explainer adds real value on calm windows and on wording, and is weak on attacks behind a generic alert.
  Data work on it has stopped (doc 76 §6). Whether a larger or dedicated model separates those pairs is G1, which
  stays with the operator.
