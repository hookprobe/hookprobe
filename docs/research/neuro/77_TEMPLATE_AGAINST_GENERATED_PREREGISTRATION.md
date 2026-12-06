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
