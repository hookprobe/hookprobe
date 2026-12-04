# 68 — How often does an explained alert go on to an investigation? (pre-registration, 2026-12-04)

> Asked by the operator, 2026-12-04. Written before any model call on the inputs below.

## 1. Why

On the CM5 the explainer (ftFg) and the investigation model (ftM) both stay loaded and take turns in one arena
(operator decision 2026-12-04, #1946, KR-6 #1951). Each switch of model drops the kept cache:
- an investigation's first call is a full prompt;
- the next explanation also starts from an empty cache.

How often an alert goes on to an investigation therefore sets what this decision costs per home per day (doc 67
§13). Neuro has not measured it.

## 2. What is measured, and what is not decided

**Not decided anywhere yet: the rule that issues an investigation.** It belongs to the job issuer (HomePods) and
the operator. Today the issuer grants no tools (`tools_granted 0`). So this doc reports three candidate rules on
the explainer's answer, without choosing between them:

| Rule | An investigation follows when |
|---|---|
| **R1** | `next_step` is `investigate` |
| **R2** | `verdict` is `malicious` or `suspicious` |
| **R3** | R1 or R2 |

**What is measured, for each rule:**
- the share of explained alerts that would go on to an investigation (Wilson 95% interval);
- alerts per home-day;
- investigations per home-day (their product);
- the full `verdict × next_step` table.

**This is a measurement, not a gate.** There is no pass or fail.

## 3. Data

**Primary: real homes.**
- **Source:** the 12 homes (`unsw-iot-homes-ipfix`). The licence is research, evaluation use only. The set is
  **spent** (M4, doc 37) and **re-used here for evaluation**, disclosed.
- **Pipeline:**
  - the M4 converters, unchanged: `homes_ml_to_yaf.py`, then `ipfix_to_dna.py` with M4's flags;
  - the frozen S1 model, scoring every window with at least 3 events;
  - every alert window becomes an evidence card, built by `e2e_neuro.py` stage C's code, copied unchanged
    (512-token budget, the L1 detection line, the REST line).
- **What these alerts are:** in these homes every S1 alert is a false alert, so this is the stream a real home
  would mostly send to the explainer.
- **Reproduction check:**
  - `ipfix_to_dna.py` runs once per home (so results can be grouped by home), where M4 ran it once over all files.
    Baselines are per device, so the windows should not change.
  - The pooled counts must equal M4's: **175,145 scored windows and 735 alerts** (`M4_RESULT.txt`). If they
    don't, the run stops before any model call and this doc reports it.
- **Home-days:** each home's span of observed hours, divided by 24.

**Secondary, reported: attacks.**
- The same three rules on blind v6's triage cases whose gold accepts `malicious` and never `benign`.
- Source: the **existing** 320-token run of doc 67 §10 (`mt320-AE.json`, ftFg Q4_K_M).
- Blind v6 is spent. This is a further aggregate look at outputs that already exist; no new model call.

## 4. Model and harness (as on the device)

- **Model:** ftFg Q4_K_M, the CM5 explainer's source file.
- **Server:** llama-server b12477, `-c 8192 -np 1 -ngl 99 --reasoning off`, temperature 0.
- **Run:** `run_eval.py --mode closed --guard A --max-tokens 320` (doc 67's bound), then guard E
  (`guard_offline.py`).
- **Runner:** `tools/neuro-research/inv_rate_run.sh`. It refuses to run unless every input below matches its pin.

## 5. Predictions (written down so a surprise is visible)

- **No strong prior** for the homes. ftFg was trained to answer calmly on thin evidence (docs 33, 40), so
  I expect R2 to be low, below 0.25.
- R1 is the uncertain one. I guess 0.2–0.6.
- **On attacks:** R2 at least 0.8, because ftFg's benign-on-malicious rate is low (doc 26).

## 6. Stop rules and integrity

- **One run.** The cards, prompt, model, bound, guards and rules are fixed by the pins. Nothing is changed after
  seeing an output.
- **If the build fails on plumbing,** the fix is written here as a dated amendment, before any model call.
- **Aggregates only in the repo:** no address, MAC, card text or per-window line. Work files stay in
  `~/.cache/hookprobe-neuro/invrate/`. The YAF work copy is deleted after the build.
- **Neither set is ever used for training.** The sealed sets are never opened.

## 7. Limitations (known before the run)

- **Only S1 alerts are modelled.** The kernel's own rule detections also reach the explainer on a device. Their
  false-alert rate in homes is not measured here.
- **S1 is a candidate,** not deployed (doc 58, D3).
- **The cards come from the exporter's flow records,** not the device's own flows. Tokens are the
  E2E estimate (bytes ÷ 4), as in `e2e_neuro.py`.
- The homes are one study's 12 homes (474 devices with scored windows).

## 8. Pins (SHA-256, first 16 hex)

| Input | Hash |
|---|---|
| ftFg Q4_K_M GGUF | `15b0cd0b6b4c8e8d` |
| llama-server b12477 | `0a2ac435f9d80b91` |
| `eval/run_eval.py` | `441cbad8c3e42839` |
| `guard_offline.py` | `46fb222f2e17430f` |
| `inv_rate_homes.py` | `1c7bc7d6140353b9` |
| `bench/homes_ml_to_yaf.py` | `012c8c1cfbfe0628` |
| `bench/ipfix_to_dna.py` | `941a32b26e6d7e5d` |
| `bench/s1_apply.py` (checks the frozen S1 model itself) | `48ac34a0e1f21040` |
| `semantic_compression.py` | `5fa5b251917876c1` |
| blind v6 cases | `8988df3aaeedf9b5` |
| doc 67 §10 `mt320-AE.json` | `9f0cc9e636ebcbd9` |
| home1 … home12 CSV | `d74d729bbefb2762` `212ba717bff0bbfc` `f0903fc8dc37b8f9` `c418779eb8bac512` `ece4b710510b0979` `797d3ae5871d2004` `91c3ae74fe873873` `c3792ccae733f1c1` `eb92cbc739ac2973` `1d90f07fa01f1f15` `0f516b4c22fe6a79` `66a2e6b5e865ad04` |
