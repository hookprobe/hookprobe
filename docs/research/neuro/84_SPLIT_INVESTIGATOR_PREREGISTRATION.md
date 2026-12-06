# 84. The split investigator: generation decides whether, the closed set decides which (pre-registration, exploratory)

Status: pre-registered 2026-12-07, after doc 81's result and before the split has been computed. Operator's standing
go: "continue testing until the morning so you fix all missing gaps".

## 1. Why

Doc 81 §9: when forced to pick from the closed set, ftM matched generation on the first check (next 0.778 against
0.800, alert 0.640 against 0.680) and beat it on multi (0.171 against 0.057). It lost only the stop class: it never
picks `none`. Generation handles the stop class well (clears 0.833, decoy 0.880, invisible 1.000). One rule combines
the two strengths.

## 2. The rule (`tools/neuro-research/split84.py`, fixed now)

- **SPLIT(case):** no call if GEN-ftM made no call; otherwise CLS-ftM's pick.
- It is built from doc 81's stored GEN-ftM and CLS-ftM answers on inv-blind v9, now spent, and scored by
  `inv_eval.score` unchanged.
- Nothing is tuned: there is no threshold and no choice.

## 3. Decision (exploratory)

- **SPLIT-HOLDS:** SPLIT step_ok ≥ GEN-ftM's 0.669 + 0.03, and its stop_ok ≥ 0.95. A confirmatory doc is then
  pre-registered on a fresh inv-blind v10, with both arms run live, before anything goes to the Conductor (the
  contract path).
- **SPLIT-NO:** otherwise. The idea is dropped.

## 4. Limits

- **Exploratory on a spent set**, from stored answers. The idea came from looking at this same set's results.
- **Two model calls per step** (one generated, one constrained). On the CM5 that is about twice the prompt cost, unless
  the prompt cache is shared. The Conductor would judge that.

## 5. Pinned (SHA-256)

- `tools/neuro-research/split84.py`: `ecad12089f28650f02f72df5956a5f9bdaa6b509248964633dcfc919ae3131b9`
- `tools/neuro-research/inv_eval.py`: `342192c374f9480361478ff8197b6430afb58e48d99152ba5adb5b9fbbfa57e2`

## 6. Result (2026-12-07, exploratory): SPLIT-NO

The pre-registration was committed and pushed before the split was computed.

| Arm | step_ok | next | multi | clears | decoy | invisible | alert | stop_ok |
|---|---|---|---|---|---|---|---|---|
| GEN-ftM | 0.669 | 0.800 | 0.057 | 0.833 | 0.880 | 1.000 | 0.680 | 1.000 |
| SPLIT | 0.651 | 0.756 | 0.057 | 0.833 | 0.880 | 1.000 | 0.640 | 1.000 |

- SPLIT step_ok 0.651 < 0.699 → **SPLIT-NO.** The idea is dropped.
- **Why:** CLS-ftM's gain on multi (0.171) came from cases where generation made no call. The split hands those back to
  generation's "no call", so the gain vanishes. Where both models call, the closed set's pick was slightly worse on
  next and alert.
- **For G2:** generation stays, as doc 81 decided.
