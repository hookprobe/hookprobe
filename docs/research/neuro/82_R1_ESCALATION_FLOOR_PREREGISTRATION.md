# 82. Rule R1, an escalation floor on the explainer's verdict (pre-registration, exploratory)

Status: pre-registered 2026-12-07, before R1 has been applied to any answer. Proposed by the Conductor, after doc 78
(2026-12-07, 00:30). Operator's standing go: "continue testing until the morning so you fix all missing gaps".

## 1. Why

- Doc 78 §10: ftFg reads calm windows (hfc in gold 0.925, alb 0.900) and misses attacks behind the generic alert (alm
  0.233, probe78 n2500 7/20). The rules baseline L0 does the reverse.
- Doc 75 showed that telling the model the count in words (NUM lines) does not help: the models alarm on every
  window once NUM is present.
- What has not been measured is **code acting on the count in one direction only**. Keep ftFg's answer, and let a
  deterministic rule only ever raise a calm verdict. That is R0's family (the harness rule for detection-free
  windows, #2031).
- **Not doc 40's rule T.** Rule T let a rule decide every verdict while the explainer only worded it, and it failed.
  R1 never lowers a verdict and never touches a window the model already called malicious or suspicious. It acts
  only on bands of the card's own numbers.

## 2. R1 (`tools/neuro-research/r1_floor.py`, fixed now)

R1 fires only when all three hold:
- (a) the window has at least one `det=` (R0 owns detection-free windows);
- (b) the model's verdict is benign or insufficient_evidence;
- (c) a card with no named detection (none, or only the generic L1 alert) has a num75 NUM line in one of these bands:

| Band | NUM line | Reading |
|---|---|---|
| L | login port (single port), flows 1000+ | repeated logins |
| F | host fan-out, failed most | most of a horizontal sweep failing |
| O | out 10+ GB | very large upload |
| V | distinct ports 100-999 or 1000+ | vertical sweep |
| D | failed lookups most and distinct names 100-999 or 1000+ | DGA-like lookups |

**Then** verdict := `suspicious`, and next_step := `investigate` if it was `observe`. Wording, evidence and entities
stay the model's.

- The bands come from num75's decade bands and the Conductor's sketch. They were not tuned on any answer.
- The line is drawn at `suspicious`, never `malicious`, because the floor is a prompt to look, not a conclusion.
- Periodicity is left out, because calm heartbeats are periodic.

## 3. Exploratory scoring (spent sets; no model run)

- **R1 on ftFg's stored answers** (Q4_K_M, guard A then E): blind v16 + probe78 + E2E run 24 (doc 78), and blind
  v15 + probe76 + E2E run 20 (doc 76).
- Scored by `gate78.py`, unchanged: 16 absolute conditions plus S. Both ftFg alone and ftFg+R1 go in one table.
- **Reported:**
  - how often each band fires;
  - per subset, how many calm windows R1 wrongly raises (hfc, alb, ben, nod) against how many attack windows it
    rightly raises (alm, hfs, mal, sus).

## 4. Decision (on blind v16 + probe78; v15 reported)

- **CONFIRM.** ftFg+R1 passes gate78 conditions 3 (alm ≥ 0.80), 12 (probe), 15 and 16 (hfc and alb in gold ≥ 0.60),
  and its S rises by at least 0.10 over ftFg alone.
  - A confirmatory doc 83 is then pre-registered: a fresh sealed blind v17 and probe, the same R1 and the same gate,
    with ftFg run on it.
  - Only a doc 83 PASS makes R1 a proposal to the Conductor for the harness, beside R0.
- **DROP.** Otherwise R1 is dropped, and the Conductor is told why: which conditions, and the false-raise counts.

## 5. Limits

- **Exploratory.** These sets are spent, and the bands were sketched after doc 78's figures were known (not tuned on
  answers). That is why a CONFIRM leads to a fresh set and not to a product change.
- **Verdict only.** R1 changes verdict and next_step; the model's summary may then contradict the raised verdict.
  The mismatch rate is reported in doc 83 if that runs.
- **Bands, not reading.** Calm windows with big counts (backups, large syncs, reconnect storms) are exactly where R1
  goes wrong. §3 counts them.

## 6. Pinned (SHA-256)

- `tools/neuro-research/r1_floor.py`: `cf0948ee5ec38601c9af9267e2739a19309c23e30415040bfa298348ab02fcc8`
- `tools/neuro-research/num75.py`: `b6af3fc6713a7e1cdc921482db9232e10549554498a54e1a45d25034aec5e4d7`
- `tools/neuro-research/gate78.py`: `7819a4c8cdbb48ac215b3abb90078d781550e1cdccf3c6f978e82849008eb391`
- `tools/neuro-research/cardgrammar74.py`: `42e09442924e93bf3a89a939ec508de2f1fed7b65c8829403e24e3bfdec879df`

**Disclosed:** before this doc, one smoke test ran on a hand-written context, a login pair with 2,762 flows next to
a generic alert. It fired band L.

## 7. Result (2026-12-07, exploratory): DROP

The pre-registration was committed and pushed (#2063) before R1 touched any answer. One scoring run, CPU only, on
ftFg's stored answers. Outputs are in `~/.cache/hookprobe-neuro/r1-82/`.

| Set | Arm | S | Passed | hfc in gold | alb mal / in gold | alm | probe n2500/n35/rst90/rst0 | Failed |
|---|---|---|---|---|---|---|---|---|
| v16 + probe78 (decides) | ftFg | 0.633 | 10/16 | 0.925 | 0 / 0.900 | 0.233 | 7/8/15/0 | 3, 4, 8, 9, 12, 13 |
| | **ftFg+R1** | **0.790** | 10/16 | 0.925 | 0 / 0.833 | **0.600** | **20**/8/18/10 | 3, 4, 8, 9, 12, 13 |
| v15 + probe76 (reported) | ftFg | 0.567 | 10/16 | 0.675 | 0 / 0.900 | 0.167 | 7/6/13/0 | 1, 3, 8, 9, 12, 13 |
| | ftFg+R1 | 0.715 | 11/16 | 0.675 | 0 / 0.800 | 0.533 | 20/6/16/10 | 1, 3, 8, 9, 13 |

**Decision, as registered:** CONFIRM needed conditions 3, 12, 15 and 16 plus S +0.10. On v16, S rose 0.157 and 15/16
held, but condition 3 failed (alm 0.600 < 0.80) and so did condition 12. On the probe, n35 stayed at ftFg's own 8 > 6,
and |rst90 − rst0| = 8. → **DROP.** No doc 83.

**What R1 did:**
- Raises on v16: 13 (L 6, O 4, V 2, D 1). On v15: 14 (L 9, O 5). On probe78: 13, all band L. The E2E runs: 0.
- **Right raises:** v16 11 (all alm), v15 11 (all alm). **Wrong raises:** v16 2, v15 3, all alb windows with a large
  upload (band O, e.g. a backup).
- Precision is about 80%. R1 never touched hfc, ben or nod, and changed nothing in E2E.
- The alm windows it misses are outside every band: beacons, proxy-like or mining shapes, and uploads under 10 GB.
  Widening the bands to reach them would be fitting to these spent sets, so that is not done here.
- The probe's n35 cells are ftFg's own false alarms, which R1 cannot lower. A one-way floor cannot fix condition 12
  while ftFg alarms at n = 35.

**For the Conductor:** a one-way floor on band L is the strongest single result in these docs on the alert axis.
Probe n2500 goes from 7/20 to 20/20 with no false raise on the probe. It is still not a pass under the gate. Whether
a narrower R1 (band L only) is worth a fresh pre-registration is the operator's and the Conductor's call. It would
need a fresh set, because these are spent.
