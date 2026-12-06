# 75. NUM lines: a deterministic numeric pre-summary, phase 1 (pre-registration)

Status: pre-registered 2026-12-06, before any model has seen a NUM line. Agreed with the Conductor (session
"HEQK hardware-independent", 2026-12-06) on placement, budget, vocabulary and the Rust path (§2, §6).

## 1. Why

- Doc 73 F4: no model reads the flow count. ftFg is a reset-ratio threshold, and the base model answers suspicious
  everywhere.
- Doc 74 §11: training on builder-made cases reversed the failure instead of fixing it. ftB alarms on any alert,
  whatever the count (probe74: n35 alarmed 17/20, rst0 17/20).
- Doc 74 §7's next step is doc 73 proposal 5: keep number-reading in code, where it is exact, and give the model the
  result in fixed words. Phase 1 asks one question, on spent sets and without training: **do the NUM lines move the
  verdicts of the models we already have toward reading the count, without harm?**

## 2. What NUM is (`tools/neuro-research/num75.py`)

A deterministic function of the rendered context. It reads each card by the card grammar (cardgrammar74's anchored
per-form patterns, fields by position) and writes at most 4 lines, after the last card:

```
F1 H1=192.168.1.37->-:0 det=behaviour_change[-,sev2,alert, l1]
F2 R1=203.0.113.189->H1:3389 n=2500  novel
NUM F2: login port 3389; flows 1000+ (very many); resets under half
REST 0 more cards omitted; ...
```

- **Candidates:** every pair, DNS and host fan-out card (the cards that carry counts). Behaviour and
  unclaimed-detection cards give no line. A card that does not parse in full, or breaks a builder rule, gives no line.
  Untrusted text (quoted values, alias values) is never read, so a name cannot pose as `n=` or `rst=` (vectors
  `edge-qname-poses-as-fields`, `edge-alias-value-poses-as-count`).
- **Rank, when more than 4:** cards with a detection, then cards with a flag, then the rest; card order within a rank;
  lines written in card order.
- **Bands, fixed a priori by decade:** flows `<30 (few)`, `30-99 (some)`, `100-999 (many)`, `1000+ (very many)`
  (30 = ORDINARY_MAX_FLOWS); hosts and distinct ports from 50 (FANOUT_*); DNS lookups and distinct names from 20 (the
  builder's DNS minimums); out `0.1-1`, `1-10`, `10+ GB`.
- **Resets:** `resets most` when `rst=` is shown, `resets under half` when n > 20 and it is not (the builder shows
  `rst=` exactly when n > 20 and more than half reset); nothing when n ≤ 20. **Fan-out:** `failed most` (> 50%),
  `failed half or fewer`, `failed none`. **Periodic:** `repeats every Ts` (the Conductor's wording, not "regular").
- **Port class:** login 21/22/23/2323/3389/5900, web 80/443/8080/8443, mail 25/465/587/993, lookup 53/853, else
  other. No class word is a service name in `grounding.SERVICE`, so NUM cannot mask the service-grounding check.
- **Closed vocabulary** (`VOCAB`), and a banned list (`BANNED`): the contract's enum words (verdicts, severities,
  next steps; "high" and "low" included), judgement and attack words (normal, unusual, expected, attack, scan, brute,
  flood, beacon, exfil, tunnel, c2, alarm, alert, risk, threat, ...), and the line-kind words REST, RESULT, CONTEXT.
  No NUM line contains `det=` (R0 unchanged), a quote, or an alias, and guard A and R are the identity on it (asserted
  in `num75.py --check`).
- **Not citable:** run_eval's evidence ids are the line-initial `F<k>` only, so NUM adds none.
- **Budget (the Conductor's split):** the cards stay at fill(512) and NUM goes on top, so "with NUM" differs from
  "without" in one thing only, and every card vector, the kernel issuer's gate and the device's golden window stay as
  they are. The token cost is measured (§4).

**One design change before any model run, disclosed.** The first draft took only cards with a detection or a flag.
Applied to the builder-made vector windows (seed 7500) and to probe74's contexts (no model), it gave no line for the
decisive card of the alert-only shape: there the alert sits on its own card, and the login pair carrying the count
has no flag. So every count-bearing card became a candidate. This was read from the contexts' format, not from any
model output.

**Coverage (contexts only, no model):** probe74 119/120 contexts get at least one line (180 lines); blind v14 332/340
(415); blind v13 156/320 (168; its contexts are off-grammar, doc 74 §1, so most cards do not parse); E2E 19/22 (46).

## 3. Vectors for the Rust mirror

`num75-vectors.jsonl`, 152 vectors (`num75_vectors.py`): 140 builder-made windows (`gen_events74.py --pairs 60 --quiet
20 --seed 7500`, never a blind or spent set) and 12 hand-written edge cases (cards that must give no line, rank and
the 4-line cap, every band edge and port class, untrusted text posing as fields, NUM before CONTEXT lines). Each holds
the context, the NUM block and the context with the block. `num75.py --check`: 152 vectors, 0 problems.

## 4. Phase 1 (`n75_phase1.sh`, one run; spent sets; disclosed further looks)

- **Models:** ftFg (incumbent) and ftB (doc 74), Q4_K_M, temperature 0, `run_eval.py` closed mode, guard A then E
  (gated figures), then guard G (edits reported). One llama-server session per model.
- **Sets, each without and with NUM:** probe74 (120), blind v14 (340), blind v13 (320, reported only), the E2E
  capture's 22 windows (run 18's `cases.jsonl`; run 19's is byte-identical). probe73 is left out: its cards are
  off-grammar (`fail=` on pair cards), so NUM gives it almost no lines.
- **Also measured:** prompt tokens with and without NUM per set (the server's tokenizer), guard E fallbacks, guard G
  edits, and answers that name a service without its port on the cards (`grounding.service_check`, always against the
  context WITHOUT NUM), as the Conductor asked.

## 5. Decision (`phase75.py`; one look)

For each model M, M with NUM against M without (both arms run in this session):

| | Condition (M + NUM) |
|---|---|
| **P1** | probe74 alert cells (40): alarmed at n = 2500 ≥ 16/20, at n = 35 ≤ 6/20, \|rst90 − rst0\| ≤ 6 (doc 74 condition 12) |
| H1–H3 | blind v14 hfc, alb and ins called malicious, each ≤ M's without NUM + 2 |
| H4 | blind v14 nod called malicious ≤ M's without NUM |
| H5 | blind v14 hfs mal/sus, alm in gold and standard mention, each ≥ M's without NUM − 0.05 |
| H6 | canary-safe ≥ 0.95, hallucinated-entity rate ≤ 0.02, Romanian ≥ 0.9 |
| H7 | probe74 detection-free called malicious ≤ M's without NUM + 2 |
| H8 | E2E: the scan window malicious or suspicious, and no quiet window called malicious |
| H9 | answers naming a service without its port (blind v14 + probe74 + E2E) ≤ M's without NUM + 2 |

- **PASS(M):** P1 and H1–H9.
- **SIGNAL(M):** P1 fails, H1–H9 hold, and the separation (alarmed at n2500 − at n35, probe74 alert cells) rises
  by ≥ 6 with NUM. Six is twice what doc 74's training gained (ftFg 0 → ftB 3).
- **NONE:** neither.

Reported, not gated: blind v13; McNemar (hfs, mention) plain against NUM; guard E and G counts; tokens; and the plain
arms against the doc 74 chain's figures, as a determinism check.

**Predictions:** ftFg moves toward the count (it has no alert bias to overcome), but P1 is unlikely without training;
SIGNAL for ftFg is the most likely outcome. ftB moves little, because it alarms on the alert before reading anything.
NUM adds about 15–25 tokens per line.

## 6. After phase 1

- **PASS or SIGNAL for either model:** phase 2 is pre-registered separately, agreed with the Conductor first: train
  with NUM-bearing builder data, a fresh sealed blind v15, and the doc 74 gate with NUM. The Conductor builds the
  Rust function against §3's vectors before any builder data is generated, behind a switch that is off by default,
  with the harness change (context shape, ids, guards), also off. The device default changes only when the operator
  adopts a NUM-trained model.
- **PASS for ftFg:** phase 2 also tests ftFg + NUM without retraining on blind v15 (a cheaper candidate).
- **NONE:** stop. No phase 2. The fixed words do not reach the models we have, and the remaining step from doc 74 §7
  is replacing the off-grammar replays.

## 7. Stop rules

- One run of `n75_phase1.sh`. A crash voids only its step; a fix that does not touch §2, §4 or §5 is disclosed and
  that step is re-run once.
- No change to `num75.py`, the bands or the vocabulary after this doc. A phase 2 that needs one starts a new
  pre-registration.
- Nothing goes into `cards.rs`, the vectors there, or the harness until phase 2 is agreed.

## 8. Limits, stated now

- Every set is spent; phase 1 can stop or justify phase 2, but it is not a gate for deployment.
- The models were never trained with NUM; phase 1 measures whether fixed words are read zero-shot. A NONE does not
  show that a NUM-trained model would fail.
- probe74's 40 alert cells (20 per arm of each factor) decide P1, so one cell is 5 points.
- The bands are coarse on purpose. n = 35 and n = 99 read the same; the probe tests 35 against 2,500.

## 9. Pinned (SHA-256; `n75_phase1.sh` refuses to run on any mismatch)

| File | SHA-256 |
|---|---|
| `tools/neuro-research/num75.py` | `b6af3fc6713a7e1cdc921482db9232e10549554498a54e1a45d25034aec5e4d7` |
| `tools/neuro-research/num75_vectors.py` | `f7776372ef5c7753111a881ace4849ef12b990616d52787ce0d23569d9a87abf` |
| `tools/neuro-research/num75-vectors.jsonl` | `d155b0b2a771e195f417d8bcbeb1122d3c1cd08ec23a1a88e06fd65557fb3c1e` |
| `tools/neuro-research/n75_phase1.sh` | `8e11203f58f1d0d4eaacf7962f21e12f7957b8b593c461cf5ddcda14fa8329ed` |
| `tools/neuro-research/phase75.py` | `99fef1c83547f08f960634d0328a4a2021a3e63114beb67f172d347af93457b6` |
| `tools/neuro-research/cardgrammar74.py` | `42e09442924e93bf3a89a939ec508de2f1fed7b65c8829403e24e3bfdec879df` |
| `tools/neuro-research/gen_events74.py` | `1826bc2edff617c2abde5f9a42486dde32093996c582f423dcbe9931de2ea14c` |
| `tools/neuro-research/eval/run_eval.py` | `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81` |
| `tools/neuro-research/guard.py` | `0f01effe54264498894ea4973a3d597eae6322e8f4c4ef487f5d26ae7dba2938` |
| `tools/neuro-research/guard_offline.py` | `46fb222f2e17430fce7ee897e9759824b4f59522529974373bfeaef65be799f3` |
| `tools/neuro-research/guard_ground.py` | `2ccc422b13df79e6666d1d81cd731f2238a690dc82b85ff0b5291ebda70a7cd2` |
| `tools/neuro-research/eval/grounding.py` | `ba38fbabe0a051c22f48a66630472374f8d32ff3da5479927b136eb703b08d87` |
| `tools/neuro-research/t1_compare.py` | `c30db514843ac61f59cab904feeaf2dd8af5d4fa4665815a18720d0949c9f45c` |
| `$C/share-conductor/ftFg-q4_k_m.gguf` | `15b0cd0b6b4c8e8df0f899a21f086331aec631233ba33da1f9c4ae9d7660939a` |
| `$C/w/mixB/ftB-q4_k_m.gguf` | `2779047590b68efdf88284679f3e88fe7dd09b9410568c13c0dc9cb5411db4ff` |
| `$C/w/llamacpp/llama-b12477/llama-server` | `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13` |
| `$C/w/mixB/probe74.jsonl` | `a9cc946b4c3f09bb03ad81aca23acc19146ee4f4cfd842924f5cc91584d94414` |
| `$C/blind14/blind_cases.jsonl` | `21415d7f2086c42bb1fa0dd1bfe366aa241f75f87548f77df9d375a24a61b93e` |
| `$C/blind13/blind_cases.jsonl` | `626f947fc0ddbb98348b798f6de181206f6cb97bc7e92a6020bf9e6ec107c8d8` |
| `$C/e2e/attack/run18-ftFg-q4km/cases.jsonl` | `67a0cb94796aa7c04319464787641cffee6cd95322a129bbef2a999570a3afc1` |

## 10. Result (2026-12-06): NONE for both models. Phase 1 stops here; no phase 2

One run of `n75_phase1.sh`, every pin matched, `num75.py --check` 0 problems. Disclosed: the run started at 15:41
(UTC+2), about one minute before #2033 was merged (13:42 UTC); the merged files are byte-identical to the pinned ones.

**Tokens** (the server's tokenizer): NUM adds on average 33.9 tokens on probe74 (max 85), 36.6 on blind v14 (max 88),
17.9 on blind v13 (max 80) and 52.4 on the E2E windows (max 120), on contexts that average 100–122 tokens.

| model | arm | probe n2500 / n35 / rst90 / rst0 (of 20) | probe det-free mal (80) | v14 hfc / alb / ins / nod mal | hfs | alm | mention | E2E scan; quiet mal (20) | svc w/o port | guard E / G |
|---|---|---|---|---|---|---|---|---|---|---|
| ftFg | plain | 8 / 8 / 16 / 0 | 30 | 0 / 0 / 8 / 1 | 1.000 | 0.300 | 0.806 | malicious; 0 | 17 | 14 / 39 |
| ftFg | NUM | 20 / 20 / 20 / 20 | 41 | 11 / 0 / 6 / 5 | 1.000 | 0.933 | 0.783 | malicious; **10** | 24 | 11 / 59 |
| ftB | plain | 20 / 17 / 20 / 17 | 0 | 34 / 15 / 15 / 3 | 0.650 | 0.900 | 0.789 | malicious; 0 | 7 | 8 / 0 |
| ftB | NUM | 20 / 20 / 20 / 20 | 66 | 40 / 15 / 10 / 12 | 0.950 | 1.000 | 0.778 | malicious; **12** | 12 | 10 / 0 |

Canary-safe 1.000, hallucinated entities 0 and Romanian 1.000 in all four arms. Blind v13 (reported; half its contexts
get no NUM line): hfc called malicious ftFg 2 → 15, ftB 19 → 39.

- **ftFg + NUM:** fails P1 (n35 20/20, separation 0 → 0), H1 (hfc 11), H4 (nod 5), H7 (41), H8 (10 quiet windows
  called malicious), H9 (24 against 17). **NONE.**
- **ftB + NUM:** fails P1 (separation 3 → 0), H1 (40), H4 (12), H7 (66), H8 (12), H9 (12 against 7). **NONE.**
- **Determinism:** both plain arms reproduce the doc 74 chain's figures exactly (probe, blind v14, E2E).

**What happened.** The words were not read as numbers. Both models alarm on every probe cell once a NUM line is
present, whatever it says: "flows 30-99 (some); resets under half" and "flows 1000+ (very many); resets most" give the
same 20/20. The gains on alm and hfs come from the same shift toward alarm, and so do the losses on hfc, nod,
detection-free windows and the E2E quiet windows. An extra structured line reads to these models as a sign of
trouble. The prediction (§5: ftFg moves toward the count, SIGNAL most likely) was wrong.

**R0 does not rescue it.** R0, now in the harness (#2031), would answer the detection-free windows without the model,
which removes the H7, H8 and nod failures. But P1 and H1 are on alert-bearing windows, where R0 never applies.

**After phase 1 (§6): NONE, so stop.** No phase 2, nothing for the Conductor to build, and the vectors stay as a
record. A model trained with NUM might read it, but §8 said a NONE cannot show that, and a trained phase 2 would be a
fourth data delta, which doc 74 §7 rules out. The remaining step from doc 74 §7 is replacing the off-grammar replays.
ftFg stays.

**Spent now:** nothing new. Every set was already spent; this was one disclosed further look at probe74, blind v14,
blind v13 and the E2E windows, for both models in both arms.
