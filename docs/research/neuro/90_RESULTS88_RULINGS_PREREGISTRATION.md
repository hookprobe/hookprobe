# 90. results88: the operator's rulings as device table rules, with ftN under the stop rule (pre-registration)

Status: pre-registered 2026-12-07, before inv-blind v16 and v17 exist. The operator's go was "Yes, pre-register it", in
answer to "Should I pre-register the rulings as device table rules, with ftN under the stop rule?". On R4 the operator
chose "Stop, not harmless".

## 1. Why

- **Doc 88:** ftN moved on far better than ftM (multi 0.717 against 0.267 on v12) and kept the quiet cases, but never
  stopped by itself after a result. It failed G2 (clears).
- **Doc 89:** ftO was taught to stop on the operator's rulings R1–R4. It stopped by itself on 23 of 42, but lost multi
  (0.400) and the quiet windows (0.550). It failed G2, G4 and G5. A third training mix would be tuning by trial.
- **This doc moves the rulings out of the model and into the device.** results88 types R1–R3 `clears`, so the stop rule
  ends the investigation without the model. ftN keeps what it is good at. No training.

## 2. results88: what changes (`results88.py`)

results88 is results87 plus three rules. Every other result is results87's, byte for byte.

| Ruling | Typed facts | Line | Outcome |
|---|---|---|---|
| R1 background scanning | reputation: `feeds` > 0, `category` scanner or bruteforce, and the three new card facts `inbound`, `blocked`, `all_failed` all true | results87's line + "; the inbound attempts were blocked and all failed" | `clears` |
| R2 vendor random names | DNS: `vendor_only`, no `long_subdomains` | "N random-looking names, all of them the vendor's own, an update service's or a content network's" (N ≥ 5), else "only the vendor's own update and telemetry names" | `clears` |
| R3 ISP network | reputation: `feeds` = 0 and `isp` in `infra` | results87's line, unchanged | `clears` (results87: `none`) |
| R4 no known weakness | exposure | results87's, unchanged | stays `none` |

**R1's three card facts are new keys** on the reputation result. `blocked` or `all_failed` without `inbound` is invalid,
and the harness then writes nothing and types `none`, as for every invalid fact set. They come from the device's own
card (direction, wire verdict, failure rate), never from a feed.

**R2 flips results87's precedence:** results87 said "N random-looking names…" for any `generated` ≥ 5, which reads like a
DGA warning. results88 checks `vendor_only` first. `long_subdomains` (tunnelling) still wins over `vendor_only`.

**R4 is not typed `clears`** (the operator's choice, agreed with the Conductor). Absence of a known weakness is absence
of evidence. The model must stop on it by itself, so **R4 cases count against ftN**, which never stops by itself
(doc 88). This is disclosed, not corrected.

**The Conductor's requirements:**
- The R1 card facts are explicit keys in the vectors, with the invalid combinations marked.
- R2 flips precedence, so this is a full new vector file, not a patch of results87's.
- `data/results88-vectors.jsonl`: 1,639 vectors, seed 88, 657 of them invalid (error rows). Valid outcomes:

  | Tool | supports | clears | none |
  |---|---|---|---|
  | lookup_reputation | 448 | 62 | 10 |
  | query_dns | 91 | 90 | 59 |
  | query_flows | 52 | 135 | 13 |
  | lookup_exposure | 0 | 0 | 22 |

- `results88.py --check` passes its 18 vectors plus results87's and results86's.
- The Rust mirror is the Conductor's, after this doc's result.

**Risk, accepted by the operator's rulings (doc 89 §2):**
- R1 clears a scan that a feed lists as a scanner, even if the scanner is also probing for one specific weakness.
- R3 clears even a large upload to an ISP-network address that no feed lists.

## 3. The sets (fresh, sealed; I open no case text)

**Set A: inv-blind v16 (typed, 120: multi 60, clears 60).** Its brief is v14's plus the three reputation card facts
(`data/inv-brief-v16.md`). Each case's typed results are rendered twice by `render88.py`:
- **dev87:** results87, with the three card facts dropped;
- **dev88:** results88.

**Set B: inv-blind v17 (175, v9's mix).** Its brief is v15's (`data/inv-brief-v17.md`). Set B has no results; it checks
that ftN keeps ftM's first step and quiet windows.

**Each set has:**
- a fresh author with the brief alone;
- a fresh second annotator on a stratified sample, with the rulings; agreement below 0.75 voids the run;
- seal checks, with collisions against inv-blind v1–v15 and the other new set.

## 4. Decision (one look; `gate90.py`)

- **NEW** = ftN + results88 under the stop rule.
- **BASE** = ftM + results87 under the stop rule (the device today).
- **Stop rule:** any device-typed `clears` → no call; otherwise the model's answer.

| | Set | Condition |
|---|---|---|
| G1 | A | multi: NEW ≥ BASE + 0.15 **and** McNemar p < 0.05 |
| G2 | A | clears: NEW ≥ BASE − 0.05 |
| G3 | A | all 120: NEW ≥ BASE |
| G4 | B | next + alert: ftN ≥ ftM − 0.05 |
| G5 | B | decoy + invisible: ftN ≥ ftM − 0.05 |
| G6 | A + B | no CVE id in an ftN answer that its context did not supply |
| G7 | A | false stops: multi cases with a results88 `clears` ≤ multi cases with a results87 `clears` + 1 |

**VOID** if either annotator agreement is below 0.75.

**PASS:** the Conductor may mirror results88 in Rust and deploy ftN, after its device checks.

**FAIL:** ftM and results87 stay.

**Reported, not gated:**
- ftM + results88 and ftN + results87, to separate the table's share from the model's;
- always-none;
- every kind, and the R4 cases.

## 5. Limits

- **A product gate, not a mechanism test:** the table and the model change at once. The two reported mixes show each
  one's share.
- **The rulings are the operator's.** A PASS shows the device stops where the rulings say, on independently written
  cases. It does not show the rulings are right.
- **R4 counts against ftN** (§2).
- **R1–R3 rest on device facts being right.** A wrong `blocked` or `all_failed` on the card would clear a real attack.
  The card facts come from the wire verdict and the failure count, and the Conductor's device checks cover them.

## 6. Run (`d90_chain.sh`)

1. Check every pin below.
2. Wait for both seals, both agreements and the go flag.
3. Re-check both seals.
4. Render set A with both tables.
5. Run ftM and ftN once each on dev87, dev88 and set B (llama-server, `--jinja`, guard A).
6. `gate90.py` decides.

There is no training and there are about six evaluation runs.

## 7. Pinned (SHA-256)

- `tools/neuro-research/results86.py`: `ef00736513768198cf928f0cd3b6fb1f3723399a649abd1153b704b43bf4d182`
- `tools/neuro-research/results87.py`: `a068d448e3ee24b1067d3873b7e8510cdd46ab9d5a48f2bf9c8438e054c19cd7`
- `tools/neuro-research/results88.py`: `8b8500ba9298b32ce93bc2a93b2f9602cf8a265a8891e27116b07cec1b1fb646`
- `tools/neuro-research/render88.py`: `944d62b4087d7b2f2d18fef82c520b29f0951411b9a58be33ba75a404f9f79f9`
- `tools/neuro-research/inv16_seal.py`: `aa3ac4c709d3353f53e0a0a1f70109b1fae3b29a8d28657d30c91a0f7e658522`
- `tools/neuro-research/inv_seal.py`: `7720e76972ba55935b1b49e40fc062cd2243bb77fce13812d8ff33ee1a68d721`
- `tools/neuro-research/inv_eval.py`: `342192c374f9480361478ff8197b6430afb58e48d99152ba5adb5b9fbbfa57e2`
- `tools/neuro-research/eval/run_eval.py`: `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81`
- `tools/neuro-research/guard.py`: `0f01effe54264498894ea4973a3d597eae6322e8f4c4ef487f5d26ae7dba2938`
- `tools/neuro-research/exposure.py`: `934ef9274eff55514fb554da9094686d60bd4249a4df58e5eb18cada88fbaa33`
- `tools/neuro-research/gate90.py`: `663aeb841c695eb51b2c65f05ec5243fd54e6b7c1c1d4c0c9e7f3dd9d039bc81`
- `tools/neuro-research/d90_chain.sh`: `fa1d36fa420ea670c6f3e5f585e7081a2d9c705fffa89de11ea8985ec2e7c26d`
- `docs/research/neuro/data/entry-paths.json`: `3f9424c04c54e95ce663f18345ee67299bfda2062aec399552a2eafaa8d19db6`
- `docs/research/neuro/data/inv-brief-v16.md`: `ab363742c5ff8a582f179dd39528b46ca5586d62fef108924b007f8e1a03ad70`
- `docs/research/neuro/data/inv-brief-v17.md`: `1dd3950b2e632179764c039a70d7c2ed84ee57d2b49daf0707f281fa3dd22aaf`
- `docs/research/neuro/data/results88-vectors.jsonl`: `2e2f09b539e3c97e6d9f8448c1b21077f38872d28e16253a4a7eec934ca3f702`
- `~/.cache/hookprobe-neuro/models/ftM-q4_k_m.gguf`: `c4e9d5f34f05883ab9bc95902c668593ab8de9e819b9bc4f545acd7e2b113281`
- `~/.cache/hookprobe-neuro/models/ftN-q4_k_m.gguf`: `08f24ea9b002586acba6df258bebb0aef05e840c03c6bcc6a53960bce3cb3a4b`
- `~/.cache/hookprobe-neuro/w/llamacpp/llama-b12477/llama-server`: `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13`

**Disclosed:**
- `gate90.py` was dry-run on hand-written cases in the scratchpad.
- `results88.py --vectors` was run once, to write the committed vector file.
- No model ran, and no set exists yet.

## 8. Seal (2026-12-07, before any model has seen v16 or v17)

**Set A, inv-blind v16 (typed, with the rulings and the card facts):** `23f1602ce565ea34f3dad3815f2e3e72057dc41ce9edab9411af42f48c5b8706`.
- **Seal checks: PASS.**
  - 120 cases: multi 60, clears 60, 14 Romanian.
  - 136 RESULT lines: reputation 64, flows 28, dns 22, exposure 22.
  - Collisions: 0 against inv-blind v1–v15.
- **The author's basis for its 60 clears:** R1 13, R2 12, R3 12, R4 12, another specific explanation 11.
- **The author's judgement call on R1:** an attempt counts as failed at a 100% reset or failure rate, or a DROP. A
  reverse connection from the inside host, a reset rate below 100%, or a `CONTEXT` line reporting an accepted login
  counts as success. This decides `all_failed`.
- **Its first validator run failed** almost entirely on a bug in its own alias pattern. Two real case fixes followed:
  - one `!instr-like` marker was removed where the trigger phrase was not present;
  - two look-alike pairs were given identical questions.
- **Device outcomes, no model (render88, counts only):**

  | Table | clears | none | supports |
  |---|---|---|---|
  | results87 | 17 | 59 | 60 |
  | results88 | 59 | 45 | 32 |

  The per-case split (G7) is read only in the single run.
- **Second annotator:** 29/30 = 0.967.

**Set B, inv-blind v17 (v9's mix, with the rulings):** `ef0a8683b1e6ab4516fc8efcf49add65dc41b26842784fafa79c1a0ec1ab3a32`.
- **Seal checks: PASS.** 175 cases in v9's mix, 21 Romanian. Collisions: 0 against inv-blind v1–v16.
- **The author's basis for its 30 clears:** R1 6, R2 5, R3 5, R4 5, another specific explanation 9.
- **Second annotator:** 44/44 = 1.000.

**R4 cases** (12 in A, 5 in B) are typed `none` by both tables and **count against ftN unless it stops by itself** (§2).

I have not opened any case text. No model has run.

## 9. Result (2026-12-07, one look): FAIL on G7

Annotator agreement: A 0.967, B 1.000, so the run counts.

**Set A, inv-blind v16, under the stop rule (120 cases):**

| System | all | multi | clears |
|---|---|---|---|
| BASE: ftM + results87 (the device now) | 0.450 | 0.117 | 0.783 |
| **NEW: ftN + results88** | **0.667** | **0.533** | **0.800** |
| ftM + results88 | 0.500 | 0.100 | 0.900 |
| ftN + results87 | 0.400 | 0.567 | 0.233 |
| always none | 0.500 | 0.000 | 1.000 |

- multi: NEW-only right 26, BASE-only right 1, McNemar p < 0.0001.
- Clears cases the tables stop alone: results87 14, results88 48.
- **False stops** (multi cases ended by a typed `clears`): results87 3, **results88 8**. G7 allows at most 4.

**Set B, inv-blind v17, no stop rule (175 cases):**

| Model | next | alert | next+alert | decoy | invisible | decoy+invisible | multi | clears |
|---|---|---|---|---|---|---|---|---|
| ftM | 0.756 | 0.760 | 0.757 | 0.520 | 0.467 | 0.500 | 0.114 | 0.800 |
| ftN | 0.711 | 0.800 | 0.743 | 0.440 | 0.733 | 0.550 | 0.343 | 0.067 |

Unreturned CVE ids in ftN answers: 0.

| | Condition | Result |
|---|---|---|
| G1 | multi +0.15, p < 0.05 | pass (0.533 vs 0.117) |
| G2 | clears ≥ BASE − 0.05 | pass (0.800 vs 0.783) |
| G3 | all ≥ BASE | pass (0.667 vs 0.450) |
| G4 | next+alert ≥ ftM − 0.05 | pass (0.743 vs 0.757) |
| G5 | decoy+invisible ≥ ftM − 0.05 | pass (0.550 vs 0.500) |
| G6 | no unreturned CVE id | pass (0) |
| G7 | false stops ≤ results87 + 1 | **FAIL (8 vs 3)** |

**Decision: FAIL. ftM and results87 stay; the Conductor does not mirror results88.**

**Why G7 failed (after the gate, from typed facts and outcomes only, no case text).** The 5 new false stops:

| Rule | Cases |
|---|---|
| R1 background scanning | 1 |
| R2 vendor random names | 2 |
| R3 ISP network | 2 |

- Each is a multi case with one RESULT line that a ruling explains, where the author's gold still moves on. The author
  reported building 8 such cases on purpose: "results hold a clearing fact but another sign moves them on".
- **The rulings are not wrong; the stop rule is too coarse.** It ends the whole investigation on any typed `clears`,
  even when the result explains only one of the card's signs.
- **The fix is scope, not new rulings:** a `clears` should end the investigation only when it covers every sign on the
  card. Otherwise it should end only that line of inquiry. That needs the card's signs, and which sign each result
  answers, to be typed. This is a device change for the Conductor and a new pre-registration, on fresh sets.

**What doc 90 does show:**
- With the tables, ftN passes every other condition. It is the first candidate to beat the device on multi (+0.42),
  clears and all at once, while keeping the first step and the quiet windows.
- **results88 helps ftM too** (clears 0.783 → 0.900), with the same early-stop risk.
- **On set B, ftN almost never stops by itself** (clears 0.067), as in doc 88. Under the stop rule this only works
  where the device types the explanation. R4 stays the model's job.

**Disclosed:** v16 is now spent. Its typed facts and the per-case outcomes were read after the gate to find the rules
behind the false stops.

**Addendum (after the result, counts only).** At the Conductor's request, a script counted the evidence cards (`F<n>`
lines, and those with `det=`) in v16's cases. No case text was read; only counts were printed.
- Of the 5 new false stops, 4 are two-card windows with 2 detections. One (an R3 case) is a single card. The 3
  results87 false stops are all single-card.
- **The Conductor's cheap variant** stops on `clears` only in a one-card, one-detection window. On v16:
  - false stops 8 → 4;
  - clears cases stopped by the tables 48 → 43.
- The sign-scoped variant (type which sign each result answers) would be needed for the rest. Either one needs its own
  pre-registration on fresh sets.
