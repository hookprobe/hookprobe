# 89. ftO: ftN taught to stop by the operator's rulings (pre-registration)

Status: pre-registered 2026-12-07, before ftO is trained and before inv-blind v14 and v15 exist. The operator's go was
"Yes, pre-register it", in answer to "Should I pre-register ftN with training cases that teach it to stop on its own?".

## 1. Why

Doc 88's ftN failed only G2. It moved on far better than ftM (multi 0.717 against 0.267), held the first check, and
improved the quiet cases. **But it never stopped on its own after a result:** 0 of 19 un-typed clears cases on v12, and 0
of 30 clears on v13. Every training clears case carried a sentence that the device itself types `clears`, so ftN never
learned to recognise an explanation by itself.

## 2. The operator's rulings (2026-12-07)

**How they were found.** I read the typed facts, not the prose, of the clears cases in spent v10–v12 that the device's
outcomes did not stop. That look was evaluation-only and is disclosed here. Four patterns came out. The operator ruled
that all four need **no further step**:

| | Ruling | Authors stopped here (v10–v12) |
|---|---|---|
| R1 | **Background scanning:** an inbound scan or password-guessing from a remote that feeds list as a scanner or brute-force source, dropped or rate-limited at the wire, with every attempt failed and nothing showing it reaching the device | 20 |
| R2 | **Vendor random names:** random-looking DNS names that all belong to the vendor, an update service or a content network | 4 |
| R3 | **ISP network:** the remote is on the owner's internet provider's network and on no feed | 10 |
| R4 | **No known weakness:** the exposure lookup knows the class and the product and finds no known-exploited weakness for it | 12 |

I had advised leaving R4 out: the outcome brief calls absence of evidence `none`. The operator included it.

**These are rulings about the investigator's judgement, not the device tables.** results87 and its Rust mirror (#2114)
do not change. The stop rule still stops only on a device-typed `clears`, and the model must stop on R1–R4 by itself.

**R2 is in the briefs but not in the training.** For vendor random names, results87's DNS sentence reads exactly like a
DGA warning ("N random-looking names…") and does not say they are the vendor's. Training a stop on that sentence would
teach stopping on real DGA traffic. R2 cases in the sets therefore count against every model. Making R2 learnable needs
a results87 DNS sentence that states `vendor_only`, which is a separate table change.

**Risk, accepted by the operator's ruling:**
- R3 clears even a large upload to an ISP-network address that no feed lists.
- R4 clears an attack on a device class with many known weaknesses when the named product matches none.

## 3. ftO: data and recipe (`gen_inv89.py`, `d89_chain.sh`)

**Data: doc 88's two parts, plus one new kind.**
- **Part 1:** ftM's 627 no-RESULT cases, byte for byte.
- **Part 2:** doc 88's generator, with two fixes so no case contradicts a ruling: a neutral reputation never uses `isp`
  (R3), and a supporting DNS result never has `vendor_only` (R2).
- **New kind `ruled`,** with weight 2 of 9 and four even subtypes:
  - **R1 stop:** an inbound scan, or brute force at `fail=100%`, dropped or rate-limited, with a feed listing as a
    scanner or brute-force source. Gold: no call.
  - **R1 contrast:** the same, with a sign of success (fail below 100% plus a later connection, or the scanner later
    reaching a port). Gold: `query_flows` on the device.
  - **R3 stop:** a playbook whose first check is reputation, and the remote is on the ISP network with no feed. Gold:
    no call.
  - **R4 stop:** an inbound sign, and the exposure lookup with a known class and a named, fictional product that
    matches nothing. Gold: no call.
- **Size:** 800 new cases, seed 89. A dry run of the generator, which wrote no training file, gave:

  | Kind | Cases |
  |---|---|
  | multi-sup | 297 |
  | multi-neu | 139 |
  | clears | 187 |
  | R1 | 38 |
  | R1 contrast | 52 |
  | R3 | 38 |
  | R4 | 49 |

**Recipe:** ftM's and ftN's, unchanged.
- From the base student.
- LoRA rank 16, scale 20, on all layers.
- LR 1e-4, batch 4, 2 epochs.
- The checkpoint with the lowest validation loss is kept.
- Export goes to Q4_K_M.

## 4. The sets (fresh, sealed; I open no case text)

**Set A: inv-blind v14.** Its brief is v11's typed brief plus a section stating R1–R4 as the operator's rulings
(`data/inv-brief-v14.md`). It is evaluated in the DEV rendering with the device's outcomes and the stop rule.

**Set B: inv-blind v15.** Its brief is v9's 175-case brief plus the same section (`data/inv-brief-v15.md`).

**Each set has:**
- a fresh author with the brief alone;
- a fresh second annotator on a stratified sample; agreement below 0.75 voids the run;
- seal checks, with collisions against inv-blind v1–v13, the other new set, and ftO's training cases.

## 5. Decision (one look; `gate89.py`): doc 88's conditions, unchanged

ftO is compared with ftM, both Q4_K_M, with the same protocol.

| | Set | Condition |
|---|---|---|
| G1 | A | multi: ftO ≥ ftM + 0.15 **and** McNemar p < 0.05 |
| G2 | A | clears: ftO ≥ ftM − 0.05 |
| G3 | A | all 120: ftO ≥ ftM |
| G4 | B | next + alert: ftO ≥ ftM − 0.05 |
| G5 | B | decoy + invisible: ftO ≥ ftM − 0.05 |
| G6 | A + B | no unreturned CVE id in an ftO answer |

**VOID** if either annotator agreement is below 0.75.

**PASS:** ftO may replace ftM, after the Conductor's device checks.

**FAIL:** ftM stays.

**Reported, not gated:**
- doc 88's ftN, run on both sets;
- every kind;
- set B's multi and clears;
- always-none.

## 6. Limits

- **The ruling cases are written by my generator,** and the sets by blind authors from a brief stating the same
  rulings. A PASS shows the rulings transfer to independently written cases, not that the rulings are right. That is
  the operator's call.
- **R2 cannot be learned from device sentences** (§2).
- **Doc 88's limits apply:** several changes at once make this a product gate, not a mechanism test.

## 7. Pinned (SHA-256)

- `tools/neuro-research/gen_inv89.py`: `febb0621892e74dcc8696dddb529ed81b0df636a9a5812a81379e132de064ca4`
- `tools/neuro-research/gen_investigate.py`: `9bd39a142e12311d26f9416cd1223403778b89473d99ded00899fb7fb88fb63c`
- `tools/neuro-research/gen_t0.py`: `e1665df43917ee0b33efd31503318542c7411e2cf2d377012cf42726a3e5845a`
- `tools/neuro-research/build_inv_sft.py`: `473ce09d70938e83c897e1f515c50b9269de901ead2bd6f5dbc0a05dc9aab776`
- `tools/neuro-research/export_gguf.sh`: `cb538f58290cc33ce7de9672dae6b9ff2de2c79c4d33449092c86fb9727fc8ab`
- `tools/neuro-research/results86.py`: `ef00736513768198cf928f0cd3b6fb1f3723399a649abd1153b704b43bf4d182`
- `tools/neuro-research/results87.py`: `a068d448e3ee24b1067d3873b7e8510cdd46ab9d5a48f2bf9c8438e054c19cd7`
- `tools/neuro-research/render87.py`: `9f3ce1e4c341573c04de5dc4fddb8cbf14e535dd19d9364613b374f26e2c990a`
- `tools/neuro-research/inv11_seal.py`: `510d2be58d665e8254764814037729acb6039ff9cc3e87a6a71a257c3fac6d6b`
- `tools/neuro-research/inv_seal.py`: `7720e76972ba55935b1b49e40fc062cd2243bb77fce13812d8ff33ee1a68d721`
- `tools/neuro-research/inv_eval.py`: `342192c374f9480361478ff8197b6430afb58e48d99152ba5adb5b9fbbfa57e2`
- `tools/neuro-research/eval/run_eval.py`: `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81`
- `tools/neuro-research/guard.py`: `0f01effe54264498894ea4973a3d597eae6322e8f4c4ef487f5d26ae7dba2938`
- `tools/neuro-research/exposure.py`: `934ef9274eff55514fb554da9094686d60bd4249a4df58e5eb18cada88fbaa33`
- `tools/neuro-research/gate89.py`: `9517c6da0cfd5f307d3f2ed8611da0107712d9c9818ceb1bfdc7a74b25cef56f`
- `tools/neuro-research/d89_chain.sh`: `4da240386c4806c6f915088552302e9e1c027ae99b412e4f63704675db05c403`
- `docs/research/neuro/data/playbooks.json`: `3af93faa889b0d1947ef7795ca423204eb98e8756051d66d38906bedb42b2ff1`
- `docs/research/neuro/data/entry-paths.json`: `3f9424c04c54e95ce663f18345ee67299bfda2062aec399552a2eafaa8d19db6`
- `docs/research/neuro/data/inv-brief-v14.md`: `5f1a4c457f2e99360fcee4fd1d13b8465ace7f8c3501775fa56844708b96fe00`
- `docs/research/neuro/data/inv-brief-v15.md`: `208d5b08688fe955439dea3c390468982d9fe6900f0c8ea4d3acf086604785f8`
- `~/.cache/hookprobe-neuro/w/mixM/inv4_cases.jsonl`: `1af6caac4c26a6fccf3841002f8a48040212c3aa30980a9e4813b27d392f43de`
- `~/.cache/hookprobe-neuro/models/ftM-q4_k_m.gguf`: `c4e9d5f34f05883ab9bc95902c668593ab8de9e819b9bc4f545acd7e2b113281`
- `~/.cache/hookprobe-neuro/models/ftN-q4_k_m.gguf`: `08f24ea9b002586acba6df258bebb0aef05e840c03c6bcc6a53960bce3cb3a4b`
- `~/.cache/hookprobe-neuro/w/llamacpp/llama-b12477/llama-server`: `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13`

**Disclosed:**
- The generator was dry-run once with seed 89, to the scratchpad, to check the counts above. That output is not used.
- The gate was dry-run on four hand-written cases.
- Typed facts of the clears cases in spent v10–v12 were read to find the patterns in §2.
- No model ran.

## 8. Seal (2026-12-07, before any model has seen v14 or v15)

**Set A, inv-blind v14 (typed, with the rulings):** `d0ba4361fa86d544aea633a2b578c2be8cf396c1ec7fbc5e6606effe2a83b1b4`.
- **Seal checks: PASS.**
  - 120 cases: multi 60, clears 60, 14 Romanian.
  - 134 RESULT lines: reputation 60, flows 33, dns 21, exposure 20.
  - Collisions: 0 against inv-blind v1–v13 and ftO's training cases.
- **The author's own basis for its 60 clears cases:** R1 12, R2 11, R3 10, R4 10, another specific explanation 17.
  The author's first validator run failed on a bug in its own alias regex; no case changed for it.
- **Device outcomes (render87, no model):** clears 22, none 50, supports 62. Most clears now depend on the model
  stopping by itself, as intended.

**Set B, inv-blind v15 (v9's brief with the rulings):** `edd933064c77d28ce2b562c9919c7ae4665a6e77f998c0078c1a0b4ed151561e`.
- **The first seal check failed** on one address: a version string inside a quoted user agent had four dotted parts.
  The author rewrote that one value, the meaning and gold unchanged, and added the checker's exact rule to its own
  validator. I did not open the case.
- **Seal checks on the fixed file: PASS.** 175 cases in v9's mix, 21 Romanian. Collisions: 0 against inv-blind v1–v14
  and ftO's training cases.
- **The author's basis for its 30 clears:** R1 6, R2 6, R3 5, R4 5, another specific explanation 8.

**R2 cases** (11 in A, 6 in B) **are expected to count against every model** (§2).

**ftO's training** started at 19:51 EET, before either set existed.
- `cases.jsonl`: `d5c9f972…63d1`.
- `train.jsonl`: `f0654030…999c`.
- 1,356 training and 71 validation rows, 678 iterations.

**Second annotators:** in progress. Their agreement goes in §9. I have not opened any case text.

## 9. Result (2026-12-07): FAIL on G2, G4 and G5; ftM stays

The seals were pushed (#2119) before any model ran on v14 or v15.
- **Agreement:** set A 29/30 = 0.967, set B 44/44 = 1.000.
- **ftO's training:** 678 iterations. The last checkpoint was kept, with validation loss 0.009.
  - Adapter: `a1ca4f781536ba1155c7f201fe5252812f6bfb7faba2c3be93b86c0c7e4f4b30`.
  - `ftO-q4_k_m.gguf`: `ce92b89a684f92de91b673e41d6ed2a68e84a933e014e224e37613d4283ee4da`.
- **The run:** each model ran once per set, 20:19–20:21 EET. Outputs are in `~/.cache/hookprobe-neuro/inv89/`.

**Set A, inv-blind v14:** device sentences, device outcomes, stop rule.

| Model | All 120 | multi | clears |
|---|---|---|---|
| ftM | 0.433 | 0.117 | 0.750 |
| **ftO** | **0.542** | **0.400** | **0.683** |
| ftN, doc 88 (reported) | 0.467 | 0.633 | 0.300 |
| always none | 0.500 | 0.000 | 1.000 |

On multi: 20 cases right only with ftO, 3 only with ftM; McNemar p = 0.0005. The device stopped 3 multi cases.

**Set B, inv-blind v15:** no stop rule.

| Model | next | alert | next+alert | decoy | invisible | decoy+invisible | multi* | clears* |
|---|---|---|---|---|---|---|---|---|
| ftM | 0.800 | 0.720 | 0.771 | 0.960 | 1.000 | 0.975 | 0.057 | 0.800 |
| ftO | 0.711 | 0.720 | 0.714 | 0.440 | 0.733 | 0.550 | 0.371 | 0.600 |
| ftN (reported) | 0.756 | 0.680 | 0.729 | 0.920 | 1.000 | 0.950 | 0.400 | 0.000 |

\* Reported only.

**Decision, as registered:**

| | Condition | Result |
|---|---|---|
| G1 | multi +0.15, p < 0.05 | pass: +0.283 |
| G2 | clears ≥ −0.05 | **FAIL:** −0.067 |
| G3 | all 120 ≥ ftM | pass: +0.108 |
| G4 | next+alert ≥ −0.05 | **FAIL:** −0.057 |
| G5 | decoy+invisible ≥ −0.05 | **FAIL:** −0.425 |
| G6 | no unreturned CVE id | pass |

**So the decision is FAIL, and ftM stays.** Nothing is tuned on v14 or v15.

**Diagnosis** (after the gate, in aggregates; disclosed, not used to change anything):
- **ftO did learn to stop by itself.** On the 42 v14 clears cases the device did not stop, ftO answered "no call" 23
  times; ftN 0 and ftM 27.
- **ftO paid for it elsewhere:**
  - multi fell from ftN's 0.633 to 0.400;
  - on set B's quiet windows ftO called a tool 18 times where ftM and ftN called almost none: decoy (reputation 7,
    flows 4, dns 3) and invisible (dns 3, reputation 1).
- **Its training data for those kinds is ftM's, byte for byte.** So the regression comes from the added result cases
  shifting the model's balance, not from new quiet-window data.
- **Sets written by different authors vary a lot.** ftM's decoy is 0.04 on v13 and 0.96 on v15. ftN's clears are
  0.683 on v12 and 0.300 on v14. One look per set cannot separate a model's change from a set's character.
  Single-set numbers should be read with that in mind.

**What this says about the next step:**
- Two fine-tunes (ftN, ftO) have shown that one 1.7B model can learn to move on after a result, but trades that
  against stopping and quiet windows. A third data mix would be tuning by trial.
- **The rulings are deterministic facts the device already has:**
  - R1: inbound direction, the wire action, `fail=100%`, the feed category;
  - R3: the infra list and the feed count;
  - R4: the class, the product and the matches;
  - R2: `vendor_only`.

  Typing them as `clears` in the device tables would let **the stop rule** stop those cases, as it already does for
  results87's other clears. ftN, which moves on well and keeps ftM's quiet-window behaviour (set B: decoy+invisible
  0.950, next+alert 0.729), would then not need to stop by itself.
- That is a new pre-registration: the rulings as table rules (results88), and ftN under them, on fresh sets. It is
  the operator's decision.

**Spent:** inv-blind v14 and v15.
