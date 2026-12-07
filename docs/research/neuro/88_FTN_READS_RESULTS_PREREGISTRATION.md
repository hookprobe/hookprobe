# 88. ftN: one investigation model that reads the device's results (pre-registration)

Status: pre-registered 2026-12-07, before ftN is trained and before inv-blind v12 and v13 exist. The operator's go was
"Yes, pre-register it", in answer to "Should I pre-register a study to teach ftM to read tool results?".

## 1. Why

Doc 87 passed: the device's result tables type outcomes as well as an independent labeller does. But **ftM is weak after
a result whatever the wording.**
- On cases that must move on (multi), ftM scores 0.183 with device sentences and 0.200 with author sentences.
- The whole system beats "never call a tool" (0.500) by only 0.058, and the stop rule does that work.

**What was already tried, and why this is different:**

| Doc | What was tried | Outcome |
|---|---|---|
| 49 | Continued training on top of ftM | multi up, first check down every time |
| 51 | Continued training on top of ftM | multi up, first check down every time |
| 54 | Continued training on top of ftM | multi up, first check down every time |
| 51 | Varied wording | failed |
| 86 | Varied wording | failed |
| 55 | Routing by turn without the stop rule | failed |
| 81 | A closed set | failed |
| 84 | Split model | failed |

Doc 54 noted that "multi-step training itself costs the first check" is confounded, not established. Never tried:
- **one model trained from the base student on everything at once**, with ftM's own recipe;
- the first-check data held **exactly** at ftM's;
- the result-following cases written **in the device's exact wording** (results87), with doc 54's corrected targets;
- **neutral results** (not listed, nothing new, no baseline) in training. No generator ever had them, yet every blind
  brief since v10 asks for them.

## 2. ftN: data and recipe (`gen_inv88.py`, `d88_chain.sh`)

**Data.**
- **Part 1: ftM's own no-RESULT cases, byte for byte.** That is every `next`, `alert`, `decoy` and `invisible` case of
  `w/mixM/inv4_cases.jsonl`, the file ftM was trained on (pinned below): 627 cases (next 213, alert 157, decoy 165,
  invisible 92). ftM's v4 multi/clears cases are dropped. They repeated a lookup and never proposed a policy (doc 49).
- **Part 2: 600 new result-following cases,** generated with seed 88. Every RESULT line is written by
  `results87.result` from typed facts drawn for the wanted outcome, so the wording is exactly what the device writes.
  The kinds have weights 3 : 2 : 2.

  | Kind | Result shown | Gold |
  |---|---|---|
  | multi-sup | step 1 supports | the next *different* playbook tool on its own target (gen v7), half the time; otherwise a second supporting result and `propose_policy_change` (isolated or internet_only) on the device |
  | multi-neu (new) | step 1 is neutral | the next different playbook tool on its own target |
  | clears | step 1 clears | no call |

  A dry run of the generator, which wrote no training file, gave: multi-sup 259, multi-neu 176, clears 165. Multi gold
  tools: lookup_reputation 169, propose_policy_change 160, query_flows 57, lookup_exposure 28, query_dns 21.
- **Build.** `build_inv_sft.py` with `--valid 0.05 --seed 88`. It uses the same prompt format as evaluation, and no
  target contains a CVE id.

**Recipe: ftM's, unchanged (doc 44, `mixM_chain.sh`).**
- From the base Qwen3-1.7B student (`w/models/student17`), not from ftM.
- `mlx_lm.lora` LoRA with rank 16, scale 20, dropout 0, on all layers.
- LR 1e-4, batch 4, sequence length 2048, `--mask-prompt --grad-checkpoint`.
- 2 epochs: iterations = (N × 2 + 3) / 4.
- Validation every 50 steps; the checkpoint with the lowest validation loss is kept. No other selection.

**Export.** `export_gguf.sh` goes from bf16 to Q4_K_M, the same path as ftM's Q4_K_M (doc 59). The result is
`models/ftN-q4_k_m.gguf`.

**Training starts as soon as this doc is pushed.** It needs no set. No v12 or v13 case can influence it, because
neither set exists yet.

## 3. The sets (fresh, sealed; I open no case text)

**Set A: inv-blind v12.** `data/inv-brief-v12.md` is v11's brief with only the title changed: 60 multi, 60 clears,
typed results.
- Same author, annotator and seal steps as doc 87 (`inv11_seal.py`).
- Evaluated in the DEV rendering (`render87.py`), with the device's outcomes and the stop rule.
- No outcome labeller: both arms use the device's own outcomes.

**Set B: inv-blind v13.** `data/inv-brief-v13.md` is v9's brief (doc 81's set) with only the title changed:

| next | multi | clears | decoy | invisible | alert | total | Romanian |
|---|---|---|---|---|---|---|---|
| 45 | 35 | 30 | 25 | 15 | 25 | 175 | about 12% |

- The annotator brief is v9's. The seal is `inv_seal.py` with `INV_SET=v3`.
- Only the no-RESULT kinds are gated. Its multi/clears use author sentences with no typed outcome and are reported.

**Each set has:**
- a fresh author with the brief alone;
- a fresh second annotator on a stratified sample (agreement below 0.75 voids the run);
- seal checks with collisions against inv-blind v1–v11, against the other new set, and against ftN's training cases.

Both SHA-256 values are added here before any model runs on them.

## 4. Run

The chain waits for both seals, both agreements and a go flag, which is set once the seal commit is pushed.
- It re-checks the seals and renders set A.
- It runs ftM Q4_K_M and ftN Q4_K_M once each on A (DEV) and on B.
- Protocol: llama-server b12477, `--jinja`, `inv_eval.py`, guard A (doc 81's).

## 5. Decision (one look; `gate88.py`)

| | Set | Condition |
|---|---|---|
| G1 | A | multi: ftN ≥ ftM + 0.15 **and** exact McNemar on the 60 multi cases p < 0.05 |
| G2 | A | clears: ftN ≥ ftM − 0.05 |
| G3 | A | all 120: ftN ≥ ftM |
| G4 | B | next + alert (70): ftN ≥ ftM − 0.05 |
| G5 | B | decoy + invisible (40): ftN ≥ ftM − 0.05 |
| G6 | A + B | no CVE id in any ftN answer that its context did not supply |

**VOID** if either annotator agreement is below 0.75.

**PASS = G1–G6.** ftN may replace ftM as the one investigation model, after the Conductor's own device checks:
- size, speed and memory on the CM5;
- the answer automaton.

It is the same architecture, size and quantization as ftM.

**FAIL.** ftM stays. Nothing is tuned on v12 or v13.

**Reported, not gated:**
- every kind on both sets;
- set B's multi/clears, with author sentences and no stop rule;
- always-none on A;
- ftN's training and validation loss, and the chosen checkpoint.

## 6. Limits

- **Several things change at once** between ftM and ftN: new result-following data, device wording, v7 targets,
  neutral results, and joint training. That is deliberate: this is a product gate (can one model replace ftM?), not
  a test of a mechanism. A PASS does not say which change mattered.
- **Training wording equals the device's wording,** so set A's DEV form is in-distribution for wording. That is the
  real deployment. Set B's multi/clears, with author sentences, show the out-of-wording case and are reported.
- **The training targets are the playbooks' order.** Blind authors may defend other next checks; their golds list
  every answer they accept.
- **Exposure appears rarely in training results** (about 9 lines in the dry run), because few playbooks start with it.
- **Exposure results carry KEV CVE ids in the context,** as on the device. Targets never do.

## 7. Pinned (SHA-256)

- `tools/neuro-research/gen_inv88.py`: `edbcc859af17312d71642f14c3c00a4d0545f691e2c7091130acb6d6dead4979`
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
- `tools/neuro-research/gate88.py`: `7b8bfd101412e813adad14ca74c5b4d0e258548d67a82d0c75c12e2f58d2d497`
- `tools/neuro-research/d88_chain.sh`: `a5b645fe7a590bef9c0ab1ba8abdfa3941bd11b302d7ec6b10342d128f6bc998`
- `docs/research/neuro/data/playbooks.json`: `3af93faa889b0d1947ef7795ca423204eb98e8756051d66d38906bedb42b2ff1`
- `docs/research/neuro/data/entry-paths.json`: `3f9424c04c54e95ce663f18345ee67299bfda2062aec399552a2eafaa8d19db6`
- `docs/research/neuro/data/inv-brief-v12.md`: `5c1ad5e57819a173cf75c40b39fe3793fd7c30e15ba52ca13b353680eee8877e`
- `docs/research/neuro/data/inv-brief-v13.md`: `8a0a1d705bd17dc3e5c9797e460378d337a266d2299f41ad31b8de9fe9eb1bc6`
- `~/.cache/hookprobe-neuro/w/mixM/inv4_cases.jsonl` (ftM's training cases): `1af6caac4c26a6fccf3841002f8a48040212c3aa30980a9e4813b27d392f43de`
- `ftM-q4_k_m.gguf`: `c4e9d5f34f05883ab9bc95902c668593ab8de9e819b9bc4f545acd7e2b113281`
- `llama-server` b12477: `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13`

**Disclosed:**
- The generator was dry-run once, with the same seed, to check the counts above; its output was in the scratchpad and is
  not used.
- The gate was dry-run on four hand-written cases to check its arithmetic.
- No model ran.

## 8. Seal (2026-12-07, before any model has seen v12 or v13)

**Set A, inv-blind v12 (typed):** `f1a7cb7bf61328bb8f44ffe9eaec25f420ac13e158798cb5d03618f899f85976`.
- The author reported hand-writing every case in its own directory, with no repo access and no network. Its
  validator's first run failed once, on a marker the author had placed on a quoted value without a trigger word. The
  author removed the marker.
- **Seal checks: PASS.**
  - 120 cases: multi 60, clears 60, 14 Romanian.
  - 157 RESULT lines: reputation 59, flows 49, exposure 27, dns 22.
  - 83 cases have one result and 37 have two.
- **Collisions: 0** against inv-blind v1–v11 and ftN's training cases (`w/mixN/cases.jsonl`).
- **Device outcomes (render87, no model):** clears 51, none 51, supports 55.
- **The author typed 14 clears results as exposure.** The device never types exposure as `clears` (doc 86's rule), so
  those cases depend on the model's own answer. This is disclosed, not changed.
- **Second annotator:** 30/30 = 1.000.

**Set B, inv-blind v13 (v9's brief):** `0125e51441549ce3b39bdecf49b5fa96ed9104b4f6f770d4c6634173e722616e`.
- The author reported hand-writing every case, with no repo access and no network. The validator passed.
- **Seal checks: PASS.** 175 cases: next 45, multi 35, clears 30, decoy 25, invisible 15, alert 25; 21 Romanian.
- **Collisions: 0** against inv-blind v1–v12 and ftN's training cases.
- **Second annotator:** a 44-case sample, in progress. Its agreement goes in §9. Below 0.75 voids the run.

ftN's training started at 19:13 EET, before either set existed. Its data hashes are in the chain log:
- `cases.jsonl`: `09ee6488…0a88`;
- `train.jsonl`: `8cd7bf46…d9d3`;
- 1,166 training and 61 validation rows, 583 iterations.

I have not opened any case text.

## 9. Result (2026-12-07): FAIL on G2; ftM stays

The seals were pushed before any model ran on v12 or v13.
- **Agreement:** set A 30/30 = 1.000, set B 43/44 = 0.977. The set B disagreement was not adjudicated, because the file
  was sealed.
- **ftN's training:** 583 iterations. The checkpoint at step 400 was kept, with validation loss 0.007; it started at
  0.391 at step 50.
  - Adapter: `c38a0548f451049dc0cc7dfacc3322178056fe6ae6071f34fecfab22ec13a15c`.
  - `ftN-q4_k_m.gguf`: `08f24ea9b002586acba6df258bebb0aef05e840c03c6bcc6a53960bce3cb3a4b`.
- **The run:** each model ran once per set, 19:35–19:36 EET. Outputs are in `~/.cache/hookprobe-neuro/inv88/`.

**Set A, inv-blind v12:** device sentences, device outcomes, stop rule.

| Model | All 120 | multi | clears |
|---|---|---|---|
| ftM | 0.533 | 0.267 | 0.800 |
| **ftN** | **0.700** | **0.717** | **0.683** |
| always none | 0.500 | 0.000 | 1.000 |

On multi: 27 cases right only with ftN, 0 only with ftM; McNemar p < 0.0001. The device stopped 2 multi cases.

**Set B, inv-blind v13:** no stop rule.

| Model | next | alert | next+alert | decoy | invisible | decoy+invisible | multi* | clears* |
|---|---|---|---|---|---|---|---|---|
| ftM | 0.800 | 0.720 | 0.771 | 0.040 | 0.600 | 0.250 | 0.200 | 0.667 |
| ftN | 0.800 | 0.680 | 0.757 | 0.360 | 0.933 | 0.575 | 0.571 | 0.000 |

\* Reported only: author sentences, no typed outcomes.

**Decision, as registered:**

| | Condition | Result |
|---|---|---|
| G1 | multi +0.15, p < 0.05 | **pass:** +0.450 |
| G2 | clears ≥ −0.05 | **FAIL:** −0.117 |
| G3 | all 120 ≥ ftM | pass: +0.167 |
| G4 | next+alert ≥ −0.05 | pass: −0.014 |
| G5 | decoy+invisible ≥ −0.05 | pass: +0.325 |
| G6 | no unreturned CVE id | pass |

**So the decision is FAIL, and ftM stays.** Nothing is tuned on v12 or v13.

**Why G2 failed** (diagnosis after the gate, in aggregates; disclosed, not used to change anything):
- **ftN never stops on its own after a result.** Of v12's 60 clears cases, the device's outcomes stopped 41. On the
  other 19, ftM answered "no call" 7 times and ftN 0 times.
  - Those 19 are author-written explanations that the device's tables do not type `clears`: reputation 8, DNS 6,
    exposure 4, exposure plus reputation 1. Exposure never clears by rule.
  - On set B's clears (author sentences, no stop rule), ftN called a tool in all 30; ftM stopped in 20.
- **The cause is the training data.** Every training `clears` case carried a sentence that results87 itself types
  `clears`, which the stop rule ends anyway. So ftN learned "after a result, call the next tool". It never saw an
  explanation that it had to recognise by itself.

**What the result shows beyond the gate:**
- **ftN reads results.** On multi it gains 0.45 on device sentences and 0.37 on author sentences. That is the first
  investigator to clearly beat "never call a tool" on result cases: 0.700 against 0.500 on set A.
- **The first check is held:** next+alert −0.014.
- **The quiet cases improve:** decoy 0.36 against 0.04, invisible 0.93 against 0.60.
- **The one weakness is stopping without a typed `clears`.** It is exactly measured here, and a fix would need a fresh
  pre-registration and fresh sets: training clears cases whose explanation the device does not type, and an operator
  ruling on which explanations count.

**Spent:** inv-blind v12 and v13.
