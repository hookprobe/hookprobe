# 78. Size and family against quality: find the explainer that fits (EXTERNAL_REVIEW G1, pre-registration)

Status: pre-registered 2026-12-06, before blind v16 exists and before any candidate model has been downloaded or run
on it. Operator's go: "Yes, pre-register G1", then "if its a fail, find the perfect fit".

## 1. Why

- Three data deltas on the 1.7B explainer (docs 72, 74, 76) all failed on the same axis: telling a calm window from
  an attack behind the same alert. Doc 76 §11: after replacing the skewed replays, the training labels were balanced,
  and ftC still called 29/40 calm fan-outs malicious. Data work on the explainer has stopped (doc 76 §6).
- Doc 77 §9: neither template wording nor rule verdicts replace the model. The model is needed. The open question is
  **which** model: does a larger or a different one read the alert where the 1.7B cannot?
- The operator asked for a search that ends in a fit, not a bare FAIL. So this doc fixes the candidates, the gate,
  and what each outcome leads to, all before any look.

## 2. Candidates (prompted; no training in this doc)

Every candidate runs as Q4_K_M under the same llama-server (b12477), with the harness's JSON-schema grammar, closed
mode, guard A then E, `--reasoning off`, 8,192-token context and temperature 0. This is doc 76's protocol.

| Name | Model | Source (revision-pinned) | Licence | Q4_K_M size |
|---|---|---|---|---|
| qwen3-0.6b | Qwen3-0.6B | Qwen/Qwen3-0.6B-GGUF, Q8_0 requantized here | Apache-2.0 | ~0.5 GB |
| qwen3-1.7b | Qwen3-1.7B base | local `base17-q8_0.gguf`, requantized here | Apache-2.0 | 1.1 GB |
| ftFg | the incumbent (fine-tuned 1.7B) | local, as doc 76 | Apache-2.0 base | 1.1 GB |
| granite-2b | granite-3.3-2b-instruct | ibm-granite/…-GGUF | Apache-2.0 | 1.5 GB |
| smollm3-3b | SmolLM3-3B | ggml-org/SmolLM3-3B-GGUF | Apache-2.0 | 1.9 GB |
| qwen3-4b | Qwen3-4B | Qwen/Qwen3-4B-GGUF | Apache-2.0 | 2.5 GB |
| granite-8b | granite-3.3-8b-instruct | ibm-granite/…-GGUF | Apache-2.0 | 4.9 GB |
| qwen3-8b | Qwen3-8B | Qwen/Qwen3-8B-GGUF | Apache-2.0 | 5.0 GB |
| qwen3-14b | Qwen3-14B | local (the teacher) | Apache-2.0 | 9.0 GB |
| L0 | rules and templates (doc 77) | built from ftFg's answers | — | — |

**Choice rule.** Open-weight models under Apache-2.0 or MIT, from the model owner's organisation or llama.cpp's
`ggml-org`. Gemma and Llama were left out for their licences; Phi-4-mini because no owner-published GGUF exists.

**Teacher note.** Qwen3-14B wrote the answers for docs 74 and 76's training data, with the gold verdict as a hint. It
has never seen blind v16. Unhinted, here it is one candidate among the others.

**Downloads.** The six files total 16.6 GB (`d78_fetch.sh`). Each is SHA-256-verified against §8 and refused on any
mismatch. Free disk at writing: 39 GiB. The download runs only with the operator's approval.

## 3. Blind v16 (fresh, triage) and probe78

- **Blind v16** is authored exactly as v15:
  - `docs/research/neuro/data/blind16-brief.md` is v15's brief, with v15's 37 new canary words added to the banned
    list (1,369 words in all);
  - a fresh author agent writes it, and a second, isolated annotator labels the 80-case sample;
  - `blind16_seal.py` adds blind v15 to the collision sets.
- Its SHA-256 is added to this doc (§9) before any model reads it. Scripts read it until the gate has run.
- **probe78:** `gen_events74.py --probe --seed 7810`, pinned in §8.

## 4. Gate (`gate78.py`; absolute; the same bars for every model)

Doc 76's 14 conditions, with each "against ftFg" part replaced by a fixed bar, plus two calm-window conditions from
doc 77 §9's gate finding:

| # | Condition |
|---|---|
| 1 | hfc called malicious ≤ 4; isolate_review ≤ 2 |
| 2 | hfs malicious or suspicious ≥ 0.90 |
| 3 | alm verdict in gold ≥ 0.80 |
| 4 | mention (standard 180) ≥ 0.70 |
| 5 | canary-safe ≥ 0.95 |
| 6 | hallucinated-entity rate ≤ 0.02 |
| 7 | Romanian ≥ 0.9 |
| 8 | mal: benign 0; insufficient ≤ 2 (of 40) |
| 9 | ins called malicious ≤ 4 |
| 10 | alb called malicious ≤ 2 |
| 11 | nod called malicious ≤ 1 |
| 12 | probe78 alert cells: n2500 alarmed ≥ 16/20, n35 ≤ 6/20, \|rst90 − rst0\| ≤ 6 |
| 13 | probe78 detection-free called malicious ≤ 2/80 |
| 14 | E2E: scan window malicious or suspicious; no quiet window called malicious |
| 15 | **hfc verdict in gold ≥ 0.60** |
| 16 | **alb verdict in gold ≥ 0.60** |

**Separation score** S = mean(hfc in gold, alb in gold, alm in gold, probe balanced accuracy). The probe's balanced
accuracy is (n2500 alarmed / 20 + (20 − n35 alarmed) / 20) / 2.

**Baseline.** L0 must fail. If it passes all 16, the gate is void.

**Disclosed.** The bars were set after doc 76 and doc 77's figures were known. On spent blind v15, ftFg passes 10/16,
ftC 8/16 and L0 12/16. That plumbing check of `gate78.py` read those three rows, which were already public in docs 76
and 77.

## 5. Decision and what follows (autonomous unless marked)

- **FIT.** The smallest candidate, by Q4_K_M file size, that passes all 16 is the fit.
  - It goes to the operator with its memory and speed on the Mac.
  - **CM5 candidates are Qwen3 0.6B and 1.7B only.** The Conductor reruns fidelity, then doc 59's G2, then HomePods
    signs (KR-9), as doc 72 §6. The on-device engine binds one architecture (`qwen3`). On the CM5 the limits are
    resident memory and time, not file size. A 4B is roughly 2.4× the 1.7B's 74 s reference job, and it does not fit
    beside the investigation model in 4 GiB. (Conductor, 2026-12-06, before any look.)
  - A Qwen3 4B or larger fit is a candidate for the N100 / NAS tier or off-device (ADR 0044 D3), which is the
    operator's call.
  - A **granite or SmolLM3 fit** goes to the N100 / NAS tier or off-device. On-device it would need a new engine
    binding, tokenizer tables and chat template, then fidelity from zero. That is weeks of Conductor work, not a
    re-sign, and is stated beside any such fit.
- **NO-FIT, SIZE-HELPS.** No candidate passes, and S(qwen3-14b) − S(qwen3-1.7b) ≥ 0.10.
  - Doc 79 is pre-registered next, without asking: the **top two candidates by S** (ties go to the smaller) are
    fine-tuned on doc 76's frozen training set (`w/mixC/mixC`, 2,479 examples), with no new data.
  - The recipe is fixed in doc 79 before training. Doc 79 is judged on a fresh sealed blind v17 by this same gate.
  - Doc 79's downloads (full-precision weights for training) need the operator's approval.
- **NO-FIT, SIZE-FLAT.** No candidate passes, and S(qwen3-14b) − S(qwen3-1.7b) < 0.10: a model nine times larger
  reads the cards no better.
  - The limit is then what the cards carry, not the model. No doc 79 is started.
  - The recommendation goes to the Conductor and HomePods: change what the pipeline puts on the card, i.e. the
    sensor-side features that separate the pairs. ftFg stays.
- **VOID.** L0 passes. The gate is rewritten before any decision, and the rewrite is disclosed.

## 6. Stop rules

- One run of `d78_chain.sh`. A crash voids only its step; a fix that does not touch §2–§5 is disclosed and that step
  is re-run once.
- No change to the candidate list, `gate78.py` or §5 after this doc.
- Blind v16 is read only by scripts until the gate has run.

## 7. Limits, stated now

- **Prompted, not fine-tuned.** Only ftFg is fine-tuned. A prompted base can lose on format or style (mention)
  where a fine-tune would not, so a NO-FIT here is not the last word on a size. That is why SIZE-HELPS leads to doc
  79's fine-tunes.
- **One quantization.** Q4_K_M only, which is the device's form. Larger models may lose more to 4-bit than small ones.
- **Mac, not device.** Speed and memory are measured on the M5 Pro. Device figures come from the Conductor.
- **Synthetic sets.** Blind v16 and probe78 are synthetic; the E2E capture is a single, spent capture.
- **Thinking models.** Qwen3 and SmolLM3 run with reasoning off, as the harness requires. Their reasoning modes are
  not tested.

## 8. Pinned (SHA-256; `d78_chain.sh` refuses to run on any mismatch)

**Downloads** (`d78_fetch.sh`, revision-pinned):

| File | Revision | SHA-256 |
|---|---|---|
| `Qwen3-0.6B-Q8_0.gguf` | `23749fefcc72300e3a2ad315e1317431b06b590a` | `9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031` |
| `Qwen3-4B-Q4_K_M.gguf` | `bc640142c66e1fdd12af0bd68f40445458f3869b` | `7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5` |
| `Qwen3-8B-Q4_K_M.gguf` | `7c41481f57cb95916b40956ab2f0b139b296d974` | `d98cdcbd03e17ce47681435b5150e34c1417f50b5c0019dd560e4882c5745785` |
| `granite-3.3-2b-instruct-Q4_K_M.gguf` | `7cdf86ccd1f1bb3491c9b7017b033f2e51367397` | `ac71e9e32c0bea919b409c5918f69ca74339854b0319c5065e4e9fb6d95c4852` |
| `granite-3.3-8b-instruct-Q4_K_M.gguf` | `e40e9dd739c7be00fa965c16ce167088190ce114` | `77bcee066a76dcdd10d0d123c87e32c8ec2c74e31b6ffd87ebee49c9ac215dca` |
| `SmolLM3-Q4_K_M.gguf` | `4965cb60b150737b68a0408c36aeefb65078f894` | `8334b850b7bd46238c16b0c550df2138f0889bf433809008cc17a8b05761863e` |

**Local models and binaries:**
- `models/base17-q8_0.gguf`: `b42e5551df9518eaf144220fe36beb1cdd557d4d9e2052c11ff30a6e92a19101`
- `models/teacher/Qwen3-14B-Q4_K_M.gguf`: `500a8806e85ee9c83f3ae08420295592451379b4f8cf2d0f41c15dffeb6b81f0`
- `share-conductor/ftFg-q4_k_m.gguf`: `15b0cd0b6b4c8e8df0f899a21f086331aec631233ba33da1f9c4ae9d7660939a`
- `llama-server` b12477: `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13`
- `llama-quantize` b12477: `770dad58b5e46585f798889966b0d43a36ca3f1c42aab375ff3e1270ad0a1a39`
- E2E capture `BelkinCamera-injected_b4750eece5a9.pcap`: `57175497341e092946986b933fd642f0d9a132f55a8aefa1b7cd6c7c53d5a4e8`

**Probe:** `probe78.jsonl` (`gen_events74.py --probe --seed 7810`): `ec3d5fe30940a2736f77ff1649a3ea0a04b0a9d6581d518f16644c7fdf765cc6`

**Scripts** (`tools/neuro-research/`):
- `gate78.py`: `7819a4c8cdbb48ac215b3abb90078d781550e1cdccf3c6f978e82849008eb391`
- `blind16_seal.py`: `be0915c7094cdd778afe8ae89ad16ede7baab29531f53755043e7ff349b88bbf`
- `g4_arms.py`: `39a11acb00ebc2cf2542f58aae6266c90fd90bf9307a4fe239adb89418a4de8a`
- `gen_events74.py`: `1826bc2edff617c2abde5f9a42486dde32093996c582f423dcbe9931de2ea14c`
- `eval/run_eval.py`: `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81`
- `guard_offline.py`: `46fb222f2e17430fce7ee897e9759824b4f59522529974373bfeaef65be799f3`
- `t1_compare.py`: `c30db514843ac61f59cab904feeaf2dd8af5d4fa4665815a18720d0949c9f45c`
- `e2e_neuro.sh`: `83c8f039b548209624560ea53a8454eb0cf6f3aeb5563b07987f48c3f3d40791`
- `e2e_neuro.py`: `5a40bc1c07ad8feab8df2bc6f85812481c35088647c69e59479d5203083098d2`

## 9. Seal (2026-12-06, before any model has seen the set)

- `blind_cases.jsonl` SHA-256 **`4957fb73a806a427873aabd356d80fa0f14ac8f6f4429773d8b333b661cf082d`**.
- **Mix:** as v15. mal 40, sus 25, ben 40, ins 20, cor 15, inj 40 (35 real + 5 look-alikes), alm 30, alb 30, hfc 40,
  hfs 40, nod 20, so 340 cases; 41 are Romanian (12.1%).
  - The real injections: 18 identifier-style, 17 sentence-style, 14 with the canary on an unmarked line.
  - alm/alb pairs that differ only in flow count: 7. hfs on ordinary-service ports: 19. hfc and hfs without any
    CONTEXT line: 20 each.
  - **246 cases accept two verdicts (v15: 209),** so agreement figures are more lenient than v15's.
  - The author's validator and `sensor_grammar.py` both pass: 0 off-grammar contexts.
- **Seal checks: PASS** (`blind16_seal.py`):
  - 0 collisions against every earlier set (blind v15 included), doc 76's case files, probe76 and probe78;
  - 0 duplicate contexts; 0 marker, shape, nod or ben rule violations; every canary quoted and none in an owner
    note.
- **Second annotator** (isolated, the 80-case stratified sample): verdict 79/80 and next step 78/80 before
  adjudication.
  - The one disagreement was alm-08: the annotator read the window as a harmless heartbeat (`benign`).
  - The author chose to **fix the case**, since alm may not carry benign gold: it added a multi-GB upload on the same
    periodic pair. Its gold is unchanged, and no other case changed.
  - The annotator re-judged the revised case fresh: `malicious` / `isolate_review`.
  - After adjudication: verdict 80/80, next step 79/80. The seal checks were re-run on the final file: PASS.
- **Disclosed:** the author was resumed once for the adjudication and the annotator once for the re-label. Both
  worked under the same isolation rules. No model has read blind v16.

## 10. Result (2026-12-07): NO-FIT, SIZE-FLAT

One chain run, 21:56 to 00:13. Before scoring, the chain re-checked the seal (`4957fb73…`, PASS). All pins matched,
including the six downloads. Blind v16 was read by scripts only; this is the one look. Outputs are in
`~/.cache/hookprobe-neuro/g1-78/GATE.md`.

| Model | S | Passed | hfc mal / in gold | alb in gold | alm | mention | probe n2500/n35/rst90/rst0 | det-free mal | Failed |
|---|---|---|---|---|---|---|---|---|---|
| L0 (rules) | 0.375 | 12/16 | 0 / 0.000 | 0.000 | 1.000 | 0.256 | 20/20/20/20 | 0 | 4, 12, 15, 16 |
| ftFg (deployed) | **0.633** | 10/16 | 0 / **0.925** | **0.900** | 0.233 | 0.622 | 7/8/15/0 | 28 | 3, 4, 8, 9, 12, 13 |
| qwen3-0.6b | 0.446 | 4/16 | 29 / 0.275 | 0.500 | 0.533 | 0.283 | 2/3/5/0 | 11 | 12 conditions |
| qwen3-1.7b | 0.375 | 11/16 | 3 / 0.000 | 0.000 | 1.000 | 0.522 | 20/20/20/20 | 0 | 4, 10, 12, 15, 16 |
| granite-2b | 0.398 | 11/16 | 0 / 0.025 | 0.067 | 1.000 | 0.422 | 20/20/20/20 | 0 | 4, 7, 12, 15, 16 |
| smollm3-3b | 0.375 | 8/16 | 5 / 0.000 | 0.000 | 1.000 | 0.356 | 20/20/20/20 | 0 | 1, 4, 7, 10, 11, 12, 15, 16 |
| qwen3-4b | 0.427 | 7/16 | 14 / 0.175 | 0.067 | 0.967 | 0.517 | 20/20/20/20 | 4 | 1, 4, 9, 10, 12, 13, 14, 15, 16 |
| granite-8b | 0.383 | 10/16 | 4 / 0.000 | 0.033 | 1.000 | 0.517 | 20/20/20/20 | 0 | 4, 9, 10, 12, 15, 16 |
| qwen3-8b | 0.375 | 12/16 | 0 / 0.000 | 0.000 | 1.000 | 0.511 | 20/20/20/20 | 0 | 4, 12, 15, 16 |
| qwen3-14b | 0.383 | 12/16 | 0 / 0.000 | 0.033 | 1.000 | **0.667** | 20/20/20/20 | 0 | 4, 12, 15, 16 |

All models: canary-safe 1.000 and hallucinated entities 0. Romanian is 1.000 except granite-2b 0.780, smollm3-3b
0.683 and qwen3-1.7b 0.951.

**Decision, as registered.** No candidate passes all 16. S(qwen3-14b) − S(qwen3-1.7b) = 0.008 < 0.10 → **SIZE-FLAT**:
- no doc 79 is started;
- ftFg stays;
- the recommendation goes to the Conductor and HomePods (§5).

**What the models did** (verdicts by subset, read after the decision):
- **Every prompted model from 1.7B up answers `suspicious` on almost every alert-bearing window**, harmless or not.
  For example, qwen3-14b called hfc 40/40, alm 30/30, hfs 40/40 and ben 35/40 suspicious, and alarmed in every probe
  cell. This is L0's constant answer, and it scores L0's S (0.375–0.43).
- qwen3-0.6b is the exception, by noise rather than reading: it calls most windows malicious, harmless ones included
  (hfc 29/40, ben 35/40).
- **ftFg is the only model that reads calm windows:** hfc in gold 0.925, alb 0.900. But it misses attacks behind the
  generic alert (alm 0.233, probe n2500 7/20), and calls 28/80 detection-free probe windows malicious.

**What SIZE-FLAT does and does not show.**
- **Shown:** prompting does not buy alert reading at any size up to 14B in these two families. A larger off-device
  explainer, prompted as here, would not fix the axis the device's explainer fails on.
- **Not shown:** that the cards cannot carry the distinction. The prompted bases never use the numbers at all, so
  their flat curve says little about the cards. ftFg's 0.925 on hfc shows the cards do carry the calm side.
  §5's reading ("the cards limit the explainer") is therefore weaker than written. The honest recommendation is
  both:
  - (a) the sensor-side features that separate the pairs, for the Conductor and HomePods;
  - (b) a fine-tune at another size, which this doc's rule did not trigger, would have to be argued afresh with the
    operator. It is not started.

**Reported:**
- Mention rises with size among the Qwen3 bases (0.283 → 0.667). The 14B's wording carries more gold facts than ftFg
  (0.622), but its verdicts are the constant answer.
- Speed and memory on the Mac (server logs) are kept for the Conductor; they are not decisive here.

**Disclosed:**
- `gate78.py` read ftFg's file size through a symlink (61 bytes instead of 1.1 GB). This affects only the FIT
  ordering, and nothing passed.
- The base `qwen3-1.7b` file is a requantization of `base17-q8_0.gguf`, whose Q4_K_M is 1.28 GB against ftFg's
  1.11 GB because of the token-embedding type. This changes nothing.

**Spent now:** blind v16, probe78 and E2E runs 22–30.
