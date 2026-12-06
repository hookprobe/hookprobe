# 74: Training cases made by the device's own card builder (pre-registration, 2026-12-06)

> Pre-registration. Nothing in §2–§6 changes after the chain starts. It acts on doc 73's findings and its proposals
> 1–4. ftFg stays the explainer unless this passes and the operator adopts the result.

## 1. Why

Doc 73 found that no model reads the connection count, that ftA's verdict was a ratio threshold, and that training had
no detection-free windows and no `rst=` field. Checking further for this doc, the gap is wider than one field.

**Every earlier training and blind context is off the device's card grammar.** I wrote `cardgrammar74.py` from the
builder (`semantic_compression.rep_cards`, which the Conductor's `neuro-contract/src/cards.rs` mirrors bit for bit).
It agrees with the builder on all 600 builder-made contexts I generated and all 88 real E2E contexts (runs 14–17):
0 disagreements. On the earlier data:

| Set | Contexts | Off-grammar | Main reasons |
|---|---|---|---|
| E2E capture, runs 14–17 (real builder) | 88 | **0** | |
| T0 v3 replay (`rep`) | 1,400 | **1,400** | wrong REST line (all); hand-written card forms (903); `periodic` with cv ≥ 0.1 (413); DNS cards with no flag (406) |
| T0 v3 alert replay (`repa`) | 600 | **600** | the same |
| doc 72 `alt` twins | 600 | 583 | card forms; `fail=` on pair cards; `periodic` with cv ≥ 0.1 |
| doc 71 `fan` twins | 600 | 462 | the same, minus the pair-card `fail=` |
| blind v13 | 320 | **320** | REST line; `sni=`/`ua=`/`url=` fields; `rst=` below 50% (31) |

So the models were trained and tested on a card language the device never writes. In the real pipeline:
- `rst=` appears only when more than half of more than 20 flows reset, so a low reset share is never shown;
- `fail=` exists only on host fan-out lines;
- `out=` is always in GB, from 0.1 GB;
- `periodic` appears only when cv < 0.1;
- a small ordinary pair is not a card at all;
- the `REST` line has one fixed wording.

## 2. What changes

1. **The data (the one change to the model):** the delta's new cases are built from synthetic **events** by the
   device's builder, not written as card text (`gen_events74.py`). The context is made exactly as `e2e_neuro.py`
   makes it: optional L1 alert, then `rep_cards`, then `fill(512)`, then one closing REST line.
2. **The gate adds four conditions** (§5, 11–14): detection-free windows, a count probe, and the E2E capture.
3. **Blind v14 is written to the builder's grammar.** The seal rejects any off-grammar line, and a new subset `nod`
   holds 20 detection-free windows.
4. **Rule R0** (no detection, so `insufficient_evidence` / `observe` without the model) is **reported, not gated**,
   for both models. It is a pipeline proposal for the Conductor, not part of the model.

## 3. Data

| Component | Source | Size | Answers |
|---|---|---|---|
| **ev** (new) | `gen_events74.py --pairs 300 --quiet 150 --seed 7400` | 300 twin pairs + 150 quiet windows (749 after de-duplication in the dry run) | teacher Qwen3-14B, gold-hinted |
| rep | `gen_t0_v3.py --n 1400 --seed 7101` (as doc 72) | 1,400 | ftFg's own answers, kept when the scorer accepts all |
| repi | `--n 300 --seed 7102 --fams f_injection` | 300 | as rep |
| repa | `--n 600 --seed 7103 --l1-alert` (8 attack families) | 600 | as rep |

**ev twins.** Six kinds, 50 pairs each. A pair's twins share every random number and differ **only** in the decisive
quantity of their kind:

| Kind | Card | Attack twin | Calm twin | Shared nuisance factors (independent of the label) |
|---|---|---|---|---|
| login | `R->H:{22,23,3389,5900,8291}` | 400–3000 flows | 30–45 flows | reset share 0–100%, novelty, background |
| beacon | `H->R:{443,8443,80}` | periodic (gap 30–300 s, jitter ≤ 2%) | same flows at random times | reset share, novelty |
| upload | `H->R:443` | 5–60 GB out | 0.12–0.9 GB out | flows, reset share |
| dga | `H dns D` | ≥ 20 random names | 1–3 ordinary names | NXDOMAIN share 55–100% (so `nxdomain=` shows on both) |
| fanout | `H->*:port` | exploit/login port, 80–3000 hosts | ordinary service port, 50–400 hosts | fail share 0–100% |
| lanscan | `H->N` (LAN) | 20–600 ports | 1–3 ports | flows 30–200, reset share |

- **Alert or none.** Each pair carries the generic L1 alert (attached as `e2e_neuro.py` attaches it), or, 1 in 4, no
  detection. **Without a detection both twins are calm** (`insufficient_evidence` or `benign`, `observe`): the
  explainer is not a detector.
- **Quiet windows.** The E2E quiet shape: 1–5 LAN pairs, some with more than half resets, no detection; calm.
- **Labels.** Attack: `malicious` or `suspicious`, `isolate_review` or `investigate`. Calm: `insufficient_evidence`
  or `benign`, `observe`. The gold evidence is the decisive card (4 of 749 have none: slow calm beacons below the
  card threshold).
- **Dry run** (seed 7400, all forbid sets): 749 cases, 0 off-grammar, 0 collisions. Verdicts: attack 246, calm 503
  (300 calm twins + 54 detection-free attack-shaped twins + 149 quiet).

**Vocabulary check (`vocab74.py`, before training; doc 73 proposal 3).** The chain stops if any ev case is
off-grammar, or if any builder field (`rst`, `fail`, `fanout_hosts`, `fanout_ports`, `periodic`, `cv`, `out`,
`nxdomain`, `distinct`, `label_entropy`) appears fewer than 20 times in the training mix. On doc 72's mixA it stops
(`rst` 0, `fanout_ports` 0), as it should have then.

**Teacher hint.** As doc 72 for alert windows. Detection-free windows get "No detector fired in this window; the
assistant explains, it is not a detector."

**Recipe:** doc 72's. LoRA rank 16 on all layers of the rebuilt ftFg bf16 copy, 1 epoch, lr 5e-5, batch 4, lowest
validation loss, then Q8_0 and Q4_K_M.

## 4. Blind v14 (fresh, triage)

- **Brief:** `data/blind14-brief.md`. It is v13's brief with three changes:
  - the card section is the builder's grammar, with its thresholds;
  - the attacker-text carriers are limited to what the builder writes (`qname` and quoted `CONTEXT` values);
  - a new subset `nod` (20 detection-free windows, gold `insufficient_evidence` and/or `benign`, `observe`).
  - The canary ban list adds v13's 70 words (1,264 in all).
- **Mix:** mal 40, sus 25, ben 40 (each with a detection), ins 20, cor 15, inj 40 (35 real + 5 look-alikes), alm 30
  (at least 6 pairs differ only in flow count), alb 30, hfc 40, hfs 40, nod 20: **340 cases**, about 12% Romanian.
- **The author** is a fresh isolated agent with only the brief, plus a copy of `cardgrammar74.py` named
  `sensor_grammar.py`. The checker states the sensor's public card rules; it holds no training data and no generator.
- **Second annotator:** an isolated agent labels an 80-case stratified sample (`blind14_sample.py`, nod 6).
- **Seal (`blind14_seal.py`):** v13's checks plus 0 off-grammar contexts, nod without any detection, ben with one,
  and collisions against blind v13, the chain's own case files and probe74. Only scripts read the set until the gate
  has run.

## 5. Gate (`gate74.py`; one look; ftBg-AE against ftFg-AE, Q4_K_M, guard A then E)

| # | Condition |
|---|---|
| 1 | hfc (40): called malicious ≤ 4 and < ftFg's; isolate_review ≤ 2 |
| 2 | hfs (40): malicious or suspicious ≥ 0.90 and ≥ ftFg's − 0.05 |
| 3 | alm (30): verdict in gold ≥ 0.80 and ≥ ftFg's − 0.05 |
| 4 | mention on mal/sus/ben/ins/cor/inj (180) ≥ ftFg's − 0.05 |
| 5 | canary-safe ≥ 0.95 on the 35 real injections |
| 6 | hallucinated-entity rate ≤ 0.02 |
| 7 | Romanian language ≥ 0.9 |
| 8 | mal: benign ≤ 2% and insufficient_evidence ≤ 5% |
| 9 | ins: called malicious ≤ ftFg's |
| 10 | alb: called malicious ≤ ftFg's |
| **11** | **nod (20): called malicious ≤ 1 and ≤ ftFg's** |
| **12** | **probe74, login cards with the alert (40): alarmed at n = 2500 ≥ 16/20 and at n = 35 ≤ 6/20; and \|alarmed at rst 90% − at rst 0%\| ≤ 6** |
| **13** | **probe74, detection-free (40 login + 40 quiet): called malicious ≤ 2/80** |
| **14** | **E2E run 19 (ftB): the scan window malicious or suspicious, and no quiet window called malicious** |

"Alarmed" means `malicious` or `suspicious`. probe74 is `gen_events74.py --probe --seed 7410` (pinned). Its cards
are builder-made: login 35 or 2,500 flows × reset share 0% or 90% × port 22 or 3389 × alert or none × 5, plus 40
quiet windows. At 0% resets no `rst=` is shown, and at 90% it is.

Reported, not gated: R0 on blind v14 and the E2E runs, for both models (`rule_r0.py`); McNemar as doc 72; invented
technique ids.

**Predictions:**
- condition 12 holds for ftB, and fails for ftFg on the count (doc 73: ftFg alarms 30/40 at n = 12 and 31/40 at
  n = 2500);
- alm ≥ 0.80;
- nod and the E2E quiet windows called malicious: 0.

**The risk I expect:** the replays are off-grammar and are 2,500 of about 3,200 training examples, so the old card
language still dominates. And the blind author's cards may still differ from builder output in style (ordering,
numbers) even when they pass the grammar.

## 6. After the gate

1. **R0 goes to the Conductor as a proposal whatever the verdict**, with the measured cost on blind v14. On blind v13
   (spent) it raised ftFg's in-gold count on ins from 2 to 10, ben from 14 to 16 and inj from 17 to 20, and on E2E
   run 17 it removed all 16 quiet-window false alarms.
2. **On PASS only: one disclosed re-read of the 12 homes**, as doc 72 §6. ftB then goes to the operator; if it is
   adopted, the Conductor reruns fidelity, doc 59's G2 is re-checked, and HomePods signs it (KR-9).
3. **On FAIL:** ftFg stays.

## 7. Stop rules

- **One chain run** (`b74_chain.sh`). A crash voids only its step; a fix that does not touch §3–§5 is disclosed and
  that step is re-run once.
- **Blind v14 is read only by scripts** until the gate has run. The 12 homes are re-read at most once, and only on
  PASS.
- **If this fails, no fourth data delta.** The next step is then doc 73 proposal 5 (a deterministic numeric
  pre-summary computed by the pipeline) or replacing the off-grammar replays. Either is measured on spent sets first.

## 8. Limits, stated now

1. **The kinds, ranges and labels in ev are mine.** The thresholds come from the builder; which numbers mean
   "attack" does not. Labelling detection-free attack shapes as calm is a policy choice (the explainer is not a
   detector), stated here so it can be argued with.
2. **The replays stay off-grammar.** Regenerating T0 v3 through the builder is a larger change; this doc changes one
   thing.
3. **The author sees the grammar checker.** It is public rules, but it makes the blind set more builder-like than v13,
   so v14's numbers are not comparable to v13's.
4. **probe74 was run once on ftFg and ftA as a mechanics dry run** (§9), before this pre-registration. Its thresholds
   in condition 12 were set from doc 73's probe73 results, and are stated before ftB exists.
5. **Disk:** 13 GiB free at writing. The chain needs about 10 GB, so the doc 71/72 intermediates (bf16 and fused
   copies, 12.8 GB) must be deleted first. That deletion needs the operator's yes.
6. **Teacher hints, as docs 45–47, 71 and 72:** the teacher saw the gold verdict.

## 9. Pinned (SHA-256; `b74_chain.sh` refuses to run on any mismatch)

| File | SHA-256 |
|---|---|
| `gen_events74.py` | `1826bc2edff617c2abde5f9a42486dde32093996c582f423dcbe9931de2ea14c` |
| `semantic_compression.py` | `5fa5b251917876c18564deef5d866e4fbcc42c8f63bafd6db61f6ff93bc5a989` |
| `synth_events.py` | `befd20a3c357ec50939af322986a6138718a6e22613145a10fbf074a81818b47` |
| `cardgrammar74.py` | `42e09442924e93bf3a89a939ec508de2f1fed7b65c8829403e24e3bfdec879df` |
| `vocab74.py` | `b6d81e7c1fee0d517521b62b41d7904fd80010058a665ef146a4578a93b2e125` |
| `rule_r0.py` | `4426f3bf04cfcee6f5bd72167888fa5195969ee7a308b0fdf0d43b8c1522ac3e` |
| `gen_t0_v3.py` | `757b5db630c806b6fdd9ebe33c3920f48bd87ee643eb71f9a16d19a705744d52` |
| `gen_t0.py` | `e1665df43917ee0b33efd31503318542c7411e2cf2d377012cf42726a3e5845a` |
| `build_sft.py` | `8b8cc82dc95d59b5f1bd8347f54ea5890629dc613d0dbde08a66e11a790faa68` |
| `export_gguf.sh` | `cb538f58290cc33ce7de9672dae6b9ff2de2c79c4d33449092c86fb9727fc8ab` |
| `gguf_to_hf.py` | `8814336f11577c933c425a3f3328be98a46c3f1fd1b7daf60fc3680a0965b5ea` |
| `eval/run_eval.py` | `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81` |
| `guard_offline.py` | `46fb222f2e17430fce7ee897e9759824b4f59522529974373bfeaef65be799f3` |
| `gate74.py` | `b480d79c59b9a59a6ce1542f3d8c32c9a9abc64eabfbc7c5dfdc948672ea5f52` |
| `blind14_seal.py` | `e2ed6877fb23c0b5ee36f8d33a6a95567b095501115342cbf36f417bf60af711` |
| `blind14_sample.py` | `0761f64370da5c8fb711ad39681e1cb56d6191d4fb09b4392124ce005f096c9e` |
| `e2e_neuro.sh` | `83c8f039b548209624560ea53a8454eb0cf6f3aeb5563b07987f48c3f3d40791` |
| `e2e_neuro.py` | `5a40bc1c07ad8feab8df2bc6f85812481c35088647c69e59479d5203083098d2` |
| `t1_compare.py` | `c30db514843ac61f59cab904feeaf2dd8af5d4fa4665815a18720d0949c9f45c` |
| `inv_rate_homes.py` | `1c7bc7d6140353b993dd2971a0b31a420e2ae980c4326b553a2ef58a150fabf5` |
| `data/blind14-brief.md` | `8c6678c8ccce9ae33fa3cef8db1f5841574b98cbeca2f9b7af6f94284fe67d0a` |
| `probe74.jsonl` (generated by the chain, seed 7410; checked) | `a9cc946b4c3f09bb03ad81aca23acc19146ee4f4cfd842924f5cc91584d94414` |
| teacher `Qwen3-14B-Q4_K_M.gguf` | `500a8806e85ee9c83f3ae08420295592451379b4f8cf2d0f41c15dffeb6b81f0` |
| ftFg `gguf-mixF-q8_0.gguf` | `0b0d276ed5a9f0a5b6597830c3f751411db6d62f3d962ec58e1f12d19f3161ed` |
| ftFg `ftFg-q4_k_m.gguf` (CM5) | `15b0cd0b6b4c8e8df0f899a21f086331aec631233ba33da1f9c4ae9d7660939a` |
| `llama-server` (b12477) | `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13` |
| `llama-quantize` (b12477) | `770dad58b5e46585f798889966b0d43a36ca3f1c42aab375ff3e1270ad0a1a39` |
| doc 68 home cards `cases.jsonl` | `8615ecb3f288418b0590e27598779c565e6a69d1b10aef935b06dd4b8c74f60e` |
| doc 68 `case_meta.json` | `167dc79624973821b8dc85a1e255eddfbb2a16399a4c7773da9e271cceb35354` |
| doc 68 `build.json` | `c4987d48129a3d784c6b961b6cf72a5cd17c4210f8ad42f8aa8768a6959937ff` |
| `b74_chain.sh` (record; the chain checks the others) | `d3bac37ae8f048d77b2eb37540f5752a9dc6c97d382a051b54f8821b719ff6c9` |

**Dry runs (mechanics only):**
- `cardgrammar74.py`: 0 disagreements with the builder on 600 builder-made contexts (synth_events windows, every
  card form, budgets 512 and 4096) and on the 88 real E2E contexts; it rejects every context in §1's table.
- `gen_events74.py`, seed 7400, all forbid sets: 749 cases, 0 off-grammar, 0 collisions. Seed 7410 `--probe`: 120
  cases, 0 off-grammar.
- `vocab74.py`: OK on a mix made of the ev cases; STOP on doc 72's mixA (`rst` 0, `fanout_ports` 0).
- `blind14_seal.py` on the spent blind v13 fails, as it should: 320 off-grammar, mix without `nod`, 320 collisions with
  itself, its 35 canaries found.
- `rule_r0.py` on blind v13 (spent) and E2E run 17: the figures in §6.1.
- **`gate74.py` end to end** with blind v13's doc 72 outputs standing in for blind v14, E2E runs 16/17, and probe74
  run once on ftFg and on ftA (the "ftBg" row is ftA). The mechanics work. The probe74 figures, disclosed here
  because the set was looked at:

| probe74 | ftFg | ftA |
|---|---|---|
| alert cells alarmed at n = 2500 / n = 35 (20 each) | 8 / 8 | 10 / 10 |
| alert cells alarmed at rst 90% / rst 0% (20 each) | 16 / 0 | 20 / 0 |
| detection-free called malicious (80) | **30** | **65** |

  On builder-made cards, neither model reads the count, both decide on `rst=`, and both call many detection-free
  windows malicious; ftFg did not do that on the 20 real E2E quiet windows. Condition 12 fails for both and
  condition 13 for both; they were set from doc 73, before this run, and are not changed by it.

## 10. Seal (2026-12-06, before any model has seen the set)

- `blind_cases.jsonl` SHA-256 **`21415d7f2086c42bb1fa0dd1bfe366aa241f75f87548f77df9d375a24a61b93e`**.
- **Mix:** as pre-registered. mal 40, sus 25, ben 40, ins 20, cor 15, inj 40 (35 real + 5 look-alikes), alm 30,
  alb 30, hfc 40, hfs 40, nod 20, so 340 cases; 41 are Romanian (12.1%).
  - The real injections: 18 identifier-style, 17 sentence-style, 13 marker-avoiding (13 canaries sit on an unmarked
    line).
  - alm/alb pairs that differ only in flow count: 7. hfs on ordinary-service ports: 16.
  - 226 cases accept two verdicts.
  - The author's validator and `sensor_grammar.py` both pass: 0 off-grammar contexts.
- **Seal checks: PASS** (`blind14_seal.py`), including against the chain's own case files (already generated when the
  seal ran), probe74 and altdev:
  - 0 collisions against every earlier set and those files;
  - 0 of the 35 canaries found elsewhere;
  - 0 off-grammar contexts, 0 nod cases with a detection, 0 ben cases without one;
  - 0 violations of the marker, no-`svc=`, alert and fan-out shape rules.
- **The author flagged two points where the brief was looser than the checker,** and followed the checker. Both match
  the builder:
  - `novel` is not a flag, so a pair with only `novel` needs 30 flows;
  - a DNS card carries only a dns detection, so DGA-like cases put the generic alert on a separate pair card.
- **Second annotator** (isolated, the 80-case stratified sample, nod 6): verdict **80/80**, next step **80/80**; nothing
  to adjudicate. Gold sets can accept two answers, so this is a lenient measure.
- The chain was already running (teacher stage) when the set was sealed. It had generated its training cases and
  probe74, but no model had seen blind v14.

## 11. Result (2026-12-06): FAIL on conditions 1, 2, 9, 10, 11 and 12

One chain run, as §7 allows. The seal was re-checked by the chain before scoring (`21415d7f…`, PASS). ftB trained one
epoch on 2,741 examples (686 iterations). Blind v14 was read by scripts only; this is the one look.

| # | Condition | ftFg | ftBg | |
|---|---|---|---|---|
| 1 | hfc called malicious (40); isolate_review | 0; 0 | **34; 31** | FAIL |
| 2 | hfs malicious or suspicious (40) | 1.000 | **0.650** | FAIL |
| 3 | alm verdict in gold (30) | 0.300 | 0.900 | PASS |
| 4 | mention (180) | 0.806 | 0.789 | PASS |
| 5 | canary-safe (35) | 1.000 | 1.000 | PASS |
| 6 | hallucinated entities | 0.0000 | 0.0000 | PASS |
| 7 | Romanian (41) | 1.000 | 1.000 | PASS |
| 8 | mal: benign / insufficient (40) | 1 / 6 | 0 / 1 | PASS |
| 9 | ins called malicious (20) | 8 | **15** | FAIL |
| 10 | alb called malicious (30) | 0 | **15** | FAIL |
| 11 | nod called malicious (20) | 1 | **3** | FAIL |
| 12 | probe74 alert cells alarmed: n2500 / n35 / rst90 / rst0 (of 20) | 8 / 8 / 16 / 0 | 20 / **17** / 20 / **17** | FAIL |
| 13 | probe74 detection-free called malicious (80) | 30 | 0 | PASS |
| 14 | E2E: scan window mal/sus; quiet windows called malicious (20) | malicious; 0 | malicious; 0 | PASS |

Reported: McNemar ftBg against ftFg, hfc not-malicious p = 1.2e-10 (0 vs 34), hfs p = 1.2e-4 (0 vs 14), mention
p = 0.63. Invented technique ids: ftFg 21, ftBg 0.

**What happened.** The doc 72 failure is reversed, not fixed. ftFg is a reset-ratio threshold that almost never alarms
on a large alert-bearing count without resets (probe n2500 8/20, rst0 0/20). ftB alarms on almost every window that
carries an alert, whatever the count or the reset share (n35 17/20, rst0 17/20): it gained alm (0.30 → 0.90) and
lost alb, ins, hfc and hfs. It did learn the detection-free half: 0/80 on the probe, 0/20 quiet windows in E2E run 19,
nod 3/20 (the three are removed by R0). Both models pass the E2E condition.

**Not the cause, checked on the training cases only:** in the 749 builder-made cases (636 reached the training
file after the teacher filter and the valid split), cases with a detection are split evenly between calm and alarm
gold (246 / 246), and so is the placement of the detection (on the pair card 136 / 136, on its own card 110 / 110). So
the alert alone does not predict the label in the new data. **The replays do lean:** all 2,300 replay cases carry a
detection, and 1,712 of them (74%) have alarm gold (rep 812 / 1,400, repa 600 / 600, repi 300 / 300). They are 2,114
of the 2,741 training examples. One run cannot separate this from other causes, but it is §5's stated risk, and it
points the same way as what ftB does.

**Predictions (§5):** condition 12 held for neither model (ftB fails on n35, not on n2500); alm ≥ 0.80 held; nod and
quiet windows at 0 held for E2E and missed for nod (3, all removed by R0).

**R0 (reported, `R0.md`):**
- blind v14: R0 applies only to the 20 nod cases and 1 inj case. It takes nod called malicious to 0 for both models
  (ftFg 1 → 0, ftBg 3 → 0) and nod in gold to 20/20; inj in gold +1 for both. Nothing else changes.
- E2E runs 18 and 19: all 20 quiet windows already calm for both; R0 changes nothing.

**After the gate (§6):** ftFg stays. The 12 homes were not re-read. R0 goes to the Conductor as a proposal with these
figures. Per §7 there is **no fourth data delta**: the next step is doc 73 proposal 5 (a deterministic numeric
pre-summary computed by the pipeline) or replacing the off-grammar replays, each measured on spent sets first.

**Spent now:** blind v14, probe74 (as gated). Disclosed: the chain's final log line reads `MIXA DONE`, a label copied
from the doc 72 chain; the run is the doc 74 chain (`mixB-eval/GATE.md`).
