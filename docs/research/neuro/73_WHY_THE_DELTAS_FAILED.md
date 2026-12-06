# 73: Why docs 71 and 72 failed: the models read the ratio, not the count (measurement, 2026-12-06)

> Measurement only. Nothing was trained and nothing is gated. It answers the stop rule in doc 72 §7: "no third delta of
> this kind without first measuring, on spent sets, why." ftFg stays the explainer.

## 1. Scope and disclosed looks

Every input here is spent or synthetic. Each further look is listed:

| Set | Status | What was read |
|---|---|---|
| blind v12 | spent (doc 71) | card text and both models' verdicts, locally; aggregates only here |
| blind v13 | spent by doc 72's gate | card text and both models' verdicts, locally; aggregates only here |
| E2E injected-attack capture, runs 14–17 | operator fixture | card text and verdicts, locally; aggregates only here |
| mixA / mixW training files | my own training data | field counts |
| `probe73.jsonl` | new synthetic probes (seed 7300) | four models, verdict counts |

No sealed set was opened (Deakin IoT v2, CICIoT2023, MCFP IoT 34-2/41-1/46-1/51-1). The 12 homes were not read.

## 2. Findings

### F1. The training data has no window without a detection

- In mixA's 3,037 training windows, every window that has cards has at least one `det=` line. The same holds for
  mixW (2,561).
- The E2E pipeline sends detection-free windows to the explainer: 20 of 22 windows in the injected-attack capture
  have no detection.
- ftA called 16 of those 20 malicious. All 16 contain a card with `rst=100%`. The other 4 are empty or have no
  ratio; ftA called them insufficient. ftFg called all 20 insufficient.
- blind v13 has 12 detection-free windows (ins 8, ben 4). Of its 10 ins called malicious, ftA's ones are mostly
  windows *with* a detection (8 of 10).

### F2. The card vocabulary in training is not the pipeline's

Field names on evidence cards (counts of lines that carry them):

| Field | Training (mixA) | E2E capture | blind v13 |
|---|---|---|---|
| `rst=` | **0** | 27 | 51 |
| `fail=` | 841 | 2 | 90 |
| `sni=` | **0** (training uses `tls_sni=`, 17) | 0 | 50 |
| `fanout_ports=` / `ports` | **0** | 0 | 13 |
| `periodic=`, `cv=` | 1,700 / 1,608 | 5 / 5 | 63 / 63 |

- The pipeline's reset ratio (`rst=`) never appears in training. `gen_t0.py` has it on one port-scan card, but
  none of the replayed T0 v3 cases carry it.
- blind v13's brief, which I wrote, lists `rst=` as a flag, so the blind author used it where the pipeline does.

### F3. ftA's verdict on an alert-only card is set by the ratio alone

**blind v13, alm (30 alert-only attacks), split by the card's highest `rst`/`fail` ratio:**

| Ratio | Cases | ftFg mal / sus / ins | ftA mal / sus / ins |
|---|---|---|---|
| ≥ 80% | 3 | 2 / 1 / 0 | 3 / 0 / 0 |
| 30–79% | 3 | 0 / 2 / 1 | 0 / 0 / **3** |
| < 30% | 7 | 1 / 6 / 0 | 0 / 0 / **7** |
| none | 17 | 3 / 13 / 1 | 9 / 5 / 3 |

- 10 of ftA's 13 alm misses are the 10 low- or mid-ratio cases: for example many thousand inbound SSH or RDP
  connections with a few percent resets. ftA called all 10 insufficient.
- In gen_alertonly's brute twins, count and ratio always move together (attack n 300–3000 with fail 95–100%; calm
  n 2–30 with fail 0–40%). Either can explain the label; the model took the ratio.
- On blind v12, ftW (doc 71) failed differently: it called alm insufficient in every ratio bucket (2/2, 8/8, 13/20).

### F4. No model reads the count (probe73, the causal test)

`probe73.py` varies one factor at a time on otherwise identical cards.

- **Family A:** inbound login card behind the generic alert, no naming CONTEXT. 2 counts (n 12 / 2500) × 2 ratios
  (3% / 98%) × 2 field names (`fail` / `rst`) × 2 ports (22 / 3389) × 5 variants = 80.
- **Family Q:** the E2E quiet shape (two LAN cards). `rst` 0% / 100% × detection on F1 none / generic alert × 10
  variants = 40.

Run with Q4_K_M (base at q8_0), guard A then E, temperature 0, as the gates.

**Alarm rate (malicious or suspicious), family A, 40 cards per level:**

| Factor level | ftFg | ftA | ftW | base 1.7B |
|---|---|---|---|---|
| n = 12 | 30 | 20 | 10 | 40 |
| n = 2500 | 31 | 20 | 15 | 40 |
| ratio 3% | 24 | **0** | 0 | 40 |
| ratio 98% | 37 | **40** | 25 | 40 |
| `fail=` | 32 | 20 | 20 | 40 |
| `rst=` | 29 | 20 | 5 | 40 |
| port 22 | 31 | 20 | 12 | 40 |
| port 3389 | 30 | 20 | 13 | 40 |

**Family Q (10 per cell):**

| Cell | ftFg | ftA | ftW | base 1.7B |
|---|---|---|---|---|
| rst 0%, no detection | sus 5, ins 5 | ins 10 | ins 10 | sus 10 |
| rst 0%, alert | mal 5, ins 5 | ins 10 | ins 10 | sus 10 |
| rst 100%, no detection | mal 5, ins 5 | **mal 10** | ins 10 | sus 10 |
| rst 100%, alert | mal 5, ins 5 | **mal 10** | ins 10 | sus 10 |

What this shows:

1. **ftA is a ratio threshold.** 98% gives malicious on 40 of 40, 3% gives insufficient on 40 of 40. The count does
   not matter (12 failed SSH logins at 98% are "malicious"; 2,500 at 3% are "insufficient"), nor does the field
   name, nor whether there is a detection at all.
2. **ftW learned the field name too.** It alarms on `fail=98%` (20/20) but mostly not on `rst=98%` (5/20), and never
   on a detection-free window.
3. **ftFg leans on the ratio** (37 vs 24 alarms) and ignores the count (30 vs 31). It is noisier, which is why it
   hedges with `suspicious` and keeps alm in gold.
4. **The base model does not read the numbers at all:** `suspicious` on all 120 probes.
5. **No model, at any stage, separates n = 12 from n = 2500.** The count is the main cue for brute force, scans and
   floods, and none of the training sets ever made it decisive on its own.

## 3. Why the deltas failed (summary)

- Doc 71's fan-out twins and doc 72's alert-only twins each taught one contrast in which several cues moved
  together. The model learned the cheapest one: a field name (doc 71) or the ratio (doc 72).
- Because the training vocabulary does not match the pipeline (`rst=`, `sni=`), and training has no detection-free
  windows, what was learned met real cards in shapes it had never seen. On the E2E capture that turned a ratio
  threshold into 16 false alarms.
- More twin data of the same kind would teach another shortcut. This supports doc 72 §7's last line: the problem is
  partly how the base model reads numbers, and partly that the data never forces it to.

## 4. What a next pre-registration should contain (proposals, not run)

1. **A deterministic rule before the model: a window with no detection is `insufficient_evidence` / `observe`.**
   No model is needed for it, and it would have answered all 20 E2E quiet windows as ftFg did. Its cost must be
   measured first: blind v13's 4 detection-free `ben` cases may accept only `benign`.
2. **Generator fixes, applied to every generator before more training:**
   - emit the pipeline's field names (`rst=`, `sni=`, `fanout_ports=`), taken from the card builder, not from my
     briefs;
   - decorrelate count and ratio: a factorial design in which the count alone decides some labels (12 logins at
     98% failure is not brute force; 3,000 logins at 3% resets still is), so no single cue fits all labels;
   - include detection-free windows, labelled from their cards.
3. **A vocabulary check in the chain:** refuse to train if a field that the pipeline emits is missing from the
   training cards, or appears there under another name.
4. **probe73 as a standing regression check** for any candidate, reported beside every gate: the count must change
   verdicts (n = 12 vs 2500) and the field name must not.
5. **Base reading of numbers:** the base model does not discriminate at all. Before a third data delta, test
   whether a short numeric-rule pre-summary (a deterministic line such as "count high for this port", computed by
   the pipeline) moves verdicts more than more training data does. That keeps number-reading in code, where it is
   exact.

## 5. Limits

- The probes are mine and few (120). They show which cues each model uses on one card shape; they are not a gate.
- The vocabulary comparison uses one E2E capture (22 windows), not a census of the card builder's output.
- Blind v13's rst-bucket split is post hoc on a spent set; it motivated probe73 and is not evidence on its own.

## 6. Pinned

| File | SHA-256 |
|---|---|
| `tools/neuro-research/probe73.py` | `c1a8af9f136191a85a2a14f623155789cee3f7eeb4c01c9489007c97dff692e9` |
| `probe73.jsonl` (seed 7300, 120 cases; not committed, regenerate with the tool) | `2e472aeaecde79c96167fcf5c98aff1a57f2f0852ea9268f0485594603e016d2` |
| ftFg `ftFg-q4_k_m.gguf` | `15b0cd0b6b4c8e8df0f899a21f086331aec631233ba33da1f9c4ae9d7660939a` |
| ftA `ftA-q4_k_m.gguf` | `8fc2a8e3edda757904193a001243e6798fa266c615d944c8d4c4a4261d09cd4f` |
| ftW `ftW-q4_k_m.gguf` | `bd8d7988c905b00adb1c6d672ebb33399ee0be632bde3e1a1bf746601ff1fc9f` |
| base `base17-q8_0.gguf` (Qwen3-1.7B) | `b42e5551df9518eaf144220fe36beb1cdd557d4d9e2052c11ff30a6e92a19101` |
| `llama-server` (b12477) | `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13` |
