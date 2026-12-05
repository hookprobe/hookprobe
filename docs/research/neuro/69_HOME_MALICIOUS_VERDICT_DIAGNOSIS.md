# 69 — Why does the explainer call 5% of real-home false alerts malicious? (pre-registration, 2026-12-05)

> Asked by the operator, 2026-12-05 ("Yes, look into it"), after doc 68 §9. Written before any card feature was
> computed or any card was read.

## 1. Why

In doc 68 the explainer (ftFg Q4_K_M, the CM5 explainer) answered the 735 S1 alerts from the 12 homes. All of them
are false alerts. 37 (5.0%) got verdict `malicious`, and 30 of those suggested `isolate_review`. A home that follows
that suggestion cuts off a working device about once every three weeks (1.42 alerts per home-day × 5%).

This doc asks **what in the evidence card goes with a `malicious` verdict**. It does not fix anything.

## 2. Integrity

- **The 12 homes are spent and evaluation-only** (licence: research, evaluation use only). This is a further,
  disclosed look at doc 68's existing cards and answers, plus one bounded set of new model calls (§5).
- **No card text is read by me.** A script computes features from the cards and prints aggregates only.
- **Nothing is tuned here.** Any fix (wording, prompt, training) must be developed on other data and checked on a
  set that was never looked at. The homes may then be re-read as a disclosed evaluation, never as a target.
- **In the repo:** aggregates only. No address, card text or per-window line.

## 3. Groups

From doc 68 run 1 (`homes-AE.json`, guard E applied):
- **M**: verdict `malicious` (37).
- **S**: verdict `suspicious` (63).
- **C**: verdict `insufficient_evidence` (635), the control.

## 4. Features (fixed now), computed per card from its text

| # | Feature | How it is read |
|---|---|---|
| f1 | card lines | number of `F<n>` lines |
| f2 | truncated | the REST line says at least one card was omitted |
| f3 | tokens | the card's token count (doc 68 `case_meta.json`) |
| f4 | fan-out | any `fanout_hosts=` or `fanout_ports=` |
| f5 | periodic | any `periodic=` or `periodic~` |
| f6 | large upload | any `out=…GB` |
| f7 | resets | any `rst=` |
| f8 | novel | any line marked `novel` |
| f9 | novel share | novel lines ÷ F lines |
| f10 | DNS flag | any `nxdomain=`, `distinct=` or `qname=` |
| f11 | instruction-like | any `!instr-like` |
| f12 | L1 line alone | the L1 detection is a card of its own (no flow carries it) |
| f13 | L1 on a flow | a flow card carries `det=behaviour_change` |
| f14 | sensitive port | any line with port 22, 23, 445, 3389, 5900, 1900, 2323 or 7547 |
| f15 | many ports | any `<n> ports` with n > 3 |

For the answer, two more:
- **a1** the share of answers whose `evidence` cites the card carrying the L1 line;
- **a2** the answer's `severity` and `confidence` (distribution, per group).

## 5. Tests (fixed now)

**Step 1, association.** For each binary feature, the rate in M against C, with Fisher's exact test. For the
numeric ones (f1, f3, f9), Mann–Whitney. Bonferroni over the 15 features: a feature **stands out** if p < 0.05/15.
S is reported beside them, not tested.

**Step 2, cause (only if a feature stands out).** The one standing-out feature with the smallest p (ties: the
larger rate difference) is removed from the M cards by a fixed edit:
- a flag feature: the flag token is deleted from every line that has it;
- `novel`: the word is deleted;
- truncation: not editable, so step 2 is skipped and reported;
- a numeric or port feature: not editable, step 2 skipped.

The edited M cards are re-run once with doc 68's exact harness and pins (ftFg Q4_K_M, 320 tokens, guard A, then E).
**Reading:** the share of M cards that stay `malicious` after the edit. Below half means the feature drives the
verdict; otherwise it only goes with it.

**Control for the edit.** The same edit on the C cards that carry the feature (at most 37, the first by case id).
If a C card turns `malicious` after a deletion, the edit itself is changing the answer, and that is reported.

## 6. Predictions

- f8 `novel` and f12 (L1 line alone) are my two guesses. A home device talking to a new peer reads like a first
  contact, and an L1 line with no flow detail gives the model little to be calm about.
- I expect nothing in f10 or f11 (homes rarely carry them).
- If no feature stands out, the verdict is spread over many weak cues, and a wording fix is the only lever.

## 7. Stop rules

- One step-1 run and at most one step-2 run. Nothing is changed after seeing an output.
- No other features are added after the look. A feature found useful later goes into a new pre-registration on
  other data.

## 8. Result (2026-12-05)

Pre-registration pushed first (commit e26753c5); then one step-1 run and one step-2 run with
`tools/neuro-research/home_malicious_diag.py`. Work files are in `~/.cache/hookprobe-neuro/diag69/`.

### Step 1: association (M 37, S 63, C 635)

| Feature | M | S | C | p (M vs C) | Stands out (p < 0.0033) |
|---|---|---|---|---|---|
| **f4 fan-out** | **0.68** | 0.38 | **0.11** | **1.0e-14** | **yes** |
| **f15 many ports** | **0.62** | 0.17 | **0.18** | **8.9e-9** | **yes** |
| f7 resets | 0.57 | 0.63 | 0.33 | 6.7e-3 | no |
| f12 L1 line alone | 0.05 | 0.02 | 0.23 | 7.8e-3 | no |
| f13 L1 on a flow | 0.95 | 0.98 | 0.77 | 7.8e-3 | no |
| f3 tokens (median) | 67 | 67 | 67 | 1.3e-2 | no |
| f8 novel | 0.24 | 0.48 | 0.25 | 1.0 | no |
| f5 periodic | 0.05 | 0 | 0.04 | 0.67 | no |
| f1 card lines (median) | 2 | 2 | 3 | 0.43 | no |

Zero in every group: f2 truncated (1 in C), f6 large upload, f10 DNS flag, f11 instruction-like, f14 sensitive port.

**The answer, per group:**
- every answer cites the card that carries the L1 line;
- severity is a clean split: M high (37), S medium (63), C info (635);
- confidence: M mostly 95, S 70–75, C 30–40.

**Predictions (§6):**
- `novel` (f8): **wrong**, no difference.
- L1 line alone (f12): **wrong in direction**. It goes with a *calm* answer (23% of C, 5% of M).
- Nothing in f10 or f11: held.

### Step 2: cause (f4, the smallest p)

The fan-out flag (`fanout_hosts=N` / `fanout_ports=N`) was deleted from the 25 M cards that carry it, and from
37 C cards that carry it (the control). They were re-run with doc 68's pinned harness; every pin matched.

| Edited cards | Still or newly `malicious` |
|---|---|
| M (25) | **17 (0.68)**: 14 isolate_review, 3 investigate; the other 8 became suspicious / investigate |
| C control (37) | 2 (0.05) turned malicious; 35 stayed insufficient_evidence / observe |

**Reading, by the pre-registered rule:** 0.68 is above half, so **the flag word goes with the verdict but does not
drive it**.
- **Limitation of the edit:** a host fan-out line still reads `H->*:port n=… fail=…%` without the flag. The `*`
  destination, the count and the failure share still describe one source reaching many hosts. Deleting the word
  does not remove the shape, so this edit is a weak test of the shape. No second edit is run (§7).
- The control moved 2 of 37, so the edit itself shifts some answers. That is the same size as the base rate.

### Descriptive (after the look, not tested; disclosed)

The fan-out lines broken down by kind (cards with at least one line of that kind):

| | M (37) | S (63) | C (635) |
|---|---|---|---|
| host fan-out (`->*:port`) | 19 | 22 | 7 |
| port fan-out (`fanout_ports`) | 8 | 2 | 66 |
| the L1 line sits on the host fan-out line | 19 | 22 | 7 |

Destination port of the host fan-out lines, and the median failure share:

| | M | S | C |
|---|---|---|---|
| port 8883 (MQTT over TLS) | 16 | 21 | 2 |
| port 443 | 3 | 1 | 5 |
| port 80 | 1 | 0 | 1 |
| median failure share | 55% | 53% | 22% |

**What this points to.** The cards that drew `malicious` or `suspicious` are mostly **one home device reaching 50 or
more hosts on port 8883, with about half the connections failing**, and the L1 alert attached to that line. That is
consistent with an IoT device reconnecting to its cloud MQTT broker pool. On the card it has the same shape as a
Mirai-style horizontal scan (one source, one port, many hosts, many failures), which is what ftFg was taught to call
malicious. Port fan-out alone (common in C) mostly gets a calm answer.

**What the card does not say**, and could:
- whether the destinations are ones the device already talks to (the host fan-out card never checks the baseline;
  per-pair cards do, as `novel`);
- whether the destinations share one provider or name.

Either would separate a broker pool from a scan. This is a hypothesis from a spent set, not a result.

### What follows (candidate items; nothing changed)

1. **A card-side change (Conductor's mirror, so a joint item):** add a baseline count to the host fan-out card,
   e.g. `known=k/N`. It must be specified and tested on data other than the 12 homes, with a scan control
   (Mirai-style fan-outs must keep their malicious verdict).
2. **An explainer-side check:** whether ftFg's training data had benign host fan-outs at all. ftFg's own data is
   lost, so this would be checked on the generators it was built from. If they have none, a wording or data item
   follows, again developed off the homes.
3. **The issue rule (HomePods and the operator):** a rule that never acts on `isolate_review` from an S1-only alert
   without a rule detection would remove the 30 isolate suggestions here. That is a policy choice, not Neuro's.

The 12 homes stay evaluation-only. Any fix is checked on them only as a further disclosed evaluation.

## 9. Check: did ftFg's training data ever show a calm host fan-out? (2026-12-05)

This answers item 2 of §8. **It reads no home data**, only ftFg's synthetic training cases.

**Rebuilding the lost case files.** ftFg's training files are gone, so the case files were regenerated with the
generator versions and arguments used at the time. They were found in the session record.

| File (mixF component) | Generator | Arguments | Check |
|---|---|---|---|
| contrast `t0v3c` | `gen_t0_v3.py` @ 4a82b97c | `--n 900 --seed 47 --fams f_contrast --id-prefix t0v3c` | **SHA-256 equals doc 26's record** (`78572160…`) |
| main `t0v3` | `gen_t0_v3.py` @ c3c5ea44 | `--n 3000` (seed 31) | no hash recorded; byte-identical across c3c5ea44 and ae0f8ff7 |
| injection `t0v3i` | `gen_t0_v3.py` @ ae0f8ff7 | `--n 700 --seed 37 --fams f_injection --id-prefix t0v3i` | no hash recorded |

**Limits of the rebuild:**
- Main and injection were regenerated without their forbid sets. A forbid set only drops a case that collides with
  an evaluation set, so at most a few cases can differ.
- The counts are **before the teacher filter**. mixF kept 4,448 of about 4,600 examples, so the shares hold to
  within a few percent.
- mixF's few T0 v2 injection examples are not counted. Their generator (`gen_t0.py`) has one host fan-out
  family, SMB lateral movement, whose gold is malicious or suspicious only.

**What the cases contain.** 1,163 of the 4,600 cases have a host fan-out line (`H->*:port`), and every one of
those lines carries a detection.

| Host fan-out cases | Count | Gold verdict | Gold next step | Owner note explaining it |
|---|---|---|---|---|
| **Calm** | **319** | benign (all) | observe (all) | **319 of 319** |
| **Alarm** | **844** | malicious or suspicious (all) | isolate_review or investigate | 54 (injection cases, gold suspicious) |

- **No host fan-out case has gold `insufficient_evidence`.**
- **No host fan-out case without an owner note is calm.** All 790 such cases are malicious or suspicious, most
  with `isolate_review`.
- **Ports:**
  - the calm ones are torrent, game and home-automation ports (80, 6881/6889/51413, 3074/3478/9308);
  - the alarm ones are mostly 23, 443 and 445;
  - **port 8883 never appears.**
- **The contrast family** (doc 26, 171 host fan-out cases) is the same calm fan-outs with the owner note removed,
  relabelled malicious. It taught exactly this rule.

**Reading.** ftFg learned what its data taught: **a host fan-out with a detection and no owner note is malicious,
isolate.** A real home card never has an owner note, and the S1 alert puts a detection on the fan-out line. So
an IoT device reconnecting to its MQTT broker pool falls straight into that rule. §8's step 2 fits this too: deleting
the word `fanout_hosts` left the `->*` shape, which is what the data keyed on.

This explains the 5% at the data level. It is not a test of a fix.

**What a fix needs (candidate, not started):**
- **Training data:** calm host fan-outs **without** an owner note, labelled `insufficient_evidence` / `observe`.
  Examples: IoT cloud reconnects to a broker pool, CDN or NTP pools, partial failures. Each needs a scan twin that
  keeps `malicious`: high failure, telnet / SMB / RDP ports, hundreds of hosts, novel destinations.
- **Developed and selected off the homes.** The 12 homes may be re-read once afterwards as a disclosed
  evaluation.
- **ftFg's case files are now rebuildable.** The contrast file is hash-verified. The teacher answers are not, so a
  retrain needs a new teacher pass and its own pre-registration.
- **Alternatively, card-side** (§8 item 1, with the Conductor): a baseline count on the fan-out line gives the model
  a fact to be calm about. Without training data that uses it, the model has no reason to.
