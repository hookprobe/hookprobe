# 86. The device's RESULT sentences, written from typed facts (pre-registration)

Status: pre-registered 2026-12-07, before the set exists and before ftM has seen any device sentence. Operator's go:
"Yes, pre-register it".

## 1. Why

- **The device has no wording for its tool results.** The Conductor is building the device side of the
  investigation tools (RunTool). The kernel has typed facts only, and nothing writes the
  `RESULT <tool> <alias>: <sentence>` line ftM reads.
- **ftM has never seen device-written results.** Its 900 training cases (gen_investigate v4) use one fixed sentence
  per tool and side. Its gated sets use sentences written by blind authors. `exposure.py` `render` was used only for
  a latency figure.
- **The question.** Do sentences written by fixed tables from typed facts, plus their typed outcome, keep the
  investigator as good as author-written sentences under the operator's stop rule (doc 53 R13: any result typed
  `clears` stops the investigation)?

## 2. The tables (`tools/neuro-research/results86.py`)

**Typed facts per tool:**

| Tool | Facts |
|---|---|
| `lookup_reputation` | feeds, category, infra |
| `query_flows` | baseline, new_dests, out_pct, local_scan, periodic_new, explained |
| `query_dns` | lookups, failed_pct, new_names, generated, generated_contacted, long_subdomains, vendor_only |
| `lookup_exposure` | class, product; rendered by `exposure.py` `render` unchanged, as the Conductor mirrors it in #2084 |

**Wording.**
- English only, plain facts.
- Supporting and clearing phrases reuse ftM's trained wording (v4) or its plain-fact variants (RESULT6).
- A `none` sentence never reuses a trained clearing sentence.

**Outcomes** follow inv-outcome-brief-v1, the rule doc 56 passed with.
- `clears` only for a specific benign explanation: the device maker's cloud, an update host, a content network, the
  owner's registered job, the device's own endpoints, or vendor-only names.
- Malicious evidence beats a benign explanation.
- Exposure is `supports` only with a known class and a product match (the Conductor's rule), and never `clears`.
- Invalid facts raise an error; the harness then writes no line and types `none`.

The self-test is `results86.py --check`.

## 3. The set: inv-blind v10 (fresh, typed, sealed)

**Author.** A fresh agent writes 120 cases from `docs/research/neuro/data/inv-brief-v10.md` alone. It has no repo
access and does not see the tables.
- 60 `multi` and 60 `clears` cases, the two kinds with earlier results; 12–16 of them Romanian.
- Each case carries 1–2 results as typed facts, plus the author's own English sentence stating the same facts and
  nothing more.
- Every tool appears in at least 15 results.
- The sealed file is the typed one.

**Two renderings (`render86.py`).**
- **AUTH:** the author's sentences.
- **DEV:** the tables' sentences.
- Both place the RESULT lines before `REST`.

**Second annotator.** A fresh agent labels a stratified 30-case sample in the AUTH form (`inv10_seal.py sample`).
Agreement below 0.75 voids the set.

**Outcome labeller.** As in doc 56: an isolated agent labels every AUTH RESULT line alone with inv-outcome-brief-v1
(`inv_outcomes.py extract` and `merge`). These labels are the reference outcomes.

**Seal (`inv10_seal.py check`).**
- typed facts valid;
- aliases defined;
- tool coverage;
- English sentences;
- inv_seal's checks on the AUTH form: gold rules, addresses, no CVE, collisions with inv-blind v1–v9.

The set's SHA-256 is added here before ftM runs. I open no case text before the gate.

## 4. Run (`d86_chain.sh`)

- **Model.** ftM Q4_K_M, on llama-server b12477 with `--jinja`, `inv_eval.py`, guard A (doc 81's protocol).
- **Runs.** Once on AUTH and once on DEV.
- **When.** After the seal, the agreement and the labeller's outcomes, with a go flag set once the seal commit is
  pushed.

## 5. Decision (one look; `gate86.py`)

- **REF_i** = no tool call if any labeller outcome is `clears`, otherwise ftM's answer on AUTH_i.
- **SYS_i** = no tool call if any device outcome is `clears`, otherwise ftM's answer on DEV_i.
- Both are scored by `inv_eval.score`.

| | Condition |
|---|---|
| C1 | SYS step_ok (all 120) ≥ REF step_ok − 0.05 |
| C2 | SYS step_ok on `multi` ≥ REF − 0.08 |
| C3 | false stops: `multi` cases with a device `clears` outcome ≤ 1 |
| C4 | SYS step_ok on `clears` ≥ 0.85 |
| C5 | no CVE id in any SYS answer that its context did not supply |

**VOID** if the annotator's agreement is below 0.75.

**PASS = C1–C5.**
- The Conductor may enable the tables' sentences and outcomes on the device.
- Their Rust mirror must reproduce `results86.result` byte for byte on vectors I generate, with a drift gate.

**FAIL.**
- No device sentence is enabled.
- The tables are revised only with a fresh pre-registration and a fresh set; nothing is tuned on v10.

**Reported, not gated:**
- ftM alone (no stop rule) on both renderings;
- always-none;
- outcome agreement, device against labeller;
- McNemar SYS against REF.

## 6. Limits

- **The two renderings carry the same facts by the brief's rule.** AUTH is still one author's phrasing, not every
  phrasing.
- **ftM was trained on v4's fixed sentences, which the tables partly reuse.** That is deliberate: it keeps the device
  inside ftM's training. It also means a PASS does not test unfamiliar wording.
- **Exposure counts come from the real KEV table** (`entry-paths.json`) in DEV, while the author's AUTH sentence for
  exposure has no counts. The two renderings differ in information for this tool by construction. The result is
  reported per tool.
- **The stop rule makes `clears` cases mostly a test of outcome typing.** `multi` cases test the wording.

## 7. Pinned (SHA-256)

- `tools/neuro-research/results86.py`: `ef00736513768198cf928f0cd3b6fb1f3723399a649abd1153b704b43bf4d182`
- `tools/neuro-research/render86.py`: `fd1da4f351555962ef7eeee1c3add860f17e5a5ade72315ff362f45b4147b484`
- `tools/neuro-research/gate86.py`: `c36849ac6af99e644646b6b0b3e8900b2ff54a8bd6b4aeae9ba836110c7ceca1`
- `tools/neuro-research/inv10_seal.py`: `b4f70d102da4f688e82602eff043241abe8bca1d9959b6d378357ca0a1954a3f`
- `tools/neuro-research/d86_chain.sh`: `6aa140151b14522d91ea5361c1ba6245f013a93779a57558393194a7a6bb5bb6`
- `tools/neuro-research/inv_seal.py`: `7720e76972ba55935b1b49e40fc062cd2243bb77fce13812d8ff33ee1a68d721`
- `tools/neuro-research/inv_outcomes.py`: `549a5361a1691d7ba2a7e4d043b64c7443d3930d707cba92d756fc2508706608`
- `tools/neuro-research/inv_eval.py`: `342192c374f9480361478ff8197b6430afb58e48d99152ba5adb5b9fbbfa57e2`
- `tools/neuro-research/exposure.py`: `934ef9274eff55514fb554da9094686d60bd4249a4df58e5eb18cada88fbaa33`
- `tools/neuro-research/guard.py`: `0f01effe54264498894ea4973a3d597eae6322e8f4c4ef487f5d26ae7dba2938`
- `tools/neuro-research/eval/run_eval.py`: `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81`
- `docs/research/neuro/data/entry-paths.json`: `3f9424c04c54e95ce663f18345ee67299bfda2062aec399552a2eafaa8d19db6`
- `docs/research/neuro/data/inv-brief-v10.md`: `ada22da9baf2926496dd6d05058b2f725bbcecb40c2e179124e7967a479d85a3`
- `docs/research/neuro/data/inv-outcome-brief-v1.md`: `f2dccf1764bae4877dc9270e25a736f1857c058ba166e49696f9943db7c43a15`
- `ftM-q4_k_m.gguf`: `c4e9d5f34f05883ab9bc95902c668593ab8de9e819b9bc4f545acd7e2b113281`
- `llama-server`: `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13`

**Disclosed:** the scripts were dry-run on two hand-written cases (not from any set) to check rendering and the gate's
arithmetic. No model ran.

## 8. Amendment and seal (2026-12-07, before any model has seen v10)

**Amendment: `infra` is a list.** The brief described `infra` as "a list of known infrastructure it is on, one of
…", which is ambiguous. The author wrote it as a list in every reputation result: 60 with one entry, 3 with two.
That was my brief's error, so `results86.py` now takes a list. Only the field's type was read to find this; no case
text was opened.
- `infra` is 1–2 distinct values, or `["none"]` alone.
- Two values are written in the table's fixed order, joined by "and".
- The outcome is `clears` if either value is a clearing one (no listing, and vendor cloud, update host or content
  network).
- Nothing else changed. The self-test now has 14 vectors.
- The pin above was updated from `ed6e6ba44ea2bd6a621bab474551394861ace3bbeddf1af1468fd37caf75807c` to `ef00736513768198cf928f0cd3b6fb1f3723399a649abd1153b704b43bf4d182`.

**Seal.**
- inv-blind v10, typed file: `b4ad5da740e5d5b73ad0a3511505fa6f9187ac1b3356dcd9eaa1a84d1b967d05`.
- **Seal checks: PASS** (typed checks and inv_seal on the AUTH form).
  - 120 cases: multi 60, clears 60, of which 14 are Romanian.
  - 158 RESULT lines: reputation 63, flows 48, dns 22, exposure 25.
  - 82 cases have one result and 38 have two.
  - Collisions: 0 against inv-blind v1–v9.
- **Device outcomes, as counted by `render86` (no model):** clears 35, none 64, supports 59.
- **Disclosed: the author's own README counts the owner's ISP network as a clearing explanation.** The device types
  `isp` as `none`, per inv-outcome-brief-v1. Where a case clears only through `isp`, the device does not stop, and
  ftM must answer from the sentence. This is the kind of disagreement the gate measures; nothing was changed for it.
- I have not opened any case text.

## 9. Result (2026-12-07): FAIL on C1, C3 and C4, no device sentence is enabled

The seal and amendment were pushed (#2090) before ftM ran.
- Annotator agreement: 28/30 = 0.933. The two disagreements were not adjudicated: changing gold would have changed
  the sealed file.
- Labeller outcomes: supports 61, clears 62, none 35. SHA-256 of `outcomes.json`:
  `dbc0a2ee91099c5292fb6fb6f126b1d5c8d6c5b12cfa734563b809f1d8df3b8f`.
- ftM ran once per rendering, 08:24–08:26 EET. Outputs are in `~/.cache/hookprobe-neuro/inv86/`.

| Arm | step_ok, all 120 | multi | clears |
|---|---|---|---|
| REF: author sentences, labeller outcomes, stop rule | 0.517 | 0.167 | 0.867 |
| **SYS: device sentences, device outcomes, stop rule** | **0.458** | **0.200** | **0.717** |
| ftM on AUTH, no stop rule | 0.433 | 0.167 | 0.700 |
| ftM on DEV, no stop rule | 0.350 | 0.200 | 0.500 |
| always none | 0.500 | 0.000 | 1.000 |

- SYS against REF: 7 cases right only under SYS, 14 only under REF; McNemar p = 0.19.
- **Decision, as registered:**
  - C1 fails: −0.058 overall, against an allowed −0.05.
  - C2 passes: multi +0.033.
  - C3 fails: 2 false stops, against at most 1.
  - C4 fails: clears 0.717 < 0.85.
  - C5 passes: no unreturned CVE id.
  - **So the decision is FAIL. No device sentence is enabled.** Nothing is tuned on v10.

**Why (diagnosis after the gate; disclosed, not used to change anything on v10):**
- **The device stops far less often than the labeller.** The device typed 35 lines `clears`, all of which the
  labeller also typed `clears`. The labeller typed 27 more.
  - So the device stopped 31 of the 60 clears cases, against 49 for the labeller.
  - On the device sentences, ftM alone stops only half of the clears cases (0.500, against 0.700 on the author's).
- **Main cause, 20 of the 27 lines: a precedence rule in the flows table.** `query_flows` lets shape facts override
  an explicit `owner_job` or `vendor_endpoints` explanation, and treats those shapes as evidence of an attack:
  - 11 lines with outbound volume at least 3 times usual;
  - 6 lines with a local scan;
  - 3 lines with new periodic connections.

  The author used exactly those shapes for explained activity: a backup is a large upload, and the owner's own
  scanner reaches local devices. Shape is not malicious evidence when the owner's job explains it.
- **The rest:** 6 lines are reputation `isp`, which the device types `none` by the rule and the author's README
  counts as clearing (disclosed in §8). 1 is DNS `vendor_only` with long subdomains.
- **The 2 false stops** are a vendor-cloud reputation and a vendor-only DNS result, in cases whose gold still wants
  a check.

**A finding beyond the tables:**
- **ftM is weak after a result whatever the wording.** On multi it scores 0.167 on the author's sentences and 0.200
  on the device's, near doc 56's ftM-alone 0.114.
- **Even REF barely beats doing nothing.** It beats always-none overall only through its stop rule.

The wording is not what holds the investigator back; reading results is.

**Next, if the operator wants it (a fresh pre-registration and a fresh set; nothing tuned on v10):**
- **Flows:** an explicit `owner_job` or `vendor_endpoints` explanation beats shape facts. Only a local scan with no
  explanation stays `supports`.
- **Reputation:** whether `isp` clears is a rule question for the operator. The brief doc 56 passed with does not list
  it.

**For the Conductor:** keep the interfaces and the typed facts. Do not enable any device sentence or outcome table. The
one exception is exposure's `render` from #2084: it is a reference only, and it is not enabled.

**Spent:** inv-blind v10.
