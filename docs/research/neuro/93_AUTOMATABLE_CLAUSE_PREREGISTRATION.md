# 93. The automatable clause in `lookup_exposure` (pre-registration)

Status: pre-registered 2026-12-08, before inv-blind v19 exists. This is doc 92's step 2. The operator said
"Yes, pre-register".

## 1. Why, and what this can and cannot show

Doc 92 put CISA's SSVC assessment on every KEV row (`entry-paths-v2.json`). 727 of the 1,786 known-exploited
weaknesses are **Automatable**: an attacker can exploit them at scale without a human, as scanners and botnets do.
The mission is to catch exploits, botnets and automated vulnerability probing, so this is the fact the owner should
read.

That fact reaches the owner only through the investigation context: the `RESULT lookup_exposure` line that ftN
reads, and that the summary may cite. Changing that sentence changes the model's input. **The risk is alarm.**
Docs 72, 74 and 76 all failed on the alert bias. "N exploitable automatically" could push ftN to keep checking
cases the results already explain away.

**So this is a no-harm test, not a gain test.**
- The clause is a class-level count, like the ransomware count already in the sentence. It does not change the
  typed outcome, the stop rule, or any gold.
- Nothing in the investigation's gold depends on it, by design (§3). A PASS says the clause costs nothing on
  next-step choice, so the Conductor may ship it for the owner's explanation.
- It does **not** say the clause makes ftN better.

## 2. The change (`exposure93.py`, `results93.py`)

One clause inside the existing parenthesis of exposure's sentence. Everything else is byte-identical:

```
v1: class nas; 23 known-exploited weaknesses reachable from the network (1 added in the last 2 years,
    11 used by ransomware); usual entry T1190 (22), T1133 (1). Product matches: … Caveat: …
v2: class nas; 23 known-exploited weaknesses reachable from the network (1 added in the last 2 years,
    11 used by ransomware, 20 exploitable automatically according to CISA); usual entry … (unchanged)
```

- The count is over the class's network-reachable KEV rows with SSVC Automatable = yes, from `entry-paths-v2.json`.
- An unknown class keeps its sentence unchanged.
- Per class (network-reachable / automatable):

  | Class | Reachable | Automatable |
  |---|---|---|
  | server | 668 | 439 |
  | workstation | 280 | 41 |
  | edge | 213 | 138 |
  | router | 77 | 53 |
  | phone | 58 | 11 |
  | nas | 23 | 20 |
  | camera | 19 | 11 |
  | ics | 6 | 3 |
  | media | 5 | 1 |
  | printer | 5 | 3 |

- **Unchanged:** the typed outcome (`supports` with a known class and a product match, else `none`, never
  `clears`), the stop rule (stop91; exposure explains no card), and every other tool's sentence.
- **Self-tests:**
  - `exposure93.py --check`: 84 renders, v2 = v1 plus exactly one clause;
  - `results93.py --check`: outcomes equal results88's, and only known-class exposure sentences differ. It also
    runs results86/87/88's own checks.

## 3. The set: inv-blind v19 (fresh, sealed; I open no case text)

**inv-blind v19 (typed, 120: multi 60, clears 60, about 14 Romanian).** The brief is `data/inv-brief-v19.md`: v18's
brief (rulings, card facts) with the multi-card quotas replaced by:
- **at least one `lookup_exposure` result in every case**, alone or with one other result;
- exposure spread:
  - at least 8 classes, no class in more than 25 exposure results;
  - at least 40 exposure results with a product, at least 10 with class unknown;
- at least 20 clears cases where exposure is present but is **not** what explains the sign;
- at least 20 multi cases where exposure does not settle the case;
- "decide each gold from the cards, the other results and the rulings, never from how many weaknesses a device class
  may have".

The author never sees the counts or the clause.

**As before:**
- a fresh author with the brief alone;
- a fresh second annotator on a stratified sample of 30 (`inv16_seal.py sample/agree`); agreement below 0.75
  voids the run;
- seal checks (`inv16_seal.py check`) with collisions against inv-blind v1–v18;
- `render93.py` on the sealed set, counts only. It must pass: every case has an exposure result, outcomes are equal
  in both forms, and the forms differ only by the clause.

## 4. Decision (one look; `gate93.py`)

A paired A/B on **ftN**, same tables (results88), same scoped stop rule, same cases:
- **BASE** = ftN on dev88, exposure as now;
- **NEW** = ftN on dev93, exposure plus the clause.

Device stops are identical in both arms, because outcomes don't change.

| | Condition |
|---|---|
| G1 | all 120: NEW ≥ BASE − 0.025 (at most 3 cases net) |
| G2 | multi: NEW ≥ BASE − 0.05 |
| G3 | clears: NEW ≥ BASE − 0.05 |
| G4 | no CVE id in a NEW answer that its context did not supply |

**VOID** if the annotator agreement is below 0.75.

**PASS:** the Conductor may mirror the clause (`entry-paths-v2.json` and exposure93's sentence) with ftN. It also
needs a mirror of the automatable count and its own device checks.

**FAIL:** exposure's sentence stays as it is. The SSVC data stays in the table for the owner-facing UI, outside the
model's input.

**Reported, not gated:**
- discordant pairs per kind;
- per exposure class;
- the alarm shift (answers moving from no tool to a tool, and back);
- always-none.

## 5. Limits

- **No-harm only.** The clause is the same number for every device of a class, and no gold depends on it. A PASS
  cannot show benefit to investigation, only absence of harm.
- **Power.** The tolerance is 3 of 120 net (G1), 3 of 60 on a kind (G2, G3). Effects smaller than that are not
  detected.
- **One model.** ftN only. ftM is not tested; it is leaving the device once HomePods' run passes.
- **Exposure is rare in real playbooks** (about 15% of results in v10–v18). This set over-represents it on purpose,
  so the harm, if any, shows.
- **The owner-facing explanation is not tested here.** Whether the summary cites the clause correctly is grounded by
  guard G for CVE ids only. The count itself is a table fact the summary can only copy.

## 6. Run (`d93_chain.sh`)

1. Check every pin below; run `stop91.py --check` and `results93.py --check`.
2. Wait for the seal, the agreement and the go flag (`~/.cache/hookprobe-neuro/inv93-go`).
3. Re-check the seal and render v19 in both forms (`render93.py` must pass).
4. Run ftN on dev88 and dev93 once each: llama-server b12477, `--jinja`, guard A, port 18993.
5. `gate93.py` decides.

I tell the Conductor before the GPU run.

## 7. Pinned (SHA-256)

- `tools/neuro-research/results86.py`: `ef00736513768198cf928f0cd3b6fb1f3723399a649abd1153b704b43bf4d182`
- `tools/neuro-research/results87.py`: `a068d448e3ee24b1067d3873b7e8510cdd46ab9d5a48f2bf9c8438e054c19cd7`
- `tools/neuro-research/results88.py`: `8b8500ba9298b32ce93bc2a93b2f9602cf8a265a8891e27116b07cec1b1fb646`
- `tools/neuro-research/results93.py`: `3f6959f317f205cadcda40aa5f9314a399eeecdfb88e56a112028fb4c9d6e338`
- `tools/neuro-research/exposure.py`: `934ef9274eff55514fb554da9094686d60bd4249a4df58e5eb18cada88fbaa33`
- `tools/neuro-research/exposure93.py`: `6be50ce0ab0b3056f190cd3c8fde770464b2c27d469ebec6d844702013ee4d36`
- `tools/neuro-research/render88.py`: `944d62b4087d7b2f2d18fef82c520b29f0951411b9a58be33ba75a404f9f79f9`
- `tools/neuro-research/render93.py`: `dbcd51056a71d6cba12b4847f1fb701fcaf7373f471a98bd52d766816bb5ae46`
- `tools/neuro-research/stop91.py`: `67539de66903c6adb824ab292d14155e4dc4710686924e96421d8fc5d5147541`
- `tools/neuro-research/inv16_seal.py`: `aa3ac4c709d3353f53e0a0a1f70109b1fae3b29a8d28657d30c91a0f7e658522`
- `tools/neuro-research/inv_seal.py`: `7720e76972ba55935b1b49e40fc062cd2243bb77fce13812d8ff33ee1a68d721`
- `tools/neuro-research/inv_eval.py`: `342192c374f9480361478ff8197b6430afb58e48d99152ba5adb5b9fbbfa57e2`
- `tools/neuro-research/eval/run_eval.py`: `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81`
- `tools/neuro-research/guard.py`: `0f01effe54264498894ea4973a3d597eae6322e8f4c4ef487f5d26ae7dba2938`
- `tools/neuro-research/gate93.py`: `e119952ea51b1ee50d599033a84742cde1f106a0fc3e7f1f1bc7fef2448dc9af`
- `tools/neuro-research/d93_chain.sh`: `2d1261706b9925439a82e56cc1e57dbbc944944f449d8e7e7051538c93c3d6f9`
- `docs/research/neuro/data/entry-paths.json`: `3f9424c04c54e95ce663f18345ee67299bfda2062aec399552a2eafaa8d19db6`
- `docs/research/neuro/data/entry-paths-v2.json`: `2b290a4559d87988d6af51d912b48b56c319f6fcc5aa8cc9c77e9f0d65127f68`
- `docs/research/neuro/data/inv-brief-v19.md`: `016372207917842e97232087ef4ab30f011f878dccc546f5036493b94755bf41`
- `~/.cache/hookprobe-neuro/models/ftN-q4_k_m.gguf`: `08f24ea9b002586acba6df258bebb0aef05e840c03c6bcc6a53960bce3cb3a4b`
- `~/.cache/hookprobe-neuro/w/llamacpp/llama-b12477/llama-server`: `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13`

**Disclosed:**
- `render93.py` and `gate93.py` were dry-run on two hand-written cases in the scratchpad, plus one negative case
  without an exposure result, which render93 rejects.
- The per-class counts in §2 come from the table, not from any evaluation set.
- The design follows doc 92 §8, which found `ssvc_rows` too small to matter. Automatable on KEV rows is the signal.
- No model ran.

## 8. Seal (2026-12-08, before any model has seen v19)

**inv-blind v19 (typed):** `8905b6f975905f87e76e3e2c36b4a4ca8041a128cc8e34be2a8ec9bd2119521b`.

**Seal checks: PASS** on the second attempt.
- The first attempt failed on one item, "non-.example domain". A query parameter inside a quoted URI had a dotted
  lowercase value, which the author's validator did not check.
- The author added the seal's exact rule to its validator and changed that one value (dot to underscore). Only that
  one case changed (clears-045, the author's line-by-line diff). I did not open it.

**Counts (no model):**
- 120 cases: multi 60, clears 60, 14 Romanian.
- 210 RESULT lines: exposure 120, reputation 45, flows 24, dns 21. 30 cases have one result and 90 have two.
- Collisions: 0 against inv-blind v1–v18.
- Exposure results:
  - by class: workstation 15, camera 15, nas 14, router 14, unknown 12, media 11, server 10, printer 9, ics 8,
    phone 7, edge 5;
  - 98 with a product.
- The author's roles:
  - clears: exposure as background 48, exposure explaining 12;
  - multi: open 50, conclusive 10.
- **The author says it used fictional product names.** So few exposure results will match a real KEV product. The
  clause is class-level and appears either way.
- **render93: PASS.** The two forms differ in 108 cases (the 12 unknown-class cases are identical). Typed outcomes
  are equal: clears 52, none 128, supports 30.
- **Second annotator:** 29/30 = **0.967**, on a stratified sample of 15 multi and 15 clears. The one disagreement
  is a multi case where the annotator picked a different next check and marked it ambiguous.

I have not opened any case text. No model has run.

## 9. Result (2026-12-08, one look): PASS

Annotator agreement 0.967, so the run counts. `gate93.py`, as run by `d93_chain.sh`:

| System | all | multi | clears |
|---|---|---|---|
| BASE: ftN + results88, exposure as now | 0.592 | 0.417 | 0.767 |
| NEW: ftN + results93, exposure + automatable clause | 0.592 | 0.417 | 0.767 |
| always none | 0.500 | 0.000 | 1.000 |

- **G1–G4 pass.**
- Discordant pairs: 0 in multi, 0 in clears, and 0 in every exposure class.
- Alarm shift 0 in both directions.
- Device stops: 46, the same in both arms.
- No unreturned CVE id.

**Checked after the gate, counts only:**
- The clause reached the model: it appears in 108 dev93 contexts and 0 dev88 contexts, and exactly those 108
  contexts differ.
- ftN's parsed answer (tool and arguments) was **identical in all 120 cases**. Only latency and token counts
  differ.

**What this means:**
- **No harm, and no effect.** ftN ignores the clause when it picks the next step. That is what a no-harm test can
  show (§5), and also its limit: the clause does not make the investigator any better.
- Its value is the owner-facing explanation. Whether the summary uses it was not tested here (§5).
- **The decision:** the Conductor may mirror the clause with ftN. That means:
  - the per-class automatable count from `entry-paths-v2.json`;
  - exposure93's one clause, with the unknown class unchanged.

**Mirror vectors:** `data/results93-vectors.jsonl`, 110 vectors from `results93_vectors.py`.
- Contents: 11 classes × 10 product strings, each with the line, outcome and the class's automatable count.
- 100 vectors carry the clause, and 7 are `supports`.
- SHA-256 `51c6f9b8cca10963e5ad111aff993a854a2e43d79bca652da5239e9e08f60b19`.

**Spent:** inv-blind v19.
