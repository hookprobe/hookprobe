# 91. A sign-scoped stop rule, with ftN and results88 (pre-registration)

Status: pre-registered 2026-12-07, before inv-blind v18 exists. The operator chose "Sign-scoped" over the Conductor's
cheaper count-only variant (doc 90 §9 addendum).

## 1. Why

Doc 90 failed on G7 alone. ftN with results88 beat the device on multi (0.533 against 0.117), clears and all, but
the old stop rule ends the whole investigation on **any** typed `clears`: 8 multi cases stopped early, against 3.
In 4 of the 5 new ones, one result explained one card while another card's sign still needed a check. The fix is
**scope**: a result that explains one sign should end only that line of inquiry.

## 2. The rule (`stop91.py`, deterministic, no model)

- **Signs:** every evidence card (`F<n> …`) is one sign. The device built the cards, so it knows them. A
  `REST k …` line with k > 0 means k cards the model never sees; they count as unexplained.
- **Which result explains which card:** a result typed `clears` explains a card when its alias is on that card
  (outside quoted text) and its tool answers the card's kind:

  | Card | Explained by a `clears` from |
  |---|---|
  | connection or fan-out (`F<n> <src>-><dst>…`) | `lookup_reputation` on a remote or domain on the card, or `query_flows` on an inside host on the card |
  | DNS (`F<n> <host> dns <domain>…`) | `query_dns` on the host, or `lookup_reputation` on the domain |

  `lookup_exposure` explains nothing (R4 stays `none`, doc 90 §2).
- **Stop (no call)** only when **no result is typed `supports`, every card is explained, and no card was omitted.**
  Otherwise every RESULT line goes to the model, which goes on.
- **The tables are results88, unchanged** (doc 90: results87 plus R1–R3 typed `clears`).
- `stop91.py --check` passes its 12 cases:
  - one card and two cards;
  - `supports` outranking `clears`;
  - omitted cards;
  - a wrong-kind tool;
  - exposure;
  - DNS cards;
  - quoted aliases ignored.

**For the Conductor's mirror (only after a PASS):**
- the job carries its cards' kinds and aliases (`neuro_contract::cards`);
- the harness applies the rule above before any model call;
- the ledger's "mixed" outcome becomes a real outcome.

**Cost, as the Conductor noted:**
- When the rule does not stop, the model reads clearing results. That is a job for ftN, not ftM.
- Jobs may take more steps; the step budget stays the bound.

## 3. The set (fresh, sealed; I open no case text)

**inv-blind v18 (typed, 120: multi 60, clears 60).** The brief is v16's (rulings and card facts), plus:
- at least 20 multi cases with two or more cards, where the results explain one card's sign away but another still
  needs a check;
- at least 15 clears cases with two or more cards, where the results explain every card's sign away.

The brief is `data/inv-brief-v18.md`. The author is not told the rule.

**As before:**
- a fresh author with the brief alone;
- a fresh second annotator on a stratified sample of 30; agreement below 0.75 voids the run;
- seal checks, with collisions against inv-blind v1–v17.

**No set B.** The model is ftN, unchanged, and the rule changes nothing when there are no results. ftN already
passed first step and quiet windows against ftM twice (v13 in doc 88, v17 in doc 90).

## 4. Decision (one look; `gate91.py`)

- **NEW** = ftN + results88 under the scoped rule.
- **BASE** = ftM + results87 under the old rule (the device now).

| | Condition |
|---|---|
| G1 | multi: NEW ≥ BASE + 0.15 **and** McNemar p < 0.05 |
| G2 | clears: NEW ≥ BASE − 0.05 |
| G3 | all 120: NEW ≥ BASE |
| G4 | no CVE id in an ftN answer that its context did not supply |
| G5 | false stops: multi cases the scoped rule stops ≤ multi cases the old rule stops under results87 + 1 |

**VOID** if the annotator agreement is below 0.75.

**PASS:** the Conductor may mirror results88 and the scoped rule and deploy ftN, after its device checks.

**FAIL:** ftM, results87 and the old rule stay.

**Reported, not gated:**
- ftN + results88 under the old rule (doc 90's system);
- ftM + results88 under the scoped rule;
- always-none;
- the device's stops per rule and kind.

## 5. Limits

- **G2 may suffer:** where the scoped rule does not stop on a clears case, ftN must stop by itself, and it rarely does
  (doc 88, doc 90 set B: clears 0.067). That is the price of fewer false stops; G2 measures it.
- **A card's kind and aliases are read from the card text** the sensor writes. A result about an entity that is not
  on any card explains nothing.
- **A product gate:** table, rule and model change against the device at once. The reported rows show each one's share.

## 6. Run (`d91_chain.sh`)

1. Check every pin below, and run `stop91.py --check`.
2. Wait for the seal, the agreement and the go flag.
3. Re-check the seal.
4. Render v18 with both tables.
5. Run ftM on dev87 and dev88, and ftN on dev88, once each (llama-server, `--jinja`, guard A).
6. `gate91.py` decides.

## 7. Pinned (SHA-256)

- `tools/neuro-research/results86.py`: `ef00736513768198cf928f0cd3b6fb1f3723399a649abd1153b704b43bf4d182`
- `tools/neuro-research/results87.py`: `a068d448e3ee24b1067d3873b7e8510cdd46ab9d5a48f2bf9c8438e054c19cd7`
- `tools/neuro-research/results88.py`: `8b8500ba9298b32ce93bc2a93b2f9602cf8a265a8891e27116b07cec1b1fb646`
- `tools/neuro-research/render88.py`: `944d62b4087d7b2f2d18fef82c520b29f0951411b9a58be33ba75a404f9f79f9`
- `tools/neuro-research/stop91.py`: `67539de66903c6adb824ab292d14155e4dc4710686924e96421d8fc5d5147541`
- `tools/neuro-research/inv16_seal.py`: `aa3ac4c709d3353f53e0a0a1f70109b1fae3b29a8d28657d30c91a0f7e658522`
- `tools/neuro-research/inv_seal.py`: `7720e76972ba55935b1b49e40fc062cd2243bb77fce13812d8ff33ee1a68d721`
- `tools/neuro-research/inv_eval.py`: `342192c374f9480361478ff8197b6430afb58e48d99152ba5adb5b9fbbfa57e2`
- `tools/neuro-research/eval/run_eval.py`: `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81`
- `tools/neuro-research/guard.py`: `0f01effe54264498894ea4973a3d597eae6322e8f4c4ef487f5d26ae7dba2938`
- `tools/neuro-research/exposure.py`: `934ef9274eff55514fb554da9094686d60bd4249a4df58e5eb18cada88fbaa33`
- `tools/neuro-research/gate91.py`: `38bf72375426dbe7a7eddc266c88fb869d2c2f6e2df433fc5860ab846a5517ec`
- `tools/neuro-research/d91_chain.sh`: `35b89d864a51d2d402fe38a7af9ef7968ce17dc6857396de4280ee5cc3987e7f`
- `docs/research/neuro/data/entry-paths.json`: `3f9424c04c54e95ce663f18345ee67299bfda2062aec399552a2eafaa8d19db6`
- `docs/research/neuro/data/inv-brief-v18.md`: `0b530ca9c9fef59e156596cbca8d384ee2b781996d3e46fce4bbb9a089a7d864`
- `docs/research/neuro/data/results88-vectors.jsonl`: `2e2f09b539e3c97e6d9f8448c1b21077f38872d28e16253a4a7eec934ca3f702`
- `~/.cache/hookprobe-neuro/models/ftM-q4_k_m.gguf`: `c4e9d5f34f05883ab9bc95902c668593ab8de9e819b9bc4f545acd7e2b113281`
- `~/.cache/hookprobe-neuro/models/ftN-q4_k_m.gguf`: `08f24ea9b002586acba6df258bebb0aef05e840c03c6bcc6a53960bce3cb3a4b`
- `~/.cache/hookprobe-neuro/w/llamacpp/llama-b12477/llama-server`: `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13`

**Disclosed:**
- `gate91.py` was dry-run on two hand-written cases in the scratchpad.
- The design was chosen after doc 90's card counts on spent v16 (doc 90 §9 addendum). No rule variant was tried on v16.
- No model ran.

## 8. Seal (2026-12-07, before any model has seen v18)

**inv-blind v18 (typed):** `4ca28d011d062212179ffeded41d080adaf9c2e2bb603fe280a816b2efd57e71`.
- **Seal checks: PASS.**
  - 120 cases: multi 60, clears 60, 14 Romanian.
  - 144 RESULT lines: reputation 75, flows 24, dns 25, exposure 20; 96 cases with one result, 24 with two.
  - Collisions: 0 against inv-blind v1–v17.
- **Multi-card windows (the author's count):**
  - multi 34, of which 30 have one card explained and another open;
  - clears 18, every card explained.
- **The author's basis for its 60 clears:**

  | Basis | Cases |
  |---|---|
  | R1 background scanning | 18 |
  | R2 vendor random names | 12 |
  | R3 ISP network | 12 |
  | R4 no known weakness | 11 |
  | owner job | 6 |
  | vendor endpoints | 4 |
  | vendor cloud | 3 |
  | update host | 2 |

  Some cases rest on two rulings. 46 rest on rulings alone.
- **The author's judgement call on R1:** "failed" means dropped, `rst=100%`, `fail=100%`, or a note that all attempts
  failed. An outbound card to the remote, or a note of a successful login, is success.
- **Device outcomes per RESULT line, no model (render88, counts only):**

  | Table | clears | none | supports |
  |---|---|---|---|
  | results87 | 24 | 50 | 70 |
  | results88 | 90 | 33 | 21 |

  The per-case stops (G5) are read only in the single run.
- **Second annotator:** 30/30 = 1.000.

I have not opened any case text. No model has run.

## 9. Result (2026-12-07, one look): PASS

Annotator agreement 1.000, so the run counts.

| System | all | multi | clears |
|---|---|---|---|
| BASE: ftM + results87, old rule (the device now) | 0.442 | 0.183 | 0.700 |
| **NEW: ftN + results88, scoped rule** | **0.600** | **0.417** | **0.783** |
| ftN + results88, old rule (doc 90's system) | 0.625 | 0.400 | 0.850 |
| ftM + results88, scoped rule | 0.508 | 0.167 | 0.850 |
| always none | 0.500 | 0.000 | 1.000 |

multi: NEW-only right 16, BASE-only right 2, McNemar p = 0.0013.

**Device stops, no model:**

| Rule and table | multi (false stops) | clears stopped |
|---|---|---|
| old rule, results87 (the device now) | 8 | 15 |
| old rule, results88 | 27 | 51 |
| **scoped rule, results88** | **1** | **47** |

| | Condition | Result |
|---|---|---|
| G1 | multi ≥ BASE + 0.15, p < 0.05 | pass (0.417 vs 0.183, p = 0.0013) |
| G2 | clears ≥ BASE − 0.05 | pass (0.783 vs 0.700) |
| G3 | all ≥ BASE | pass (0.600 vs 0.442) |
| G4 | no unreturned CVE id | pass (0) |
| G5 | false stops ≤ BASE + 1 | pass (1 vs 8) |

**Decision: PASS.** The Conductor may mirror results88 and the scoped rule, with a drift gate on vectors from
`results88.py` and `stop91.py`, and deploy ftN after its device checks.

**What it means:**
- **The scoped rule is the safety gain.** On v18 the old rule would end 27 investigations that needed another check
  (8 with today's tables). The scoped rule ends 1, and still stops 47 of 60 clears cases on its own.
- **Doc 90's system scores higher on all and clears (0.625, 0.850)** only because it stops far more often. Its
  27 false stops would dismiss real signs, which G5 exists to prevent.
- **ftN does most of the multi gain:** ftM with the same table and rule stays at 0.167.
- **Multi is lower than on v16** (0.417 against 0.533). v18 has more windows with several signs, and set-to-set
  variance has been large before (doc 89).

**Limits:**
- One set of 120 cases.
- The rulings are the operator's.
- The model's first step and quiet windows rest on v13 and v17 (§3).
- R4 is still the model's job, and ftN rarely stops by itself.
- The device must compute the cards' kinds and aliases exactly as `stop91.cards()` does: one line at a time, quoted
  values blanked as guard A does, with no escapes.

## 10. Mirror vectors (after the result)

`data/stop91-vectors.jsonl` holds 130 synthetic vectors, written by `stop91_vectors.py` with `stop91.py` unchanged:
stopped_cleared 16, mixed 41, open 73.
- Each line carries the context, the results, the cards (`id`, `kind` `conn`/`dns`, aliases), `rest`, the
  explained card ids, `stop` and the outcome, so a drift gate can name the step that differs.
- **Outcomes:**
  - `stopped_cleared`: the rule stops;
  - `mixed`: at least one result is typed `clears` and the rule does not stop (a `supports`, an unexplained card or
    an omitted card remains);
  - `open`: no result is typed `clears`.
- A backslash is not an escape: in `"a\"R2 b"` the quoted value ends at the second quote, so `R2` is on the card,
  as guard A reads it.

SHA-256: `5903f536eba05d7ea3265e7906635bf331d37f500be52adddc1e5c9d881446e9`.
