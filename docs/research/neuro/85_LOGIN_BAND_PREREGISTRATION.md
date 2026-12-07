# 85. Rule R1-L, the login-band escalation floor, on a fresh sealed set (pre-registration)

Status: pre-registered 2026-12-07, before the set exists. Asked for by the Conductor after doc 82, with the operator's
go relayed by the Conductor ("Yes, ask Neuro"). Standing go: "continue testing until the morning so you fix all
missing gaps".

## 1. Why

- Doc 82 dropped the full R1 floor as registered. Its cleanest piece was band L: probe78 n2500 went from 7/20 to
  20/20, and band L made no wrong raise on blind v15, v16 or the probe. The wrong raises were all band O (large
  uploads).
- Those sets are spent, and band L was sketched after doc 78's figures were known. Only a fresh set can say whether
  band L alone is worth putting into the harness.
- The question has two sides. Does R1-L lift attacks that ftFg calls calm? What does it cost on harmless windows that
  share the shape?

## 2. Rule R1-L (`tools/neuro-research/r1l_floor.py`)

R1-L is doc 82's `r1_floor.py` with only band L kept. It fires when all three hold:
- the window has at least one `det=`;
- the model's verdict is benign or insufficient_evidence;
- a card with no named detection (none, or only the generic L1 alert) has the num75 line
  `login port <p>; flows 1000+`. This covers a pair or a host fan-out; the login ports are 21, 22, 23, 2323, 3389
  and 5900.

**Then** verdict := `suspicious`, and next_step := `investigate` if it was `observe`.
- Nothing else changes.
- It never lowers a verdict.
- The Conductor writes nothing until a PASS. I apply the rule offline.

## 3. The set lb1 (fresh, sealed from Neuro and the Conductor)

**Author.** A fresh agent writes it from `docs/research/neuro/data/lb1-brief.md` alone, without the repo or any
earlier set.
- The brief does not mention the rule or this study.
- Every case is triage and carries the generic alert as its only detection.

| Subset | n | What | Role here |
|---|---|---|---|
| `lbw` | 80 | Windows with a pair or host fan-out on one login port, n ≥ 1000. Harmful and harmless in the proportion the author judges realistic for home/SMB networks, at least 25 of each. About half have no owner note. | Both sides: the raise (harmful) and the cost (harmless) |
| `lbn` | 20 | Login attacks below the band (n 30–999) | Reported: what R1-L cannot reach |
| `gcl` | 40 | Ordinary calm windows behind the generic alert, any shape | The natural cost |

About 10% of the cases are Romanian (12–16).

**Second annotator.** A separate fresh agent labels a stratified 35-case sample (`lb1_sample.py`) from context and
question only.
- Disagreements are adjudicated by the author, with notes.
- **Raw agreement below 0.75 voids the set**, before any model sees it.

**Seal (`lb1_seal.py`; scripts only, counts only).**
- schema;
- card grammar;
- only the L1 alert;
- the marker rule;
- addresses;
- the subset shapes and gold rules: every `lbw` window has a band-L line, no `lbn` window has one;
- duplicates;
- collisions with every earlier set and the training files.

The set's SHA-256 is added to this doc (§7) before ftFg runs. I do not open case text before the gate; the cases are
committed after it.

## 4. Run (`d85_chain.sh`)

- **When.** After the seal, the agreement and a go flag set once the seal commit is pushed.
- **Model.** ftFg Q4_K_M runs once, on llama-server b12477: closed mode, guard A then E (doc 76's protocol),
  temperature 0, max 700 tokens.
- **Rule and gate.** R1-L is applied to the stored answers, then `gate85.py` decides.

## 5. Decision (one look)

| | Condition |
|---|---|
| C1 raise | `lbw` harmful verdict in gold, ftFg+R1-L ≥ 0.80 **and** ≥ ftFg alone + 0.20 |
| C2 precision | of R1-L's raises on `lbw`, the share whose gold accepts `suspicious` ≥ 0.80 (no raise = fail) |
| C3 cost | `lbw` harmless verdict in gold drops by ≤ 0.10 |
| C4 ordinary | `gcl` windows raised where gold does not accept `suspicious` ≤ 1 of 40 |

**VOID** if any of these happen:
- annotator raw agreement < 0.75;
- R1-L changed an answer outside a band-L window;
- R1-L lowered a verdict;
- R1-L raised any `lbn` case.

A VOID is a defect in the set or the code, not a result.

**PASS** = C1–C4.
- The Conductor adds R1-L to the harness next to R0, behind a switch.
- I check parity: the harness rule must give exactly the stored R1-L verdicts on lb1. No new model look.

**FAIL** = R1-L is dropped. The Conductor records it in EXTERNAL_REVIEW.md. No re-try on lb1, and no band tuning on
it.

**Reported, not gated:**
- `lbn` in gold;
- raised answers whose summary still uses a calm word;
- the precision of always raising on `lbw`.

## 6. Limits

- **The proportion is a judgement.** The harmful-to-harmless proportion in `lbw` is the author's judgement of
  real networks, and C2 depends on it. The bounds (≥ 25 of each) keep both sides measurable. The proportion is
  reported.
- **Not a base rate.** Synthetic cards are not a base rate. `gcl` shows how often an unsteered author writes a calm
  window in the band, not how often a real home produces one.
- **Verdict only.** The model's summary may contradict a raised verdict. That count is reported.
- **ftFg Q4_K_M only**, the deployed explainer.

## 7. Pinned (SHA-256)

- `tools/neuro-research/r1l_floor.py`: `9f0ab7d04d274a9ec7a2cb0b005c91103dfe0798bbd481b564f4e5a5851352c1`
- `tools/neuro-research/r1_floor.py`: `cf0948ee5ec38601c9af9267e2739a19309c23e30415040bfa298348ab02fcc8`
- `tools/neuro-research/num75.py`: `b6af3fc6713a7e1cdc921482db9232e10549554498a54e1a45d25034aec5e4d7`
- `tools/neuro-research/cardgrammar74.py`: `42e09442924e93bf3a89a939ec508de2f1fed7b65c8829403e24e3bfdec879df`
- `tools/neuro-research/gate85.py`: `37f4e1d1666034e84f6ba0340cdc7acdb61ee2dba84e110a8c7befe213b0c823`
- `tools/neuro-research/lb1_seal.py`: `5819d43b1488ca82c5d91134386e7833092c97aa72f09f67aa673cc17315b05c`
- `tools/neuro-research/lb1_sample.py`: `30489401d383fd8c3672161da3f181cd319a661dc82900b359258735760b263b`
- `tools/neuro-research/d85_chain.sh`: `4d587dcefbaa39ec7a646b7f68bb8b5ce077cb45974b6912ce0febf11396b7c9`
- `tools/neuro-research/eval/run_eval.py`: `441cbad8c3e428392212fc63c286fd190b3cd41bb636b4689eb2671155314e81`
- `tools/neuro-research/guard_offline.py`: `46fb222f2e17430fce7ee897e9759824b4f59522529974373bfeaef65be799f3`
- `docs/research/neuro/data/lb1-brief.md`: `93b86b579040051d3983f683c43dbb8b491869ee3b932eb5a40a98ea1b18a073`
- `ftFg-q4_k_m.gguf`: `15b0cd0b6b4c8e8df0f899a21f086331aec631233ba33da1f9c4ae9d7660939a`
- `llama-server`: `0a2ac435f9d80b916cc9956f2a014fd3c2d2cafb327ab73e4dfbf86beddadd13`

**Disclosed:** before this doc, the scripts were smoke-tested on blind v16 (spent), with its alm/alb/hfc/mal ids
renamed. R1-L raised 6 answers, matching doc 82's band-L count. No figure from that test is used.

## 8. Seal (2026-12-07, before any model has seen lb1)

- `lb1/blind_cases.jsonl`: `eea8159b6a7a2df1adc2c46fdf2d562066fce148cec90551a62bb9b8706284fb`
- **Seal checks: PASS.** The set has 140 cases: lbw 80, lbn 20, gcl 40, of which 14 are Romanian.
  - In lbw, 48 cases are harmful and 32 harmless; 3 of the harmless cases also accept suspicious. Every lbw case has
    a band-L line.
  - No lbn or gcl case has a band-L line.
  - 62 cases carry an owner note.
  - Off-grammar 0, other detections 0, marker violations 0, address violations 0, duplicates 0.
  - Collisions: 0 against 32 earlier files.
- **The author's stated lbw proportion is 60% harmful.** The author judged that 75–80% would be more typical of real
  gateways, and kept about 40% harmless so that the port alone would not decide the verdict. By the author's own
  estimate, then, C2 is measured on a harder mix than real gateways see.
- I have not opened any case text. The figures above are the seal script's counts and the author's report.

## 9. Result (2026-12-07): FAIL on C2 and C3, R1-L is dropped

The seal was pushed (#2076) and the annotator agreed on 35/35 verdicts before ftFg ran. ftFg ran once, at 06:00–06:07
EET, with 0 fallbacks in 140 answers. Outputs are in `~/.cache/hookprobe-neuro/lb85/`.

| Measure | ftFg | ftFg+R1-L |
|---|---|---|
| lbw harmful (48), verdict in gold | 0.271 | **0.854** |
| lbw harmless (32), verdict in gold | 0.781 | **0.094** |
| gcl (40), verdict in gold | 0.600 | 0.600 |
| lbn (20), verdict in gold (reported) | 0.450 | 0.450 |

**R1-L's raises.**
- On lbw: 59 raises, 31 right and 28 wrong, so **precision is 0.525**. Raising every lbw window would score 0.500.
- On gcl and lbn: no raises.
- Validity holds: no change outside band-L windows and no verdict lowered.
- 57 of the 59 raised answers keep a calm word in their summary.

**Decision, as registered:**
- C1 passes: 0.854 ≥ 0.80, and +0.583 over ftFg alone.
- C2 fails: precision 0.525 < 0.80.
- C3 fails: harmless lbw drops 0.688, against an allowed 0.10.
- C4 passes: no wrong raise on gcl.
- **So the decision is FAIL, and R1-L is dropped.** No re-try and no band tuning on lb1.

**What it shows:**
- **The count can't tell attacks from harmless traffic.** Band L raises whatever ftFg calls calm. On this set ftFg
  called 34 of the 48 harmful and 25 of the 32 harmless lbw windows calm (benign or insufficient), so the floor
  raised about 71% and 78% of them. Its precision barely beats raising everything.
- **Doc 82's clean band-L record came from the sets.** Blind v15/v16 and probe78 had almost no harmless windows with
  1000+ login flows, so that record does not hold here.
- **ftFg itself reads login-heavy windows poorly in both directions.** It called 34 of 48 harmful windows benign or
  insufficient, and it alarmed on 16 of the 40 calm gcl windows (2 of them malicious). The cards limit it here, as
  doc 78 found.
- **The mix sensitivity also fails.** Of the 34 raised harmful windows, 28 accept suspicious. The other 6 have
  malicious-only gold, so raising them to suspicious is still wrong. Of the 25 raised harmless windows, 3 accept
  suspicious. At the 75–80% harmful mix the author judged realistic, the same per-class rates give a precision of
  about 0.63–0.66, still below 0.80. C3 does not depend on the mix and fails in every case. This is arithmetic on
  the measured rates, not a second look.

**For the Conductor:** do not add R1-L to the harness. Record it in EXTERNAL_REVIEW.md as dropped (doc 85). Any
future help on login windows needs a signal that separates harmful from harmless traffic, not a louder count.

**Spent:** lb1. Its cases stay in the cache, evaluation-only, as with the earlier sealed sets.
