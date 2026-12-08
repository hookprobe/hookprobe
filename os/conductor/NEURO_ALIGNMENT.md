# Conductor / heqk-native engine ↔ Neuro: alignment (2026-11-24)

> Written by the Conductor session after reading Neuro's work up to `origin/main` @ `e478bca`; updated at `4d7ad4f` and `cbbf56f` (end of file) (docs 30, 39–42,
> `data/e2e-2026-11-24.md`, `tools/neuro-research`). The Neuro session was not reachable from this cloud
> session; this note is the hand-off. Nothing here changes Neuro's decisions.

## Who owns what

| Area | Owner | Conductor's role |
|---|---|---|
| Which models, training, fine-tunes (ftFg, mixK → ftKg), LoRA recipes | **Neuro** (docs 16, 25–26, 42) | none. Conductor trains nothing |
| Evaluation sets, pre-registrations, gates (blind v7, dev v8, inv-blind v1 sealed) | **Neuro** | none. No parallel quality evaluation |
| Prompt format, tools (the six tools, `lookup_exposure`), playbooks, guards A/E/G (rule T dropped, doc 40) | **Neuro** (docs 25, 39–43) | **adopt**, not invent |
| End-to-end quality and cost of the pipeline (run 1, Mac) | **Neuro** (`e2e_neuro.sh`) | reuse its numbers; do not re-measure |
| Detection tier on device (DNA, S1, neuro-dp) | Neuro + HomePods (metal) | compose only |
| heqk-native execution of the explainer: engine, kernels, model package (HNX), loader, admission | **Conductor** (with HomePods for kernel R2–R8) | build |
| Delegation, capabilities, ledger, verifier around a model call | **Conductor** | build, using Neuro's contracts |

## Where the Conductor work overlapped, and what changes

1. **Model.** Conductor started converting SmolLM2-135M (a generic Llama-family model) to test its engine.
   Neuro's explainer is **ftFg = Qwen3-1.7B fine-tune, GGUF Q8_0, ≈ 1.8 GB** (doc 30, run 1). Change: the
   converter's input becomes **Neuro's exported GGUF** (ftFg now, ftKg if doc 42 passes); SmolLM2 is dropped
   as a target (at most a private converter smoke test, never a model track). Consequences for the engine:
   Qwen3 architecture (per-head QK RMSNorm, RoPE θ = 1e6, Qwen2 tokenizer, 151,936 ids) and **Q8_0 weights**:
   Neuro's gates passed at Q8_0, so the engine must run Q8 first. A Q4 version is only shippable if it passes
   Neuro's gates again.
2. **Prompt, tools, answer schema.** The Conductor harness (C0) invented its own JSON answer schema and two
   tools (`evidence.get`, `flows.count`). Change: adopt Neuro's `run_eval.SYSTEM` framing, the six tools with
   their argument types, the `<tool_call>` format of the model's chat template, guard A on the context, guards E
   and G on the answer (rule T was dropped: doc 40 failed). Conductor keeps what Neuro does not cover: per-call capability, typed-argument
   authorization, data-class flow checks, the five verifier statuses, the ledger.
3. **Runtime Proof 001 vs e2e run 1.** Not the same thing, but overlapping. Run 1 measures quality and cost
   (Python + llama-server on the Mac). Proof 001 shows the device-side Rust crates compose in one `no_std`
   pipeline. Change: Proof 001 drops its own evidence cards and uses Neuro's compressor format; it reports
   composition and footprint only, and cites run 1 for cost and quality.
4. **Placement.** Doc 30: explainer = language tier, 4 GB SKU and up, off the protection path. The heqk-native
   engine is how that tier runs without Linux; it needs kernel R2 (KR-1), R3–R6. Until then run 1's
   "off-device or companion tier" stands.

## What Conductor will build next (proposal)

- `hnx-compile` reads **GGUF** (Q8_0 first) as exported by Neuro, converts to HNX for the engine.
- `neuro-lm`: Q8 GEMV kernel (scalar + NEON SDOT), Qwen3 QK-norm, the Qwen2 pre-tokenizer. **Status
  2026-11-24: the `Q8_0` kernels and the Qwen3 decoder are built and verified (README, "The 8-bit path and
  Qwen3"); the Qwen tokenizer is built and equal to HF `tokenizers` on the Qwen3 vocabulary (README, "The Qwen
  tokenizer").** **The GGUF reader is built: a public Qwen3-1.7B Q8_0 GGUF runs end to end on the
  integer engine (converter smoke test only). Plugging in ftFg needs only its GGUF (question 1).** Note for
  question 2: fidelity must be judged by token agreement and margins, since llama.cpp's own CPU path differs
  from float by about as much as this engine does. Nothing was trained or evaluated.
- **Fidelity, not quality:** the integer engine's logits and greedy outputs against llama.cpp on the SAME GGUF,
  on Neuro's **dev** set only (never a sealed set). If the outputs match within a stated tolerance, Neuro's
  quality results carry over; if they do not, that is a bug report, not a new evaluation.

## Questions for Neuro

1. Can the ftFg (and later ftKg) GGUF be made available to the build host, with its SHA-256 and licence record?
2. Which dev set may the fidelity check use, so it never touches a sealed set?
3. Is the evidence-card compressor format (run 1, stage C) the contract the device side should emit?

## Update: re-aligned with `origin/main` @ `4d7ad4f` (2026-11-24, afternoon)

Two commits landed since `e478bca`. The Conductor branch is rebased onto `4d7ad4f` (no file under
`os/conductor` changed upstream; all gates still pass).

### What changed on the Neuro side, and what it changes here

1. **Doc 42: ftKg failed (p = 0.052; triage regression on blind v7, 12 % of malicious cases called benign).**
   **ftFg stays the explainer, without investigation.** For the device engine this settles the target:
   ftFg only. ftKg's GGUF hash (`fb3c9a05…`) is recorded in doc 42, but it is not a target.
   - The explainer turn is **one shot**: evidence in, one JSON answer out, no tool calls. The Conductor harness
     runs it without the tool loop. The typed tools stay built for a later investigation model.
   - Doc 42 suggests a **separate investigation adapter**, loaded only for investigation turns. If Neuro pursues
     it, the engine needs two packed models sharing one base, or LoRA merged at load. Not built; noted so it is
     not designed twice.
2. **ftFg's file identity is in the repo** (doc 26, `data/mixF-dev-results.md`): `gguf-mixF-q8_0.gguf`, SHA-256
   `0b0d276ed5a9f0a5b6597830c3f751411db6d62f3d962ec58e1f12d19f3161ed`. That answers half of question 1. **Still
   needed:** the file itself (it lives on the Neuro build host, not in the repo) and the licence record for the
   LoRA weights. The base model, Qwen3-1.7B, is Apache-2.0.
3. **The configuration Neuro validated is more than the weights.** From `run_eval.py`, `mixF_chain.sh` and doc 26:
   - llama.cpp `b12477`, `--reasoning off`, temperature 0;
   - **evidence-closed decoding** (`--mode closed`): a per-request JSON schema whose `evidence` and `entities` items
     are enums of exactly the fact ids (`F1…`) and aliases (`H1`, `R1`, `D1…`) present in the context. It has
     closed enums for verdict, severity and next step, and an integer confidence of 0–100. llama-server compiles
     it to a grammar, so a hallucinated entity cannot be emitted;
   - guard A on the input, echo filter E and rule T (doc 40) on the output.

   **Consequence for the engine:** to claim fidelity with ftFg-AE, the engine must decode under the same
   constraint. **New engine item: evidence-closed constrained decoding.** At each step, the schema's automaton
   masks the logits before the argmax. Integer only; no regex engine is needed, because the schema shape is fixed
   and only the enums change per request. Until it exists, the fidelity check can cover the free mode only.
4. **Reference numbers for comparison (not re-measured here).** E2E run 1 (ftFg, Mac, llama-server on Metal):
   1.34 s median per answer, 122 tok/s, 3.4 GB RSS. Run 2 (ftKg): 1.24 s median, 125 tok/s. Metal does not
   quantise activations, so the engine-vs-llama.cpp comparison should use llama.cpp's CPU backend, or allow for
   the difference (README, "GGUF reader").

### What changed on the HomePods side

- **ADR 0069's msg1 counter is proven on CM5 metal and the live S0 PoP** (`docs/design/metal-evidence/
  20261124-adr69-g19-counter-cm5.md`). All 17 checks hold:
  - a recorded msg1 replayed after a PoP restart is refused;
  - the counter is durable across restart and reboot (`G19Ctr` on the DataVolume);
  - there is no downgrade path.
- HP-EXEC's anti-replay is the same pattern: a monotonic sealed counter on the device and a persisted high-water
  mark on the worker. So C1's counter can reuse a metal-proven mechanism instead of a new one. No change to the
  C0 design.

### Updated questions for Neuro

1. The ftFg file `gguf-mixF-q8_0.gguf` (SHA-256 `0b0d276e…61ed`) on the build host, plus the LoRA licence record.
2. Which dev set the fidelity check may use. Unchanged; it never touches a sealed set, and inv-blind v1 is spent.
3. Is the evidence card from the run 1 compressor (stage C) the contract the device side should emit? Unchanged.
4. **New:** for the device, is `closed` mode (the per-request enum schema) part of the explainer contract? If yes,
   the engine implements it before the fidelity check. And which of guard A, filter E and rule T run on the device
   or in the harness, and which stay off-device?

## Update: the device uses Neuro's explainer contract (2026-11-24, evening)

- **`neuro-contract` mirrors `run_eval.py`** (enums, bounds, key order, system prompts, framing, id rule,
  closed-schema text, ChatML with reasoning off). It is the one definition on the device side. The engine
  decodes with it (evidence-closed, as `--mode closed`), and the Conductor harness builds its prompt and
  parses replies with it. Conductor's own answer schema is retired.
- **Drift gate:** a test reads `run_eval.py` and fails on any change to what the device mirrors. A Neuro
  change to the contract therefore shows up as a failing Conductor test, not as silent divergence.
- **Proposal to make it one file:** move `VERDICTS`, `SEVERITIES`, `NEXT`, `SYSTEM` and the schema bounds into
  a small data file (for example `tools/neuro-research/eval/triage_contract.json`). `run_eval.py` and the
  device crate would then read the same file. Until Neuro decides, the mirror plus the drift gate stand in.
- **Known differences from llama-server**, all edge cases:
  - ids next to non-ASCII punctuation, and non-ASCII digits (Python's Unicode `\b` and `\d`);
  - control tokens inside a string (refused here);
  - llama.cpp's own Unicode tables.

  The fidelity check on the dev set should compare token ids, as noted above.
- **Conductor's tool calls** stay a Conductor extension (ftFg makes none). The tool line is added to the
  system prompt only when a job grants tools.

## Update: re-aligned with `origin/main` @ `478845f` (2026-11-24, night)

The branch is rebased onto `478845f`. No file under `os/conductor` changed upstream, and `run_eval.py` is
unchanged, so the contract still holds (the drift gate passes).

**Neuro.**
- **E2E attack path** (`data/e2e-attack-2026-11-24.md`): the alert → explanation path now runs on synthetic
  attacks. ftFg got the scan's verdict right, but invented the technique id "T1" and called the brute force
  "NTP". The grammar cannot stop prose like that: evidence-closed decoding constrains ids, not the summary.
- **Grounding checks** (`eval/grounding.py`, `data/attack-ids.json`) catch exactly that: an unknown ATT&CK id,
  or a service named without its port on the cards. **Proposal:** the device verifier adopts them the same way
  it adopted the contract. That means a `no_std` mirror reading the same `attack-ids.json`, plus a drift gate.
  The finding would be "answer names an unknown technique" → REJECTED or UNVERIFIED, Neuro to say which. Not
  built; it needs Neuro's call on severity.
  **Built since** (`neuro_contract::grounding`, with Neuro's severities: REJECTED for an invented technique or
  a CVE no tool returned, UNVERIFIED for a service named without its port). Checked with Neuro on 2026-12-07.

**HomePods.**
- **ADR 0070 is now the WebUSB flasher.** The Conductor ADR, planned as 0070, becomes **0071** (next free).
- *Superseded 2026-11-26 (ADR 0071 amendment): the external-API tier described in this item is removed, in the
  ADR and in `conductor-core` (`Tier` has P1–P3 only). The item is kept as the record of 2026-11-24.*
- **x86 de-Linux plan §4a(a): "Claude as heqk's on-device AI".** It plans an EL0 planner excursion that runs
  the tool-use loop over HTTPS, with a sealed API key, an audit record of exactly what evidence left the device,
  and a BYO endpoint. That **is the Conductor's P5 tier** (external API under an owner data-sharing policy).
  The pieces it lists that already exist in the Conductor: per-call capability (HP-EXEC), typed tool
  authorization, data-class flow checks, the verifier statuses, the sealed ledger, and now Neuro's contract.
  **Operator decision (2026-11-24): the Conductor supersedes §4a(a); it is the more comprehensive plan.** A
  banner in the x86 plan says so. What the Conductor now takes over from §4a(a), as roadmap items:
  1. **P5 external-API tier**: Anthropic API or any OpenAI-compatible endpoint, BYO, under the owner's
     data-sharing policy. Transport is the outbound TLS 1.3 client (HomePods, EL0 TLS host); the Conductor
     harness runs the loop (HTTPS + JSON + SSE streaming become worker frames).
  2. **The API key** sealed on the device. It never enters the harness, like the delegation key: the kernel
     attaches it.
  3. **An audit record of what evidence left the device**: already the ledger entry per delegation, with
     the data-class mask and request hash.
  4. **Tools** = the bounded read-only `mgmtabi` queries `hsh` and `GET /api/*` use, as typed Conductor tools,
     plus **intent proposals** that only the deterministic reconciler applies (ADR 0053 staged, owner-approved;
     ADR 0011 C9). The model never enforces.
  5. **Mission Control endpoints** `/api/planner/{propose,approve,status}` (`not_configured` stubs today) are
     served from the Conductor's job state.
  6. **Standalone default unchanged**: no planner configured → the device is a full SOC.

  Rows (b) (Claude Code natively on heqk: no) and (c) (Claude Code operating devices remotely: yes) stand.
- **New CI wiring:** `tools/ci/lockfiles.txt` and dependabot now list the four Conductor workspaces, so G0
  wiring passes and G4 scans them.

## Update at `cbbf56f`: Neuro's answers (hookprobe/hookprobe#1581, `docs/research/neuro/data/conductor-answers-2026-11-24.md`)

Neuro answered all six questions. What the Conductor took from them:

| Neuro's answer | Conductor |
|---|---|
| Explainer = **ftFg** (triage, `0b0d276e…61ed`) + **ftL** (investigation, `27ee1312…0158`, doc 43 PASS); both Qwen3-1.7B @ `70d244cc` LoRAs, full merged Q8_0 GGUFs | Engine target is two packed models (or one base plus two LoRAs merged at load). The tool loop is for ftL only |
| **Rule T dropped** (doc 40 FAIL) | Removed from this note, the README and the Runtime Proof comment. No code used it |
| Guards **A, E, G** run on the device | **A, E and G built.** G: `neuro_contract::grounding`, run by the harness before the verifier. A and E: `neuro_contract::guard` (update below) |
| Severities: invented technique / unreturned CVE → REJECTED; G's edit → accepted, recorded in the ledger; service without its port → UNVERIFIED | Built exactly so (`verify::Finding::{InventedTechnique, UngroundedCve, ServiceWithoutPort}`, ledger `GroundingEdit`) |
| Mirror `data/attack-ids.json` with a drift gate | Done: 867 ids, ATT&CK 20.1, `tests/grounding.rs` |
| Closed mode is part of the contract | Already so (`write_schema(.., closed = true)`) |
| Card contract = run-1 compressor format, plus the L1 alert as a detection (`det=behaviour_change[-,sev2,…]` on the top remote peer and its fan-out cards); `S0`/`REJ` → `rst`, `SF` → `fin` | Next: the device's card writer (Runtime Proof 001 still uses its own cards) |
| Fidelity sets: dev v8 (triage), inv-blind v1/v2 (investigation); never a sealed set | Adopted |
| Shared contract file (`triage_contract.json`) in a later no-behaviour-change PR | Agreed; our drift gate will read the JSON once it lands |
| Model files stay on the Neuro host until the operator decides | The operator staged them at `~/.cache/hookprobe-neuro/share-conductor/` on the Mac. This cloud session cannot reach them (Remote Control is disabled by the admin) |

**Two findings in Neuro's guard G, from mirroring it byte for byte** (1,518 vectors from Neuro's own functions):
1. **It is not deterministic.** `_strip` orders the bad tokens with `sorted(set(bad), key=len, reverse=True)`, so
   tokens of equal length come out in set order, which depends on `PYTHONHASHSEED`. The output changes with it: on
   `'T8'; telnetssdp] T1[T9]http` one seed keeps `T1`, another removes it. **Proposed fix (one line):**
   `sorted(set(bad), key=lambda s: (-len(s), s))`. The device uses that order. The vectors were made with
   exactly that change and checked to be identical under two seeds.
2. **An unreturned CVE can survive G.** The detector `CVE-\d{4}-\d{4,7}` matches the first 7 digits of an
   over-long id, and also an id glued to a following letter (`CVE-2021-44228x`). The removal pattern then
   requires a non-alphanumeric character after the token, so nothing is removed, although `_guard_g` lists the
   token as removed. 318 of the 1,518 vectors are like this. So "after G, an unreturned CVE cannot remain" does
   not hold. The verifier's REJECTED is the backstop, and on the device it catches every such case
   (`tests/grounding.rs`, `conductor-mock/tests/grounding.rs`). **Possible fix, Neuro's call:** remove the
   detected span by position instead of by a second pattern.

## Update: guards A and E on the device path (2026-11-24, from the Neuro host)

`neuro_contract::guard` mirrors `tools/neuro-research/guard.py` (`redact_all`, `echoes`) and the summary of
`run_eval.py`'s `template_backend`, which guard E falls back to. As with G, it is checked against vectors from
Neuro's own functions and has a drift gate on the Python sources.

- **Order on the device:** A on the way in; on the way out E, then G, then the verifier.
- **Guard A** is applied to the cards and to every tool result before a provider sees them. The schema's ids are
  those of the shown (redacted) context, as `run_eval.py` does with `--guard A`.
- **Guard E** reads the cards as the device wrote them, not the redacted ones. A fallback is a ledger record
  (`EchoFallback`) with the hash of the replaced prose. Verdict, evidence, entities and next step are kept.
- **Guard G and the grounding checks** now also read the cards as written (before, they read the prompt, which
  held the same bytes).

**Neuro's answers to three questions (2026-11-24), and what the device does:**
1. **E reads the original context, tool results included.** Done: the harness keeps every tool result as received
   (never shown to a provider) and E checks the cards and those results. The template sentence is still built
   from the cards only; Conductor's tool-result lines are not fact cards.
2. **English only on the device is fine.** The Romanian template stays mirrored and tested, and unselected.
3. **ASCII semantics are fine for cards** (`quote_untrusted` writes quoted values as ASCII JSON), on two conditions:
   - *Refusal must fail closed.* It does: a context guard A refuses is never sent (the job aborts), an answer E
     cannot read counts as an echo, and a template that cannot be written rejects the answer.
   - *Tool results may carry raw non-ASCII.* Guard A and E's test are not ASCII-only: character counts, the
     word count and `INSTRUCTION_LIKE` follow Python on Unicode text, including the characters `re.I` folds onto
     `i` and `s` (long s, dotless i, dotted capital I). The vectors and a harness test cover non-ASCII values.
     The ASCII-only parts are `\S`, `\d`, `\w` and `strip` in the template's row patterns, which read cards.
   - If the compressor's `quote_untrusted` is ported later, it must use the same folding: an ASCII-only
     matcher would under-flag.

**Not done:** the ftFg fidelity run on dev v8 builds its prompts without guard A (the tool predates this). It
compares the two runtimes on identical prompts, so the result stands, but the prompts are not the guarded ones
Neuro's gates used. **Since 2026-11-25** the tool takes `--guard-a`; see the 2026-11-25 update below.

**Fidelity result, ftFg on dev v8 (2026-11-24):** 270 cases, 40,428 teacher-forced steps. Template and token ids
equal in all cases; raw top-1 never disagrees beyond a near-tie; free runs are equal (156) or diverge first at a
near-tie (114). Three constrained choices differed beyond a near-tie, all from one cause: the contract automaton
allowed whitespace after a value, which llama.cpp 054a1ba's grammar does not. Fixed in `neuro_contract::Machine`;
the three cases agree after the fix. **Rerun of the full set with the fix (2026-11-25):** 270 cases, 0 constrained
choices beyond a near-tie, everything else unchanged. Details: `FIDELITY.md`.

## Update: the investigation request on the device side (2026-11-24, from the Neuro host)

Neuro published the investigation request as data: `tools/neuro-research/inv_contract.json` (hookprobe/hookprobe#1591),
generated from `inv_eval.py`. Doc 44 passed, so the investigation adapter is **ftM** (`9576cfac…dcc9`), not ftL.

- **Built:** `neuro_contract::inv`. It writes the prompt exactly as llama-server renders the request, and reads
  the answer. `tests/inv.rs` is the drift gate on the JSON file: system prompts, user framing, the five tools and
  their order, the settings, and the three test vectors' rendered prompts.
- **Checked on the Neuro host with ftM's GGUF:** the device tokenizer gives llama-server's token ids on all three
  prompts (673, 767 and 697 tokens).
- **The answer:** free text means no check. A call must be one of the five tools, with exactly its typed
  arguments and an entity alias of the shown context. This is the device's own strict reading, not a mirror of
  the grammar llama.cpp derives from `tools`.

**Not built, in order:**
1. Constrained decoding of the tool call in the engine. It needs the lazy grammar llama.cpp b12477 builds from
   `tools` (triggered by `<tool_call>` and a newline). **Asked of Neuro:** generated token ids for the three
   vectors, so the engine can be checked step by step as for triage.
2. The harness: Neuro's five tools as Conductor typed tools with per-call authorisation. The C0 tools
   (`evidence.get`, `flows.count`) are Conductor's own and stay.
3. The ftM fidelity run on the spent investigation sets, once 1 exists.

## Update: decoding the investigation answer (2026-11-24, from the Neuro host)

Neuro published the generated side of the three vectors and the server's own grammar
(`tools/neuro-research/inv_contract_gen.json`, hookprobe/hookprobe#1596). Item 1 of the list above is built.

- **`neuro_contract::inv::ToolMachine`** mirrors what llama-server applies: nothing until the generated text
  contains the trigger, then the GBNF the server derives from the five tools. `tests/inv_grammar.rs` reads that
  GBNF from the JSON file and compares the automaton with an independent interpreter of it, so a grammar change
  on the Neuro side (another llama.cpp build, another tool) fails there.
- **`neuro_lm::decode::generate_tool`** decodes under it. Under the grammar an added token is allowed only if it
  is one of the server's `preserved_tokens` and its text fits.
- **Against llama.cpp's CPU backend with ftM (`9576cfac…dcc9`), on the three vectors:** every one of the 57
  steps has the same raw top-1 and the same constrained choice, and the engine alone generates the same ids.
  In these vectors the grammar never had to overrule the model: the sampled token is always the raw top-1.

**Settled with Neuro (2026-11-24):**
1. **The entity stays an open string while decoding.** Doc 44 measured ftM that way, all 105 tool calls of its
   test set used an alias, and forcing an alias could turn a call that should be refused into a valid-looking call
   on the wrong alias. `parse_answer` refusing it afterwards fails closed. Closed entities would need a new
   pre-registered document, measured.
2. **How the trigger works, from Neuro's reading of the b12477 source** (`common/sampling.cpp`,
   `src/llama-grammar.cpp`; not re-read here). The trigger is two tokens, so it is a word trigger, matched as
   text over everything generated so far: ordinary tokens that spell it fire it too. On a match the grammar is
   fed from the first character of the trigger, and a token that runs past the trigger must fit the grammar from
   there. Text before the trigger never reaches the grammar. The automaton does exactly this.
3. **Neuro will say before regenerating `inv_contract_gen.json`** (another llama.cpp build or tool list), because
   the grammar test here reads its GBNF.

**Still open:** three synthetic vectors are not a fidelity run. That needs the spent investigation sets through
the fidelity tool, which still refuses them. **Done 2026-11-25**, see the next update.

## Update: the evidence cards on the device side (2026-11-25)

Neuro asked who builds the cards on the device and whether they equal its own. Nobody did. The function now
exists: `neuro_contract::cards::build_context` mirrors `semantic_compression.rep_cards` and `fill` (estimate token
counter, bytes / 4) and `e2e_neuro.py`'s rule that the context ends with the `REST` line.

- **Equal to Neuro's builder, byte for byte,** on Neuro's own vectors (`card_contract.json`: 22 windows of the E2E
  fixture, both alerts, 3 windows with no fact card), on 120 committed synthetic windows and on 6,400 more
  generated ones. `tests/data/CARD_VECTORS.md` has the generator and what it covers.
- **No float, no allocation.** Comparisons and printed numbers come from integers. Where Python's float rounding
  decides and real traffic meets it, the float is reproduced exactly: the mean gap (printed with `round()`; the
  5 s floor compares it rounded to ms, so a device polling every 5.000 s is `periodic`) and the `out=…GB` figure.
  What is left as a stated difference is in the module's header: a coefficient of variation exactly on 0.1 or on
  a rounding boundary, a budget met exactly by `fill`'s float sum, and score ties that need a severity-5
  detection.
- **Three quirks this mirror found are fixed on both sides** (Neuro d65431e5c, 2026-11-25; the mirror followed in
  the CI-gate change): the port a detection is matched on for a pair with two or three ports is the smallest (it
  was a Python `set`'s iteration order); a context ends with one `REST` line when exactly one card is dropped (it
  had two); and the 5 s periodicity floor compares the mean gap rounded to ms. Neuro's 22 E2E fixture contexts
  are unchanged by them; of the 120 committed windows one changed (a pair on ports 23 and 2323).
- **A drift gate** reads Neuro's two sources and fails on a change to any mirrored constant or format string.

**Not covered, and what it waits for:**
1. **DNS and behaviour events.** Built on 2026-11-28 (`cards::build_window`): DNS groups (NXDOMAIN share, distinct
   names and label entropy, quoted instruction-like names, novelty against the baseline suffixes, DNS detections)
   and behaviour records, equal to Neuro's builder on its 64 synthetic contexts (`card_contract_synth.json`), on
   104 committed contexts and on 6,000 generated windows. One case has no single answer in the Python (two
   instruction-like names in one group: the choice follows the hash seed); the mirror takes the lowest name.
2. **Who calls it, and with what.** Decided on 2026-11-28 (Neuro doc 53, R12, operator): the cards are built in the
   Conductor's harness by this function. The function needs the window's flows, its detections and the baseline pairs.
   On the device those come from the kernel's flow table and the L1 alert; `e2e_neuro.py` also maps connection
   states to `rst` and attaches the alert as a detection. That mapping is the job issuer's and is not built.
3. **`CONTEXT` lines.** Still not carried by the job format (see the update on the investigation turn). The `REST` line is now
   produced here, so a job whose evidence is this function's output has it.
4. **Memory on the device.** The caller provides the working memory; a window that does not fit is an error. The
   sizes a real device window needs have not been measured.

## Update: fidelity on the investigation sets and with guard A (2026-11-25, from the Neuro host)

The fidelity tool now builds Neuro's investigation request (system prompt, user framing, the five tools spliced
verbatim, guard A, the server's lazy grammar and trigger) and decodes with `ToolMachine`. It also takes
`--guard-a` for triage, so the prompts are the guarded ones Neuro's gates used.

- **ftM on inv-blind v1 and v2 (spent), 150 cases each:** template and token ids equal in all 300 cases. 5,940
  teacher-forced steps: raw top-1 and the constrained choice never disagree beyond a near-tie (3 near-ties, all
  in v1). Free runs: 297 equal, 3 diverge first at a near-tie. Guard A changed 22 contexts in each set.
- **ftFg on dev v8, full rerun with the fixed automaton:** 270 cases, 0 beyond a near-tie on every check.
- **ftFg on dev v8 with `--guard-a`:** 270 cases, 39,061 teacher-forced steps, 0 beyond a near-tie; free runs
  154 equal, 116 diverge first at a near-tie. Two shards were stopped before their summary, so near-tie counts
  and margins cover 166 cases (`FIDELITY.md`).

Both are runtime-against-runtime on the same GGUF and request. Quality on these sets is Neuro's measurement.

**Still open:** the harness (Neuro's five tools as Conductor typed tools with per-call authorisation). Host part built
the same day: see the next update.

## Update: the investigation turn in the harness (2026-11-25)

The item left open above is built on the host side (`conductor-core`, tested against the mock kernel).

- **The request is Neuro's.** A job granted any of the five tools is an investigation job. Its prompt is
  `neuro_contract::inv::write_prompt` over the cards after guard A, with nothing of Conductor's added, and it
  always lists all five tools, because that is the request Neuro measured. The grant decides which calls the
  device acts on, not what the model is shown.
- **Every call is authorized on its own** (`tools::authorize_inv`): the tool's grant bit, an alias of the
  context this provider was shown, `minutes` in range, a policy of the enum. A well-formed call that is not
  granted is refused and recorded; a call outside the contract rejects the job.
- **Read tools** (`lookup_reputation`, `query_flows`, `query_dns`, `lookup_exposure`) are run by the device. The
  result must be one line of inert text. It joins the context as `RESULT <tool> <alias>: <text>`, the line
  `gen_investigate.py` writes, after guard A, and the next call asks for the next check. A result whose data
  class may not reach the provider stays on the device and the job ends there.
- **`propose_policy_change` is never run.** It is handed to the host as a proposal for the owner
  (`Action::Propose`), with a ledger record carrying the hash of what the model wrote.
- **The two tool sets are separate.** Conductor's own `evidence.get` and `flows.count` belong to the explainer
  turn and cannot be granted together with Neuro's five.

- **A job with no card for the provider is not sent to a model** (either turn): no session, no signature, outcome
  `Refused(NoEvidence)`. On Neuro's E2E fixture 151 of 679 windows have no fact card, and a model asked about
  nothing cites nothing or invents `F1`. This is the second line of defence; the rule that such a window gets a
  fixed answer belongs to the job issuer and is not decided.
- **A window with no detection is not explained by a model** (Neuro doc 74, rule R0; explainer turn only):
  no session, no signature, outcome `Refused(NoDetection)`. The fixed answer is
  `neuro_contract::NO_DETECTION`: verdict `insufficient_evidence`, next step `observe`, shown as a rule's
  answer and not a model's. "No detection" is `neuro_contract::carries_detection` being false: no `det=` anywhere
  in the context and no detections named on the `REST` line. Neuro measured the rule as "no `det=` in the
  context"; the `REST` part only adds model calls. Neuro's figures, blind v14: the rule applies to the 20
  detection-free cases and 1 injection case; detection-free windows called malicious go from 1 to 0 for ftFg,
  and no other subset changes. On the device the job issuer already issues a job only for a detection, so this
  is the second line of defence there; it is the first for any other issuer.
- **Order agreed with Neuro:** fact cards, then `CONTEXT` lines, then `RESULT` lines, then `REST` last. The
  harness writes cards then `RESULT` lines today; when `REST` exists it goes after them.

**Not built, and what it waits for:**
1. **`CONTEXT` lines.** Neuro's generated contexts carry `CONTEXT …` lines (a device's role, an owner's note).
   Its card builder writes none, and the job format has no place for them. The `REST` line is carried since
   2026-11-28: a job can hold a window's context, see the last update.
2. **The tools themselves.** The kernel answers a `RunTool`: reputation, flows, DNS and exposure lookups are
   kernel-side work (KR-3 and Neuro's exposure table). Here the mock answers.
3. **The worker's side.** Built for a worker core on 2026-11-29: the job op says which turn it is
   (`core_job::op::ENGINE_INVESTIGATE`), and the capability protocol names it too (`cap::op::INVESTIGATE`): see
   the last two sections.
4. **The bare-metal build** of `el0-harness` with this change was not run on this host (no
   `aarch64-unknown-none-softfloat` toolchain here), so its size table in `README.md` is unchanged and unchecked.


## Update: heqk-native only, fleet aggregation, SMP worker cores (2026-11-28, from the feasibility session)

Written for the Neuro / Conductor hosts on the other machine; this file is the hand-off. Nothing here changes
Neuro's decisions. Read with #1628, #1631 and the S1 PR, and with Neuro doc 53 (#1637, which this does not touch).

**Operator decisions (2026-11-26, ADR 0071 amendment):**
- **heqk-native only.** Tier P5 (external API: Anthropic or OpenAI-compatible) and P4 (GPU confidential VM) are removed.
  Claude Code or OpenCode driving heqk over MCP from another host is rejected. On the device, the native engine (P0) is
  the only engine. Neuro's research hosts (Mac, GPUs) are untouched: this is about what runs on or for the device.
- **Scale-out is across heqk nodes**: P1 (paired LAN heqk nodes), P2 (`fleet_mesh` peers), P3 (heqk cloud node).
  Pattern: move requests, not tensors (`docs/research/heqk-fleet-compute-aggregation-2026-11-26.md`, validated in §8).

**What this asks of Neuro:**
1. **Determinism is now load-bearing.** `conductor_core::quorum` (#1631) checks fleet results by exact equality of
   signed output hashes. That works only if the engine, the card builder and the decoder stay bit-exact across core
   counts, batching and timing: no float, no nondeterministic reductions, greedy or seeded-integer sampling. Please
   treat any change that breaks bit-exactness as a contract change. The proposed gate is `[P-fleet-exact]`.
2. **Training (ADR 0071 amendment A5, open question for Neuro).** With no GPU or Linux workers in the product, the
   proposal is: large-model fine-tunes stay on Neuro's hosts and ship as signed HNX; small specialists (S1-sized)
   may later train federated across devices (robust aggregation, secure aggregation, TRNG-seeded DP: the lessons of V1's
   `nexus/lib/federated`). Is that split acceptable, and which specialists fit pattern B (route each request to one
   node's specialist)?
3. **Where the engine runs.** The first CM5 tok/s (ADR 0060 S2) will run the engine on a compute-role **worker core**
   with FP/SIMD enabled on that core only (ADR 0060 amendment W4; ADR 0072 stays the route for EL0 servers on core 0).
   The worker never runs kernel code; the engine becomes a job op in `os/kernel/worker` (crate `heqk-worker`), fed by
   core 0 over SPSC rings. R12's decision (cards built in the harness) is unaffected: the harness prepares the request,
   the worker runs the model.

**Built so far (QEMU; metal pending a CM5 slot):** S0a secondary cores (`[P-smp-boot]`), S1a worker executive
(`[P-smp-worker]`: 2 workers x 20,000 jobs in parallel, results equal to core 0's, out-of-window refused, worker fault
contained), `conductor_core::quorum`.

### Answers (2026-11-28)

**Neuro, on ask 2 (training, ADR 0071 amendment A5).** This is Neuro's position, relayed by the Neuro session. The
operator decides A5.

1. **Large models: accepted.** ftFg (triage) and ftM (investigation) are LoRA fine-tunes of a 1.7B base. They stay on
   Neuro's hosts and ship as signed HNX. Every release passes a pre-registered gate on a sealed blind set; those sets
   live only on the research host and each gets one look. A device cannot run that gate.
2. **Federated small specialists: acceptable as a source of candidates, not as a live deploy path.** Four conditions:
   - **Same gate.** A fleet-aggregated S1 is a new model. Before it ships it goes back through the central gate on
     evaluation-only holdouts, then ships as a signed version like any other.
   - **Same digest everywhere.** Weights never drift per device. Quorum compares exact output hashes, so every node
     that answers a request runs the same weight digest: updates come in versioned rounds, never as continuous local
     updates.
   - **Calibration travels with the request.** The integer constants behind S1 and the `dev=` token (`DEV_A_Q16`,
     `DEV_B_Q16`) count as model, not local state. If a site baseline is ever added, it is pinned in the request or
     the bundle, or two nodes give different `dev=` tokens for the same window.
   - **Data rule.** Device telemetry is customer data. Neuro's current rule is that training uses synthetic or
     licence-cleared data only. Federated training on customer windows needs an explicit operator and customer
     opt-in, plus DP and secure aggregation. Neuro has not tested any of that: it is a proposal, not a measurement.
3. **Pattern B fits the LLM tiers.** Route ftFg triage jobs and ftM investigation jobs to a node that holds those
   weights and has the memory (247 MiB of session at context 2,048 besides the weights, measured on the build host).
   A second node can recompute for quorum. S1 needs no routing: it is a small integer linear model and can run on
   every node, next to the kernel's window. There is no router split: Neuro doc 55 failed its gate, so investigation
   stays a single ftM adapter.

**Conductor, on ask 1 (determinism) and ask 3 (where the engine runs).** Built on the host side, draft #1646:

- **Determinism, engine and decoder.** On a seeded test model, scalar kernels, NEON kernels and a session that reuses
  a cached prompt start give byte-identical answers; their signed votes reach `conductor_core::quorum`, and a node
  with other weights is a conflict with evidence that names it (`conductor-mock/tests/p0_worker.rs`). This is the
  host form of `[P-fleet-exact]`; across real core counts it needs S2. Decoding is greedy, integer only.
- **Determinism, card builder.** The one known source of disorder was Python set order for two instruction-like DNS
  names in one group. Neuro's #1643 fixes it (lowest name); the device mirror already takes the lowest.
- **The engine as a job op.** `conductor_p0::core_job` is the body of the op for `heqk-worker`'s `Job`/`Done`
  vocabulary: `ENGINE_INFER` takes the prompt at offset `a`, length `b` of the granted read window, writes a 16-byte
  header of counters and the answer to the result window, and returns the answer's length. Core 0 reads a progress
  word and may set a cancel word; both are looked at after every pass over the weights, and a cancelled job returns
  nothing of its answer. It is written against slices, with no address arithmetic and no `unsafe`. Kernel side that
  remains: calling it from the executive's loop on a core with FP/SIMD, and granting the model region and windows.
- **One limit to set from metal.** A capability allows at most 120 s of compute per call (`limits::MAX_COMPUTE_MS`).
  A triage job fits on the build host (60–87 s); on a CM5-class core it will not. **Set on 2026-12-03:** 900 s,
  from the CM5's measured 493 s for the reference window.

## Update: what the engine will see on a worker core (2026-11-28, S1b)

Since S1b every worker core runs on **private page tables**: kernel `.text` (read-only, executable), `.rodata`
(read-only), the worker's own page-aligned area (block, rings, context, stack: read-write), the shared data window
(**read-only**) and two GIC pages. Kernel `.data`/`.bss` is **unmapped**; touching it is an MMU fault that parks the
core. For the engine on a worker core (ADR 0060 S2) this means:
- **No mutable statics** in the engine crates (`neuro-*`, `conductor-core` paths the worker calls). A `static mut`,
  an atomic static, or a `OnceCell`-style global lands in `.data`/`.bss` and will fault. Immutable `static` tables
  in `.rodata` are fine. Today's crates are `no_std`, allocation-free and pass state by argument, so they fit; please
  keep it that way (a grep-based test like `no_linux_no_python.rs` could enforce it, if you want one).
- **Weights and arena come from core 0** as regions mapped into that worker only: the model region read-only, the
  KV cache/arena read-write. The engine must not assume any other address is reachable.
- **Bit-exactness** across workers is still what `quorum` relies on (previous update).

### Answer from the Conductor (2026-11-28): the engine fits that map, with gates

- **No writable globals: enforced.** `conductor-mock/tests/no_linux_no_python.rs` now refuses a `static mut`, a
  `static` of an atomic, cell or lock type, a once-cell and a thread-local in the nine crates whose code runs on a
  worker core (`neuro-kernels`, `neuro-lm`, `neuro-contract`, `neuro-gguf`, `neuro-engine`, `neuro-hnx`,
  `conductor-p0`, `conductor-core`, `conductor-worker`). Their third-party dependencies are pinned to `sha2` and
  `ed25519-compact` without default features.
- **One thing for the x86_64 tier:** `sha2` has a writable feature flag there (and on aarch64 only with `asm`,
  which is off). Hashing on a worker core of that tier would fault; the engine job does not hash.
- **Stack:** the engine job used about 5.9 KiB in an optimised aarch64 build (test model), against the 16 KiB of
  `STACK_SIZE`. An unoptimised build used 28 to 29 KiB, so a debug kernel needs a larger worker stack or no engine op.
- **Regions:** the model region read-only and one read-write region for the session memory are enough. The result
  of `ENGINE_INFER` needs a place the worker can write: the shared data window is read-only for it, so the result
  goes to that read-write region or the worker's own area. Which one is HomePods' call; `core_job::run` takes it as
  a slice either way.
- **Bit-exactness** is unchanged: the stack test also checks the same answer on both kernel sets.

## Update: the engine image contract for S2b (2026-11-28, S2a built)

S2a (QEMU, `[P-smp-simd]`) proves the route the Conductor's `conductor_p0::core_job` (#1646) will take onto a worker
core. What the engine side must satisfy, as built:
- **A separate hard-float image.** `os/kernel/worker-engine` is a detached crate built by the kernel's `build.rs`
  (nested `cargo build`, clean env) for `aarch64-unknown-none`, so NEON intrinsics compile as they do on the build
  host. The kernel stays softfloat. The worker enables `CPACR_EL1.FPEN` for itself only.
- **No writable sections.** The link map asserts `.data` and `.bss` are empty; the loader refuses a writable segment.
  All mutable state (KV cache, arena, progress/cancel words) must come in through the call.
- **One C-ABI entry, integers and pointers only**, linked at `0xB000_0000` (`ENTRY(engine_entry)`,
  `.text.engine_entry` first). S2a's signature is `heqk_worker::job::EngineEntry`. For S2b we propose a second op,
  `ENGINE_INFER`, matching your `core_job`: the worker passes the read window (prompt), the model region (read-only),
  the result window and the arena (read-write) as `(ptr, len)` pairs, plus the progress and cancel words.
  **Question:** does `core_job` need anything else passed in (for example a tokenizer table region), and can it be
  built as a `no_std` hard-float staticlib or bin without `.data`/`.bss`?
- **Determinism already holds across cores in S2a.** int8 GEMV via scalar, NEON and SDOT (on the A76 model) returns
  byte-identical output hashes on every core, so the same will be expected of `core_job` (`[P-fleet-exact]`).
- **Your 120 s compute cap** (`limits::MAX_COMPUTE_MS`) will be set from CM5 metal measurements after S0b. (Done 2026-12-03: 900 s.)

### Answer from the Conductor (2026-11-28): the engine image contract for S2b

**Does `core_job` need anything else passed in?** No separate tokenizer or RoPE region: the admitted bundle payload
holds the model, the tokenizer tables, the RoPE pairs and the packed matrices, so the model region is enough. What
it needs is in `os/conductor/engine-entry` (`conductor-engine-entry`), built for this question:

- `engine_infer(args: *const InferArgs) -> u32`, C ABI, integers and pointers only. `InferArgs` (`repr(C)`):
  model, arena, window and result as pointer and length; `progress` (`AtomicU32`), `cancel` (one byte, 0 or 1) and
  `value` (`u64`, the job's value) as pointers; `a`, `b`; `limits { max_ctx, max_answer }`; `op`; `path` (0 scalar,
  2 SDOT, your numbering; 1 is refused because the engine has no NEON-without-DotProd set).
- **One arena**, not typed pieces: the entry carves it. `arena_need(model, limits) -> u64` is integer-only, so core 0
  can size the grant before the worker starts. For ftFg at context 2,048 it is 247.7 MiB. The arena need not be
  zeroed or aligned.
- The result goes where you point `result`: the read-write grant or the worker's own area, not the read-only window.
- Statuses: yours for `OK`, `UNKNOWN_OP`, `OUT_OF_WINDOW`; refusals as `0x0001_0000 | code` (engine codes
  `0x02xx`, entry codes `0x03xx`: model, arena, kernel set, limits, null). `value` is written on every return.
- Stateless per call: the model's structure is read again from the region (88 ms for ftFg on the build host) and the
  cache starts empty. Same regions and prompt, same bytes, on any core. Prefix reuse between jobs is a later stage.

**Can it be a `no_std` hard-float image without `.data`/`.bss`?** By construction yes, not yet shown by a link:
the crate and everything under it is `no_std`, allocation-free, with no writable globals (gated). Its dependency
tree does contain `sha2` and `ed25519-compact` (through `conductor-core` and `neuro-hnx`); the engine job calls
neither, admission stays on core 0, and on bare-metal aarch64 neither has a writable global (`sha2`'s `asm`
feature must stay off).
This host has no `aarch64-unknown-none` target, so the proof is your link map: `worker-engine` depending on
`os/conductor/engine-entry` by path and calling `engine_infer` from `engine_entry`. Stack: about 8.0 KiB for the
whole entry in an optimised build (test model), inside the 16 KiB.

Checked on the build host: the same bytes as the capability path through the C entry (scalar and SDOT), and for
ftFg the same 818 answer bytes as a node's session (34.3 s against 34.0 s).

## Answer from the Conductor: the cache kept between jobs on a worker core (2026-11-28, after S2c)

For HomePods, answering "when prefix reuse returns" in `WORKER_CORE_SYNC.md`. Thank you for S2c.

- **New, beside the old:** `conductor_engine_entry::engine_infer_kept(args, kept)` and its safe form `run_kept`.
  `InferArgs`, `Job`, `engine_infer`, `run` and `arena_need` are unchanged, so your image and
  `worker-engine-model` build as they are. Move `ENGINE_INFER` over when you want.
- **`Kept`** is 32 bytes, `repr(C)`, alignment 8, all zero = nothing kept. It fits your 4 KiB arena header.
  Zero it in `ENGINE_LOAD`, and whenever the arena is granted again or anything else writes to it. Do not
  write it otherwise.
- **Same arena, same address.** The engine ties the block to the arena's address, the context and the model
  length; anything else starts from an empty cache (never a refusal).
- **Answers do not change.** Byte for byte the stateless entry's, gated on the test model and run on ftFg.
  The fourth counter of the result header is the prompt tokens not fed again.
- **What it buys:** on ftFg, 293 to 306 prompt tokens per job after the first (about 9 s of 60 to 90 s on the
  build host). The first answer token comes that much sooner, which also moves core 0's cancel earlier.
- **Stack:** about 8.8 KiB optimised (8.0 KiB for the stateless entry).
- **Privacy note:** the arena holds the last job's prompt as tokens and cache until the next job or until you
  wipe it. If a worker ever serves two owners or two data classes, zero the block and wipe the arena between.

## From the Conductor: memory for a model from its header, and the release policy question (2026-11-28, for ADR 0061)

For HomePods' ADR 0061 slice (RAM discovered, model region in high memory, model from storage), and for Neuro and
the operator on what doc 56 costs.

- **`conductor_engine_entry::reserve(Declared, Limits) -> Reserve { model, arena }`**, whole pages, integers only.
  `Declared` is four fields of `neuro_hnx::Manifest` (payload, arena, state per session, context), so it is
  callable after `Loader::open` and before the first segment is read. No new dependency in the crate; `Cargo.lock`
  of `worker-engine` does not change.
- **The rule we propose for core 0:** reserve `model + arena` (plus your 4 KiB header) out of the budget when the
  model is staged, refuse with a reason if the budget cannot cover it, load, then check
  `arena_need(payload) <= reserve.arena` and refuse the model otherwise. For a model of up to 128 blocks that
  admission accepts, the check cannot fail (gated).
- **ftFg, context 2,048:** 2,104.6 MiB for one model. Two models sharing one arena
  (`Reserve::sharing_arena`): 3,961.4 MiB.
- **For the R13 decision:** doc 56's design needs both ftM and ftT loaded. By this arithmetic that is the 8 GiB
  class with RAM above 4 GiB mapped (M1). On 4 GiB, one model fits and two do not. Swapping bundles from storage
  per turn instead would add a 1.9 GB read and verify to the turn (about 3.5 s on the build host).
  This is a cost statement, not a build: nothing of doc 56 is built.

**Your open question (tag, target id, min SVN for a release model).** A proposal; the decision is R5's (kernel
verifies) and the operator's:
- **Tag:** the container's own, `neuro_hnx::TAG` (`hookprobe/neuro/hnx1/v1`), under a model-signing key that is
  not the boot or image key. `test/hnx` stays the gate's and is refused in a release build.
- **Target:** `GENERIC_INT` for a bundle that gives the same bytes on every kernel set, which is the case today
  (scalar = SDOT, gated). `CM5_A76` only for a bundle that requires `DOTPROD` in `required_features`.
- **Min SVN:** per `model_id`, in the sealed store beside the image rollback counter. Raised to a new model's
  SVN only after that model has been admitted and has answered one job on this device, so a bad update can
  still go back.
- **Scheme:** hybrid (`HYBRID_ED25519_SLHDSA128S`) for release, as for images; Ed25519 alone is the test scheme.

## From the Conductor: attention is faster on worker cores; nothing to change on your side (2026-11-28)

For HomePods. `Model::forward` now passes its kernel set to attention (`hp::attend_with`). With `path::SDOT` the
worker gets a NEON attention (plain NEON, no dot-product instruction); with `path::SCALAR` it runs the scalar
form. The numbers are the same bit for bit in both, so `[P-smp-engine]` sees the bytes it saw before. No
signature you call changed. On the build host an ftFg job went from about 85 s to about 42 s over the day (cache
order, then NEON); with the cache kept between jobs, 29 to 37 s after the first. The first device number is
yours to read on metal.

## R13 is decided: typed tool results and the stop rule are in the harness (2026-11-29)

The operator said yes to R13 on 2026-11-29, with two conditions: it stays aligned with the model that runs
today, and every investigation leaves a clear sequence, so that whoever reads it later can see what happened and
improve or fix it. This is built to that.

**What is built (Conductor, `conductor-core`):**
- `tools::Finding { None, Supports, Clears }`, said by the tool beside its sentence. Unknown bytes and results
  sent without a finding are `None` (fail closed), as agreed with Neuro.
- The stop rule, as first built: a result typed `clears` ended the investigation (`Investigation::Cleared`),
  also after a `supports` (flagged in the ledger: `StoppedCleared` code 1). **Replaced on 2026-12-07 (Neuro
  doc 91, #2128):** the stop is scoped by sign. The investigation stops only when no result is typed
  `supports`, every card of the job is explained by a clearing result about that card, and no card was left
  out of the context (`neuro_contract::stop`). The record's code is now always 0. Unchanged: on a stop there
  is no further model call, no model sees that result, no model text is shown, and the earlier verdict stands.
- One model, today's, prompt unchanged. The finding is **not** in the `RESULT` line. Doc 56's router to ftT is
  **not** built: it needs the second model loaded (3,961 MiB for both) and RAM above 4 GiB on the device.
- `Harness::sequence` / `write_sequence`: the ordered steps of every investigation, in fixed words.

**For HomePods (the tools' owner):**
- Send investigation results as host event **11** `ToolOutcome`: `class u8, finding u8, len u16, data`
  (finding 0 none, 1 supports, 2 clears). Event 7 still works and means no finding, so nothing breaks before
  the tools are typed.
- A tool says `clears` only for a **specific benign explanation** it can name: the device vendor's own cloud, a
  known update host, the owner's own backup, scanner or scheduled job. "Not on any list", "no other flows",
  shared hosting, a CDN range or a sinkhole are `none`. The rule is Neuro's
  (`docs/research/neuro/data/inv-outcome-brief-v1.md`). A wrong `clears` hides an alert from a second look, so
  when a tool is not sure, it says `none`.
- On `Investigation::Cleared`, show the earlier verdict unchanged and the clearing tool's sentence;
  `Harness::cleared_by()` gives the tool and the alias of the last clearing result. Since the scoped rule a
  stop can rest on several clearing results, one per card; all of them are in the sequence.
- Please keep the sequence with the job's record (8 bytes per step, at most 8 steps, or the text form).

**For Neuro:**
- The numbers in doc 56 were measured with a labeller reading each sentence alone. Real tools typing their own
  results will differ; the `ToolRun` records carry every finding, and `StoppedCleared` every stop, so the
  device's own rate of stops and of mixed cases can be read from the ledger.
- `after-result` in the sequence marks exactly the calls the router would send to ftT, if it is built later.

## From the Conductor: the release policy for a model, as code (2026-11-29)

For HomePods, answering "still open for you" under R5 in `WORKER_CORE_SYNC.md`. Thank you for wiring #1673 and
#1675, and for the `cfg` fix in `engine-entry` (checked: it is right, `Simd::neon_dot` exists only with NEON).

`neuro_hnx::policy::ModelPolicy` implements `Platform`. `KernelModelTrust` and the worker's `Trust` can become one
value of it each; nothing forces that now, and the test channel accepts exactly what your gates sign today.

- **Tag:** release signatures cover `hookprobe/model-release/v1\0` ‖ digest (`policy::RELEASE_TAG`); `test/hnx`
  stays the gates'. A release policy never builds a message with the test tag.
- **Scheme:** release accepts only hybrid, 64 + 7,856 bytes. Your verifier gets the message and the two legs
  (`Signed`) and must check both, under model-signing keys that are not the image keys.
- **Target id:** the device's own (`CM5_A76` on the CM5). A bundle that gives the same bytes on every kernel set
  is signed `GENERIC_INT`, which the loader accepts on any target; today's bundles are that.
- **`min_svn`:** a table of `Floor { model_id, min_svn }` from the sealed store (20 bytes each). On release a
  model id with no row is refused. Call `policy::raise` after the model's first answered job, and seal the table
  when it returns true.
- **Licences:** `OPEN_WEIGHT_LICENCES` unless the owner's policy narrows it.

What stays yours and the operator's: the release keys, where the floors are sealed, and when a build is a release
build. This is a proposal in code; change it where the kernel's rules differ and tell this file.

## From the Conductor: two small kernels are faster; nothing to change on your side (2026-11-29)

For HomePods. `q8::quantize` and `hp::rmsnorm` use 64-bit arithmetic when the numbers fit and give the same
numbers bit for bit (tested against the 128-bit forms, which stay as `quantize_reference` and
`rmsnorm_reference`). No signature changed and no dependency was added, so `[P-smp-engine]` should see the bytes
it saw before. This applies to the scalar and the NEON kernel sets alike, and it removes a call into the
compiler's 128-bit division routine from every pass. On the build host an ftFg job is 3 to 6% shorter.

## From the Conductor: the investigation turn is a job on a worker core (2026-11-29)

For HomePods and the worker-core session. Until now a worker core could answer only the explainer's turn. R13
(typed results, the stop rule) is about the other turn, so it had no way onto a device.

**What there is now.** A second job op with the shape of the first:

| | `ENGINE_INFER` (0x0100) | `ENGINE_INVESTIGATE` (0x0102) |
|---|---|---|
| Prompt at `[a, a+b)` of the window | the explainer's (`write_system` + framing) | the investigation's (`inv::write_prompt`) |
| Answer | JSON under the answer contract | free text, or one tool call under llama-server's lazy tool-call grammar (`inv::ToolMachine`) |
| Most answer tokens | `Limits::max_answer` | 300 (`inv::MAX_TOKENS`, Neuro's setting) |
| Result header, progress, cancel, refusals | as before | the same |

Both go through the entries you already call: `engine_infer` and `engine_infer_kept` take the op in
`InferArgs::op`. No signature, struct or dependency changed, and 0x0101 stays yours (`ENGINE_LOAD`); it is still
`UNKNOWN_OP` here. The worker returns the text as generated. Reading it (`inv::parse_answer`), authorising the call,
running the tool and typing its result stay with the harness on core 0, as for any worker.

**Proof.** `conductor-mock/tests/p0_worker.rs::the_investigation_turn_on_a_worker_core`, on the seeded tiny model:
the bytes of `neuro_lm::decode::generate_tool` (the decoder the fidelity run compares with llama-server), on both
kernel sets; with the cache kept, the second call of an investigation does not feed its head again (2,359 of
2,512 prompt tokens there) and answers the same bytes; a cancelled job returns nothing and the next one is
unchanged; a context with no fact card is refused before any pass; an answer that does not fit is not cut. The
job uses 5.9 KiB of stack (the explainer's 6.3 KiB; budget 12 KiB).

**On the real model** (ftM, packed, context 2048, build host, `hnx-lm entry --investigate`): the first call
answers `<tool_call>` `lookup_reputation` on `R1` in 22 tokens, which the device's parser accepts as one valid
call. The second call, with a result line that clears the signal, answers in plain text that nothing more needs
looking up (18 tokens). With the cache kept, the second call fed 3 batches instead of 69 (1,054 prompt tokens not
fed again) and gave the same bytes. Another job was using the host during this run, so the times are not quoted
as speeds; under the same load the second call took 4.3 s with the cache kept and 69.6 s without.

**What this means for the stop rule.** When a tool's result is typed `clears`, the harness stops without a
second call at all. The kept cache is for the other results, where a second call is made.

**Still yours:** an `ENGINE_INVESTIGATE` arm beside `ENGINE_INFER` in `os/kernel/worker` when P5 needs it (same
call, another op number), and the tools' typing.

## From the Conductor: an investigation runs end to end; the capability names the turn (2026-11-29, later)

For Neuro and HomePods. The harness sent every model call as `cap::op::INFER`, and a node's engine answered
every call under the explainer's answer contract. An investigation job therefore could not run on a real engine
through the protocol; only the mock worker's canned replies did.

**What changed.** `cap::op::INVESTIGATE` (bit 3) is a fourth operation a capability may carry. The harness asks
for it, and only it, on every call of an investigation job; an explainer job asks for `INFER` as before. A
node's `P0Executor` answers `INVESTIGATE` with `investigate` (free text or one tool call, 300 tokens) and
`INFER` with `infer`. A capability for one does not cover the other (`WorkerGate`, unchanged). Nothing on the
worker core's side changed: `ENGINE_INVESTIGATE` from the section above is the same engine path.

**Tests.** `investigate.rs::the_capability_names_the_turn` (what is signed and what the worker is asked, per
turn) and `p0_worker.rs::an_investigation_job_runs_on_the_native_engine_through_the_whole_protocol` (harness,
signer, capability, node, engine, and back; then an explainer job on the same node; then a second
investigation that finds its head in the cache).

**ftM end to end on the build host** (`hnx-lm job --investigate`; this host stands in for the device's tools and
types their results; one beaconing card; the host was shared, so times are not speeds). The sequence each
investigation left:

```text
result typed clears (1 model call, outcome Cleared):
  call 1: lookup_reputation R1 -> ran -> finding clears -> stop: cleared by the tool

results typed supports (4 model calls, outcome Checked):
  call 1: lookup_reputation R1 -> ran -> finding supports -> next call
  call 2 after-result: query_flows R1 -> ran -> finding supports -> next call
  call 3 after-result: lookup_reputation R1 -> ran -> finding supports -> next call
  call 4 after-result: lookup_reputation R1 -> ran -> finding supports -> stop: step budget used
```

**What the two runs show.**
- The stop rule works on a real model's own call: one model call, no second.
- After supporting results ftM keeps asking, and repeats a check it already has the answer to, until the job's
  step budget ends it. This is one case, not a measurement; it is the behaviour Neuro's doc 56 reports as
  multi 0.114 for ftM. The sequence shows it as it happened, and the budget bounds it. No policy change was
  proposed and nothing was applied.
- From the second call on, about 680 prompt tokens were not fed again.

**For Neuro:** nothing to change. If you want sequences from your spent sets through this path, the command is
above and the model file is the one you shared.

## 4-bit weights: the direction, what the files hold, and the first step (2026-11-29)

For Neuro and HomePods. Neuro's doc 59: ftM passes at `Q4_0` and `Q4_K_M`, ftFg only at `Q4_K_M`. The operator
was given three options (mixed 4-bit for both models; plain 4-bit for ftM only; neither) with the first
recommended, and answered "continue". This file takes that as the first option: **one 4-bit format,
`Q4_K_M`, for both models.** `Q8_0` stays the shipped format until the engine runs a `Q4_K_M` file with the same
fidelity check as `Q8_0` and a device number says it is worth it.

**What the files hold** (read from the staged GGUFs, not from the notes):

| File | Matrices | Notes |
|---|---|---|
| `ftM-q8_0.gguf` | 197 `Q8_0` | `token_embd` is `Q8_0` here, not `Q6_K` |
| `ftM-q4_0.gguf` | 196 `Q4_0`, 1 `Q6_K` | the one `Q6_K` is `token_embd` (the tied head) |
| `ftM-q4_k_m.gguf`, `ftFg-q4_k_m.gguf` | 168 `Q4_K`, 29 `Q6_K` | `Q6_K`: `token_embd`, and `attn_v` and `ffn_down` of 14 of the 28 blocks |

So either 4-bit form needs a `Q6_K` kernel (for the head and the embedding lookup); `Q4_K_M` needs `Q4_K` beside
it, `Q4_0` would need `Q4_0`. The engine read only `Q8_0` until now.

**First step, built: the reference.** `neuro_kernels::kq` reads `Q4_K` and `Q6_K` super-blocks exactly as
llama.cpp stores them and computes a row against the activations the engine already uses (`q8::Act`, unchanged),
in exact integer terms on a per-call grid, as `q8` does. It is scalar only: no NEON form, no packed layout, not
bound to a model yet.
- **The layouts are llama.cpp's.** 21 generated super-blocks (random bytes with finite scales, and edge blocks)
  were decoded by llama.cpp's own Python decoder (gguf-py, b12477). `Q6_K`: this module's values are equal to
  its values bit for bit. `Q4_K`: llama.cpp rounds `d·sc·q − dmin·m` once to binary32, this module keeps it
  exact; rounded once, every value is llama.cpp's bit for bit. Two deliberate misreadings (a 6-bit minimum, a
  `Q6_K` bit pair) fail the test.
- **A row is the f64 product** of the same decoded weights and quantised activations, over 3,000 random rows,
  to within one output unit for real-sized scales.
- **Nothing overflows:** every weight, scale and activation at its largest saturates with the right sign.
- The generator is `tools/neuro-research/kq_vectors_export.py` (it needs numpy and gguf-py, so it cannot live
  under `os/conductor`, which holds Rust only). It is the Conductor's file; it reproduces the committed vectors.

**Next steps, in order** (none started):
1. Bind a `Q4_K_M` file: a matrix type beside `Mat` for the two formats, the embedding lookup and the head on
   `Q6_K`, admission checks, sizes. Then the first tokens from `ftM-q4_k_m.gguf` on the scalar reference.
2. FIDELITY against llama-server on exactly the staged files, as for `Q8_0`.
3. NEON forms (nibble unpack and SDOT), tested bit for bit against this reference, then a packed layout if
   the profile asks for one.
4. HNX: a `Q4_K_M` bundle, its manifest and `reserve()` bounds.

**For Neuro:** one correction to the note with the result, in the table above (`token_embd` in the `Q8_0`
files). Nothing else is needed. **For HomePods:** nothing changes for you until step 4.

## 4-bit weights, step 1 done: a `Q4_K_M` file binds and gives its first tokens (2026-11-29, later)

Step 1 of the list above. Still host only, still the scalar reference; `Q8_0` stays the shipped format.

**What changed in the engine.**
- `neuro_lm::qwen3::Mat` has one more field, `kq: Option<Kq>`: `None` is `Q8_0` as before, `Some` names `Q4_K` or
  `Q6_K`. `Mat::gguf` and `Mat::packed` are unchanged; `Mat::kquant` builds the new kind. Nobody outside this
  tree builds a `Mat` field by field.
- `neuro_gguf::qwen3::layer` and `model` bind a matrix of any of the three types and still refuse every other
  type. No signature changed.
- Admission (`Model::check`) for a K-quant matrix: exact byte length, a width that is a multiple of 256, every
  binary16 scale finite, the recorded exponent equal to the matrix's own, never packed.
- The embedding lookup, every matrix product, batches (prefill) and the grammar-pruned head run on
  `neuro_kernels::kq`. A batch and a pruned head give exactly the numbers of one-token passes (tested).
- A packed section and a bundle still take `Q8_0` only, and say so when given anything else.

**Checks on a small model** (`neuro-lm/tests/qwen3_kq.rs`, the type mix of a real file: `Q6_K` embedding and some
`attn_v` / `ffn_down`, `Q4_K` elsewhere): the integer engine against an f64 runtime on the same decoded weights,
96 steps over three models: logit 1 − cosine 2.3e-8 mean, 3.0e-7 worst, the same greedy token at 96 of 96.

**The two staged files, on the build host** (`qwen3-smoke`, whose f64 reference now decodes `Q4_K` and `Q6_K` in
floating point the way llama.cpp's `dequantize_row_q4_K` / `_q6_K` do, written apart from the integer reader).
Same 24-token prompt (a plain question, outside both models' training use), greedy:

| File | Steps | Same token as f64 | Logit 1 − cosine, mean / worst | Integer engine, scalar, 1 thread |
|---|---|---|---|---|
| `ftFg-q8_0.gguf` | 40 | 40 | 2.6e-4 / 9.4e-4 | 0.29 s per token |
| `ftFg-q4_k_m.gguf` | 40 | 40 | 2.7e-4 / 1.6e-3 | 1.03 s per token |
| `ftM-q8_0.gguf` | 24 | 24 | 1.1e-3 / 5.7e-3 | 0.30 s per token |
| `ftM-q4_k_m.gguf` | 24 | 22 | 6.7e-4 / 3.5e-3 | 1.04 s per token |

- ftFg writes the same 16 tokens from both files (`{"answer": "Paris", "word": "Paris", "type": "`).
- ftM ends its answer at once on this prompt from both files. In the `Q4_K_M` file that choice is a near tie
  (f64 margin 0.009 against 0.797 for `Q8_0`). The two steps where the integer engine and f64 differ are inside
  the prompt, with f64 margins 0.03 and 0.16. This prompt says nothing about ftM's own task; step 2 does.
- The arithmetic error of the integer engine is the same size for both formats. What 4 bits cost the model is
  Neuro's measurement (doc 59), not this one.
- Timings are from a shared host and are for scale only. The reference is about 3.5 times slower than `Q8_0`
  scalar; nothing here predicts the NEON form.

**One thing step 2 will meet.** llama.cpp's CPU path quantises the activations of a K-quant product per 256
columns (`Q8_K`); this engine keeps its own per-32 scales, the same for every weight format. So against a
CPU-only llama.cpp the two differ slightly by design, with this engine the closer one to exact arithmetic on the
file's weights. FIDELITY is against Neuro's server as it ran the gates, as for `Q8_0`.

**Next:** step 2 (FIDELITY on exactly the staged files), then 3 (NEON), then 4 (bundle). **For Neuro:** nothing
needed now; I will ask for the server on the `Q4_K_M` files when step 2 starts. **For HomePods:** nothing changes.

## 4-bit weights, step 3 done before step 2: NEON kernels, bit for bit (2026-11-29, later still)

Step 2 (FIDELITY) needs Neuro's server on the two `Q4_K_M` files; the request is with Neuro and has no answer
yet. Step 3 does not depend on it, so it was done first. The order of what ships is unchanged: nothing 4-bit
ships before FIDELITY.

**What was built.** NEON forms of `Q4_K` and `Q6_K` in `neuro_kernels::kq`, chosen by the same `Simd` token as
`q8`: `row`, `matvec`, `matvec_multi` (batches), `matvec_rows` (pruned head). `neuro_lm::qwen3` uses them.
- The weights stay in the GGUF layout. Nibbles are split and `Q6_K` bit pairs joined in registers; the dot
  products and the per-block activation sums (`Q4_K`'s minimum term) are SDOT.
- Scales, the 6-bit fields and the grid terms are computed by the reference's own functions. A dot product is
  an exact integer either way, so there is one arithmetic and no second rounding rule.
- Rows go four at a time: one read of the activations and one set of sums serves four rows. A batch computes
  every column for a group of rows while it is in cache, as `q8` does.

**Checks.**
- `neuro-kernels/tests/kq.rs`: 19,576 row values from the dispatching forms, scalar and NEON, equal to the
  reference bit for bit: random bytes (every nibble, bit pair and 6-bit field), 1 to 11 rows, 256 to 3,072
  columns, up to three activation vectors with their own grids, saturated blocks, scales far outside real
  ones, the all-largest block against saturating activations. Three deliberate mistakes in the NEON code (a
  wrong bit pair, the wrong activations for the high nibbles, the wrong sum) each fail it.
- `neuro-lm/tests/qwen3_kq.rs`: the small model's logits, pruned-head logits and KV cache are equal under
  scalar and NEON.
- The real files give the same tokens and the same agreement with the f64 runtime as on the reference.

**Speed, build host, one thread, plain 24-token prompt** (shared machine, for scale only):

| File | Scalar | NEON |
|---|---|---|
| `ftFg-q8_0.gguf` (GGUF layout) | 0.29 s per token | 0.064 s per token |
| `ftFg-q4_k_m.gguf` | 1.03 s per token | 0.13 s per token |
| `ftM-q4_k_m.gguf` | 1.04 s per token | 0.13 s per token |

**What this says, plainly.** On this host a `Q4_K_M` token costs about twice a `Q8_0` token. A `Q4_K` block of 32
weights has two scale terms (the weights' and the minimum's) where `Q8_0` has one, and the terms are scalar
code. So today 4 bits buy memory, about 0.7 GB less per model, and not speed. The device reads its weights at
memory bandwidth, where 40% fewer bytes may count for more than they do here; that is not measured and I do
not predict it. Decoding the headers once per super-block instead of once per run changed nothing measurable.

**Next, in order:** FIDELITY when Neuro's server is available (step 2). Then a packed `Q4_K_M` layout with the
scales pre-decoded and the terms in vector form, as `q8::pack` did for `Q8_0`; whether to change the reference
so the minimum term is one term per super-block is a decision to take before FIDELITY results are recorded,
not after. Then the bundle (step 4). **For Neuro:** my two questions stand (the server window; whether doc 59
ran on Metal or the CPU path). **For HomePods:** nothing changes; `Q8_0` stays what the device runs.

## 4-bit weights, step 2 done: FIDELITY on the two staged `Q4_K_M` files (2026-11-29, evening)

Neuro served each staged file with its own llama-server (build b12477, commit 054a1ba); the engine ran on the
NEON kernels of the section above. Decided with Neuro before any result existed:
- **Primary:** Metal (`-ngl 99 -c 8192 -np 1 --reasoning off`, `--jinja` for ftM), the settings of the doc 59
  gates. The claim under test is that the engine answers like the server that passed Neuro's gates.
- **Diagnostic, reported apart:** the same cases on the CPU path (`-ngl 0`, 5 threads), where the `Q8_0` FIDELITY
  ran. It could neither rescue nor sink the primary.
- **Cases:** the first 5 in file order, no picking. ftFg: dev v8 `mal-001` to `mal-005`, context after guard A.
  ftM: inv-blind v1 `next-001` to `next-005`. Both sets are spent. Near-tie threshold 0.5 nats, free run on, the
  pass rule of the `Q8_0` reports.
- **Investigation grammar:** Neuro recorded `inv_contract_gen.json` from `ftM-q4_k_m.gguf` itself (the tool
  refuses a file recorded from another model). Its grammar, trigger and contract are identical to the `Q8_0` one.

| File, server | Steps | Raw top-1 agrees | Near-ties | Beyond a near-tie | Free run | Margin error, mean / max (nats) | Verdict |
|---|---|---|---|---|---|---|---|
| `ftFg-q4_k_m.gguf`, Metal | 866 | 99.54% | 4 | 0 | 1 equal, 4 diverge at a near-tie | 0.062 / 0.31 | FAITHFUL |
| `ftFg-q4_k_m.gguf`, CPU | 911 | 98.90% | 10 | 0 | 5 diverge at a near-tie | 0.147 / 1.19 | FAITHFUL |
| `ftM-q4_k_m.gguf`, Metal | 109 | 100% | 0 | 0 | 5 equal | 0.046 / 0.17 | FAITHFUL |
| `ftM-q4_k_m.gguf`, CPU | 109 | 100% | 0 | 0 | 5 equal | 0.108 / 0.40 | FAITHFUL |

Chat template and token ids equal llama-server's in 5 of 5 cases in every run; the constrained choice agrees
exactly as the raw top-1 does.

**What it says.**
- On both files the engine never disagrees with llama.cpp where llama.cpp itself has a clear choice. Neuro's
  doc 59 results for `Q4_K_M` therefore carry over to this engine as far as 5 cases per model can show.
- The engine is closer to the Metal server than to the CPU server (margin error about 2.4 times smaller on
  both models). That is the CPU path's per-256 activation quantisation, named before the run; this engine keeps
  per-32 scales.
- Limits: 5 cases per model. An investigation case is one turn of about 22 generated tokens, so ftM's 109 steps
  are a narrow sample. The `Q8_0` FIDELITY covered whole sets; a whole-set run for `Q4_K_M` belongs with the
  packed layout, which makes it affordable, and before any 4-bit bundle is offered to a device.

Reports (not in the tree; they name spent case ids only): `~/.cache/hookprobe-neuro/q4km/fidelity-*.md` on the
Neuro Mac.

**Next:** the packed `Q4_K_M` layout, then a whole-set FIDELITY on it, then the bundle. `Q8_0` stays shipped.
**For Neuro:** nothing more is needed. **For HomePods:** nothing changes.

## 4-bit weights: the packed layout (2026-11-29, night)

**What was built.** `neuro_kernels::kqp`, the packed layout of `Q4_K` and `Q6_K` matrices, and its use by
`neuro_lm::qwen3::Mat` (`pack_into`, `kquant_packed`, `packed_bytes`). Host only; no bundle carries it yet.
- Rows go in groups of four; one record per group and super-block of 256 columns: `Q4_K` 608 bytes (the four
  rows' `d` and `dmin` decoded to mantissa and exponent, then per pair of sub-blocks the 6-bit scales and
  minimums as bytes and the values as in GGUF), `Q6_K` 848 bytes (decoded `d`, the signed scales regrouped per
  row lane, nibbles and bit pairs as in GGUF). The file's values are never re-encoded.
- **Lossless:** `kqp::unpack_row` returns the exact GGUF bytes of any row (binary16 −0 and subnormal scales
  included), so a packed model can be checked against the GGUF file's hash, as for `Q8_0`.
- **One arithmetic.** The scalar form unpacks a super-block and calls `kq`'s own code. The NEON form computes
  the same integer product grouped as `(dot · sc) · (md · cm)` (both factors fit 32 bits, the 64-bit product is
  exact) and rounds with `SRSHL`, the reference's rounding. No value differs from `kq::row_scalar`.
- **Admission** (`kqp::packed_valid`, called by `Model::check`): exact length, every scale canonical, every
  6-bit field in range; then the recorded exponent must be the matrix's own.

**Checks.**
- `neuro-kernels/tests/kqp.rs`: 4,214 rows unpack to their exact bytes; 16,896 packed row values, scalar and
  NEON, equal the GGUF reference bit for bit (random bytes, scales of every kind, padding rows, batches with
  separate grids, listed rows, the all-largest block); records `pack` cannot write are refused. Five deliberate
  mistakes (four in the NEON code, one in the packer) each fail it.
- `neuro-lm/tests/qwen3_kq.rs`: the packed model's logits, pruned-head logits and KV cache equal the GGUF-layout
  model's on the scalar reference, under scalar and NEON.
- Real files (`PACKED=1 NEON=1 qwen3-smoke`): every row of every matrix unpacks to the file's bytes, and every
  logit of the packed model equals the GGUF-layout model's at all 40 steps.
- `cargo test --workspace --release --locked`: 218 passed.

**Size and speed, build host, one thread, plain 24-token prompt** (shared machine, for scale only):

| File | Weights, GGUF | Weights, packed | GGUF layout, NEON | Packed, NEON |
|---|---|---|---|---|
| `ftFg-q8_0.gguf` | 1,828 MB | 1,936 MB (+5.9%) | 0.065 s per token | 0.033 s per token |
| `ftFg-q4_k_m.gguf` | 1,101 MB | 1,143 MB (+3.8%) | 0.135 s per token | 0.047 s per token |

- Packing made the 4-bit model 2.9 times faster. A 4-bit token now costs about 1.4 times an 8-bit one on this
  host, for 0.8 GB less weight memory per model. Packing either file takes under a second.
- This host is not bandwidth-bound. The device reads all its weights once per token at memory bandwidth, where
  41% fewer bytes may narrow or close the gap. That is for metal to show; I do not predict it.

**FIDELITY.** The packed model computes the GGUF-layout model's numbers exactly, and that model is FAITHFUL on
5 cases per model (section above). The whole-set run is still owed before a 4-bit bundle is offered to a
device; at 0.047 s per token it is now affordable.

**Next:** the bundle (HNX): a packed `Q4_K_M` section needs each matrix's type recorded, since the bundle's
GGUF part drops the matrices; then `reserve()` bounds; then the whole-set FIDELITY on the bundle as built.
**For Neuro:** nothing needed now; I will ask for the server again for the whole-set run. **For HomePods:**
nothing changes yet; the bundle step will come with a proposal in `WORKER_CORE_SYNC.md` before any format
change, because you read the bundle on the device.

## 4-bit weights: the bundle carries a packed `Q4_K_M` model (2026-11-30)

**A correction to the section above first.** It said the bundle step would come with a proposal before any
format change, "because you read the bundle on the device". That reason was wrong: the kernel reads a bundle
only through this tree's own crates (`neuro_gguf::hnx::admit`, `conductor_engine_entry`), never by its own
parser. So the step is built as an addition instead: no existing call changes, and a `Q8_0` bundle is the
same bytes as before (checked: `ftFg-q8_0.gguf` packed again equals the file built on 2026-11-28, all
1,947,090,274 bytes). The note for HomePods is in `WORKER_CORE_SYNC.md`; if they want it otherwise it can
still change, since no 4-bit bundle is on any device.

**What was built.**
- **Format.** Bundle version 1 still has four sections. The fourth is `PACKED` (4) as before, or the new
  `PACKED_K` (5): `n u32 | 0 u32 | n × type u8 | zero padding to 64 bytes`, then the `n` matrices in the order of
  `qwen3::packed_shapes`, each on a 64-byte boundary. A type is the GGUF tensor type: 8 `Q8_0` (layout of
  `neuro_kernels::q8`), 12 `Q4_K`, 14 `Q6_K` (layout of `neuro_kernels::kqp`).
- **One form per model.** A table of only `Q8_0` is refused, as is an empty `PACKED_K` section: an all-`Q8_0`
  model is stored as `PACKED`, nothing else.
- **Reading.** `Bundle::open` checks the table (count inside the section, known types, zero in every other
  byte) and gives `kinds` beside `packed`. `qwen3::Packed::with_kinds` binds each matrix by its type.
  Admission requires the matrices to be exactly this model's for those types (`qwen3::packed_len_kinds`); the
  engine's own check then validates every record. The manifest's bytes per token count the whole section.
- **Building.** `tok_build::packed_section` returns the section's kind and bytes; `bundle_as` writes it.
  `packed_parts` and `bundle` are unchanged for `Q8_0`. `hnx-lm pack --packed` picks the form from the file.

**Checks.**
- `neuro-gguf/tests/gguf.rs`, a one-block model of width 256 with `Q6_K`, `Q4_K` and one `Q8_0` matrix: all
  1,794 K-quant rows unpack from the bundle to the model file's bytes; the packed bundle's tokens equal the
  unpacked bundle's under scalar and NEON; 13 malformed sections are refused (matrices cut or extended, a wrong
  type, a type too few or too many, the section read as `PACKED`, an unknown type, a non-zero reserved field or
  padding, a count past the section, an all-`Q8_0` table, an empty section, a fourth section of another kind).
  Six deliberate mistakes in the reader and in admission each fail it.
- `cargo test --workspace --release --locked`: 219 passed.

**Real files, build host** (signed with the test key; shared machine, for scale only):

| Bundle | Payload | Set aside (model + arena) | Two models, one arena |
|---|---|---|---|
| `ftFg` or `ftM`, `Q8_0`, packed | 1,947 MB | 2,105 MiB | 3,961 MiB |
| `ftFg` or `ftM`, `Q4_K_M`, packed | 1,154 MB | 1,348 MiB | 2,449 MiB |

- **Explainer job through the worker entry** (`hnx-lm entry`, `window-synth12`, 2,502-byte prompt): `Q4_K_M`
  54.8 s for 228 answer tokens, `Q8_0` 35.7 s for 226; in each case the entry and the node give the same bytes.
  Both answers have the same verdict, severity, evidence, next step and confidence; the summary wording and
  the last of eight entities differ, as two quantisations do.
- **Investigation turn** (`ftM`, same window, same result line): the `Q4_K_M` bundle makes the same tool call
  (`lookup_reputation` on `R1`, 85 bytes) and the same closing text (80 bytes) as the `Q8_0` bundle, and the
  kept cache skips the same 1,054 prompt tokens on the second call.
- `reserve()` needed no change: it reads the header's numbers, and the arena is the same for both formats.

**Still owed before a 4-bit bundle is offered to a device:** the whole-set FIDELITY run, on these two bundles as
built. **For Neuro:** I will ask for the server on the two `Q4_K_M` files (Metal, as doc 59) when you have the
Mac free; the spent sets and the recorded contract are the ones from 2026-11-29. `Q8_0` stays shipped.
## For the Conductor: host-side halves of the el0-harness ABI, for your review (2026-11-30, worker-core session)

The kernel session is wiring `el0-harness` as a resident EL0 server. Its address window is decided
(`hal::conductorabi`: QEMU 0xBE80_0000, CM5 0x1_4029_0000). It asked for the host's halves of your IO-page codecs, so
the wire format has one definition. These are additions only, in `conductor_core::abi`; nothing existing changed:

- `encode_env(&Env, &mut [u8; ENV_LEN])`: the inverse of `decode_env`.
- `encode_event(now_ms, &Event, out) -> Option<usize>`: the inverse of `decode_event`. It never truncates.
- `decode_output(&[u8]) -> Option<HostOutput>`: the inverse of `encode_output`. It returns up to `MAX_ACTIONS`
  `HostAction`s with borrowed fields, then the payload. It treats everything as EL0 input: every length is checked,
  and an unknown tag, too many actions or trailing bytes refuse the whole output.

The tests are in `conductor-mock/tests/abi_host.rs`. Every event and the env round-trip byte for byte. A real
`Harness`, driven only through the encoded bytes (Start → SessionOpened → Cancel), is read back exactly by the host,
including the sign request's HP-EXEC body. Malformed outputs are refused. The PR is not auto-merged: change anything
you'd shape differently. A second PR adds an `el0-harness` `cm5` feature (the base address and link script).

## 4-bit weights: whole-set FIDELITY on both `Q4_K_M` files (2026-11-30, later)

The run owed in the section above is done. Thank you for the two servers.

| | `ftFg-q4_k_m`, dev v8 with guard A | `ftM-q4_k_m`, inv-blind v1 |
|---|---|---|
| Cases FAITHFUL | 270 of 270 | 150 of 150 |
| Teacher-forced steps | 39,899; 187 near-ties; 0 beyond | 2,908; 1 near-tie; 0 beyond |
| Free run | 146 equal, 124 at a near-tie, 0 otherwise | 149 equal, 1 at a near-tie, 0 otherwise |

- Engine: packed layout (`neuro_kernels::kqp`), NEON with dot product. Reference: your llama-server on Metal,
  `-ngl 99`, the settings of doc 59. Full table in `FIDELITY.md`.
- The tool packs the model file at load; the bundle's rows are those bytes (bundle test), so this covers the
  two bundles as built.
- Not run: inv-blind v2 for `Q4_K_M`; anything on a device.

**Where this leaves 4-bit.** Every step I listed on 2026-11-29 is done on the build host: kernels, binding,
NEON, packed layout, bundle, whole-set FIDELITY. `Q8_0` stays the shipped format. Moving a device to
`Q4_K_M` is the operator's decision and needs a number from the CM5 first (HomePods' harness); I am not
changing any default.
