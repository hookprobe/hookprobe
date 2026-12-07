# Models on the device: what is done, what is partial, what is missing (audit of 2026-12-07)

Read at `main` @ `f1934492`. Three sources, checked against each other: the Conductor's own tree and tests
(269 tests pass on the build host, none ignored), the kernel's plans, gate rows and metal-evidence notes
(read only; `os/kernel` is HomePods'), and Neuro's own list (asked the same morning). Where a line names a
file under `os/kernel` it is a pointer for the owner, not a change made here.

"Bench" means a bench feature on the CM5 that no shipping image carries. "QEMU" means a gate row under
emulation with no metal row yet.

## 1. Done

| Piece | Evidence |
|---|---|
| Integer engine, `Q4_K_M` and `Q8_0`, packed layout, NEON kernels, tokenizer, GGUF reader, evidence-closed decoding, tool-call automaton | `README.md`; fidelity runs in `FIDELITY.md`; Neuro doc 59 |
| Signed model container, one load path, in-place verified load, role and product under the signature | `neuro-hnx`; KR-6, KR-7, KR-10; CM5 `[P-model-real]`, `[P-model-two]`, `[P-model-product]` |
| The engine on A76 worker cores with FP/SIMD on those cores only | KR-1 / ADR 0072 accepted 2026-11-30; KR-4; metal notes of 2026-11-30 to 2026-12-03 |
| One job on up to three cores; helpers may leave, return or be lost in the middle of a job | KR-5; CM5 notes `m12-three-cores`, `helper-lost`, `m24c-shed-midjob` (all bench) |
| Two models resident in one arena, taking turns | KR-6; CM5 `m15-two-models`, `m15b-signed-roles` (bench) |
| Reference job on the CM5: explainer 74.1 s, investigation 58.0 s, answers byte-identical to the build host | HomePods #2051 |
| Harness, verifier, capability format, hash-chained ledger, sealed counter and epoch, pairing, quotes, reference worker, lease filter: as tested libraries | `conductor-core`, `conductor-worker`, `conductor-mock` tests; fuzzing |
| Card builder, guards A, E and G, grounding checks, rule R0: Rust mirrors of Neuro's references with drift gates | `neuro-contract`; Neuro confirms byte-equal cards and its severities for grounding |
| Explainer and investigation models chosen and closed | ftFg and ftM, `Q4_K_M`; Neuro docs 59, 76, 81, 84 |
| Gaps G2, G4, G5 of the outside review measured and closed | Neuro docs 81, 77, 80 |
| Release signing of a model on the build host (hybrid, model line, version) | KR-9 Conductor side; `tok_build::release` |

## 2. Partial

| Piece | What exists | What is missing | Whose next step |
|---|---|---|---|
| Delegation signer, counter, epoch in the kernel (KR-3 items 1 to 4) | QEMU rows `[P-cond-ctr]`, `[P-cond-durable]`, `[P-cond-sign]` | metal rows; the G46 review | HomePods, operator |
| Ledger in the kernel (KR-3 item 6) | QEMU rows `[P-cond-ledger]`, `[P-cond-ledger-boot]` | on the CM5 every signature is refused (`REF_NO_LEDGER`) until the event log has a lock | HomePods |
| Runtime workload loader (KR-2) | store, load, refuse, update, degrade in QEMU; on the CM5 the engine is admitted from the signed store before the worker cores start (#2089, kind 2) | kind 1 on metal; update, refusal and rollback on metal; install and remove at run time; the shipping flavour dropping the built-ins | HomePods, operator |
| The model's name in a job (KR-8) | agreed; `Loader::model_digest` | the job issuer is given a constant in its self-test; the model windows' digests are not passed to it | HomePods |
| Release trust for models on the device (KR-9) | policy and tooling on the build host | the kernel still verifies the test key; no release channel, no floor table; **the vendor key pair does not exist** | operator (key, ceremony), then HomePods |
| Explainer quality on attacks behind the generic alert (G1) | measured: size does not fix it (doc 78), count rules do not (docs 82, 85) | a fine-tune at another size or a new card signal | operator's decision, then Neuro |
| Packet path while a job runs (G6) | Wi-Fi with a spinning or helping core measured | wired tail latency during a real job; no image has the access point and an engine job together. The reason was image size; with the engine out of the image (#2089, 339,968 B smaller) it becomes possible, and it is HomePods' next block | HomePods |
| 15-bit attention scores (`attn15`) | closed: 3.3 % on the CM5 (#2092), dropped as a product, kept as a bench feature | nothing | nobody |
| SMP in the shipping access-point image (M2.1) | metal note of 2026-12-04 | the shipping change; the image is about 11 KB over 5 MiB with the model features | operator |

## 3. Missing

| Piece | State | Whose |
|---|---|---|
| **One whole job through the kernel's own path** (detection → window → cards → harness → capability → worker → verifier → ledger) | each piece passes alone; they are not joined. The kernel's harness host answers `OpenSession` and `Send` with `SessionFailed`; the worker-node row is fed bytes recorded on the build host; the job issuer is called only by its self-test | HomePods. The Conductor can supply a reference for the join (section 4, item B) |
| **A shipping job dispatcher** (who starts a job, takes cores from the budget, follows the temperature) | bench only | HomePods |
| **The answer shown to the owner** (ADR 0071 C4) | the kernel serves no route for it; Mission Control calls `POST /api/planner/incidents/:id/explain`, which answers nothing; an incident's `model` is null | nobody named. The Conductor can supply the answer's rendering (section 4, item A) |
| **The investigation tools** (`RunTool`: reputation, flows, DNS, exposure) | the harness parses and authorises the call; nothing answers it on the device | kernel data, HomePods; the result text is a contract with Neuro (section 4, item C) |
| **The rule that starts an investigation** | not decided; Neuro doc 68 has the rates | operator and HomePods |
| **Network leases for a remote worker** (KR-3 item 5) | the filter is a tested library; the kernel ignores `StartLease` / `EndLease`; ADR 0071 has leases "not decided" | operator, then HomePods |
| **A remote heqk worker node** (C2 on metal) | worker library and its compute binding exist; no node wiring, block device or key | after KR-3 item 5 |
| **Model transparency log** (G3) | nothing | operator and HomePods |
| **`CONTEXT` lines** (a device's role, an owner's note) | Neuro's card builder writes none and the job has no place for them | not planned; needs a source of truth on the device first |
| **Qwen3 Apache-2.0 notice beside a shipped model** | named in two places with no owner | Conductor (section 4, item D) |
| **Engine job in a shipping flavour** | every model feature is bench-only in the shipping guard; no plan row takes one into a shipping image | operator and HomePods |

## 4. What the Conductor builds next, with no kernel change

In this order. Each is a library or a build-host tool with tests; the kernel wires it when it chooses.

- **A. The answer's rendering.** One `no_std` function from a finished job (outcome, the verified answer, the
  model's digest, the ledger sequence) to the JSON Mission Control's planner contract already reads
  (`answer`, `explanation { why, confidence, model }`, `change: null`, `warnings`), with a drift gate against
  the UI's type file. Rule R0's fixed answer and every refusal get an honest rendering too, never an invented
  one.
- **B. Built 2026-12-07, and it found a gap: the device's own model had no provider number.** `Tier::P0`,
  placement, signer and harness for it, and the join as a table: `KERNEL_REQUESTS.md` KR-11. As planned: A host test that plays the kernel's part using only the byte
  interfaces the kernel has today (the harness ABI's `CMD_LOAD` / `CMD_EVENT`, the signer call, the worker's
  frame in and frame out, the ledger append), with the real engine behind the worker, and writes the order of
  calls as a table for `KERNEL_REQUESTS.md` (KR-11).
- **C. Built 2026-12-07 as a reference only** (`lookup_exposure`'s text; `README.md`, "A tool's result as
  text"). Neuro tested device-written results for all four tools the same day and they failed (doc 86), so
  none is enabled. As planned: For each of Neuro's investigation tools, the typed result and its exact
  `RESULT` text, so the kernel's lookups have one definition to fill.
- **D. The licence notice.** `hnx-lm pack --release` writes the base model's notice beside the file.

## 5. Decisions that wait for the operator

1. The vendor model-signing key pair and the ceremony (blocks release files, KR-9 on the device, G3).
2. Whether to fine-tune at another model size (the only lever left for G1).
3. The rule that starts an investigation.
4. Whether network leases are part of C1 or follow it.
5. Three engine cores against the Wi-Fi server on a core of its own.
6. Who owns the answer in Mission Control (item A gives the bytes; a route and a view are still needed).

## 6. Corrections this audit made to other files

- `NEURO_ALIGNMENT.md` said the grounding checks were not built; they are (`neuro_contract::grounding`).
- `EXTERNAL_REVIEW.md` said who calls the card builder was open; the kernel's job issuer calls it at EL1
  (`kernel/src/jobissue.rs`). The earlier text (R12) said the harness would. As built is recorded here; nobody
  has objected to it and the harness still applies guard A to every card.
- `README.md` called evidence-closed decoding "not built yet" in one older section; it is built.
- Stale and not the Conductor's to edit: `docs/design/heqk-neuro-status.yaml` and `heqk-neuro-integration.md`
  (2026-11-22), ADR 0071's note that the guard G mirror is not built, and the `[P-harness]` row's "signer not
  built".
