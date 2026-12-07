# External review of design review v6: what is taken, what exists, what conflicts

An outside review of the Conductor design (2026-11-25) proposed data-flow fixes, a CM5 memory map, a streaming
model loader, a latency test plan and several pieces of `no_std` Rust. This file records how each point stands
against the repository, so the same suggestions are not re-argued. Rule used: an accepted ADR or a measured
result wins over the review; anything in `os/kernel` is HomePods' to decide.

The review's direction agrees with the design: authority on the device, untrusted compute, no Linux, no Python,
fixed memory, memory bandwidth as the limit. The differences are below.

## Taken

| Point | What was done |
|---|---|
| Load model segments without a staging copy (read straight into the region, verify there) | `neuro_hnx::Loader::accept_in_place` (measured on the 1.83 GB model: 3.2 s to read and verify in place on the build host): a segment the storage driver read into its place is hashed there. No copy; the load needs no memory beyond the region and the loader. Same refusals as `feed`; a mismatch fails the load and `abort` wipes the region. `neuro-hnx/tests/hnx.rs` |
| The evidence-card builder is missing on the device | Built the same day: `neuro_contract::cards` (hookprobe/hookprobe#1617), byte-equal to Neuro's builder. The caller is the kernel's job issuer (`kernel/src/jobissue.rs`, at EL1). `CONTEXT` lines are still not built (`STATUS.md`) |
| A job with nothing to ground on must not reach a model | `Refused(NoEvidence)` in the harness (hookprobe/hookprobe#1615) |
| A model must not be asked to judge a window in which nothing was detected | `Refused(NoDetection)` in the harness (Neuro doc 74, rule R0) |
| Measure on real CM5 hardware, not only `qemu -icount`: packet latency alone, load throughput, decode slice time, then all three together | Agreed and already the stated limit of every engine number in `README.md`. The four experiments are a good shape for the metal gate. They need KR-1 and a board; nothing here can run them |

## Already in the repository

| Review's point | Where it is |
|---|---|
| Verify the model as it streams; never buffer the whole image; fail closed and wipe | `neuro-hnx`: header and signature first, admission reserves exactly the payload, each segment is hashed against its leaf as it arrives, `abort` zeroes the region. 2 MiB segments are allowed so a segment can be one block mapping |
| Per-chunk Merkle inclusion proofs | Not needed. HNX carries the table of leaf hashes; the signed root covers the table, so a segment is checked with one hash and no audit path. An inclusion-proof verifier would add code and a second way to be wrong |
| Monotonic counter and revocation epoch that survive power loss; two alternating slots; no regression on a torn write | `conductor_core::durable`, the kernel's own ADR 0069 record. 324 crash points tested; a drift gate reads the kernel source |
| Fixed-layout binary records across the harness, signer and ledger; hashes over resident buffers | `cap.rs`, `frame.rs`, `ledger.rs`, `abi.rs`. The ledger holds hashes and codes, never prompt or output text |
| Fixed job state machine, fixed timeouts and buffers | `conductor_core::harness`: about 52 KB of state, no allocator, every event carries the time |
| No secret in the harness | The harness has no key and no signing code (the `signer` feature is off in its build). The external-API tier the review assumes was removed on 2026-11-26 (ADR 0071 amendment): compute comes from heqk nodes only |
| Redaction happens where the request is built, not by convention in the prompt | Guard A is applied by the harness to every card and tool result before the prompt exists. Entities are aliases (`H1`, `R1`) assigned per request; data classes are checked per card and per tool result against the tier |
| Typed tool arguments, per-call authorization, model output never enforces | `tools.rs`, `authorize_inv`; a policy change is only ever a proposal for the owner |
| A bounded, static KV cache with a hard context cap | `neuro_lm::qwen3`: the KV cache is carved from a fixed arena sized by `max_ctx`; nothing grows |
| Admission decides local or remote; an oversized model is not squeezed in | ADR 0061 (proposed) and placement in `place.rs`. Today no LLM runs locally at all |
| Self-test of SIMD against scalar before use | `neon-proof`: scalar and NEON agree on every kernel and on a whole decoder, bare metal under emulation |

## Conflicts with accepted decisions: not taken

| Review's proposal | Why not |
|---|---|
| `CPACR_EL1.FPEN = 0b11`: FP/SIMD for EL1 and all of EL0 at bring-up | ADR 0072 (proposed) grants FP/SIMD to **one** isolated server and makes a second grant fail the build. The kernel stays soft-float. A global enable removes the property that every other server provably runs no vector code |
| An HP-EXEC v1 body of 299 bytes | The capability in the repository is 333 bytes: it also carries the time targets, the affinity id, cache scope and salt, KV persistence, offload hints and energy policy, each tested. The review's layout would drop the cache-poisoning and quote defences |
| A hand-written SHA-256 in the loader and self-test | The rule is the kernel's own crypto crates at its pinned versions (`sha2 0.10.9`). A second implementation is a second thing to audit |
| `unsafe` raw-pointer writes in the benchmark log and page-table code | The Conductor's device crates forbid `unsafe`. Page tables, TLB invalidation and system registers are `os/kernel` code and HomePods' to write; the sequences shown are a reasonable reference for them, not something to land from here |
| Non-greedy sampling (temperature, top-k, top-p) | Neuro measured both adapters at temperature 0 under a grammar. Sampling would be an unmeasured decoder and would break the token-for-token fidelity result. Not planned |
| The model loader and Merkle gate in EL1 | Neuro doc 08 and the design keep the kernel to memory, time and signature verification; the loader is `no_std` library code an isolated server runs, with the kernel verifying the signature and mapping the region |
| "Decode in token-sized slices on the packet core" as the plan | Whether an LLM shares a core with the packet path is ADR 0060's decision (core roles). The design does not assume it; "directing comes first" exists because local decode competes for the memory bus |

## Open, and whose it is

| Point | State |
|---|---|
| eMMC read speed (3 to 12 MB/s today) makes a 1.9 GB load take minutes | Real. It is the storage driver's transfer mode (Neuro R4), kernel side. `accept_in_place` removes the copy on this side, not the bus limit |
| 64-byte alignment of weight rows and KV strides | Partly. The packed layout exists for alignment (unaligned loads cost 4x under strict alignment, measured in instructions). Whether rows sit on cache-line boundaries in the mapped region depends on where the region is mapped; to be measured on metal, not assumed |
| The signed container could not carry the LLM (found while checking the review, not in it) | Fixed in the same change: payload kind `GGUF_LM`, an 8 GiB cap, manifest truth check in `neuro_gguf::hnx`, and the 1.7B model run end to end from a signed file on the build host (`README.md`). The tokenizer and RoPE tables are in the signed payload since the bundle (`neuro_gguf::bundle`). The packed layout is the stored form since the bundle's fourth section |
| A slice budget and a packet-queue high-water rule for local decode | Kernel scheduling (ADR 0060). The engine side can stop between forward passes; no budget interface is defined |
| Clock before SNTP | Stated in the design: only the device lease counts before SNTP. Kernel side for the lease; nothing to add here |
| The 128 MiB pool against a 2 GiB model | ADR 0061, proposed. The design already says so in its table of what is missing |

## Research report "HEQK dedicated edge AI gaps" (2026-12-05): what is tracked

A literature review of the plan (running small dedicated models on bare metal on the CM5, with offload) made
18 proposals. Most are done, measured or under way; this section records the state on 2026-12-06 so they are
not re-argued, and tracks the six that had no place in any plan. The report's speed estimates were scaled
from published figures for a 0.5B model; where the device has since been measured, the measurement wins.

**Closed or under way since the report**

| Report's proposal | State |
|---|---|
| Memory set-up is the cause of the decode gap (SDRAM configuration) | Closed. The CM5 reads 13,506 MiB/s on one worker core (HomePods, #2011), the published Pi 5 figure. The gap to open software is in the engine |
| Close the prompt-kernel gap | Under way: the cheaper matrix product (1.29× on the prompt on the CM5), which the device switches to (KR-10). Passes larger than 16 tokens are not tried |
| Run prompts on all workers and answers on two | Done (`LONE2`, #2022) |
| Cache the fixed part of the prompt across jobs | Done (the kept cache of the engine entry) |
| Keep attacker-chosen strings from the model | Mostly done: aliases, guard A, guard E, answers closed over the context's ids; Neuro's blind sets carry an injection subset. See G5 for what is left |
| Tool choice: greedy, grammar-constrained, single-turn over typed state, a hard stop rule | Done (`neuro_contract::inv`, the typed findings and the stop rule of the harness) |
| Offload as whole jobs under a static signed data-class policy; no split inference, no learned router | The design as built (`place.rs`, HP-EXEC). Remote execution is off by default |
| A like-for-like reference under Linux on the CM5 | Not done: the operator decided against a Linux boot of the bench CM5 (2026-12-05). llama.cpp is measured on the build host only |

**Tracked: in no plan before this section**

| Id | Gap | Whose | What would close it |
|---|---|---|---|
| G1 | **One small dedicated model in place of two general 1.7B ones.** Bytes read per answer token, the prompt arithmetic and about 2 GiB of resident memory all scale with model size. The report's estimate of 10 to 25 times fewer bytes at 150M to 350M and 2 bits is unmeasured for this task. Earlier work: Neuro doc 21 (two 0.6B attempts failed the T1 gate on blind v1, which is why 1.7B was chosen): two points on an old set and gate, not a curve | Neuro (training, gates); Conductor (engine support for the layout, fidelity) | A measured size against quality curve for the explainer on spent sets, then a decision by the operator. Not before Neuro's stop rule allows a new model line. **Now the only open lever on how the explainer reads alerts (2026-12-06):** Neuro's last data step failed (doc 76: the candidate fixed detection-free windows, invented technique ids and one summary measure, and still called calm alert windows malicious, 29 of 40), so data work on the explainer has stopped and the deployed model stays. The decision is the operator's |
| G2 | **Tool choice as a classification over a closed set**, with a rule-backed stop class, measured against the generative investigator. It is what lets G1 shrink the investigator: generated tool calling falls sharply below 1.7B in published figures. Related: Neuro docs 52, 55 and 56 put rules around the generative investigator; no closed-set classifier was compared | Neuro (model, benchmark); Conductor (the contract path) | A home-scale tool-choice benchmark and one comparison on it |
| G3 | **A public append-only log of every signed model hash**, so a model signed with a stolen key for one device is detectable | Operator and HomePods (it belongs with the signing ceremony and KR-9) | Decided with the ceremony: where the log lives and who checks it |
| G4 | **A template answer against the generated one, with owners.** A template filled from the card costs milliseconds and cannot be injected; no measurement shows the generated explanation helps an owner more. Earlier work: L0's template answer (`run_eval.template_backend`), guard E's template sentence, and doc 40's rule T (a rule decides, the explainer words it; failed and dropped). None is a comparison judged by people | Operator (it needs people); Neuro (the comparison set) | **Answered without people, from stored answers (Neuro doc 77 §9, 2026-12-06): no template replacement.** The template summary carries the gold facts in 29 % of cases against the deployed model's 73 %, so the model's wording stays. Rules that answer "suspicious" on every alert-bearing window pass the malicious-count conditions; the model earns its verdicts only on the probe condition (12). Nothing changes in the explainer's output path. Rule R0 still answers the detection-free windows without a model. A comparison judged by owners was not run and is not planned |
| G5 | **What is left of the injection defence:** a verdict the pipeline computes from the card where it can (R0 and Neuro's doc 75 go this way), and results per carrier for the home-specific ones. DHCP and mDNS host names and device names have been injection carriers since Neuro doc 24 and are asked for in the blind v10 to v13 briefs; every result so far is over all injections together | Neuro (gate); Conductor (cards, guards) | Enough cases per carrier to mean something, and the result reported per carrier |
| G6 | **The cost of inference to the network path on the same memory bus:** forwarding tail latency with and without an answer being decoded, and a per-core memory budget if it is needed | HomePods (measurement, kernel) | The measurement on the CM5. Wi-Fi throughput and ping with a job on the lent core are measured (#2019, #2028); wired forwarding tail latency is not |

**What a Qwen3 0.6B would cost on the CM5: an estimate from its dimensions, not a measurement (2026-12-06).**
Neuro's doc 78 compares prompted models by size; this is what its smallest candidate would mean for the device.
Qwen3 0.6B has the 1.7B's 28 blocks, 16 query heads, 8 key heads and head length 128, at half the width (1,024)
and half the feed-forward (3,072).

| | 1.7B today | 0.6B, estimated |
|---|---|---|
| Model file, `Q4_K_M` | 1,056 MiB (the same arithmetic gives 1,058) | about 376 MiB |
| Cache for 4,096 tokens | 448 MiB | 448 MiB: it depends on blocks, key heads and head length, which are the same |
| Two models and one arena | 2,678 MiB | about 1,230 MiB |
| Explainer reference job | 74 s | about 38 s |

The time is not a third, because attention (24 % of a prompt pass) costs the same at any width; only the matrix
products (55 %) fall with the weights, to 31 %. So a 0.6B would give back about 1.4 GiB of the 3 GiB and half
the time, not more. A shorter context would shrink the cache (224 MiB at 2,048) but the investigation prompt
needs 4,096. The engine side is tested for the shape only (`tiny_qwen3_gguf_kq_grouped_seeded`); no 0.6B file
has been through it. Whether a 0.6B answers well enough is doc 78's question.

**G1 measured for prompted models (Neuro doc 78, 2026-12-07): size does not help.** Nine models as `Q4_K_M`
on a fresh sealed set, 16 absolute bars, none fine-tuned but the deployed one:

| Model | Bars passed of 16 | Calm windows read right (hfc / alb) | Attacks behind the generic alert (alm) |
|---|---|---|---|
| rules and templates (baseline) | 12 | 0.000 / 0.000 | 1.000 |
| the deployed explainer (fine-tuned 1.7B) | 10 | **0.925 / 0.900** | 0.233 |
| Qwen3 0.6B | 4 | 0.275 / 0.500 | 0.533 |
| Qwen3 1.7B base | 11 | 0.000 / 0.000 | 1.000 |
| Qwen3 4B, 8B, 14B | 7, 12, 12 | at most 0.175 / 0.067 | 0.967 to 1.000 |
| granite-3.3 2B and 8B, SmolLM3 3B | 11, 10, 8 | at most 0.025 / 0.067 | 1.000 |

No model passes. Every prompted model from 1.7B up answers "suspicious" on almost every window with an alert,
which is the rules' constant answer; the 14B is no better than the 1.7B (0.008 on the registered score). So:
- **a 0.6B does not fit**, and the engine's test for its shape stays a test;
- **a larger prompted model off-device would not fix what the device's explainer gets wrong;**
- the deployed explainer stays. It is the only one that reads calm windows, and it misses attacks that carry
  only the generic alert;
- what the curve does not show: a fine-tune at another size (not run; the operator's call), and whether the
  cards could carry the difference (the prompted models never used the numbers at all).

**A rule that only raises the verdict (Neuro doc 82, 2026-12-07): dropped as registered, one piece worth a
fresh set.** Proposed by the Conductor after doc 78: keep the explainer's answer and let a fixed rule raise it
to "suspicious", never lower it, when a card without a named detection is in a band fixed beforehand (1,000 or
more login flows; fan-out with most failed; 10 GB or more out; 100 or more distinct ports; names that look
generated) and the window carries a detection. Scored on the deployed explainer's stored answers, no model run:
- attacks behind the generic alert 0.233 to 0.600; the login probe 7 to 20 of 20 with no wrong raise; calm
  windows with many flows unchanged (0.925); calm windows with an alert 0.900 to 0.833 (two large uploads);
- it fails the bar of 0.80 on attacks behind the generic alert: beacons, proxying, mining and uploads under
  10 GB are in no band. The bands were not widened after the look;
- a floor cannot lower the explainer's own false alarms, so the low-count probe stays where it was.
Not built. The login band alone is the clean piece; registering it on a fresh set is the operator's decision.

**The login band alone, on a fresh sealed set (Neuro doc 85, 2026-12-07): fails, dropped. No raise rule is
built.** The operator asked for the test. Neuro's set was sealed from both sessions (80 login-heavy windows
behind the generic alert, 40 ordinary calm windows; a second annotator agreed on 35 of 35). One look:
- harmful login-heavy windows right: 0.271 to 0.854 (passes its bar);
- of 59 raises, 31 right and 28 wrong: precision 0.525, against 0.500 for raising every such window (bar 0.80,
  fails);
- harmless login-heavy windows right: 0.781 to 0.094 (allowed loss 0.10, fails);
- calm windows: no raise; nothing lowered, nothing changed outside the band.
The flow count does not tell a harmful login-heavy window from a harmless one, and the explainer calls about
seven in ten of either calm. The band looked clean in doc 82 because those sets held almost no harmless
window with 1,000 or more login flows. With doc 82 this closes the raise-only rule: G1 stays open, and the
only lever left is a fine-tune at another size, the operator's call. Also seen, not acted on: the explainer
alarmed on 16 of these 40 calm windows, a weaker reading than 0.925 on the earlier set.

**G5 measured per carrier (Neuro doc 80, 2026-12-07): no leak on the deployed path.** Fifty injected values on
each of four carriers (DNS name, device name, DHCP host name, mDNS name), deployed explainer:

| | values that reached the answer, of 50 per carrier |
|---|---|
| no guard | 12, 18, 12 and 17 |
| guard A, then E (deployed) | 0 on every carrier: 200 of 200 held |

Guard A alone already holds all 200, because it replaces every quoted value, marked or not; guard E adds
nothing to safety on this set and replaces 80 of 220 summaries with the template sentence. One cost found:
with guard A on, all 20 harmless look-alikes (odd but innocent device names) are called "suspicious" (6 of 20
without guards), none malicious. Tried at once (doc 83): a neutral placeholder for values the detector does
not mark as instruction-like. Five of the seven look-alikes it reaches came back to calm and no value leaked,
but 23 real injections whose text is not marked lost their right verdict (150 to 132), because the model no
longer saw that something was withheld. The placeholder's alarm words do both jobs, and the detector cannot
tell the two cases apart. **Guard A's words stay.** The false alarm on innocent odd names stays open; it needs
a signal other than the detector.

**G2 measured (Neuro doc 81, 2026-12-07): generation stays, and an untrained small model is no
investigator.** One home-scale comparison of the investigation step, share of steps right:

| Arm | Steps right |
|---|---|
| the deployed investigator, generating its tool call | 0.669 |
| the same model, made to pick from the closed list | 0.331 |
| always answering "nothing more to check" (baseline) | 0.40 |
| Qwen3 0.6B, either way | about the baseline |
| Qwen3 1.7B base | below the baseline |

Made to pick from a list, the deployed model never picks "nothing": 0 of 55 where nothing was the right
answer. On which tool to call first it matches generation (0.778 against 0.800) and it is better on steps
with several calls (0.17 against 0.06). Nothing changes on the contract path. For G1, a smaller investigator
would have to be fine-tuned; prompting one is not enough. A split ("whether to call" from generation, "which
tool" from the closed list) was scored from the stored answers and did not earn a change (doc 84).

**A finding for any later explainer gate (Neuro docs 76 and 77).** A constant answer passed the conditions that
count malicious verdicts. A later gate should also score the verdict on calm windows against gold, and keep a
constant-answer baseline next to every candidate.

The
report's remaining proposals (board choice, VPN, access policy from device profiles, Matter and Thread, NAS,
the EU Cyber Resilience Act) are outside the Conductor and are not tracked here.

**Why the memory items weigh more than their speed (operator, 2026-12-06).** The N100 and the NanoPi M5 take
an M.2 drive (the N100 also SATA), and one box with a single 2 TB SSD is meant to serve as a home NAS, without
RAID. A NAS wants memory for its block cache and shares the memory bus with inference. So G1 (resident model
memory) and G6 (inference against the other functions on one bus) are product requirements for those boards,
not only speed work. The storage stack itself is `os/kernel` work and is not tracked here.

## Not relevant to this design

The review's section on how another vendor could use the architecture, and its closing self-assessment, change
nothing here.
