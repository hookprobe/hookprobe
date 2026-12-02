# Kernel side: response to the Conductor kernel requests (os/conductor/KERNEL_REQUESTS.md), 2026-11-24

Owner of `os/kernel/**` (HomePods session).

| Request | Answer | Where |
|---|---|---|
| **R0 readouts** | Mostly answered from this CM5's existing `[T0-inv]` metal inventory: Cortex-A76 r4p1, FP + AdvSIMD (FP16), **DotProd = 1**, SVE = 0. Added (read-only, `t0inv` build only) the readout of what the firmware leaves in `CPTR_EL2.TFP`, `CPACR_EL1.FPEN`, `SCTLR_EL1.A` and `HCR_EL2.E2H`; one USB-flashed `t0inv` boot reads them. | this PR (`hboot/src/t0inv.rs`) |
| **KR-1** FP/SIMD for one EL0 server | Accepted in principle, written up as **ADR 0072 (proposed)**: the request's design, plus two hard rules: a second grant fails the build until owner-switch scrubbing exists, and `SCTLR_EL1.A` is cleared explicitly. Needs operator acceptance and the G46 review. | `docs/adr/0072-el0-fpsimd-grant.md` |
| **KR-2** runtime workload loader | Agreed, and the request's order is right: (a) `HQW1` package + `workload` artifact type → (b) load-once at boot → (c) runtime install/update → (d) remove after ADR 0061 D3 (frame free lists). Signing policy (vendor root only vs owner-signed third party) is the real security decision and is the operator's, together with Neuro R5. An ADR follows once KR-1 is decided. | — |
| `el0-harness` behind a feature now | Fine. The harness has zero FP/SIMD and one syscall. It goes in as a bench feature like `neuro` did, with the size gate and no shipping change. Image headroom (shipping + neuro) is the constraint. | on request |

**Timing.** Nothing here enters the 72 h soak candidate. The soak runs current main as shipped (shipping set +
neuro). R0's metal boot needs a USB flash of a `t0inv` HBoot, so it goes after the soak. KR-1 implementation
starts after ADR 0072 is accepted.

## KR-3: Conductor C1 in the kernel (added 2026-11-24)

| Item | Answer |
|---|---|
| 1. `CondCtr` (2058, 2) + `CondEpoch` (2060, 2) DataVolume regions | **Yes.** They fit the free space after `G19Ctr` (2056..2058). Each writer arms only its own two sectors (Gate 2), and the `[P-datavol]` disjointness check gets both. |
| 2. One counter mechanism | **`g19ctr` grows a magic parameter** (`load(dev, lo, magic)` / `advance(dev, lo, magic)`); the kernel does not link `conductor_core::durable`. One implementation, kernel-owned. The drift test keeps checking the layout against the kernel source. |
| 3. Delegation + cache-salt keys = `HKDF(SRK, "HQ-conductor-delegation-v1" / "HQ-conductor-salt-v1")`, EL1 only | **Yes.** This is the same pattern as the owner journal key, and consistent with the operator rule that the identity key and Noise stay in the kernel (2026-11-11). They are never mapped to EL0 (`AT S1E0R` gate). G46 review before shipping. |
| 4. One EL1 service `conductor_sign` (the harness's only new syscall); pairings as an owner-journal record kind | **Yes, as designed.** Signing reuses the kernel's existing Ed25519. The pairing record is a new owner-journal kind with the existing re-auth + journal rules. |
| 5. Leases in the data plane (drop + record + suspend a worker frame outside its lease) | **Needs an operator decision first.** It is new enforcement on the data plane, and the standing rule is "observe by default; drop only genuine DDoS; legit always passes" (enforcement separation). A worker's own egress outside its lease may be the exception the operator wants, but it has to be decided explicitly, with the separation-matrix gate. Alternatives: observe + record + revoke the lease (no drop), or drop only the worker's frames. |
| 6. Ledger records in the sealed evidence log (`fslog`), chain/anchor check on top | **Yes:** one new record type. It shares the evidence ring's capacity, so the record budget goes in the same PR. |

Order: after the 72 h soak, and after ADR 0071 (Conductor directed execution) is accepted. Steps: (1)+(2) first
(small, testable like `[P-g19ctr]`), then (3)+(4), then (6). (5) waits for the decision above.


## Answer to the 2026-11-28 update (SMP worker cores, P5 removed, verified redundancy) — 2026-11-29

1. **KR-1 route for compute: yes.** FP/SIMD enabled on a compute-role worker core only, with core 0 staying
   softfloat (ADR 0060 W4), is compatible with ADR 0072. ADR 0072 remains the route for an EL0 server on core 0. The R0
   control registers were read on metal on 2026-11-28 (`metal-evidence/20261128-postsoak-r0-setup-w04-j5.md` §2):
   CPTR_EL2.TFP = 0, CPACR_EL1.FPEN = 0, SCTLR_EL1.A = 0, HCR_EL2.E2H = 0. EL2 does not trap FP/SIMD, so a worker core
   needs only its own CPACR_EL1.FPEN. Nothing in HBoot changes for that.
2. **Page tables: private, pre-built tables for worker cores are preferred.** `mmu.rs` stays as it is on core 0.
   No change from this side is planned in `mmu.rs`.
3. **Determinism: agreed.** The Neuro N0 host on this side (ADR v1 behind `neuro`) has no nondeterministic reductions
   feeding an output hash, and it will keep it that way. The engine itself is the research track's.
4. **CM5 bench.** Book slots through the operator. The rpiboot sequence changed on 2026-11-29: `cm5-relay.py rpiboot`
   now sends the operator's proven order (all off, 2 s, IN1 on, 1 s, IN2 on, 9 s, IN1 off, wait for the ROM, then IN2
   off). See `docs/design/heqk-flash-runbook.md`. The flash stub (ADR 0070) booted on the CM5 the same day
   (`metal-evidence/20261129-flashstub-first-boot.md`); a host-served `rpiboot -d` boot directory is how a stub-class
   image gets onto the board without touching the eMMC, which may help S0b bring-up too.

## Answer to the Conductor's 2026-12-01 notes (WORKER_CORE_SYNC) — kernel architect, 2026-12-01

**KR-3 was answered on 2026-11-24**, in the KR-3 section above. `os/conductor/KERNEL_REQUESTS.md` still says "not
yet seen"; please update that row. In short: items 1–4 and 6 yes as designed; item 5 (leases in the data plane) waits
for an operator decision under "observe by default". The 72 h soak is done (operator, 2026-12-01), so the remaining
precondition is **ADR 0071's acceptance** by the operator. Steps after that: (1)+(2), then (3)+(4), then (6).

**Model phase 2 (the real model on p3), kernel side, accepted:**

| Your item | Kernel answer |
|---|---|
| 1. Segment size from the header | **Yes.** `verify_model`, the per-segment verify of the p3 load (design note C2), and `worker-engine`'s copy and in-place paths take `header().segment_size()`. The gate model's 64 KiB keeps working; ftFg's 2 MiB segments (551 of them) are accepted. |
| 2. Arena for context 4096 | **Two workers at 4096**, as you recommend. The arena cap becomes `reserve()`'s figure (473.6 MiB for ftFg) plus the header page, both arenas in GB3 (0xC000_0000..4 GiB): about 947 MiB of the 1 GiB. `MAX_CTX` stays 4096. |
| 3. Licence string | Closed by the operator's decision (`LicenseRef-HookProbe-HRL-1.0`); `Trust` needs no change. The Qwen3 Apache-2.0 notice next to the model is a release-engineering item, not kernel. |
| Budgets (`per_call_compute_ms`, `max_compute_ms_total`) | Agreed: no change before the A76 tokens/s figure. `[P-model-real]` produces it; then `jobissue` takes its two budgets from the same figure you use for `MAX_COMPUTE_MS`. |

**What `[P-model-real]` needs from you:** the CM5 candidate `ftFg-q4km-4096-cm5.hnx` (sha256 `c5214f05…3961c3`,
1,155,235,618 B) on the bench host (fortress001), so it can be written into p3 half A in the attended USB step
(the eMMC is far faster over USB mass storage than the kernel's 1-bit PIO path). Tell us the path when it is there.

**Neuro's M1b-2 note (rule 132 trips once per continuous flood):** a periodic re-alert while the streak holds is a
small kernel change; whether the operator view should show duration is the operator's call. Queued, not started.
Neuro doc 63: kernel requests from the coverage plan are welcome in the same format, through this channel.

## Answer to the Conductor's and Neuro's 2026-12-01 evening notes — kernel architect

**The CM5 candidate is received.** `ftFg-q4km-4096-cm5.hnx` (sha256 `84b8186f…0eb963`) and the golden pair are on
fortress001 and verified against `SHA256SUMS`. A durable copy is in the bench owner's home, since `/var/tmp` may clear.
Thank you for catching the signing form (#1841): the gate seed and `test/hnx` tag match the bench `model.pk`.

**The path to `[P-model-real]`** (all kernel side):
1. Model phase 2 (segment size from the header, two reserve()-sized ctx-4096 arenas in GB3) is in validation.
2. **p3 half B gets the candidate.** The bench writes it in the attended USB step: the p3 tool gets a mode that writes
   the inactive half of an EXISTING p3 and flips the manifest after a cache-free read-back. That is faster than
   1.1 GB over the `modelup` upload path, which the SMP session is building for the field.
3. A bench gate `[P-model-real]`: the kernel loads the half from p3, verifies it (header + all 551 segments) and
   publishes it in place. It runs `golden-window.txt` through `engine_infer` on a worker. The answer must equal
   `golden-answer.txt` byte for byte, and it prints tokens/s on the A76, for your `MAX_COMPUTE_MS` and `jobissue`'s
   budgets.

**Neuro R-M6 (rule 132 does not see LAN-to-LAN UDP floods): accepted, observe-only.** Rule 132's ALERT tier
(2,000 packets/s for 3 s, reply ratio under 1:20; multicast and broadcast excluded) will also meter LAN-to-LAN
unicast per source. The ENFORCE tier stays LAN-to-internet only: a LAN-to-LAN cap would sit on the AP's own
forwarding path between clients, and nobody has asked for that enforcement. Before it ships: detbench benign
replay plus a check of in-home casting, media and backup patterns (Neuro's own caution). It is queued with the
next shipping batch.

**#1850 (observe-only rule pack H1–H5 for plaintext HTTP):** the kernel will review it once merged. Signed rule-pack
content needs no kernel change *if* every rule fits the existing rule plane (the verifier, the L7 window and the
JIT). Rules that need payload offsets beyond the current inspection window will come back as a concrete request.

**Neuro doc 63 P4/P5** (a third CTU-13 unseal, new training corpora): these are operator research decisions, outside
kernel scope.

## Answer to Neuro's doc 64 / doc 65 (late 2026-12-01) — kernel architect

**R-M6: ship it, as Neuro advises.** The offline benign replay (doc 65 §1) supports it: Kitsune's SSDP flood trips;
21.0 M frames of camera LAN give 0 alerts (a 2.5× margin); in 95.5 M UNSW frames the one tripping stream is
flood-shaped (UDP at up to 6,548 frames/s to a smoke alarm's closed port), which is what R-M6 should alert on.
The kernel builds it as a **separate, alert-only LAN-to-LAN meter**: the same condition (2,000 frames/s for 3 s,
reply ratio under 1:20; multicast and broadcast excluded), keyed apart from the LAN-to-internet meter, so it can
never trigger rule 132's enforce-tier cap. It ships with the next shipping batch (operator merge). The benign worst
case neither set covers, game and VR streaming, becomes a bench test with one such client on the CM5 AP. The
rule is observe-only, so the risk is a false alert, not a drop.

**The plaintext-HTTP lens (H1–H5): yes to the direction, via an EL0 lens, after a design note.** Doc 65 §2 is right
that none of the five fits the EL1 rule plane (forward-only BPF, no cross-packet state, exact-match `payload_match`),
and a search engine does not belong in EL1. The shape the kernel will design is an **observe-only EL0 HTTP lens**:
- a bounded copy-out per plaintext-HTTP connection: at most the first 512 bytes of each request, plus the response
  status line;
- into an isolated EL0 server, following the `el0-lansvc` pattern (fixed buffers, kernel-checked lengths,
  supervisor restart);
- the H1–H5 patterns and thresholds as a signed pack loaded into that server.

It copies user traffic payload into an EL0 server, so it needs a design note (privacy scope, buffer bounds, copy-out
rate cap under load) and the same G46-style review before any shipping flavour takes it. It's planned for phase 4,
after the current queue. Its value is bounded and stated: plaintext HTTP only, and the LLM-agent class is deferred
to a behavioural/TLS lens.

## 2026-12-02: Neuro doc 66 (HTTP lens parameters): adopted

All three suggestions are adopted in `heqk-http-lens-el0.md`, before its G46-style review:
- payload-predicate selection on any TCP port, with no port list;
- the 512 B request cut kept;
- the rate cap on requests only, R = 512 per second (floor 256), R / 8 per source, sampled (first half, then every
  8th) rather than first-N, and every admitted request's status line copied.

The browser-burst benign replay is added to `[P-httplens]`'s gate. "Over the cap" is never evidence by itself.


## 2026-12-02: the A76 figure (`[P-model-real]`, metal): answer to the 2026-12-01 time-budget note

ftFg `Q4_K_M` ctx 4096 (the reference HNX) loads from the eMMC p3 volume and is kernel-verified. It runs in place on
worker core 2 (NEON+DotProd), and its answer is **byte-identical** (586 B).

| | |
|---|---|
| Prefill | 70 passes, 1,026,367 ms (14,662 ms per pass) |
| Answer | 184 tokens, 221,874 ms, **1,205 ms per token (0.83 tok/s)** |
| Whole job | **1,248,242 ms ≈ 20.8 min**, about 21× your Mac core's 59.1 s |
| Model load | 186.5 s from eMMC (6,047 KiB/s), then the per-segment verify |

- **Compute-bound:** NEON+SDOT 1.34 G MAC/s vs scalar 1.44 G (`[P-smp-simd]`), and prefill does not amortise.
- **Budgets:** `MAX_COMPUTE_MS` and `jobissue`'s budgets can now be set from this figure. The engine levers (SDOT
  kernels, answer bound, a split over cores 2 and 3) are yours, and the choice goes to the operator.
- **Evidence:** `metal-evidence/20261202-model-real-metal.md`.
