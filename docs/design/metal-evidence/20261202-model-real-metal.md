<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Metal evidence: `[P-model-real]`, the real model on an A76 worker core (CM5, 2026-12-02)

**Result: PASS.** The Conductor's CM5 candidate (ftFg `Q4_K_M`, context 4096, 551 × 2 MiB segments, HNX 84b8186f…)
loads from the eMMC model volume, is verified by the kernel, runs in place on worker core 2, and its answer to the
golden window is **byte-identical** to the build host's (586 B).

## Setup

- **Image:** smpengine + modelreal (bench), `heqk8.img` 4,105,128 B, sha256 `61693329b41516bd…`, OTA via MC (HBoot = the pin).
- **Model volume:** p3 at LBA 2,097,152, **half B active** (gen 2, container `390732bc…`, 1,155,242,240 B; activated over
  USB the same morning, operator bench go). Half A keeps the gate model.
- **Bench:** CM5, operator bench go 2026-12-02. Serial capture: `~/heqk-metal-logs/20261202-model-real-run1/`.

## Rows (verbatim, `20261202-model-real-rows.txt`)

| Row | Result |
|---|---|
| `[P-model-window]` | PASS: window 0x4000_0000..0xA000_0000 (1,536 MiB), read-only in every worker |
| `[P-model-arenas]` | PASS: GB3 split into two 512 MiB arenas (cores 2, 3), each ≥ the ctx-4096 ftFg arena (474 MiB) |
| `[P-smp-simd]` | PASS: MAC/s scalar **1,436,376,329** vs NEON+SDOT **1,344,566,558** (A76, metal) |
| `[P-model-emmc]` | PASS: 1,155,242,240 B in 186,546 ms (**6,047 KiB/s**), kernel-verified (signature + every Merkle segment), published, admitted in place |
| `[P-model-ro]` | SKIP (the store probe re-checks the gate model's answer; not run for the reference model) |
| `[P-model-real]` | **PASS**, figures below |

## `[P-model-real]` figures

| | |
|---|---|
| Prompt | 2,826 B from the 1,202-byte golden window, **70 prefill passes** (≤ 16 tokens each) |
| Prefill | **1,026,367 ms**, 14,662 ms per pass |
| Answer | **184 tokens** in 183 passes, **221,874 ms**: **1,205 ms per token, 0.83 tok/s** |
| Whole job | **1,248,242 ms ≈ 20.8 min** (0.1 tok/s overall), empty cache, answer bound 1,600 |
| Build host (Conductor, one Mac core, window 1) | 59.1 s total, about 200 ms per answer token |

## Reading

- **About 21× slower than the build host's core,** where the Conductor estimated 3–5×. The current `MAX_COMPUTE_MS`
  (120 s) and `jobissue`'s 20 s / 60 s budgets cannot hold one explanation.
- **Compute-bound, not memory-bound.** One prefill pass (16 tokens) costs about 12× one answer token, so prefill does
  not amortise weight reads. NEON+SDOT is no faster than scalar in `[P-smp-simd]`. The answer phase streams about
  1.1 GB of weights per token; at LPDDR4X bandwidth that floor is tens of ms per token, against 1,205 ms measured.
- **The levers are on the engine side** (the Conductor's; operator decision): int8/SDOT kernel layout and prefill
  blocking (the largest), a shorter answer bound, and splitting one job over cores 2 and 3 (≤ 2×).

Sent to the Conductor on #1815 (2026-12-02).
