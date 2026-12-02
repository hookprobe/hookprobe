<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Metal evidence: `[P-model-perf]`, the A76 clock and the model window (CM5, 2026-12-02, run 2)

**Result:** the CM5's ARM cores ran at **1.5 GHz**, not 2.4 GHz. heqk never asks the VideoCore firmware for a
higher ARM rate (Linux does, through cpufreq). Asking for 2.4 GHz through HBoot's mailbox proxy took effect at once.
The same `[P-model-real]` job then ran **2.5× faster** (493 s, against 1,248 s on run 1). The model window is
cacheable and its DRAM bandwidth is healthy, so memory attributes are not the cause of the gap in conductor #1887.

## Setup

- **Image:** smpengine + modelreal + `HEQK_ARM_HZ=2400000000` (bench), main at f18bd3577 (includes #1888, batched
  prefill), BID `mperf-2`, `heqk8.img` 4,121,512 B, sha256 `35f260de861d468f…`, OTA via MC, HBoot = the pin.
- **Model:** ftFg Q4_K_M ctx 4096, the same p3 half B as run 1 (`20261202-model-real-metal.md`).
- **Serial capture:** `~/heqk-metal-logs/20261202-model-perf-run1/`. Rows verbatim: `20261202-model-perf-rows.txt`.

## `[P-model-perf]` (core 0, the same cluster clock and window attributes as the workers)

| Row | Measured | Healthy |
|---|---|---|
| Firmware ARM clock (GET_CLOCK_RATE, id 3) | **1500 MHz** | ~2400 |
| Dependent-add chain (1 cycle per add) | 1499 MHz | the firmware value |
| One read pass, 256 MiB of the model window | 10,268 MiB/s | ≥ 3,000 |
| 256 KiB slice of the window × 1,000 | 18,363 MiB/s | ≥ 10,000 |
| After SET_CLOCK_RATE(ARM, 2.4 GHz): firmware set / now / measured | 2400 / 2400 / 2399 MHz | |

## `[P-model-real]`, run 1 vs run 2

| | Run 1 (1.5 GHz, before #1888) | Run 2 (2.4 GHz, with #1888) | Change |
|---|---|---|---|
| Answer | 586 B, byte-identical | 586 B, byte-identical | |
| Prefill, ms per pass (70 passes) | 14,662 | **5,024** | 2.9× |
| Answer, ms per token (184 tokens) | 1,205 | **767** (1.3 tok/s) | 1.6× |
| Whole job | 1,248,242 ms | **492,958 ms** (8.2 min) | 2.5× |

The clock alone is 1.6×. That matches the answer phase exactly. Prefill gained more because #1888's batched
kernels also landed. `[P-smp-simd]` on this boot (it runs before the clock change): scalar 1.62 G MAC/s vs NEON+SDOT
1.34 G MAC/s. SIMD still gives no gain, so the engine-kernel lever in #1887 stands.

## What follows

- **Kernel (shipping, operator merge):** ask the firmware for the ARM maximum at boot. The firmware keeps its own
  thermal throttling, so this needs no host governor. It is a separate PR with its own metal row.
- **Conductor:** the device budget per explanation is now about 8 minutes on one A76 core. The int8/SDOT kernels
  remain the largest lever.
