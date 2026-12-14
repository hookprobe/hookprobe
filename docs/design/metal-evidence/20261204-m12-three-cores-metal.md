<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# BCM2712 plan M1.2 — one model job on three A76 cores, CM5 metal, 2026-12-04

**Result: `[P-model-pair] PASS`, 101.5 s against 225 s on one core (2.21x), the answer byte-identical**
(`20261204-m12-three-cores-rows.txt`, the serial rows unedited). The bench image is `smpengine,modelreal,enginepair`
from this branch (`m12-8637ee9ef`, 4,101,032 B), on by OTA over `main-73ae82696` into the trial slot; an IN1 cycle brought
main back cold afterwards.

```
[P-model-pair] PASS KR-5/M1.2: core 2 led, core 3 helped (ENGINE_HELP returned OK after the stop), second helper
  core 1 (ENGINE_HELP returned OK after the stop); 113502 pieces run by helpers (~56,700 expected with one helper,
  ~113,500 with two, conductor #1965): answer the same bytes (byte-identical: true); total 101475 ms against the
  one-core figure of 225000 ms (#1921, same image otherwise): 2.21x
```

| Cores on the job | Reference job (ftFg Q4_K_M ctx-4096, 586-byte answer) | Against one core |
|---|---|---|
| 1 (#1921) | 225 s | 1.00x |
| 2 (KR-5, 2026-12-03) | about 140 s | about 1.6x |
| 3 (this run) | 101.5 s: prompt phase 72.1 s, answer phase 29.3 s (6.2 tok/s) | 2.21x |

The Conductor's build-host estimate for three cores on the CM5 was about 100 s, and its expected helper count about
113,500 (WORKER_CORE_SYNC, 2026-12-04).

| Row | Result |
|---|---|
| `[P-smp-boot]`: 3 serving workers, core 1 mapped as the second helper before it starts, restarted from its contained brk (M1.1) | PASS |
| `[P-model-emmc]`: the model verified by the kernel and admitted in place on core 2 | PASS |
| `[P-model-real]`: 586 B, byte-identical to the build host | PASS |
| `[P-model-pair]`: both helpers served and returned OK after the stop; 113,502 pieces | PASS |
| `[P-smp-worker]`: the deferred fault probes on the two arena workers afterwards | PASS |
| Main back after the IN1 cycle (`this boot: Cold build=main-73ae82696`) | ok |

## M1.4 baseline (model verify on core 0)

The same image times the kernel's verify (HNX signature + 551 Merkle leaves of 2 MiB, software SHA-256):

```
model-verify: 1155217664 B on core 0 in 7986 ms (141264 KiB/s): accepted
```

At that point core 0 still ran at the firmware's 1,500 MHz (`[P-model-perf]` raises the clock afterwards). This
image has no `emmchs`, so its eMMC read took 186.5 s; with the shipped ladder the read is about 28 s and the 8 s
verify becomes more than a fifth of the load.
