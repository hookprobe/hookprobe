<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# P3 metal batch 1: worker cores on the CM5 (runbook)

**Plan:** `docs/roadmap/heqk-worker-cores-and-model-plan.md` (P3). **Canon:** ADR 0060 (S0b, worker cores first),
ADR 0061 (M2/M8). **Status:** ready to run; needs an operator bench slot. Flashing and the bench are Red steps,
done by the operator only.

## What the batch proves

| Row | What it shows on the A76 | Never provable in QEMU because |
|---|---|---|
| HBoot ` smp    :` line | HBoot parsed the firmware tree: 4 PSCI CPUs, PSCI over SMC | QEMU has no HBoot |
| `[P-mem-discover]` | RAM and cores from the device tree in `BootInfo.dtb_pa` (RAM above 4 GiB on 8 GiB parts) | different firmware tree |
| `[P-smp-tsc]` | an EL1 `smc` is trapped and refused by HBoot (`HCR_EL2.TSC`, the S0b review fix) | no EL2/EL3 in the QEMU gate |
| `[P-smp-boot]` | cores 1..3 started by HBoot (`hvc #4`), at EL1, each reporting HCR.VM + TSC and the same VTTBR; core 1's `brk` contained | no stage-2 in QEMU |
| `[P-smp-worker]` | 2 workers serve 20,000 ring jobs each; private stage-1 tables; MMU faults contained | real GIC-400 SGIs, real caches |
| `[P-smp-simd]` | GEMV via worker scalar, engine NEON and **SDOT** (the A76 has DotProd): bit-identical to core 0 | real NEON/SDOT timing; emulated figures are not metal figures |
| `[P-smp-timer]` | each worker's own CNTP heartbeat (54 MHz counter), deadline jobs, frozen heartbeat after a fault | real banked timers |
| `[P-smp-litmus]` | SB/MP with barriers: forbidden outcome never; **without barriers: the counts, the first real weak-ordering data** | TCG does not model A76 ordering (0 there) |

The engine/model gates (`[P-smp-engine]`, `[P-mem-model]`) are not in this batch; they are P4.

## Build (Amber: operator reviews)

```
HEQK_KEYDIR=<the bench (dev) keydir> FEATURES=smpmetal os/build/make-cm5-heqk-image.sh
```

`smpmetal` = `hboot` + the shared SMP gates; it is in `tools/ci/shipping_guard.py` (bench only, never shipped).
The script refuses to run without `HEQK_KEYDIR`, so the key choice stays with the operator.

## Run (Red: operator)

1. `tools/diagnostics/cm5-relay.py ... rpiboot` (the stock sequence, one runner at a time).
2. Serve the staged boot directory over rpiboot, without writing the eMMC (the boot-directory path the kernel
   session confirmed for S0b).
3. Capture the serial console from HBoot's first line until the `[P7b]` rows (the batch runs before the scheduler
   demo, right after the W^X proof).

## Pass criteria

- Every row above prints PASS. `[P-smp-boot]` ends `stage-2 via HBoot hvc #4: VM+TSC and one VTTBR reported on
  every worker (regression check)` and `cores=4`.
- A FAIL prints the row, then `[P-smp-metal] STOP ...`. Core 0 parks and HBoot's trial watchdog falls back to the
  known-good slot (nothing was written to the eMMC). Send the log back as it is.
- Record in the evidence doc: the litmus counts without barriers (SB and MP), the jobs/s and MAC/s lines
  (labelled metal), and the `[P-mem-discover]` line.

## What can go wrong first (and what it would mean)

| Symptom | Likely cause |
|---|---|
| `smp    : 0` from HBoot | the firmware tree lists no `enable-method = "psci"` CPUs or no `/psci` with SMC: `hvc #4` refuses all |
| `CPU_ON refused rc=-10x` | a `boot_abi::smp` refusal (101 unknown CPU ... 113 no SMC conduit), see `hboot/src/smp.rs` |
| `started but never reported` | the trampoline or the kernel's MMU-off entry on the A76 (cache maintenance); HBoot prints nothing on that path |
| a `?` on the console, then reset | a secondary took an EL1 fault HBoot did not contain |
| doorbell never up | GIC-400 SGI group/enable as TF-A left it (`GICD_IGROUPR0` is secure-only) |

## Run 1 (2026-11-30): CM5 bench, OTA, image 2d0896b3… (main d70e80cd3, debug smpmetal)

Delivered by OTA. HBoot's prefix (320,564 B) was byte-identical to the running AP image. The kernel session ran it,
with the operator's go. Serial, verbatim:

```text
 smp    : 0x0000000000000000 PSCI CPU(s) in the firmware tree; secondaries start only through hvc #4 (same stage-2)
 [P-mem-discover] FAIL no usable device tree in BootInfo (dtb 0x0)
 [P-smp-tsc] PASS an EL1 smc was trapped and refused by HBoot (HCR_EL2.TSC): EL3 is unreachable from EL1
 [P-smp-boot] FAIL worker engine image refused: ELF refused by elf::parse
 [P-smp-metal] STOP at the first failing row above: core 0 parks, HBoot's watchdog falls back
```

| Row | Result | Meaning |
|---|---|---|
| `[P-smp-tsc]` | **PASS on metal** | The S0b security fix holds on the A76: an EL1 `smc` is trapped and refused by HBoot, so EL1 cannot call EL3. The row tests the instruction only. |
| STOP → fallback | **worked** | The trial watchdog reset into the known-good slot; the AP image confirmed; no relay was needed. |
| `[P-mem-discover]`, HBoot ` smp :` | FAIL: no DTB | The firmware log says `bcm2712-rpi-cm5-cm5io.dtb not found`. The card's boot partition has no DTB: the AP image never needed one, and OTA writes only `heqk8.img`. OTA cannot write it: by design OTA only writes a slot. `make-cm5-heqk-disk.sh`'s default layout puts the DTB on p1; `--zero-linux` leaves it off. Fix (operator, Red): rpiboot and copy only the `.dtb` onto p1, or reflash with the default layout. |
| `[P-smp-boot]` | FAIL: engine ELF refused | `elf::parse` enforces the EL0 user window. The engine links at `ENGINE_VA` 0xB000_0000, which is inside QEMU's window only by coincidence and outside CM5's. Fixed: `elf::parse_in` with the engine's own window. |

Not reached in this run: worker, SIMD, timer, litmus. Run 2 follows the two fixes.

## Run 2 (2026-11-30): ALL PASS

Image 18603f43… (main d1ef6c94, #1779), OTA. The operator placed the DTB on p1 first. Every row passed:
`[P-mem-discover]`, `[P-smp-tsc]`, `[P-smp-boot]` (cores=4), `[P-smp-simd]` (SDOT on the A76),
`[P-smp-timer]`, `[P-smp-litmus]` (without barriers: SB 2,284 / 20,000, MP 0) and `[P-smp-worker]`. The trial
boot committed. The evidence and its reading are in `docs/design/metal-evidence/20261130-smp-p3-metal.md`.
