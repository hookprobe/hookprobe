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
