<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# heqk worker cores and the on-device model: phased plan

**Date:** 2026-11-29. **Owner:** the SMP / worker-core session. **Canon:** ADR 0060 (amendment: worker cores first),
ADR 0061 (memory), ADR 0071 (Conductor, heqk-native only). Sync with the remote collaborators goes through
`os/conductor/WORKER_CORE_SYNC.md` (Conductor/Neuro) and `os/conductor/KERNEL_REQUESTS.md` (HomePods).

## Done (QEMU-validated, merged)

| Area | What | Gate |
|---|---|---|
| SMP S0a | cores 1..n started over PSCI HVC as worker cores that never run kernel code | `[P-smp-boot]` |
| SMP S1a | worker executive: split-once SPSC rings, masked SGI doorbell, fault containment | `[P-smp-worker]` |
| SMP S1b | private stage-1 tables per worker; kernel data unmapped; MMU-proven | `[P-smp-worker]` |
| SMP S1c | per-core timer heartbeat, deadline jobs, `busy_since`, watchdog | `[P-smp-timer]` |
| SMP S2a | hard-float engine image on workers, FP/SIMD per worker, kernel stays softfloat | `[P-smp-simd]` |
| SMP S2b/S2c | the Conductor's engine (`engine_infer`, `engine_infer_kept`) on workers, cross-arch bit-exact | `[P-smp-engine]` |
| Memory M2/M8 | RAM and cores from the device tree, published in `/api/capabilities` | `[P-mem-discover]` |
| Memory M1 | worker model region above 4 GiB, 2 MiB blocks, read-only for workers | `[P-mem-model]` |
| Storage | model disks; DMA straight into the region; 1.5 GiB by hand | `[P-mem-model]` |
| R5 | the kernel verifies the signed model before any worker maps it | `[P-mem-model]` |
| D4 (model) | admission from the signed header (Conductor `reserve()`) before the payload is read | `[P-mem-model]` |

## Phases

| Phase | Where | Content | Exit gate |
|---|---|---|---|
| **P1 metal-ready SMP** | QEMU + host | (a) memory-ordering suite between core 0 and workers (message passing, store buffering, ring stress); (b) S0b: HBoot starts secondaries over PSCI SMC with per-core EL2 setup (vectors, the same stage-2, `CNTHCTL_EL2`) and hands them to the worker executive; (c) CM5 worker plumbing (GIC bases, `linker-cm5.ld` rodata end, the CM5 equivalent of `smpboot`) | QEMU green; S0b compiles with host unit tests for its pure parts; a test image for the rpiboot boot directory (no eMMC write). **Status 2026-11-29:** (a) merged (#1696); (b) built: HBoot `hvc #4` + EL2 trampoline, kernel path from `BootInfo.el2_gate`, stage-2 evidence in `[P-smp-boot]`, `boot_abi::smp` host tests in g1 (see ADR 0060 S0b row); (c) built: feature `smpmetal` (CM5 GIC-400 bases, `__rodata_end` in the CM5 linker scripts, CPUs from the device tree, metal-safe gate failure, `[P-smp-tsc]`), runbook `docs/roadmap/heqk-p3-metal-batch1.md` |
| **P2 fast model loading** | QEMU | NVMe over PCIe (QEMU `virt` + nvme; the CM5 M.2 later): admin + I/O queues, PRP DMA straight into the model region, bounded like `read_into_pa` | the 1.5 GiB container by NVMe; engine answer unchanged. **Done 2026-11-29 (QEMU):** `arch-aarch64/src/nvme.rs`, `[P-mem-model]` streams from NVMe and cross-checks virtio-blk; 1.5 GiB in 6,144 requests, answer unchanged |
| **P3 metal batch 1** | CM5 | S0b (`[P-smp-stage2]`), the ordering suite and ring stress on A76, DTB from BootInfo, the CM5 map above 4 GiB | metal evidence doc. **Done 2026-11-30 (CM5, run 2 ALL PASS):** `docs/design/metal-evidence/20261130-smp-p3-metal.md` (run 1 found the missing DTB and the engine-window refusal, fixed in #1779); this 4 GiB unit has no RAM above 4 GiB, so M1 stays P4 on an 8 GiB part |
| **P4 metal batch 2** | CM5 | RAM above 4 GiB as Normal memory (ADR 0061 M1: needs BOTH HBoot's stage-2 and the kernel's `mmu_cm5` to map the device-tree RAM slots above 4 GiB Normal; today both map GB 4+ as Device, and the stricter attribute wins; an HBoot change, so a USB-boot batch, not OTA), model from NVMe/eMMC (cache invalidation), first tokens/s for ftFg on a worker core, DRAM-bandwidth interference on the packet path, the 33-row separation matrix with a busy compute core | measured tok/s; packet path unaffected. **First row done 2026-11-30 (CM5, ALL PASS, OTA):** the Conductor's engine on cores 2/3, byte-identical to the build host, 149 ms (NEON+DotProd) / 203 ms (scalar) per gate answer: `docs/design/metal-evidence/20261130-smp-p4-metal.md` |
| **P5 product path** | QEMU → metal | the harness/explainer issues `ENGINE_INFER` to a worker (with HomePods and the Conductor: R11/R12); quorum across workers (`[P-fleet-exact]`, local form) | an explanation from a real alert, end to end. **Step 1 done 2026-11-29 (QEMU):** `ENGINE_INVESTIGATE` (0x0102) on worker cores, both workers byte-identical to the build host on the investigation prompt (`[P-smp-engine]`). **Step 2 built 2026-11-29 (QEMU):** the Conductor's unchanged `Worker` on core 0 with a `RingExecutor` (`kernel/src/p0node.rs`, `[P-smp-node]`): the harness's own signed calls run on a worker core, answers byte-identical to the build host, FINALs check, replay and a foreign model refused. Decisions answered by the kernel session (D2 kernel module + fuzz target #1734, D3 `hal::conductorabi` #1735). **Step 3 built 2026-11-29 (QEMU):** `[P-fleet-exact]` local form, two P0 nodes on two worker cores agree under `conductor_core::quorum` (k=2), a faulty node is caught as a Conflict and named |
| **P6 fleet** | later | Conductor C2 (P1 LAN nodes), ADR 0004 `fleet_mesh`, placement | ADR 0071 C6 |

## Rules for every phase

- Check the **heqk QEMU gate** in CI on each PR (it is not part of `ci-ok`); reproduce host-tool steps in a clean
  `ubuntu:24.04` container (`--no-install-recommends`).
- Bench time only through the operator, stock `cm5-relay.py` sequences, one runner at a time.
- Emulated figures are never metal figures.
