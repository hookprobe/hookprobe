<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# P4 metal, first row: the Conductor's engine on the A76 worker cores (runbook)

**Plan:** `docs/roadmap/heqk-worker-cores-and-model-plan.md` (P4). **Canon:** ADR 0060 (S2b/S2c), ADR 0071.
**Follows:** P3, all rows PASS on CM5 (`docs/design/metal-evidence/20261130-smp-p3-metal.md`).
**Status:** **done 2026-11-30, run 1 ALL PASS on CM5:** `docs/design/metal-evidence/20261130-smp-p4-metal.md`. It is OTA-deliverable like P3 (no HBoot change). The DTB is already on p1.

## What this row adds over P3

`smpengine` = `smpmetal` + `[P-smp-engine]`, the gate the QEMU suite has run since S2b. The Conductor's own
engine (`conductor_engine_entry::engine_infer`, unchanged) runs on worker cores 2 and 3:
- **verify and admit:** ENGINE_LOAD verifies the signed HNX gate model against the key core 0 hands over, and
  admits it into the worker's private 4 MiB arena; a model signed by another key is refused;
- **answer:** ENGINE_INFER answers the gate's prompt, and ENGINE_INVESTIGATE (the five tools) answers the
  investigation prompt;
- **byte-identical:** both workers' answers must equal, byte for byte, what the build host computed with scalar
  kernels on x86;
- **progress and cancel:** a repeat reuses the kept cache with the same bytes, and a cancel returns no answer;
- **ms per answer, metal:** on the A76 the timing line is now labelled "measured on the A76 (metal)".

**The model is built for the A76.** It is the same seeded model and answer. Its HNX header names target
`CM5_A76`, and the CM5 engine admits only that target; the QEMU build keeps `QEMU_VIRT`. Only the target byte and
the signature differ.

It needs no RAM above 4 GiB and no NVMe. The model is embedded in the image; `[P-mem-model]` stays a QEMU row
until M1 (an 8 GiB part, a USB batch).

## Build (Amber: operator reviews)

```
HOOKPROBE_DEBUG_ACCESS=1 HEQK_KEYDIR=<the bench (dev) keydir> FEATURES=smpengine os/build/make-cm5-heqk-image.sh
```

Bench only (`tools/ci/shipping_guard.py`). The payload is about 2.03 MB of 3.14 MB.

## Run (Red: operator)

OTA into the inactive slot, as for P3. Capture serial from HBoot's ` smp :` line to `[HBoot-AB]`.

## Pass criteria

- Every P3 row prints PASS again: `[P-mem-discover]`, `[P-smp-tsc]`, `[P-smp-boot]`, `[P-smp-simd]`,
  `[P-smp-timer]`, `[P-smp-litmus]` and `[P-smp-worker]`.
- `[P-smp-engine] PASS`, with both workers byte-identical to the build host on both prompts.
- A FAIL prints `[P-smp-metal] STOP` and HBoot's watchdog falls back, as in P3.
- Record in the evidence doc: the two ms-per-answer figures (NEON+DotProd core vs scalar core), the token counts
  and `arena_need`.

## What can go wrong first

| Symptom | Likely cause |
|---|---|
| ENGINE_LOAD refused (target) | the image was built without `cm5`: model and engine targets must both be `CM5_A76` |
| an answer differs from the build host | a NEON/DotProd kernel diverging on the A76 (QEMU's TCG is not the A76): the scalar core's answer says which |
| no answer within the gate's wait | an engine slower than the gate's timeout on metal: compare with the QEMU ms |
