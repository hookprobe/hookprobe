# AP image + the store engine on its worker cores: first step on CM5 (2026-12-07)

Bench CM5 (2.4 GHz), committed image `main-844ed6d71`. Trial images: the shipping feature line plus the bench feature
`apengine-trial` (`apengine` = `smp` + `kr2`), installed as an OTA trial. The signed engine package (HQW1, kind 2,
svn 1, 345,240 B) was already active in the artifact store from the morning's run
(`20261207-wl-engine-store-metal.md`). The image carries no engine. Logs: `~/heqk-metal-logs/20261207-apengine/`.

## What was run

| trial | image | result |
|---|---|---|
| 1 to 3 | engine check at worker start | engine admitted and mapped; no worker answered the check job (see below); confirm withheld, HBoot fell back to main |
| 4 | engine check before the A/B confirm | `[SMP-ENGINE] PASS` on 3 of 3 workers; confirm withheld, HBoot fell back to main |
| 5 | whole boot, never commits the slot | rows below; rebooted to main by itself after the 30 s healthy window |

## Trial 5 rows

- `[WL-TIMING] wl_engine half A: polled read 100968 us, verify 3759 us -> admitted`
- `[WL] engine decision on metal: store in 251 ms (probe + read + verify), built-in in this image: false`
- `[SMP] PASS cores=4 (... 3 of 3 worker cores serving ...) in 260 ms`
- `[SMP-ENGINE] PASS the store engine (330804 B mapped in the worker tables, decision + load 260 ms) ran one NEON GEMV 128x256 on 3 of 3 workers, each equal to core 0's scalar reference`
- `[HBoot-AB] PASS — trial boot confirmed ... t=+10930 ms (watchdog budget 15 s)`; main alone: 10602 ms in the next boot
- `[WL] boot committed: svn floors el0-harness 0 engine 1`
- `[OTA] trial healthy (AP serving + WAN usable for 30 s) — bench apengine-trial never commits: rebooting to the previous slot`
- next boot: `[OTA] this boot: Cold build=main-844ed6d71`

No panic. The boot's seal-at-rest pass ran with the engine package present in the store (the pass that panicked every
boot of an AP + `kr2` image this morning, fixed in #2089): it printed nothing and left the package alone.

## What trials 1 to 3 found

At worker start core 0's interrupt controller is not initialised yet. A worker answers its first job (it takes it on
entering its loop) and then idles; a later job reaches it only through its doorbell interrupt, which core 0 cannot
send yet. Not even an echo was answered there. The workers had not faulted (status alive, ESR 0, FP/SIMD enabled).
The check now runs just before the A/B confirm, where the doorbell exists.

## Limits of this evidence

- One run of each trial. No timing claim beyond the rows above.
- No model, no job dispatcher: the engine ran one integer GEMV, nothing else.
- Image size: 5,238,248 B of HBoot's 5,242,880 B (4,632 B left). An AP image has no room for more code beside this.
- The `[WL] boot committed` row means HBoot's trial watchdog was confirmed; the slot itself was never committed.
- No `apengine` image has committed its slot on the bench.
