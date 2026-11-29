# DET-02 on CM5 metal + honest health counters (2026-11-29)

Image `health-33d0039a2` (main + this change) on the bench CM5, installed by OTA and committed on slot b.

## /api/health runtime counters
After a normal boot, before any change:

    dns_parser: el0_faults 1, el0_restarts 2, el0_faults_runtime 0, el0_restarts_runtime 0
    heap_used: 0

The boot self-test of el0-lansvc causes 1 deliberate fault and 2 counted resets (the fault plus a simulated wrong
probe answer). The existing fields keep counting them; the new `*_runtime` fields count only what happens after the
self-test, so a healthy device reads 0. QEMU: `[P-lansvc]` checks they start at 0.

`heap_used: 0`: the CM5 kernel never allocates from its heap (a bump allocator that never frees), so any runtime
allocation would show up here and never come back.

## DET-02: rule-pack reloads — `tools/diagnostics/cm5-det02-check.sh` PASS 4/4 (run twice)
The bench image's own rules (`docs/design/bench-task26/rules-bench.txt`) re-signed at rising generations and
uploaded as `type rules` (operator-signed pack + owner HQMGMT1 activate envelope):

| | Run 1 | Run 2 |
|---|---|---|
| packs activated | 21/21 | 21/21 |
| rules generation | 2 → 23 | 23 → 44 |
| rules_active | 11 → 11 | 11 → 11 |
| heap_used | 0 → 0 | 0 → 0 |

(Run 1 also showed a check bug — every upload opens a session and evicts the oldest, the check's own; fixed by a
fresh login per read. The device answered throughout.)
