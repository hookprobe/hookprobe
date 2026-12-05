# M3.2 `sdio-cardint` measured again, on top of `smp` + `conring` (2026-12-05)

Three images by OTA in the same 17 minutes, nine throughput samples per run (was five). Rows:
`20261205-cardint-on-conring-rows.txt`. Full logs on fortress: `~/heqk-metal-logs/20261205-cardint-on-conring/`.

| Image | Throughput, three medians | el0-wifi CPU under load | Dry polls / 5 s | Idle ping avg / max |
|---|---|---|---|---|
| shipping set + `smp,conring,sdio-cardint` | 106.5 / 105.5 / 107.9 Mbps | 356 to 363 per mille | about 4,000 (gated 44,000 to 185,000; missed 11 to 31) | 24.5 / 30.0 ms |
| shipping set + `smp,conring` (#1986) | 104.5 / 106.5 / 106.4 Mbps | 403 to 406 per mille | about 90,000 | 24.6 / 31.0 ms |
| current shipping set | 96.2 / 97.3 / 98.4 Mbps | 363 to 375 per mille | about 90,000 | 44.6 / 408.5 ms |

## Reading

- `sdio-cardint` cuts el0-wifi's CPU by about 11 % and the dry polls by about 95 %. It does not raise throughput
  (+0.8 Mbps on the mean, inside the spread). 11 to 31 frames per 5 s are still found by the safety poll and not by
  the interrupt, as on 2026-12-04. It stays a bench feature.
- With the console stall gone the AP holds 105 to 107 Mbps, and the idle ping is flat (max 30 ms against 408 ms).
- Core 0 is the limit now: the loop is 100 % busy under load (`wfe` 0 %), with `tx` 27 %, `wan_drain` 24 to 41 % and
  `ap_poll` 43 to 57 % of it, and el0-wifi itself spends its time in the PIO copy and bus waits (28 to 32 million wait
  spins per 5 s). The next gains are M3.4 (ADMA2: no word-by-word copy through the FIFO) and M3.5 (el0-wifi on its
  own core, which `smp` makes possible).
