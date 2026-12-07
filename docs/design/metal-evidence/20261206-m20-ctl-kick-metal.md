# Core 0's 150 ms loop gaps: a held control reply, kicked loose sooner (CM5, 2026-12-06)

Bench CM5, shipping flavour without `neuro`. Rows: `20261206-m20-ctl-kick-rows.txt`. One hour per row, a
throughput run every 5 minutes, one board, one evening.

## What the gaps were

On main, about 30 of the ~715 five-second windows in an hour show the AP loop held for ~145 ms, almost always in the
Wi-Fi dry-poll step. Each one is a control request whose reply the firmware holds until the host writes another
frame (task 117). `bcdc_wait` already writes one harmless control frame (the "kick") when nothing has come, but only
after 150 ms. The counters agree with the windows: 36 kicks in main's hour and 36 replies right after them.

## Bench feature `ctl-kick-fast`: the kick after 20 ms

| one hour | main (2026-12-05) | `idle-deep` (tonight) | `ctl-kick-fast` (tonight) |
|---|---|---|---|
| windows with a loop gap of 100 ms or more | 34 of 716 | 38 of 715 | **5 of 714** |
| windows with a gap of 20 ms or more | 35 | not counted | 40 |
| kicks / replies right after the kick | 36 / 36 | 41 / 40 | 45 / 45 |
| control requests with no reply at all | 0 | 2 | 0 |
| worst loop gap | 469 ms | 823 ms | 478 ms |
| throughput runs at 96 Mbps or more | not run in that row | 11 of 12 (95.6 - 111.6) | 12 of 12 (101.3 - 107.0) |
| worker cores answering | - | 715 of 715 beats | 714 of 714 beats |

- The held replies still happen as often (45 in the hour); each now costs about 20 ms instead of 150.
- Of the 5 remaining gaps of 100 ms or more, one is in the WAN drain (176 ms) and four are outside the profiled
  steps (up to 478 ms). They are on main too and are not from the control path. Open.
- Not tried: a kick sooner than 20 ms. A reply the firmware does not hold was assumed to come within a few ms;
  that latency is not measured here.
- No fault, no fallback, no panic in either row.

## `idle-deep` rows owed by #2050

- One hour: the table's middle column; SoC median 41.9 C (39.7 - 44.1).
- Gate-R with `idle-deep` + `apsepdiag`: 31 of 31 heqk-owned rows.

Both features are bench-only (`shipping_guard`); shipping them is the operator's change.
