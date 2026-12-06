# The Wi-Fi server's core runs jobs while the server waits (M3.5e, 2026-12-06)

Image: main 0c6570d89 + this change, shipping flavour without `neuro` (size) plus `wifi-lend` and `soctemp`,
sha256 `635b1afbe13ae4a5…`, by OTA. Rows: `20261206-m35e-lend-rows.txt`. Full log on fortress:
`~/heqk-metal-logs/20261205-m35d-wificore/serial-lend.txt`.

## What it does

With `wifi-core` the last worker core belongs to the Wi-Fi bus server (an EL0 task) for the whole uptime. With
`wifi-lend` that core's worker takes the core back whenever the server has nothing to do:

- The server waits with `svc #0x4c` where it used to `wfe`. Its registers are saved and the worker goes on.
- If a job is queued the worker runs it. A 1 ms timer, or core 0's doorbell when it has frames or a request for the
  server, interrupts the job on its own stack; the server runs until it waits again; the job resumes.
- With no job the worker waits for an event and lets the server look again (as the server's own `wfe` did).
- The server cannot use FP/SIMD while it runs (the access traps), so a job's vector registers need no saving.
- A stop from core 0, a fault of the server, and a fault of the job all park the core as before.

The bench row keeps one job on that core: a SPIN that runs for 1 s of wall time and reports how many iterations it
did. One job per 5 s status block.

## Result

| Row | wifi-lend | wifi-core alone (#2010, same bench) | baseline |
|---|---|---|---|
| Throughput, three medians | 107.9 / 107.2 / 107.9 Mbps | 102.8 / 104.4 / 103.5 | 102.9 / 101.9 / 105.1 |
| Idle ping to the AP, mdev | 1.2 ms | 1.7 ms | 12.9 ms |
| Server faults, TX failures, RX errors | 0 / 0 / 0 | 0 / 0 / 0 | n/a |
| SPIN iterations in 1 s, radio idle | 374.6 M | n/a | n/a |
| SPIN iterations in 1 s, during a full download | 184 M to 199 M | n/a | n/a |
| Job interrupted for the server | about 1000 times per job second (the 1 ms timer) | n/a | n/a |
| Server passes per second with no job, radio idle | about 5,500 | about 9,000 | n/a |
| SoC temperature | 44.1 to 47.9 C | 43.5 to 47.4 C (1 h row) | n/a |

So a job on the lent core gets the whole core when the radio is quiet and about half of it during a full
download, and the radio side is not slower for it. The three throughput sets were taken at different times of the
same evening; the link moves by a few Mbps between sets, so "107 against 103" is not a gain to claim.

First build (same night): the worker's `wfe` returned at once after every return from the server (an exception
return sets the event register), and the core went round 3.2 million times a second with no job. Two `wfe` in a row
fix it (the first takes that event).

## The 1 h row owed for `wifi-core` (#2004, #2010)

Image: main 0c6570d89, `wifi-core` + `soctemp`, no lending. 12 of 12 throughput runs passed (97.9 to 107.1 Mbps,
floor 96), the stream ran in 716 of 716 status blocks, 0 faults, 0 TX failures, 0 RX errors, 3,846,596 frames
sent, 51,022 superframes read by the server, SoC 43.5 to 47.4 C (median 45.7).

## What this does not show

- An engine helper on the lent core. The job here is an integer spin. A helper uses FP/SIMD and the lead's arena;
  no image has both the AP and an engine job yet (that comes with the shipping dispatch of KR-5).
- What a lead core does when its helper is stopped for good in the middle of a piece (a server fault parks the
  core, and the helper with it). Asked of the Conductor.
- The server's worst-case wait for the core. By construction it is the 1 ms timer period, or the doorbell's
  latency for work from core 0; it was not measured per frame.
- Gate-R and a forced server fault under load with the feature: done since, see
  `20261206-m35f-lend-fault-metal.md`.
