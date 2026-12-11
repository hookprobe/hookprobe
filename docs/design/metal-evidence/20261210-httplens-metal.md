# HTTP lens (bench) on the CM5 — 2026-12-10

Bench feature `httplens` (never shipped; operator go 2026-12-09 for the bench). Neuro's web rules v5 in
`el0-httplens`, fed by the IDS tap (#2257). **Alert and incident counts are not read or shown** until Neuro's
criterion-2 pre-registration is merged and the operator says go; this note records counts and cost only.

**Setup:**
- Images: shipping features + `httplens`, `HEQK_ARM_HZ=2400000000`.
  - Session 1: `hlens-fc31f0db5`.
  - Session 2: `hlens2-803e960ed`, which adds the excursion timing.
- Both installed by OTA and committed. The bench went back to `shipmain-4e31ac652` (main) by OTA after each
  session.
- Client: the Pi 4 on Wi-Fi.
- Server: a Python `http.server` on a temporary 198.51.100.1/32 on fortress. The address and its two INPUT rules
  were removed after each session.

| Row | Result |
|---|---|
| Boot | `[HTTPLENS]` server loaded at 0x140400000 (the third per-AS block); `[P-httplens] PASS` on metal, both images |
| 200 sequential GETs | requests 200, responses 200, analysed 200, sources 1, device-days 1, faults 0 |
| 400 sequential GETs (12.2 s, ~33/s, under the cap) | analysed 600 total, skipped 0 |
| 12 attack-shaped GETs (paths, sqlmap UA) | analysed 612; counts only, nothing else read |
| Excursion cost, 100 sequential GETs | first 204 µs; mean 195 µs, max 197 µs |
| 800 GETs, 16 in parallel (9.4 s, ~85/s, over the 64/s cap) | **526 of the 800 analysed**, 274 skipped by the cap, all 800 answered by the server; mean 211 µs, max 218 µs. (Corrected 2026-12-11: this row first said "analysed 626", which is the counter since boot and includes the 100 GETs of the row above.) |
| TCP up (iperf3, 15 s), lens image, idle | 113.4 / 110.4 Mbit/s (baseline 2026-12-09: 111.9) |
| TCP up, lens image, 8 HTTP clients looping | 87.0 Mbit/s; the lens analysed 1,043 more and skipped 548; mean 216 µs, max 228 µs |
| Control: TCP up, shipping image (no lens), idle / 8 HTTP clients | 109.0, 108.0 / 85.5, 87.2 Mbit/s |

**Conclusions:**
- **Cost:** one request costs about 0.2 ms of core 0 in EL0. At the 64/s cap that is at most about 1.4 % of core 0.
- **Throughput:** the drop with 8 HTTP clients is the HTTP load itself; the shipping image without the lens drops
  the same. The lens costs nothing measurable.
- **Rate cap:** it works. Over-cap requests are skipped and counted, and forwarding is unaffected.
- **Faults:** no server faults, restarts or table overflows in either session.

Raw logs: `~/heqk-metal-logs/20261210-httplens{,-2}/` on the bench host.

## Re-run of the over-cap row after the transmit fix (2026-12-11)

Neuro asked (sync file, 2026-12-11) whether the asynchronous-transmit stall fixed by #2278 could have changed the
arrival rate in the over-cap row above: that row ran on an image from before the fix, and doc 100 cites it.

Same client command, same server, on `lensmain-59222c85c` (main with #2278, plus `httplens`), three times:

| Run | 800 GETs took | Rate | Analysed | Skipped by the cap | Dropped / restarts |
|---|---|---|---|---|---|
| 2026-12-10, before the fix | 9,365 ms | 85.4/s | 526 | 274 | 0 / 0 |
| 2026-12-11, run 1 | 9,210 ms | 86.9/s | 511 | 289 | 0 / 0 |
| 2026-12-11, run 2 | 9,244 ms | 86.5/s | 523 | 277 | 0 / 0 |
| 2026-12-11, run 3 | 9,174 ms | 87.2/s | 517 | 283 | 0 / 0 |

- The arrival rate is about 2 % higher after the fix (86.9/s mean against 85.4/s), and the analysed count moves by
  the same small amount (517 mean against 526). One run before the fix is not enough to say the 2 % is the stall.
- The lens counts a request where the frame enters the AP, before the WAN transmit the stall sat on. The stall
  could only slow the client down through later answers, never change what the cap does at a given rate.
- The cap behaves the same: every request is either analysed or counted as skipped (the two always sum to 800),
  and the server answered all 800 in every run.

Raw log: `~/heqk-metal-logs/20261211-httplens-cap-rerun/run.txt` on the bench host. These 2,400 requests are on the
bench's 2026-12-11 day line, which is before doc 100's day 1.

**Next:** a multi-day device-days capture waits for the pre-registration (what to count, for how long).
