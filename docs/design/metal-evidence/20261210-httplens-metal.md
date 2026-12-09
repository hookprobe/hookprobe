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
| 800 GETs, 16 in parallel (9.4 s, ~85/s, over the 64/s cap) | analysed 626, skipped_rate 274, all 800 answered by the server; mean 211 µs, max 218 µs |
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

**Next:** a multi-day device-days capture waits for the pre-registration (what to count, for how long).
