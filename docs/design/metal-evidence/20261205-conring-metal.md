# Deferred console output on the CM5: core 0's 450 ms stall every 5 s removed (2026-12-05)

Two images from the same tree (main 1b0ee6036 + this change), by OTA, one after the other in the same ten minutes:

- **con**: the shipping flavour plus `conring`, image sha256 `694abcd8dcc36b22…`.
- **base**: the shipping flavour alone, image sha256 `ee395f736f964778…`. The bench stays on it.

Rows: `20261205-conring-rows.txt`. Full logs on fortress: `~/heqk-metal-logs/20261205-conring/`.

## What was wrong

The AP loop prints a status block every 5 s: about 5.1 KB. The console is a 115200 baud UART (11.5 bytes per
millisecond) and the write waited for the wire, so one loop iteration took about 446 ms every 5 s. `[P11-AP3 prof]`
shows it as `loop … max441144us` to `max447876us` in every window, while every other phase stays under 1.1 ms. For
that time core 0 moved no packet: 9 % of the core, and a half-second gap for every client every 5 s.

## Result

| Row | con | base |
|---|---|---|
| Longest loop iteration per 5 s window, median | **2.2 ms** (33 windows) | 444 ms (36 windows) |
| Throughput, three medians | **110.8 / 109.9 / 111.0 Mbps** | 96.9 / 94.7 / 95.4 Mbps |
| Idle ping to the AP, 150 packets | 0 % loss, avg **25.7 ms**, max 228 ms | 0 % loss, avg 45.8 ms, max 456 ms |
| A/B confirm (15 s budget) | +10,297 ms | +10,302 ms |
| Ring full (a wait) | 0 times, 178,898 B through the ring | n/a |
| Kernel payload | 3,069,608 B, headroom 68,128 B | 3,061,416 B, headroom 76,320 B |

Throughput is up about 15 % and the average ping is almost halved, from the same radio in the same ten minutes.

## What is left

Five of the 33 windows on the con image still had a long iteration (156 to 449 ms). In each, a line outside the status
block was printed while part of the block was still in the ring (`[OTA] COMMITTED`, `[AP-EVLOG] … sealed`,
`[M-NAT1] first client frame`, association lines): a direct write keeps order by writing the ring out first, and that
waits. Those are event lines, not periodic ones. Deferring every print of the running loop needs each reset path
checked first (a reset must not lose text) and a second drain point for a loop that hangs; it is the follow-up.

`worst_loop_gap_ms` in `[WDOG]` is a maximum since boot and still shows 448 on the con image for that reason.
