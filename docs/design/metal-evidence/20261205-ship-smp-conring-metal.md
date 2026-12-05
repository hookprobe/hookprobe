# Combined shipping set with `smp` and `conring` on the CM5 (2026-12-05)

One image with the whole proposed shipping set
(`hboot,apmc,wifi-bigtx,appersist,wpa3,neuro,ari,emmchs,gem-async-tx,smp,conring`, image sha256 `35d3496e8ab3bcda…`),
then the current shipping set (`ee395f736f964778…`), by OTA, in the same ten minutes. Rows:
`20261205-ship-smp-conring-rows.txt`. Full logs on fortress: `~/heqk-metal-logs/20261205-ship-smp-conring/`.

| Row | with `smp,conring` | current shipping set |
|---|---|---|
| OTA health check | COMMITTED | COMMITTED |
| A/B confirm (15 s budget) | +10,602 ms | about +10,300 ms |
| Worker cores | `[SMP] PASS cores=4`; 40 of 40 beats with 3 answering | none |
| Longest loop iteration per 5 s window, median | 2.2 ms (35 windows) | 443 ms (36 windows) |
| Throughput, three medians | 103.9 / 104.4 / 101.9 Mbps | 93.0 / 92.9 / 92.2 Mbps |
| Idle ping to the AP, 150 packets | 0 % loss, avg 25.3 ms, max 54.9 ms | 0 % loss, avg 43.2 ms, max 461.8 ms |
| Console ring full (a wait) | 0 times | n/a |
| Kernel payload (ceiling 3,137,736 B) | 3,094,192 B, headroom 43,544 B | 3,061,416 B, headroom 76,320 B |

Each feature alone: `20261204-m21-smp-ap-metal.md` (1 h run, Gate-R 31/31 with the workers up) and
`20261205-conring-metal.md`.

Known and unchanged: an event line printed while part of the status block is still in the ring writes the ring out
first and waits (the longest window on this image was 420 ms, once in 35). Payload headroom is down to 43,544 B.
Not in this run: Gate-R and a 1 h run on the combined image (each was run with `smp` alone).
