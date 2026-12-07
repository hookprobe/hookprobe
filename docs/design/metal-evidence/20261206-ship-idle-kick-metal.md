# Shipping line + `idle-deep` + `ctl-kick-fast`: the combined row (CM5, 2026-12-06)

Image: branch `m20-ctl-kick`, features `hboot,apmc,wifi-bigtx,appersist,wpa3,neuro,ari,emmchs,gem-async-tx,smp,conring,
idle-deep,ctl-kick-fast` (the line this change ships). Boot set 5,213,584 B: 29,296 B under HBoot's 5 MiB.

| row | result |
|---|---|
| OTA trial, committed by the health check | yes, boot confirmed at +10.6 s |
| download, 3 runs | 102.9 / 105.8 / 105.8 Mbps (floor 96) |
| ping to the AP, 150 packets | 0 % loss, avg 26.2 ms, max 81.6 ms |
| 10 minutes idle, 120 status windows | core 0 waiting 91 % (32,968 loop passes per 5 s), no loop gap of 100 ms or more |
| worker cores | 3 of 3 answering; Neuro host running (28 events, 434 ns average excursion) |
| faults, fallbacks, panics | none |

## One hour and Gate-R on the combined line (2026-12-07, added after the PR opened)

| row | result |
|---|---|
| one hour, a throughput run every 5 minutes | 12 of 12 at 96 Mbps or more (104.4 - 111.2) |
| worker cores in that hour | 3 of 3 answering in 714 of 714 beats; Neuro host running (69 events) |
| loop gaps of 100 ms or more in that hour | 3 of 714 windows (320 - 421 ms: the lease line of #2067, which this image does not have) |
| control replies | 37 kicks, 37 replies right after; 2 requests with no reply |
| Gate-R (the same line plus `apsepdiag`) | 31 of 31 heqk-owned rows |
| faults, fallbacks, panics | none |

Still not run: the enclosure and power at the wall (the operator's).

The per-feature rows, on the flavour without `neuro`:
`20261206-m24-idle-deep-metal.md` (idle temperature, throughput A/B) and `20261206-m20-ctl-kick-metal.md` (one hour
each, Gate-R 31 of 31 with `idle-deep`).
