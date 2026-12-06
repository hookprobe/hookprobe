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

The longer rows were run per feature, on the flavour without `neuro`:
`20261206-m24-idle-deep-metal.md` (idle temperature, throughput A/B) and `20261206-m20-ctl-kick-metal.md` (one hour
each, Gate-R 31 of 31 with `idle-deep`). Not run on the combined line: one hour, Gate-R, the enclosure.
