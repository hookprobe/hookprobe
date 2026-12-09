# ARI MVP rows on metal — M9, M6 and M10−, CM5, 2026-12-09

MVP gap plan 2026-12-09, phase 3 item 1. These are the ADR 0073 rows that were left after G61 (the automatic width
step-down) and G63 were closed. The procedure is `docs/design/heqk-ari-metal-runbook.md`.

**Image:** `b4b-409094b7d`: main at #2228, the shipping line plus `wifi-diag` (and the inert B4 bench hook). It was
installed over the air. The client is the Pi 4's `wlan0`. `wifi diag ari-reset` ran between rows.

## M9: forced rollback (G61 ladder): PASS

From 44/20 (`bounce d02c`): `ari-fail 120` (every width reads back wrong), then `ari-to 0xe02a` (36/80).

```
[ARI] decision change 0xd02c -> 0xe02a by restart | trigger operator | … best 0xe02a 14072/29227 (needs >= 7340)
[ARI] move 0xd02c -> 0xe02a: serve-ready=false stall 1350 ms
[ARI] outcome stepped_down (readback) -> the same move goes on at the next narrower width (G61)
[ARI] move 0xe02a -> 0xd826: serve-ready=true stall 530 ms
[ARI] outcome stepped_down (readback) -> the same move goes on at the next narrower width (G61)
[ARI] move 0xd826 -> 0xd024: serve-ready=true stall 538 ms
[ARI] move 0xd024 -> 0xd02c: serve-ready=true stall 537 ms
[ARI] outcome rolled_back (readback)
```

80 MHz, then 40 MHz, then 20 MHz all failed readback, and ARI went back to last-known-good, 44/20. Afterwards the
`ari-reset` reply counted 3 rollback cooldowns.

## M6: the automatic step-down: PASS

The first attempt from 44/20 was kept with `keep (below_min_improvement)`. This time 36/80 ranked 7036 and needed
7340: the scan scores vary between runs. The row then ran from a start where 36/80 is a clear improvement (2.4 GHz
channel 6, `bounce 1006`): `ari-fail 120 80` (only targets of 80 MHz or more read back wrong), then `ari-to 0xe02a`.

```
[ARI] decision change 0x1006 -> 0xe02a by restart | trigger operator | … best 0xe02a 7036/14613 (needs >= 4009)
[ARI] move 0x1006 -> 0xe02a: serve-ready=true stall 550 ms
[ARI] outcome stepped_down (readback) -> the same move goes on at the next narrower width (G61)
[ARI] move 0xe02a -> 0xd826: serve-ready=true stall 530 ms
[ARI] outcome committed (clients back after 20 s)
```

80 MHz was refused; ARI tried 36/40 on its own, and 36/40 committed. Before G61 this took two operator steps, with a
reset in between. The client was back in 20 s.

## M10−: no wall clock: PASS

The fortress dropped UDP 123 from the CM5 (one exact `FORWARD` rule, removed afterwards), and the board was rebooted
with relay IN1. The board RTC is unset (`board RTC reads 60 … waiting for NTP`).

```
[ARI] fail-safe until the clock syncs and the history is replayed (G59): no change for 24 h, no DFS for 30 min
[WIFI-DIAG] id=1 … ari-window: queued for the next idle tick …
[ARI] window-now dropped: no synced wall clock within 60 s
```

There was no decision and no move, and no new record (9 before, 9 after). With NTP back:
`[ARI] state restored from 9 dated record(s) (G59): 2 change(s) in the last 24 h, 3 channel(s) cooling; fail-safe released`.

A first attempt sent `ari-window` 45 s after boot. Mission Control was not accepting logins yet, so the command never
reached the board; it was repeated.

## Finding, fixed in this PR

At boot, the last record restored from AriLog was printed as a fresh `[ARI] decision change 0x1006 -> 0xd826 …
trigger operator` line. Nothing was decided and nothing moved: it was the M6 record. `restore_payload` now marks
restored records as already printed. The `[P-aridrv]` persistence case checks that a restored record is not printed
again.

## Client gap

The Pi's `ping -D -i 0.2` log stopped after about 4 s whenever the Pi re-associated (M9, M6). So the client gap
comes from ARI's own measurement (`clients back after 20 s`), not from the ping. In the M6 attempt with no move, the
ping ran to the end: 997 replies, longest gap 0.4 s.

Logs: `~/heqk-metal-logs/20261209-ari-m6m9/` on the bench host (`run.txt`, `m10n.txt`, `ping-*.txt`).
