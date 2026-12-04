<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0067 E2 — asynchronous GEM transmit on CM5 metal, 2026-12-04

**Result: 5/5, `[P-txasync] PASS`** (`20261204-e2-txasync-rows.txt`, the run log unedited). The bench AP image
`e2-txasync2` is main plus `wpa3,ari,wifi-diag,gem-async-tx`. It went on by OTA over `main-73ae82696`; main went
back afterwards.

```
[P-txasync] PASS — ADR 0067 E2: 2000 inert 60 B frames per burst; synchronous 5887 ns/frame (2000 sent),
  asynchronous 1210 ns/frame (2000 sent): 80% less; completion polls per frame 1.04 (target <= 1.10: one per frame
  + one per batch reap), full-ring waits 0, kicks 533, resyncs 0 (dropped 0); target >= 30% less
```

| Row | Result |
|---|---|
| Committed by the OTA health check. The WAN has to be usable for 30 s, with every WAN frame on the asynchronous path | ok |
| `[P-txasync] PASS`: 80 % fewer ns per frame (target 30 %), 1.04 polls per frame, no resync, every frame reaped as completed by the GEM | ok |
| The Pi reaches 1.1.1.1 through the AP NAT, 20 pings, 0 % loss | ok |
| Main back: committed, Pi 0 % loss | ok, ok |

The synchronous and asynchronous bursts ran in the same boot, on the same ring and the same frames, so the
comparison holds. "Sent" counts a frame only once its descriptor came back USED, at the drain after each burst.

**Run 1** (`20261204-e2-txasync-run1-rows.txt`) reaped on every send and read TSR twice per frame. It got 55 % fewer
ns per frame but 2.00 polls per frame, so the row read MEASURED. Run 2 reaps in batches once half the ring is in
flight and reads TSR once per frame, after arming.

This does not move AP throughput yet: the AP is bound by Wi-Fi SDIO (el0-wifi, efficiency plan section 0). What E2
buys is WAN transmit cost per frame and an RX loop that no longer waits on each TX completion.
