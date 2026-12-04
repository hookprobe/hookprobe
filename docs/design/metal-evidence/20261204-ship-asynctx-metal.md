<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Shipping flavour + `gem-async-tx` on CM5 metal, 2026-12-04

**Result: 4/4** (`20261204-ship-asynctx-rows.txt`, the run log unedited). The exact shipping feature set,
`hboot,apmc,wifi-bigtx,appersist,wpa3,neuro,ari,gem-async-tx`, on the bench configuration; the bench-only
`txasync-bench` and `wifi-diag` are not in it.

| Row | Result |
|---|---|
| Committed by the OTA health check (the WAN usable for 30 s, all WAN transmit asynchronous) | ok |
| The Pi reaches 1.1.1.1 through the AP NAT, 20 pings, 0 % loss | ok |
| Main back: committed, Pi 0 % loss | ok, ok |

- **Size gate:** payload 3,048,992 of 3,137,736 B (headroom 88,744).
- **Speed:** the asynchronous path's per-frame measurement is in `20261204-e2-txasync-metal.md` (5,887 → 1,210 ns per frame).
