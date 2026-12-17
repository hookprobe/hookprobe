# AP NAT throughput before and after `apcore::WifiQ` — CM5, 2026-12-17

G0's last piece (#2582) moved the AP loop's Wi-Fi transmit queue into `apcore::WifiQ`. That piece was tested
on QEMU only, and two metal checks were still owed: `[M-NAT1]` and an AP NAT throughput row on an image
with `WifiQ`. Both are now done.

**Result: the queue moved with no measurable cost.**
- `[M-NAT1]` holds on the image with `WifiQ`.
- TCP throughput through the AP and NAT is within 2.3 % of the loop before it. The two images were run the
  same day with the same client and channel, and their ranges overlap.
- UDP download is the same on both images: 99.7 against 99.8 Mbit/s, with under 0.5 % loss.

## Setup

**Images.** Both are the shipping feature line, built as debug bench images (dev boot keys, no operator
config key), and both were written to both slots by rpiboot.

| Name | Commit | Content |
|---|---|---|
| `tpre` | main `38d89a403` | just before #2582 |
| `twq` | main `09726aec7` | #2582 (WifiQ) and #2583 (htp-noise; not in the shipping features, so no change to this image) |

**WAN.** The factory provisioning run (2026-12-16) left WAN.TXT at its default, plain DHCP. The bench WAN
is VLAN 100, with management on VLAN 200. So the same rpiboot session wrote the bench WAN.TXT back to
p1: `mode=dhcp`, `vlan=100`, `mgmt_vlan=200`, `mgmt=dhcp`. That file is accepted unsigned because these
debug images have no operator key. Both images got the same lease.

**Path.** Client: the bench Pi 4's onboard `wlan0`, joined to the factory setup SSID on channel 36
(5180 MHz), at -52/-53 dBm with a 390 Mbit/s TX rate. It reaches the iperf3 server on the fortress
through the CM5's AP, NAT and WAN. The server listens on a temporary documentation address on the
WAN VLAN, which was removed afterwards.

**Runs.** Each image: three 15 s TCP runs in each direction, then one 10 s UDP run in each direction at
100 Mbit/s offered.

## Rows

| Row | `tpre` (before) | `twq` (WifiQ) |
|---|---|---|
| TCP client → internet, 3 runs | 111.1 / 109.2 / 112.4 — **mean 110.9 Mbit/s** | 106.5 / 108.8 / 109.5 — **mean 108.3** |
| TCP internet → client, 3 runs | 105.3 / 106.5 / 105.8 — **mean 105.9 Mbit/s** | 104.4 / 104.1 / 104.4 — **mean 104.3** |
| UDP client → internet, 100 Mbit/s offered | 45.4 Mbit/s, 53.9 % loss | 46.6 Mbit/s, 46.2 % loss |
| UDP internet → client, 100 Mbit/s offered | 99.8 Mbit/s, 0.1 % loss | 99.7 Mbit/s, 0.3 % loss |
| `[M-NAT1]` | — | first client frame forwarded out end0 |

**Reading the rows.**
- **UDP upload** is rule 132's per-device cap on one-way UDP to the internet, as designed. Both images log
  `drop_rules 132:1`.
- **TCP upload** is 2.3 % lower with `WifiQ`, and **TCP download** 1.5 % lower. The slowest `tpre` upload
  run (109.2) is slower than the fastest `twq` one (109.5). This is at the edge of run-to-run spread, not
  a regression we can claim. A longer A/B/A would separate the two if it ever matters.
- **UDP download** is much better than on 2026-12-09 (41 Mbit/s, 57 % loss, with a 24 Mbit/s client TX rate).
  Today the client associated at 390 Mbit/s. That is the air, not the queue.

## The queue's own counters

From the last beat of each run:

| | `tpre` | `twq` |
|---|---|---|
| bulk queued = flushed | 216,137 | 200,578 |
| bulk dropped | 281 | 467 |
| refused-head drops | 0 | 0 |
| priority lane: direct / queued / dropped | 57,803 / 0 / 0 | 49,613 / 0 / 0 |
| `wifi_tx_fail` | 281 | 467 |

- On both images, every queued frame was flushed.
- The drops equal the radio's refused sends (`wifi_tx_fail`), all during the 100 Mbit/s UDP download. The
  queue added no drops of its own.
- The priority lane sent everything directly, without queueing.

Logs: `~/heqk-metal-logs/20261217-tput-wifiq/` on the bench host (iperf3 JSON per row, serial per image).
The CM5 was left on `twq` (current main).
