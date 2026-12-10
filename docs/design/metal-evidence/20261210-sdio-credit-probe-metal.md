# SDIO credit starvation under one-way downstream traffic, and `credit-probe` — 2026-12-10

**Found by:** a 2 h stress row on shipping main `4e31ac652`, run Pi → CM5 AP → fortress. The row passed: 36 cycles,
no panic, no reboot, no memory growth (frames used constant), TCP up ≥ 107.6 Mbit/s and TCP down ≥ 99 Mbit/s every
cycle. But UDP down at 60 Mbit/s delivered only about 28 Mbit/s (24.4–32.0), with 6,987 heal kicks over the 2 h.

**Cause:** the SDPCM TX credit window (`cyw43::tx_credit_ok`) is refreshed only from the header of a frame the host
reads. With TCP, the client's ACKs keep the host reading. A one-way UDP stream gives the host nothing to read, so the
window stays shut until a heal kick: after 100 ms with no TX progress, a synchronous `fw_pktcnts` request whose reply
carries a fresh header.

**The sweep** (UDP internet → Pi over Wi-Fi, iperf3 `-u -R`, 15 s per row; the Pi's received loss):

| Offered | main (no probe): loss, kicks | main + 300 datagram/s upstream trickle from the Pi | `credit-probe` image |
|---|---|---|---|
| 20M | 0.2 %, 1 | — | 2.2 %, 0 (first row after the join) |
| 30M | 3.1 %, 8 | — | **0.0 %**, 0 |
| 40M | 7.3 %, 15 | — | **0.0 %**, 0 |
| 50M | 40.2 %, 79 | — | **0.0 %**, 0 |
| 60M | 49.6 %, 96 | **0.0 %**, 0 | **0.0 %**, 0 |
| 80M | 59.8 %, 104 | — | **0.0 %**, 20 |
| 100M | 52.6 %, 86 | **0.0 %**, 0 | **0.0 %**, 0 |
| 60M, 512 B datagrams | 77.1 %, 119 | — | **0.1 %**, 0 |

The trickle column is the proof: when the client sends anything at all, the host reads, and the window stays open.

**The fix (feature `credit-probe`, not in the shipping line):**
- When frames wait in the AP queue and the data window has been shut for 2 ms, the loop writes one harmless control
  frame (`ctl_kick`: GET "ver", never waited for). At most one goes out every 2 ms.
- It uses the 2 credits reserved for control frames. The firmware's reply carries the current window, and the serve
  loop reads it like any other frame.
- In the whole session it wrote 2,720 probes.

**No regression:**
- TCP up 113.7 and down 109.8 Mbit/s on the probe image, against 111.9 / 103.0–110.9 on main.
- The image committed by OTA; the bench went back to main by OTA afterwards.

**Shipping:** adding `credit-probe` to the shipping line is the operator's decision.

Raw logs: `~/heqk-metal-logs/20261210-{stress,udp-sweep,credit-probe}/` on the bench host.

## The ship row: 2 h stress on shipping + `credit-probe` (2026-12-10, 06:36–08:40)

The image was `cprobe-ed3782b1a`: exactly the shipping line plus `credit-probe`, installed by OTA and committed. The
cycles were the same as the stress row on main (TCP up 60 s, TCP down 60 s, UDP down 60M 30 s, 8 HTTP clients 45 s,
50 DNS lookups), 36 cycles.

| | main (row of 2026-12-10, 01:03–03:06) | shipping + `credit-probe` |
|---|---|---|
| Panics, reboots | 0, 0 | 0, 0 |
| UDP down 60M, loss | about 52 % (24.4–32.0 Mbit/s arrived) | **mean 0.09 %, max 1.36 %** |
| Heal kicks in 2 h | 6,987 | **0** |
| Credit probes | — | 63,497 (about 9 a second) |
| TCP up / down, lowest cycle | 107.6 / 99.0 Mbit/s | 101.7 / 102.3 Mbit/s |
| Frames used (memory) | constant | constant (2,252,800 B) |
| Worst loop gap (watchdog beat) | 821 ms | 486 ms |

**Verdict:** pass. The bench went back to main by OTA afterwards.
