<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# BCM2712 plan M3.2 — Wi-Fi RX polls gated on the SDIO card interrupt, CM5 metal, 2026-12-04

**Result: the gate works and stays a BENCH feature (`sdio-cardint`). About 5x fewer RX commands on the bus, 14 % less
el0-wifi CPU per megabyte, no measurable change in throughput.** Rows: `20261204-m32-cardint-rows.txt`.

Both images are the shipping set (`hboot,apmc,wifi-bigtx,appersist,wpa3,neuro,ari,emmchs,gem-async-tx`) from the
same tree; the second adds `sdio-cardint`. Each went on by OTA and was committed by the health check; three
30 s downloads Pi -> AP -> NAT each, fortress idle; main went back afterwards.

| Per 5 s under load (mean of the `[SDIO-BUS]` lines) | Shipping set | + `sdio-cardint` |
|---|---|---|
| Throughput, three runs | 91.9 / 95.3 / 94.9 Mbps | 89.9 / 92.8 / 96.0 Mbps |
| F2 reads (CMD53) | 89,904 | 11,135 |
| CMD52 | 15,650 | 10,422 |
| Dry polls that reached the bus | 85,587 | 3,474 |
| Polls answered with no bus transaction | 0 | 78,690 |
| el0-wifi CPU per MB sent | 32.9 ms | 28.3 ms (-14 %) |
| Interrupts found only by the every-64th-poll fallback | - | 16.9 |
| Idle ping to the AP, 50 packets | 0 % loss | 0 % loss |

The two throughput rows differ by about 1 %; the shipping set alone read between 92 and 101 Mbps across this day's
sessions. Three 30 s runs do not resolve that. **Not for the shipping set until a longer A/B does.**

## What the metal taught (five runs)

1. The shipping set reads frames one at a time (`CMD_RX_READ`), not through the vectored path: the gate belongs in
   `hal::sdio::Bus::read_frame`.
2. The device holds its interrupt while `(intstatus & hostintmask) != 0`, and the kernel reads that status only every
   2 ms. So the rule is the driver's usual one: interrupt clear -> nothing to do; interrupt set -> read and clear the
   status once, then read F2 until it is dry.
3. **The host's CARD_INT status bit is a stale latch on this controller.** With the device's intstatus 0, the card's
   CCCR INT_PENDING 0 and all four DAT lines high (`PRESENT_STATE 0x01f7_0000`), INT_STATUS still read `0x123`. In
   4-bit mode the interrupt shares DAT1 with data, so the controller latches it during our own transfers. A set bit
   is therefore cleared (status enable off and on) and read again; and the DAT1 level itself is used
   (`0x01d7_0000` at every real interrupt).
4. **The status read sits between the interrupt and the frame that carries the TX credits.** With the window
   re-pointed for the read and again for the clear (11 commands), the download lost 7 % (99.0 / 101.4 / 101.4 against
   93.7 / 93.8 / 92.5 Mbps). One window set, one 4-byte CMD53 read, one CMD53 write (5 commands) removed the loss.
5. What is left of el0-wifi's CPU is the wait for TX transfers to complete (about 25 million status polls per 5 s,
   unchanged by this step). That is M3.3 / M3.4, or a worker core for the bus server (M2).

Safety nets, all exercised by `cardint_gate_follows_the_interrupt_discipline` (hal host test): every 64th gated
poll reads the bus; a frame found that way re-enables the host bit (a full SDHCI reset clears it) and counts as
`missed`; 256 interrupts in a row with nothing behind them turn the gate off for that server instance.
