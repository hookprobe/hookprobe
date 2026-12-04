<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# eMMC bus ladder on CM5 metal — 8-bit HS52 verified (bench `emmchs`), 2026-12-03

**Result: 4/4** (`20261203-emmchs-ladder-rows.txt`, the run log unedited). Bench AP image `emhs5-capsfix`
(main + `wpa3,ari,wifi-diag,emmchs`), OTA onto the committed `main-73ae82696`, then main OTA'd back.

## The pre-confirm probe failure (#1942) — root cause

The diagnostic image (`emhs4`) printed this on every one of the 5 attempts:

```
[P-emmc-bus] probe attempt 1 before the confirm failed at step 4 (CmdError); mailbox clk_emmc2 Some(0) Hz;
CAPS 0x55eec832 PRESENT 0x1fff0000 HOST_CTRL1 0x00800f00 CLOCK_CTRL 0x000e0a07 INT_STATUS 0x00018000
```

- The mailbox returns 0 Hz for `clk_emmc2` this early, so the probe falls back to the SDHCI CAPS base clock.
- `Host::caps_base_mhz` masked CAPS with `0x3F`, the SDHCI 2.00 field. From SDHCI 3.00 on the field is 8 bits [15:8].
  0xC8 = 200 MHz was read as 8 MHz.
- The divisor came out as 10 (CLOCK_CTRL 0x0a07), so identification ran at about 10 MHz instead of 390 kHz.
- CMD1 (R3, no CRC) still answered. CMD2 timed out: INT_STATUS bit 16 = command timeout.

Fix: the 8-bit field. The only users are the eMMC probe's fallback and a ladder print. Main's probe reads
the mailbox later, at P10, and is unchanged.

## The run with the fix

```
[P-emmc-clk] firmware clk_emmc2 200000000 Hz (SDHCI CAPS base 200 MHz), divisor 4 -> computed SDCLK 25000000 Hz;
  a timed 1-bit CMD18 moved 65536 B in 21298 us -> SDCLK >= 24616600 Hz; base taken as 200000000 Hz (x1)
[P-emmc-bus] rung 8-bit HS52 at SDCLK 50000000 Hz: VERIFIED (4 x 64 KiB CMD18 + 128 x CMD17 equal to the legacy reference)
[P-emmc-bus] PASS — bench emmchs: 8-bit HS52 at SDCLK 50000000 Hz verified; 1 MiB CMD18 read in 24617 us = 41597 KiB/s
[HBoot-AB] PASS — trial boot confirmed ... t=+10448 ms (watchdog budget 15 s)
```

| Row | Result |
|---|---|
| A faster rung verified by data compare + timed read | ok: 8-bit HS52, 41,597 KiB/s (main's 1-bit path: 6,047 KiB/s, about 6.9x) |
| Image committed by the OTA health check (MC + DataVolume readable) | ok |
| The Pi joins the AP, 20 pings, 0 % loss | ok |
| Main OTA'd back, written in the fast bus mode, committed after the reset (bus_legacy + bootloader read) | ok |

## Finding for main (operator decision, not changed here)

At confirm time the firmware reports `clk_emmc2` = 200 MHz, which matches CAPS, and the timed bound agrees (x1).
Main's P10 read reports 100 MHz. Main's default-speed data clock is computed from 100 MHz, so it runs at
about 50 MHz on the wire against a 25 MHz target. That is above the JEDEC default-timing limit of 26 MHz. This
matches the "real SDCLK at least 2x the computed one" seen earlier.

There are two ways to fix main:

- (a) Compute the clock from max(mailbox, CAPS). Main's data clock halves to 25 MHz, which is legal, and the model
  load goes from ~186 s to ~370 s.
- (b) Adopt this ladder: 8-bit HS52 at 50 MHz, verified, about 7x main's throughput.
