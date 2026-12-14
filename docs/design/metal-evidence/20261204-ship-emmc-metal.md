<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Shipping flavour + `emmchs` (the eMMC bus ladder) on CM5 metal, 2026-12-04

**Result: 6/6** (`20261204-ship-emmc-rows.txt`, the run log unedited). The exact shipping feature set,
`hboot,apmc,wifi-bigtx,appersist,wpa3,neuro,ari,emmchs`. The bench `emmchs-withhold` is not in it: the confirm is
never withheld.

```
[P-emmc-clk] firmware clk_emmc2 100000000 Hz (SDHCI CAPS base 200 MHz), divisor 2 -> computed SDCLK 25000000 Hz;
  a timed 1-bit CMD18 moved 65536 B in 10710 us -> SDCLK >= 48950334 Hz; base taken as 200000000 Hz (x2)
[P-emmc-bus] rung 8-bit HS52 at SDCLK 50000000 Hz: VERIFIED (4 x 64 KiB CMD18 + 128 x CMD17 equal to the legacy reference)
[P-emmc-bus] PASS — 8-bit HS52 at SDCLK 50000000 Hz verified; 1 MiB CMD18 read in 24575 us = 41668 KiB/s
```

| Row | Result |
|---|---|
| Committed by the OTA health check (MC and the DataVolume read through the later probes) | ok |
| `[P-emmc-bus] PASS` on the boot's first probe | ok |
| The Pi reaches 1.1.1.1 through the AP NAT, 0 % loss | ok |
| No `DEGRADED` after 3+ minutes of runtime probes: each switched straight to the verified rung and passed its 64 KiB check; one ladder ran in the boot | ok |
| Main back by OTA (written in the fast mode, then the reset through `bus_legacy`): committed, Pi 0 % loss | ok, ok |

- **Size gate:** payload 3,048,984 of 3,137,736 B.
- **The probe at P10 sees the firmware's 100 MHz figure.** The timed bound corrects the base to 200 MHz before any rung, so every rung clock is computed on the real base.
- **When no rung verifies:** legacy stays at default timing within 26 MHz on the corrected base. Main without `emmchs` ran that path at about 50 MHz.
