# SoC temperature read from EL1 on the CM5 (M2.4 step a, 2026-12-05)

Image: main 9d657ddcb + this change, shipping flavour plus `soctemp`, sha256 `542a289db5fbb68c…`, by OTA.
Rows: `20261205-m24-soctemp-rows.txt` (53 status blocks, about 4.5 minutes). Full log on fortress:
`~/heqk-metal-logs/20261205-m35d-wificore/serial-temp.txt`.

## What it does

The kernel reads the BCM2712 temperature status word (`avs-monitor@7d542000`, word at `+0x200`) once per 5 s
status block and converts it with the device tree's `cpu-thermal` coefficients (millidegrees C = 450000 - 550 x
code). `hal::thermal::Budget` keeps the number of worker cores that may run flat out: one fewer per reading at or
above 80 C, one more per reading at or below 72 C. In this step the budget is **reported, not enforced**.

The firmware mailbox was not an option: the tag needs an HBoot allow-list entry, and OTA refuses a changed boot
loader.

## Result

| Row | Value |
|---|---|
| Readings | 53 of 53 valid (both valid flags set in every word) |
| Temperature | 42.4 to 45.7 C, median 44.6 C |
| Throughput, three medians (inside the same window) | 102.3 / 104.8 / 100.4 Mbps (floor 96) |
| A/B confirm | +10,601 ms (budget 15 s) |
| Budget | 3 of 3 cores, 0 sheds |

## What this does not show

- The board is on an open bench with the worker cores idle. Nothing here heated the SoC, so the shed path ran only
  in the host tests (`hal::thermal`), not on metal.
- The reading was not compared with a second instrument. It is plausible for an open board at this load; that is
  all.
- Enforcement (the engine takes fewer helper cores when the budget drops) is step b. The 1 h enclosure run is the
  operator's.
