# DFS band return on the CM5 — G5 row, 2026-12-08

**Why:** in the G64 radar rows of the same day (`20261208-dfs-radar-metal.md`), the firmware's own CSA after a
simulated radar on 52 went to **2.4 GHz** (channel 3, `0x1003`). The host followed the switch, as it should, but then
stayed on 2.4 GHz. The AP serves 80 MHz on 5 GHz, so 2.4 GHz is a large step down for the clients. G5 makes the host
go back to its non-DFS 5 GHz fallback once that switch is over.

**What changed (kernel):**
- `hal::chanspec_is_2g(cs)` (band bits `0xC000` = 0).
- In the AP loop, when the event 80 switch lands on 2.4 GHz and the DFS fallback is on 5 GHz, the host schedules a
  return `BAND_RETURN_S` = 120 s after the switch. The clients have just followed one switch, so the second waits.
- When the return is due, the host does one controlled restart to the fallback (`ap_move!`). It does not move while
  ARI has a move of its own in flight. The return is dropped if anything else already moved the AP off 2.4 GHz.
- ARI follows the host's move (`aridrv::followed`), so its idea of the current channel matches the radio.

**Image:** `band1` = the shipping line + `wifi-diag,wifiheal-bench` (bench-only, for `wifi diag radar`), 5,009,304 B.
The OTA install was confirmed (`HBoot-AB PASS`).

## Rows

**Row 1 (radar on 52, `0xd034`):** the firmware went to 116 (`0xd074`), another DFS channel, so the band return was
not exercised. The host followed the switch, barred 52 for 1,800 s, and armed the DFS watch on 116. During the CAC on
116 the firmware trapped (`trap type=0x7 epc=0x0019ce52`, 7.45.265). The heal reloaded it in 825 ms; the host left
DFS for the non-DFS fallback `0xe02a` and barred 116 too. The heal path works, but this is a firmware crash on the
production firmware; logged for G4.

**Row 2 (radar on 56, `0xd038`), the G5 case:**
```
[P11-DFS] firmware CSA complete (event 80, status 0, #2) on 0xd038: following the firmware's channel
[P11-DFS] firmware CSA 0xd038 -> 0x1002: followed, no host restart (DFS watch off)
[P11-DFS] 0xd038 barred for the 1800 s non-occupancy period (host NOP list, G64)
[P11-DFS] the firmware's switch went to 2.4 GHz (0x1002): back to the non-DFS 5 GHz fallback 0xe02a in 120 s
[ARI] decision change 0xd038 -> 0x1002 by restart (forced) | trigger regulatory ...
[P11-DFS] back to 5 GHz: 0x1002 -> 0xe02a after the firmware's radar switch to 2.4 GHz: serve-ready=true
[P11-AP3 chan] chosen 0xe02a ...
```
The Pi 4 station read 5180 MHz (channel 36, inside `0xe02a`) after the return. 40 s after the radar it still read
5280 MHz (56). It had not followed the switch to 2.4 GHz by then, so the clients' view of the 2.4 GHz interval
is not measured here.

**Verdict:** PASS for G5. After a firmware DFS switch to 2.4 GHz, the AP returns to its non-DFS 5 GHz fallback after
120 s with one restart, and the radar channel stays barred.

**Logs:** `~/heqk-metal-logs/20261208-band/` (`run.txt`, `loop.txt`, `loop-serial.txt`, `serial.txt`).
