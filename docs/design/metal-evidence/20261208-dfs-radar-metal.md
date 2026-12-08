# DFS on the CM5 with a simulated radar — G64 rows, 2026-12-08

**Why:** Infineon (case IFX-261119-2379752, 2026-12-07) answered that after a DFS AP is up, `wl radar 2` makes the
firmware act as if radar was detected; that the firmware then does the channel switch itself (event 80); and that
the firmware's own non-occupancy period (NOP) is lost on a firmware reload and on a reboot. The host keeps its own
NOP list for that (G64, `dfsnop.rs`, ARI's dated records). These rows check it on metal.

**Image:** dfs1 (18bec474..), main 7b75b38a + the shipping feature line + `wifi-diag` and `wifiheal-bench` (bench
only; both forbidden in shipping). Firmware 7.45.265 (the shipping firmware), country as configured. One Pi client
(SAE) stays joined throughout.

| row | action | result |
|---|---|---|
| A1 | `wifi diag bounce d034` (52/20, DFS) | spect=1, radar=1 set and read back; CAC done, AP in service on 0xd034 (`dfs_status 2`); the Pi joined at 5260 MHz |
| A2 | `wifi diag radar` (radar 2) | set ok; **event 80** (status 0): the host followed the firmware's channel `0xd034 -> 0x1003` with no restart; **0xd034 barred for 1,800 s** (host NOP list); ARI recorded it as a regulatory move, outcome `rolled_back (radar)`; the Pi followed (2422 MHz) |
| B | bounce back to 0xd034 | `[AP-MOVE] 0xd034 is in its DFS non-occupancy period (1756 s left)`: started on the non-DFS fallback 0xe02a |
| C | `wifi heal-test fwhalt` (a firmware halt injected: the heal reloads the firmware, 826 ms) | reload done, BSS serve-ready; then bounce to 0xd034: **still refused** (1693 s left) |
| D | reboot (relay power cycle) | ARI restored 1 dated record, "1 channel(s) cooling"; bounce to 0xd034: **still refused** (1559 s left) |
| home | bounce 0xe02a | AP on 36/80; the Pi at 5180 MHz |

**Result:** Infineon's description holds on 7.45.265, and the host side does what G64 says: it follows the
firmware's switch as an external move (no failure, no host restart), and keeps channel 52 barred across a firmware
reload and a reboot, with the remaining time, not the full period again.

**Finding (not a defect of these rows): the firmware's own switch went to 2.4 GHz.** On radar the firmware moved the
5 GHz AP to channel 3 at 2.4 GHz (`0x1003`), not to a non-DFS 5 GHz channel. The client followed. The AP then stays
on 2.4 GHz until something moves it: a reboot starts on 0xe02a; ARI's next window is weekly. Follow-up: after a
firmware switch lands on 2.4 GHz, the host moves the AP to its non-DFS 5 GHz fallback once the move is safe
(ARI's guards: clients, rate limit). Tracked as its own change.

Logs: `~/heqk-metal-logs/20261208-dfs/run.txt` (bench host).
