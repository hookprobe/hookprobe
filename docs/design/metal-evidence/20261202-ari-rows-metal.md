# ARI metal rows on CM5, 2026-12-02

The operator gave the bench GO through the kernel session, and the user approved it in the ARI session. The batch ran from 05:20 to 05:31 local. Image: the factory bench image from main `b40f48ff2` (`hboot,apmc,wifi-bigtx,appersist,wpa3,ari,wifi-diag`; `heqk8.img` sha `a731cda2…`), verified code-identical to an independent build by a masked-disassembly compare. Client: the bench Pi 4; the `wlan1` dongle was taken and returned under the dongle-lock protocol. Raw logs: `~/heqk-metal-logs/20261202-ari-rows/` (`run.txt`, `*-serial.txt`, `*-ari-lines.txt`, pings, Pi scans, the NetworkManager journal).

**Outcome: the batch stopped after M9 on a real defect (G63).** The bench was then released.

| step | result | evidence |
|---|---|---|
| OTA install | **PASS** | `[HBoot-AB] PASS — trial boot confirmed … t=+10277 ms (watchdog budget 15 s)`, `[OTA] COMMITTED slot a` |
| **G59 restore across a reboot** | **PASS** (first metal evidence) | `[ARI] state restored from 2 dated record(s) (G59): 1 change(s) in the last 24 h, 0 channel(s) cooling; fail-safe released`: M10+'s change of 2026-12-01 survived the reboot |
| `wifi diag ari-reset` (op 10) | **PASS** | `[ARI] bench reset: cleared 1 change(s) in the last 24 h, 0 rollback cooldown(s), fail-safe off; kept 0 DFS non-occupancy bar(s) and the history (2 record(s))` |
| **M9** forced rollback | **FAIL on air** (see below) | ARI's lines all pass, but the radio stayed on the failed target's channel |
| clients-active | **PASS** | `[ARI] decision keep (clients_active) on 0xd02c \| trigger scheduled`, no move; `wlan0` / `wlan1` longest ping gap 0.62 / 0.61 s over 150 s |
| M6 A / B | **not run** | step A's evidence rests on the rollback that M9 showed is false on air |
| M10− (row 1b) | **needs operator** | WAN unplug + IN1 reboots are operator steps |

## M9: the rollback is booked but doesn't happen on air

1. Setup: `wifi diag bounce d02c` put the AP on 44/20. The Pi 4 then associated at 5220 MHz (channel 44), which is correct.
2. `wifi diag ari-fail 120`, then `wifi diag ari-to 0xe02a` (36/80, an improvement):
   - `[ARI] decision change 0xd02c -> 0xe02a by restart | trigger operator`;
   - `[ARI] move 0xd02c -> 0xe02a: serve-ready=true stall 1082 ms`;
   - the falsified readback, then `[ARI] move 0xe02a -> 0xd02c: serve-ready=true stall 596 ms`;
   - `[ARI] outcome rolled_back (readback)`. No panic, crash or firmware trap.
3. The client re-associated on its own 3 s after the outcome (NetworkManager journal: `associating -> completed` at 05:24:31, then a DHCP lease).
4. **But the BSS (`76:0D:02:F8:D2:DA`) was on channel 36 / 5180 MHz.** Both the Pi 4's association and a fresh scan showed it. Meanwhile everything on the device said **44/20**:
   - the AP loop: `[P11-AP3 chan] chosen 0xd02c | readbacks=… mismatches=0 last=0xd02c`;
   - the firmware: `wifi diag get chanspec` returned `2c d0` = `0xd02c`.
5. From that same state, a plain `wifi diag bounce d02c` put the BSS on channel 44 / 5220 at once (`HookProbe-Setup-R3Q1 … CHAN 44 5220 MHz`).

**Conclusion (gap G63):**
- The rollback's AP restart left the radio on the failed target's primary channel (36).
- The `chanspec` readback, which every ARI verify compares with the target, reported the **configured** value, not the **operating** one. So verify is blind to a wrong operating channel, and the rollback is recorded as a success.

One suspicious detail: the rollback's `stall 596 ms` equals the earlier bounce's `restart_ms=596`.

Leads:
1. The restart issued about 1 s after a move: the ordering of `ap_stop` / `MetalHeal::start` against the firmware's retune.
2. Verify should read the operating channel (a BSS-info or beacon-derived channel), not `chanspec`.

## Runbook correction

M9 from 36/80 must **not** target 44/20. An operator move still passes the min-improvement test, so a worse target is refused (`keep (below_min_improvement)`) before the rollback can be exercised. The setup used here is `bounce d02c`, then `ari-to 0xe02a`.
