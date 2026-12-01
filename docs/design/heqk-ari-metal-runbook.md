# ARI metal runbook: M10, M9, M6 and the clients-active check (CM5)

Status 2026-12-01. These are the open ADR 0073 metal rows. They run in **one bench slot, on the operator's go**. M1, M8, G50, G56 and G58 already passed (`metal-evidence/20261129-ari-driver-metal.md`). Every command, reply and `[ARI]` line below is quoted from the code on main (`kernel/src/wifidiag.rs`, `kernel/src/main.rs`, `kernel/src/aridrv.rs`, `hal/src/ari.rs`).

## Image and bench

- **Image:** the bench flavour `hboot,apmc,wifi-bigtx,appersist,wpa3,ari,wifi-diag`. This is shipping (`tools/ci/shipping-features.txt`, which includes `ari` since #1810) plus the `wifi-diag` bench hooks. Build it with the factory (`HOOKPROBE_DEBUG_ACCESS=1`, the bench policy key and generation floor 2, the rm13-g56 inputs). The heqk session builds and signs it.
- **Clients:**
  - the Pi 4's onboard `wlan0`, the WPA3-SAE station used in M8;
  - for row 3 only, a **second** station: the Pi 4 USB dongle `wlan1` with the `hq-wpa3` profile. Take the dongle lock first, as in `pi4-bench-radio-sharing`.
- **Commands:** `wifi diag …` in the management shell. The state-changing ops (`ari`, `ari-to`, `ari-fail`, `ari-window`, `bounce`) need the owner envelope (msg `wifi-diag`), as in the M8 runs. `wifi diag arilog` is a read. `GET /api/wifi/calibration` shows the same history.
- **Capture:** the serial console from power-on, plus `ping -i 0.2` from each client to the AP for the client-gap figure.

## Rule: one ARI row per boot

RESIDENTIAL (the CM5 AP's profile, `main.rs`) allows **one client-visible change per 24 h**. Both a committed change and a rolled-back one count (`Ari::committed` / `Ari::rolled_back` → `note_change`), and an operator request does **not** waive this. A second row on the same boot therefore returns `[ARI] decision keep (rate_limited)`.

The 24 h count, the per-candidate cooldowns and the window's last-run time are kept in memory only, so **a reboot resets them**. That is the bench's clean reset between rows. For the product it is also an open gap (see "Gap found while writing this").

Between rows: reboot, wait for `[ARI] driver up on 0x….`, then check `[ARI] calibration history: N record(s) restored from the AriLog region`. N should grow by one per row (this is also G56).

## Row 1: M10, the scheduled window with a DFS move (positive)

Preconditions:
- the wall clock is synced (SNTP; the window and its record need real time);
- **no client associated** for more than 30 s. Disconnect the Pi 4, because DFS needs zero active clients (`quiet = Scheduled && active_clients == 0`).

1. `wifi diag bounce d02c` moves the AP to 44/20, a poor start, as in M8. `bounce` is a direct radio op: it does not count against ARI's rate limit and it updates the AP loop's channel. Don't use `csa` for setup, because it doesn't (M8 gotcha).
2. `wifi diag ari-window` replies `ari-window: queued for the next idle tick (a due window's gates: idle, scan, DFS margin, CAC; [ARI] lines on the console)`.
3. Expect on the console, within a few seconds:
   - `[ARI] decision change 0xd02c -> 0x…. by restart` with `trigger scheduled` and a **DFS** target (52–64, for example 52/80 `0xe03a`), after the passive scan of listed chanspecs and the `dfs_extra_pct` 50 % margin;
   - `[ARI] move 0xd02c -> 0x….: serve-ready=true stall … ms`, with about 60 s of CAC and the AP silent;
   - `[ARI] outcome committed (clients back after … s)`.
4. Reconnect the Pi 4. It must associate on the new channel.

   `wifi diag arilog` must show the newest record with `trigger scheduled`, the DFS `to`, `outcome committed`, and `active_clients 0`.
5. **Pass:** the DFS move is committed in the scheduled trigger and the client associates after the CAC.

   **Fail:**
   - any `[ARI] decision keep (…)`. If it is `keep (below_min_improvement)`, the scan found 44/20 good enough; repeat with a worse start or a busier band;
   - `outcome rolled_back`;
   - no record.

**Radar sub-row (plan: "then radar or a simulated `dfs_status` → fallback, no DFS retry inside 30 min"): not on this bench.** There is no radar source, and we don't inject or transmit test frames (the receive-only rule). The radar path is covered in QEMU: `[P-aridrv]` row 5, radar during CAC, falls back and bars the channel for `DFS_NOP_S`. On metal, a real radar event during the soak would show `[ARI] outcome rolled_back (radar)`, or the DfsWatch fallback.

## Row 1b: M10 negative, no wall clock (next boot)

Precondition: **no SNTP**. Boot with the WAN uplink unplugged, so the clock never syncs.

1. `wifi diag ari-window`; the reply is as in row 1.
2. Expect **no** `[ARI] decision` line, then, about 60 s later: `[ARI] window-now dropped: no synced wall clock within 60 s`.
3. **Pass:** that line appears, `arilog` gets no new record, and the channel is unchanged. **Fail:** any decision or move. A scheduled record must carry wall time; a 1970 timestamp is the bug that the 2026-11-30 review fixed.

## Row 2: M9, forced rollback (next boot)

Precondition: the Pi 4 is associated and pinging (rollback must bring the client back).

1. Note the current channel `C` from `[ARI] driver up on 0x….`.
2. `wifi diag ari-fail 120` replies `ari-fail 120 s: armed (the move in flight reads back wrong for that long: ARI rolls it back)`.
3. `wifi diag ari-to <T>`, with `T` a **non-DFS** chanspec other than `C` (for example 36/80 `0xe02a`, or 44/20 `0xd02c` if already on 36/80). DFS targets are refused. The reply is `ari-to 0x….: queued (guard + verify/rollback as any change; DFS refused; [ARI] lines on the console)`.
4. Expect:
   - `[ARI] decision change C -> T by …` with `trigger operator`;
   - `[ARI] move C -> T: …`, then the readback mismatch (only the target's readback is falsified);
   - `[ARI] outcome rolled_back (readback)`. The AP is back on `C`.
5. **Pass:**
   - `rolled_back (readback)`;
   - the AP serves on `C`;
   - the Pi 4 re-associates and its ping gap is within the 120 s recovery budget;
   - `arilog` shows `outcome rolled_back`.
6. **Fail:** `outcome committed` (the fault didn't bite), `outcome escalated (…)` (the rollback itself failed, which self-heal then handles), or the client not back.

## Row 3: the clients-active check (next boot)

RESIDENTIAL counts the window as idle at **≤ 1** active client (`idle_max_clients 1`). The `clients_active` keep therefore needs **two** stations that are actively passing traffic.

Preconditions: SNTP synced; `wlan0` and `wlan1` both associated and each running `ping -i 0.2`.

1. Optionally, `wifi diag bounce d02c` (44/20), so that a change would otherwise be attractive.
2. `wifi diag ari-window`.
3. Expect `[ARI] decision keep (clients_active) on 0x….`, and no move or CAC. `arilog` shows a record with `trigger scheduled`, `keep clients_active`, and `active_clients` ≥ 2.
4. **Pass:** keep `clients_active`, the channel is unchanged, and neither ping shows a gap. **Fail:** any move.

Optional, same boot (no change happened in row 3, so the rate limit allows one more): stop `wlan1` and keep `wlan0` active, then `wifi diag ari-window`. With one client the window may run, but **DFS is excluded**, because "quiet" needs zero clients. Expect a `decision keep (…)` or a change to a **non-DFS** target, never a DFS one.

## Row 4: M6, the width step-down (re-specified; see the note)

The plan describes "80 → 40 → 20 ladder forced by refusing 80 (bench flag) → settles on the highest width that reads back". **That automatic ladder is not implemented.** A readback failure rolls back to last-known-good and cools that one chanspec for 3 days (`cooldown_s`). A narrower width is tried only on the *next* evaluation, and that evaluation is rate-limited on the same boot. A reboot clears both the rate limit and the cooldown, which erases the reason to step down. So M6 can only be shown on metal as two operator steps, on separate boots:

- **Boot A:**
  1. `wifi diag ari-fail 120`, then `wifi diag ari-to 0xe02a` (36/80).
  2. Expect `outcome rolled_back (readback)`; 80 MHz "is refused".
- **Boot B:**
  1. `wifi diag ari-to 0xd826` (36/40, lower sideband: 0xd000 | 0x0800 | 0x0026 = center 38).
  2. Expect `outcome committed`; the AP serves at 40 MHz and the client is back.

This shows that a failed width rolls back and that a narrower width on the same block commits. It does **not** show an automatic step-down. Either accept M6 in this re-specified form, or open a requirement for a real ladder (an ARI change; not in this runbook).

## Order for one slot

| boot | row | what is needed |
|---|---|---|
| 1 | M10 positive | SNTP, no client |
| 2 | M10 negative | WAN unplugged (no SNTP) |
| 3 | M9 | Pi 4 associated + ping |
| 4 | clients-active (+ optional one-client check) | SNTP, `wlan0` + `wlan1` (dongle lock) |
| 5–6 | M6 (re-specified) | Pi 4 associated |

After each boot, check that `[ARI] calibration history: N record(s) restored…` grows (G56). Record the raw logs in `~/heqk-metal-logs/<date>-ari-rows/` and the results in a new `metal-evidence/` file.

## ARI items for the 72 h soak (shipping image, no `wifi-diag`)

**Timing:** the window is fixed by the radio: weekly, Sunday 03:00–04:00 local (`Schedule::for_radio`; AP and monitor are not concurrent on 7.45.265), and only `utc_offset=` shifts it, by hours. A 72 h soak **must span Sunday 03:00–04:00 local** (the next one is 2026-12-06), or it never exercises the window.

| # | Must hold | Evidence |
|---|---|---|
| S1 | ARI comes up on every boot, on the audited firmware | `[ARI] firmware capabilities: 7.45.265 (metal-audited)` and `[ARI] driver up on 0x….: window …, jitter … s, … neighbours from the boot scan` |
| S2 | History survives every reboot (G56) | `[ARI] calibration history: N record(s) restored from the AriLog region`, with N never decreasing across boots. **Never** `[ARI] no SRK: …` or `[ARI] calibration record NOT persisted (AriLog unavailable)` |
| S3 | The weekly window runs **exactly once** | One `[ARI] decision …` with `trigger scheduled` between 03:00 and 04:00 local (plus jitter). `keep (…)` is a pass, including `keep (clients_active)` with ≥ 2 active clients. `GET /api/wifi/calibration` has the matching record |
| S4 | No unrequested moves | Zero `[ARI] decision change …` outside the window, unless an operator `POST /api/wifi/calibrate` is logged. At most **one** change per 24 h (the rate limit) |
| S5 | Every change completes cleanly | Each `[ARI] move … serve-ready=true stall … ms` is followed by `[ARI] outcome committed (clients back after N s)` with N ≤ 120. **Never** `outcome escalated (…)`. Any `outcome rolled_back (…)` or `yielded (…)` gets a written cause |
| S6 | DFS only when quiet | Any change to 52–144 has `trigger scheduled` and `active_clients 0` in its record, and the CAC completes. A real radar shows `outcome rolled_back (radar)` or the DfsWatch fallback, with no return to that channel within 30 min (see G59 for the reboot caveat) |
| S7 | The scan never starves the AP | `[ARI] passive scan refused: …` at most once per window. Client ping gaps outside a move stay at the pre-ARI baseline |
| S8 | Clients ride through | During a committed move, the longest client gap is ≤ the recovery budget (M8: 12 s on a restart move, about 100 s with a DFS CAC) |
| S9 | The API matches the console | `GET /api/wifi/calibration`: `enabled: true`, with history equal to the console's decisions and outcomes |

## Gap found while writing this

The ARI anti-oscillation state is **not persisted**. The following are in memory only:
- the 24 h change count;
- the per-candidate cooldowns;
- the DFS non-occupancy bar after radar (`DFS_NOP_S`, 30 min);
- the window's last-run time.

Only the displayed history is restored from AriLog (`CalLog::restore`). After a reboot, ARI can therefore:
1. make another change within 24 h;
2. retry a candidate that just rolled back;
3. return to a radar-hit DFS channel inside the 30 min non-occupancy period (an ETSI / FCC compliance question, if the firmware doesn't hold its own NOP across a reload);
4. run the window again if the reboot falls inside it.

This should be filed as a parity gap and fixed by restoring the state from the AriLog records' timestamps and outcomes, before the soak claims "no oscillation across reboots".
