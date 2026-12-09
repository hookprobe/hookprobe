# ARI metal runbook: M10, M9, M6 and the clients-active check (CM5)

Status 2026-12-01 (updated after G59, #1820 + #1834, and `wifi diag ari-reset`, #1867). These are the open ADR 0073 metal rows. They run in **one bench slot, on the operator's go**. M1, M8, G50, G56 and G58 already passed (`metal-evidence/20261129-ari-driver-metal.md`). Every command, reply and `[ARI]` line below is quoted from the code on main (`kernel/src/wifidiag.rs`, `kernel/src/main.rs`, `kernel/src/aridrv.rs`, `hal/src/ari.rs`).

## Image and bench

- **Image:** the bench flavour `hboot,apmc,wifi-bigtx,appersist,wpa3,ari,wifi-diag`, built from main **after #1829** (HBoot flat sha `1b3a97e0…`, the one the board accepts over OTA) and so **with G59** and `ari-reset`. This is shipping (`tools/ci/shipping-features.txt`, which includes `ari` since #1810) plus the `wifi-diag` bench hooks. Build it with the factory (`HOOKPROBE_DEBUG_ACCESS=1`, the bench policy key and generation floor 2, the rm13-g56 inputs). The heqk session builds and signs it.
- **Clients:**
  - the Pi 4's onboard `wlan0`, the WPA3-SAE station used in M8;
  - for row 3 only, a **second** station: the Pi 4 USB dongle `wlan1` with the `hq-wpa3` profile. Take the dongle lock first, as in `pi4-bench-radio-sharing`.
- **Commands:** `wifi diag …` in the management shell. The state-changing ops (`ari`, `ari-to`, `ari-fail`, `ari-window`, `ari-reset`, `bounce`) need the owner envelope (msg `wifi-diag`), as in the M8 runs. `wifi diag arilog` is a read. `GET /api/wifi/calibration` shows the same history.
- **Capture:** the serial console from power-on, plus `ping -i 0.2` from each client to the AP for the client-gap figure.

## Rule: `wifi diag ari-reset` between rows

RESIDENTIAL (the CM5 AP's profile, `main.rs`) allows **one client-visible change per 24 h**. Both a committed change and a rolled-back one count (`Ari::committed` / `Ari::rolled_back` → `note_change`), and an operator request does **not** waive this. A second row would therefore return `[ARI] decision keep (rate_limited)`.

Since G59, **a reboot no longer resets that**. The first synced second after boot restores the 24 h count, the rollback cooldowns, the DFS non-occupancy bars and the window's last run from the AriLog records:
- console line: `[ARI] state restored from N dated record(s) (G59): … change(s) in the last 24 h, … channel(s) cooling; fail-safe released`;
- without SNTP, the fail-safe holds instead: no change for 24 h, no DFS for 30 min.

So between rows, run **`wifi diag ari-reset`** (op 10, `wifi-diag` only, #1867):
- **Reply:** `ari-reset: done — cleared N change(s) in 24 h, M rollback cooldown(s), fail-safe on -> off|off; kept K DFS non-occupancy bar(s) and the history`.
- **Console:** `[ARI] bench reset: cleared … ; kept K DFS non-occupancy bar(s) and the history (R record(s))`.
- **What it never touches:** a radar bar (it re-applies every one still in force from AriLog) and the history. R must not drop (G56).
- **When it's refused:** while a scan, move or CAC is in flight (`ari-reset: refused, a scan, move or CAC is in flight`). Wait for the row's `[ARI] outcome …` line first.

Every row except row 1b needs the wall clock synced (SNTP) before it starts. A reboot is needed only where a row says so. It is an operator step, written **operator: IN1 reboot**, never a script.

Run `ari-reset` once **before row 1** too: the bench's own history may already have spent the day, or set a cooldown, before the slot starts.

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

## Row 1b: M10 negative, no wall clock

Precondition: **no SNTP**. **Operator: IN1 reboot** with the WAN uplink unplugged, so the clock never syncs (the G59 fail-safe holds: expect `[ARI] fail-safe until the clock syncs …`). After the row, plug the WAN back in and **operator: IN1 reboot** again, then wait for `[ARI] state restored from N dated record(s) (G59)` and run `wifi diag ari-reset`.

1. `wifi diag ari-window`; the reply is as in row 1.
2. Expect **no** `[ARI] decision` line, then, about 60 s later: `[ARI] window-now dropped: no synced wall clock within 60 s`.
3. **Pass:** that line appears, `arilog` gets no new record, and the channel is unchanged. **Fail:** any decision or move. A scheduled record must carry wall time; a 1970 timestamp is the bug that the 2026-11-30 review fixed.

## Row 2: M9, forced rollback (after `ari-reset`)

Precondition: the Pi 4 is associated and pinging (rollback must bring the client back).

1. Note the current channel `C` from `[ARI] driver up on 0x….`.
2. `wifi diag ari-fail 120` replies `ari-fail 120 s: armed (the move in flight reads back wrong for that long: ARI rolls it back)`.
3. First `wifi diag bounce d02c` (44/20; not an ARI change), then `wifi diag ari-to 0xe02a` (36/80). The target must be an **improvement**: an operator move still passes min-improvement, so a worse target (for example 44/20 from 36/80) is refused with `keep (below_min_improvement)` and never exercises the rollback (metal 2026-12-02). DFS targets are refused. The reply is `ari-to 0x….: queued (guard + verify/rollback as any change; DFS refused; [ARI] lines on the console)`.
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

## Row 3: the clients-active check (after `ari-reset`)

RESIDENTIAL counts the window as idle at **≤ 1** active client (`idle_max_clients 1`). The `clients_active` keep therefore needs **two** stations that are actively passing traffic.

Preconditions: SNTP synced; `wlan0` and `wlan1` both associated and each running `ping -i 0.2`.

1. Optionally, `wifi diag bounce d02c` (44/20), so that a change would otherwise be attractive.
2. `wifi diag ari-window`.
3. Expect `[ARI] decision keep (clients_active) on 0x….`, and no move or CAC. `arilog` shows a record with `trigger scheduled`, `keep clients_active`, and `active_clients` ≥ 2.
4. **Pass:** keep `clients_active`, the channel is unchanged, and neither ping shows a gap. **Fail:** any move.

Optional, same boot (no change happened in row 3, so the rate limit allows one more): stop `wlan1` and keep `wlan0` active, then `wifi diag ari-window`. With one client the window may run, but **DFS is excluded**, because "quiet" needs zero clients. Expect a `decision keep (…)` or a change to a **non-DFS** target, never a DFS one.

## Row 4: M6, the width step-down: the MVP row (two operator steps)

The plan describes "80 → 40 → 20 ladder forced by refusing 80 (bench flag) → settles on the highest width that reads back". **That automatic ladder is not implemented.** A readback failure rolls back to last-known-good and cools that one chanspec for 3 days (`cooldown_s`). A narrower width is tried only on the *next* evaluation, and that evaluation is rate-limited. So M6 is shown on metal as two operator steps, with `ari-reset` between them. The reset clears the rate limit, but it also clears the 3-day cooldown on 36/80, which is why step B names the narrower width explicitly:

- **Step A:**
  1. `wifi diag ari-fail 120`, then `wifi diag ari-to 0xe02a` (36/80).
  2. Expect `outcome rolled_back (readback)`; 80 MHz "is refused".
- **`wifi diag ari-reset`**, then **step B:**
  1. `wifi diag ari-to 0xd826` (36/40, lower sideband: 0xd000 | 0x0800 | 0x0026 = center 38).
  2. Expect `outcome committed`; the AP serves at 40 MHz and the client is back.

This shows that a failed width rolls back and that a narrower width on the same block commits. It does **not** show an automatic step-down. **Decision (kernel architect, 2026-12-01): this two-step form is the MVP M6 row.** A real 80 → 40 → 20 ladder is a post-soak requirement: gap **G61** (plan P4).

## Order for one slot

| step | row | what is needed | before the next row |
|---|---|---|---|
| 1 | M10 positive | SNTP, no client | `ari-reset` |
| 2 | M10 negative | **operator: IN1 reboot**, WAN unplugged (no SNTP) | WAN back, **operator: IN1 reboot**, `ari-reset` |
| 3 | M9 | SNTP, Pi 4 associated + ping | `ari-reset` |
| 4 | clients-active (+ optional one-client check) | SNTP, `wlan0` + `wlan1` (dongle lock) | `ari-reset` |
| 5 | M6 (since G61: one step, `ari-fail 120 80`, then `ari-to 0xe02a` from a start where 36/80 clears min-improvement, e.g. `bounce 1006`) | SNTP, Pi 4 associated | — |

At each reboot, check that `[ARI] calibration history: N record(s) restored…` grows (G56) and that `[ARI] state restored from … (G59)` matches what the rows did. Record the raw logs in `~/heqk-metal-logs/<date>-ari-rows/` and the results in a new `metal-evidence/` file.

## Results

| row | date | image | result | evidence |
|---|---|---|---|---|
| M10+ | 2026-12-01 | main `f6fd11552` (wpa3, ari, wifi-diag); OTA accepted (HBoot = the pin) | **PASS** | `~/heqk-metal-logs/20261201-ari-m10-run3/` |
| G59 across a reboot | 2026-12-02 | main `b40f48ff2` bench image | **PASS** | `[ARI] state restored from 2 dated record(s) (G59): 1 change(s) in the last 24 h …` |
| `ari-reset` | 2026-12-02 | same | **PASS** | `[ARI] bench reset: cleared 1 change(s) …; kept 0 DFS non-occupancy bar(s) and the history` |
| M9 | 2026-12-02 | same | **FAIL on air** (G63) | the ARI lines pass, but the BSS stayed on channel 36 while everything read 44/20; `metal-evidence/20261202-ari-rows-metal.md` |
| clients-active | 2026-12-02 | same | **PASS** | `decision keep (clients_active)`, no move, ping gaps 0.62 / 0.61 s |
| M6 A / B | — | — | **blocked by G63** | — |
| M10− | — | — | **needs operator** | WAN unplug + IN1 |
| M9 (re-run, G61) | 2026-12-09 | `b4b-409094b7d` (shipping line + `wifi-diag`) | **PASS** | every width refused: 36/80 → 36/40 → 36/20 stepped down, then `outcome rolled_back (readback)` to 44/20; `metal-evidence/20261209-ari-mvp-rows-metal.md` |
| M6 (G61, one step) | 2026-12-09 | same | **PASS** | `ari-fail 120 80` from 2.4 GHz ch 6: 36/80 `stepped_down (readback)`, 36/40 `outcome committed (clients back after 20 s)` |
| M10− | 2026-12-09 | same | **PASS** | NTP blocked on the fortress + IN1 reboot: fail-safe at boot; `window-now dropped: no synced wall clock within 60 s`; no record; G59 restore once NTP returned |

M10+ in full:
1. Setup: `wifi diag bounce d02c`, then `ari-window`.
2. Decision: `[ARI] decision change 0xd02c -> 0xe03a by restart | trigger scheduled`. Current lo/hi was 2153/3588 and the best 32475/54125, which clears the DFS margin: 32475 / 1.5 = 21650 > 3588 × 1.25.
3. Move: `[ARI] move … serve-ready=true stall 527 ms`, then `[P11-DFS] CAC done — AP in service on DFS chanspec 0xe03a`.
4. Outcome: `[ARI] outcome committed (clients back after 100 s)`. Radar on, no panic or trap.

The run before it (run2, without the `bounce`) kept 36/80 with `keep (below_min_improvement)`. That is correct: from 36/80 a DFS candidate must clear the margin, its lower bound / 1.5 must beat the current upper bound × 1.25, and 28145 / 1.5 = 18763 < 24112. The three DFS blocks tied at 28145/58455 because congestion is only modelled (G62).

## Long-run checks S1–S9 (shipping image, no `wifi-diag`)

The 72 h soak is done (operator, 2026-12-01). These are the ARI checks for any long run on a shipping image. **Timing:** the window is fixed by the radio: weekly, Sunday 03:00–04:00 local (`Schedule::for_radio`; AP and monitor are not concurrent on 7.45.265), and only `utc_offset=` shifts it, by hours. S3 needs a run that spans Sunday 03:00–04:00 local.

| # | Must hold | Evidence |
|---|---|---|
| S1 | ARI comes up on every boot, on the audited firmware | `[ARI] firmware capabilities: 7.45.265 (metal-audited)` and `[ARI] driver up on 0x….: window …, jitter … s, … neighbours from the boot scan` |
| S2 | History survives every reboot (G56) | `[ARI] calibration history: N record(s) restored from the AriLog region`, with N never decreasing across boots. **Never** `[ARI] no SRK: …` or `[ARI] calibration record NOT persisted (AriLog unavailable)` |
| S3 | The weekly window runs **exactly once** | One `[ARI] decision …` with `trigger scheduled` between 03:00 and 04:00 local (plus jitter). `keep (…)` is a pass, including `keep (clients_active)` with ≥ 2 active clients. `GET /api/wifi/calibration` has the matching record |
| S4 | No unrequested moves | Zero `[ARI] decision change …` outside the window, unless an operator `POST /api/wifi/calibrate` is logged. At most **one** change per 24 h (the rate limit) |
| S5 | Every change completes cleanly | Each `[ARI] move … serve-ready=true stall … ms` is followed by `[ARI] outcome committed (clients back after N s)` with N ≤ 120. **Never** `outcome escalated (…)`. Any `outcome rolled_back (…)` or `yielded (…)` gets a written cause |
| S6 | DFS only when quiet | Any change to 52–144 has `trigger scheduled` and `active_clients 0` in its record, and the CAC completes. A real radar shows `outcome rolled_back (radar)` or the DfsWatch fallback, with no return to that channel within 30 min, **including across a reboot** (G59) |
| S7 | The scan never starves the AP | `[ARI] passive scan refused: …` at most once per window. Client ping gaps outside a move stay at the pre-ARI baseline |
| S8 | Clients ride through | During a committed move, the longest client gap is ≤ the recovery budget (M8: 12 s on a restart move, about 100 s with a DFS CAC) |
| S9 | The API matches the console | `GET /api/wifi/calibration`: `enabled: true`, with history equal to the console's decisions and outcomes |

## G59: the anti-oscillation state across a reboot (fixed, metal pending)

Found while writing this runbook, and fixed in #1820 and #1834. ARI now restores the state at the first synced second after boot, from the dated AriLog records:
- the 24 h change count;
- the rollback cooldowns;
- the DFS non-occupancy bars;
- the window's last run.

Every radar fallback writes a record of its own, stamped with the radar's wall time. Until the restore, the fail-safe holds: no change for 24 h, no DFS for 30 min. It also holds on a unit without AriLog (no SRK).

Two limits remain (residual, not blocking):
1. A record written before SNTP synced has no wall time and is skipped.
2. A reboot in the middle of a move leaves no record. A change's record is persisted only when its outcome is known, so that move doesn't count.
