<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ARI — implementation plan, assumption register and test matrix (2026-11-29)

Decision record: [ADR 0073](../adr/0073-heqk-adaptive-radio-intelligence.md). Gaps: G50–G57 in
[heqk-parity-gaps.md](heqk-parity-gaps.md). Radio: CYW43455 (FullMAC, 1x1, Wi-Fi 5) on the CM5.

**Rule:** a phase that depends on an assumption starts only when that assumption has a metal verdict of
**supported-and-behaves**. Anything else disables the dependent feature and leaves a capability token
greyed in Mission Control with the reason.

## 1. Assumption register

Phase 1 metal checks were requested from the heqk session on 2026-11-29 and run the same day on CM5 metal (stock 7.45.265): [20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md). The letters are the check IDs in that
request. Verdicts go into a `docs/design/metal-evidence/` file and are copied here.

| ID | Assumption | Check | Depends on it | Verdict |
|---|---|---|---|---|
| A1 | Firmware identity is known (`ver`, `clmver`, hash, `cap`) for both the stock 7.45.265 and the Infineon 7.45.314 test blob | A | everything (registry is keyed per firmware) | ✅ metal 7.45.265 (clmver API 12.2, RPi.4 2021-11-15) — [20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md); 7.45.314 not in the image |
| A2 | `chanim_stats` GET works with the AP up and its busy/obss/noise values track real load | B | G52 measured airtime; D5 | ❌ **unsupported** (−23 idle and loaded; `cqa` in `cap` ≠ chanim) — all airtime is MODELLED on this firmware ([20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md)) |
| A3 | A 40 MHz chanspec on 36–40 / 44–48 is accepted, reads back exactly, and clients get 40 MHz rates | D | G51 width ladder | ✅ AP side (0xd826 / 0xd82e read back exact); client 40 MHz rate unverified until `sta_info` v4 is decoded ([20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md)) |
| A4 | The `csa` iovar works on a running AP: the chanspec reads back after the switch and an associated client stays associated | C | G55 CSA path; D7 b (opportunistic) | ⚠️ **only within a block**: readback in 506 ms; a same-centre primary move kept the client (≤ 0.71 s), a width/centre move dropped it ~11 s → `csa_safe`; `cyw43::ap_csa` (non-blocking) re-proven both ways in a block: 36/80 → 40/80 506 ms, back 558 ms, 0 % client loss (heqk session, 2026-11-29) ([20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md)) |
| A5 | `bw_cap` and `chanspecs` per width describe what the firmware will actually accept | E | G51, regulatory guard | ✅ 5 GHz `bw_cap` 0x7, 2.4 GHz 0x1; width filters match; RO = 66 chanspecs ([20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md)) |
| A6 | `counters` / `sta_info` give per-station retries, failures, rate, RSSI with the AP up | F | G52, D5 `link_quality` | ✅ `sta_info` v4 decoded verbatim from wlioctl.h (tx_rate 325 Mbps, RSSI −53, retries 102/2889, 0 failures; offsets in the evidence); kernel `cyw43::sta_link` next (heqk session); `counters` v10 decode pending ([20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md)) |
| A7 | A passive escan with the AP up returns, the AP keeps serving, and the beacon gap is bounded and measurable | G | G54 off-channel assessment while serving | ✅ on a LISTED chanspec (114 ms per 110 ms dwell, client ≤ 0.6 s); an unlisted chanspec never completed and held the loop 4 s → `scan_plan` uses the list only; read results asynchronously ([20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md)) |
| A8 | Setting the country with the radio down changes `country` and the `chanspecs` list as the CLM says | H | G50 regulatory guard | ✅ radio down: DE / GB = RO set (66), US = 84 (adds 144, 149–165; drops 12–13); restart ≈ 5.7 s client outage ([20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md)) |
| A9 | Monitor mode — **informational only**; ARI does not depend on it (no AP+monitor assumption, no Nexmon) | I | nothing | ❌ GET → 0; SET 1 with the AP up **traps 7.45.265** (type 0x4) — never probe on a serving AP; record per firmware from bench evidence ([20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md)) |
| A10 | 36/80 operating readback equals the requested chanspec | — | D8 verify | ✅ metal (`[P11-ACS] ON THE CHOSEN CHANNEL`, 2026-11-28) |
| A11 | After an AP restart, WPA2 and WPA3/SAE clients re-associate and lease within a bounded time | J | D8 recovery budget | ⚠️ non-DFS WPA3 ✅ restart 775 ms, client back 5.51 / 5.53 / 5.60 s (3/3, 2026-11-29); DFS ≈ 56 s incl. CAC (2026-11-14); WPA2-only and iPhone/Android pending (M7/M8) ([20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md)) |
| A12 | radar=1 readback + firmware CAC + `DfsWatch` fallback | — | DFS candidates **and the DFS default** (operator 2026-11-29: follow the working firmware) | ✅ metal on 7.45.265 (PR #1625; re-read in [20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md): ioctl 242 → 1) → **DFS default ON on 7.45.265**; 7.45.314 untested |
| A13 | Wall clock synced (RTC + SNTP) | — | D7 c schedule | ✅ realized (`wanntp.rs`); **local-time offset missing** (G54) |
| A14 | AP and monitor run concurrently: with the AP up and a client associated, WLC_SET_MONITOR (108) = 1 keeps the AP beaconing and serving, and frames arrive on the monitor path | I2 | the window period (operator 2026-11-29: daily if concurrent, else weekly) | ❌ **not concurrent**: monitor=1 on a serving AP trapped the firmware (FWTRAP type 0x4), self-heal reloaded it, client out 6.3 s → **window = weekly**; never set monitor on a serving AP ([20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md)) |

## 2. Phases

| Phase | Content | Gaps | Gate | Can start |
|---|---|---|---|---|
| **1 Audit** ✅ *done 2026-11-29* ([20261129-ari-capability-audit](metal-evidence/20261129-ari-capability-audit.md), PR #1712) | Metal checks A–J + I2 on 7.45.265 | — | metal-evidence file | re-run A2 / A4 / A12 on 7.45.314 and any production blob |
| **2 Capabilities + guard + width** | Radio-port probes → capability registry → manifest tokens. Regulatory guard (pure). Country from signed config / confirmed suggestion, applied AP-down. Verified 80 → 40 → 20 ladder (40 only if A3). | G50, G51 | QEMU `[P-ari-cap]`, `[P-ari-guard]`; metal: country set/readback, ladder readback | guard + registry types now; probes after A1/A5/A8 |
| **3 Telemetry** | Continuous counters, client activity, readback, measurement quality. `chanim` only if A2, `sta_info` only if A6, otherwise modelled inputs labelled `modelled`. | G52 | QEMU `[P-ari-telem]` with recorded counter traces; metal: idle vs load | aggregation now; sources after A2/A6 |
| **4 Decision engine** ✅ *built 2026-11-29* (`os/kernel/hal/src/ari.rs`; host tests in g1, QEMU `[P-ari]`) | Pure `hal::ari` module: scoring (D5), confidence, hysteresis, persistence, dwell, cooldown (D6), profiles (D10), history decay. | G53 | QEMU `[P-ari-decide]`: the decision rows in §3 | ✅ no hardware dependency |
| **5 Execution** ✅ *built 2026-11-29, metal pending* (`kernel/src/aridrv.rs`, `[P-aridrv]`; arm behind feature `ari`) | CSA path (if A4) or controlled restart. Verify readback, client recovery, rollback. DFS return after the 30-min non-occupancy period. Hands off to `wifiheal` on a failed rollback. | G55 | QEMU `[P-ari-exec]` with a mock port; metal rows E1–E8 | state machine now; CSA after A4 |
| **6 Scheduling, evidence, Mission Control** 🟡 *window + evidence store built; offset key, endpoints, UI open* | Triggers (D7). Local-time offset config key. `ari_calibration` evidence records. `GET /api/wifi/calibration`, `POST /api/wifi/calibrate`. `/network/wifi` controls + history. | G54, G56 | QEMU + `mc-e2e.sh` + UI suite (g3) | ✅ after phase 4 |
| **7 Validation** | Metal matrix §3 rows M1–M12 plus a ≥ 7-day soak with a weekly window inside it | all | operator sign-off: production-ready only here | after 2–6 |

Placement (ADR 0073 D2): the `ari` crate is `no_std`, pure and host-testable, in the `os/kernel` workspace. It runs
in EL0, never compiled into the EL1 AP loop. Radio operations stay in the radio port (`cyw43.rs` today,
`el0-wifi` after ADR 0065).

## 3. Test matrix

**Pure / QEMU (phase gates, `validate.sh`)**

| Row | Scenario | Expected |
|---|---|---|
| Q1 | A candidate is outside the confirmed country's `chanspecs` | removed before scoring, recorded as `regulatory` |
| Q2 | A GeoIP suggestion differs from the confirmed country | country unchanged; suggestion surfaced; no recalibration |
| Q3 | DFS candidate, `allow_dfs` off **or** radar ≠ 1 | removed |
| Q4 | Better candidate by 10 % (below `min_improvement`) | keep, reason `below_min_improvement` |
| Q5 | Better by 40 % in one evaluation only | keep, reason `not_persistent` |
| Q6 | Better by 40 % over 3 evaluations, held < `min_dwell`, no degradation | keep, reason `min_dwell` |
| Q7 | Same as Q6 with dwell satisfied, idle | change proposed |
| Q8 | Modelled-only inputs (no A2) with a 30 % margin | wider confidence → keep unless the margin clears the widened bound |
| Q9 | Two candidates alternate as best every evaluation | no change (oscillation guard), ≤ 1 change/day in any trace |
| Q10 | Candidate rolled back yesterday | excluded until its cooldown ends |
| Q11 | Scheduled trigger, an active client | skipped, reason `clients_active`; not run late |
| Q12 | Missed window (device off at 03:00) | not run at boot; next window |
| Q13 | Execution: readback mismatch | rollback; candidate marked failed |
| Q14 | Execution: < 80 % of stations recover in budget | rollback; record recovery numbers |
| Q15 | Rollback itself fails | `wifiheal` ladder engaged; evidence record written first |
| Q16 | Radar fallback, then a scheduled run 10 min later | DFS still excluded (non-occupancy) |
| Q17 | AI planner proposes a channel outside the guard | refused by the guard, logged |
| Q18 | Evidence record bounds | ≤ 64 records + 12 monthly summaries; observations counted, not recorded; outcome on the latest open change; JSON shape; no client identifiers — ✅ `hal::ari::CalLog` |

**Metal (CM5, phase 7; receive-only rules apply)**

| Row | Scenario | Pass |
|---|---|---|
| M1 | Same RF environment, 10 evaluations | same decision ≥ 9/10 (repeatability) |
| M2 | Add interference on the current channel (a second AP under our control, ours only) | degradation detected; change only after persistence + idle |
| M3 | Remove the interference | no flip-back before `min_dwell` |
| M4 | Country set DE / GB / US via signed config | `chanspecs` readback matches the CLM; candidates follow; AP never up outside the confirmed set |
| M5 | GeoIP suggests a different country | no change without operator confirmation |
| M6 | 80 → 40 → 20 ladder forced by refusing 80 (bench flag) | settles on the highest width that reads back |
| M7 | CSA move with an iPhone streaming (only if A4) | no re-association; ≤ 1 s traffic gap |
| M8 | Restart move, WPA2 + WPA3 clients | ≥ 80 % recover within budget; median recovery recorded |
| M9 | Forced failure after a move (bench flag) | rollback to last-known-good; clients recover |
| M10 | DFS move (if `allow_dfs`), CAC, then radar or a simulated `dfs_status` | fallback; no DFS retry inside 30 min |
| M11 | Firmware reload / heal bounce during calibration | calibration aborts cleanly; LKG kept |
| M12 | 7-day soak with a weekly 03:00 window and normal clients | ≤ 1 change/week, no unexplained client drops, evidence complete |

## 4. Benchmarks (to be measured, none claimed yet)

| Metric | How | Baseline today |
|---|---|---|
| Client throughput per chosen config | iPhone speed test through the AP (as in the 2026-11-05 runs) | 120–160 Mbps on 36/80 (`heqk-ap-nat-investigation-2026-11-04.md`) |
| Client outage per move | Re-association + lease time, WPA2 / WPA3, CSA vs restart | ≈ 56 s DFS restart (one sample) |
| Off-channel assessment cost | Beacon gap on the Pi4 sensor per passive dwell | unknown (A7) |
| ARI CPU / memory | Work counters per evaluation (ADR 0067 discipline) | n/a |
| Decision repeatability | M1 | n/a |

## 5. Known contradictions (flagged, not resolved here)

- `os/kernel/kernel/src/wificfg.rs` `channel=` comment and retired ADR 0042 say DFS fails on this firmware.
  heqk metal (2026-11-14, 2026-11-28) shows a DFS AP with CAC working when radar=1 is set. → G57.
- ~~The "DFS default off until the operator's compliance call" is not in the decision register~~ — decided 2026-11-29:
  follow the working firmware (decision register). The build opt-in `HEQK_AP_DFS` in `main.rs:3651` still has to be
  replaced by the runtime rule when ARI is wired to the radio port (G57 code half).
- ~~Daily (legacy ADR 0034) vs weekly~~ — decided 2026-11-29: from the radio (daily with AP+monitor concurrency,
  else weekly; A14).

## 6. Phase 1 fold-in (2026-11-29, after PR #1712)

What the verdicts changed in `hal::ari` (QEMU rows Q19–Q22 in `[P-ari]`):

- `CsaScope {None, SameBlock, CrossBlock}` (from the heqk session's #1713) records what metal proved per firmware and
  client population; 7.45.265 = `SameBlock`. `move_method` → CSA only for a `csa_safe` move under `SameBlock`, any
  non-DFS move under `CrossBlock`, else restart.
- `csa_safe(from, to)`: CSA only for a same-band, same-width, same-centre primary move, never into DFS (A4). A
  cross-block move is a controlled restart, so the opportunistic trigger (CSA only) cannot move across blocks on this
  firmware; degradation waits for the weekly window or an operator "calibrate now".
- `enumerate_candidates(list, bw_cap_5g, bw_cap_2g)`: candidates come from the firmware's `chanspecs` list for the
  confirmed country, filtered by the reported `bw_cap`, one per 40/80 block (A3 / A5). 40 MHz is now a candidate.
- `modelled_cand` / `strong_overlap` / `phy_mbps`: the boot-ACS airtime model as `Quality::Modelled` (A2 false).
- `scan_plan(list, current, ranked)`: passive dwells only on LISTED 20 MHz chanspecs, never the current block, at most
  `SCAN_BUDGET` = 8 (≈ 0.9 s off-channel per window) (A7).
- The window is weekly (A14 false) and DFS defaults on while radar=1 reads back (A12), per the operator's rules.

Integration agreed with the heqk session (2026-11-29), each its own PR on their side:
1. `ap_move(cs) -> (serve_ready, ms)` in the AP loop — one helper for DFS fallback, wifi-diag and ARI (refactor, no
   behaviour change); rollback = `ap_move(lkg)`. CSA = a cyw43 `ap_csa(cs, count)`, readback polled by `Exec::step`.
2. `cyw43::sta_link(mac)` from the `sta_info` v4 decode (refuses ver ≠ 4 or len < 200) → `link_quality`.
3. Non-blocking escan: `escan_start` returns at once, partials collected on the event path, deadline 2 × dwell × n +
   200 ms then abort; unlisted chanspecs refused before the SET.
4. `Exec::step` inputs: readback = `current_chanspec()`, serving = `serve_ready() && !wifi_off`, stations =
   `stas.len()`, heal = wifiheal not Healthy or fw halts advanced → `ExecAct::Yield` (Q23, no rollback on a heal).
5. `Ari::radar(dfs_cs, dfs_fallback_cs, now)` in the `DfsAct::Fallback` arm after the fallback restart.
6. `hal::ari` runs in the AP loop at 1 Hz behind a feature flag until ADR 0065's control split moves it to `el0-wifi`.

Still open before radio wiring: the heqk session's review of the integration points (ADR 0073 D2), the
`sta_info` v4 / `counters` v10 decode (A6, for `link_quality` and the client 40 MHz rate), non-blocking escan result
reads in the AP loop, and the M7 / M8 client matrix (iPhone, Android, WPA2-only).

## 7. The driver (2026-11-29)

`kernel/src/aridrv.rs` — pure orchestration, one `Obs` per second in, one `Act` out; the AP-loop arm (cm5 + feature
`ari`, off by default) executes it with the heqk session's port (`ap_move!`, `ap_csa`, `escan_*`, #1722):

- window (`Schedule::for_radio(false)` = weekly) or operator request → idle gate (Wi-Fi RX > 10 frames/s over 60 s =
  the associated stations are active: skip, recorded, never late) → `scan_plan` → passive escan (110 ms dwell) →
  `Ari::evaluate` (modelled) → `Act::Csa` / `Act::Move` → `Exec` → `CalLog` outcome.
- `Ari::from_boot`: the boot ACS choice starts no dwell period (the monotonic boot clock would otherwise hold the first
  window for 24 h of uptime).
- A move into DFS arms `hal::DfsWatch`; a move out (rollback) clears it. Radar during an ARI DFS move ends the move
  (`Fail::Radar`) and bars the channel for the non-occupancy period; the DFS watch's own fallback stays the mover.
- Capabilities: the 7.45.265 audited set (`CAPS_7_45_265`) until a per-boot firmware `ver` read selects it (asked of the
  heqk session).

Before `ari` can be default-on: metal M1 (repeatability), M6 (ladder), M8 (restart recovery), M9 (forced rollback), M10
(DFS + radar), M12 (7-day soak with a window); the local-time offset key; `/api/wifi/calibration` +
`POST /api/wifi/calibrate`; the activity proxy replaced by per-station `sta_link` counters.

## 8. Region keys (2026-11-29)

The signed WIFI.TXT (and the HQCFG1 wifi section) gains two keys, validated identically by the device
(`wificfg.rs`) and the editor (`configBuild.ts`):

- `country=XX` — ISO 3166-1 alpha-2, the operator's regulatory authority (ADR 0073 D4). Resolved at boot by
  `hal::ari::resolve_country` (signed > confirmed > image default RO; a GeoIP / MCC / timezone guess only ever suggests).
  Applied with the radio down at boot, before the AP channel choice (the primitive `cyw43::set_country_down` is with the
  heqk session); until then `/api/network` says `applied:false` and the radio stays on RO. A change takes effect on reboot.
- `utc_offset=±HH:MM` — -12:00..+14:00 in quarter hours; the ARI window's local time (03:00 local).

`/api/config` reports both so a re-signed file never drops them; Mission Control shows them in a Region card.

## 9. Status (2026-11-30)

On main: the pure core (#1710 / #1718 / #1720), the driver and AP-loop arm behind `ari` (#1724), the calibration API and
Mission Control card (#1725), the region keys `country=` / `utc_offset=` (#1737) and the signed country applied at boot
(#1745, metal: DE), the quiet-window DFS rule and the clients_active record (#1740), radio facts in `/api/capabilities`
(#1747 / #1755), per-station client activity (#1749), and the calibration history in the AriLog region (#1763 / #1764).

Metal so far (heqk session, CM5, stock 7.45.265): Phase 1 audit A–J + I2; driver M1 keep and M8 move (44/20 → 36/80 by
restart, clients back in 12 s); signed `country=DE` applied at boot; G58 revert-to-setup.

Open: metal M6 (width step-down), M9 (forced rollback), M10 (DFS + radar in a scheduled window), M12 (7-day soak with a
weekly window), the clients_active check with per-station counters, the G56 reboot check; operator decisions — `ari` in
the shipping flavour (with `neuro` the CM5 image is ~18 KB over HBoot's load window; the `wpa3,ari,wifi-diag` bench
flavour has ~2.7 KB left) and a CI guard that compiles the CM5 `ari` / bench flavours (the gap that let two breaks reach
main).

