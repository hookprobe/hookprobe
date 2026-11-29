<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ARI — implementation plan, assumption register and test matrix (2026-11-29)

Decision record: [ADR 0073](../adr/0073-heqk-adaptive-radio-intelligence.md). Gaps: G50–G57 in
[heqk-parity-gaps.md](heqk-parity-gaps.md). Radio: CYW43455 (FullMAC, 1x1, Wi-Fi 5) on the CM5.

**Rule:** a phase that depends on an assumption starts only when that assumption has a metal verdict of
**supported-and-behaves**. Anything else disables the dependent feature and leaves a capability token
greyed in Mission Control with the reason.

## 1. Assumption register

Phase 1 metal checks were requested from the heqk session on 2026-11-29 and run the same day on CM5 metal (7.45.265): docs/design/metal-evidence/20261129-ari-capability-audit.md. The letters are the check IDs in that
request. Verdicts go into a `docs/design/metal-evidence/` file and are copied here.

| ID | Assumption | Check | Depends on it | Verdict |
|---|---|---|---|---|
| A1 | Firmware identity is known (`ver`, `clmver`, hash, `cap`) for both the stock 7.45.265 and the Infineon 7.45.314 test blob | A | everything (registry is keyed per firmware) | ✅ metal 2026-11-29 for 7.45.265 (`01-b677b91b`, CLM RPi.4 2021-11-15); ⏳ 7.45.314 |
| A2 | `chanim_stats` GET works with the AP up and its busy/obss/noise values track real load | B | G52 measured airtime; D5 | ❌ metal 2026-11-29: `chanim_stats` → −23 UNSUPPORTED on 7.45.265 (`chanim_enab` 0); modelled inputs (Q8) |
| A3 | A 40 MHz chanspec on 36–40 / 44–48 is accepted, reads back exactly, and clients get 40 MHz rates | D | G51 width ladder | ⚠️ AP side ✅ (0xd826 / 0xd82e read back exact, 2026-11-29); client 40 MHz rate not yet read |
| A4 | The `csa` iovar works on a running AP: the chanspec reads back after the switch and an associated client stays associated | C | G55 CSA path; D7 b (opportunistic) | ⚠️ partial (2026-11-29): readback in 506 ms always; Pi 4 client kept only within the 80 MHz block, dropped ~11 s on width/centre change → `CsaScope::SameBlock` |
| A5 | `bw_cap` and `chanspecs` per width describe what the firmware will actually accept | E | G51, regulatory guard | ✅ metal 2026-11-29: `bw_cap` 5 GHz 0x7 / 2.4 GHz 0x1; RO lists 19/18/16 per width match |
| A6 | `counters` / `sta_info` give per-station retries, failures, rate, RSSI with the AP up | F | G52, D5 `link_quality` | ✅ `sta_info` v4 decoded verbatim (2026-11-29: tx_rate 325 Mbps, RSSI −53, retries 102/2889); `counters` v10 decode pending |
| A7 | A passive escan with the AP up returns, the AP keeps serving, and the beacon gap is bounded and measurable | G | G54 off-channel assessment while serving | ✅ for a listed chanspec (ch52: 114 ms / 110 ms dwell, client ≤ 0.6 s); a chanspec outside `chanspecs` ran unbounded |
| A8 | Setting the country with the radio down changes `country` and the `chanspecs` list as the CLM says | H | G50 regulatory guard | ✅ metal 2026-11-29: DE/GB/US set + readback exact, lists per CLM (US 84, DE/GB = RO 66); AP restart needed |
| A9 | Monitor mode — **informational only**; ARI does not depend on it (no AP+monitor assumption, no Nexmon) | I | nothing | ❌ GET → 0; SET 1 with the AP up **traps 7.45.265** (type 0x4) — never probe on a serving AP |
| A10 | 36/80 operating readback equals the requested chanspec | — | D8 verify | ✅ metal (`[P11-ACS] ON THE CHOSEN CHANNEL`, 2026-11-28) |
| A11 | After an AP restart, WPA2 and WPA3/SAE clients re-associate and lease within a bounded time | J | D8 recovery budget | ⚠️ non-DFS WPA3 ✅ 5.5 s ×3 (2026-11-29); DFS ≈ 56 s incl. CAC (2026-11-14); WPA2 pending |
| A12 | radar=1 readback + firmware CAC + `DfsWatch` fallback | — | DFS candidates **and the DFS default** (operator 2026-11-29: follow the working firmware) | ✅ metal on 7.45.265 (PR #1625; 20261114-night, 20261128-postsoak §3); 7.45.314 asked |
| A13 | Wall clock synced (RTC + SNTP) | — | D7 c schedule | ✅ realized (`wanntp.rs`); **local-time offset missing** (G54) |
| A14 | AP and monitor run concurrently: with the AP up and a client associated, WLC_SET_MONITOR (108) = 1 keeps the AP beaconing and serving, and frames arrive on the monitor path | I2 | the window period (operator 2026-11-29: daily if concurrent, else weekly) | ⏳ pending — unknown = weekly |

## 2. Phases

| Phase | Content | Gaps | Gate | Can start |
|---|---|---|---|---|
| **1 Audit** | Metal checks A–J. Record verdicts. Update this register and ADR 0073 *Proven vs pending*. | — | metal-evidence file reviewed by the operator | ✅ requested |
| **2 Capabilities + guard + width** | Radio-port probes → capability registry → manifest tokens. Regulatory guard (pure). Country from signed config / confirmed suggestion, applied AP-down. Verified 80 → 40 → 20 ladder (40 only if A3). | G50, G51 | QEMU `[P-ari-cap]`, `[P-ari-guard]`; metal: country set/readback, ladder readback | guard + registry types now; probes after A1/A5/A8 |
| **3 Telemetry** | Continuous counters, client activity, readback, measurement quality. `chanim` only if A2, `sta_info` only if A6, otherwise modelled inputs labelled `modelled`. | G52 | QEMU `[P-ari-telem]` with recorded counter traces; metal: idle vs load | aggregation now; sources after A2/A6 |
| **4 Decision engine** ✅ *built 2026-11-29* (`os/kernel/hal/src/ari.rs`; host tests in g1, QEMU `[P-ari]`) | Pure `hal::ari` module: scoring (D5), confidence, hysteresis, persistence, dwell, cooldown (D6), profiles (D10), history decay. | G53 | QEMU `[P-ari-decide]`: the decision rows in §3 | ✅ no hardware dependency |
| **5 Execution** | CSA path (if A4) or controlled restart. Verify readback, client recovery, rollback. DFS return after the 30-min non-occupancy period. Hands off to `wifiheal` on a failed rollback. | G55 | QEMU `[P-ari-exec]` with a mock port; metal rows E1–E8 | state machine now; CSA after A4 |
| **6 Scheduling, evidence, Mission Control** | Triggers (D7). Local-time offset config key. `ari_calibration` evidence records. `GET /api/wifi/calibration`, `POST /api/wifi/calibrate`. `/network/wifi` controls + history. | G54, G56 | QEMU + `mc-e2e.sh` + UI suite (g3) | ✅ after phase 4 |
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
| Q18 | Evidence record bounds | ≤ 64 records + monthly summaries; no MAC beyond attribution rules |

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
