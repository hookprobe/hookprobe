<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0073 — Adaptive Radio Intelligence (ARI): the heqk Wi-Fi AP adapts to its RF environment within verified limits

**Status:** 🟡 **Proposed (2026-11-29).** Direction set by the operator on 2026-11-29 (the ARI brief). Phase 1
(firmware capability audit on the CM5) was requested from the heqk session the same day and **approved by the
operator** (A–J + I2). No firmware-dependent ARI code is written until its assumption has a metal verdict; the
radio-free core (`hal::ari`: guard, country authority, scoring, anti-oscillation, execution state machine, window)
needs none and is built. **Operator decisions 2026-11-29** (decision register): the DFS default follows the working
firmware (D4); the window follows the radio — daily with AP+monitor concurrency, else weekly (D7 c); every phase
aligns with how the kernel AP loop and the firmware actually behave (D2). Clauses are tagged **[realized]**,
**[partial]** or **[vision]** (the ADR 0043/0044/0047 discipline).
**Deciders:** operator (ratification, D4 regulatory authority, DFS default, the schedule default, each phase's
metal gate); os-architect (D1, D2, D6); security-auditor (D4, D8); verification-engineer (the test matrix).
**Relates to:** ADR 0065 (the Wi-Fi driver leaves the kernel; ACS / DFS policy moves to EL0 — ARI is that policy),
ADR 0054 (AP credential), ADR 0058 (signed `wifi` upload), ADR 0023 (observe by default; a legitimate client
must always pass), ADR 0003 (bounded retention), ADR 0034 (the legacy Linux-tier calibration design, prior art
only), ADR 0042 (retired; its "DFS impossible on this chip" premise is contradicted by heqk metal evidence, see
*Context*). Plan, test matrix and assumption register: `docs/design/heqk-ari-plan-2026-11-29.md`.
Gaps: G50–G57 in `docs/design/heqk-parity-gaps.md`.

## Context

The audit of 2026-11-29 (code on `main` at `15d3a9435`, confirmed by the heqk session) found:

- **Channel choice happens only when the AP starts** **[realized]**. One escan, then `hal::acs_choose_dfs`
  (`os/kernel/hal/src/lib.rs:153-261`) scores each candidate as peak 1x1 PHY ÷ (1 + strong co-channel
  networks ≥ −82 dBm). This is a model of airtime, not a measurement. Metal 2026-11-28: 6 neighbours → 36/80.
- **Width is binary**: 80 MHz on 36–48, else 20 MHz. 40 MHz is never chosen. The only fallback is a 20 MHz
  legacy chanspec when the `chanspec` iovar is refused (`arch-aarch64/src/cyw43.rs:3382-3601`). The running
  readback is counted and logged, never acted on (`kernel/src/main.rs:5604-5613`).
- **The country is hardcoded `RO`** in NVRAM and at runtime (`cyw43.rs:610-619, 2984`, `main.rs:3208`).
- **DFS is a build opt-in** (`HEQK_AP_DFS=1`): radar=1 must read back (PR #1625), the firmware runs CAC, and
  `hal::DfsWatch` falls back to non-DFS on radar or CAC failure. It never returns to DFS. Metal 2026-11-14:
  52/80, CAC ≈ 60 s, client rejoined in ≈ 56 s (`docs/design/metal-evidence/20261114-night.md`). This
  contradicts retired ADR 0042 and the `channel=` comment in `kernel/src/wificfg.rs` ("DFS channels fail on
  this firmware") — flagged as G57, not resolved here.
- **No monitor mode, no survey while the AP runs, no scheduled recalibration, no CSA.** A channel change is a
  full AP restart (`main.rs:4691-4711`); a config channel change needs a reboot (`kernel/src/wifilive.rs`).
  Clients rejoin because SSID/PSK do not change; station state (incl. SAE) is lost.
- **Mission Control** shows channel and width read-only (`/api/network`); no controls, no calibration record.
- The legacy tiers had a 03:00/04:00 optimizer (ADR 0034 D24–D33, v1 Fortress/Guardian timers). None of them
  checked for active clients, used width-preserving CSA, or measured airtime on this chip.

The CYW43455 is **one 1x1 FullMAC radio**: the firmware owns beacons, probe responses, CAC and radar. It cannot
beacon and monitor at once, true monitor mode on it historically needs Nexmon (barred), and its capability
string (`ap sta wme 802.11d 802.11h rm cqa cac …`) has already been wrong once (no `sup` token, P10). So ARI
must be built on **readbacks, not claims**.

## Decision

### D1 — ARI is an adaptive policy over verified capabilities, not a fixed optimizer **[vision]**

ARI continuously chooses `(country-constrained channel, width)` for the AP from measured evidence, and may
change it only through a verified, reversible action. It is not "pick the emptiest channel at 03:00"; the
scheduled run is one of five triggers (D7).

### D2 — Layering: the kernel reports and executes; policy lives in EL0 **[vision]**

| Layer | Owns | Never does |
|---|---|---|
| **Kernel / HAL radio port** (today `cyw43.rs`; after ADR 0065, `el0-wifi`) | radio operations (`set_chanspec`, `ap_restart`, `csa`, `scan_passive`, `set_country` while down), capability probes, **verified readback** of the operating chanspec / country / radar state, raw counters | scoring, scheduling, deciding |
| **ARI policy server** (EL0, a pure `no_std` crate `ari` + a thin server) | capability registry, regulatory guard, telemetry aggregation, scoring, hysteresis, history, scheduling, execution state machine, evidence | touching SDIO, registers or keys |
| **Mission Control** | intent (profile, schedule, allow-DFS, max width, country confirmation), evidence views | issuing radio commands directly |

The `ari` crate is pure and host-testable (the `hal::DfsWatch` / `wifiheal` pattern): every decision is a
function of `(capabilities, constraints, observations, history, intent, now)`. Until ADR 0065's split lands, the
ARI server runs as an EL0 excursion and calls the radio port through a narrow capability-checked interface; it
is **not** compiled into the AP loop in EL1. *(Open question for the operator: block ARI phases 4–6 on ADR 0065
step completion, or use the interim EL0 excursion.)* **Interim agreed with the heqk session (2026-11-29):** the
pure, allocation-free, O(candidates) `hal::ari` runs in the AP loop at 1 Hz **behind a feature flag** until ADR 0065's
control split lands, then moves to the `el0-wifi` control server; the radio operations (`ap_move`, `ap_csa`, escan)
stay in the port either way. The operator may still require the EL0 excursion first.

### D3 — Capability registry from metal readbacks **[vision]**

At radio bring-up, the radio port probes each feature and records `Supported{version} | Unsupported{err} |
Misbehaves{why}` — never inferred from the `cap` string. ARI features that depend on a probe are disabled when
it is not `Supported`. Registry entries are published as Platform Manifest capability tokens
(`wifi_bw40`, `wifi_csa`, `wifi_chanim`, `wifi_sta_counters`, `wifi_passive_scan_live`, `wifi_dfs_ap`) so
Mission Control greys-with-reason (capabilities, not branches). The probe list and the gap each one unblocks are
the plan's assumption register (A1–A12).

### D4 — Regulatory compliance and hardware limits are immutable constraints **[vision]**

- The **regulatory guard** filters every candidate before scoring: the firmware's `chanspecs` list for the
  confirmed country, the width the registry verified, DFS only if `allow_dfs` **and** radar reads back 1,
  weather channels 120–128 excluded unless the operator enables them.
- **Country authority** (highest first): operator-signed config → operator confirmation in Mission Control of a
  suggestion → last confirmed country. **GeoIP (offline DB of the WAN exit), cellular MCC or timezone may only
  produce a suggestion**; a suggestion never changes the country. With no confirmed country, the device keeps
  the image default (today `RO`) and Mission Control says so.
- A country change is applied only with the AP down and is followed by a full recalibration (D7).
- **DFS default (operator, 2026-11-29): follow the working firmware.** With no explicit operator setting, DFS is
  permitted exactly when this firmware verified radar detection (radar=1 read back at AP start, PR #1625); an
  operator setting wins either way (`hal::ari::dfs_default`). The guard re-checks `radar_on` every AP start, so a
  firmware that stops confirming radar (e.g. a new blob) loses DFS without a code change.
- No AI model, profile, history or schedule can widen these constraints. The AI planner (CLAUDE.md, AEGIS) may
  explain or propose; the guard is deterministic and sits in front of the executor.

### D5 — Scoring: deterministic, measured, quality-weighted **[vision]**

Each candidate gets `expected_goodput = verified_phy(width) × available_airtime × link_quality ×
stability_prior − switch_cost`, where:

- `available_airtime` comes from `chanim_stats` busy time **if A2 passes**; otherwise from the existing
  neighbour-RSSI model, flagged `quality: modelled`.
- `link_quality` uses per-station retries / tx failures / rate from `sta_info` / `counters` if A6 passes, plus
  the AP loop's own counters (queue drops, `wifi_tx_fail`, credit stalls), which exist today.
- `stability_prior` comes from history: each `(chanspec, width)` keeps outcomes (held / drifted / radar / client
  recovery time), decayed over 30 days.
- `switch_cost` includes the expected client outage (A11) and CAC (≈ 60 s for DFS).
- Every input carries a **measurement quality** (sample count, age, source: measured / modelled). Low-quality
  inputs widen the confidence interval and so raise the bar in D6.

### D6 — Anti-oscillation **[vision]**

A change is proposed only if all hold:

1. the candidate's lower confidence bound beats the current channel's upper bound by `min_improvement`
   (profile default 25 %);
2. the advantage persisted across `persistence` consecutive evaluations (default 3) spanning ≥ 30 min;
3. the current channel has been held ≥ `min_dwell` (default 24 h), except on degradation (D7 b) or regulatory
   change;
4. at most `max_changes_per_day` (default 1) and none in a `cooldown` after a rollback (default 72 h for that
   candidate).

### D7 — Triggers **[vision]**

a. **Continuous observation**: always-on, zero-disruption telemetry (counters, readback, client activity).
b. **Opportunistic adaptation**: on sustained degradation of the current channel (e.g. busy-time or retry rate
   above the profile threshold for ≥ 15 min) and only when client activity is below the profile's idle
   threshold. Uses CSA only.
c. **Scheduled calibration** (deeper assessment of the top candidates). **The default period follows the radio
   (operator, 2026-11-29):** **daily** 03:00 local when AP and monitor provably run concurrently on this radio
   (probe A14: assessment costs the AP nothing), **weekly** Sunday 03:00 local when they cannot or it is unproven
   (every deep assessment takes the AP off-channel). Jittered inside the window, **skipped (not run late) if
   missed or if clients are active** (`hal::ari::Schedule::for_radio`, `window_due`). Needs a local-time offset in
   config (heqk keeps UTC; G54).
d. **Regulatory change**: after a confirmed country change (AP already down).
e. **Operator-triggered**: "Calibrate now" in Mission Control, owner-authenticated and journaled. Shows the
   expected outage first.

### D8 — Safe execution, recovery and rollback **[vision]**

1. Snapshot the last-known-good `(country, chanspec, width)`.
2. If `wifi_csa` is verified (A4) and the move is non-DFS → non-DFS: CSA with count ≥ 5 beacons. Otherwise do a
   controlled AP restart, only inside an idle window or a scheduled or operator-triggered run.
3. Verify: the operating chanspec reads back equal (80 MHz: the same block, per ADR 0034 D47); radar=1 if DFS;
   the AP is serve-ready; no chanspec-fail storm for the settle period.
4. Verify client recovery: ≥ the profile's fraction (default 80 %) of the stations seen before the change
   re-associate and get a lease within the recovery budget (A11, default 120 s non-DFS, CAC + 120 s DFS).
5. On any failure, **roll back** to the snapshot. Mark the candidate failed (history, cooldown), and record it. A
   failed rollback falls to the existing `wifiheal` ladder (bounce → firmware reload → reboot-once → degrade).
6. If the Wi-Fi self-heal ladder acts during a move (classifier not Healthy, or the firmware halt counter moved),
   the move **yields**: the failure is recorded and the ladder owns the radio — no rollback on top of a heal
   (`ExecAct::Yield`).
7. After a radar fallback, DFS may be retried by (c) or (e) no sooner than the 30-minute non-occupancy period.
8. No rapid churn: at most one change per execution, and never more than one candidate tried per run (the
   legacy wedge lesson).

### D9 — Persistent evidence **[vision]**

Each evaluation writes a bounded `ari_calibration` record:
- trigger
- observations, with quality
- candidate scores
- constraints applied
- the decision, and the reason for "keep"
- the executed action and the firmware readback
- client recovery
- the rollback result

It goes into the evidence log (sealed, ADR 0066 path) and the evidence graph (`Device → Interface → Radio →
Calibration`). Retention is bounded (last 64 records plus monthly summaries). Mission Control `/network/wifi`
shows the current choice, its reason and the history. `GET /api/wifi/calibration` and `POST /api/wifi/calibrate`
(owner) are added. No station MAC is kept beyond the existing device-attribution rules.

### D10 — Profiles are starting points **[vision]**

| Profile | min_improvement | min_dwell | schedule | allow_dfs default | idle threshold |
|---|---|---|---|---|---|
| residential | 25 % | 24 h | from the radio (D7 c) | firmware (D4) | ≤ 1 active client |
| enterprise | 35 % | 72 h | from the radio, operator-set time | firmware (D4) | 0 active clients |
| mobile / SASE edge | 20 % | 1 h | on regulatory change + opportunistic | firmware (D4) | ≤ 1 active client |
| SASE PoP | 40 % | 7 d | operator-triggered only | firmware (D4) | 0 active clients |

Every parameter can be overridden by intent. Overrides pass through the D4 guard like everything else.

## Consequences

- The kernel gains small, verifiable radio operations and probes. The intelligence stays out of EL1 (ADR 0065).
- Until A2 / A6 pass, ARI's congestion input stays the existing model, and Mission Control labels it
  `modelled`. ARI does not claim measured airtime it does not have.
- Without A4 (CSA), every move costs clients a re-association, so moves are confined to idle windows.
- Country handling changes from a hardcoded value to an operator-confirmed one. A box with no confirmation
  behaves exactly as today.
- Production-ready only after the plan's Phase 7 metal matrix shows repeatable decisions, correct regulatory
  behaviour, stable client recovery and a successful rollback, across a soak.

## Proven vs pending

| Claim | State |
|---|---|
| Boot-time ACS (model-based), 36/80 on metal | ✅ realized |
| DFS AP with radar=1 readback + CAC + fallback | ✅ realized (build opt-in) |
| Country from config / confirmation | ✅ signed `country=` applied at boot, metal-proven 2026-11-30 (DE: read back, 66 chanspecs, AP on 36/80, `/api/network` applied:true) (G50); operator confirmation of a suggestion is not built |
| 40 MHz, verified width ladder | 🟡 A3 / A5 ✅ on metal (40 MHz reads back exact, `bw_cap` 5 GHz 0x7); candidates from the list × `bw_cap` built (`enumerate_candidates`); radio wiring open (G51) |
| Measured airtime (`chanim_stats`) | ❌ **unsupported on 7.45.265** (−23): airtime stays modelled (`modelled_cand`); re-test on 7.45.314 (G52) |
| CSA on this firmware | ⚠️ **same-block primary moves only** (client kept, ≤ 0.71 s); a width/centre change drops clients ~11 s → `csa_safe`; everything else is a controlled restart (WPA3 back in 5.5 s) (G55) |
| Pure core: guard, country authority, scoring, anti-oscillation, exec state machine, window | ✅ built — `hal::ari`, host tests + QEMU `[P-ari]` (G53; G50 / G54 / G55 pure parts) |
| DFS default + window period follow the firmware / radio | ✅ decided (operator 2026-11-29), encoded in `hal::ari` |
| AP + monitor concurrency (decides daily vs weekly) | ❌ **not concurrent**: monitor=1 on a serving AP traps 7.45.265 → **weekly window**; never set monitor on a serving AP |
| Phase 1 capability audit A–J + I2 | ✅ done on metal, stock 7.45.265 — `docs/design/metal-evidence/20261129-ari-capability-audit.md` (PR #1712) |
| Passive off-channel scan while serving | ✅ on LISTED chanspecs (114 ms / 110 ms dwell, client ≤ 0.6 s); `scan_plan` restricts to the list, budget 8 |
| Radio port: `ap_move!`, `ap_csa`, non-blocking escan, `sta_link` | ✅ built + metal-checked by the heqk session (#1715, #1722) |
| ARI driver + AP-loop arm (window → scan → evaluate → move / CSA → verify → commit / rollback / yield) | 🟡 built, QEMU `[P-aridrv]`; feature `ari` off by default. **Metal:** operator-triggered M8 passed (44/20 → 36/80 by restart, clients back 12 s; DFS only in a quiet window), plus the M1 keep — `docs/design/metal-evidence/20261129-ari-driver-metal.md`. Pending: M6 / M9 / M10 / M12 |
| Evidence store, API, UI | ✅ `CalLog`, `/api/wifi/calibration`, `POST /api/wifi/calibrate`, the Mission Control "Channel calibration" card (#1720 / #1724 / #1725); local-time offset from WIFI.TXT `utc_offset=` (#1737) |

| Radio facts in the manifest | ✅ `/api/capabilities` grants `wifi_bw80` / `wifi_bw40` / `wifi_csa` / `wifi_dfs_ap` / `wifi_calibration` and denies `wifi_monitor` / `wifi_airtime` with the measured reason, keyed on the firmware `ver` banner (#1747 / #1755) |
| Client activity | ✅ per-station counters (`sta_link` `idle_s` ≤ 30 s; ≤ 8 reads per 10 s, never during a scan or a heal); the RX-rate proxy only as fallback (#1749). Metal check pending |
| Calibration history across reboots | ✅ the AriLog DataVolume region (#1763) + 44-byte `CalRecord` packing and restore at driver install (#1764); **metal 2026-11-30**: 0 → a committed move → reboot → "1 record(s) restored", and `/api/wifi/calibration` serves it intact after the reboot (G56) |
