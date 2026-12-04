<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# heqk kernel build plan, December 2026 (phased)

**Owner:** the kernel architect session. **Scope:** kernel build and kernel fixes only (os/kernel, os/build, the
kernel side of tools/ci). Release paperwork, compliance and vendor cases are out of scope unless they block a kernel
step. **Inputs:** the post-soak gap assessment (PS-xx rows), ADRs 0060/0061/0072/0074, the ARI metal runbook.

## Rules for every phase

- **Gate to move on:** every exit criterion below is met, main's `ci-ok` is green, and the alignment checkpoint is
  done: the ARI/Wi-Fi session, the SMP/Conductor session if one is running, and hookprobes on the tracking issue for
  items that touch the Conductor or Neuro. Then the next phase starts without waiting.
- **Shipping discipline:** every PR states the shipping flat payload sha256 (main vs PR). Bench work sits behind a
  bench-only feature listed in `shipping_guard.py`. An intended shipping change is explained in the PR.
- **Soak:** the 72 h soak is done (2026-11-24..27, operator 2026-12-01). This plan has no re-soak phase.
- **Merges:** never over a red `ci-ok`, never `--admin`. Shipping, signing, ADR and release-gate PRs are merged by
  the operator.
- **Host:** every build, QEMU run, clippy run and mc-e2e goes under `flock /run/user/1000/heqk-heavy.lock`.
- **Metal:** OTA runs with the operator's go. Relays and rpiboot only as plain steps the operator dictates.

## Phase 0: stabilise main (2026-12-01)

| Item | Owner | Exit |
|---|---|---|
| #1807 KR-2 PR-2 (store types, behind `kr2`) rebased and merged | ARI session | merged, `ci-ok` green, shipping sha unchanged |
| main CI after #1808/#1810/#1812 | architect | `ci-ok` and the QEMU gate green on main |
| M10 bench image from main (`wpa3,ari,wifi-diag`), cross-checked against an independent build | architect + ARI | code identity shown (payload or masked disassembly) |

## Phase 1: kernel fixes first (target 2026-12-03)

| Item | Owner | Exit |
|---|---|---|
| **G59**: ARI anti-oscillation state and the DFS 30 min non-occupancy restored at boot from AriLog. Fail-safe without a synced clock (NOP active for 30 min, no change for 24 h) | ARI session | QEMU row: radar → reboot → DFS refused until NOP expiry, a rolled-back candidate stays cooled, the 24 h count holds. Operator merge |
| ARI metal runbook (one row per boot; long-run checks S1–S9) | ARI session | merged |

## Phase 2: metal validation (from 2026-12-02)

| Item | Owner | Exit |
|---|---|---|
| ARI rows M10+ / M10− / M9 / clients-active / M6 (two boots) on the bench image | architect (operator: IN1 between rows) | each row's evidence line, written to a metal-evidence doc |
| p3 attended write (USB batch), then [P-model-emmc] + [P-model-ro] + the C3/C4 rows over OTA (smpengine) | operator at the bench, then architect | p3 `--verify` PASS; rows PASS; boot commit inside 15 s |
| **PS-13**: the 33-row separation matrix (Gate-R) on the current image | architect | matrix re-run, every row as expected — **done 2026-12-03 (#1922, #1925, #1926):** `GATE-R[ap]: PASS`, 31/31 heqk-owned rows in one run, L5/L6 off-device; `docs/design/metal-evidence/20261203-gate-r-ap-full.md` |

## Phase 3: bench-only kernel work (QEMU first, no shipping bytes change)

| Item | Owner | Exit |
|---|---|---|
| **KR-2 PR-3**: boot admission, kind 2 before the workers and kind 1 after the store mounts, behind `kr2`, with K2 (floor after commit), K3 (timing), K4 (degrade, never STOP) | Conductor session or architect | [P-wl-load] / [P-wl-refuse] / [P-wl-update] green. Align with hookprobes |
| Model phase 2: the `model` upload type (64 KiB chunks), HQMSIG1 hybrid signature | Conductor session or architect | QEMU rows green. Align with hookprobes (model trust, PS-24) |
| **PS-38**: index-panic audit of every network parser | architect | **done 2026-12-03 (PR ps38-parser-sweep):** host sweep `hal/src/fuzzsweep*.rs` (32 parsers in hal, kernel and arch, seeded positive controls, 2M mutations each locally, 40k in CI g1) found no panic on peer bytes; 3 implicit caller contracts made local (`apcore::client4` length, `reject4/6` and `ip6lan` output-buffer floors). Complements the QEMU `[P-fuzz]` |

## Phase 4: shipping kernel fixes

These change shipping bytes. They go in as reviewed batches, with the shipping payload sha explained in each PR.

| Item | Gap | Owner |
|---|---|---|
| Ingress-scoped "LAN" for `ja4::lan_src` and `behavioral::is_internal` (as done for rules 1/2/3) | PS-14 | architect |
| KR-2 PR-4: the shipping flavour drops the embedded harness and engine (ADR 0074) | PS-22 | Conductor / architect |
| ADR 0072 FP/SIMD grant behind a bench feature, then the metal gates | PS-23 | architect — **done 2026-12-03 (#1927, #1935):** every metal gate PASS in one boot; `docs/design/metal-evidence/20261203-fpgrant-metal.md` |
| CM5 frame pool gets a free list (ADR 0061 M3), the prerequisite for model unload and ADR 0074 reload | PS-27 | architect — **done 2026-12-03 (#1854, #1928):** `[P-frame-free]` + `[P-asid-reclaim]` PASS on CM5 (bench `framefree`); `docs/design/metal-evidence/20261203-framefree-wdtest-metal.md` |
| GPL-provenance class D drivers rewritten clean (`gem.rs` MSI-X, `rtl8111.rs`, `cyw43.rs` items) | PS-29 | architect |
| BPF / BPF-JIT: `csdb` after bounds checks | PS-30 | architect — **done (#1924)** |
| ARI: the 80→40→20 width step-down (M6 as specified); DFS opt-in as a runtime rule | PS-16 / PS-19 | ARI session |
| eMMC 4/8-bit + HS52 (CMD6) with a provenance record | model note Q3 | architect — in progress: the bus ladder with a data-compare verify and a withheld confirm (#1937, #1942); root cause fixed (#1949: SDHCI CAPS 8-bit base clock); 8-bit HS52 verified on metal, 41.6 MB/s; main's eMMC clock choice is the operator's |
| Autoheal metal holes: the journal across a watchdog reset | PS-36 | architect — **done 2026-12-03 (#1928):** watchdog reset recognised on CM5 (DTB rsts + planned record); `docs/design/metal-evidence/20261203-framefree-wdtest-metal.md` |
| HBoot field-update path (needs the operator's decision first) | PS-12 | architect, after decision |
| P-256 dudect on CM5; ADR 0067 E2/E5/E6 efficiency items | PS-31 / PS-41 | architect — **PS-31 done 2026-12-03 (#1938, metal PASS):** max\|t\| pwe_hnp 0.87, derive_pt 1.74, commit 1.04 (< 4.5), leaky control 76.08 (> 4.5); evidence `docs/design/metal-evidence/20261203-ct-sae-metal.md`. **PS-41 2026-12-04:** E5 done (#1953/#1955, metal 8/8); E2 done as bench `gem-async-tx` (#1956, metal 80 % less ns per frame); E6 already met on the AP image (512 RX, `gem-deep-rx`), the EL0 multi-page grant deferred with the sensor image. |

## Alignment checkpoints

- **End of each phase:** status to the running sessions, plus a comment on the tracking issue with what moved, what's
  next, and the items that need hookprobes or the operator.
- **hookprobes items:** KR-2 PR-3/PR-4 (harness and engine admission), model phase 2 (`model` upload, signing
  authority, PS-24), ADR 0072 (KR-1), and the frame-pool free list (model unload).
