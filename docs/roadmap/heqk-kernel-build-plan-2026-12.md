<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# heqk kernel build plan, December 2026 (phased)

**Owner:** the kernel architect session. **Scope:** kernel build and kernel fixes only (os/kernel, os/build, the
kernel side of tools/ci). Release paperwork, compliance and vendor cases are out of scope unless they block a kernel
step. **Inputs:** the post-soak gap assessment (PS-xx rows), ADRs 0060/0061/0072/0074, the ARI metal runbook.

## Rules for every phase

- **Gate to move on:** every exit criterion below is met, main's `ci-ok` is green, and the alignment checkpoint is
  done: the ARI/Wi-Fi session, the SMP/Conductor session if one is running, and hookprobes on the tracking issue for
  items that touch the Conductor or Neuro. Then the next phase starts without waiting.
- **Shipping discipline until the soak passes:** every PR states the shipping flat payload sha256 (main vs PR).
  Bench work sits behind a bench-only feature listed in `shipping_guard.py`. A shipping change after the soak starts
  means another soak.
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

## Phase 1: pre-soak kernel fixes (target 2026-12-03)

| Item | Owner | Exit |
|---|---|---|
| **G59**: ARI anti-oscillation state and the DFS 30 min non-occupancy restored at boot from AriLog. Fail-safe without a synced clock (NOP active for 30 min, no change for 24 h) | ARI session | QEMU row: radar → reboot → DFS refused until NOP expiry, a rolled-back candidate stays cooled, the 24 h count holds. Operator merge |
| ARI metal runbook (one row per boot, soak items S1–S9) | ARI session | merged |
| Soak candidate: shipping image built from main after G59 | architect | signed image + payload sha recorded |

## Phase 2: metal validation before the soak (2026-12-02 to 12-04)

| Item | Owner | Exit |
|---|---|---|
| ARI rows M10+ / M10− / M9 / clients-active / M6 (two boots) on the bench image | architect (operator: IN1 between rows) | each row's evidence line, written to a metal-evidence doc |
| p3 attended write (USB batch), then [P-model-emmc] + [P-model-ro] + the C3/C4 rows over OTA (smpengine) | operator at the bench, then architect | p3 `--verify` PASS; rows PASS; boot commit inside 15 s |
| **PS-13**: the 33-row separation matrix (Gate-R) on the current image | architect | matrix re-run, every row as expected |

## Phase 3: the 72 h soak (start ~2026-12-04 midday, must span Sunday 2026-12-06 03:00–04:00 local)

- The soak candidate goes in by OTA. No bench changes during the soak.
- Exit: `docs/design/metal-evidence/soak-72h.md` contains `SOAK: PASS`, with ARI S1–S9 met.
- Bench-only kernel work continues in QEMU meanwhile (no shipping bytes change):

| Item | Owner | Exit |
|---|---|---|
| **KR-2 PR-3**: boot admission, kind 2 before the workers and kind 1 after the store mounts, behind `kr2`, with K2 (floor after commit), K3 (timing), K4 (degrade, never STOP) | Conductor session or architect | [P-wl-load] / [P-wl-refuse] / [P-wl-update] green. Align with hookprobes |
| Model phase 2: the `model` upload type (64 KiB chunks), HQMSIG1 hybrid signature | Conductor session or architect | QEMU rows green. Align with hookprobes (model trust, PS-24) |
| **PS-38**: index-panic audit of every network parser | architect | findings filed. Fixes queued for post-soak |

## Phase 4: post-soak kernel fixes (from ~2026-12-07)

These change shipping bytes, so they go in one batch, followed by one re-soak.

| Item | Gap | Owner |
|---|---|---|
| Ingress-scoped "LAN" for `ja4::lan_src` and `behavioral::is_internal` (as done for rules 1/2/3) | PS-14 | architect |
| KR-2 PR-4: the shipping flavour drops the embedded harness and engine (ADR 0074) | PS-22 | Conductor / architect |
| ADR 0072 FP/SIMD grant behind a bench feature, then the metal gates | PS-23 | architect |
| CM5 frame pool gets a free list (ADR 0061 M3), the prerequisite for model unload and ADR 0074 reload | PS-27 | architect |
| GPL-provenance class D drivers rewritten clean (`gem.rs` MSI-X, `rtl8111.rs`, `cyw43.rs` items) | PS-29 | architect |
| BPF / BPF-JIT: `csdb` after bounds checks | PS-30 | architect |
| ARI: the 80→40→20 width step-down (M6 as specified); DFS opt-in as a runtime rule | PS-16 / PS-19 | ARI session |
| eMMC 4/8-bit + HS52 (CMD6) with a provenance record | model note Q3 | architect |
| Autoheal metal holes: the journal across a watchdog reset | PS-36 | architect |
| HBoot field-update path (needs the operator's decision first) | PS-12 | architect, after decision |
| P-256 dudect on CM5; ADR 0067 E2/E5/E6 efficiency items | PS-31 / PS-41 | architect |

## Alignment checkpoints

- **End of each phase:** status to the running sessions, plus a comment on the tracking issue with what moved, what's
  next, and the items that need hookprobes or the operator.
- **hookprobes items:** KR-2 PR-3/PR-4 (harness and engine admission), model phase 2 (`model` upload, signing
  authority, PS-24), ADR 0072 (KR-1), and the frame-pool free list (model unload).
