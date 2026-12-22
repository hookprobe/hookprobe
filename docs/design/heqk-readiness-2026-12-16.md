# heqk production readiness — measured audit (2026-12-16)

The number behind the README slider. It is derived from the machine-checked release gate
(`tools/release-gate/items.txt` + `check.py`, 37 items) and the gate-status register
(`docs/design/heqk-gate-status.md`), plus what was run for this audit. No item is credited without a metal-evidence
file, a CI run or a test run named below.

**Kept current:** from this audit on, the score is recomputed every night by `tools/release-gate/score.py`
(weights, labels and the evidence for every ½ credit in `tools/release-gate/score.toml`) from the nightly g2 + g3
logs, in the `readiness` job of `.github/workflows/nightly.yml`. It proposes a pull request on `bot/readiness` only
when the score or an item's credit changes. This file is the dated snapshot the method was built from.

**Corrected 2026-12-21:** the first version said that all 15 unverified items had a metal PASS (five have only QEMU /
e2e evidence), that the DET-01 corpus was not collected (it was, on 2026-11-13; the gate's own text is stale) and that
no blocker needs engineering. No credit or score changes.

## What was run (origin/main `4be7a9ed1`)

| Check | Result |
|---|---|
| `python3 -I tools/release-gate/check.py` (no logs) | **NOT READY** — 4 pass, 1 missing evidence, 15 unverified (no `validate.sh` / mc-e2e log given; five of them, TC-05, TC-06, SEC-03, SEC-04 and DET-02, list only QEMU or e2e evidence in the gate, no metal term), 17 blocked, of 37 |
| heqk QEMU gate in CI (`build-heqk.yml`, runs `os/kernel/validate.sh`) | success on main, 2026-12-16 |
| `nightly.yml` | success on main, 2026-12-16 |
| Host unit tests, pinned nightly-2026-07-20: `cargo test -p hal / boot-abi / sae` | **238 passed, 0 failed** (201 / 28 / 9) |
| `todo!()` / `unimplemented!()` in `os/kernel` | 0 |
| `validate.sh` phase markers | 206 distinct `[P-…]` |
| Metal evidence files (`docs/design/metal-evidence/`) | 179 |

Code spot checks of the historical high-severity rows (`os/kernel/GAP_REGISTER.md`, July) against today's code:
SEC-4 measure→launch TOCTOU — closed (`hboot/src/main.rs:363`, re-hash at destination); SEC-1 / SEC-7 TRNG
liveness — closed (`hboot/src/ak_derive.rs:237`, `hboot/src/attest.rs:127`); DET-2 rule authenticity — closed for
dynamic packs (`kernel/src/rulepack.rs`, `RULES.SIG`); SEC-3 signed boot — **still off** (`os_check=0` in
`os/build/generated/cm5-heqk/bootset/config.txt:37`, release gate TC-03); kernel heap — still a bump allocator
(`kernel/src/heap.rs`), bounded by the per-job arena and the DET-02 reload proof (heap 0 → 0 over 42 reloads).

## Score

Credit per item: **1** = done with metal evidence or a CI / test run; **½** = engineering done, an operator
sign-off or the final run still owed; **0** = blocked or not built.

| Area (weight) | Items (credit) | Score | Weighted |
|---|---|---|---|
| Kernel & datapath stability (35 %) | OTA-01 1, OTA-02 1, REL-01 1, REL-02 1, REL-03 1, REL-04 1, **REL-05 ½** (72 h soak PASS on `cand-23c611eb8`, 2026-11-27; the gate's final soak on the release build is still owed), REL-06 0, REL-07 0, REL-08a ½ (mitigated, heal ladder 51/51), REL-08b 0, REL-09 1, NET-01 1, NET-02 1, NET-03 1 | 11 / 15 = 73.3 % | 25.7 |
| Security & isolation (30 %) | TC-01 0, TC-02 0, TC-03 0, TC-04 0, TC-05 1, TC-06 1, TC-07 1, TC-08 ½, TC-09 ½ (interim domain-separated keys), SEC-01 ½ (work done + metal, scope sign-off), SEC-02 1, SEC-03 1, SEC-04 1, SEC-05 ½ (journey 20/20 metal, G46 review) | 8 / 14 = 57.1 % | 17.1 |
| Detection, testing & CI (15 %) | DET-01 0 (24 h corpus collected and replayed 2026-11-13, 768 false alerts; tuning proposals not all decided), DET-02 1, DET-03 1, QEMU gate green 1, host tests 1, shipping AP loop under QEMU ½ (G0 steps 1–3c of 5) | 4.5 / 6 = 75.0 % | 11.3 |
| Operations & compliance (20 %) | supervisor + autoheal AH-H1…H7 1 (1,000 fault injections, 0 unrecovered), health / recovery APIs 1, per-unit factory provisioning 0 (bench scripts only), CMP-01…05 0 | 2 / 8 = 25.0 % | 5.0 |
| **Total** | | | **59 %** |

Milestones on the slider are fixed 20 % bands: Bring-Up 0–20, Datapath 20–40, Security / IPS 40–60, Hardening
60–80, Production 80–100.

## Remaining production gaps

**Blocker / critical** — each waits first on the operator, the bench or a vendor; some need engineering after that
(REL-08b's metal regression matrix, any DET-01 rule change that is approved).
- TC-01 key custody + reproducible signed release. Accept: `docs/release/signoffs/key-custody` present; release built twice bit-identical.
- TC-02 customer OTP provisioning (factory station). Accept: sign-off `otp-provisioning` + one unit provisioned on the line.
- REL-05 final 72 h soak on the frozen release build. Accept: `docs/design/metal-evidence/soak-72h.md` with the check's PASS line.
- REL-08b CYW43455 PMKID use-after-free + CMP-02 firmware licence. Accept: production firmware from the vendor, REL-08 regression matrix on metal.
- CMP-01 / 03 / 04 / 05 RED + EN 18031, CRA, FCC. Accept: the lab reports + sign-offs named in `tools/release-gate/items.txt`.

**Hardening / security**
- TC-03 secure-boot fuses or a recorded out-of-scope decision (`os_check=0` today). TC-04 RPMB-anchored rollback or accepted risk.
- SEC-05 G46 security review of `docs/design/adr0058-implementation.md` (never waived). SEC-01 scope sign-off.
- TC-08 / TC-09 dedicated workload and model keys (interim: boot root, domain-separated).
- G60 ASID reclaim — fixed in QEMU, CM5 metal pending (`docs/design/heqk-parity-gaps.md`).

**Observability / ops**
- REL-06 thermal in the enclosure; REL-07 client scale (2 bench clients so far); per-unit provisioning tool.
- Pre-soak review rows still open (`docs/design/heqk-presoak-review-2026-11-22.md`): OTA upload stalls the AP loop ~5 s; 32-bit NAT counters wrap; Qsecbit saturation; IOC expiry clock.

**Polish / docs**
- `os/kernel/PRODUCTION_READINESS.md` headline still dated 2026-11-10; `heqk-gate-status.md` says REL-05 done, the release gate says MISSING (different evidence path and "final" wording) — one of them should be reconciled by the operator.
- CI runs no host `cargo test` on `os/kernel`; the 238 tests above pass only when run by hand outside the bare-metal cargo config.
