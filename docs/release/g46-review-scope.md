<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# G46 security review: scope (release 1)

The G46 review is the security review that SEC-05 requires (`signoff:g46-security-review`). The operator never waives it
(operator decision 2026-11-11). This file lists what the review must cover. It is not the sign-off: only the operator writes
`docs/release/signoffs/g46-security-review.md`.

| # | Subject | Why it is in scope | Design / code |
|---|---|---|---|
| 1 | ADR 0058 owner-signed configuration, verify-before-apply, A/B store + rollback, owner configuration key enroll/rotate | SEC-05 itself | `docs/design/adr0058-implementation.md` |
| 2 | ADR 0072: FP/SIMD for one granted EL0 server | changes the EL0 excursion entry and exit (accepted 2026-11-30) | `docs/adr/0072-el0-fpsimd-grant.md` |
| 3 | ADR 0074: signed workloads (HQW1) admitted at boot; kind 2 under the boot root, kind 1 under the vendor root (interim: the boot root pair, TC-08) | changes what code runs on the device (accepted 2026-11-30) | `docs/adr/0074-heqk-signed-workload-loader.md`, `hal/src/workload.rs` |
| 4 | S0b: secondary cores started by HBoot `hvc #4`, one stage-2 on every core, `HCR_EL2.TSC` traps EL1 `smc` | the worker-core path that reaches shipping with `smp` | ADR 0060, `arch-aarch64/src/smp.rs`, `hboot` |
| 5 | Model volume p3 + in-place worker load (C2/C2b), when it reaches shipping | a new data path into worker memory | `docs/design/heqk-model-from-emmc-2026-11-30.md` |
| 6 | KR-3 (delegation key, `conductor_sign`, data-plane leases), when proposed | new key use and enforcement path | `os/conductor/KERNEL_REQUESTS.md` |

Items 5 and 6 join the review only when they are proposed for the shipping flavour. Rows 2–4 must be reviewed before
the shipping flavour takes them.
