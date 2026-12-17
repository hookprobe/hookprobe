# Sign-off: SEC-05, G46 security review of owner-signed configuration (ADR 0058)

Approved-by: homepods (operator)
Date: 2026-12-17
Decision: The G46 security review is accepted for release 1 for scope rows 1–4 of `docs/release/g46-review-scope.md`: ADR 0058 owner-signed configuration (verify-before-apply, A/B store + rollback, owner configuration key enroll/rotate), ADR 0072 (FP/SIMD for one granted EL0 server), ADR 0074 (signed workloads admitted at boot) and S0b (secondary cores by HBoot `hvc #4`). Rows 5 (model volume in-place worker load) and 6 (KR-3 delegation key) are not in shipping and are not covered by this sign-off; they join the review when proposed for the shipping flavour.
Evidence: `docs/design/adr0058-implementation.md`; `docs/design/metal-evidence/20261111-batch59-63.md` (config journey 20/20); phases Partstore, Panchor, Pupload.

The operator gave this approval in the kernel session on 2026-12-17 ("accept sign off"). The file was written by the
agent from that approval; the operator's merge of this file is the sign-off (`docs/release/signoffs/README.md`).
