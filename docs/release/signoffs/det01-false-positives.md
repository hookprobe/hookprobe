# Sign-off: DET-01, household false-positive rate

Approved-by: homepods (operator)
Date: 2026-12-24
Decision: The measured false-positive rate is accepted for this release: 77 alerts in 24 h (768 on 2026-11-13), 0 frames dropped in the main detection pass. Accepted with these limits: one household, one day, headers only, so the DNS, TLS / JA4 and other content rules were not measured. Rule 116 gets no Private Relay exemption and rule 127 is not changed.
Evidence: `docs/design/det01-home-24h-remeasured-2026-12-22.md` (kernel `bc1bad342`).

The operator gave this approval in the readiness session on 2026-12-24 ("I approve all three"). The file was written by the
agent from that approval; the operator's own merge of this file is the sign-off (`docs/release/signoffs/README.md`).
