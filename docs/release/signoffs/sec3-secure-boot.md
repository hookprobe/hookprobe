# Sign-off: TC-03, SEC-3 secure-boot fuses

Approved-by: homepods (operator)
Date: 2026-12-24
Decision: Programming the SEC-3 secure-boot fuses is out of scope for this release (operator, first decided 2026-11-09). Accepted risk: the board itself does not check what it boots, so someone with physical access to a unit can start their own software on it. Image and update signatures are still verified by HBoot and heqk, but that does not stop a physical attacker who replaces HBoot.
Evidence: `docs/adr/0056-device-upload-interface.md` (scope table, 2026-11-09); `docs/design/heqk-audit-2026-11-10.md` section 5; `docs/design/g46-adr0058-security-review-2026-12-16.md` F3.

The operator gave this approval in the readiness session on 2026-12-24 ("I approve all three"). The file was written by the
agent from that approval; the operator's own merge of this file is the sign-off (`docs/release/signoffs/README.md`).
