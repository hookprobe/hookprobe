# Sign-off: TC-04, rollback protection anchored in RPMB

Approved-by: homepods (operator)
Date: 2026-12-24
Decision: Risk accepted for this release; RPMB stays deferred until after the MVP. No RPMB key is programmed. Accepted risk: someone who can write a unit's storage directly can put back an older, consistent copy (a later block or revoke disappears, an older signed pack returns), replace the enrolled owner key, or lower the version floors, and the device cannot detect it.
Evidence: `docs/design/heqk-decision-record-otp-rpmb-2026-11-10.md` (D-RPMB); `docs/design/adr0059-implementation.md` (RPMB deferred until after the MVP); `docs/design/g46-adr0058-security-review-2026-12-16.md` F3.

The operator gave this approval in the readiness session on 2026-12-24 ("I approve all three"). The file was written by the
agent from that approval; the operator's own merge of this file is the sign-off (`docs/release/signoffs/README.md`).
