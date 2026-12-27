# heqk Pi 4 assessment: executive summary

**Scope.** Defensive assessment of HookProbe's own heqk (CM5 AP image, shipping features), done from source at commit `8aa47b83f`, offline host tests, and one passive capture from the Pi 4 workstation. No active test reached the live device: the plan's live stages wait for the end of the REL-06 run and operator approval, and the bench CM5 has been down since 2026-12-24 23:58Z for an unrelated reason.

**Result.** 14 findings: 2 High, 6 Medium, 6 Low; 3 open hypotheses; 6 informational notes; 1 design note. All were reported to the kernel session as found.

**What matters most.**
- **F-01 (High).** HBoot's mailbox proxy checked only the first tag of a request, so the kernel could read or burn OTP through it. Fixed in #2878 (merged); the CM5 check of the new boot loader is still owed.
- **F-03 (High) and F-04 (Medium).** A quarantined or isolated device kept its IPv6 internet and UDP/53 to any host. Fixed in #2874 (merged).
- **F-11 (Medium).** A wired device could take over a connected Wi-Fi station's identity. Fixed in #2875 (merged). Related design note D-01: any quarantined device escapes by changing its MAC, because unlisted devices get full access. That is a product decision for the operator.
- **F-02, F-05, F-09 (Medium).** Seal keys are not bound to the measured kernel; one client can cluster the NAT table; long blocked names slip past rule 126.
- **F-14 (Medium).** Shield covered DNS over IPv4 only, a gap ADR 0052 had deferred. Fixed in #2961 (merged) together with DNS over QUIC and split DNS-over-TCP queries. UDP queries over IPv6, DNS over QUIC and the split queries passed on the CM5 on 2026-12-27.

**How sure.** Each finding was re-read in the source. F-05, F-06, F-08 and F-12 were also reproduced in offline host tests, with evidence hashed in `evidence/README.md`. What was proven on metal is listed below; the rest is source, host or QEMU evidence.

**On metal (2026-12-25 to 2026-12-27).** Live rows on a main build (`5a19b63ab`): the IPv6 quarantine fix (F-03) holds; the F-09 fix keeps a long name's end; the new boot loader serves normal mailbox requests (its refusal of bad requests is proven on host and QEMU only); F-04's outside-DNS half was inconclusive that day and passed on 2026-12-26 (`c4d2d1db9`), together with the split-ClientHello read (H-10), the fragmented-DNS drop (F-10) and DNS over TCP via the AP. On 2026-12-27 (`14a69326c`) DNS over IPv6, DNS over QUIC, split and pipelined DNS over TCP, and TLS to a known DNS-over-HTTPS name (whole and split) were all refused, while ordinary names passed. Details: `metal-results.md`.

**Decisions.** The operator decided on 2026-12-27: new devices restricted until approved, as an opt-in setting (D-01); the login fix (F-06); sealed secrets tied to the approved system, planned first (F-02, F-13); F-08 accepted for now; three quick restarts after crashes, then waits of 1, 5 and at most 15 minutes (F-07). Designs: `design-proposals.md`.

Details: `findings.json`, `source-audit.md`, `remediation-plan.md`, `dynamic-test-plan.md`.
