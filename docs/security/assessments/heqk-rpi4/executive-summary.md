# heqk Pi 4 assessment: executive summary

**Scope.** Defensive assessment of HookProbe's own heqk (CM5 AP image, shipping features): source review from commit `8aa47b83f`, offline host tests, and three short live windows from the Pi 4 against the bench CM5 (2026-12-25 to 2026-12-27), each approved by the operator. The live windows used bench images, not the shipping payload.

**Result.** 14 findings: 2 High, 6 Medium, 6 Low. Nine are fixed on main (both High ones included), four are open (F-02, F-06, F-07, F-13) and one is accepted for now (F-08). One design gap (D-01). No open hypotheses.

**What matters most.**
- **F-01 (High).** HBoot's mailbox proxy checked only the first tag of a request, so the kernel could read or burn OTP through it. Fixed in #2878 (merged); on the CM5 the new boot loader served normal requests; its refusal of bad ones is proven on host and QEMU only.
- **F-03 (High) and F-04 (Medium).** A quarantined or isolated device kept its IPv6 internet and UDP/53 to any host. Fixed in #2874 (merged).
- **F-11 (Medium).** A wired device could take over a connected Wi-Fi station's identity. Fixed in #2875 (merged). Related design note D-01: any quarantined device escapes by changing its MAC, because unlisted devices get full access. The operator chose an opt-in setting.
- **F-02 (Medium, open).** Stored secrets are not tied to the measured kernel: any kernel signed with the boot key can derive the seal keys. Planned with F-13 (a shared, public attestation key on units with blank OTP); needs a boot loader change.
- **F-05 and F-09 (Medium).** One client could cluster the NAT table; long blocked names slipped past rule 126. Fixed in #2884 and #2904 (merged).
- **F-14 (Medium).** Shield covered DNS over IPv4 only, a gap ADR 0052 had deferred. Fixed in #2961 (merged) together with DNS over QUIC and split DNS-over-TCP queries. UDP queries over IPv6, DNS over QUIC and the split queries passed on the CM5 on 2026-12-27.

**How sure.** Each finding was re-read in the source. F-05, F-06, F-08 and F-12 were also reproduced in offline host tests, with evidence hashed in `evidence/README.md`. What was proven on metal is listed below; the rest is source, host or QEMU evidence.

**On metal (2026-12-25 to 2026-12-27).** Live rows on a main build (`5a19b63ab`): the IPv6 quarantine fix (F-03) holds; the F-09 fix keeps a long name's end; the new boot loader serves normal mailbox requests (its refusal of bad requests is proven on host and QEMU only); F-04's outside-DNS half was inconclusive that day and passed on 2026-12-26 (`c4d2d1db9`), together with the split-ClientHello read (H-10), the fragmented-DNS drop (F-10) and DNS over TCP via the AP. On 2026-12-27 (`14a69326c`) DNS over IPv6, DNS over QUIC, split and pipelined DNS over TCP, and TLS to a known DNS-over-HTTPS name (whole and split) were all refused, while ordinary names passed. Details: `metal-results.md`.

**Decisions.** The operator decided on 2026-12-27: new devices restricted until approved, as an opt-in setting (D-01); the login fix (F-06); sealed secrets tied to the approved system, planned first (F-02, F-13); F-08 accepted for now; three quick restarts after crashes, then waits of 1, 5 and at most 15 minutes (F-07). Designs: `design-proposals.md`. Known residual of F-10: out-of-order DNS-over-TCP segments and segments with more than 16 queries are only counted.

Details: `findings.json`, `source-audit.md`, `remediation-plan.md`, `dynamic-test-plan.md`.
