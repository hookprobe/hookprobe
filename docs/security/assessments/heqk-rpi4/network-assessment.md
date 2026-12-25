# heqk Pi 4 assessment: network assessment

Layer 2/3 and the AP datapath: who may send what, as whom, and whether device policy holds on every path. Origin: source review at `8aa47b83f` plus offline host tests; the only on-air activity was the passive capture RC-01 (ICMP/ICMPv6 reachability, see `assessment-log.md`). Nothing active has run against the device.

Generated from `findings.json` (details, repro and regression tests there).

| ID | Severity | Finding | Fix / status |
|---|---|---|---|
| F-03 | High | IPv6 forwarding skips device policy, SOAR isolation and holds | #2874 (merged as 4f02787db) |
| F-04 | Medium | A quarantined device keeps UDP/53 to any destination | #2874 (merged as 4f02787db) |
| F-11 | Medium | A wired LAN host can take over a Wi-Fi station's identity (shared lease table, no port ownership check in shipping) | #2875 (merged as 44b3b9e67) |
| F-05 | Medium | NAT mapping hash can be flooded by one LAN client (unkeyed hash, linear probing) | Open: in the kernel session's fix queue |
| F-12 | Low | A Wi-Fi station can redirect the Mission Control node's traffic for another station by forged ARP | Reported to the kernel session 2026-12-25 |

**Design note D-01.** Device policy is keyed on the MAC and unlisted MACs get full access, so a quarantined device that changes its MAC is free again. The product decision ("new devices restricted until approved") is with the operator.

**Live checks pending:** AC-1, AC-2, AC-3, AC-7 in `dynamic-test-plan.md`.
