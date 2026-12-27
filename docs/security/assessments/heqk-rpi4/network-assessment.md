# heqk Pi 4 assessment: network assessment

Layer 2/3 and the AP datapath: who may send what, as whom, and whether device policy holds on every path. Origin: source review at `8aa47b83f` plus offline host tests; live rows are in `metal-results.md`.

Generated from `findings.json` (details, repro and regression tests there).

| ID | Severity | Finding | Fix / status |
|---|---|---|---|
| F-03 | High | IPv6 forwarding skips device policy, SOAR isolation and holds | #2874 (merged as 4f02787db) |
| F-04 | Medium | A quarantined device keeps UDP/53 to any destination | #2874 (merged as 4f02787db) |
| F-11 | Medium | A wired LAN host can take over a Wi-Fi station's identity (shared lease table, no port ownership check in shipping) | #2875 (merged as 44b3b9e67) |
| F-05 | Medium | NAT mapping hash can be flooded by one LAN client (unkeyed hash, linear probing) | #2884 (merged as be658140a) |
| F-12 | Low | A Wi-Fi station can redirect the Mission Control node's traffic for another station by forged ARP | #2910 (merged as 69d620a42); QEMU only |

**Design note D-01.** Device policy is keyed on the MAC and unlisted MACs get full access, so a quarantined device that changes its MAC is free again. The operator chose an opt-in setting on 2026-12-27; design in `design-proposals.md`.

**Live checks:** AC-1 (F-03) and AC-2 (F-04) passed on the CM5. Not done: AC-7 (F-12, needs a second station), F-05 and F-11. See `metal-results.md`.
