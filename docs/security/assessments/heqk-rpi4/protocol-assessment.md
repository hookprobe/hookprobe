# heqk Pi 4 assessment: protocol assessment

DNS (Shield), TLS SNI (rule 126), TCP/IP stack behaviour, time sync, login and control-channel handshakes. Origin: source review at `8aa47b83f` plus offline models (state recovery for smoltcp's generator, ClientHello segmentation) and host unit tests.

Generated from `findings.json` (details, repro and regression tests there).

| ID | Severity | Finding | Fix / status |
|---|---|---|---|
| F-09 | Medium | Rule 126 misses a blocked name whose SNI exceeds 64 characters | #2904 (merged as 2d1d6fe57) |
| F-10 | Low | Shield fails open on crafted DNS: fragmented UDP queries and split or pipelined TCP queries | Fix written, not merged: UDP fragments and TCP/53 via the AP; split or pipelined TCP queries stay open |
| F-14 | Medium | Shield does not cover DNS over IPv6 | Open: operator decision |
| F-08 | Low | Mission Control TCP sequence numbers and DNS/DHCP IDs are predictable (smoltcp sPCG32 state recoverable) | No hook in smoltcp 0.13.1 (Rand is crate-private, seeded only at construction): needs a patched dependency or an outside rewrite layer; put to the operator |
| F-06 | Low | The global login-failure budget locks out the owner | Waiting for the operator's choice of fix |

**Open hypotheses:**

- **H-10** Rule 126 never sees the SNI when a ClientHello spans two TCP segments. Strong indication (synthetic model: SNI outside the first 1460-byte segment in about 43-47% of Chrome-like post-quantum ClientHello orders); real-browser confirmation pending

**Notes:**

- **I-02** Plain HTTP serves Mission Control only while the TLS host is not ready.
- **I-04** Time sync is nonce-checked but not authenticated; management DHCP xid comes from cntpct.
- **I-06** Noise IK message-1 replay is a responder-side concern, outside the device.

**Live checks pending:** AC-4, AC-5, AC-8 in `dynamic-test-plan.md`.
