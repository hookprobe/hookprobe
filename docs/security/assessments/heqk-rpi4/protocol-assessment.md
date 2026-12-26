# heqk Pi 4 assessment: protocol assessment

DNS (Shield), TLS SNI (rule 126), TCP/IP stack behaviour, time sync, login and control-channel handshakes. Origin: source review at `8aa47b83f` plus offline models (state recovery for smoltcp's generator, ClientHello segmentation) and host unit tests.

Generated from `findings.json` (details, repro and regression tests there).

| ID | Severity | Finding | Fix / status |
|---|---|---|---|
| F-09 | Medium | Rule 126 misses a blocked name whose SNI exceeds 64 characters | #2904 (merged as 2d1d6fe57) |
| F-10 | Low | Shield fails open on crafted DNS: fragmented UDP queries and split or pipelined TCP queries | Partly fixed (#2955, merged): UDP fragments, TCP/53 via the AP. Split or pipelined TCP queries stay open |
| F-14 | Medium | Shield does not cover DNS over IPv6 | Open: operator agreed 2026-12-26 to filter IPv6 like IPv4 |
| F-08 | Low | Mission Control TCP sequence numbers and DNS/DHCP IDs are predictable (smoltcp sPCG32 state recoverable) | No hook in smoltcp 0.13.1 (Rand is crate-private, seeded only at construction): needs a patched dependency or an outside rewrite layer; put to the operator |
| F-06 | Low | The global login-failure budget locks out the owner | Waiting for the operator's choice of fix |

**Open hypotheses:**

- **H-10** Rule 126 never sees the SNI when a ClientHello spans two TCP segments. Strong indication (synthetic model: SNI outside the first 1460-byte segment in about 43-47% of Chrome-like post-quantum ClientHello orders); real-browser confirmation pending

**Notes:**

- **I-02** Plain HTTP serves Mission Control only while the TLS host is not ready.
- **I-04** Time sync is nonce-checked but not authenticated; management DHCP xid comes from cntpct.
- **I-06** Noise IK message-1 replay is a responder-side concern, outside the device.

**Live checks pending:** AC-4, AC-5, AC-8 in `dynamic-test-plan.md`.

## Ways around Shield that remain (source, `c4d2d1db9`, 2026-12-26)

Read in source, not run. The operator's aim is that nothing escapes; the last rows cannot be closed without breaking legitimate traffic (ADR 0023).

| # | Path | Today | Can it be closed? |
|---|---|---|---|
| 1 | DNS over IPv6 (UDP/TCP 53, TCP 853) | Not filtered (F-14) | Yes; operator agreed |
| 2 | TCP/53 query split or pipelined | Passes (rest of F-10) | Yes: bounded per-flow buffer, as H-10 does for TLS |
| 3 | Blocked CNAME in a TCP DNS answer | Not checked (`on_reply_frame` is UDP only) | Yes, with the same buffer on replies |
| 4 | DNS over QUIC (UDP 853) | Not refused, not counted; TCP 853 is refused | Yes: refuse under the same `encrypted_dns` setting, IPv4 and IPv6; operator agreed 2026-12-26 |
| 5 | HTTP/3 to a blocked name when DNS was bypassed | Rule 126 reads QUIC only in the bench `quictap` build, observe-only | Yes, after the measurements in ADR 0089 D7; operator decision |
| 6 | Encrypted ClientHello hides the name | Not visible | Partly: the opt-in in ADR 0089 D7.6 (off by default); no such option found in the code |
| 7 | ClientHello out of order, over 2 KiB, or split over several TLS records | Read without its name | Partly: more buffer; low value |
| 8 | DNS over HTTPS to a fixed address | Rule 126 still judges the later TLS connection; the lookup itself is hidden | Not in general: blocking those addresses breaks real sites (ADR 0052 D3) |
| 9 | VPNs, tunnels, private relays, DNS on another port | Not readable | Not in general; per-device policy can restrict a device instead |
