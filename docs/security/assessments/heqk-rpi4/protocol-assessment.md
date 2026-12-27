# heqk Pi 4 assessment: protocol assessment

DNS (Shield), TLS SNI (rule 126), TCP/IP stack behaviour, time sync, login and control-channel handshakes. Origin: source review at `8aa47b83f` plus offline models (state recovery for smoltcp's generator, ClientHello segmentation) and host unit tests.

Generated from `findings.json` (details, repro and regression tests there).

| ID | Severity | Finding | Fix / status |
|---|---|---|---|
| F-09 | Medium | Rule 126 misses a blocked name whose SNI exceeds 64 characters | #2904 (merged as 2d1d6fe57) |
| F-10 | Low | Shield fails open on crafted DNS: fragmented UDP queries and split or pipelined TCP queries | Fixed (#2955, #2961, merged), PASS on metal; counted residuals in `shield.rs` |
| F-14 | Medium | Shield does not cover DNS over IPv6 | Fixed (#2961, merged); UDP/53 and DNS over QUIC PASS on metal |
| F-08 | Low | Mission Control TCP sequence numbers and DNS/DHCP IDs are predictable (smoltcp sPCG32 state recoverable) | No hook in smoltcp 0.13.1 (Rand is crate-private, seeded only at construction): needs a patched dependency or an outside rewrite layer; put to the operator |
| F-06 | Low | The global login-failure budget locks out the owner | Waiting for the operator's choice of fix |

**Open hypotheses:**

- **H-10** (closed) Rule 126 did not see the name when a ClientHello spanned two TCP segments. Fixed in #2956; read and refused by name on metal (`metal-results.md`). A real browser was not tested.

**Notes:**

- **I-02** Plain HTTP serves Mission Control only while the TLS host is not ready.
- **I-04** Time sync is nonce-checked but not authenticated; management DHCP xid comes from cntpct.
- **I-06** Noise IK message-1 replay is a responder-side concern, outside the device.

**Live checks pending:** AC-4, AC-5, AC-8 in `dynamic-test-plan.md`.

## Ways around Shield that remain (source, `0f70b6058`, 2026-12-27)

Read in source; what was run on the CM5 is in `metal-results.md`. The operator's aim is that nothing escapes; the last rows cannot be closed without breaking legitimate traffic (ADR 0023).

| # | Path | Today | Can it be closed? |
|---|---|---|---|
| 1 | DNS over IPv6 (UDP/TCP 53, TCP 853) | Closed by #2961 (F-14) | Done |
| 2 | TCP/53 query split or pipelined | Closed by #2961, except out-of-order segments and very many questions in one segment, which are counted | Yes: refuse those too; operator decision |
| 3 | Blocked CNAME in a TCP DNS answer | Closed by #2973 (0f70b6058): the client's connection is reset. An answer padded past one segment is only counted | Follow-up: judge the CNAMEs in the first segment |
| 4 | DNS over QUIC (UDP 853) | Closed by #2961: refused under `encrypted_dns=block`, like TCP 853 | Done |
| 5 | HTTP/3 to a blocked name when DNS was bypassed | Rule 126 reads QUIC only in the bench `quictap` build, observe-only | Yes, after the measurements in ADR 0089 D7; operator decision |
| 6 | Encrypted ClientHello hides the name | Not visible | Partly: the opt-in in ADR 0089 D7.6 (off by default); no such option found in the code |
| 7 | ClientHello out of order, over 2 KiB, or split over several TLS records | Read without its name | Partly: more buffer; low value |
| 8 | DNS over HTTPS | Known resolver names: NXDOMAIN, and TLS to them refused under `encrypted_dns=block` (#2973). A resolver with an unknown name or reached by address alone is not seen; rule 126 still judges the later TLS connection | Not in general: blocking addresses breaks real sites (ADR 0052 D3) |
| 9 | VPNs, tunnels, private relays, DNS on another port | Not readable | Not in general; per-device policy can restrict a device instead |
