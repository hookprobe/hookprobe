# A-01 owner-exception guardrails on CM5 metal (GF-R3, GF-R5 + guardrails), 2026-11-29

Image `health-33d0039a2` on the bench CM5. Check: `tools/diagnostics/cm5-a01-guardrails-check.sh` — **PASS 9/9**.
Guardrail probes use `dry_run=1` (nothing journaled); R3 adds one real exception and removes it.

| | Request (target `any`) | Result |
|---|---|---|
| G1 | `192.168.200.0/24` (management network) | refused: "the management network is never opened to Wi-Fi clients" |
| G2 | `192.168.200.1` (management gateway) | refused, same reason |
| G3 (**R5**) | `10.100.0.0/24` (holds the device's own WAN address 10.100.0.135) | refused: "the device's own addresses are not reached through an exception" |
| G4 | `10.0.0.0/8` | refused: prefix too broad (any device: /16 or narrower) |
| G5 | `8.8.8.8` | refused: only upstream private networks need an exception |
| G6 | `10.200.0.5:22` | preview accepted |
| R3a | permanent, then a temporary grant on the same scope | both accepted |
| **R3b** | after the temporary grant | the **always** entry is still listed (`expires_in_s: null`) — a temporary grant does not replace it |
| R3c | remove | exceptions back to where they started |

Not covered here: R4 ("too many exceptions" before journaling: filling the table needs dozens of journaled writes)
and R2 (a self-test restoring internal state) — both stay QEMU-proven.
