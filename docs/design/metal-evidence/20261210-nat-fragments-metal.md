# Audit F4: IPv4 fragments through the NAT — 2026-12-10

**Path:** Pi (Wi-Fi client) → CM5 AP NAT → end0 WAN → upstream host (UDP echo server on a test address).
Datagrams over the MTU are fragmented in both directions. 20 datagrams per size, each compared byte for byte.

| Row | main (no F4) | F4 | F4 + transmit fix (#2278) |
| --- | --- | --- | --- |
| UDP echo 1400 B (control) | 20/20 | 20/20 | 20/20 |
| UDP echo 1473 B | 0/20 | 7/20 | 20/20 |
| UDP echo 3000 B | 0/20 | 12/20 | 20/20 |
| UDP echo 8000 B | 0/20 | 12/20 | 20/20 |
| UDP echo 20000 B | 0/20 | 10/20 | 20/20 |
| `ping -s 3000` | 100 % loss | 10/10, RTT 5 ms or about 200 ms | 10/10, RTT 4.2 / 5.9 / 10.3 ms |

Counters after the last column's row (`/api/health` → `inspection`): `frag_fwd` 1060 (exactly the expected
number of later fragments), `frag_drop` 0, `out_frag_drop` 0. NAT `out_drop` 0. `[BOOTSTACK] used 119 of 512 KiB`.

**The middle column** is F4 alone. The AP forwarded every fragment there too (`frag_fwd` 1060, no drops); the
losses came from a separate fault in the asynchronous GEM transmit path, which held the last frame of a burst
until the next send (see `20261210-gem-async-tx-tail-metal.md`). A fragmented datagram always ends in such a
frame, so the echo client's 2 s timeout expired.

**Not covered on metal:** TCP fragments, overlapping, out-of-order and orphan fragments (refused and counted);
these are rows of the QEMU self-test `[P-nat-frag]`.
