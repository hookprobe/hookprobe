# Audit F6: remote peers per NAT mapping, 4 → 8 — 2026-12-11

**Decision.** Operator, 2026-12-11: raise the peers a mapping remembers from 4 to 8. Address-dependent filtering
(RFC 4787 §5) stays; a peer never inherits another peer's mapping; endpoint-independent UDP mapping is not the
default (a separate decision).

**Path.** Pi (Wi-Fi client) → CM5 AP NAT → end0 WAN → upstream host holding ten test addresses (peers 1–10, UDP
port 5201). One client socket (port 6000) sends to peers 1–8. A second socket (port 6001) talks to peer 10 and
asks named peers to send a datagram, unasked, to a given external port.

| Step | main before F6 (`f4txa-17b9ad524`) | F6 (`f6-a70d781f0`) |
| --- | --- | --- |
| A. One socket to 8 peers, immediate echo from each | 8/8, one external port | 8/8, one external port |
| A2. Later, each of the 8 peers sends to the mapping | **4/8** (peers 5–8) | **8/8** |
| B. A host the socket never sent to sends to its mapping | refused | refused |
| C. The first socket's peer 1 sends to the second socket's mapping | refused | refused |
| D. A ninth peer: the oldest (peer 1) | refused | refused |
| D. The ninth peer itself | admitted | admitted |
| D. Peer 2 | refused (already overwritten) | admitted |

Step A passes on both images because each echo follows its request at once; step A2 is the one that shows the
limit (ICE candidates answer later, in any order).

**Cost.** 16 bytes per entry: 96 B × 4096 = 384 KiB of `.bss` (was 320 KiB). The image payload does not grow.
`[P-nat-peers]` (QEMU) repeats steps A2–D on the NAT functions and asserts the entry size.

**Not measured:** a real ICE / WebRTC session; more than one client at once.
