<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Rule 135: a packet flood toward one LAN host (Neuro doc 94 R-M8), 2026-12-08

**Asked by:** Neuro doc 94 §10.5 R-M8, through the Conductor. On CICIoT2023 these LAN-internal floods passed with no
alert:
- ICMP flood and ICMP fragmentation;
- UDP fragmentation (non-first fragments);
- RST-FIN, PSH-ACK and ACK-fragment floods;
- GRE floods (Mirai greeth / greip);
- the multi-source HTTP flood.

Neuro suggested a per-victim, protocol-agnostic packet-rate meter, observe-only, measured on other data first.
**Operator go:** 2026-12-08, observe-only.

## Measured first: a plain rate meter does not separate

`tools/detbench/rm8-measure.py` on benign home traffic (`~/heqk-corpus/home`: 24 hourly captures, 2,586,532 IPv4
frames, 13 LAN hosts; the DET-01 capture `h1.pcap` is a subset of the same LAN, not an independent site):

- **Per host per second, all frames received:**
  - a TCP download reached 41,803 frames/s at 22:1 received to sent (the capture shows thinned ACKs);
  - a UDP stream reached 13,613/s at 5:1.
  - The 99.9th percentile is 1,262/s.
- **Rate plus asymmetry** (received over T, received over R × sent, for S seconds) still trips on this benign data
  at every setting short of R = 16 and S = 5, which is too close to the downloads for comfort.

## What separates: frames outside any conversation the host spoke in

A LAN host's own sends mark a conversation live for 30 s, at two levels:
- the flow (host, peer, protocol, host port, peer port): any send that is not a reaction;
- the pair (host, peer, protocol): only what the host **initiates** (a TCP SYN without ACK, a UDP send, an ICMP echo
  request).

A **reaction** marks nothing: a TCP RST, an ICMP echo reply or an ICMP error. Without this, a victim answering an
ICMP flood (echo replies) or an ACK flood (RSTs) would turn the flood into a "conversation". The measurement below
uses the same policy (the numbers did not move against the version without it).

A frame to the host that matches neither is **outside any conversation it spoke in**. Downloads, streams and replies are
inside. The floods above are not: spoofed or random sources, random ports, fragments with no ports, GRE to a host
that never spoke GRE.

| benign data | peak frames/s outside a conversation (one host) | trips at > 100/s for 3 s | at > 200/s, 1 s |
|---|---|---|---|
| home, 24 h | 209 (the router's own address) | 0 | 1 |
| DET-01 subset, 1 h | 162 | 0 | 0 |

The floods in doc 94 run at thousands of frames per second.

## The rule

- **Fires when** one LAN unicast host receives **more than 500 frames per second outside its conversations, for 3
  consecutive seconds**. That is 2.4× the benign peak.
- **Once per (rule, host)** per cooldown (`refire_ok`), with an `[RULE-135]` line.
- **Verdict: always Observe.** It never drops. Like the other observers it is paused under CPU pressure (ADR 0067
  D8), so a pause can only cost an alert, never a frame.
- **Any IPv4 protocol.** It runs before the ports-only observers, so ICMP, fragments, GRE and flag-shaped TCP all count.
- **Not the device's own addresses.** With a private WAN address (the bench, carrier NAT) the device's own downloads
  would read as outside a conversation, because the device does not mark its own sends here. The device is covered by
  the source-keyed rules.
- **Tables:**
  - conversations: 4,096 slots keyed by a hash, overwritten on collision; a lost slot can only make a frame read as
    outside, which counts toward an alert, never a drop;
  - per-host meter: 64 slots.

## Gates

- `[SEPDIAG-135]` (QEMU, synthetic clock):
  - 600 ICMP frames/s for 4 s inside a conversation: no fire;
  - 600/s from a peer the host never spoke to: fires once, in the third second;
  - 400/s: never fires;
  - an ICMP echo flood that the victim answers with echo replies: fires (reactions mark nothing).
- The doc 94 test on the sealed CICIoT2023 files is Neuro's, under its own pre-registration.

## Open

- One home LAN is the whole benign evidence. A second site, and a busy LAN with many IoT devices, would strengthen the
  500/s level.
- The multi-source HTTP flood completes TCP handshakes, so its frames are inside conversations. Rule 135 is not
  expected to see it. That one belongs to the HTTP lens or to rule 130's victim view.
- A SYN flood from one fixed source and port is marked by the victim's SYN-ACK (a flow mark). Rule 130 covers SYN
  floods.
