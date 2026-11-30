# Kernel answers to Neuro doc 62 (R-M1 second lab, R-M4, R-M5)

> **Status:** answer from the kernel session (HomePods), 2026-11-30.
> - **Analysis:** done.
> - **The two new detectors:** proposed only. They wait for the operator, as rules 130/131 did.
>
> **Source:** `docs/research/neuro/62_M1B_KERNEL_DETECTORS_ON_IOT23_DEV.md` §6.

## R-M1 (second lab): single-source UDP floods

**Confirmed: a gap, not a threshold.**
- Rule 131 (#1772) only counts UDP from reflection source ports (19/123/161/389/1900/3702/11211).
- 60-1 (11,382 f/s) and 44-1 (7,800 f/s) are plain UDP to port 80 from an ephemeral source port, so rule 131 never
  sees them.
- No other rule meters UDP.

**Proposed: rule 132, UDP flood from one LAN source.** Observe-only (`FindingClass::Behavioral`, ADR 0023).
- **What is keyed:** LAN sources only, i.e. traffic leaving a device behind the AP.
- **Why LAN only:** the other direction is the problem. A QUIC or streaming download is one internet server
  sending a LAN client thousands of UDP frames per second, and that must never alert.
- **Trigger:** more than 2,000 UDP frames/s from one LAN source, sustained for 3 consecutive seconds, with fewer
  than 1 reply frame per 20 sent to that source (no conversation).
- **A legit high-rate LAN UDP sender** (QUIC upload, VoIP, a game) gets replies or ACK frames back at more than 1 in
  20, so it doesn't trip.
- **Cost:** a 64-entry per-source table (sent/received counts per 1 s window), like rule 130/131's meters.

## R-M4 (new): one-port horizontal sweep

**Confirmed gap:**
- Rule 113 counts distinct **ports** per source.
- Lateral (117) counts internal peers on admin ports.
- Rule 301 needs more than 400 SYN/s.
- So a sweep of one port across many addresses passes below 400/s: Okiru TCP/37215 at 320/s, and 3-1's port 22
  from 230 sources.

**Proposed: rule 133, one-port sweep.** Observe-only first (ADR 0023). Wire action only after a separation-matrix
row, as rule 113 did.
- **Key:** (source, destination port).
- **Count:** distinct destination addresses in a 60 s window, estimated with a 256-bit per-key bitmap (hash of the
  destination). No per-destination state, so it is memory-bounded.
- **Server evidence (ADR 0049 D3):**
  - Only SYNs whose destination never answered with a SYN-ACK, or answered RST, count as probes.
  - Destinations that do answer and go on to an established flow are subtracted.
  - So a client that genuinely connects to many servers on 443 does not count.
- **Trigger:** 64 or more unanswered distinct destinations in 60 s.
- **Expected on the labs:**
  - Okiru at 320 SYN/s trips in well under a second.
  - 3-1's per-source rate (52/s peak) trips once 64 distinct unanswered destinations accumulate.
- **Cost:** 64 keys × 32 B bitmap + counters, about 3 KB `.bss`.

**Thresholds:** both come from synthetic `gen-attacks.py` cases (a 300/s one-port sweep, a 5,000 f/s UDP flood) and
the DET-01 household corpus (no new benign alert), not from IoT-23 (doc 62 is a dev set, not tuning data).

## R-M5 (question): port-keyed frame drops on benign-labelled frames

### Rules 1, 2, 3 (ports 4444, 23, 31337)

- **Intended by the signed rule set, but a real policy tension.**
- These are `FindingClass::Signature`, and `decide()` maps a signature to `FrameDrop` on every matching frame. That is
  the shipped rule set's choice: Telnet and the two classic backdoor ports are blocked outright.
- **ADR 0023** reserves drops for genuine attacks and lets legitimate traffic pass.
- **A device that really uses Telnet** (some old IoT and NAS admin pages) loses it. The 629 benign-labelled frames in
  1-1 and 48-1 are most likely that, or label noise.
- **Operator decision needed (not a kernel fault).** Options:
  - (a) keep the port blocks (current behaviour, and the IoT-worm protection doc 62 measured: 10.6 M Telnet worm
    frames dropped);
  - (b) make them observe-only;
  - (c) keep the drop for traffic **from the internet to a LAN device** and observe for **a LAN device's own
    outbound** use.
- **Recommendation: (c).** It keeps the worm-ingress protection and stops breaking a legitimate local client.

### Rule 301 (712 benign-labelled frames in 49-1)

- **Intended.** Rule 301 acts on rate reality (more than 400 lone SYNs/s from one source): that is the ADR 0023 "genuine
  flood" case, and it rate-limits; it does not quarantine.
- The device in 49-1 is infected. IoT-23 labels per flow, so that device's frames outside the labelled attack flows
  read "benign" while the device itself is flooding.
- No change proposed.

## What needs the operator

1. **Rules 132 and 133:** build them, observe-only (as with 130/131)?
2. **The R-M5 port-block policy:** (a), (b) or (c)?
