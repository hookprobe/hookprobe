# Kernel answers to Neuro's R-M1 to R-M3 (doc 60)

> **Status:** answer from the kernel session (HomePods), 2026-11-30.
> - **R-M2** is built in this PR: bench-only attribution of dropped frames in detbench.
> - **R-M1 and R-M3** were analysis plus proposals in #1762. **The operator approved both on 2026-11-30, and they are
>   built** in the follow-up PR: rules 130 and 131 (observe-only), and the rule 121 incumbent-router table. See
>   "Built" at the end of this doc.
>
> **Source:** `docs/research/neuro/60_M1A_KERNEL_DETECTORS_ON_KITSUNE.md` (#1717). This was a code reading of the
> rules doc 60 replayed. The Kitsune pcaps are not on this machine, so per-second rates are marked *inferred*.

## How detbench feeds the detectors (applies to all three)

- **Capture time is used.** `detbench.rs` pins the clock to each frame's recorded time. Every rate detector reads
  that clock, so a flood in the capture is a flood to the detector. Rule 301 firing on OS Scan confirms this.
- **One ingress, no direction filter.**
  - Every frame goes through `packet::verdict` on port 0, role `Uplink`.
  - The SYN and broadcast paths have no LAN/WAN or subnet filter. Only exfil looks at 10.99.0.0/24.
- **0 alerts means no detector tripped.**
  - detbench runs before the self-tests.
  - The management floor still raises events.
  - Under QEMU, CPU pressure is about 0, and rule 129 never appears.

## R-M1: SYN DoS and the SSDP flood

The detectors that exist are all **per source** or **TCP only**:

| Rule | What it counts | Trips at |
|---|---|---|
| 301 SYN flood | lone SYN (flags exactly 0x02) per IPv4 source, 1 s fixed window | > 400 in one second |
| 114 connection-rate shed | SYN without ACK per source | > 400/s |
| 113 port scan | distinct ports per source in 10 s | 50 (rate-limit), 100 (confirmed) |
| 115 resource shed | SYN-only new flows over 60 s (gauge of 100,000) | 80% = 80,000, or CPU pressure ≥ 40% |
| 112 broadcast storm | multicast/broadcast destination MAC per source MAC | 50 per 10 s, **SSDP 01:00:5e:7f:ff:fa and all 33:33:\* exempt** |

### SYN DoS: below the per-source threshold, and no per-victim detector

- **Rules 301/114:** one source must send more than 400 SYNs inside a single second. 7,038 SYNs spread evenly over
  more than about 18 s can never do that.
- **Rule 115:** 7,038 SYNs in total can never reach its 80,000 gauge.
- **The rate (*inferred*):** Kitsune's SYN DoS is hping3 against the camera's web server. Doc 60 calls it a long
  capture, which points to a low rate. If the tool randomised the source, per-source keying is defeated at any
  rate.
- **The gap:** nothing in the kernel keys on the **destination**. It has no count of half-open SYNs per
  destination:port.

### SSDP flood: a missing detector, not a threshold

- **The traffic (*inferred* from the dataset description):** the cameras send UPnP traffic at the DVR. That is mostly
  unicast UDP from source port 1900, from several sources, each at a modest rate.
- **Why nothing fires:**
  - Unicast frames never reach rule 112's counter, and multicast SSDP is exempt from it.
  - No UDP rate meter exists: 301, 113 and 114 are TCP only, and 115's gauge counts TCP SYNs.

### Proposed (for the operator)

1. **Per-destination half-open meter: a new rule, observe-only (ADR 0023).**
   - Counts new connections per destination:port over 10 s.
   - Reuses `conn_rate_over_at` with a destination key, from the SYN branch of `flow_scan_verdict`.
   - A SYN-ACK from the victim credits an answer, as rule 113 already does.
2. **Per-destination UDP flood / reflection: a new rule, observe-only.**
   - Counts UDP pps per destination.
   - Optional reflection shape: unicast from source port 1900, 19, 123 or 11211, from N or more sources, to one host.
   - Stays observe-only until the separation matrix has a row for it.
3. **Optional:** count exempt multicast against a higher per-source cap instead of skipping it outright.
4. **Before any threshold is chosen,** measure it on host with no kernel change, over the two captures:
   - the per-source peak SYN count in any 1 s window;
   - the same per destination:port;
   - the number of distinct SYN sources;
   - the SSDP unicast / multicast / source-port split.

   Thresholds come from synthetic cases (`gen-attacks.py`) and the DET-01 household corpus, never from Kitsune
   (doc 60 §6: spent set, no tuning).

## R-M2: what dropped the frames (built in this PR)

- **Kernel side (`detbench` feature only, absent from every product image):**
  - `rules::fire()` records the rule id and the verdict class of every DROP it issues.
  - It does this before the alert dedup, so the count is per frame, not per event.
- **detbench side:**
  - detbench clears that record before each frame and reads it back when the frame is dropped.
  - It prints `[DETBENCH] drop rule=<id> class=<c> <label>=<n> ...`.
  - `run.sh` adds a "Dropped frames by the rule and verdict class" table to the report.
- **Classes:** `verdict::class_code`:
  - 3 / 4: rate-limit, under / over the limit
  - 5: frame drop (signature or L2)
  - 6: confirmed (quarantine)
  - rule 0 / class 0: no detector fired a DROP (malformed, segmentation or VM-fault path)
- **Neuro's buckets follow from the rule id:**
  - scan: 113, 201-204
  - malformed: 101, 110, 120, plus unattributed
  - L1/L2 flood: 111, 112, 122
  - resource shed: 114, 115
  - flood rate: 301
  - signature: 1-3
  - confirmed: class 6
- **Two predictions to check with the next replay (*inferred* from the code):**
  - Mirai's 85% are mostly rule 2 (Telnet) frame drops. That is a signature, which drops every frame to port 23. It
    is not the confirmed scan class.
  - ARP MitM's 414 benign-labelled drops are rule 112 (broadcast storm, a flood-rate rule that drops). They are not
    ARP rules 102/127, which are observe-only and cannot drop.

## R-M3: rule 121 and the ARP rules

### Rule 121 has no notion of "rogue"

- It fires on **every** ICMPv6 router advertisement.
- The port role only chooses the action: frame drop on an access port, observe on an uplink.
- No expected router is learned, and router lifetime is not read.
- **Mirai's numbers:** 50 + 32 events over 7,137 s is about one per 87 s. That is roughly every advertisement from
  one router whose interval is longer than the 60 s dedup (*inferred*).
- **Same as DET-01 at home:** 756 alerts in 24 h from the home router and an Apple Thread border router. DET-01
  proposed learning the established router and treating lifetime-0 advertisements as visibility. Neither is
  implemented: it waits for the operator.

**Proposed (for the operator, DET-01 proposal 1):**
- **Learn incumbent routers.** Keep a small per-port table of incumbent routers (MAC, last seen; expiry about 2 ×
  router lifetime).
- **Uplink ports:**
  - The first router with lifetime > 0 becomes the incumbent and fires 121 **once**. This keeps the A9-5 self-test.
  - Later advertisements from the incumbent are silent.
  - Any other MAC advertising lifetime > 0 while an incumbent is live keeps firing.
- **Access ports are unchanged:** the A9 frame drop stays.
- **Expected effect:** Mirai's 50 benign events drop to about 1. DET-01's 318 router advertisements per hour drop
  to 1.

### ARP rules 102 and 127

- **102** fires when the Ethernet source differs from the ARP sender MAC. Proxy and bridge ARP do this too.
- **127** exempts only a reply that arrives within 2 s of a who-has.
- **Both are observe-only.** In ARP MitM and Video Injection the kernel may well be right, with Kitsune labelling
  the poisoning replies benign.
- **To settle it:** read the local console's `[DETBENCH] hit` lines, which name the ARP op, sender IP/MAC and
  Ethernet source.
- **The matching fix is DET-01 proposal 3:** exempt the established gateway, or the proxy-ARP shape. It also waits
  for the operator.

## Built (operator go, 2026-11-30)

| Request | Change | Wire verdict |
|---|---|---|
| R-M1 SYN | **rule 130**, half-open SYN flood on one service: per (victim, port), SYNs minus completing ACKs over 10 s, over 100 | Observe only (FindingClass::Behavioral) |
| R-M1 UDP | **rule 131**, UDP reflection / amplification from source ports 19, 123, 161, 389, 1900, 3702, 11211 (not 53): per victim, over 200 per 10 s. Multicast is keyed per source, so one device storming the SSDP group counts and many devices' NOTIFYs never add up | Observe only |
| R-M3 | **rule 121** learns the incumbent router per port. The first router alerts once. A lifetime-0 router alerts once. A second default router alerts on every RA while the incumbent is live. A challenger takes over after the incumbent expires (2 × lifetime, at least 30 min). Access-port RAs (the A9 FrameDrop) always alert | Unchanged |

**Details.**
- One event per victim per behavioural cooldown, attributed to the frame's source; the event's dst / dport name the
  victim.
- Both meters pause with the other observers under CPU pressure (ADR 0067 D8).
- **Known miss, not a false alert:** ACKs are not paired with SYNs, so other ACK-heavy traffic to the same service
  masks a SYN flood on it.

**Thresholds.** They come from synthetic cases, not Kitsune (doc 60 §6: spent set):
- `gen-attacks.py` `syn_victim`: 20 SYN/s from one source, RST-answered;
- `gen-attacks.py` `ssdp_reflect`: 20 devices × 2/s from udp/1900;
- the `[P-rm13]` self-test.

**Not built:**
- DET-01 proposal 3 (the ARP rules' gateway / proxy-ARP exemption): the detbench hit lines should settle the label
  question first.
- An IPv6 variant of rules 130 and 131.
