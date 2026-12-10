# 101: IPv6 flood rules (audit E6): benign peaks on dev data, and a rule-131 finding on IPv4 (2026-12-10)

> **Correction (2026-12-10, §8): the rule-131 finding in §1 and §4 is withdrawn.** The UNSW files are not in time
> order, and the first run let 10 s windows span backwards jumps. Re-run with windows that never span a jump, rule 131
> has **0 windows over 200** on benign IPv4 (peak 48), and rule 130's IPv4 peak is 15, not 36. Every other reading, and
> every IPv6 reading, is unchanged. So 131 ports with the other rules, and the §4 fix is not needed on this evidence.

**Asked by:** HomePods, through the Conductor. It is item E6 of `docs/roadmap/heqk-kernel-audit-2026-12-09.md`: no
IPv6 flood rules. Rules 114, 130, 131, 132, 133, 135 and 301 return early on IPv6. Each new detector waits for Neuro's
measurement and the operator's go, as rules 132–135 did.

**Operator go for this measurement:** 2026-12-10, in the Neuro session: "Yes, measure E6".

**Kind:** a measurement on dev data only (the UNSW dev half, as in doc 98), not a held-out test. No sealed or spent
set was read.

## 1. Answer

- **The IPv4 thresholds can carry over to IPv6 unchanged.** On every benign IPv6 frame in the UNSW dev half, each
  meter peaked at no more than 14, against thresholds of 64 to 2,000. No meter tripped.
- **This IPv6 evidence is thin.**
  - Only 12 of 27 devices sent or received IPv6: 1.2 M frames, 2.5% of the IPv4 volume.
  - It is almost all ICMPv6 neighbour discovery and multicast listener traffic, plus mDNS.
  - Only one device, the HP printer, used IPv6 TCP.
  - The same devices' IPv4 peaks (§3) are the better guide to IPv6 at volume. They too stay well under every
    threshold except rule 131's.
- **Rule 131 already fires on benign IPv4 traffic** (§4): 5 windows over 200 on 3 of the 27 devices, in about 116
  device-days. That is about 0.04 per device-day, under the 0.14 bar, but it comes from two benign sources:
  - SSDP multicast that a device sends itself;
  - NTP reply bursts.
  - A port to IPv6 should not copy this behaviour unexamined.
- **Recommended order:** port 130, 132, 133, 135 and 301/114 with the IPv4 thresholds and the §5 design notes. Port
  131 after the §4 fix.
- **A second site is needed before any go:** HomePods' home bench, which has a router, laptops and phones (§6).
  Criterion 1 (an attack caught on a held-out capture) is not met: no IPv6 flood capture exists in any unread set.

## 2. Method

**Script.**
- `tools/neuro-research/lab/e6_benign.py` runs once per device, over the frames before the device's cut day.
- One UNSW file holds one device's frames, filtered by its MAC.
- The same code reads IPv4 and IPv6, so the two columns are comparable.

**Meters.** Each is the kernel's IPv4 meter, read from `os/kernel/kernel/src/ratelimit.rs` and `rules.rs` at
`db478978`:

| Rule | Meter | Kernel threshold |
|---|---|---|
| 301 | Pure SYNs per second from one source address | > 400 in 1 s (drops) |
| 114 | New connections per second from one source: a pure SYN, or a UDP 5-tuple idle for 60 s | > 400/s (shed) |
| 130 | Half-open SYNs to one (host, port): SYNs minus ACKs to that key, in a 10 s window | > 100 |
| 131 | UDP from a reflection port (19, 123, 161, 389, 1900, 3702, 11211) to one victim in 10 s; a multicast destination keys on the source | > 200 |
| 132 | UDP from the device per second, to non-LAN unicast and LAN-to-LAN unicast | > 2,000/s for 3 s |
| 133 | One source and one port: distinct destinations of pure SYNs, not answered by SYN-ACK, in 60 s | ≥ 64 |
| 135 | Frames to the device outside every conversation it spoke in (doc 98's kernel reading) | > 500/s for 3 s |

**Conservative choices.** Windows open at a key's first event, as the kernel's `VictimMeter` does. Rule 132's reply
ratio and the kernel's slot collisions are not modelled. So every reading is at or above what the kernel would count.

**What counts as LAN on IPv6:** link-local (fe80::/10), ULA (fc00::/7), and the device's own addresses. Multicast is
ff00::/8. The parser walks the hop-by-hop, routing, destination-options and fragment headers.

**Check on a synthetic capture** (scratchpad, 2026-12-10). The same shapes were built in IPv4 and IPv6 with link-local
addresses, including a fragment-header path:
- a UDP flood out at 2,500/s for 4 s;
- unsolicited echo requests at 600/s for 4 s;
- 150 half-open SYNs;
- 450 SYNs in under 1 s;
- a 70-host sweep on port 23;
- 250 SSDP replies.

Every meter read the same on both families: 132 and 135 tripped once each, and the others gave the built counts.

**Run.** 2026-12-10, 08:06–08:07 EET, 4 processes, no errors. Per-device output, without MACs:
`data/e6/unsw_dev.jsonl`.

## 3. Results: the highest benign reading over all 27 devices

| Rule | Threshold | IPv4 peak (device) | IPv6 peak (device) |
|---|---|---|---|
| 301 | > 400/s | 64 (Belkin camera) | 9 (HP printer) |
| 114 | > 400/s | 64 (Belkin camera) | 9 (HP printer) |
| 130 | > 100 / 10 s | 36 (Philips Hue) | 3 (HP printer) |
| 131 | > 200 / 10 s | **3,598 (Philips Hue)** | 2 (HP printer) |
| 132, to the internet | > 2,000/s for 3 s | 318/s (Netatmo camera) | 0 |
| 132, LAN-to-LAN | > 2,000/s for 3 s | 45/s (Wemo switch) | 14/s (August doorbell) |
| 133 | ≥ 64 | 6 (Netatmo camera) | 1 (HP printer) |
| 135 | > 500/s for 3 s | 25/s (Samsung camera; doc 98: 25) | 9/s (HP printer) |

**Trips:** 0 for 132 and 135 on both families, and 0 for every IPv6 meter.

**IPv6 volume.** 1,208,296 frames on 12 devices, against 47,492,174 IPv4 frames on 27.

| Device | IPv6 frames | Of which ICMPv6 |
|---|---|---|
| August doorbell | 590,261 | 358,914 (the rest is UDP) |
| HP printer | 288,024 | 266,834 (also 20,009 TCP) |
| Netatmo camera | 99,655 | nearly all |
| Wemo switch | 90,493 | all |
| Samsung camera | 73,722 | nearly all |
| Wemo motion sensor | 64,102 | nearly all |

The other six devices with IPv6 have under 1,000 frames each.

## 4. Side finding: rule 131 on benign IPv4

Rule 131 counts UDP from a reflection-prone source port per victim. A multicast destination keys on the source. The
split by kind comes from `tools/neuro-research/lab/e6_r131.py`, with direction relative to the device:

| Device | What filled the meter | Peak in 10 s | Windows over 200 |
|---|---|---|---|
| Philips Hue | SSDP (1900) **multicast it sent itself** | 3,598 | 2 |
| Philips Hue | NTP (123) replies **to** it | 983 | 1 |
| Belkin Wemo motion sensor | SSDP (1900) unicast replies **to** it | 409 | 1 |
| Amazon Echo | NTP (123) replies **to** it | 275 | 1 |

**Total:** 5 windows on 3 devices in about 116 device-days, about 0.04 per device-day. Rule 131 is observe-only with a
refire cooldown, so this is at most 5 alerts. That is under the 0.14 bar, but every one is a false alert.

**Why it happens.**
- **The SSDP storm.** The kernel comment calls one device multicasting SSDP at storm rate the thing to catch. The
  Hue's own announcements reach that rate in bursts, so it is not an attack, only a chatty device.
- **The NTP replies** answer the device's own queries. The meter counts replies with no regard to whether they were
  asked for.

**Suggested fix, for HomePods, observe-only as now:**
1. Count a unicast reply toward the victim only if it is **unsolicited**: no query from the victim to that server and
   port in the last 30 s. Rule 135's conversation table already holds this.
2. Raise the multicast-source key's limit, or exempt a device's own SSDP NOTIFY at storm rate. Rule 112 already
   exempts the SSDP group.

Neither change can affect the reflection attacks rule 131 is for: a reflected flood is unsolicited by definition. I
can measure a proposed version on this dev data before it ships.

## 5. Design notes for the IPv6 port (from this measurement, not tested on attacks)

- **Source keys.** Per-address keys are easy to evade on IPv6, because one attacker holds a whole /64.
  - For 301, 114, 132 and 133, key an internet source by its /64.
  - Key a LAN device by its device key (`srckey::v6_attrib`), not by each temporary address.
  - This can only merge traffic from one home or one device, so it cannot split a flood. The benign peaks above are
    per address, so a /64 key can read somewhat higher. §6 checks that on a real home.
- **Rule 135.** Neighbour discovery and MLD (ICMPv6 types 130–137 and 143) are not conversations a host starts.
  - They were counted here, and the IPv6 peak was still 9/s.
  - Even so, treat NS/NA as reactions, and skip multicast-destined control traffic as the IPv4 rule skips broadcast.
  - Otherwise a busy segment's neighbour discovery could count toward a host.
- **Rule 132's "LAN" on IPv6:** link-local, ULA and the prefix the AP delegates. A global address inside the
  delegated prefix is LAN-to-LAN, not internet.
- **Rule 131 on IPv6:** the multicast groups (ff02::c SSDP, ff02::fb mDNS) key on the source, as on IPv4. Port it
  after the §4 fix.
- **Thresholds:** the IPv4 values. The narrowest benign margin on IPv6 is still about 7 times (133: 1 against 64; 132
  LAN-to-LAN: 14 against 2,000).

## 6. What is still needed before an operator go

1. **A second site with IPv6 at volume:** HomePods' home bench, the same site as doc 98's rule-135 home figure.
   - **Who and how:** HomePods runs `e6_benign.py` on a home capture, or their kernel-side meters in observe-only mode.
   - **What comes back:** per-rule IPv6 peaks only. No addresses.
   - **Gate:** if a peak comes within 2 times of its threshold, revisit that rule.
2. **Attack evidence (criterion 1):** none exists unread.
   - CICIoT2023 is IPv4.
   - Kitsune and the 12 homes are evaluation-only, and their IPv6 content was not checked here.
   - The way forward is synthetic gates in `[P-…]` rows now, and a new held-out IPv6 attack set later. Acquiring one
     needs the operator's approval, and its use must be pre-registered.

## 7. Limits

- **One lab of IoT devices,** with no router, laptops or phones, so little IPv6 TCP.
- **Dev half only.** Measured per device file, so traffic between other hosts is not seen.
- **Meters, not the kernel.** The script mirrors the kernel's meters, but the kernel's slot tables and refire
  cooldowns are not modelled. The readings are upper bounds of what the kernel counts.

## 8. Correction: the UNSW files are not in time order (2026-12-10)

**Found by** doc 102 (audit E5), when a 10 s meter read 417 on a device whose real peak, sorted by time, was 3.

**The cause.** 19 of the 27 UNSW device files jump backwards in time between stretches that are in order:
- usually by about a day (daily captures stitched out of order);
- in five files, also to timestamps near 1970.

`e6_benign.py` opened a new window only when a frame was W seconds **after** the window's start. A frame from before
the start (after a backwards jump) joined the old window, so a window could gather many days of traffic. Rule 135's and
114's conversation checks had the mirror flaw: a negative time gap counted as "within 30 s" (or 60 s), which can only
lower those readings.

**The fix** (`e6_benign.py` and `e6_r131.py`, this commit):
- a frame earlier than its key's window start opens a new window;
- a negative gap is never "within" a conversation.

On an in-order synthetic capture the fixed and the first script print the same line. On a copy with a second stretch
a day earlier, the first script doubles rule 131 (10 against 5) and the fixed one does not.

Fixed scripts (SHA-256): `e6_benign.py` `16da25d62c764f4cec93b9db6cf97319d5315d58ccc19f7a7be0225b0b48af8e`;
`e6_r131.py` `dd109b2857299db83d9428bac2670e49910b9fe57a5887ba52ea63b48c31bddf`; `r135_unsw.py`
`f64c8ca30b043dfc48bdc172ead57028e730b49d67b2c67967189f82e5b34a91`. The first run's `e6_benign.py` was
`5384c558963ee38304a94daa96e34863a0070f536be29f838623e9f8bc855db5`.

**Re-run** 2026-12-10, 09:58–09:59 EET, all 27 devices, no errors. Output without MACs:
`data/e6/unsw_dev_fixed.jsonl`. The first run's file is kept as it was.

| Rule | IPv4 peak, first run | IPv4 peak, fixed | IPv6 |
|---|---|---|---|
| 130 | 36 (Philips Hue) | **15** | unchanged (3) |
| 131 | 3,598 (Philips Hue) | **48** (NTP replies to the Amazon Echo) | unchanged (2) |
| 301, 114, 132, 133, 135 | as §3 | unchanged | unchanged |

Rule 135's seconds with any outside frame rose slightly (at most 81 seconds on one device, under 2% on any). Its peak stays 25.

**Rule 131, fixed** (`e6_r131.py`): **0 windows over 200.** The highest keys are:

| Device | What filled the meter | Peak in 10 s |
|---|---|---|
| Amazon Echo | NTP (123) replies to it | 48 |
| Samsung camera | SSDP (1900) unicast it sent | 44 |
| Philips Hue | SSDP (1900) unicast it sent | 41 |
| Samsung camera | WS-Discovery (3702) unicast it sent | 32 |

The Hue's SSDP multicast, 3,598 in the first run, does not reach the top keys.

**What changes in this doc:**
- §1, §4: rule 131 does not fire on benign IPv4 here. The §4 fix is a design idea with no evidence behind it on this
  data.
- §1, §5 order: port 131 with the others; "after the §4 fix" no longer applies.
- §5: the narrowest benign IPv4 margin is now rule 131's (48 against 200, about 4 times), then 132 to the internet
  (318 against 2,000).
- HomePods had the wrong finding through the Conductor (WORKER_CORE_SYNC, #2267); the correction was sent on
  2026-12-10 at about 10:02 EET, before any kernel change.

**Doc 98 also checked.** `r135_unsw.py` had the negative-gap flaw (it could only read low). Fixed and re-run
(10:00–10:01 EET): peaks unchanged at 25 (kernel reading) and 36 (rm8 reading), 0 trips at every level, outside-frame
totals up 0.06%. Doc 98's conclusion stands.
