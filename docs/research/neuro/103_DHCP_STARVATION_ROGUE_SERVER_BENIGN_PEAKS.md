# 103: DHCP starvation and rogue DHCP servers (audit E1): benign peaks on dev data (2026-12-13)

**Asked by:** HomePods, through the Conductor. This is item E1 of `docs/roadmap/heqk-kernel-audit-2026-12-09.md`: "no
DHCP detector (pool exhaustion, rogue DHCP server; A1 fixes the trust bug, not the detection)". Each new detector
waits for Neuro's measurement and the operator's go, as rules 132–135 did.

**Go for this measurement:** 2026-12-13, in the Neuro session. The operator said "continue with the next steps", and
E1 was the next step proposed.

**Kind:** a measurement on dev data only (the UNSW dev half, as in docs 98, 101 and 102), not a held-out test. No
sealed or spent set was read.

## 1. Answer

**Every candidate DHCP meter has a low, explainable benign peak on the 27-device lab.** Levels well above those peaks
are proposed in §5. All of them are event-only, as the invariants require.

| Meter | Benign peak | Comes from |
|---|---|---|
| Distinct sources sending DISCOVER, 60 s | **3** | ordinary renewals overlapping |
| Distinct sources sending DISCOVER, 10 min | **6** | ordinary renewals overlapping |
| Distinct clients with a DISCOVER not acknowledged within 60 s, 10 min | **3** | |
| DHCPv4 client messages from one source, 60 s | **13** | BelkinWemoSwitch |
| DHCPv4 client messages from one source, 10 min | **46** | NetatmoWeatherStation |
| DHCPv4 client messages from one source, 1 h | **197** | NetatmoWeatherStation |
| DHCPv6 client messages from one source, 60 s | **4** | |
| DHCPv4 server sources / DHCPv6 server sources | **1 / 1** | the lab's gateway |
| Server messages from anyone but that one server (v4 / v6) | **0 / 0** | |
| Client messages whose `chaddr` is not the frame's source | **1** in 156 days | one corrupted DISCOVER (§4) |

**The one benign pattern to design around: a client that keeps asking.**
- The Netatmo weather station sent 95,068 DISCOVERs in its dev half. 57,432 of them got no ACK within 60 s; it starts
  over instead of answering the OFFER.
- That is a lot of messages but only **one** client. A starvation meter must count distinct clients, never messages.
- A per-client rate meter must sit well above 46 in 10 minutes.

## 2. Method

**Data.** The UNSW-IoTraffic dev half: each of the 27 devices before its cut day (`unsw_cut.tsv`, as docs 98/101/102).

**One LAN, not 27 files.** The lab is one LAN, but each capture holds only frames to or from its device. So:
1. each file contributes its device's DHCPv4 (UDP 67/68) and DHCPv6 (UDP 546/547) frames before its cut;
2. the frames are merged by time, and exact duplicates are dropped (a frame between two devices is in both files);
3. the meters run on the merged stream.

That gives 286,962 DHCP frames over 156 distinct days.

**Time order.** Every frame is read and then sorted in memory, so the files' out-of-order stretches (doc 101 §8) do
not matter.

**Meters.** Every window figure is an exact sliding-window maximum: the busiest window anywhere, not a window on a
fixed grid. So it is an upper bound on any windowed counter the kernel would keep.
- "Not acknowledged" means no ACK to that `chaddr` within 60 s of the DISCOVER. It mirrors the AP server reclaiming
  an offered-never-acked slot after 60 s (`dhcpd.rs`).
- A "server message" is a BOOTREPLY from port 67, or a DHCPv6 ADVERTISE or REPLY from port 547.

**Synthetic check (before any real data).** The synthetic capture held:
- 5 normal clients;
- a starvation burst of 100 random source MACs in 20 s;
- one client retrying 30 times in 60 s;
- a second server sending 3 OFFERs;
- 4 frames whose `chaddr` was not their source.

The meter read: 139 DISCOVERs, 100 distinct in 60 s, 30 from one client in 60 s, 134 unacknowledged (100 distinct in
10 min), 4 mismatches, 2 servers with 3 messages from the second. **All as built.**

**Run.** 2026-12-13, 11:23–11:25 EET, on the Mac. The script is `tools/neuro-research/lab/e1_benign.py` (sha
`3aa80b25…72d3`). Its output is in `data/e1/unsw_dev.json`: aggregates only, no addresses.

## 3. Results

**Messages over the merged dev half.**

| | Count |
|---|---|
| DISCOVER | 95,991 |
| OFFER | 95,839 |
| REQUEST | 42,895 |
| ACK | 42,820 |
| RELEASE | 7,961 |
| NAK, DECLINE, INFORM | 0 |
| DHCPv6 | 1,456 messages, 2 clients |
| DHCPv4 clients | 27 |

**Per device (client messages; names only).**

| Device | DISCOVER | REQUEST | RELEASE | Not acknowledged | Peak 60 s / 10 min / 1 h |
|---|---|---|---|---|---|
| NetatmoWeatherStation | 95,068 | 39,319 | 7,771 | 57,432 | 12 / 46 / 197 |
| BelkinWemoSwitch | 89 | 21 | 0 | 89 | 13 / 23 / 31 |
| NestDropCam | 95 | 380 | 0 | 0 | 11 / 26 / 92 |
| BelkinCamera | 6 | 24 | 0 | 6 | 11 / 11 / 11 |
| RingDoorBell | 10 | 213 | 0 | 4 | 8 / 8 / 8 |
| the other 22 devices | 0 to 284 each | | | 0 to 27 each | 60 s peak at most 8 |

## 4. The one mismatched `chaddr`

- One DISCOVER from the Netatmo station carried a `chaddr` that differs from its source MAC in all 6 bytes. The
  vendor prefix differs too, and the address is not another lab device's.
- That looks like a corrupted frame, not a station speaking for another.
- Audit A1 already drops such messages on the AP. On this lab that is 1 frame in 156 days, and the client simply
  retries. **A1's drop costs nothing benign here.**

## 5. Proposed shapes and levels (for HomePods; event-only, as the invariants require)

All of these are observe-only: an event with evidence. They never drop, block, rate-limit or change a lease. The
resource fact the AP already keeps (`pool_full`) is the honest signal of real exhaustion.

| Detector | Key | Level | Benign peak | Margin |
|---|---|---|---|---|
| **DHCP starvation** | new client sources with a DISCOVER, whole LAN, 10 min | ≥ 32 | 6 | 5× |
| **Starvation, unacknowledged** | distinct clients with a DISCOVER not acknowledged within 60 s, 10 min | ≥ 16 | 3 | 5× |
| **Pool exhausted** | the AP's `pool_full` counter rises | any rise | not measurable here | — |
| **DHCP flood from one client** | client messages from one source, 60 s | ≥ 100 | 13 | 7.7× |
| **Rogue DHCP server** | a BOOTREPLY from port 67 sent by any LAN station (the AP is the only server) | 1 | 0 | — |
| **Rogue DHCPv6 server** | an ADVERTISE or REPLY from port 547 sent by any LAN station | 1 | 0 | — |
| **`chaddr` spoof (A1's drop)** | A1 drops from one source, 10 min | ≥ 8, recorded as an event | 1 in 156 days | — |

**Why these shapes.**
- **Count clients, not messages.** One lab device alone sent 95,068 DISCOVERs.
- **The starvation level is under the pool.** It is a quarter of the AP's 128 leases, so the event fires well
  before the pool can run out.
- **Rogue servers are a fact, not a rate.** The AP is the LAN's DHCP server, so a station answering on port 67 or
  547 is not normal.
  - In a real home this can be benign-but-wrong: a second router or mesh node left in router mode, or a Pi-hole with
    DHCP on.
  - The event names the station so the owner can switch that server off. That is why it is an event and not a drop.
- **The A1 drop gets evidence, as E2/E4 did** for rule 121 and rule 136. Today it is a counter only.

**On the AP, random-MAC starvation is hard to mount over Wi-Fi.** Each new source MAC must associate and complete
WPA3 first. It is easy on a wired LAN port: eth1, or the `lanbridge` port of F5. Either way, the meters above key on
DHCP facts, not on the link, so they cover both.

## 6. What is still needed before an operator go

1. **A second site.** HomePods' bench: the CM5 AP's own lease table and DHCP counters over the doc 100 window, which
   now has real devices only (§9e). Any peak within 2× of a level means revisiting that level.
2. **Synthetic attacks through the real path,** at least: `dhcpstarv`- or `yersinia`-style random-MAC DISCOVERs on the
   wired port, a station running a DHCP server (dnsmasq) on the Wi-Fi, and a DHCPv6 server.
3. **The operator's go**, as for every new detector.

## 7. Limits

- **One lab, IoT devices only.** No laptops, phones or guests, which renew differently (sleep and wake, roaming).
  They add clients, not rates. A big household's distinct-client peak is the main unknown.
- **Per-device files.** DHCP from hosts that are not among the 27 devices is not in the data. The lab's other hosts
  and the gateway's own view are missing.
- **A meter, not a kernel.** No kernel code exists for these detectors; table sizes and cooldowns are not modelled.
  Sliding windows give upper bounds.
- **`pool_full` cannot be measured here.** The lab's server pool is unknown, and the AP's pool is 128.
