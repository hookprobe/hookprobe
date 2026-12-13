# 104: ICMP Redirects and neighbour spoofing (audit E3): benign peaks on dev data (2026-12-13)

**Asked by:** HomePods, through the Conductor. This is item E3 of the kernel audit (`#1815`, 2026-12-09 table;
`docs/roadmap/heqk-kernel-audit-2026-12-09.md` §E, L3): "No ICMP Redirect (v4 type 5, v6 137), NA-override spoof or
rogue DHCPv6 (an ADVERTISE from a client) detector". The rogue-DHCPv6 part is measured in doc 103 (0 benign).

**Go for this measurement:** 2026-12-13, in the Neuro session. The operator merged doc 103 and said "continue with
the next steps".

**Kind:** a measurement on dev data only (the UNSW dev half, as in docs 98 and 101–103), not a held-out test. No
sealed or spent set was read.

## 1. Answer

**Every E3 signal is zero or near zero in benign traffic, and the benign exceptions are easy to tell apart.**

| Meter | Benign | What it is |
|---|---|---|
| ICMPv4 Redirects (type 5) | **0** | |
| ICMPv6 Redirects (137) | **0** | |
| IPv6 neighbour claims (NA target or NS source link-layer address) that change an address's MAC | **0**, over 16 addresses | |
| Unsolicited NAs with the Override flag | **3** | one HP printer announcing its own address |
| IPv4 ARP claims that change an address's MAC | **10**, over 5 addresses; at most 1 in any 10 min | each ≥ 41 h after the old owner was last seen, so DHCP reuse |
| The gateway's address claimed by another MAC | **0** | |

**So a spoof is told apart by timing.** A benign change of owner happens after the old owner has been gone for
days. A spoof claims an address whose owner is still talking, so its change comes within minutes of the owner's
last claim.

## 2. Method

**Same LAN view as doc 103.**
1. Each device file gives its dev half (frames before its cut day).
2. Only ARP, ICMPv4 Redirect and ICMPv6 NS/NA/Redirect frames are kept.
3. The frames are merged by time, and exact duplicates are dropped.
4. Everything is sorted in memory, so the time-order problem (doc 101 §8) does not matter.

That gives 3,570,898 frames over 159 days: 3,271,668 ARP, 149,579 NA and 149,651 NS.

**Claims.**
- **IPv6:** an NA claims its target, with the target link-layer address option, or else the Ethernet source. An NS
  claims its source address through the source link-layer option; DAD probes (unspecified source) are skipped.
- **IPv4:** ARP claims the sender IP for the sender MAC; 0.0.0.0 probes are skipped.
- **A rebind** is a claim whose MAC differs from the last MAC seen for that address.

**Synthetic check (before the real data).** The synthetic capture held:
- the gateway's address claimed alternately by the gateway and an attacker, 6 times;
- 3 ICMPv4 and 2 ICMPv6 Redirects;
- a host's own solicited override NA, then 10 unsolicited override NAs for its address from an attacker, then the
  host again;
- one NS, and one 0.0.0.0 ARP probe.

The meter read: 5 ARP rebinds, 3 + 2 redirects, 12 override NAs (10 unsolicited, all within 60 s), 2 ND rebinds on 1
address, the probe skipped. **All as built.**

**Run.** 2026-12-13, 11:50 EET, on the Mac. The script is `tools/neuro-research/lab/e3_benign.py` (sha
`5e89bb8f…a104`). Its output is in `data/e3/unsw_dev.json`: aggregates only, no addresses.

## 3. The benign cases

**The 10 ARP rebinds** (5 addresses; device names only, "other" = a host that is not one of the 27):

| Gap since the old owner's last claim | Old owner → new owner |
|---|---|
| 41.4 h | AmazonEcho → other |
| 50.7 h | other → AmazonEcho |
| 61.3 h | other → SamsungCamera |
| 443 h, 477 h, 883 h, 884 h | other → AmazonEcho, other → HelloBarbie, other → other, other → SamsungCamera |
| 1,007 h, 1,147 h, 2,139 h | SamsungCamera → other, AmazonEcho → other, NetatmoWelcome → HelloBarbie |

None involves the busiest address, the gateway. The shortest gap is 41 hours.

**The 3 unsolicited override NAs** are the HP printer advertising its own address with its own MAC. That is RFC 4861
§7.2.6 behaviour, not a claim on another host's address.

## 4. Proposed shapes and levels (for HomePods; event-only, as the invariants require)

| Detector | Key | Level | Benign |
|---|---|---|---|
| **ICMP Redirect from a LAN station** (v4 type 5, v6 137) | any; the AP is the only router on its LAN | 1 | 0 |
| **Neighbour spoof (IPv6)** | an address claimed by a new MAC while the old MAC claimed it in the last 10 min | 1 | 0 (no ND rebind at all) |
| **ARP spoof on the LAN (IPv4)** | the same rule for ARP. This extends A2 (the WAN gateway) to every LAN address | 1 | 0 (shortest benign gap 41 h) |
| **Override-NA storm** | unsolicited override NAs from one source for addresses bound to other MACs, 60 s | ≥ 3 | 0 |

**Why "the owner was seen in the last 10 minutes".**
- It separates the two cases by more than two orders of magnitude: benign reuse came 41 hours or more after the
  owner was last seen.
- A real spoofer has to keep re-claiming while the victim keeps answering. That produces repeated flips, which the
  event's evidence should carry: both MACs, the flip count, and the window.

**Where it runs.** The AP already keeps a per-client (MAC, IP) binding for its NAT check (`dhcpd.rs`, SAVI). A
conflict against a live binding is the event. No new table is needed for leased IPv4 clients. IPv6 needs a
neighbour binding table. `ip6lan` is the place for it, but this doc did not check what it keeps.

**What should not happen.**
- No drop and no cache change on the event.
- Whether the AP should refuse an override that conflicts with a live binding is a separate enforcement decision for
  the operator (ADR 0023). This doc does not propose it.

## 5. What is still needed before an operator go

1. **A second site:** HomePods' bench (the AP's own binding conflicts over the doc 100 window, real devices only).
   Phones and laptops with IPv6 privacy addresses and roaming are the likeliest benign ND changes, and this lab has
   none.
2. **Synthetic attacks through the real path:** `arpspoof` against a LAN client and against the gateway, an IPv6
   NA-override spoof (for example `parasite6`), and ICMP Redirects from a station.
3. **The operator's go.**

## 6. Limits

- **One lab, IoT devices only.** Only 16 IPv6 addresses were seen claimed. Privacy addresses, roaming and sleep are
  not represented.
- **Per-device files.** Neighbour traffic between hosts that are not among the 27 devices is not in the data.
- **A meter, not a kernel.** Table sizes and cooldowns are not modelled.
