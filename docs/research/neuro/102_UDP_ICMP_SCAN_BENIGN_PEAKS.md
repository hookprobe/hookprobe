# 102: UDP scans, UDP sweeps and ping sweeps (audit E5): benign peaks on dev data (2026-12-10)

**Asked by:** HomePods, through the Conductor. It is item E5 of `docs/roadmap/heqk-kernel-audit-2026-12-09.md`: no
UDP or ICMP scan detector, and no ping sweep. Each new detector waits for Neuro's measurement and the operator's go,
as rules 132–135 did.

**Operator go for this measurement:** 2026-12-10, in the Neuro session: "Yes, measure E5".

**Kind:** a measurement on dev data only (the UNSW dev half, as in docs 98 and 101), not a held-out test. No sealed or
spent set was read.

## 1. Answer

- **Benign UDP and ICMP traffic stays far below any sensible scan threshold here.** Over 27 IoT devices (about 116
  device-days), the highest readings for any one source were:
  - 6 unanswered UDP ports in 10 s, and 4 closed-port answers (ICMP port unreachable) in 10 s;
  - 7 unanswered destinations for one UDP port in 60 s (NTP, port 123);
  - 8 unanswered ping destinations in 60 s.
  Rule 113's TCP bars are 50 and 100 ports; rule 133's is 64 destinations.
- **One benign source needs a design rule** (§4): DNS replies that arrive after a device has closed its port draw ICMP
  port-unreachables. Over 30 minutes this reads 38 distinct "closed ports" against the replying server. A slow
  tier must not count an unreachable that answers a reply. With such replies left out, the 30-minute peak is 4.
- **IPv6 has nothing to measure here:** no echo requests, one port-unreachable, peaks of 1.
- **The evidence is narrow.** These are IoT devices only. The traffic most likely to look like a UDP scan on a real home
  comes from laptops and phones: BitTorrent DHT, WebRTC/ICE, games, VPN clients, LAN discovery (§5). A second site is
  needed before any go (§6).
- **Criterion 1 is not met:** no UDP/ICMP scan capture exists in any unread set.

## 2. Method

**Script.** `tools/neuro-research/lab/e5_benign.py`, once per device, over the frames before the device's cut day.
One UNSW file holds one device's frames, filtered by its MAC. The same code reads IPv4 and IPv6.

**Meters.** None exists in the kernel yet, so these are the shapes of rules 113 and 133 carried to UDP and ICMP. Each
keys on a source address and is reported twice: with the device as the source (a LAN device scanning out) and with its
peers as the source (someone scanning the device).

| Meter | What it counts | Shape it borrows |
|---|---|---|
| u10 | Distinct UDP (host, port) one source sent to in 10 s | 113 (no evidence) |
| u10_unans | The same, minus those that answered with UDP | 113 with ADR 0049 D3's "no answer, no count" turned round |
| u10_unr | Distinct (host, port) for which an ICMP port-unreachable came back to the source in 10 s (v4 3/3, v6 1/4) | 113's closed-port answer (RST) |
| unr1800 | The same over 30 minutes | 113's slow tier |
| s60 | One source and one UDP port: distinct destinations in 60 s | 133 |
| s60_unans | The same, minus destinations that answered from that port | 133 |
| p60 | Distinct destinations of echo requests in 60 s (v4 8, v6 128) | 133 for ICMP |
| p60_unans | The same, minus destinations that sent an echo reply | 133 for ICMP |
| q60 | Distinct destinations of other ICMP queries in 60 s (v4 13/15/17, v6 139) | — |

**Rules of the reading.**
- A UDP frame that answers one sent the other way (same two hosts and ports) within 60 s is a reply, never a probe
  (conntrack's view). Without this, a DNS resolver answering a device's random source ports would read as a scan.
- Multicast and broadcast destinations never count as distinct destinations.
- Windows open at a key's first event and are scored when they close, so an answer inside the window is credited.
  Answers after the window are not, so readings are at or above a meter that waits longer.
- **Time order.** 19 of the 27 UNSW files jump backwards in time between stretches that are in order (usually by about
  a day; in five files also to timestamps near 1970). A frame earlier than its window's start opens a new window, so a
  window never spans a jump. The first run here lacked this and read 417 where the true peak is 3; that led to the
  correction of doc 101 (its §8).

**Checks on synthetic captures** (scratchpad, 2026-12-10), the same shapes built on IPv4 and IPv6:
- a UDP port scan of 100 ports on one host in 5 s: 60 closed (port-unreachable), 10 answered;
- a sweep of port 161 over 70 hosts in 18 s, 5 answered;
- a ping sweep of 80 hosts in 40 s, 30 answered.

Both families read exactly the built counts: u10 100, u10_unans 90, u10_unr 60, s60 70, s60_unans 65, p60 80,
p60_unans 50. The 15 UDP answers were classed as replies, so the peers read 0. A second copy of the capture, with other
ports, stamped a day earlier and placed after the first, gave the same peaks (not doubled).

**Run.** 2026-12-10, 09:57:02–09:57:54 EET, 4 processes, no errors. Per-device output, without MACs:
`data/e5/unsw_dev.jsonl`. Script SHA-256 at the run: `e1ccf23e4608c54ca53c7ca272fd050b0091f70f71b6a51332e8e9323c1794f8`.

## 3. Results: the highest benign reading over all 27 devices

**Volume.** IPv4: 47,492,174 frames; 2,431,306 unicast UDP, of which 1,122,035 were replies; 830,315 echo requests;
0 other ICMP queries; 62,445 port-unreachables. IPv6: 1,208,296 frames on 12 devices; 231,288 unicast UDP (191,265
replies); 0 echo requests; 1 port-unreachable.

| Meter | Device as source (IPv4) | Peers as source (IPv4) | IPv6, either side |
|---|---|---|---|
| u10 | 14 (Amazon Echo) | 2 | 1 |
| u10_unans | **6** (Samsung camera) | 2 | 1 |
| u10_unr | **4** (Philips Hue) | 3 (the server replying to the August doorbell, §4) | 1 |
| unr1800 | 4 | **38** (the same, §4) | 1 |
| s60 | 14 (Amazon Echo, port 123) | 1 | 1 |
| s60_unans | **7** (Philips Hue, port 123) | 1 | 1 |
| p60 | 8 (Netatmo camera) | 1 | 0 |
| p60_unans | **8** (Netatmo camera) | 1 | 0 |
| q60 | 0 | 0 | 0 |

**Closed windows at or above 8 / 16 / 32 / 64** (all devices, both sides):
- u10_unans: 0 / 0 / 0 / 0;
- s60_unans: 0 / 0 / 0 / 0;
- p60_unans: 3 / 0 / 0 / 0 (the Netatmo camera pinging 8 internet hosts that do not answer).

The UDP sweep readings are all NTP (port 123) or DNS (53): devices asking several time servers at once.

## 4. The one benign source to design around: late DNS replies

The August doorbell sent 54,096 ICMP port-unreachables over 54 days, to 3 hosts, one of them on the LAN. All but 2
carry, inside them, a reply from a server port (DNS, source port 53, in the peak window) that reached the doorbell after
it had closed the query's port. To a meter, the sender of those replies looks like a host probing closed ports:
- 3 distinct ports in 10 s (harmless);
- **38 distinct ports in 30 minutes,** which a slow tier modelled on rule 113's would count.

Checked over all 27 devices (scratchpad script, 2026-12-10): leaving out every unreachable whose inner source port is
a server port (53, 67, 68, 123, 443, 1900, 3478, 5353), no prober reaches more than 4 distinct ports in 30 minutes.

**Rule for the design:** an ICMP port-unreachable whose inner packet is itself a reply is not scan evidence. Two ways to
tell, either enough:
1. the inner packet answers a conversation the unreachable's sender started (rule 135's conversation table holds this);
2. its inner source port is a server port the sender queried (53, 123, 443/UDP and so on).

A UDP scanner's probes go from one client port to many server ports; the inner packets of the unreachables they draw
are queries, not replies, so this rule costs no detection.

## 5. Proposed shapes and levels (for HomePods; observe-only, as the invariants require)

The project's invariants already make UDP and slow ICMP scanning observe-only by construction, so these are event
levels, never drops.

| Detector | Key and count | Proposed level | Benign peak here | Margin |
|---|---|---|---|---|
| UDP port scan | Source and **one destination host**: distinct ports with no UDP answer, in 10 s | ≥ 50 (113's bar) | ≤ 6 | ≥ 8× |
| UDP closed-port evidence | Prober: distinct (host, port) port-unreachables in 10 s, §4 rule applied | ≥ 20 | 4 | 5× |
| UDP slow tier | The same over 30 minutes, §4 rule applied | ≥ 100 | 4 with the §4 rule (38 without) | 25× |
| UDP sweep | Source and one port: distinct unanswered destinations in 60 s (133's shape) | ≥ 64 (133's bar) | 7 | 9× |
| Ping sweep | Source: distinct unanswered echo destinations in 60 s | ≥ 64 | 8 | 8× |
| ICMP query sweep | Source: distinct destinations of timestamp / mask / node-information queries in 60 s | ≥ 8 | 0 | — |

**Notes.**
- **Key the UDP port scan per destination host, not per (host, port) pair across all hosts.** A nmap-style UDP scan
  hits many ports on one host. Peer-to-peer traffic (BitTorrent DHT, WebRTC/ICE, games) hits one or a few ports on
  many hosts, many of which never answer; across all hosts it could read in the hundreds on a laptop. The per-host
  count is never higher than the u10 reading measured here, so its benign peak is ≤ 6 too.
- **Sweeps of many hosts on one port** are 133's shape. A DHT client sends to many hosts, but on scattered ports, so it
  should not fill one port's key; a second site has to confirm that.
- **IPv6:** key internet sources by /64 and LAN devices by device key, as in doc 101 §5. A ping sweep of a /64 is not
  practical, so IPv6 sweeps target known or guessed addresses; the same counts apply.
- **Multicast and broadcast:** skip them, as here. A broadcast ping (smurf amplification) is a different detector.

## 6. What is still needed before an operator go

1. **A second site with laptops and phones:** HomePods' home bench, as for doc 101.
   - Run `e5_benign.py` on a home capture (or the kernel meters, observe-only) and send per-meter peaks only, both
     sides, no addresses.
   - Ideally the capture includes a BitTorrent client, a video call and a game console or phone game. These are the
     benign traffic most like a UDP scan.
   - **Gate:** if a peak comes within 2× of its proposed level, revisit that detector.
2. **Attack evidence (criterion 1):** none exists unread. The way forward is synthetic gates in `[P-…]` rows now
   (`nmap -sU`, `nmap -sn`, `masscan -pU`), and a held-out capture later. Acquiring one needs the operator's approval,
   and its use must be pre-registered.

## 7. Limits

- **One lab of IoT devices,** with no router, laptops or phones.
- **Dev half only.** Measured per device file, so traffic between other hosts is not seen.
- **Meters, not a kernel.** No kernel code exists for these detectors; slot tables and refire cooldowns are not
  modelled. Answers after a window closes are not credited, so readings are upper bounds.
- **Older UNSW scripts were not re-checked for time order.** The shared converter (`unsw_to_d1.py`) already guards
  its windows against negative gaps, and docs 98 and 101 are re-checked in doc 101 §8. The other UNSW readers under
  `tools/neuro-research/bench/` were not checked here.
