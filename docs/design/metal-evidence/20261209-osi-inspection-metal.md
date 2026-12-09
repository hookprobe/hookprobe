# Inspection across the OSI layers on metal — CM5, 2026-12-09

MVP gap plan 2026-12-09, phase 2, item 2. Each row sends one attack shape from the bench Pi (a Wi-Fi client of the
AP, 10.99.0.10), then asks Mission Control (`/api/detections`) for a **new** detection of the expected rule. The
detection must be attributed to the Pi itself: the device, never 0.0.0.0. Targets are documentation addresses (RFC
5737), the AP, or 1.1.1.1. Script: `tools/diagnostics/cm5-osi-rows.sh` (rows run one at a time).

**Image:** `osi-2ac628014`, main at #2226 (F1, F3, D10 step 2): the shipping line plus `wifi-diag`, payload
2,789,480 B. It was installed over the air as a trial; the AP was live and the Pi leased again within 2 minutes.

## Results

| Layer | Row | Rule / check | Result |
|---|---|---|---|
| L2 | ARP announcements claim the unleased 10.99.0.200 from two sender MACs | 127 ARP poisoning | **raised**. Before the fix it named the *claimed* address; on the fix image `src 10.99.0.10 → dst 10.99.0.200` |
| L2 | the same frames (ARP sender MAC differs from the frame source) | 102 ARP spoofing | **raised**. Before the fix 0.0.0.0; on the fix image attributed to the Pi |
| L2 (A1) | a DHCPDISCOVER whose `chaddr` is not the sender's MAC | refused, `chaddr_spoof` | 0 → **1** |
| L2 (A2) | from the WAN gateway's segment, an ARP reply claiming the gateway 10.100.0.1 from a fake MAC, unicast to the CM5 | not learned, `gw_claims` | 0 → **2**; `gw_refresh` 2; the Pi's HTTPS through the AP still worked (94 ms) |
| L3 (F1) | UDP with TTL 1 | ICMP Time Exceeded **from 10.99.0.1** | **pass**. The image before F1 answered nothing |
| L3 (PMTU) | a 1500-byte DF datagram | Fragmentation Needed | **pass**: MTU 1492 from the upstream router 10.100.0.1 (the PPPoE hop is the fortress's; the CM5's WAN is Ethernet 1500), translated back through the AP's NAT. No black hole |
| L3 | a connection to an IOC-listed address (203.0.113.9) | 302, keyed on the device (audit D5) | **raised** by the C2-port row: `src 10.99.0.10 → dst 203.0.113.9`. The separate IOC row an hour-cooldown later saw none, as designed (#2219) |
| L4 | TCP to 203.0.113.9:4444 | 1 Known C2 port | **raised**, attributed to the Pi |
| L4 | raw TCP NULL / FIN / Xmas / SYN-FIN probes | 201 / 202 / 203 / 204 | **all four raised**, attributed to the Pi |
| L4 | UDP flood to one internet host, 5,000/s for 5 s | 132 | **raised**, attributed to the Pi |
| L7 | 60 DGA-shaped lookups through the AP's resolver | 119 | **raised**, attributed to the Pi |
| L7 | TLS with SNI `example.org` (Shield-blocked) straight to 1.1.1.1, no DNS | 126 DNS bypass | **raised**, attributed to the Pi |
| L7 | a connection to one host every 60 s (±1 s) for 20 min | 116 beaconing | **raised**, attributed to the Pi |
| — | after every row | Mission Control answers | HTTP 200 throughout |

## Finding: L2 events did not name the sending device

A station's ARP carries no IPv4 source, so the L2 tier had no device to attribute it to.
- **Rule 102** went out as 0.0.0.0.
- **Rule 127** named the address being claimed. Nothing pointed at the poisoner.

**Fix (this PR):** `apcore::lan_l2_ids` runs the PS-13 L2 gate (`lan_ids_first` + `verdict_lan`) inside
`rules::with_v6_attr` with the sender's lease. The same mechanism already attributes the AP's IPv6 events (audit D1).
Both call sites use it, Wi-Fi and eth1. Rule 127 now names the device, with the claimed address as the event's
destination, when the sender holds a lease. The benchmark's AP-path replay uses the same helper.

**On metal:** image `osi2-2ac628014` (this branch: shipping line plus `wifi-diag`, payload 2,789,480 B, trial boot). The same
ARP row raised 127 as `src 10.99.0.10 → dst 10.99.0.200` and 102 as `src 10.99.0.10`. Validate and the
detection benchmark passed: every class detected on both passes, no storm.

## Not run on metal, and why

- **113 port scan, 130 SYN flood on one service, 135 flood toward one LAN host:** each needs a LAN victim that
  answers. The bench has one client, and the AP's own replies are not inspected. The CI detection benchmark covers
  all three on the AP's own entry points (D10, both passes).
- **125 known-malicious JA4:** the bench IOC pack lists no JA4 fingerprint. The benchmark covers it.
- **eth1 rows (A3):** no wired client is cabled on this bench (`[P9-rx] SILENT`). A3 is covered by validate
  (`[P-ap-lan-l2]` shapes on the shared gate).

## Script fixes found on the way

- **Raw-socket rows:** they first piped the sudo password and the Python script through one stdin. Once sudo had
  cached credentials it read no password, so the password line reached Python as code, and three probe rows sent
  nothing (BAD 202/203/204 on the first run). The script now goes over as a file first.
- **DHCP row:** a datagram socket cannot bind UDP 68 while the Pi's own client holds it. The row now builds the frame
  on a packet socket.

Logs: `~/heqk-metal-logs/20261209-osi/` on the bench host (one file per row).
