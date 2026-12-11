# heqk kernel audit, 2026-12-09: data path, drivers, detection per OSI layer, and the fix plan

Scope: the AP product's frame path end to end. That covers Wi-Fi (CYW43455 SDIO/SDPCM), wired LAN (RTL8111 on eth1), WAN (GEM via RP1, PPPoE, VLAN) and the management sub-interface. For each path, which detector sees which frame, and what the drivers do with the descriptor rings.

Method: a static read of origin/main `07c0833fd`, in two sweeps (data path and drivers; detection coverage), plus the open rows of the build plan and the gap register. Every finding below marked **verified** was re-read in the code by the kernel architect before it entered this plan. Line numbers are from `07c0833fd`.

## Status, 2026-12-10

The status column in the tables below is the audit's own ("verified" = the finding was re-read in the code). What has been fixed since:

| Batch | State | PR |
|---|---|---|
| A1–A4 (L2 trust) | fixed; A1, A2, A4 with metal rows (A3 needs a wired eth1 client) | #2215, #2227 |
| B1–B3, C1–C3, C5–C7 | fixed, QEMU rows; B3, C1 and C6 still want a metal row (eth1 unplugged, WAN down with two stations) | #2214 |
| B4 (GEM RX BNA) | checked on metal: no re-sync needed | #2230 |
| C4 | fixed | `322564d43` |
| D1, D2, D4–D8 | fixed | #2216 |
| D3, D9 | fixed (rule 123 records its drop) | #2222 |
| D10 | fixed: the benchmark replays through the AP's entry points | #2223, #2226, #2228 |
| E (new detectors) | with Neuro: E6 measured (doc 101), E5 measured (doc 102); each waits for the operator's go. The HTTP lens runs on the bench (doc 100). | — |
| E2, E4 | **approved by the operator, 2026-12-11, event-only** (events and evidence; no drop, block, quarantine, rate limit, NAT or forwarding change). E2: a LAN client's Router Advertisement, dropped by the router before the IDS, is recorded as rule 121. E4: an overlapping IPv4 fragment, refused by the NAT, is recorded as rule 136. `[P-drop-events]`; QEMU proof | the E2/E4 PR |
| F1, F3 | fixed, metal rows | #2224, #2225 |
| F2 | closed | — |
| F7 | fixed: a FIN or RST no longer takes the priority lane | #2275 |
| F4 | fixed: UDP and ICMP echo fragments pass the NAT without reassembly, strictly in order; `[P-nat-frag]`; metal row in `docs/design/metal-evidence/20261210-nat-fragments-metal.md` | #2279 |
| F5 | built, QEMU proof only (`[P-lanport]`): wired <-> Wi-Fi unicast, proxy-ARP and discovery through the G10 relay rules; IPv6 on the wired port (RA, neighbour discovery, routing). Behind the bench feature `lanbridge` (not in the shipping line). **No metal row yet**: the bench has no wired client on eth1, and the change turns on the RTL8111 accept-all-unicast bit, which only metal can confirm | the F5 PR |
| F6 | **approved by the operator, 2026-12-11**: 8 remote peers per mapping (was 4). Scope: address-dependent filtering unchanged; one peer never inherits another peer's mapping; endpoint-independent UDP mapping is NOT the default (a separate decision). Gates before merge: QEMU green, the CM5 row green, the eight-peer case with overflow and eviction tested. `[P-nat-peers]`; +64 KiB .bss; metal row in `docs/design/metal-evidence/20261211-nat-peers-metal.md` | the F6 PR |
| G61, G62, M6/M9/M10− | done, metal rows | #2217, #2231 |
| H | done (−118,784 B) | #2220 |

## Trace (what was followed)

- **Wi-Fi → WAN:** `cyw43::ap_poll` (SDPCM / glom) → AP loop → `lan_ids_first` + `verdict_lan` (ARP, VLAN) → `ap_handle_data` (DHCP, ARP) → `station_relay` → `client4` (lease bind, `net::parse`, `verdict_lan`, classify) → `forward4` (policy, Shield, `nat::outbound_redirect`, MSS clamp, incremental checksums) → `uplink::wan_tx` (PPPoE / VLAN) → `gem::tx_frame`.
- **WAN → Wi-Fi:** `uplink::wan_poll` (GEM RX, VLAN strip, ARP consumed) → martian floor → `wan6` / `wan4` (`ip_held`, `verdict_wan`, `nat::inbound`, policy, Shield) → `cyw43::ap_tx`.
- **eth1:** `rtl8111::rx_next` → `ap_handle_data_into` → `client4(ETH1)` → `forward4`; the return path is `rtl8111::tx_frame`.
- **Management:** `apcore::on_mgmt_frame` → `nat::inbound` → `packet::verdict` (unscoped).

## Findings and fix batches

Each batch is one PR (or a short series), gated in QEMU and, where it touches a driver or the air, on the CM5 bench. Batches A–D are kernel fixes that can go in now. E needs Neuro's measurement or an operator go, because each item is a new rule. F lists router features that are larger. G is ARI. H is the image size.

### A. L2 trust (security): first

| id | Finding | Status | Fix |
|---|---|---|---|
| A1 | DHCP keys every message on BOOTP `chaddr` and never compares it with the frame's source MAC. One station can release another's lease (the victim is then BindDropped until it re-DHCPs) or empty the pool with random `chaddr`s. `cyw43.rs:6024-6034`, `dhcpwire.rs:149`. The same flaw exists on eth1. | verified | Drop and count a DHCP message whose `chaddr` ≠ Ethernet source (Wi-Fi and eth1). An AP has no relay agent in front of it, so the two must match. |
| A2 | The WAN gateway MAC is re-pointed by **any** ARP frame naming the router IP (any opcode, any target, promiscuous GEM), and WAN ARP never reaches the IDS. One gratuitous ARP on a shared WAN segment redirects all NATed traffic. `uplink.rs:1870`. | verified | A mismatch only schedules a re-ARP of the gateway. `gw_mac` changes only on a reply to that request, addressed to our MAC (the next-hop cache already works this way). The event is counted. |
| A3 | eth1 skips the PS-13 fix: ARP, VLAN and DHCP frames are answered without `lan_ids_first` / `verdict_lan`, so rules 101/102/110/112/127 never judge a wired client. `main.rs:5937`. | verified | The same `lan_ids_first` gate as Wi-Fi, before `ap_handle_data_into`. |
| A4 | Rule 127 (ARP poisoning) is bypassable: the who-has table does not record the requester, so an attacker can solicit his own forged reply. A non-conflicting reply overwrites the binding, so the genuine owner raises the alert, and the event names the victim. `rules.rs:505-526, 649`. | to verify | Record the requester; only the requester's own who-has makes a reply solicited; never overwrite a binding inside its hold time; attribute the event to the claiming MAC. |

### B. Driver memory ordering and stalls

| id | Finding | Status | Fix |
|---|---|---|---|
| B1 | GEM RX reads the length word after the USED bit with no read barrier. The descriptors sit in Normal Non-Cacheable memory, so the two loads may be reordered and a stale length can be used. `gem.rs:862-871`. | verified | `dmb oshld` after the USED test. |
| B2 | GEM TX and RTL TX hand ownership over (USED=0 / OWN=1) with no store barrier after the address words. `gem.rs:1014-1018`, `rtl8111.rs:739-742`. | to verify | `dmb oshst` before the ownership store. |
| B3 | RTL `tx_frame` spins up to 1,000,000 device reads and then reuses the buffer while OWN may still be set; callers do not check the link. With eth1 unplugged, each WAN reply for an eth1 flow can stall the AP loop. `rtl8111.rs:745-749`, `main.rs:6097`. | to verify | Check link before TX, use a bounded short wait, reset TX on timeout, count it. |
| B4 | GEM `rx_bna_recover` toggles RE without re-syncing the software ring index (the TX side documents a reset to slot 0). `gem.rs:906-918`. | suspicion | Metal check first (inject BNA on the bench); re-sync the index if RE resets it. |

### C. Data path correctness

| id | Finding | Status | Fix |
|---|---|---|---|
| C1 | IPv4 between Wi-Fi stations stops when the WAN is down: `client4`, which holds the station relay, only runs if the uplink is usable or the destination is the device. `main.rs:5705-5709`. | verified | The gate also passes a destination inside the LAN. |
| C2 | Uncounted drops: inbound fragments (`nat.rs:594-597`), `forward4` with no mgmt NIC or an unresolved default gateway (`apcore.rs:321, 365`), `McDenied`, and the mgmt path's oversize drop. | to verify | One counter each, on the console beat and `/api/diag`. |
| C3 | NAT accepts a TCP header of 8–19 bytes, rewrites its ports, and leaves the checksum stale. `nat.rs:525` vs `433`. | to verify | Require the full 20-byte TCP header. |
| C4 | `classify_tiers_n` reads TCP flags and the JA4 payload from the frame, not bounded by the IP total length (Ethernet padding, the GEM FCS). `packet.rs:444-496`. | fixed (audit-c4-ip-end) | Bound by `ip_end` (`PacketMeta::payload_off`): SYN/SYN-ACK flags and the JA4 slice come from inside the datagram only. |
| C5 | `policy::facts` and `reject4` read ports from non-first IPv4 fragments, and `reject4` may answer with an RST built from payload bytes; there is no check of an unspecified or broadcast source. `policy.rs:921-940`, `reject.rs:62-87`. | to verify | No ports for a non-first fragment; no reject to 0.0.0.0, broadcast, or a non-first fragment. |
| C6 | The eth1 RX drains one frame per loop iteration (WAN: 32–64). `main.rs:5931`. | to verify | A budget like the WAN's. |
| C7 | The inbound ICMP-error translation leaves the quoted L4 checksum unchanged. `nat.rs:655-660`. | to verify | Adjust it incrementally. |

### D. Detection attribution and rule bugs (IPv6 parity first)

| id | Finding | Status | Fix |
|---|---|---|---|
| D1 | IPv6 frames through `classify` are attributed to source 0.0.0.0: `src` comes from `eth_ipv4_src`. IPv6 hits on 1/2/3, 201–204 and 119 collapse into one event per 60 s for the whole network. `packet.rs:373`. | to verify | Pass the IPv6 device key (`srckey::v6_attrib`) into classify. |
| D2 | An IPv6 TLS ClientHello is fingerprinted twice (`ja4::observe6` under the lease, then `observe_dev` with src 0): 125/126 fire attributed to 0.0.0.0 and `HELLOS` counts twice. `apcore.rs:1193`, `packet.rs:496`. | verified | `classify` skips JA4 for IPv6 (it is already done under the lease). |
| D3 | Rule 123 says "observe, never a drop", but the same frame is then dropped as malformed by `classify_tiers_n` (`parse` returns None). `rules.rs:630`, `packet.rs:514`. | verified | Make the two agree. Either pass an unparseable-extension frame (the rule's stated intent, with ext-header users protected) or record the drop. The choice is the operator's; the default proposal is to pass, as the rule comment says. |
| D4 | An IPv6 port scan only bumps console counters (`srckey::note_v6_scan`) and raises no event. `rules.rs:813`. | to verify | Fire rule 113 with the IPv6 device key. |
| D5 | The IPv4 IOC blocklist checks only the source address. A LAN device connecting out to an IOC C2 is not detected. IPv6 checks both. `bpf.rs:281`. | verified | Check the destination too on LAN-ingress frames. |
| D6 | Rule 135 alerts once per flood (only when the run equals 3 s) and attributes the event to the victim. `rules.rs:1846, 1854`. | to verify | Re-alert while the run lasts (every refire period), and record the victim as the target, not the source. |
| D7 | Direct-mapped sets double-count on collision: the MAC-flood set (rule 111, a known noise source) and the lateral peer set (rule 117). `ratelimit.rs:171-178`, `behavioral.rs:292-299`. | to verify | Count only an insert into an empty slot, or use a small associative set. |
| D8 | `skip_observers()` is called up to three times per frame, so the shed counters and rule 129's count are inflated; the doc lists only half of what it pauses; rule 129's `src` (a count) renders as an IP address. `packet.rs:430-462`, `inspshed.rs`, `rulecat.rs:88`. | to verify | One decision per frame; doc and rendering fixed. |
| D9 | The brute-force cooldown leaks to a colliding tuple; corroboration axes are mislabelled (125/126 as beacon, 124 as lateral); `is_internal` and `is_lan_v4` disagree on 100.64/10; rule 301 needs flags == 0x02 exactly and IHL = 5. `behavioral.rs:565-586`, `rules.rs:1280-1295`, `bpf.rs:261`. | to verify | Small fixes, one gate row each. |
| D10 | `detbench` sends every non-LAN-IPv4 frame (ARP, IPv6) into `verdict_wan`, so it measures a path the AP never runs (no lease gate, no RA drop, no WAN ARP consumption). Doc 63's "met" for 127/102/121 does not carry over. `detbench.rs:104-108`. | fixed (audit-d10-ap-replay) | A second detbench pass replays the corpus through `client4` / `forward4` (SNAT), `lan_ids_first`, `wan4` (replies addressed to the WAN and their SNAT port) and drops WAN ARP as the uplink does; CI gates both passes. First run: identical to the direct pass on every class (17/17). |

### E. Detection gaps per layer (each is a new detector: Neuro's measurement and an operator go first, as for rules 132/133)

- **L2:** no DHCP detector (pool exhaustion, rogue DHCP server; A1 fixes the trust bug, not the detection). Rules 121/122 (rogue RA, RA flood) are unreachable for Wi-Fi clients, because `ip6lan::on_lan` drops a client RA before the IDS (`ip6lan.rs:512`). The WAN gateway ARP spoof is not an event (A2 makes it one). The MAC-flood rule cannot act on the AP (one port, fixed Uplink role).
- **L3:** no ICMP Redirect (v4 type 5, v6 137), NA-override spoof or rogue DHCPv6 detector; fragment overlap (teardrop) passes as proto 0. Pre-IDS drops (lease bind, truncation, martian floor, SAVI) leave counters, never evidence; rule 120 exists only in sepdiag builds.
- **L4:** no UDP or ICMP scan detector, and no ping sweep. No ACK/RST/FIN, UDP or ICMP flood toward the router's own WAN address. No IPv6 flood rules at all (130/131/133/135/114/301/132 return early on IPv6).
- **L7:** DNS over TCP/53 is not analysed; tunnelling is per name only (no query rate or unique-subdomain volume); Shield's DNS checks are IPv4 only. The HTTP lens (H1–H6) is designed, not built: waiting on Neuro.

### F. Router features (larger; the order is proposed)

1. **ICMP feedback:** Time Exceeded on an outbound TTL ≤ 1; Fragmentation Needed for DF IPv4 over the PPPoE / Wi-Fi MTU; IPv6 Packet Too Big (RFC 8200 requires it). Today DF traffic over 1492 B on PPPoE black-holes; the MSS clamp covers IPv4 TCP only.
2. **IPv6 MSS clamp** and a Wi-Fi size guard on `Wan6::Deliver`.
3. **`wan4` IDS placement:** judge after the destination filter, so other hosts' traffic on a shared WAN segment stops feeding the meters, and after un-NAT for the LAN-keyed rules (130/131/135), as IPv6 already is. **Management path gates:** `ip_held`, Shield reply rewrite, `verdict_wan`, the oversize counter.
4. Fragment forwarding (reassembly or pass-through with the first fragment's mapping), with counters at least.
5. eth1 IPv6, and eth1 ↔ Wi-Fi reachability.
6. NAT address-dependent filtering keeps 4 remotes per mapping; P2P/ICE with more peers loses inbound. Raise it or make it endpoint-independent for UDP (an operator policy choice). **Decided 2026-12-11: raise it to 8, keep the filtering** (see the status table).
7. The Wi-Fi TX priority queue lets a payload-less FIN/RST overtake data of the same flow.

### G. ARI

- **G61** (automatic 80 → 40 → 20 step-down) and **G62** (tie-break): built on branch `ari-g61-g62`, `[P-ari]` Q28–Q31 green on the host.
- **G63:** closed as a measurement artifact (metal experiments 7/8, 2026-12-02).
- **Metal:** M6 (`ari-fail <s> 80`), the M9 re-run and M10− (no WAN at boot) are now unblocked.

### H. Image size

Main plus the `planner` bench feature no longer fits the 5 MiB HBoot slot (5,249,880 B; dropping `emmchs` gave 5,253,976 B). The shipping line still fits, but the margin is small. Any shipping growth (E, F) needs room, so H runs before F: measure per-feature cost, then find the cheapest cuts (debug strings in shipping builds, duplicate tables).

## Outside the kernel's own decision

PS-29 (clean rewrites of six GPL-derived driver sections: counsel / operator), PS-12 (HBoot field update: operator decision), G46 sign-off, KR-9 (vendor key; it unblocks shipping KR-5 and KR-2 PR-4), G4 (Infineon production firmware), the HTTP lens (Neuro).

## Order of work

A → B → C → D (one PR each, QEMU gate rows added per fix, metal for A2/A3/B) → G metal rows → H → F. E items go to Neuro as requests with the evidence above. Progress is posted on tracker #1815.
