<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# heqk: what is left for the MVP, and the phased plan (2026-12-09)

Baseline: origin/main `861ea5718`. That includes audit batches A–D (#2214, #2216, #2215), G61/G62 (#2217), the
rule-302 storm fix (#2219) and gap H (#2220). Sources:
- [the kernel audit of 2026-12-09](heqk-kernel-audit-2026-12-09.md);
- the Conductor's `os/conductor/STATUS.md`, `KERNEL_REQUESTS.md` and `WORKER_CORE_SYNC.md` (read 2026-12-09);
- hookprobes' comments since 2026-12-08;
- [the build plan](heqk-kernel-build-plan-2026-12.md);
- the release-gate scope (`docs/release/g46-review-scope.md`).

## Status, end of 2026-12-09 (main `42f8ba23e` + #2231)

All the kernel MVP items in section 4 are done and proven on metal. The throughput row's second half was measured
the same evening (no measurable cost from a model job).

| Item | PR | Metal |
|---|---|---|
| Phase 1: C4, D9 (+ D3 record the drop), H-1 | merged earlier | H-1 rows posted to the Conductor |
| Phase 1: B4 GEM RX BNA | #2230 | BNA injected; the GEM resumes by itself and keeps its RX pointer across an RE bounce: no re-sync code (`metal-evidence/20261209-gem-rx-bna-metal.md`) |
| Phase 2: D10 both passes; WAN, IPv6 and L2 classes | #2223, #2226, #2228 | — (CI gate, 27 classes, both passes) |
| Phase 2: per-layer metal rows | #2227 | every row raised its rule, attributed to the Pi; L2 events now name the sending station (`metal-evidence/20261209-osi-inspection-metal.md`) |
| Phase 3: ARI M9, M6 (MVP row), M10− | #2231 | all PASS; M6 is one automatic step since G61 (`metal-evidence/20261209-ari-mvp-rows-metal.md`) |
| Phase 3: shipping headroom on CI | — | `ap-size-gate: payload 2764880 / 3137736 bytes (headroom 372856)` at `42f8ba23e` |
| Phase 3: throughput row | — | TCP 111.9 / 103.0 Mbit/s alone, 110.6 / 104.2 during a planner model job (`metal-evidence/20261209-ap-throughput-metal.md`) |
| Phase 4: F1, F3; F2 closed | #2224, #2225 | F1 Time Exceeded and the PMTU path on metal |
| Phase 6: backend fields | #2229 | `/api/health` → `inspection` live on the CM5 |
| Found on the way | #2232 | the boot IDS bench put a fake rule-112 "broadcast storm" from 100.64.0.77 into Mission Control at every boot |

**For the UI session (phase 6):**
- `/api/health` → `inspection`, all integers, at most one beat old: `ids_drop_out`, `ids_drop_in`, `bind_drop`,
  `eth1_ids_drop`, `chaddr_spoof`, `gw_claims`, `gw_refresh`, `frag_drop`, `too_big`, `icmp_ttl`,
  `icmp_frag_needed`, `frag_out`, `icmp_limited`, `too_big_drop`, `v6_icmp_err`, `v6_icmp_limited`,
  `eth1_nolink`, `eth1_busy`, `wan_events_suppressed`.
- Detections: rule 127 now names the poisoning device as `src_ip`, with the claimed address in `dst_ip`. Rule 102
  carries the device instead of an empty source.

Still open:
- phase 5 (the HTTP lens, bench only, and the Neuro detector requests);
- the release gates and the soak, which stay with the operator.

## 1. What hookprobes asks of the kernel (priority)

There are no open hookprobes PRs and no kernel issue filed. The sync file has two open asks for the kernel:

| # | Ask | Source | Kind | Status |
|---|---|---|---|---|
| H-1 | Two `[P-model-prof]` rows at the BATCH1 auto-select merge commit (#2208), with no flag: one core, then three cores (LONE2 + AHEAD 1024, golden window). The answer must be the same 586 B. Expected: about 197.6 ms per answer token on one core, about 125 on three. | Conductor, 2026-12-09 | bench row | **next on the bench** |
| H-2 | An observe-only **bench** HTTP lens in EL0, transcribed from `http_rules_v5.py` (R-W1..R-W5, the H1–H6 thresholds). It must match v5's counts exactly before anyone looks at bench data: the doc 64 lab gives 17 incidents in 16 groups; lab benign gives 0; UNSW dev gives 0. Home alert counts stay unread until Neuro's pre-registration is merged and the operator says go. Afterwards, tell Neuro how many device-days the bench can capture. | Neuro via the Conductor, 2026-12-09 | new detector (L7) | **operator go 2026-12-09: bench only**, observe-only, never shipped |

The rest of the Conductor's open list waits on the operator or the vendor key, not on kernel work:
- KR-9: the release model trust; the vendor key pair does not exist yet.
- KR-3 item 5: network leases; ADR 0071 has them "not decided".
- The shipping job dispatcher, and KR-5 in shipping: both follow KR-9.

## 2. Inspection per OSI layer: what is validated, and where

Proof levels:
- **Q**: a QEMU gate row in `validate.sh` (every PR).
- **B**: the detection benchmark (`tools/detbench`, every PR). It replays through `verdict_wan`, not the AP entry
  points (audit D10).
- **M**: CM5 metal evidence.

| Layer | What is inspected (rules) | Proof | Open |
|---|---|---|---|
| L2 data link | Malformed ARP (101); ARP spoof (102); L2 structure (110); MAC flood (111); broadcast storm (112); ARP cache poisoning with requester tracking (127, A4); DHCP `chaddr` = sender (A1); eth1 behind the same gate as Wi-Fi (A3). The WAN gateway MAC is taken only from a solicited reply (A2). | Q: `[P8-l2]`, `[P8-l2struct]`, `[P-ap-lan-l2]`, `[SEPDIAG-A1]`, `[SEPDIAG-A4]`, apsepdiag 112 and STRUCT. B: arp_spoof. M: Gate-R[ap] LAN rows (2026-12-03). | A1–A4 have no metal row yet. There is no DHCP detector (E-L2). Rogue RA from a Wi-Fi client is dropped before the IDS and raises no event (E-L2). |
| L3 network | IPv4/IPv6 parse, which fails closed (VLAN cap, truncation); IOC blocklist on source and destination (302, D5); rogue RA and RA flood on the WAN (121/122); unparseable IPv6 (123); IPv6 attribution to the device (D1); fragments get no ports and no reject (C5). | Q: `[P8-raflood]`, apsepdiag RAGUARD, `[SEPDIAG-D7]`. B: all classes pass through the L3 parse. | D3: rule 123 says "observe", but the frame is dropped; the operator chose "record the drop" (2026-12-09). No ICMP Redirect, NA-override or rogue DHCPv6 detector (E-L3). Fragment overlap passes as protocol 0. |
| L4 transport | Signature ports (1/2/3); TCP flag scans (201–204); port scan (113, now IPv6 too); one-port sweep (133); SYN flood (130/301); UDP reflection (131); UDP flood from one device (132); TCP no-flags flood (134); packet flood toward one host (135); brute force (124); new-connection and resource shed (114/115/129). Since C4, flags are read inside the datagram only. | Q: `[P8-tcp]`, `[P8-scan]`, `[P8-syn]`, `[P8-synsrc]`, `[P8-flow]`, apsepdiag 134/135/SCAN/SHED. B: portscan, c2port, syn_victim, ssdp_reflect, udp_flood, port_sweep, slowscan, ssh_brute, slowbrute. M: DET-01 24 h run (#1127). | No UDP or ICMP scan detector and no ping sweep. No IPv6 flood rules (E-L4). |
| L5–L6 session / presentation | TLS ClientHello: JA4 IOC (125), DNS bypass to a Shield-blocked name (126), once per hello (D2); Noise sessions in the kernel. | Q: `[P19-noise-over-udp]`, the JA4 rows in `[P8-l7b]`. | JA4 from GEM frames: covered by C4. |
| L7 application | DNS tunnelling/DGA (119); DNS sinkhole/RPZ and Shield (`[P20-dns-sink]`); beaconing (116); exfiltration (118); lateral movement (117); behaviour change (128); L7 payload signatures (helper #3); evidence and corroboration (Neuro N0). | Q: `[P8-l7]`, `[P8-l7b]`, `[P8-l7oracle]`, `[P20-dns-sink]`, `[P11-dnsfwd]`, apsepdiag CORR. B: dga, beacon, jitterbeacon, exfil, slowexfil, lateral, dnstunnel. M: Neuro evidence on the CM5 (2026-11-23). | DNS over TCP/53 is not analysed. Tunnelling is judged per name, not by query rate. Shield's DNS checks are IPv4 only. HTTP lens: H-2. |

**Verdict.** Every layer from L2 to L7 has detectors on the shipping path and a QEMU gate row on every PR. Two holes
in the validation itself:
1. The detection benchmark does not replay through the AP's own entry points (D10). Its "detected" figures for
   127/102/121 do not prove the shipping path.
2. The audit fixes A1–A4, C1 and B3 have QEMU rows but no metal row. *(Status 2026-12-09: A1, A2 and A4 (rule 127) have metal rows in
   `metal-evidence/20261209-osi-inspection-metal.md`. A3 and B3 need a wired client on eth1, and C1 a second Wi-Fi
   station; this bench has neither, so those three stay QEMU-only until the hardware is there.)*

Phase 2 closes both.

## 3. Phased plan

Each phase ends with a status comment on tracker #1815. Bench rows run one at a time.

### Phase 1: kernel priorities (now)

1. **C4** (TCP flags and JA4 bounded by the IP datagram): branch `audit-c4-ip-end`. The PR follows a green
   validate.
2. **H-1:** the two BATCH1 auto-select prof rows on the CM5, posted to the Conductor.
3. **D9:**
   - the brute-force cooldown leak;
   - corroboration axis labels;
   - `is_internal` against `is_lan_v4`;
   - rule 301's exact-flags and IHL check.

   One PR.
4. **B4:** inject a GEM RX BNA on the bench. Re-sync the ring index only if the hardware resets it.
5. **D3, decided by the operator 2026-12-09: record the drop.** The fail-closed drop stays; rule 123's text and event
   say the frame was dropped. This goes in the D9 PR.

### Phase 2: inspection validated end to end, layer by layer

1. **D10, step 1 done (audit-d10-ap-replay):** a second benchmark pass replays through `client4` / `forward4`
   (SNAT), `lan_ids_first` and `wan4` (each reply addressed to the WAN and its SNAT port); WAN ARP is consumed as on
   the board. CI gates both passes. First result: identical to the direct pass on all 17 classes, so the
   benchmark's "detected" figures hold for the AP's own IPv4/L2 path. **Step 2:**
   - IPv6 through `client6` / `wan6`;
   - L2 corpus classes: DHCP `chaddr` spoof, gateway ARP spoof on the WAN, rogue RA from a client, and solicited
     self-poison (127);
   - ~~an internet-side flood toward the router's WAN address~~ **done (audit-d10-step2):** three classes against
     the WAN address 100.64.7.9, gated on both passes:
     - `wan_portscan` (1,024 SYNs, no answers): only rules 2 and 302 fire. Rule 113 does not, by design, because the
       scan tier needs server evidence (ADR 0049 D3) and the router answers nothing.
     - `wan_synflood` (3,000 SYNs from spoofed sources): rule 130 fires. Before this change rule 302 raised **607
       events, one per spoofed source**. Outside WAN sources are now budgeted at 10 events per rule per minute
       (`rules::wan_event_ok`, counted in `WAN_EVENT_SUPPRESSED`; the wire verdict is untouched): 11 events.
     - `wan_udpflood` (10,000 frames at 2,000/s): rule 135 fires.

     For F3: all three are caught by `wan4`'s IDS before un-NAT, and none of them un-NAT at all. So moving the
     judgement after un-NAT would gain nothing for attacks on the router.
2. **Metal attack rows on the CM5**, from the Pi client (Wi-Fi) and from eth1, one layer per row:
   - L2: 127 and A1;
   - L3: 302 on the destination;
   - L4: 113/201–204, 130, 132, 135;
   - L5–L7: 125/126, 119, 116.

   Each row records the event and its attribution (device, not 0.0.0.0). This includes the A2 (gateway ARP on the
   WAN) and A3 (eth1) rows.
3. Evidence note: `docs/design/metal-evidence/<date>-osi-inspection-metal.md`.

### Phase 3: metal backlog and throughput (the image fits again)

1. **ARI:** M6 (`ari-fail <s> 80`, the automatic step-down), the M9 re-run, and M10− (no WAN at boot).
2. The throughput row: AP NAT TCP/UDP alone, then during a planner model job. Gap H made room for the planner
   image.
3. Re-measure shipping-image headroom on CI after #2220 and record it.

### Phase 4: router correctness (F, shipping bytes)

1. **F1, ICMP feedback — done (f1-icmp-feedback), `[P-ap-icmp]` + `[P-ip6 lan]`. IPv4: Time Exceeded, Fragmentation Needed with the WAN MTU (1492 on PPPoE), RFC 791 fragments for a non-DF packet; IPv6: Time Exceeded and Packet Too Big; at most 20 errors a second. Metal row (traceroute + a DF ping over 1492 from a client) waits for the next bench image.** The plan entry was:
   - Time Exceeded on TTL ≤ 1;
   - Fragmentation Needed for DF IPv4 over the PPPoE/Wi-Fi MTU;
   - IPv6 Packet Too Big, which RFC 8200 requires.

   Today DF traffic over 1492 B on PPPoE black-holes. **This one is an MVP defect, not a feature.**
2. **F2 — closed without code (2026-12-09):** an IPv6 MSS clamp, and a Wi-Fi size guard on `Wan6::Deliver`. On the
   shipping line, `wifi-bigtx` gives a 1514-byte Wi-Fi frame. The RA advertises MTU 1492, so a client's IPv6 SYN
   carries MSS 1432 and every inbound packet fits. A client that ignores the RA MTU now gets Packet Too Big (F1). The
   496-byte Wi-Fi limit exists only in builds without `wifi-bigtx`, which do not ship.
3. **F3:**
   - **Management path: done (f3-mgmt-path-checks), `[P-apcore-mgmt]`.**
     - What changed: `on_mgmt_frame` now refuses a held sender (ADR 0053) and judges replies with `verdict_wan`.
       Under PS-14 the sender came in on the WAN port and is never a LAN device. The reply then gets the scan-response
       credit and Shield's reply hook, and a frame too big for Wi-Fi is counted in `in_too_big`.
     - Before: the path skipped all of these, and the unscoped `verdict` let rule 126 enforce on an upstream host.
   - **`wan4` after un-NAT: not changed (D10 step 2, 2026-12-09).** The three internet-side benchmark classes are a
     WAN port scan, a spoofed SYN flood and a UDP flood. `wan4`'s IDS catches all three before un-NAT, and none of
     them un-NAT at all. Judging after un-NAT would name the LAN victim only for traffic that already matches a
     client flow, at the cost of a second judgement for everything else. Kept as is.
4. **F4:** fragment counters at least. Forwarding fragments comes after the MVP.
5. **F5–F7:** after the MVP unless the operator says otherwise:
   - eth1 IPv6;
   - the NAT remote count (an operator policy choice);
   - TX queue order.

### Phase 5: new detectors (E), through Neuro

Each item goes to Neuro as a request with the audit's evidence. Each is built only after Neuro's measurement and the
operator's go, as for rules 132/133:
- the HTTP lens (H-2): operator go 2026-12-09, bench only, built after phase 2;
- a DHCP detector;
- rogue RA from a client as an event;
- UDP/ICMP scan and ping sweep;
- ICMP Redirect;
- IPv6 floods;
- DNS over TCP and query-rate tunnelling.

### Phase 6: Mission Control

This starts after phases 1–2, as requested. The backend work is mine; the UI belongs to the designer. Expose the new
counters and events, and list the API fields for the UI session:
- `chaddr_spoof`, `gw_claims`, eth1 `ids_drop`, `frag_drop`, `nolink`/`busy`;
- the IPv6 device attribution.

## 4. What is left for the MVP

**Kernel (mine):**
- Phase 1 items 1, 3 and 4;
- Phase 2, the per-layer validation on metal;
- Phase 3 item 1 (M6 is the ARI MVP row);
- Phase 4 items F1–F3.

**Operator decisions (answered 2026-12-09):**
- D3: record the drop.
- The HTTP lens (H-2): go, bench only.
- **Soak: no 72 h re-soak yet.** Features still need fixing before any long stress test. Each phase runs shorter
  stress rows (hours) instead. The REL-05 72 h soak passed on `cand-23c611eb8` (2026-11-27). The shipping line has
  changed 6 times since (`smp`, `conring`, `idle-deep`, `emmchs`, `gem-async-tx`, `ctl-kick-fast`), plus the audit
  fixes and the packed firmware, so a full soak on the freeze candidate comes back to the operator once phases 1–4
  are done.

**Release gates (operator / external):**
- the G46 security review: rows 1–4 before shipping, and the sign-off file;
- PS-29: clean rewrites of the GPL-derived driver sections (counsel);
- KR-9: the vendor key; it unblocks KR-5 and KR-2 PR-4 in shipping;
- CMP-02: written clearance for the RAM correction in shipping;
- TC-01..04: key custody, OTP, SEC-3 fuses, RPMB;
- REL-06/07/08 and DET-01 sign-off;
- G4: the Infineon production firmware (test firmware 7.45.317 is never shipped);
- PS-12: the HBoot field update.

**After the MVP:**
- x86 (ADR 0068);
- M4 flow sharding (parked);
- M3.4 SDIO DMA (operator 2026-12-07);
- F4–F7.
