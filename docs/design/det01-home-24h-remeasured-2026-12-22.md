<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# DET-01 re-measured: the same 24 household hours on the 2026-12-21 kernel

**Status: accepted by the operator on 2026-12-24; the gate passes once the sign-off file `det01-false-positives` is
merged. No rule was changed.** First measurement and method:
`det01-home-24h-2026-11-13.md`. Same corpus (24 hourly captures, headers only, kept on the capture host, never uploaded),
same tool (`tools/detbench/run.sh`, QEMU, one image per hour, state starts fresh each hour). Kernel: main `bc1bad342`.
Content rules (DNS names, TLS ClientHello / JA4, 125, 126) cannot be measured on headers.

## Result

**8,910,148 frames, 24 of 24 hours: 77 alerts, down from 768. 0 frames dropped in the main detection pass.**

| Rule | 2026-11-13 | 2026-12-21 | Cause |
|---|---|---|---|
| 121 Rogue IPv6 router advertisement | 756 | 48 | exactly 2 per hour: the home router and a lifetime-0 border router, each alerting once per replayed hour (#1772, DET-01 proposals 1 and 2). The hourly restart of the state inflates this; a device that stays up should alert far less (not measured) |
| 127 ARP cache poisoning | 10 | **27** (0 without the home router's own frames, see below) | the home router answering ARP for its Wi-Fi clients, or a client claiming its own address back afterwards (all 23 alerts whose details were kept; the tool keeps the first 3 per rule and hour) |
| 116 Beaconing | 2 | 2 | one iCloud Private Relay connection; one bench SSH poll (artefact) |

**Rule 127 went up because of #2215** (audit A4, 2026-12-09). Same busy hour, kernel just before that commit: 2 alerts;
kernel at that commit: 6; main: 6. The change closed a real bypass (an attacker answering his own who-has), so it should not
be reverted.

## The AP's own code path (audit D10 second pass)

39 alerts in 24 hours: 127 26, 135 9, 116 2, 118 2. The two largest hours needed a longer limit than `run.sh`'s 1800 s.

- **40,309 frames dropped, all `lan4-bind-drop`: a replay artefact.** The replay leases each MAC the first address it
  uses; the home router forwards for four. Checked in three hours: the frames the capture predicts equal the frames
  dropped (5,840 / 645 / 12,131), all from the router. On the product the device is that router. **Not covered:** a
  customer's own routing extender behind the device would send such frames.
- **Rule 135: a replay artefact in the 3 alerts inspected (of 9).** The target is the replay's simulated WAN address, which
  the harness does not register as the device's own. The AP loop registers it for DHCP, static and PPPoE
  (`ratelimit::set_local_ip(1, …)`), and the rule skips it.
- **Rule 118: correct on the 1 alert inspected (of 2):** a device uploaded 59 MB to one server within 60 s (threshold 50 MB).

## Decisions

1. **Rule 127, proposal 3: withdrawn on 2026-12-22, see below.** The operator approved it that day on this document's
   recommendation; building it showed the recommendation was wrong.
2. **Rule 116, proposal 4: no exemption (operator, 2026-12-22).** One product alert a day, observe-only. Exempting a
   relay's address range would also hide a real beacon through it.

## Rule 127: the 27 alerts come from the capture position, not from the rule

The proposed exemption (the router established by its IPv6 router advertisements may answer ARP for its clients) was built and
replayed on the ARP and ICMPv6 frames of all 24 hours, then **not shipped**:

| Kernel and frames | main pass | AP path |
|---|---|---|
| main | 27 | 27 |
| with the exemption | 2 | **27** |
| main, station ARP only (13,127 frames; the home router's own frames left out) | **0** | **0** |

- **It does nothing on a device.** There, rule 127 judges ARP from LAN stations only: WAN ARP is consumed by the uplink, and a
  station's router advertisement is dropped before the step that learns a router. No router is ever established.
- **Nothing needs exempting.** In the capture the household's router is one more LAN sender. On the product, HookProbe is
  that router, and its own proxy ARP answers do not pass the rule.
- **Still open:** a second router or a range extender doing proxy ARP on the LAN would alert as in the capture. On the
  wire it looks the same as a poisoner, so this stays an observe-only alert.

Engineering, no decision needed: register the simulated WAN address in the detbench AP pass, print that pass's first
hits, and raise the time limit for large hours.
