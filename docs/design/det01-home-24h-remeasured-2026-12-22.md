<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# DET-01 re-measured: the same 24 household hours on the 2026-12-21 kernel

**Status: for operator review. DET-01 stays BLOCKED; no rule was changed.** First measurement and method:
`det01-home-24h-2026-11-13.md`. Same corpus (24 hourly captures, headers only, kept on the capture host, never uploaded),
same tool (`tools/detbench/run.sh`, QEMU, one image per hour, state starts fresh each hour). Kernel: main `bc1bad342`.
Content rules (DNS names, TLS ClientHello / JA4, 125, 126) cannot be measured on headers.

## Result

**8,910,148 frames, 24 of 24 hours: 77 alerts, down from 768. 0 frames dropped in the main detection pass.**

| Rule | 2026-11-13 | 2026-12-21 | Cause |
|---|---|---|---|
| 121 Rogue IPv6 router advertisement | 756 | 48 | exactly 2 per hour: the home router and a lifetime-0 border router, each alerting once per replayed hour (#1772, DET-01 proposals 1 and 2). The hourly restart of the state inflates this; a device that stays up should alert far less (not measured) |
| 127 ARP cache poisoning | 10 | **27** | the home router answering ARP for its Wi-Fi clients, or a client claiming its own address back afterwards (all 23 alerts whose details were kept; the tool keeps the first 3 per rule and hour) |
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

## For the operator to decide

1. **Rule 127, proposal 3 (recommended: approve).** Stop alerting when the established router answers for other addresses,
   and do not let such an answer take over the client's binding. Keep alerting when anyone else claims an address, above
   all the router's. Expected to remove most or all of the 27; to be proven on this corpus and the synthetic
   `arp_spoof` attack before merge.
2. **Rule 116, proposal 4 (recommended: accept, no exemption).** One product alert a day, observe-only. Exempting a
   relay's address range would also hide a real beacon through it.

Engineering, no decision needed: register the simulated WAN address in the detbench AP pass, print that pass's first
hits, and raise the time limit for large hours.
