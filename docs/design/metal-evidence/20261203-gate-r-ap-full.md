<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Gate-R on the AP image, the full matrix (PS-13), CM5 metal, 2026-12-03

**Result: `GATE-R[ap]: PASS`. 31/31 heqk-owned rows proven in ONE run, 0 fail; 2 rows off-device (L5/L6, the NAC
state machine).** The six rows the AP's WAN cannot carry (F1, F5, F8, F9, F10, L3) were sent from the LAN side by
the bench Pi as a Wi-Fi station. The other 25 came over the WAN (fortress enp4s0, VLAN 100), as on 2026-12-02.
Per-row verdicts: `20261203-gate-r-ap-full-rows.txt` (gate-r-run.py output, unedited).

## Setup
- Image: `apsep4`, an apsepdiag bench build of branch `ap-lan-arp-ids` (this PR), heqk8.img sha256 `e81d903455f0a673…`,
  5,129,576 B, OTA'd over the committed main AP image, committed on health. The main AP image was OTA'd back afterwards
  and committed; the Pi rejoined.
- WAN: `GATE_R_PROFILE=ap-wan` from fortress. LAN: `GATE_R_PROFILE=ap-lan` (#1922, #1925), from the Pi (wlan0,
  built-in radio, lease 10.99.0.10), raw socket, each row judged on its own serial slice.
- sepdiag self-tests on the board: A1A2, CORR, RAGUARD, SCAN, SEG, SHED, STRUCT all PASS.

## LAN rows
| Row | Expectation | Result |
|---|---|---|
| F5 | 34-byte unpadded ARP: rule 101 DROP | rule 101 DROPx1 |
| F10 | ARP sender != frame source: rule 102 observed, never a DROP | rule 102 PASSx1 |
| F8 | stacked 802.1Q: rule 110 DROP | rule 110 DROPx1 |
| F1 | 42-byte unpadded ARP: no 101/110, while ARP is proven to reach the IDS | PASS |
| F9 | malformed ARP header (hlen/plen 99): rule 101 DROP | rule 101 DROPx1 |
| L3 | ARP flip-flop: rule 102 observed, never a DROP | rule 102 PASSx1 |

## What the runs found (all on 2026-12-03)
1. **Run 1, tooling:** an apostrophe in a `${VAR:?msg}` message swallowed `PI_IF` / `PI_IP`. The Pi printed the
   generator's usage text. Fixed in #1925.
2. **Run 2, product defect (this PR):** every LAN row was sent (40 frames each) and none reached the IDS. A
   station's ARP went to the AP's own responder and to proxy-ARP, and a VLAN-tagged frame to the ignore path, all
   without `packet::verdict_lan`. Rules 101/102/110 could never judge a Wi-Fi client, so a station doing
   ARP-spoof MITM went unseen. Fixed: `apcore::lan_ids_first`, IDS before anything answers.
3. **Runs 2–3, regression (this PR):** rule 101 never fired on a truncated ARP. Its program uses min_len 42 as
   its "complete packet" leg, and XC-11 made the dispatcher skip short frames. Wired frames are padded to 60 B, so
   only Wi-Fi shows it. Fixed: `rules::arp_truncated`.
4. **Runs 3–4, tooling:** one event per (rule, source) per 60 s (`ALERT_DEDUP_SECS`, by design), and every LAN row
   comes from one station. The second row of each same-rule pair had no event. Same-rule rows are now more than
   60 s apart (#1925).

Logs on fortress: `~/heqk-metal-logs/20261203-gate-r-ap-{full-run1-quotebug,full,run3-arpfix,run4,run5}/`.
