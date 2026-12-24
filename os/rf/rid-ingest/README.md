<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# rid-ingest

The Layer-1 front end: from what a Bluetooth controller and a Wi-Fi chip report while
scanning, to Remote ID evidence. Receive-only. See the workspace [README](../README.md) for
scope, verification status and boundaries.

| Module | Input | Output |
|---|---|---|
| `hci` | An HCI LE Meta event (legacy or extended advertising report) | Each report's address, RSSI, PHY, advertising set and data; `ExtAssembler` joins a fragmented extended report |
| `escan` | A Broadcom FullMAC scan result (`brcmf_escan_result_le`) | The BSS's BSSID, chanspec, RSSI and information elements |
| `track` | Remote ID payloads keyed by transmitter | One merged `RfEvidence` per transmitter, in a fixed-size table |
| `Ingest` | Either kind of event | Calls back with the merged track |

A legacy Bluetooth advertisement carries one 25-byte Remote ID message, so the identifier and
the position arrive in separate advertisements. `track` joins them: the newest value wins, a
lost position fix does not erase the last position, entries expire, and the oldest entry is
replaced when the table is full.

Two more things arrive in pieces and are joined here:

- **A long advertisement.** A controller reports a Bluetooth 5 advertisement that does not
  fit one report as several, each but the last marked "more to come". `ExtAssembler` joins
  one such advertisement at a time, keyed by address and advertising set. It drops one the
  controller truncated, one longer than 512 bytes, and one whose next fragment is more than
  200 ms late (a value chosen here), and counts each case.
- **Authentication pages.** A signature is sent as up to 16 Authentication messages. `track`
  joins them per transmitter and reports where the set stands. **Nothing is verified.** The
  joined bytes stay in the table, are not copied into the evidence, and go when the entry
  expires. A page that arrives before any identifier or position creates no entry; it is
  picked up when the transmitter repeats it.

**Not called by the kernel.** The layouts are the ones heqk's CYW43455 drivers already read
on CM5, checked against Linux `hci.h` and brcmfmac `fwil_types.h`. The extended report's
status bits and the way a host joins fragments follow Zephyr's `hci_types.h` and host
`scan.c` (Apache-2.0); no code from them is here. Only inputs built from those layouts have
been parsed — no capture from a real controller, chip or aircraft.

Known limits of the joining: if a controller interleaves the fragments of two advertisers,
the second one's are dropped; a final fragment lost between controller and host leaves the
next report from that advertiser joined to the stale part until the 200 ms limit passes.
