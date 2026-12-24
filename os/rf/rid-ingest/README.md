<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# rid-ingest

The Layer-1 front end: from what a Bluetooth controller and a Wi-Fi chip report while
scanning, to Remote ID evidence. Receive-only. See the workspace [README](../README.md) for
scope, verification status and boundaries.

| Module | Input | Output |
|---|---|---|
| `hci` | An HCI LE Meta event (legacy or extended advertising report) | Each report's address, RSSI and advertising data |
| `escan` | A Broadcom FullMAC scan result (`brcmf_escan_result_le`) | The BSS's BSSID, chanspec, RSSI and information elements |
| `track` | Remote ID payloads keyed by transmitter | One merged `RfEvidence` per transmitter, in a fixed-size table |
| `Ingest` | Either kind of event | Calls back with the merged track |

A legacy Bluetooth advertisement carries one 25-byte Remote ID message, so the identifier and
the position arrive in separate advertisements. `track` joins them: the newest value wins, a
lost position fix does not erase the last position, entries expire, and the oldest entry is
replaced when the table is full.

**Not called by the kernel.** The layouts are the ones heqk's CYW43455 drivers already read
on CM5, checked against Linux `hci.h` and brcmfmac `fwil_types.h`. Only inputs built from
those layouts have been parsed — no capture from a real controller, chip or aircraft.
