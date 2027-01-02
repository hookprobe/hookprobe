<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# UNSW-IoTraffic: every use of the recordings and of the saved tables

Part of the register entry `unsw-iotraffic` ([sources.json](../../../tools/intel-data/registry/sources.json)); moved here on 2026-12-29 because the entry was full. **A use is entered here before the count, and its result afterwards.** The data are spent for each question listed: a second look at the same question is no test.

"Halves" are each device's days before and after its cut. "Recounted" means that the intel-data session counted again with its own program, written from the plan's text. From doc 120 on every result was recounted and equal; doc 127's homes were rescored only.

| Date | Use | Read | Result |
|---|---|---|---|
| to 2026-12-24 | docs 61, 98 to 105 | second half among others | see the documents |
| 2026-12-25 | docs 110, 111: malware download, slow scans | first half to develop, second half once | 0 alerts in 1,053 device-days |
| 2026-12-26 | frame headers | all | of 95,543,405 frames none has a public IPv6 address, IP length 0 or a second VLAN tag; 7 are cut short |
| 2026-12-27 | doc 115: rules 117, 118 | all days | 0 alerts in 1,497.03 device-days (117 not tested: no inside admin connection) |
| 2026-12-27 | docs 117, 119: web rules v6; DNS answers, inside contacts | first half | see the documents |
| 2026-12-27 | doc 120: minutes with a sent frame | first half | see the document |
| 2026-12-27 | doc 122: uploads to new places | first half to develop, second half once | PASS on used data |
| 2026-12-27 | doc 123: missing names | the same | PASS on used data, 0 in 583.9 device-days |
| 2026-12-27 | doc 124: many places | the same | PASS on used data, 0 in 769.5 device-days |
| 2026-12-28 | doc 127: ports without answer | all days, once | PASS, 0 in 1,497.03 device-days |
| 2026-12-28 | doc 128: hours at a new place | first half only | FAIL. **Second half unread for this question** |
| 2026-12-28 | docs 129, 130: what an advert filter would cause | name tables, both halves | estimates: 23 blocked lookups, from 2 of 27 devices; missing-names rule 0 hours with an alert in 1,567.46 device-days. No rule was tuned |
| 2026-12-28 | doc 132: names as questions to filter programs | name tables | no rule tested; entered afterwards. Section 9: 0.73% and 0.01% of rows (answers); by name and minute 1.97% and 0.01% |
| 2026-12-28 | doc 133: learned blocking | names | false alarms only, 8 of 181 names |
| 2026-12-29 | doc 138: places in any 24 hours, from the first byte | all days | NOT DECIDED by name (27 to 61, limit 48); 147 by /24. Recounted |
| 2026-12-29 | doc 139: the same after a made-up loss of all names | all days | plain stays below 48 (30), strict does not (88). Recounted; one small extra look by intel-data at the highest windows |
| 2026-12-29 | K-NIR, [new or rare](../knir-new-or-rare-2026-12-29.md): places new to device and home | all days | FAIL: 0.172 per device-day (limit 0.048), 90.9% silent (at least 95%). Recounted; one extra look by intel-data without doubles, fails too |
| 2026-12-30 | doc 141: how long a place stays new (1 to 30 days), uploads of 1 MB or more | all days, both halves beside it | An estimate on used data. Any 24 hours inside the new time: 30 days keep both bars (5 alerts in 2,012 device-days). The sum since the first contact, as the kernel counts: breaks the bar per device at 2 days (9 alerts; 0.154, limit 0.14). Recounted, 216 of 216 lines; one small extra look by intel-data at the alerts per device |
| 2027-01-01 | **doc 143: which category the kernel's own identification gives each of the 27 devices** | one pass over all recordings in `pcaps.zip`; kept outside the repository: each device's DHCP requests (host name, vendor class, option 55) and the mDNS and SSDP frames it sent | **0 of 27 start as single-purpose at the moment the kernel asks, 0 with the DHCP requests alone, 1 (a printer) after everything they said.** 14 devices have no request in the recording before the kernel's moment. Recounted with a separate program for the recordings (the class itself comes from the kernel's code in both): 27 of 27 devices equal in all four answers. Nine devices of different kinds (cameras, a hub, a photo frame, a voice assistant, health devices) send the same option 55 list, 1,3,6,12,15,28,42; the kernel's table calls it one product, a voice assistant, at confidence 96. Read once from a copy of `pcaps.zip` with the recorded checksum. The saved table holds host names, serial numbers and device ids of the laboratory: counts and categories only leave it, no training, and each later use is entered here first |
| 2027-01-02 | doc 144: which DHCP option 55 lists the 27 devices send, and which of them stand in the kernel's table | doc 143's saved table only, its DHCP requests; no recording is read again | **11 different lists; 3 stand in the kernel's table, and with the corrected kernel none of the 27 devices is named by it.** The list of nine devices (eight makers) and the one called "IP Camera (Generic)" (one device) come with a `udhcp` vendor class every time, so the kernel skips them; the one called "Minimal IoT" (three devices) is below the confidence the kernel needs. No used entry is shared by two makers without that vendor class. Recounted with a separate program: 11 of 11 lists equal. Entered before the count. Not blind: intel-data saw these lists at doc 143's recount, and doc 143 already names the list that nine devices send. Only lists, counts, the first word of the vendor class and the kernel's own entry leave the table: no device name, host name or address. No rule, no limit, no training |

The 27 extracted recordings matched the names, sizes and CRC-32 values in `pcaps.zip`; they were deleted on 2026-12-25, the zip is kept ([ARCHIVE.md](ARCHIVE.md)).
