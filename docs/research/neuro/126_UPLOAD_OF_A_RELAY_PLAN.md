<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 126: Does its upload give a relay away? (2026-12-27)

- **Status:** done. **No: the amount of upload does not give a relay away on a TV** (§7). A normal TV uploads 99 to 331 MB on its busiest day, as much as many relays. §1 to §6 were
  written before any upload was counted.
- **Why:** a hijacked TV box that rents out the line (Kimwolf, doc 119 §2) is found by none of our rules. Doc 125 showed that the number of places cannot find it, because a normal
  TV talks to as many.
- **Idea:** a TV mostly receives. A relay must send on to its operator what it fetched for a stranger, so it uploads about as much as it downloads.

## 1. What relays carry, from two papers

| Service, place | Source | Total | Upload a device and day, computed as half |
|---|---|---|---|
| PacketStream, USA | Huang: 2 devices, 2,735 GB | 6,450 MB a device and day | 3,225 MB |
| Honeygain, USA | Stanford: 1 device, 26.9 h, 3,017 MB | 112 MB an hour | 1,346 MB |
| PacketStream, USA | Stanford: 1 device, 42.2 h, 713 MB | 17 MB an hour | 203 MB |
| Honeygain, USA | Huang: 2 devices, 141 GB | 333 MB a device and day | 166 MB |
| PacketStream, China | Huang: 8 devices, 371 GB | 219 MB | 109 MB |
| IPRoyal, USA | Huang: 2 devices, 57 GB | 134 MB | 67 MB |
| Honeygain, China | Huang: 8 devices, 13 GB | 8 MB | 4 MB |

Sources: [Barnes and Vezich Tamayo](https://www.scs.stanford.edu/26wi-cs244c/proj/residential_proxy.pdf), table A2, and [Huang and others](https://arxiv.org/pdf/2404.10610), §3.1 and table 2, 3 June to 31
December 2022, 212 days. This corrects doc 124 §1, which says that Huang gives no figure per device.

- **Half is our reading, not theirs.** Neither paper gives upload apart. If the total holds only one of the two legs, the upload is up to twice as high. The smaller reading is used.
- For Huang the days are counted as if all devices ran all the time. If not, an active day was higher.
- **One service differs by a factor of 8 and more** between the studies, so no figure stands for a service. The devices stood in a university and on rented servers, not in homes.
- Huang §5 supports the idea: the connection to the operator sends much more than it receives.
- **"Upload to one address" is not used.** Honeygain rotated over 10 operator addresses, PacketStream kept 8.

Rule 118 does not see such a relay: it needs 50 MB in a minute, or 100 MB in 15 minutes to one address.

## 2. No lab relay

The first version of this plan had a harmless relay of our own in the lab. It is **dropped**: we would write it ourselves, so its upload would be what we program, and the run would prove nothing. It was
built and tried for one minute (38 orders, 38 pages back); its upload was not looked at, and it is removed.

## 3. The count on the TVs

- The five development files of doc 125 (Sony twice, Hisense, TCL non ACR, Fire). They were read for places and names, not for upload. The six sealed files stay closed.
- One TV for each file, both network ports together, 14 bytes taken off, as in doc 125 §8. Only traffic with outside addresses.
- **Exact repeats must be removed.** They hit only the outgoing side: 26% of the outgoing rows in the Sony file and 51% in the Fire file, none of the incoming ones (packet counts by the review). With them, Fire's
  upload would read about twice too high.
- **Only packets above 100 bytes count,** in both directions. A TV that streams sends millions of small receipts (TCP acknowledgements), and these are no upload of content. A relay loses its receipts and small requests
  too, so its real figure is a little lower than in §1. The value 100 is not changed after a look.
- **Reading U:** all upload in 24 hours, the highest of all windows that slide by one minute. A window with missing hours can only read too low, so its hours are printed.
- Printed only, no choice from it: the highest hour, because no paper says how a relay spreads over the hours; and upload divided by download.

## 4. The bar, fixed now

- **Limit:** twice the highest U of the five TVs.
- **Useful if the limit is at most 100 MB in 24 hours.** With a margin of two, that is a relay that uploads at least twice the limit, it reaches 3 of the 7 published figures; without the margin 5 of 7.
- Above 100 MB **the idea ends here** and nothing more is read.
- If it is useful, a separate plan follows for a test on the six sealed TVs, with the bar of 0.14 alerts per device-day and at least 21.4 days.

**Prediction:** not useful (70%). Fire and Google TV send many statistics, and one busy day of one TV decides.

## 5. What it could not show

- Real relays in homes: their volume, pauses and disguise.
- Devices that upload by nature: cameras, doorbells, video calls, consoles that stream, backups. The rule would be for TVs and streaming boxes only.
- Relays that carry little.
- Homes: the TVs were used by a script.

## 6. Order

1. This corrected plan and the tool are committed. 2. One count on the five files. 3. Recount by the intel-data session. 4. The result, whatever it is.

## 7. Result: not useful, the idea ends

One count on 2026-12-27, 21:16 UTC, with plan and tool at `207101a56`; tool SHA-256 `3317097c255dbfeb78c52a4da0e9733fa2b2442e14188006a0c95e99b7c17c1a`. The recount by the intel-data session gave the same figures.

| TV | Hours with a frame | Upload | Download | Upload / download | Busiest 24 hours | Busiest hour |
|---|---|---|---|---|---|---|
| Fire | 292 | 1,034 MB | 110 GB | 0.009 | 105 MB | 9 MB |
| Hisense | 170 | 616 MB | 81 GB | 0.008 | 147 MB | 12 MB |
| Sony | 214 | 769 MB | 124 GB | 0.006 | 109 MB | 10 MB |
| Sony non ACR | 216 | 923 MB | 47 GB | 0.019 | **331 MB** | 31 MB |
| TCL non ACR | 150 | 508 MB | 49 GB | 0.010 | 99 MB | 11 MB |

**Limit: twice 331 MB = 662 MB in 24 hours, against at most 100 MB to be useful.** It would reach 2 of the 7 published relays. The result does not hang on the one busy Sony: with the quietest TV
alone the limit would be 199 MB, also too high.

- **What is different is the balance, not the amount.** A normal TV uploads 0.6 to 2 MB for 100 MB it receives, a relay, as we assume (§1), about as much as it receives. This was printed only and nothing is chosen from it. It is no
  rule yet: the same TV streams 5 to 14 GB a day, and that hides a relay of some hundred MB in any daily balance. Whether quiet hours show it is a new question with its own plan. The five TVs have now been
  looked at for upload, so only the six sealed ones could test it.
- **For heqk:** no rule from this. A hijacked TV box that behaves like a quiet relay stays unseen by our rules on places, names and upload. What remains against it is what does not need its traffic pattern: known
  bad addresses and names, contacts inside the home to the debugging port 5555, through which such boxes are taken over (proposed, doc 119 §5 row 1), and keeping TVs
  away from other devices.
