<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 122: A device sends much to a place it never used. Is that rare enough to report? (2026-12-27)

- **Status:** plan, written before any count.
- **Why:** gap 7 of doc 119. Rule 118 reports 50 MB in a minute or 100 MB in 15 minutes. In our lab it missed thefts of
  8 and 50 MB. A lower limit for every upload would report cameras and photo backups all day.
- **Idea:** judge only uploads to a **new** destination. The kernel already remembers which destinations a device used
  (`pairbase.rs`), but only as background for the model. Nothing is reported from it.

## 1. Question

How often does a harmless device send X MB or more to a destination within 24 hours of its first contact? Which X keeps
that rare?

## 2. Data

| Part | What | Use |
|---|---|---|
| Development | UNSW-IoTraffic, 27 smart-home devices, each device's days before its cut | choose the numbers |
| Set aside | the same devices from the cut on | tried once, with the numbers committed before |
| Our lab (doc 118) | thefts of 8 MB, 50 MB in fifty pieces, 120 MB. The 48 MB theft is left out: its recording holds 11.5 MB, the rest was lost | check of the arithmetic only: every place is new there |

- The set-aside part is not unseen. Doc 115 read both halves for uploads per minute and per 15 minutes, among other work.
  Nobody looked at new destinations. The set stays "spent, new question".
- These are smart-home devices only. **Computers and phones contact new places every day. Nothing here speaks for them**, and a
  rule would first be limited to single-purpose devices.

## 3. How it is counted

- **Sent:** IP bytes in frames from the device's hardware address to an address outside the home, IPv4 and IPv6. No
  broadcast, no multicast.
- **Destination,** three ways side by side:
  - `ip`: the address;
  - `net`: the /24 (IPv6: /48);
  - `name`: the registered domain that the latest DNS answer to the device gave for that address, otherwise `net`.
- **New:** the first 24 hours after the device's first frame to that destination, counted in whole hours.
- **Learning:** nothing is reported in the first 3 days after the device's first frame.
- **Alert:** one per device and destination, when the bytes sent in those 24 hours reach X.
- **X:** 1, 2, 5, 10, 20 or 50 MB.
- **Device-days:** days after the learning time in which the device sent anything.

## 4. Choice and bars, fixed now

- **Bars:** at most **0.01 alerts per device-day** over all devices (a home with 20 devices: one in five days), and no
  single device above 0.14.
- **Choice on the development part:** for each kind of destination the smallest X that meets both bars. Of these the smallest X
  wins; at a tie `ip`, then `net`, then `name`, the simpler first.
- If no X up to 20 MB meets the bars, the idea fails and the set-aside part is not read.
- **Test:** the chosen pair once on the set-aside part, same bars. History from the development days counts as known.

**Prediction:** `ip` fails at small X, because cloud services change their addresses. `name` passes at 5 MB (60% sure).

## 5. What a pass would mean

A request to HomePods for a report-only rule for single-purpose devices, with the operator's yes in their session. The text
would say what happened ("The camera sent 12 MB to a place it had never used"), not "theft".

**What it could not see, whatever the result:** a theft over a service the device already uses; one that starts in the learning
days; one that is slower than X in 24 hours. The kernel's memory of destinations is lost at a restart.

## 6. Development result and the numbers for the test

Read on 2026-12-27, 19:36 UTC, with the tool at `0ef38033d` (SHA-256 `e6e2b1f4...`).

**A fault found by looking at the single alerts, before the set-aside part was read.** Five recordings hold frames with a
wrong clock (11 hours in all, dated 1970 to 2012; the real data starts in September 2016). They ended the learning time before
it began, so contacts of a device's first days were counted. Frames dated before 2016 are now left out. A first repair cut at
2010 and missed 3 of the 11 hours. The tool for the test has the SHA-256
`e83342d98ecc5fd082e3ce4b2946b02d2a506a685c185fcc2713f429fba91633`. The first count gave 7 alerts by name at 1 MB in 980
device-days, the corrected one 3 in 959. The choice was the same each time.

| Destination by | Met after learning | 1 MB or more | 5 MB | 10 MB | 20 MB | 50 MB |
|---|---|---|---|---|---|---|
| address | 2,123 | 24 | 8 | 7 | 1 | 0 |
| /24 network | 1,776 | 19 | 8 | 7 | 1 | 0 |
| **name** | **77** | **3** | 2 | 2 | 1 | 0 |

- By address and by network the bar per device is broken by the Canary camera at every X up to 20 MB: its cloud service changes
  addresses all the time. It has one day after learning, so its rate says little beyond that.
- By name both bars are met at every X. At 1 MB: 0.0031 alerts per device-day, worst device 0.100 (Ring door bell).
- **By the rule of §4 the pair for the test is: `name`, 1 MB.** Committed here before the set-aside part is read.
- The three: an Amazon Echo (3.3 MB to a content network, day 27), the Nest Drop Cam (20.4 MB to its maker, day 10), the Ring door
  bell (13.2 MB to an address without a name, day 17). All harmless as far as the data says.
