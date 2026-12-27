<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 122: A device sends much to a place it never used. Is that rare enough to report? (2026-12-27)

- **Status:** done, **PASS** on data already used for other questions (§9). No rule exists yet. §1 to §5 were written before any
  count and changed once, after a first development count and a review by the intel-data session (§7 says what and why).
- **Order of the commits:** main holds this work as one commit (`1527c6c05`). The ten commits that show the plan before the counts, and
  the numbers before the test, are kept on GitHub in `refs/pull/3064/head`, with the same changes and author times (compared one by
  one). This document uses the original ids; the copies are: `0ef38033d` = `31b38ee6d` (first plan), `ab5d768dd` = `628d99fd6`
  (plan and tool after the review), `9efbbf5d7` = `b967c9d84` (numbers for the test), `4872426cf` = `51b79c9cc` (last).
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
  Nobody looked at new destinations. From doc 115 we know the highest volumes of these devices: 11.9 MB in 60 seconds, 64.4 MB in
  900 seconds to one address, with the Canary, Nest and August devices highest. So a pass here **confirms on used data; it is not an
  unseen test**.
- These are smart-home devices only. **Computers and phones contact new places every day. Nothing here speaks for them**, and a
  rule would first be limited to single-purpose devices.

## 3. How it is counted

- **Sent:** IP bytes in frames from the device's hardware address to an address outside the home, IPv4 and IPv6. No
  broadcast, no multicast.
- **Destination,** four ways side by side:
  - `ip`: the address;
  - `net`: the /24 (IPv6: /48);
  - `host`: the full name that the latest DNS answer to the device gave for that address, otherwise `net`;
  - `name`: the registered domain of that name, otherwise `net`.
- **A name counts only from the minute of its answer on.** An address that the device used before, under any name or none, does not
  become new when it gets a name.
- **New:** the first 24 hours after the device's first frame to that destination, counted by the minute.
- **Learning:** nothing is reported in the first 3 days after the device's first frame.
- **Alert:** one per device and destination, when the bytes sent in those 24 hours reach X.
- **X:** 1, 2, 5, 10, 20 or 50 MB.
- **Device-days:** days after the learning time in which the device sent anything.

## 4. Choice and bars, fixed now

- **Bars:** at most **0.01 alerts per device-day** over all devices (a home with 20 devices: one in five days), and no
  single device above 0.14.
- **Choice on the development part:** for each kind of destination the smallest X that meets both bars. Of these the smallest X
  wins; at a tie `ip`, then `net`, then `host`, then `name`: the more exact first, because a wide destination hides more.
- **Reported beside it, no bar:** how many destinations there are; the alerts if a destination unused for 30 days is forgotten;
  how many destinations were first met in the last 24 hours before the cut and so are judged in neither part.
- If no X up to 20 MB meets the bars, the idea fails and the set-aside part is not read.
- **Test:** the chosen pair once on the set-aside part, same bars. History from the development days counts as known.

**Prediction:** `ip` fails at small X, because cloud services change their addresses. `name` passes at 5 MB (60% sure).

## 5. What a pass would mean

A request to HomePods for a report-only rule for single-purpose devices, with the operator's yes in their session. The text
would say what happened ("The camera sent 12 MB to a place it had never used"), not "theft".

**What it could not see, whatever the result:** a theft over a service the device already uses; one that starts in the learning
days; one that is slower than X in 24 hours; and **a patient one**: a tiny first contact, then the theft 25 hours later, gives
nothing.

**A wide destination joins strangers.** By `name`, a thief's storage at amazonaws.com or cloudfront.net is "known" as soon as the
device uses that cloud for anything. By `net`, the same holds for neighbours in one /24. And because an address used before stays
known, a new name on a shared address of a large content network counts as known too, also by `host`.

**The kernel forgets more than this count.** `pairbase.rs` has 4,096 places for all devices together and replaces the least recently used
of 8. Only IPv4 connection starts and UDP feed it, by address, not by name, and a restart empties it. A forgotten place is
new again, so the real rate would be higher than the one counted here.

## 6. First development count, replaced by §8

Read on 2026-12-27, 19:36 UTC, with the tool at `0ef38033d` (SHA-256 `e6e2b1f4...`).

**A fault found by looking at the single alerts, before the set-aside part was read.** Five recordings hold frames with a
wrong clock (11 minutes in 11 different hours, dated 1970 to 2012; the real data starts in September 2016). They ended the learning time before
it began, so contacts of a device's first days were counted. Frames dated before 2016 are now left out. A first repair cut at
2010 and missed 3 of the 11. That tool had the SHA-256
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
- By the rule of §4 the pair would have been `name`, 1 MB.
- The three: an Amazon Echo (3.3 MB to a content network, day 27), the Nest Drop Cam (20.4 MB to its maker, day 10), the Ring door
  bell (13.2 MB to an address without a name, day 17). All harmless as far as the data says.

## 7. What the review changed, before the second count

The intel-data session read the plan and the tool and tried made-up cases. Its points came after the first count, so the
choice of the kinds is not blind to it. The set-aside part is.

1. The count could use a name learned up to 59 minutes after the upload. Now names and bytes are kept by the minute.
2. A known address became "new" when a DNS answer named it. Now it stays as old as its first use.
3. `name` joins strangers. Said in §5; `host` was added, which joins fewer, and it wins a tie.
4. The kernel forgets, the count does not. Said in §5, and the 30-day line is reported.
5. The patient thief is named in §5.
6. Destinations first met just before the cut are reported.

## 8. Second development count and the numbers for the test

Read on 2026-12-27, 19:39 UTC, with the plan and tool at `ab5d768dd` (tool SHA-256
`4f2a3eeda8714d1a9ff51b5c53d7309ebac7d5ef1c8920a1ff2cc64d722107b4`). 27 devices, 959 device-days after learning.

| Destination by | Met after learning | 1 MB or more | 2 MB | 5 MB | 10 MB | 20 MB | 50 MB |
|---|---|---|---|---|---|---|---|
| address | 2,122 | 24 | 12 | 8 | 7 | 1 | 0 |
| /24 network | 1,775 | 19 | 11 | 8 | 7 | 1 | 0 |
| **full name** | **105** | **2** | 2 | 1 | 1 | 0 | 0 |
| registered domain | 76 | 2 | 2 | 1 | 1 | 0 | 0 |

- By full name at 1 MB: 0.0021 alerts per device-day, worst device 0.100 (Ring door bell, 1 alert in 10 days). Both bars are met.
- **By the rule of §4 the pair for the test is `host`, 1 MB.** Committed here before the set-aside part is read.
- Destinations by full name: 277 in all, median 6 per device, most 38. By address: 2,963.
- **If a destination unused for 30 days is forgotten: 5 alerts, 0.0052 per device-day, and the Canary camera at 2.000** (it has one
  day after learning). The bar per device would then be missed.

## 9. The test: PASS

One try on 2026-12-27, 19:40 UTC, with the numbers committed in `9efbbf5d7` and the tool of §8, unchanged.

| | Result | Bar |
|---|---|---|
| Device-days | 1,053 | |
| Alerts, full name, 1 MB or more | 2 | |
| Alerts per device-day | **0.0019** | 0.01 |
| Worst device | **0.083** (Ring door bell) | 0.14 |

- The two alerts: an HP printer (12.8 MB) and the Ring door bell (2.7 MB). We did not look up where they sent it. The door
  bell also gave an alert in the development part.
- With only two alerts the true rate is uncertain: up to about 0.006 per device-day (95%, one-sided), still under the bar.
- Reported beside it: with 30-day forgetting 8 alerts, 0.0076 per device-day, worst device 0.083. Six destinations were first
  met in the last 24 hours before the cut, none with 1 MB or more. The whole recordings hold 437 destinations by full name and 4,415 by address.
- **Lab thefts:** the recordings hold 8.3 MB, 52.2 MB and 124.4 MB to one place. All are above 1 MB, so the rule's arithmetic
  catches them **if the place is new and the device's learning days are over**. The recordings have no days before the theft, so this is not a detection test.
- **The Canary camera has one counted day in the development part,** so its rate there means nothing, in either direction.
- **Review:** the intel-data session accepted one try with the tool of `ab5d768dd` after the choice was committed. That is the order in
  which it was done. It recounted the first development count (§6) with its own program and got the same figures.
- The prediction was that `ip` fails at small X (right) and that `name` passes at 5 MB (it did on the development part; only
  `host` at 1 MB was tried here).

**What this supports:** a report-only rule for single-purpose smart-home devices. **What it does not support:** anything for computers,
phones or offices, any automatic block, or the word "theft" in the message.

## 10. What a rule would need

1. **A memory by full name.** The kernel's pair memory works by address, and by address the idea fails. The bench feed of the
   evidence graph (`graphfeed.rs`) remembers which name an answer gave for an address, per device, for 24 hours, but
   as the registered domain. The rule was tested with the full name.
2. **A longer memory than the answers.** The PASS holds for a memory that never forgets. With names forgotten after 30 days without
   use, the rate over all devices stays under the bar in both parts (0.0052 and 0.0076), but the bar per device is missed in the
   development part, by the Canary camera's single day. So 30 days is the least worth building, and longer is better. The memory must
   survive a restart, or the learning time must start again after each one.
3. **A byte count per new destination** for its first 24 hours, IPv4 and IPv6.
4. **Devices that hide their questions** (encrypted DNS, or a fixed address) have no name; for them the count falls back to the /24 or /48.
5. The operator's yes in the HomePods session.

## 11. Do the wrong clocks touch earlier documents?

The eleven wrong-clock minutes lie on eleven different made-up days, all before the devices' cuts. No frame is dated after April 2017.

- Read from the source of their tools, not run again: docs 110, 111, 113, 115 and 120 do **not** use a device's first frame or a
  learning time. Their windows are at most hours long, and a jump of the clock starts a new one.
- The day counts of docs 110, 111, 113 and 115 take every date as a day. So up to 11 device-days too many are in the
  development part and in "all days" (at most 1.1% of 1,049 and 0.7% of 1,497). Rates there may be that much too low. **No verdict
  comes near to changing.** The second halves hold no such frame.
- Doc 120 counts only minutes with at least three watchable devices, so single stray minutes do not enter.

## 12. The bench version: small tables, restarts

Asked by the kernel's answer on hookprobe/hookprobe#1815 (2026-12-27, 19:46 UTC): the memory is small, but nothing of this kind survives
a restart today. HomePods suggest a version in RAM only for the bench first, if the operator wants it. Would the rule still be quiet?

**How:** `bench/newplace/newplace.rs` (SHA-256 `ded9b902c29e3b27069b6a6c6ca7b18568aa78e83fb6c5a881842ec5c839046e`) is a model with fixed tables: 64 devices, 256 names each, 4,096 answers in
sets of 4, 512 new places at once. `feed.py` (`36f081294be62f4c1298e0e498dcfe881f99d76de17caccb20771e4caa2e3224`) feeds it all 27 devices together, as one home.
**Development days only; the set-aside part was not used.** The choices were compared on these days, so this is a design count, not a test.

| Form | Alerts | Device-days on guard | Per device-day |
|---|---|---|---|
| **no restart, answers kept until their set is full** | **2** | 959 | 0.0021 |
| the same, but answers dropped after 24 hours | 4 | 959 | 0.0042 |
| dropped after 24 hours without use | 3 | 959 | 0.0031 |
| without the check "was this /24 used before, without a name" | 3 | 959 | 0.0031 |
| places forgotten after 30 days without use | 5 | 959 | 0.0052 |
| a restart every 30 days (mean of 30 starting days) | 2.2 | 823 | 0.0027 |
| a restart every 14 days (mean of 14) | 2.5 | 704 | 0.0035 |
| a restart every 7 days (mean of 7) | 2.9 | 498 | 0.0057 |

- The first row equals the count of §8, made by separate code. So the fixed tables cost nothing here: at most 39 of
  256 names per device and 11 of 512 new places were in use, and no table for names or devices was ever full.
- **The answers table did overflow:** in the first row 2,606 answers were pushed out of their sets of 4, with 27 smart-home devices only. It
  cost no alert here. Phones and computers ask for far more names and would share the same places, and a lost answer makes a
  known place look nameless. So a kernel version should keep answers only for the devices it judges, and count what is pushed out
  (found by the intel-data session).
- **Restarts cost watching time more than false alarms.** With one a week the rule is on guard for only half of the days.
- With restarts a single device can pass the bar of 0.14 in some starting days (up to 0.208, on few counted days).
- **An answer must not be dropped by age.** A device that keeps using a place after its answer has gone seems to use a new, nameless place.

**For a kernel version:** a restart starts three learning days; names are kept until the restart; a full names table is quiet and counted; the
/24 (or /48) stands in where there is no name; the report carries the name. `newplace --cases` prints 17 made-up sequences with the
result each must give. The model's tables take 411 kB as written; hashes alone, as HomePods estimate, about 160 KiB.

**Limits beside §5:** a device that first contacts 256 places fills its table and is not judged any more, so the "full" count must be
visible. 8.2% of the bytes went to places without a name.
