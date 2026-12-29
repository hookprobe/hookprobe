<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 138. Many places, counted from the first byte: the plan, before the count

**Status: counted 2026-12-29. By name NOT DECIDED (the tables' minutes are too coarse); by network NOT SETTLED (section 7).** Plan, written 2026-12-29 at the operator's word ("Yes, plan it"), amended the same day after the intel-data session's answer (section 6), still before any count. Until the count (section 7) the plan said: nothing is counted, and the count starts only after the intel-data session has answered this plan and its register entry is on main.

**Why:** the kernel's bench counter for "many places in a day" counts a place that answered the device once. The limit of 48 was measured in doc 124 by counting a place from 500 bytes sent. So 48 is not measured for the kernel's count (doc 137, section 3). The saved tables hold bytes sent, not answers, and cannot repeat the kernel's count. They can give an upper bound.

## 1. The question

If every outside place a device sent **anything** to counts, does any of the 27 smart-home devices reach 48 different places in 24 hours?

A place that answered the device is, with the limit of section 5, a place the device sent something to. So the count from the first byte is at least as high as the kernel's count on the same traffic. If it stays below 48, the kernel's count stays below 48 there too.

## 2. Data

The saved tables of doc 122 for the 27 UNSW smart-home devices: bytes sent per address and minute, and the DNS answers. The whole time of every device, both halves. No recording is opened. **All of it is used data** (docs 122 to 124, 127, 128, 132); a result here is a count on used data and not a held-out test. Smart TVs are not part of it, as in doc 124.

## 3. The count, fixed now

`MANY_PLACES_TALK=1 tools/neuro-research/lab/many_places.py slide … name 48`, and beside it the same with `net`.

- **A place** = the registered domain of the name the device resolved for the address, else the /24 (/48). An address answered with several names in one minute counts under each of them. An address that got an answer in the very minute of the traffic also counts under the names it had before that minute, or under its network if it had none: the kernel can have counted the frames before the answer that way.
- **Reading** = the most different places in **any** 24 hours. A place counts in a minute in which the device sent it at least one byte. The tables hold minutes and the kernel's window 86,400 seconds; a window that starts in the middle of a minute touches 1,441 different minutes, so the count takes 1,441.
- **Alert hours** = hours in which the count of the 24 hours before reaches 48. Divided by device-days: hours with a sent frame, divided by 24, as in doc 124.
- The program with this count and its self-test is committed before the count; nothing in it is changed afterwards.

**Why any 24 hours and not a window from the first contact:** the kernel's window starts at the first answer, the study's at the first byte sent. They need not line up. One unanswered contact at minute 0, 30 answered places from minute 1000 and 30 more from minute 1500: a window from the first contact reads 31, the kernel reads 60. The count over any 24 hours covers every start the kernel's window can have, and is a self-test case.

## 4. What the result will be called, fixed now

**Two counts, both always reported.** The **strict** count has the rule for an answer inside the minute of the traffic (section 3) and is the true upper bound. But a device normally looks a name up and uses the address within the same minute, so in the strict count nearly every address with its first name counts twice, as the domain and as its /24, though no frame went there before the answer. A reading of 48 could come from that rule alone. So the **plain** count is made beside it: in a minute an address counts only under its newest names. (Raised by the intel-data session before the count.)

| outcome | called |
|---|---|
| no device reaches 48 in any 24 hours, by name, in the strict count | **SETTLED for these devices, as long as the kernel has the name:** its count cannot have reached 48 on this traffic while it knew the names |
| the strict count reaches 48, the plain count stays below | **NOT DECIDED: the tables' minutes are too coarse.** Neither settled nor failed |
| both counts reach 48, and the strict count's alert hours stay at or below 0.01 per device-day (the bar of doc 124) | **BAR HELD, NOT SETTLED:** reported with the number of alerts and devices |
| both counts reach 48, and more than 0.01 alert hours per device-day in the strict count | **NOT SETTLED** |

In the two lower cases no new limit is taken from this count: choosing a limit on the data that just exceeded the old one would be fitting it. The bench's daily readings decide then.

Reported beside it, without a gate: the highest readings next to the 24 of the 500-byte count over the whole time (doc 124, section 6; 22 was the second half alone), and **the same count by `net`**, because that is what the kernel counts when it has lost a name. No name and no place is printed.

**Prediction, stated a third time, with the two counts (2026-12-29, before the count):** plain by name 28 to 46; strict by name 40 to 90, because first names count twice. SETTLED 30%, NOT DECIDED 45%, the two lower cases together 25%. By `net` above 48 on at least one device (90%).

*The prediction before that, kept for the record:* by name the highest reading lies between 28 and 46, SETTLED (60%). By `net` it passes 48 on at least one device (90%): doc 124 already read 57 in a window.

## 5. Limits, stated before the count

- **An upper bound only for places the device sent to.** A device that accepts connections from outside (a forwarded port) could be answered, in the kernel's sense, by a place it never sent a byte to: an unsolicited UDP datagram. The tables cannot show that. The lab network of the recordings forwarded no ports as far as its description says; a home may.
- **These 27 devices, this laboratory, these years.** A device made later, or a camera that finds its peers directly, may talk to more places. SETTLED says nothing about them.
- **The other direction is not measured at all:** places that got bytes and never answered count here and not in the kernel.
- So SETTLED would mean: on this traffic the limit holds for the kernel's count. It would not replace the bench's readings, only say that waiting for them carries no known risk.
- **The kernel forgets names.** It keeps 4,096 answers for all devices together, in sets of four, and loses all of them at a restart. A place without a name is its /24, and by /24 doc 124 read up to 57 in 24 hours. So the count by name bounds the kernel only while it has the name; the count by `net` beside it shows the case that it has none. **Neither bounds a mixture:** if the kernel loses a name in the middle of a window, it counts the domain and the /24 of the same place, two for one. No count is made for that case.
- **A late answer.** An answer that arrives long after the device's last byte to that place can fall into 24 hours that do not hold the send.

## 6. Changes after the intel-data session's answer (2026-12-29, before any count)

Accepted by the intel-data session with four changes, all made above: the count over any 24 hours in place of a window from the first contact; the same count by `net` beside it and the words "as long as the kernel has the name"; every name of an address in one minute; the late answer as a limit. Also corrected: the reading to compare with is 24, not 22. Two later points of the same session, also before the count: 1,441 minutes, and the mixture of name and /24. One from the Conductor's reading, also before the count: a new name inside the minute of the traffic. All of them can only raise the reading. Its entry: `ac42aef18ce562dbbcf1609da9defcc3d48c3485`, to be on main before the count. It recounts the totals with its own program.

## 7. Result (2026-12-29)

One run, after hookprobe/hookprobe#3253 was merged and a freshly fetched main held this plan, the program (sha256 `f30eab7e0e583e43cd94b45ad9b846c6fd55d041065eb64679ff53e08d426c7d`) and the intel-data session's entry. The 27 saved tables together: sha256 begins `78370657e3a34fd9`. 1,567.5 device-days. Minutes of a wrong clock left out on five devices (11 minutes in all), as in doc 122.

| count, from the first byte, any 24 hours | highest readings | devices at 48 or more | alert hours | per device-day |
|---|---|---|---|---|
| by name, **strict** | 61, 49, 44, 41, 36 | 2 | 25 | 0.0159 |
| by name, **plain** | 27, 24, 14, 9, 8 | 0 | 0 | 0 |
| by network (/24), strict and plain alike | 147, 116, 62, 46, 41 | 3 | 3,768 | 2.4039 |

**By name: NOT DECIDED, the tables' minutes are too coarse.** The strict count reaches 48 on two devices (a light bulb with 61, a camera with 49); the plain count stays at 27. So the saved tables cannot say that the kernel's count stays below 48, and they do not say that it passes it: the 61 can come from the rule that counts a first name twice. It was the outcome held most likely beforehand (45%).

**By network: NOT SETTLED, far above the limit.** Without names three ordinary devices pass 48: 147, 116 and 62 different networks in 24 hours, in 3,768 hours. Predicted (90%); doc 124 had read 57 in a window.

**What the two together say:**

- **If the lookup comes before the traffic, which is usual but not measured here, the highest reading is 27, below 48. This is no result of the plan.** The plain count rests on that "if", and the tables, kept by the minute, cannot show the order inside a minute. The outcome is NOT DECIDED.
- **Of the same size as the 500-byte count, not "three more".** Two things differ from doc 124 at once, the bytes and the window (any 24 hours in place of a window from the first contact). The intel-data session's sliding count with 500 bytes read 25 in doc 124's first half; 27 is of that size. No step from 500 bytes to the first byte can be read off. (Reworded 2026-12-29 after the Conductor's and the intel-data session's reading: earlier versions said "the way devices really behave, the limit holds with room", "adds three places" and "finds no support".)
- **The finding: a place without a name.** A device whose service changes addresses often is one place while the kernel knows the name, and dozens of networks when it does not. The count by network is the case in which **no** name is known: there a light bulb and a hub that do nothing wrong read 147 and 116 against the limit of 48, where by name the highest reading is 61 (strict) or 27 (plain). The kernel keeps a limited number of answers and none across a restart; a restart lies between the two counts. How long it takes a device to look its names up again was not measured.
- So before "many places" becomes more than a counter, the kernel's count needs one of these, both the kernel session's choice: count a place only while its name is known, or do not report in the time after a restart until the names are learnt again. The bench's daily readings will show which matters.
- **No new limit is taken from this count,** as fixed in section 4.

**Predictions against the result:** plain by name 28 to 46: it is 27, just below. Strict by name 40 to 90: 61. NOT DECIDED had 45%. By network above 48: yes.

**Disclosed:** after the two planned runs I ran the same command once more with the 500-byte setting, to have a figure beside them. It was not in the plan, and its figures are not used: in the sliding count 500 bytes must fall into one minute, which is another count than doc 124's. Device kinds appeared in the program's output (a camera, a light bulb, a hub); no name and no place did.

**Spent:** the saved tables for this question.

**Recounted by the intel-data session** with its own program, written from the plan's text: every figure equal (device-days 1,567.46). Shared between the two programs: the function for the registered domain, and the saved tables themselves. Its entry: `3bbd0d9e00593588330e12c62e4a8510b09e71c0`. It accepted the disclosed extra run as not used.

**Later, 2026-12-29:** doc 139 estimated what a restart does. If the lookup comes before the traffic, a restart adds three places (30 against 27); the strict count reads 88. The tables cannot tell which. A bench restart could, over a day at least and with a device that has many places.
