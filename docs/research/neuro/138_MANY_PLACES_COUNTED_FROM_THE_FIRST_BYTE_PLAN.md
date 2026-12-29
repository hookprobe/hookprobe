<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 138. Many places, counted from the first byte: the plan, before the count

**Status:** plan, written 2026-12-29 at the operator's word ("Yes, plan it"). Nothing is counted yet. The count starts only after the intel-data session has answered this plan and its register entry is on main.

**Why:** the kernel's bench counter for "many places in a day" counts a place that answered the device once. The limit of 48 was measured in doc 124 by counting a place from 500 bytes sent. So 48 is not measured for the kernel's count (doc 137, section 3). The saved tables hold bytes sent, not answers, and cannot repeat the kernel's count. They can give an upper bound.

## 1. The question

If every outside place a device sent **anything** to counts, does any of the 27 smart-home devices reach 48 different places in 24 hours?

A place that answered the device is, with the limit of section 5, a place the device sent something to. So the count from the first byte is at least as high as the kernel's count on the same traffic. If it stays below 48, the kernel's count stays below 48 there too.

## 2. Data

The saved tables of doc 122 for the 27 UNSW smart-home devices: bytes sent per address and minute, and the DNS answers. The whole time of every device, both halves. No recording is opened. **All of it is used data** (docs 122 to 124, 127, 128, 132); a result here is a count on used data and not a held-out test. Smart TVs are not part of it, as in doc 124.

## 3. The count, fixed now

`tools/neuro-research/lab/many_places.py all … name 1440=48` with `MANY_PLACES_TALK=1`: the program of doc 124, unchanged in its counting but for the bytes from which a place counts (1 in place of 500) and for the time (the whole of it). Place = registered domain of the name the device resolved for the address, else the /24 (/48). Window = 24 hours from its first contact. Alert = a window reaches 48, one per device and hour at most. Device-days = hours with a sent frame, divided by 24. The program with this change is committed with this plan, with its self-test; nothing else in it is changed after the count.

## 4. What the result will be called, fixed now

| outcome | called |
|---|---|
| no device reaches 48 in any window | **SETTLED for these devices:** the kernel's count cannot have reached 48 on this traffic |
| some window reaches 48, and alerts stay at or below 0.01 per device-day (the bar of doc 124) | **BAR HELD, NOT SETTLED:** reported with the number of alerts and devices |
| more than 0.01 alerts per device-day | **NOT SETTLED** |

In the two lower cases no new limit is taken from this count: choosing a limit on the data that just exceeded the old one would be fitting it. The bench's daily readings decide then.

Reported beside it, without a gate: the highest reading of the devices with the first-byte count next to the 22 of the 500-byte count, to show how far apart the two counts are. No name and no place is printed.

**Prediction:** the highest reading rises from 22 to between 25 and 40; SETTLED (70%).

## 5. Limits, stated before the count

- **An upper bound only for places the device sent to.** A device that accepts connections from outside (a forwarded port) could be answered, in the kernel's sense, by a place it never sent a byte to: an unsolicited UDP datagram. The tables cannot show that. The lab network of the recordings forwarded no ports as far as its description says; a home may.
- **These 27 devices, this laboratory, these years.** A device made later, or a camera that finds its peers directly, may talk to more places. SETTLED says nothing about them.
- **The other direction is not measured at all:** places that got bytes and never answered count here and not in the kernel.
- So SETTLED would mean: on this traffic the limit holds for the kernel's count. It would not replace the bench's readings, only say that waiting for them carries no known risk.
