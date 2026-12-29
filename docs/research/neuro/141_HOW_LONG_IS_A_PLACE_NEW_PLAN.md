<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 141: How long should a place stay new? The patient thief (plan, 2026-12-29)

**Status:** plan and program written, **nothing counted**. The count runs once, after this plan and the program are on main and the data register has the look.

## 1. Why

The "upload to a new place" counter (doc 122, in the kernel for the bench) reports a smart-home device that sends 1 MB or more to a place within 24 hours of its first contact. Doc 122 named its blind spot, and doc 140 confirmed it in the kernel's packet path: a **patient thief** sends one frame, waits 25 hours, and then uploads unseen.

The plain remedy is to keep a place "new" for longer. Its price is more reports from harmless devices: a camera that meets a new cloud address today and uploads to it next week. Nobody has counted that price.

## 2. Question

If a place stays new for W days, how many reports do harmless smart-home devices give, and up to which W do doc 122's bars hold?

## 3. Data and what it can show

The 27 saved tables of the UNSW smart-home recordings, the same that doc 122 read (and docs 123, 124, 127, 128, 138, 139 and the new-or-rare count after it). They are **used data** for this kind of question: both of doc 122's parts were read for the 24-hour rule. No unread recording of smart-home devices with days of history is left to us. So the result is an **estimate**, not a test, whatever it says. No recording is opened; only the tables.

## 4. Definitions, bars and outcome, fixed now

- Everything as in doc 122, section 3: destination by full name of the latest DNS answer (otherwise the /24 or /48), a name counts from the minute of its answer, three days of learning, a memory that never forgets, device-days as there.
- **New for W days:** the W × 1,440 minutes after the device's first frame to the destination. **W: 1, 2, 3, 7, 14, 30.**
- **Alert:** one per device and destination, when the bytes sent in **any 24 hours that lie inside the new time** reach X. With W = 1 this is doc 122's rule.
- **X: 1 MB.** Reported beside it, no bar: 2 and 5 MB, and the destination by registered domain.
- An alert belongs to the day of the first contact, as in doc 122. A destination first met while learning is known, as in the kernel.
- **Counted over the whole time** of the tables. Reported beside it: the two parts of doc 122 apart.
- **Bars, doc 122's:** at most 0.01 alerts per device-day over all devices, and no single device above 0.14.
- **Void check:** with W = 1 the program must give doc 122's counts in every part, and 2 alerts in 1,053 device-days in the set-aside part. If not, it stops and nothing is reported.
- **Outcome:** the largest W for which this W and every shorter one keep both bars.
  - W = 1 only: **A LONGER NEW TIME BREAKS THE BARS AT 1 MB.**
  - otherwise: **IN THIS ESTIMATE W DAYS KEEP BOTH BARS** (and the next W does not, if there is one).

**Prediction:** 3 days keep the bars, 7 do not (55% sure). The printer and the door bell of doc 122 are the likely first to break the bar per device.

## 5. What an outcome would and would not mean

- A longer new time **raises the thief's waiting time and nothing more**: a thief who waits W days and a minute is unseen again. It also does nothing against a thief who uses a place the device already knows.
- "W days keep the bars" would be an estimate on 27 devices of one home laboratory from 2016 to 2019, on data already used. It would be a reason to set the bench counter's new time to W and read it on a real box, not a reason for an alert.
- A longer new time costs the kernel memory: its table of new places (512, all devices) holds each place W times as long. How full it gets is reported by the bench counter ("full: new places"), not by this count.
- "Breaks the bars" would close this remedy at 1 MB. The lines for 2 and 5 MB would then say whether a higher limit for the later days is worth a plan of its own; they decide nothing here.

## 6. Program

`tools/neuro-research/lab/new_place_wait.py` (self-test: made-up devices with a patient thief at 25 and 49 hours, a slow drip, two halves more than 24 hours apart, a known place, and W = 1 against doc 122's own counting on random traffic). It reads only the tables.

    new_place_wait.py count <tables dir> <cut.tsv>
