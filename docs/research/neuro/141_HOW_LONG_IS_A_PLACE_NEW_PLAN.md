<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 141: How long should a place stay new? The patient thief (plan, 2026-12-29)

**Status:** counted once on 2026-12-30 (section 8). By the rule the kernel runs today, a longer new time breaks the bar per device already at 2 days. By a 24-hour rule, which the kernel does not have, 30 days keep both bars in this estimate. Sections 1 to 7 are the plan as it stood before the count. The count runs once, after this plan and the program are on main and the data register has the look.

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
- **Alert:** one per device and destination, when the bytes reach X. Counted under **two rules**, each with its own outcome:
  - **the sum:** all bytes since the first contact, as long as the place is new. This is what the kernel's counter does (one sum per place); it is the rule the bench would run if its new time were simply set to W.
  - **any 24 hours:** the bytes sent in any 24 hours that lie inside the new time. Quieter, but the kernel does not do it today, and it costs memory per place.
  - With W = 1 both are doc 122's rule.
- **X: 1 MB.** Reported beside it, no bar: 2 and 5 MB, and the destination by registered domain.
- An alert belongs to the day of the first contact, as in doc 122. A destination first met while learning is known, as in the kernel.
- **Counted over the whole time** of the tables. Reported beside it: the two parts of doc 122 apart.
- **Bars, doc 122's:** at most 0.01 alerts per device-day over all devices, and no single device above 0.14.
- **Void check:** with W = 1 the program must give doc 122's counts in every part under both rules, and 2 alerts in 1,053 device-days in the set-aside part. If not, it stops and nothing is reported.
- **Outcome, for each rule:** the largest W for which this W and every shorter one keep both bars.
  - W = 1 itself does not keep them over the whole time (doc 122 passed in each part apart, not over the whole): **THE BARS DO NOT HOLD OVER THE WHOLE TIME EVEN AT 24 HOURS; no statement about a longer new time.**
  - W = 1 only: **A LONGER NEW TIME BREAKS THE BARS AT 1 MB.**
  - otherwise: **IN THIS ESTIMATE W DAYS KEEP BOTH BARS** (and the next W does not, if there is one).
- **Places not watched to the end.** A place met near the end of a recording is not watched for W days, so long W read too low, 30 days most. Printed for each W, no bar: the judged places, how many have their whole new time inside the recording, and the alerts among those. If fewer than half are whole at the outcome's W, the outcome line says so.
- Printed with the worst device: its device-days. A device with up to 7 device-days breaks the bar of 0.14 with one alert.

**Prediction** (made for the 24-hour rule before the amendment): 3 days keep the bars, 7 do not (55% sure). For the sum, added with the amendment and before any count: 2 days keep them, 7 do not (50% sure). The printer and the door bell of doc 122 are the likely first to break the bar per device.

## 5. What an outcome would and would not mean

- A longer new time **raises the thief's waiting time and nothing more**: a thief who waits W days and a minute is unseen again. It also does nothing against a thief who uses a place the device already knows.
- "W days keep the bars" would be an estimate on 27 devices of one home laboratory, recorded from September 2016 to April 2017, on data already used. **Only the sum's outcome** would be a reason to set the bench counter's new time to W and read it on a real box. If only the 24-hour rule keeps the bars, the kernel would first need a count per place and hour, which is a design question for the kernel session and no result of this count. Neither is a reason for an alert.
- **Where the count and the kernel differ.** In the kernel a name whose /24 the device already uses is never new; in this count it is new from the first frame to that exact address. The kernel is quieter there, and blind if the thief's first frame comes before the DNS answer.
- A longer new time costs the kernel memory: its table of new places (512, all devices) holds each place W times as long. How full it gets is reported by the bench counter ("full: new places"), not by this count.
- "Breaks the bars" would close this remedy at 1 MB. The lines for 2 and 5 MB would then say whether a higher limit for the later days is worth a plan of its own; they decide nothing here.

## 6. Program

`tools/neuro-research/lab/new_place_wait.py` (self-test: made-up devices with a patient thief at 25 and 49 hours, a slow drip that only the sum reports, two halves more than 24 hours apart, a known place, a place met two days before the end, every outcome line, and W = 1 against doc 122's own counting on random traffic). It reads only the tables.

    new_place_wait.py count <tables dir> <cut.tsv>

## 7. Amended before any count (2026-12-29)

The data session read the plan and the program, wrote its own count from the plan's text, and found three holes. All three are in above; no table had been counted.

1. The first version counted only "any 24 hours". The kernel's counter keeps one sum per place, so with a longer new time it would add up all W days: 0.1 MB a day is reported on day 10 at W = 14, and the first version would have said nothing. Both rules are now counted, and section 5 says which outcome speaks for which step.
2. The outcome had no name for the case that the bars do not hold over the whole time even at 24 hours.
3. Places met near the end of a recording were counted as if they had been watched for W days.

Named, not changed: the kernel's treatment of a name inside a known /24, and the device-days of the worst device (both in sections 4 and 5).

## 8. The count (2026-12-30)

One run, started 13:38 UTC, after plan, program and the register's list were on main (hookprobe/hookprobe#3349) and compared equal on a fresh fetch. Program sha256 `c787c69b4c5b687c…`, unchanged; the 27 tables' checksum begins `78370657e3a34fd9`. The void check held: W = 1 gives doc 122's counts in every part under both rules. The run took 13 minutes.

**Outcome lines, as printed:**

- any 24 hours: **IN THIS ESTIMATE 30 DAYS KEEP BOTH BARS**
- sum since the first contact: **A LONGER NEW TIME BREAKS THE BARS AT 1 MB (2 days already)**

Whole time, by full name, 1 MB or more, 2,012 device-days, 263 places judged:

| New for | Any 24 hours: alerts, per device-day, worst device | The sum (the kernel's rule): alerts, per device-day, worst device | Places watched for the whole new time |
|---|---|---|---|
| 1 day | 4, 0.0020, 0.091 | 4, 0.0020, 0.091 | 234 |
| 2 days | 5, 0.0025, 0.091 | 9, 0.0045, **0.154** | 229 |
| 3 days | 5, 0.0025, 0.091 | 10, 0.0050, **0.154** | 227 |
| 7 days | 5, 0.0025, 0.091 | 12, 0.0060, **0.231** | 222 |
| 14 days | 5, 0.0025, 0.091 | 12, 0.0060, **0.231** | 204 |
| 30 days | 5, 0.0025, 0.091 | 12, 0.0060, **0.231** | 166 |

Bars: 0.01 per device-day, no device above 0.14.

**What it says**

- **The kernel's rule does not take a longer new time at 1 MB.** With one sum per place, 2 days more than double the alerts (4 to 9) and 7 days triple them. The rate over all devices stays under its bar at every W (0.0060 at most). What breaks is the bar per device, on two devices at once: at 2 and 3 days a baby monitor and a camera each have 2 alerts in 13 device-days (0.154), and from 7 days on the camera has 3 (0.231). The program prints only one of two equal worst devices; the alerts per device come from a small extra look by the data session at its recount, outside the plan.
- **That break rests on two devices with 13 device-days each**, where two alerts are enough. Without either of them the other still breaks the bar, so it does not hang on one device. The data session had named the weakness of short devices before the count. It is the outcome fixed beforehand and it stands, but it is thin.
- **A 24-hour rule costs one alert.** From 1 day to 2 days one alert is added (4 to 5), and none after that up to 30 days. Both bars hold at every W. **Its quietness has a price:** it sees a thief who waits and then sends 1 MB within 24 hours. One who waits and then sends less than that a day is unseen by it, while the sum would see them.
- So "set the counter's new time to W" is **not supported**. What would narrow the patient-thief gap at this price is a count per place and hour inside a longer new time, as the plan said. A count per day is not the rule that was counted: day buckets can add up two half days, or miss an upload over midnight, depending on how they are added. Any bucket rule needs its own check against the 24-hour count. All of that is a design question for the kernel session, with memory per place as its cost, and no result of this count.

**Reported beside it, no bar**

- By registered domain the picture is the same: 5 alerts at every W from 2 days on for any 24 hours; the sum breaks the bar per device at 2 days (0.154).
- At 2 MB the sum keeps both bars up to 3 days and breaks at 7 (0.231). At 5 MB it keeps them at every W (3 alerts at most, worst device 0.077). So a second, higher limit for the later days might need no new memory in the kernel. The plan said these lines decide nothing here: it is a question for a new plan, on other data if possible, because these tables are spent. Any 24 hours keeps them at every W at 2 and 5 MB.
- The parts apart, 1 MB by full name: any 24 hours keeps both bars at every W in both (set-aside part: 3 alerts from 2 days on, worst device 0.125 with 8 device-days). The sum breaks the bar per device in the development part (0.200 at 2 days, 0.400 from 7) and keeps it in the set-aside part (6 alerts at most, 0.125).
- At 30 days 166 of the 263 places were watched for the whole new time, more than half, so the outcome line carries no warning; the figures for 30 days still read low. Among the places watched to the end the 24-hour rule has 3 alerts up to 14 days and 2 at 30.

**Predictions:** both wrong. For any 24 hours I gave 3 days yes and 7 no; all hold. For the sum I gave 2 days yes; 2 days already break.

**Limits, beside section 5**

- An estimate on used data: 27 devices, one home laboratory, recorded from September 2016 to April 2017. Both of doc 122's parts had been read for the 24-hour rule.
- Five alerts in 2,012 device-days is a small number. One more camera with a weekly upload to a new address would change the 24-hour figure.
- A thief who waits past the new time, or who uses a place the device already knows, stays unseen at any W.
- Not looked at: which places the alerts went to.

**Recount.** The data session counted again with its own program on the same 27 tables: equal in 216 of 216 lines (alerts, device-days, rate, worst device and its days, bars, judged places, places watched to the end, alerts among those). Both outcome lines stand. It also checked the figures of this section against the output and asked for three sentences to be changed, which are changed above: both devices named, per hour and not per day, and "narrow" with the 24-hour rule's own blind spot in place of "close".
