<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 139: Many places after a restart (plan, 2026-12-29)

**Status: counted 2026-12-29. In this estimate a restart stays below 48 (highest 30); the strict count does not (88). Section 8.** Until the count this document was the plan, and what follows down to section 7 is that plan unchanged: written 2026-12-29 at the operator's word ("ok, continue building the next gap"), amended the same day after the intel-data session's answer (section 7), before any count. It said then: nothing is counted yet, and the count starts only after the intel-data session has answered this plan and both the plan and its register entry are on main.

## 1. Why

Doc 138 found: while the kernel knows the name of a service, the service is one place; without the name every network (/24) of that service is a place of its own. With no name known, three ordinary devices read 147, 116 and 62 places in 24 hours, against a limit of 48. The kernel keeps its names in memory only, so it has none after a restart.

Doc 138 did not measure what happens between the two: the devices look their names up again, and the count comes down. **How high does the count go after a restart, and how long until it is safe again?** That decides what the "many places" counter needs before it may become a report. The sign matters: it is the one we have for a device that relays strangers' traffic (doc 119, a gap).

## 2. What is counted

The saved tables of docs 122, 124 and 138 (27 smart-home devices of the UNSW recording, the whole time). Nothing new is read from a recording.

A restart is tried at every 7 hours of a device's time. Seven, not six: smart devices have daily habits, and restarts every 6 hours would always fall on the same four times of day; every 7 hours they walk through all 24. From the restart on:

- the counter starts empty;
- a name is known only if the device looked it up after the restart.

Three ways of counting a place whose name is not known:

| Way | A place without a known name |
|---|---|
| **today** | counts as its network, as the kernel does now |
| **grace of Q hours** (1, 6, 24, 72) | is not counted in the first Q hours after the restart, then counts as its network |
| **named only** | is never counted |

A fourth remedy needs no count of its own: **save the names across a restart.** Its estimate is the line "none", no restart at all.

**Reading** = the most different places in any 24 hours (1,441 minutes) within 120 hours after the restart, the same time for every way, from the first byte sent, as in doc 138. With the same time for all, a way that counts less can never read higher; the program stops if one does.

**Share of restarts** that reach 48: only over restarts whose 120 hours lie inside the recording and hold traffic. The highest readings use all restarts.

Each is counted twice, as in doc 138: **plain** (an answer in the minute of the traffic counts as known for that minute) and **strict** (the frames before the answer also count as unnamed). The program: `tools/neuro-research/lab/restart_names.py run <tables> <cut.tsv> 48`, with a self-test, committed before the count and not changed afterwards.

## 3. What this is and is not

This is an **estimate to choose between remedies**, not a proof. Doc 138 showed that tables kept by the minute cannot bound the kernel's count. So the outcome is named from the plain count, and the strict count is printed beside it. Whatever comes out, the bench's own readings after a restart decide; this count says what to try first.

## 4. What the result will be called, fixed now

From the plain count, the highest reading of any device over all restarts:

| Result | Called |
|---|---|
| "today" stays below 48 | **IN THIS ESTIMATE A RESTART STAYS BELOW 48**, with the highest reading and its distance to 48 |
| "today" reaches 48, and Q is the shortest grace that stays below 48 | **THE SHORTEST GRACE BELOW 48 IN THIS ESTIMATE IS Q HOURS**, with the highest reading and its distance to 48 |
| no grace stays below 48, "named only" does | **NAMED ONLY**, with its distance to 48 |
| "named only" reaches 48 too | **NO REMEDY OF THESE** |

The words say "in this estimate" on purpose: a reading of 47 would be below 48 too, and is no safety. A grace found here is fitted to these tables.

Reported beside it, without a gate: for each way the five highest readings, the devices at 48 or more and the share of restarts that reach it; the strict count; and the line "none", which must equal doc 138's plain count by name (27, 24, 14, 9, 8). If it does not, the program is wrong and the result is void.

**No limit and no grace is taken into the kernel from this count.** The remedy is the kernel session's choice and needs the operator's yes there.

**Prediction, stated anew after the changes (7 hours, 120 hours for all):** "today" reaches 48 on at least two devices (85%). A grace of 6 hours is not enough (65%); a grace of 24 hours is enough (50%); otherwise 72 hours or NAMED ONLY. NO REMEDY OF THESE: under 5%, because "named only" can never read above doc 138's plain count.

## 5. What the remedies cost

A device that relays strangers' traffic may reach addresses it never looked up. "Named only" does not count those at all, so it could blind the very sign this counter exists for. A grace keeps them after Q hours. This count cannot weigh that: the tables hold no relaying device. It is the reason why a short enough grace would be the better remedy, and it is named here so that the result is not read as "named only is free".

**Saving the names** has neither weakness: nothing is hidden and nothing waits. Its cost is of another kind: the names of the places a household visits would be stored on the device, where today they are gone at a restart. Whether that is wanted is for the operator and the kernel session; this count only gives its estimate.

## 6. Limits, known before the count

- **The biggest: in the recording nothing restarted.** When heqk restarts, a home loses its Wi-Fi and its DNS for a moment. Many devices then connect anew and probably look their names up again at once. The tables cannot show that. So this count probably reads too **high** and the grace it finds too **long**. NAMED ONLY or a long grace would be a finding about these tables, not about homes.
- **27 smart-home devices of one laboratory.** No computer, phone or TV.
- **Minutes, not seconds** (section 3).
- **The kernel's table of names is limited** (4,096 answers for all devices together). Names can be lost without a restart, when the table is full. Not modelled: this count knows only "all lost at the restart".
- **A restart every 7 hours of the recording,** not every possible moment. A worse moment between two of them can exist.
- **Devices that keep an address for longer than the recording** would never look it up again here; they appear as "never safe" although a longer time might show the lookup.
- **Spent before:** these tables were read for docs 122, 123, 124, 127, 128 and 138. The limit of 48 itself comes from them (doc 124).

## 7. Changes after the intel-data session's answer (2026-12-29, before any count)

It found the use fair (a new question, an estimate, nothing goes into the kernel from it) and accepted the plan with six changes, all made above: restarts every 7 hours, with its made-up case in the self-test (60 addresses looked up at 04:00 and used at 05:00: a 6-hour step reads 2, a 7-hour step 60 and more); the same 120 hours for every way; the share only over restarts with a whole horizon and traffic; the limit that nothing restarted in the recording; saving the names as a fourth remedy; and the weaker words for the outcomes. Its entry: `5ca4aeda74198f0ec21ea653c15caf3014f5341e`, to be on main with plan and program before the count. It recounts the totals with its own program.

## 8. Result (2026-12-29)

One run, after hookprobe/hookprobe#3265 was merged and a freshly fetched main held this plan, the program (sha256 `4b79d1032be96005bb14a841197568ac3e4947b0fcd84a3d1b3026ce0ae3476e`) and the intel-data session's entry. The 27 saved tables together: sha256 begins `78370657e3a34fd9`. 7,709 restarts counted for the share (a whole 120 hours inside the recording, with traffic).

**The check that could void the run holds:** without a restart the plain count reads 27, 24, 14, 9, 8, as in doc 138.

| Way | plain: highest readings | plain: devices at 48 | strict: highest readings | strict: devices at 48 | strict: restarts that reach 48 |
|---|---|---|---|---|---|
| no restart (names saved) | 27, 24, 14, 9, 8 | 0 | 61, 49, 44, 41, 36 | 2 | (none tried) |
| today | 30, 24, 14, 12, 11 | 0 | 88, 69, 63, 50, 49 | 5 | 330 of 7,709 (4.3%) |
| grace 1 hour | 28, 24, 14, 10, 9 | 0 | 83, 64, 59, 49, 47 | 4 | 239 (3.1%) |
| grace 6 hours | 28, 24, 14, 10, 9 | 0 | 78, 59, 58, 49, 47 | 4 | 119 (1.5%) |
| grace 24 hours | 28, 24, 14, 10, 9 | 0 | 65, 59, 53, 49, 47 | 4 | 67 (0.9%) |
| grace 72 hours | 28, 24, 14, 9, 8 | 0 | 61, 59, 49, 46, 43 | 3 | 22 (0.3%) |
| named only | 11, 8, 6, 6, 5 | 0 | 11, 8, 6, 6, 5 | 0 | 0 |

In the plain count no restart reached 48 under any way.

**Outcome, as fixed in section 4: IN THIS ESTIMATE A RESTART STAYS BELOW 48** (highest 30, 18 below).

**My prediction was wrong.** I held 85% that "today" reaches 48 on two devices or more. It reaches 30.

**What the figures say, and what they do not:**

- **These devices look their names up again often.** If the lookup comes before the traffic (the plain count, usual but not measured here), a restart adds three places at the top: 30 against 27. The 147 networks of doc 138 are the case in which no name is ever learnt again; in this estimate that case does not last, because the next lookup is in the same minute as the next frame, or before it.
- **The strict count says the opposite, and the tables cannot tell which is right.** With the frames before an answer counted as unnamed, a restart takes the highest reading from 61 to 88, five devices reach 48, and a grace brings it down only slowly. The whole difference lies inside single minutes. This is doc 138's limit again: tables kept by the minute cannot decide a question that turns on the order of a lookup and its first frame.
- **So this count does not show that a remedy is needed, and does not show that none is.** What it turns on is not only the kernel's order of events. A device keeps an answer in its own cache and goes on sending to that address after heqk has restarted, without a new lookup. Those frames come before the next answer, whether heqk is the resolver or not, and that is exactly the strict case. The open question is what the devices have cached.
- **The bench can answer it, but not quickly and not with any bench.** The reading is over 24 hours, so it needs a day at least after a restart. And it needs a device with many places: here only 3 of 27 devices read 14 or more. A bench with few devices whose reading stays low shows little.
- **"Named only" would hide about half or more.** It reads 11 where the count with saved names reads 27. Those two readings are of different devices, so they must not be subtracted. The intel-data session looked at the highest 24 hours of the three highest devices without a restart (one small extra look at the same tables, its own): 27 places = 7 names and 20 networks, 24 = 11 names and 13 networks, 14 = 6 names and 8 networks. Of those, 13 of 27, 12 of 24 and 8 of 14 places were never looked up in the whole recording. Addresses without a name are what a relaying device would add. This count gives no reason to pay that price. (Corrected 2026-12-29: an earlier version said "16 of 27 are addresses that never had a name".)
- **No grace is taken from this count.** With the plain count none is needed; with the strict count none of those tried is enough.

**Costs to keep in mind, if a remedy is ever chosen** (the Conductor's reading, before the count): a grace starts again at every restart, so someone who can cut the power more often than every Q hours keeps the unnamed places uncounted for good. "Named only" has that weakness always. Saved names do not have it; their cost is that the names a household visits stay on the device.

**Limits, as before the count:** nothing restarted in the recording (a real restart makes devices connect anew, which this count cannot show); 27 smart-home devices of one laboratory; the kernel's limited table of names is not modelled; restarts every 7 hours only.

**Spent:** the saved tables for this question.

**Recounted by the intel-data session** with its own program, written from the plan's text: equal in every line, plain and strict. Its record: `fa050b5132290e4d29b8fa26307f8faa1e37fbdb`. Four sentences of this section were changed after its reading (the named-only figures, the resolver, the bench, "all the time").
