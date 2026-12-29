<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 139: Many places after a restart (plan, 2026-12-29)

**Status:** plan, written 2026-12-29 at the operator's word ("ok, continue building the next gap"), amended the same day after the intel-data session's answer (section 7), before any count. Nothing is counted yet. The count starts only after the intel-data session has answered this plan and both the plan and its register entry are on main.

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
