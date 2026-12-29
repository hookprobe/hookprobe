<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 139: Many places after a restart (plan, 2026-12-29)

**Status:** plan, written 2026-12-29 at the operator's word ("ok, continue building the next gap"). Nothing is counted yet. The count starts only after the intel-data session has answered this plan and both the plan and its register entry are on main.

## 1. Why

Doc 138 found: while the kernel knows the name of a service, the service is one place; without the name every network (/24) of that service is a place of its own. With no name known, three ordinary devices read 147, 116 and 62 places in 24 hours, against a limit of 48. The kernel keeps its names in memory only, so it has none after a restart.

Doc 138 did not measure what happens between the two: the devices look their names up again, and the count comes down. **How high does the count go after a restart, and how long until it is safe again?** That decides what the "many places" counter needs before it may become a report. The sign matters: it is the one we have for a device that relays strangers' traffic (doc 119, a gap).

## 2. What is counted

The saved tables of docs 122, 124 and 138 (27 smart-home devices of the UNSW recording, the whole time). Nothing new is read from a recording.

A restart is tried at every 6 hours of a device's time. From the restart on:

- the counter starts empty;
- a name is known only if the device looked it up after the restart.

Three ways of counting a place whose name is not known:

| Way | A place without a known name |
|---|---|
| **today** | counts as its network, as the kernel does now |
| **grace of Q hours** (1, 6, 24, 72) | is not counted in the first Q hours after the restart, then counts as its network |
| **named only** | is never counted |

**Reading** = the most different places in any 24 hours (1,441 minutes) within the grace plus two days after the restart, from the first byte sent, as in doc 138. The line "none" is no restart at all.

Each is counted twice, as in doc 138: **plain** (an answer in the minute of the traffic counts as known for that minute) and **strict** (the frames before the answer also count as unnamed). The program: `tools/neuro-research/lab/restart_names.py run <tables> <cut.tsv> 48`, with a self-test, committed before the count and not changed afterwards.

## 3. What this is and is not

This is an **estimate to choose between remedies**, not a proof. Doc 138 showed that tables kept by the minute cannot bound the kernel's count. So the outcome is named from the plain count, and the strict count is printed beside it. Whatever comes out, the bench's own readings after a restart decide; this count says what to try first.

## 4. What the result will be called, fixed now

From the plain count, the highest reading of any device over all restarts:

| Result | Called |
|---|---|
| "today" stays below 48 | **A RESTART DOES NOT SET IT OFF** on these devices |
| "today" reaches 48, and Q is the shortest grace that stays below 48 | **A GRACE OF Q HOURS IS ENOUGH** on these devices |
| no grace stays below 48, "named only" does | **NAMED ONLY** |
| "named only" reaches 48 too | **NO REMEDY OF THESE** |

Reported beside it, without a gate: for each way the five highest readings, the devices at 48 or more and the share of restarts that reach it; the strict count; and the line "none", which must equal doc 138's plain count by name (27, 24, 14, 9, 8). If it does not, the program is wrong and the result is void.

**No limit and no grace is taken into the kernel from this count.** The remedy is the kernel session's choice and needs the operator's yes there.

**Prediction:** "today" reaches 48 on at least two devices (85%). A grace of 6 hours is not enough (60%); a grace of 24 hours is enough (55%); otherwise NAMED ONLY. NO REMEDY OF THESE: under 5%, because "named only" can never read above doc 138's plain count.

## 5. What "named only" would cost

A device that relays strangers' traffic may reach addresses it never looked up. "Named only" does not count those at all, so it could blind the very sign this counter exists for. A grace keeps them after Q hours. This count cannot weigh that: the tables hold no relaying device. It is the reason why a short enough grace would be the better remedy, and it is named here so that the result is not read as "named only is free".

## 6. Limits, known before the count

- **27 smart-home devices of one laboratory.** No computer, phone or TV.
- **Minutes, not seconds** (section 3).
- **The kernel's table of names is limited** (4,096 answers for all devices together). Names can be lost without a restart, when the table is full. Not modelled: this count knows only "all lost at the restart".
- **A restart every 6 hours of the recording,** not every possible moment. A worse moment between two of them can exist.
- **Devices that keep an address for longer than the recording** would never look it up again here; they appear as "never safe" although a longer time might show the lookup.
- **Spent before:** these tables were read for docs 122, 123, 124, 127, 128 and 138. The limit of 48 itself comes from them (doc 124).
