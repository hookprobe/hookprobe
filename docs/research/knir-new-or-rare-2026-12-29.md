<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# "New or rare for this device": how often would it speak up on normal traffic? (2026-12-29)

**Question.** With a longer memory (HSDE, ADR 0089 A6) the device could say "this camera has never contacted this place".
Is that rare enough on normal traffic to be worth showing?

## Plan, written before any count

- **Data:** the 20-day university recording (30 device addresses, 2016), the events already extracted for the graph budget. A development set.
- **Place:** the registered domain, if the device was given the address in a DNS answer in the last 24 hours; otherwise the address.
- **New:** the device did not contact the place before, as far as memory goes. Memory is everything since the start (judged) or
  the last 7 days (reported).
- **Rare:** no other device in the network has contacted it either, in the same memory.
- **Learning:** a device is judged only from 7 days after its first event.
- **Groups:** *things* (23: cameras, plugs, sensors, speakers, printer) and *computers* (7: phones, tablet, laptops), by the
  dataset's device list. A place counts once for a device on its first contact.

**Judged, on things, new and rare, whole memory:**

1. **May be an alert of its own** if all things together raise at most 1 a day on average.
2. **May be a note beside an alert** ("and it has never done this before") if at least 95 % of the device-days are silent. A
   device-day counts if the device sent anything that day.

Computers are reported and expected to fail both. What cannot be shown: whether it catches an attack (the recording has none
that we know of), and what 90 days or a year of memory would change (it holds 20 days).

## Result: things pass both rules, computers fail both

`tools/neuro-research/new_or_rare.py`, [result file](knir-new-or-rare-results-2026-12-29.json). 12.6 judged days. Two of the 23
things and one of the 7 computers were never judged (not seen for more than 7 days).

| New and rare places | Things (21) | Computers (6) |
|---|---|---|
| In all, whole memory | **3** | 1,889 |
| A day, the whole group (rule 1: at most 1) | **0.24** | 150 |
| Device-days without one (rule 2: at least 95 %) | **98.6 %** of 209 | 41.9 % of 31 |
| In all, with a memory of only 7 days | 11 | 2,017 |

- **For things it is quiet enough to be an alert of its own:** about one in four days for the whole network.
- **For computers it is useless as an alert:** one laptop made 1,747 of the 1,889. They need another question.
- **A longer memory helps:** 7 days raise 11, the whole recording 3. That is the reason to keep more than a week.
- **"Rare" does most of the work:** new alone is 16 for things.

## Limits

One network, 2016, looked at before for other questions. Things of today talk to more and changing cloud addresses. **It says
nothing about attacks caught.** The device has to know that something is a thing and not a computer; here the dataset's list said
so. Next: the same count on a second recording, with the rule unchanged, before anyone builds an alert.

# Second count: 203 days (plan, written before the count)

**Data:** UNSW-IoTraffic, 27 smart-home devices, 203 days, as the tables that Neuro's `lab/new_place.py read ... all` saved for doc 122
(whole time). CICIoT2023 was considered and cannot be used: its benign captures are hours long, and the rule learns for 7 days.

**Why it is worth it:** the first recording is too short to say what more than 20 days of memory give. This one can tell 7, 30 and 90 days
and the whole memory apart, which is the question behind how long events are kept.

**What we already know, so this is no blind test:** doc 122 counted 76 new places by registered domain in 959 device-days (3 days of
learning, first half). "Rare" was never counted. It is the **same laboratory** as the first recording and overlaps it in time, so a pass is
no proof for other homes.

**Rule unchanged, with one stricter reading, because not all 27 devices were on at the same time.** Whole memory, new and rare:

1. Alert of its own: at most 1 a day **for 21 devices**, that is at most 1/21 = 0.0476 for each device-day.
2. Note beside an alert: at least 95 % of the device-days silent.

Reported beside it: 7, 30 and 90 days of memory, and the worst device.

**What differs from the first count:** a contact is any frame sent to an address outside the home, by the minute, not a connection start;
a name counts from the minute of its answer on; frames dated before 2016 are left out (wrong clock, doc 122).

**Prediction:** both pass; 30 days raise clearly more than the whole memory.

## Amended before the count (asked for by Neuro and its data register, nothing counted yet)

The tables are kept by the minute. They cannot say whether a frame came before or after the lookup of its minute, and docs 138 and 139 turned on
that. So the tool counts two readings:

- **Plain,** as planned: the lookup counts before the traffic of its minute.
- **Strict:** in the minute of an answer the frame also counts under what was known before it: the older name if it is less than 24 hours old,
  otherwise the address. What was only perhaps contacted is remembered apart and hides no other hit. This differs from docs 138 and 139 on
  purpose: with one memory for both, a perhaps-contact made a later real hit disappear, and strict came out lower than plain.

| For each of the two rules | Outcome |
|---|---|
| Both readings pass | PASS |
| Only plain passes | NOT SETTLED: no alert may be built on it |
| Plain fails | FAIL |

**Reported without a gate:** how many "new and rare" hits are doubles, so that a FAIL can be told from a fault of the rule. (a) The device used this address
before under a name. (b) Another name of the address is one the device has contacted. (c) The device used this address before without a name.
The rules stay as fixed above; nothing is taken off for doubles.

**Known limits:** a place without a name is the exact address, not its network, so the count is higher. With two names for one address in one minute
one of them wins. "Any frame sent" includes answers to a contact from outside. A device that was on for an hour and comes back after 7 days
is judged with almost nothing learnt, so the count is higher.

**Prediction, unchanged for plain.** For strict we expect more hits and give no number.

**One more limit, found by Neuro before the count:** strict "new and rare" is not the ceiling where two devices met a place in unclear minutes, as one
perhaps-contact takes the rarity of the other. Strict "new" is a ceiling, a loose one. So a PASS is called *firm* if strict "new" passes the rule too, and
otherwise *rarity corner not excluded*, with the figure beside it. The outcomes above stay.

## Result: both rules FAIL

Counted once by Neuro on `main` with the amended tool, recounted by intel-data with its own program, equal in all lines
([output file](knir-new-or-rare-203-days-results.json)). 27 devices judged, 1,886 device-days, 203 days.

| Whole memory, new and rare | Plain | Strict | Rule |
|---|---|---|---|
| Hits | 324 | 1,935 | |
| For each device-day | **0.172** | 1.026 | at most 0.0476 |
| Silent device-days | **90.9 %** | 69.3 % | at least 95 % |

**Alert of its own: FAIL. Note beside an alert: FAIL.** Plain fails by itself, so neither the order within a minute nor the rarity corner matters.
The prediction ("both pass") was wrong. The first count passed on 12.6 days; it must not be quoted without this one.

- **Not a fault of the doubles.** 137 of the 324 are doubles. Without them 187 remain: 0.099 for each device-day and 94.96 % silent. Both still fail
  (a look after the count, intel-data's).
- **Longer memory helps less and less** (plain): 659 with 7 days, 454 with 30, 356 with 90, 324 with all. This count gives no reason to keep events longer than 90 days
  **for this purpose**.
- **The two counts are not the same measurement.** Besides the longer time, a contact here is any frame by the minute, there the start of a connection. The gap must not
  be explained by time alone.
- **A lead, not a result:** only 28 of the 324 have a name (0.015 for each device-day, 99.2 % silent), and 14 of those come from one plug. A rule for named
  places only would be quiet, and blind to a bare address that nobody looked up, which much malware uses. It would need its own plan, other data and
  an attack part.
- **Nothing here says whether an attack would be caught.** The tables are spent for this question.

**What follows:** no alert "new and rare" is built. "First contact on …" may stay a fact that somebody reads while looking into an incident; it raises nothing.
