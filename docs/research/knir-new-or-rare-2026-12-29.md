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
