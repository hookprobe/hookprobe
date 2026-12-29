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
