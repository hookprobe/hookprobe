<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Counts over time: a record kind for figures in the event store

**Status: 2 January 2027. The operator said yes to points 1 to 3 of section 8 the same day,** as the software factory reports, which asked:
one record an hour, readable by everybody who may look, and under the operator's own tenant on a machine with customers. **Not part of that
yes:** the event store in an image, and the kernel's writer (step 5). **Nothing of this is built.** It answers open item 2 of
[ADR 0100](../adr/0100-knowing-load-before-adding-machines.md): where the history of a machine's figures is kept.

It builds on the event store ([`hsde-architecture-2026-12-29.md`](hsde-architecture-2026-12-29.md)) and the list of figures
([`machine-figures.md`](machine-figures.md)). Every statement about the store below was read in its code on `main` (`0524a9577`).

## The answer in short

- **A seventh kind of event, "figure".** One record holds one figure of the list for one hour: the last, lowest and highest reading of a level, or
  how far a counter rose.
- **It fits the record as it is:** 64 bytes, eight numbers. No change to the log, the chapters, the cipher or the layouts on disk.
- **Two of three questions are answered by what is built:** the series of one figure, and the sum of a counter for each day. "The highest level
  of each day" is not built; its caller can work it out from the series.
- **It does not make a history by itself.** The event store is in no image, and that needs the operator's word. A source that is not a heqk
  machine has no event store at all (section 6).

## 1. What a record holds

An event has a kind, a clock, a start number, a running number, a time, a device and eight numbers of 32 bits
(`hsde-store::intake::Event`). For a figure the device is 0, and the eight numbers are:

| Number | Level | Counter | Fact |
|---|---|---|---|
| 0 | The figure's number in the list (low 16 bits) and its part (high 16 bits) | the same | the same |
| 1 | How many readings the record holds, 1 at least | the same | 1 |
| 2 | The last reading | 0 | The value |
| 3 | The lowest | 0 | 0 |
| 4 | The highest | 0 | 0 |
| 5 | 0 | How far it rose | 0 |
| 6 | Seconds that the record covers | the same | 0 |
| 7 | 1 | 2 | 3 |

- **A part** is what the list calls "for each": the walled-off part of the machine, the kind of sign-in event, the reason a visitor was turned
  away, the core. A figure without parts has part 0.
- **A counter is stored as its rise, not as its value.** After a restart a counter begins at 0 again; a rise needs no rule for that, and a sum
  over a day is the day's count. Whoever needs the counter as a line adds the rises up.
- **A level keeps three values** because an hour with one high minute and an hour that was high throughout are different things, and the last
  reading alone cannot tell them apart.
- **A fact** (memory of the machine, cores found) is written when it changes and once a day, not every hour.
- **A record that does not fit the table is refused and counted** like every unknown event: a number 7 other than 1, 2 or 3, no reading, a value
  in a place that must be 0.

## 2. What the list has to gain

| New in the list | Why |
|---|---|
| A number for each figure, never used again for another | The record holds a number, not a name. A name can be corrected; the number stays |
| The unit in which a figure is stored | A value has 32 bits. Bytes are stored in KiB: a level up to 4 TiB, a rise up to 4 TiB an hour |
| The parts of a figure, each with its number | So that "for each kind" means the same in every record |

- **A value that does not fit in 32 bits is not written.** It is counted as a loss, so an answer can say that a reading is missing. It is never
  cut to the largest number.
- **What a counter rose below one unit is carried to the next hour** by the writer, so the sums stay right to one unit.
- Gate g0 checks that no number is there twice and that none that was ever on `main` changes its kind, its unit or its parts
  (`tools/factory/figures.py`).

## 3. How often, and what it costs

**Proposal: one record an hour for each figure and part.** The view of the last minutes stays where it is, in memory; the store is for days to a
year.

| | |
|---|---|
| Records | The list has 17 figures, 10 of them served. With their parts that is about 20 to 40 records an hour: 480 to 960 a day, 175,000 to 350,000 a year |
| Memory | One more lane for the new kind: about 0.1 MB with 1,024 places (616 bytes a place are shared by six kinds today) |
| Disk, newest 8 days | 80 bytes an event in the log: at most 0.6 MB |
| Disk, a year | **Not measured.** Packed events took 8.2 bytes each on made-up home data with few numbers in use; these use six. At 20 bytes a year is 3.5 to 7 MB. A made-up home's whole year took 151 MB |
| Writes | None of its own. Figures are not urgent: they go with the next ordinary save |

- One hour's records arrive together. They stay below the share of one device in a lane (256 of 1,024 between two saves), so none is counted as
  "too many".
- **Once a minute would be 60 times that:** 10 to 20 million records a year. The draft does not propose it.

## 4. Who writes, whose it is, who may read

| Question | Proposal | Who decides |
|---|---|---|
| Who writes | The kernel, which reads its own figures. A writer is "one that saw it", with the kind "figure" only | The kernel session says which source number is free |
| Whose it is, at home | The home's tenant | |
| Whose it is, on a machine with customers | The operator's own tenant. A customer's key never covers it, and erasing a customer takes nothing of it | The operator |
| Who may read | Everybody who may look (viewer). A figure of the list names no person, no device and no address | The operator: it is a new row in the table approved on 2 January 2027 |
| How long | Like every kind: up to a year, as room allows | Decided 29 December 2026 |
| Erasing a person | Touches no figure record: the device is 0 and no figure of the list is about one person | |

- **A count for each country** (ADR 0100, open item 3) would be a part, with the country's number. It stays out until that item is decided.
- **The time of a record** is the end of its hour, with how far the clock is trusted, as for every event. A record written while the clock is not
  set has no time and is found by no question about a time. How often that happens is not measured.

## 5. Which questions it answers

| Question | With what is built (`hsde-query`) |
|---|---|
| The readings of one figure, newest first, in a time | Yes: a list of events with one test on number 0. Ninety days are 2,160 records |
| How far a counter rose in each day or week | Yes: a count in steps of time, with number 5 added up |
| The highest level of each day | **No.** A group has a count, a sum and its first and last time, but no largest value. The caller reads the list and works it out |
| Several figures in one question | One question for each figure: a test compares one number with a range |

- The [`capacity`](../../os/conductor/capacity) library takes a series of readings with a time and a value. For a level that is the highest or
  the last of each record; for a counter the rises added up. That small step is not written.
- **If a view of a whole year is wanted,** "the largest of a number in each group" is the one addition to `hsde-query`. It is not proposed now.

## 6. What this does not solve

1. **The event store is in no image.** Until the operator allows that, a heqk machine keeps no history, with or without this kind.
2. **A source that is not a heqk machine has no event store.** Either a heqk machine asks it and writes the records as what it saw, or its
   history is kept in another place. This draft does not choose. *(Software factory, 2027-01-02: a source that is to become a heqk machine gets no
   second store in the meantime. Its figures have no history until then.)*
3. **Seven of the 17 figures are missing** and are the kernel's to serve. A figure that is not served is not written.
4. **Limits.** A record says what was; when it is too much is a measurement somebody has to bring (ADR 0100 D5).
5. **A lost data disk takes the history with it.** The nightly copy of a cloud machine leaves the event store out (ADR 0097 A3), so after such
   a loss the figures begin empty *(software factory, 2027-01-02)*.
6. **A cloud machine's data disk has no place for the event store yet.** The size from step 3 is what that place has to hold; the software
   factory agrees it with the kernel session.

## 7. Steps

Steps 1 to 4 may be built since the yes of 2 January 2027; step 5 needs its own. Each step on the build host, with its tests and deliberate
faults, as for the store's other parts.

| Step | What | Whose |
|---|---|---|
| 1 | Numbers, stored units and parts in the list; the check in gate g0. **Done, 2 January 2027:** [`machine-figures.md`](machine-figures.md), "How a figure is kept over time" | Conductor |
| 2 | The kind "figure" in `hsde-store`, with its refusals; its row in `hsde-trust` | Conductor |
| 3 | A made-up year of figures in the store's year test: the size is measured, not estimated | Conductor |
| 4 | From a list answer to the series that `capacity` reads | Conductor |
| 5 | The kernel writes one record an hour | Kernel session. Needs the store in an image, so the operator's word |

## 8. For the operator

| # | Question | Proposal | Decided |
|---|---|---|---|
| 1 | One record an hour? | Yes | Yes, 2 January 2027 |
| 2 | May everybody who may look read figures? | Yes | Yes, 2 January 2027 |
| 3 | On a machine with customers: the operator's own tenant? | Yes | Yes, 2 January 2027 |
| 4 | History of a source that is not a heqk machine | Decide after step 3, when the cost is known | Open |
