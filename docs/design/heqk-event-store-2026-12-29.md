<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# An event store built for heqk

**Status:** investigation and proposal, 2026-12-29, at the operator's word ("investigate how to create a ClickHouse-like database from
scratch to satisfy our needs", "faster, more efficient"). **Nothing of this is in heqk.** A prototype on a Mac exists; its figures are in section 3.

## 1. What we need, and what we do not

Read from our own code that talks to ClickHouse today (about 200 queries, roughly counted, some of them for another database):

| Needed | How often |
|---|---|
| A time range on nearly every question | most queries |
| Count, count with a condition, sum, average, highest | very often |
| The latest value for each address | often |
| How many different values, exact | often |
| Groups by hour, by day, by address, by kind; the top N | often |
| All events of one address | often |
| Old rows deleted after 7 to 365 days | nearly every table |
| Two tables joined | in a small part, mostly events with a small table |
| Rows changed later (a verdict, a block) | few places, small tables |

**Not needed:** free SQL from strangers, many machines for one table, hundreds of formats and functions. That is most of what a general
database carries.

## 2. Proposal

**Events never change; small state does. They get two different stores.**

| Part | How it is to work |
|---|---|
| Segment | 65,536 events, each field stored apart, packed into as few bits as it needs. Rare large values are kept beside the block |
| Addresses and names | A sorted list per segment; events hold the number in it. The list says **exactly** whether an address is in the segment, so others are skipped |
| Newest events | In memory, saved in small groups. The answer covers both |
| Saving | Segments are blocks in HPSF, our crash-safe format: a segment is there whole or not at all |
| Deleting by age | Whole segments. Nothing is rewritten |
| Hourly and daily totals | Added up when a segment is closed, kept longer than the events |
| Things that change | A small table by key (verdicts, blocks, lists), not the event store |
| Questions | A fixed set, written in Rust and checked at build time. No SQL reader on the device |
| Numbers | Whole numbers only: heqk's isolated programs have no floating point |
| Tenants | Segments of one tenant only, under the tenant's own key, so that deleting the key deletes the data |

**What helps us for our own questions:** the store works on the short numbers and not on the values, skips segments by time and by
address list, and leaves out what a question does not name.

**Not stored: what can be computed.** Example: the connection's id is a hash of its addresses and ports.

## 3. Prototype, measured

One thread on an Apple M5 Pro. Five million **generated** connection events, 16 fields, 30 days, 50,000 senders. Data in memory in both
cases. Middle value of 7 runs (prototype) and 3 runs (SQLite 3.54.1, two indexes).

| Question | Prototype | SQLite |
|---|---|---|
| Events per hour and kind, 24 hours | 1.8 ms | 30 ms |
| Top 10 senders, 7 days | 6.0 ms | 522 ms |
| Different targets per sender, 24 hours, exact | 6.2 ms | 129 ms |
| Latest event of every sender, 30 days | 14.8 ms | 2,300 ms |
| Total bytes, 30 days | 4.5 ms | 171 ms |
| All events of one rare address, 30 days | 0.53 ms | **0.02 ms** |
| Size | 135 MB (27 bytes an event) | 306 MB, 487 MB with indexes |

All six answers of the prototype equal a plain row-by-row count. Packing runs at 6.6 million events a second.

### ClickHouse, the same data and the same Mac (step 1, 2026-12-29)

ClickHouse local 27.1.1.2636, official build, middle of 7 runs. All six answers equal SQLite's. Milliseconds:

| Question | Prototype, 1 thread, memory | ClickHouse, 1 thread, memory | ClickHouse, 1 thread, its files | ClickHouse, 15 threads, its files |
|---|---|---|---|---|
| Events per hour and kind | **1.8 to 2.1** | 2.5 | 1.9 | 2.2 |
| Top 10 senders | 6.2 | 8.5 | 16.4 | **4.9** |
| One rare address | **0.5** | 1.3 | 4.2 | 2.2 |
| Different targets, exact | 6.1 | **4.9** | 4.9 | 5.9 |
| Latest event of every sender | 14.8 | 13.8 | 47.3 | **10.9** |
| Total bytes | 4.5 | **1.7** | 26.5 | 3.5 |
| Size | 135 MB | not packed | **130 MB** | 130 MB |

- **Like for like (one thread, memory): three wins each.** ClickHouse is ahead where a question adds up many plain numbers.
- **Its files were read from the system's cache, unpacked and checked;** the prototype does neither. That column is therefore not a win for us.
- **Size is a draw,** and the stronger compression was larger here (151 MB): generated random numbers do not compress. Real data can turn this round.
- Without vector instructions, which heqk's isolated programs do not have, the prototype is slower only for the total (6.2 ms) and slightly for the first question (2.4 ms).

**What it means:** with the first prototype, speed alone is no reason to build this. The reasons are that ClickHouse cannot run on heqk, a fixed limit for memory,
saving that is tested against power cuts, and keys per tenant. The aim is to stay **in ClickHouse's range** within those limits.

**What these figures do not say**
- **Nothing about a device.** A CM5 is much slower than this Mac, and heqk gives a program much less memory.
- Generated data packs differently from real data. The prototype has no disk, no crash, no text fields and no IPv6.
- One rare address is faster in SQLite, which has an index for it.
- Apache Druid and DataFusion were not run.

### Second prototype, the same day: prepared answers

The first prototype read events one by one. The second one prepares more when a segment is closed. Same data, same Mac, one thread, memory; all answers equal the plain count. Milliseconds:

| Question | First | **Second** | ClickHouse, its best with 1 thread | ClickHouse, its best with 15 threads |
|---|---|---|---|---|
| Events per hour and kind | 1.8 | **0.18** | 1.9 | 1.6 |
| Top 10 senders | 6.2 | **1.9** | 8.5 | 3.2 |
| One rare address | 0.5 | **0.03** | 1.3 | 0.9 |
| Different targets, exact | 6.1 | **2.7** | 4.9 | 2.8 |
| Latest event of every sender | 14.8 | **4.0** | 5.2 | 4.7 |
| Total bytes | 4.5 | **0.005** | 1.7 | 0.9 |
| Bytes an event | 27.1 | 28.9 (26.1 + 2.8 for the summaries) | 26.0 | 26.0 |

"Its best" is the fastest of up to four set-ups: in memory, two kinds of compression, and with prepared totals (projections) as well.

| Change | What it gives |
|---|---|
| A sum in the head of each block | Totals without reading the events |
| One line per address in each segment: which blocks, last row, bytes, count | Lookups, tops and latest values |
| A block that lies within one hour is counted as a whole | Counts per hour |
| A fast table for grouping, with a secret key against chosen collisions | Different values, tops |
| Unpacking made for each width; times kept as differences | Speed, and 1 byte less an event |

**Limits of this result**
- **ClickHouse reads, plans and answers any question;** the prototype has six fixed ones. About 1 ms of ClickHouse's time may be that work, which matters most for the small figures.
- **A question with another filter cannot use the summaries.** The top list by plain reading takes 3.4 ms, the total 5.4 ms (ClickHouse: 1.7 ms).
- **A flood of 5 million different addresses:** summaries grow to 12.7 bytes an event and make the top list slower (48 against 41 ms); the latest value takes 148 ms. So a segment with too many addresses gets no summary.
- **A home with 200 addresses:** all six stay under 3 ms.
- Still no disk, no checks for damage, no encryption, and no CM5.

### Third prototype: relations, on data shaped like a home

K-NIR's published figures give the shape: 29 devices, 6,634 pairs of device and address, 44,321 events a day. The values are generated; one
year is 16.2 million events. Each segment keeps one line per relation. Mac, middle of 7 or 9 runs, milliseconds; answers equal a plain count:

| Question over one year | Reading events | **Relations, 1 thread** | ClickHouse, daily totals, 1 thread | ClickHouse, daily totals, 15 threads |
|---|---|---|---|---|
| Who reached this address: first, last, how often | 7.7 | **0.016** | 1.1 | 0.9 |
| Where did this device go, by bytes | not measured | **0.3** | 1.4 | 1.2 |
| Relations first seen in the last 7 days | 57 | 4.0 | 4.9 | **2.1** |

- Without prepared totals ClickHouse needs 50 to 113 ms with one thread.
- Our size: 5.9 bytes an event with four columns, and 2.0 more for the relations.
- ClickHouse's daily totals are finer than ours (a segment here holds about 1.5 days) and are read from files, ours from memory. Part of its 1 ms is reading and planning the question.

### Fourth prototype: node numbers, interleaved packing, several cores

5 million generated events, Mac, in memory, milliseconds, middle of 9 runs (ClickHouse: 7). ClickHouse stands with its fastest of three set-ups
(files, files with prepared totals, memory) for each question and number of cores. All answers equal a plain count; ClickHouse's equal SQLite's.

| Question | Ours, 1 core | Ours, 4 | Ours, 8 | ClickHouse, 1 core | ClickHouse, 4 | ClickHouse, 8 |
|---|---|---|---|---|---|---|
| Events per hour and kind, 24 h (second prototype) | **0.18** | not needed | not needed | 1.8 | 1.3 | 1.2 |
| Top 10 senders, 7 days | **0.15** | **0.10** | 0.16 | 7.2 | 3.4 | 3.1 |
| One rare address (second prototype) | **0.03** | not needed | not needed | 1.1 | 0.7 | 0.8 |
| Different targets, exact, 24 h | **1.0** | **0.75** | **0.46** | 4.0 | 2.7 | 2.6 |
| Latest event of every sender (standing) | **0.008** | not needed | not needed | 2.8 | 3.0 | 3.0 |
| Total bytes (stored sums) | **0.005** | not needed | not needed | 0.5 | 0.5 | 0.5 |
| **Unplanned:** total of two columns, read | 1.4 to 1.7 | **0.4 to 0.5** | **0.2** (once 1.3) | 1.4 | 0.8 | 0.7 |
| **Unplanned:** one port and protocol, 30 days | **2.2 to 2.8** | **0.7 to 0.8** | **0.36** | 11.2 | 3.6 | 2.2 |
| **Unplanned:** top 10 targets, two filters | **3.2** | **0.9** | **0.47** | 8.3 | 2.9 | 2.1 |

- **Not equal work:** ClickHouse also reads and plans the question, which can be a good part of the times under 1 ms. The large differences do not come from that.
- **The standing answer is paid for on writing;** writing with everything runs at 6.8 million events a second on one core.
- Size: 25.6 bytes an event, and 1.6 for the totals. ClickHouse: 26.0, and 34.0 with its prepared totals.
- **Without vector instructions** the three unplanned questions take 4.5 to 5.2 ms on one core, 1.1 to 1.3 on four.
- In the home test, "what is new in the last 7 days" went from 4 ms to under 0.001 ms with a standing list.
- **Still open:** disk, checksums, encryption, several questions at once, and the CM5, where four cores share a much slower memory.

## 4. Order of work

| Step | Result | Done when |
|---|---|---|
| 1 | **Done 2026-12-29:** the same six questions against ClickHouse | Section 3: three wins each on equal terms |
| 2 | A crate in `os/conductor`: segments, packing, questions; text and IPv6 | Equal to a plain count on random data; a fuzz target for damaged segments |
| 3 | Saved in HPSF | Every power cut in the existing test leaves whole segments only |
| 4 | Speed and memory on a CM5 | Limits for memory and time are set from the measurement |
| 5 | An app on heqk under ADR 0074, with rights for its own storage | Needs the kernel session's branch for apps |
| 6 | Beside ClickHouse with the same events, answers compared daily | Two weeks without a difference; the operator decides on the change |

**Stop rule after step 1:** "if ClickHouse is faster for most questions at the same memory, the operator decides again". It was faster for
three of six on equal terms, which is not most, and not a lead for us either. The operator decides on this at the review.

## 5. Open for the operator

1. How long events are to be kept on heqk, and for how many tenants. This sets the disk and memory.
2. Whether free questions (typed by an analyst) are needed later. The proposal has none.
3. Where the relational data goes (accounts, articles, customers). It is not part of this proposal.
