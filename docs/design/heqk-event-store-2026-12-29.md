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

**Why it can be faster than a general database for us:** it works on the short numbers and not on the values, skips segments by time and by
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

**What these figures do not say**
- **Nothing about ClickHouse.** It was not measured. SQLite is a database for single records and an easy opponent for five of the six.
- **Nothing about a device.** A CM5 is much slower than this Mac, and heqk gives a program much less memory.
- Generated data packs differently from real data. The prototype has no disk, no crash, no text fields and no IPv6.
- One rare address is faster in SQLite, which has an index for it.

## 4. Order of work

| Step | Result | Done when |
|---|---|---|
| 1 | The same six questions against ClickHouse, same data, same computer, one thread and all threads | We know where we win and where not |
| 2 | A crate in `os/conductor`: segments, packing, questions; text and IPv6 | Equal to a plain count on random data; a fuzz target for damaged segments |
| 3 | Saved in HPSF | Every power cut in the existing test leaves whole segments only |
| 4 | Speed and memory on a CM5 | Limits for memory and time are set from the measurement |
| 5 | An app on heqk under ADR 0074, with rights for its own storage | Needs the kernel session's branch for apps |
| 6 | Beside ClickHouse with the same events, answers compared daily | Two weeks without a difference; the operator decides on the change |

**Stop rule after step 1:** if ClickHouse is faster for most questions at the same memory, the reason to build is "no Linux" alone, and the operator decides again.

## 5. Open for the operator

1. How long events are to be kept on heqk, and for how many tenants. This sets the disk and memory.
2. Whether free questions (typed by an analyst) are needed later. The proposal has none.
3. Where the relational data goes (accounts, articles, customers). It is not part of this proposal.
