<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Security Data Engine (HSDE): architecture for review

**Status:** ✅ **Accepted by the operator, 2026-12-29** ("Accept the design"), with all six points of section 13 as recommended there. Phase 1b may start. **Phase 2 waits** for Amendment A6 of ADR 0089, which K-NIR and the kernel session have to agree to first. Nothing here changes the kernel, and a CM5 run needs its own word.
Measured figures and the first idea: [`heqk-event-store-2026-12-29.md`](heqk-event-store-2026-12-29.md).
Words: *measured* = by us or by the named source; *estimate* = calculated here; *target* = wished, not shown.

## 0. The answer in short

- **Feasible in design, not yet shown on a CM5.** The memory and disk budgets below close at 1,000 events a second. The event rate of a real device is not known yet and decides most of this.
- **Faster than ClickHouse for our questions, in the prototype:** ahead in eight of nine questions at 1, 4 and 8 cores, with one tie on a single core (Mac, in memory, generated data). Not shown on a CM5 or with a disk.
- **The main reasons stay:** it can run on heqk; fixed memory; saving that is tested against power cuts; a key for each tenant; nothing in it that we do not need.
- **100,000 events a second, all day, does not fit a CM5 with eMMC** (section 6). As a short burst it is a target to test.
- **The largest cost is testing,** not writing the engine.

## 0a. Alignment with K-NIR, the evidence graph (ADR 0089)

K-NIR is decided and partly built on the bench. HSDE follows it and changes nothing in it.

| | Evidence graph (K-NIR) | HSDE |
|---|---|---|
| Holds | Relations: who, with whom, how it is known | The events behind them, in order |
| Reaches back | 7 days, in 1 MiB of memory; empty after a restart | As long as the disk allows |
| Answers | "What is around this detection?" at once | "Since when, how often, how much?" over months |
| If it is down | Detection and healing go on (D4) | The same |

**One vocabulary, one graph.** Mission Control reads one graph, through the kernel's routes. HSDE is its long memory, not a second graph.
ADR 0089 D1 says "No second store", so **this needs an amendment to ADR 0089 before Phase 2** (section 13, point 6).

What HSDE takes over from K-NIR:

1. **Its relations are the prepared answers.** Each segment keeps one line per relation, with K-NIR's edge kinds: from, to, first and last time, count, bytes. This replaces the line per address of the first draft.
2. **Its evidence classes** (Declared, Observed, Verified, Inferred) are a column. The class comes from the right of the writer, never from the event. Confidence is fixed per kind and is not stored.
3. **An Inferred event raises no alert** and feeds no decision.
4. **Its identities:** user numbers, never names; a digest for a session; a refused sign-in names no user.
5. **Its limits per device** (3,072 addresses, 1,024 names, 4 ports for each pair, then one line "many ports"). One bad device cannot spoil the summaries of the others.
6. **Refusals are counted for each device and shown.**

What HSDE gives K-NIR, for things its record names as open:

| Open in ADR 0089 | With HSDE |
|---|---|
| An incident older than 7 days is explained by its detections only | The relations of that day are read from the segments |
| After a restart the graph is empty | It could be filled from the last 7 days. The kernel session is for it, as a step of its own with its own test (2026-12-29) |
| The record of sign-ins and actions, kept for one year (ADR 0092 D9) | It is being built as its own store (`os/kernel/actlog`) and **stays the record.** HSDE holds at most a copy to search |
| Rights not used for 90 days cannot be counted from 7 days | Counted from that record, or its copy here |

## 0b. heqk first: what the device asks

A general database waits for any question. heqk knows most of its questions beforehand, so the work is done **once, when the event comes in.**

| Way | For | Who asks | Runs on |
|---|---|---|---|
| **1. Standing answers,** updated with each event | Latest event of a device, what is new this week, totals of today | Mission Control's first page, detection counters, sign-in checks | The service itself: reading a ready table |
| **2. Prepared answers,** made when a segment closes | Who reached this address, where did this device go, top lists over days | Incident view, K-NIR beyond 7 days, the explainer's evidence | The service itself |
| **3. Reading events** | Questions nobody planned: any filter over months | The owner's search, reports, an audit | Worker cores, together |

**Numbers in place of addresses.** K-NIR gives each device, address and name a node number. HSDE groups by that number with a plain array,
where a general database needs a lookup for each event. The numbers are bounded by K-NIR's limits for each device.

**Several cores**

- Each worker core takes the next segment until none is left. For exact counts of different values each core takes its own share of the senders, so nothing has to be merged.
- The CM5 has four cores. **Core 0 keeps the network and never reads for a question of way 3.** That leaves up to three.
- The language model uses the same worker cores. **It goes first;** HSDE takes a core only when it is free and gives it back after one segment.
- Worker cores have vector instructions, the isolated programs on core 0 do not. Way 3 needs them; ways 1 and 2 do not.
- **No isolated program runs on a worker core today.** This is a new role for that core and needs an amendment to ADR 0060 (kernel session, 2026-12-29). Until then way 3 runs on core 0 in small pieces, without vector instructions: 3 to 4 times slower on the Mac.

## 0c. Answers from the kernel session and the factory (2026-12-29)

| Point | Effect on this design |
|---|---|
| Only detections are records today (24 bytes, a ring of 64). Flows, DNS and sign-ins are counters or tables | **Phase 2 starts with detections.** Every other kind is a new record with a cost in the packet path, and is counted on the bench first |
| No sequence number for each producer yet | HSDE needs one without gaps. A full queue leaves a gap that is recorded; numbers are never given again |
| 64 MB may be possible, 256 MB beside a model is not promised | 16 MB for a home stays the target, 64 MB the upper limit on a CM5 |
| Customer data: 365 days at most, gone within 30 days on request, copies too | One key for each tenant answers this for a customer. **For one person inside a tenant** the segments are written anew without them, within 28 days (section 6); copies must follow. This decides the block format and is tested in Phase 4 |
| Website numbers | Day and hour totals only, no visitor as an event |
| Speed checks in CI | Count rows, bytes, blocks and memory; measure seconds only on the bench |
| CM5 time | Packing and counting on the A76 can share a session with another test, with the operator's word |

## 1. What others do (deliverable 1)

| Engine | What to take | What it costs, or why not |
|---|---|---|
| ClickHouse | Sorted parts that never change, blocks of some thousand rows, a small index, work on whole columns | Linux; its documentation recommends 32 GB and speaks of about 2 GB as a tuned minimum; by default a save is not forced to the disk |
| Apache Druid | Segments by time, dictionaries, totals beside the events | Java and several services; totals **in place of** events lose the single event |
| Apache DataFusion, Arrow | Column layout, flat tables for grouping | About 60 outside crates; the lowest data crate needs an operating system |
| DuckDB | A light packing chosen per column, smallest and largest value per block | Its documentation names 125 MB per thread |
| RocksDB | Group many events into one save; what merging costs | Its own example writes each byte 33 times. We avoid merging |
| Parquet | Dictionary and bit packing | A file format for exchange, with parts we do not need |
| Adaptive Radix Tree | Quick lookup in memory | Up to 52 bytes a key; at most for the newest events |

I found no published figure for any of them with a hard limit of 64 to 256 MB. **Every claim there needs our own measurement.**

## 2. Architecture (deliverables 2 and 7)

```
kernel ── bounded queue ──> HSDE service (isolated program, fixed memory)
                              Trust : who may write or ask, tenant, limits, checks
                              Store : newest events, segments, catalogue, retention
                              Query : a fixed set of typed questions
                              └── blocks ──> HPSF (crash-safe) ──> disk
```

- **Three crates that can be tested alone,** as the brief asks: `hsde-store`, `hsde-query`, `hsde-trust`; `no_std`, no floating point, no allocation after start.
- **Outside the kernel.** The service gets one queue, one answer page and its own block range. No network, no keys of others, no device.
- **Never in the path of a packet, and nothing blocks because of it.** If HSDE is down, detection goes on.
- **One evidence graph stays (ADR 0089 D1).** The graph may name events by number. HSDE holds no causes and no guilt.
- **The sealed evidence log stays** the record of detections until HSDE has proven that it loses nothing.
- **Factory traces stay in git.**

## 3. Events (deliverable 5)

Every event has: `id` (device, start number, counter), `kind`, `schema`, `tenant`, `device`, and three times.

| Time | Meaning |
|---|---|
| `occurred` | When it happened, **with how far the clock is trusted**: set by the network, own clock only, unknown. Never a guessed time |
| `received` | When HSDE took it. Segments are ordered by this one, because it only goes forward |
| `processed` | Only for derived records |

- **First kinds:** network flow, DNS query, alert, action taken, sign-in. **Later:** TLS and QUIC details, policy events, indicators, events of other nodes. Device identity is a small table, not an event.
- **The same event twice** is taken once: the `id` is compared with the highest counter seen for that source.
- **No packet contents.** Names of websites are personal data: own retention, own right to read.
- **A new schema** adds columns. An unknown schema is refused and counted, never half read.

**The way in is built** (`hsde-store::intake`, 2026-12-29, on the build host):

- Each kind has a lane of its own. A full lane refuses the new event; no flood of DNS questions takes the place of an alert.
- One device gets at most a quarter of a lane between two saves (256 of 1,024). What it brings above that is counted, and one line says for which
  device and which kind (`Why::TooMany`, `Many`). An answer about this device gives the number (`Answer::above`). Device 0, "unknown", is one device here.
- Each number of a source ends in exactly one place: kept, never arrived, refused, no room, too many of one device. The last four are saved as losses with their time, so an answer can say how many events are missing in it. Events lost just before a restart, with none after them, cannot be noticed.
- Tenant and class come from the queue, not from the event. A writer that only infers brings no detection.
- An event leaves memory only after the save is confirmed.
- **"At once" has one limit (decided by the operator 2026-12-29):** the first alert, action or sign-in is saved at once. While more follow, all of them are saved together once a second. Without this a flood of alerts could wear out the disk. A power cut then costs at most the last second of them, and only during such a series.
- Memory: 616 bytes for each slot in the lanes, six kinds and the names that wait together. 1,024 slots are 0.63 MB. (Until 2027-01-02 it was five kinds and 0.54 MB; the sixth is "somebody asked", section 7.)

**Saving the newest events is built too** (`hsde-store::log`, 2026-12-29, on the build host):

- A ring of pages in HPSF. A batch and the head that names it last together or not at all; no journal.
- A failed save is repeated with the same batch at the same places, so no event is there twice, also when the failed save had reached the disk.
- Every start leaves a mark. An answer over this place has to say that events may be missing there which nobody counted.
- **Tested with a power cut after every write** of two series of saves, unconfirmed writes lost, kept or torn: what is found is always a whole save, and never less than the last confirmed one. A store that fails at each step in turn loses and doubles nothing. *This is a simulated disk. A physical power cut stays a gate of its own.*
- **One small save writes 27 blocks of 4 KiB** (measured on that disk), as the estimate of 26 in section 6 assumed.
- The layout holds events as they come, 80 bytes each. The packed form is that of the chapters (below); the log keeps events as they came.
- **On a small or full volume (2026-12-30):** HPSF gives old blocks back only when it is asked. Saves and clearings run inside `Fs::run`, which undoes a failed one; then the volume is asked and the same save is done again. Tested over 150 rounds on a volume of 1 MB, with the power cut between the two.
- **The whole store on HPSF (2027-01-02, build host):** log, chapters, list, letting go and a round on one volume (`hsde-store/tests/onfs.rs`; until then only the log had run on HPSF). `hsde_store::place` says which page has which number there, and **these numbers are a lasting layout.** HPSF got two calls for it, without a new format: `Fs::next_key` and `Fs::delete_keys`.
  - 400 made-up days of one home on a volume of 32 MB that was full 16 to 27 times: everything younger than a year is there, once; the device that asked is out; no block is left behind.
  - The power cut at 250 places in three days with a chapter sealed in them, unconfirmed writes lost, kept or torn: what was saved is there, once. **Not covered there:** a cut during a round (that is tested on the shelf in memory), the seal's cipher, and a real disk.

## 4. Storage format (deliverable 4)

| Part | Choice | Why |
|---|---|---|
| Segment | One tenant, one kind, up to 65,536 events, never changed | Deleting by age or tenant drops whole segments |
| Block | 1,024 values of one column | Fits the working memory |
| Packing | Constant, list with numbers, difference to the smallest value; bits as needed; rare large values beside the block | Whole numbers only; choice by size per block |
| Bit layout | **Interleaved** (32 lanes of 32 values, after FastLanes) | **Confirmed on the CM5 (KR-13, 2026-12-29):** on a worker core 3.5 to 5.6 times as fast to unpack as the plain layout, on core 0 without vector instructions about twice. Numbers keep their exact width: 12 bits are not slower than 16 |
| Text | List of texts per segment; long rare texts packed with an existing small library | |
| Index | Smallest and largest time per block; the sorted address list, which says exactly whether an address is there | A filter would only save reading that list |
| Prepared answers | A sum per block for counted columns; one line per relation (K-NIR's edge kinds), sorted by both ends | Measured on data shaped like a home: 2 bytes an event; 14 to 480 times faster than reading the events |
| Limit for them | K-NIR's limits for each device; above them one line "many addresses" for that device | In a flood lines cost 12.7 bytes an event and help nothing. Only the flooding device loses its lines |
| Grouping | An array by node number; for pairs a fixed-size table with a secret key for each start | Nobody outside can choose addresses that collide |
| Search over many segments | One coarse filter per hour, on disk | Filters for each segment in memory do not scale |
| Catalogue | A list in HPSF: tenant, pages of the log, place, length, since when | Built for a few thousand chapters. A damaged chapter is noticed by its encryption tag, so the list has no checksum of its own |
| Protection | Each segment is encrypted and checked as a whole block group (ChaCha20-Poly1305 or AES-GCM from the libraries that heqk already uses) under the tenant's key. **The kernel holds the keys and seals; HSDE names the segment and never gets a key** (agreed with the kernel session 2026-12-29) | Deleting the key deletes the data, copies too |
| Changing things | A small table by key (verdicts, blocks, lists) | Events stay as they were |

**Measured on a CM5** (kernel session, KR-13, 2026-12-29; million numbers a second, the middle of three runs, tables in memory, no disk, no traffic, one start; no wrong answer in 36 rows):

| Core | Pack | Unpack, interleaved | Filter | Group |
|---|---|---|---|---|
| Worker, with vector instructions | 108 to 119 | 1,453 to 2,563 | 1,490 to 1,752 | 303 to 327 |
| Core 0, without | 80 to 99 | 368 to 511 | 333 to 434 | 176 to 208 |

Grouping is the narrow place, not unpacking. *These are the building blocks alone. A whole question has not run on a CM5.*

**No separate journal.** HPSF saves several blocks together or not at all. The newest events are saved as small blocks and replaced by the
full segment in one step. A journal would only shorten the time that a power cut can cost; that time is set by the save interval instead.
*This differs from the brief (4.1), and is a decision for the operator.*

**No background merging of large files.** Small segments of one hour are joined once at most.

**A segment is built, in memory** (`hsde-store::segment`, 2026-12-29, on the build host):

- Up to 65,536 events of one tenant and kind, packed by column. **8.2 bytes an event in place of 80,** on generated data shaped like a home; an event with more of its eight numbers in use, and real data, will take more. Prepared answers are not in it.
- **What a question can skip:** each block names its first and last time. A column with few different numbers has them in a sorted list, so whether a device or an address is there at all is known exactly before a block is unpacked. A block with events that have no time is never skipped, because the answer has to count them.
- *On the Mac, one core:* 12 ns to read a whole event, 0.3 ns for one column of it, about 190 ns to pack one. *Not measured on a CM5.*
- **Taking one device out** is writing the segment again without it. A test shows that neither its number nor the addresses that only it had stay in a list.
- Every byte of one was changed in turn, and fuzzed: never a panic, never half an event. **Without the encryption tag most changes of a number stay unnoticed,** so a segment may not be kept without one.

**Questions read segments** (`hsde-store::chapter` and `hsde-query`, 2026-12-29, on the build host, all in memory):

- **A chapter** is what one tenant has in a stretch of the log: its segments, and notes of what is missing there (losses, restarts, what was above a share, pages that cannot be read), **each with its time already worked out.** A loss has no wall clock time of its own; it is estimated from the events around it, which a question that skips segments never sees.
- **The answer is the same as from the log.** 21,600 random questions were asked twice: of a log that still had everything, and of one that had let its old pages go, with chapters made of them. Rows, losses, restarts and damage were equal each time, also with pages that could not be read. The fuzz target compares the two as well. Of 63 deliberate faults the tests notice 62; the last one makes a question run without end.
- **A chapter that does not fit is refused** (another tenant, a page twice, losses of a source that it does not know). Pages between chapters that nobody sealed are counted as pages that cannot be read.
- *On the Mac, one core, 200,000 made-up events in memory; the log needs about 55 to 62 ms for each of these:*

| Question | From chapters |
|---|---|
| All connections, by port | 9.3 ms |
| One device | 3.9 ms |
| A device that is not there | below 0.01 ms |
| The last tenth of the time | 0.9 ms |

  *Sealing costs about 540 ns an event, once. Nothing here read a disk or decrypted anything, and nothing ran on a CM5.*
- **A small limit of the lists:** a column gets one only where it saves space. Few small numbers next to each other have none, and then the blocks have to be read. It costs time, never a wrong answer.

**The catalogue keeps chapters and lets go of them** (`hsde-store::catalogue`, 2026-12-29, on the build host, on a simulated disk):

- **Nothing is let go before its chapter lasts.** The log refuses to write over a page that no chapter has (`Log::hold`). Events then wait in the intake, and what does not fit there is counted as lost.
- **By age,** counted from before the oldest event of a chapter came in, by the machine's own trusted clock. The times that events carry are not asked, so nobody who sends events can make evidence vanish or stay for ever. Without a trusted clock nothing goes by age.
- **For want of room** the oldest chapter of the tenant that uses the most goes, so one tenant cannot push out the past of another. Inside one tenant, companions go first (next section).
- **For one person** a chapter is written anew without them and takes the old one's place.
- **A cut after every single write** of each kind of change left all of the old or all of the new, nothing half and nothing lying about, even on a disk that keeps only the first part of the writes. Simulated; no real power cut.
- From the intake through the log, the chapters, the disk and random restarts back to a question, the answers equalled those of a log that keeps everything.
- **Known limits:** a tenant that first appears later is told that older events are gone, although there were none. The whole list is written with each change: 96 bytes a chapter. All chapters of one change have to fit into memory.
- The encryption around them: below, "Sealing".

**One device cannot push out the past of the others** (`chapter::Loud`, 2026-12-30, on the build host):

- **Who is loud:** a device with more than an eighth of a chapter's events of one kind, at most seven of them. Found in three passes, with no table. Its events go into a second chapter of the same pages, the **companion**. Alerts, actions and sign-ins of a device that scans are counted by themselves, so they stay with those of the others.
- **Nobody can cover an alert with others** (found by the software factory, 2026-12-30). When a device has very many alerts, actions or sign-ins, the first and the last of its 16 rarest sorts stay with those of the others, at most 32 events a chapter. The sort is the first number of the event: the rule, what was done, how a sign-in ended. *Limits:* sorts from 255 on count as one; somebody who can set off 16 other sorts that are as rare can still cover one; and of the same rule only the first and the last stay.
- **For want of room** a companion goes first, while companions have more than a quarter of what the tenant has. The one with the most pages for its time and its age goes: what was written ten times as fast stays a tenth as long. Without want of room nothing goes before its year.
- **Nothing goes without a word.** The chapter keeps how many events of which device and kind lay apart, and when. Once the companion is gone, an answer counts them as `above`. In 243 random logs no event was missing without being counted.
- **A made-up year, disk with room for about 400 quiet days** (2,000 events a day from 15 devices; from day 100 one more device scans). Days of the others that are left:

| The device that scans writes | Before | Now |
|---|---|---|
| nothing | 360 | 360 |
| 5 times what the home does | 75 | 301 |
| 20 times | not run | 246 |

  *Why not all of them: companions may keep a quarter, and each chapter begins a page of its own. In a quiet home the split costs 4 % more room.*
- **Not covered:** many devices with a little each, or one that takes a new name for every few events. Such a flood still shortens the past of all.
- **To take a person out,** both chapters are written anew, and the note of the chapter goes too. Tested: number and address are nowhere.
- The layouts keep their names: a companion is one more flag in the list, its note one more kind. No device had stored anything yet.

**A question loads chapters one after another** (`Run::older`, 2026-12-30, on the build host, on a simulated disk):

- **The memory is that of the longest chapter,** not of all of them. One page or one block a step, so other work goes in between.
- **A chapter outside the time asked for is not read at all.** The list names the earliest and the latest time in it. A chapter with an event or a loss that has no time is always read, because the answer has to count it.
- **The pages to read are known before the start,** and compared with the budget. Too little memory is refused with the number of bytes needed.
- **When a chapter goes or is replaced before it is read,** the question ends with "ask again", never with less. Somebody who takes a person out has to drop the questions under way: what they counted already stays counted.
- The 21,600 random questions, and those after random starts, now go through a catalogue: the same answers as from a log that keeps everything. *On the Mac the times are about those of the table above, 0.13 ms for a device that is not there; the disk was memory.*

**Clearing the log** (`Log::clear`, 2026-12-30): writes zeros over sealed pages and lets them go, oldest first, a few at a time. Only pages that the chapters have (`Log::hold`). Cut at every write like the saves. In a test one device was taken out of a chapter and the log cleared: neither its number nor the address that only it had was left in any page of either.

- **What stays for a while:** HPSF writes to a new place, so the old encrypted blocks lie on the disk until they are used again, and a snapshot keeps them until it goes (30 days at most).
- **Somebody has to call it:** after a person is erased, and after chapters went by age. After a start it has to be called again, in case it was cut off.

**The layouts are lasting ones** (2026-12-30: `HSDELOG1`, `HSDESEG1`, `HSDECHA1`, `HSDECAT2`):

- **Every later HSDE reads them.** Bytes of that day are kept beside the tests, and a test fails when they are written or read differently. A new layout gets a new name and keeps the old reader.
- **What another version wrote is told apart from damage.** After a step back to an older system the log and the catalogue refuse to open with a reason of their own, and nothing is removed. A chapter with a part, kind or schema that is not known is left out, and the answer says that something is missing.
- **A chapter is a list of parts.** Today segments, notes and the names of numbered places (below). Prepared answers can be added without a new layout; an older version then leaves out the chapters that have them.
- **Condition for keeping anything on a device:** the encryption with its check value around each page. HSDE's side is built (below), the kernel's is not.
- **The catalogue's layout changed once more the same day,** `HSDECAT1` to `HSDECAT2`, to leave room for the seal. Nothing outside of tests had ever written the first one, so no reader for it was kept.

**What the numbers in events stand for** (`hsde-store::named`, 2026-12-30, on the build host):

- An event has room for a number, not for a name or an IPv6 address. K-NIR's table (`placenum`, ADR 0089 A6.3) gives the numbers; HSDE keeps the text beside the events, so an answer can still be read when that table has started anew.
- **There is no table of its own on the disk.** The text goes through the intake into the log, in the same save as its event or an earlier one. Each chapter has the names that its own events use.
- **So names go when their events go:** by age, for want of room, and when a person is erased, for their chapters are then written anew with the names that are still used. There is no second place that has to be erased.
- A name that came in the pages of a chapter stays in it, also when its event stands in the next page. Whoever erases a person leaves out of these the ones that nobody else uses.
- After a start the numbers come back from the chapters and the log. Only the pages with names are read, one page a step. The text comes back; when a place was used last is found from the events.
- **What it costs:** 14 bytes a name in a chapter with the shape of the recorded home (made-up data: 16,000 events, 1,500 places, a quarter of them names); that chapter grows by a fifth. A name needs up to four entries of 80 bytes in the log.
- When there is no room for a name, the event is kept with number 0, "unknown".
- Tested: 40 made-up lives with 262 restarts, 235 erased devices and 674 chapters that went for want of room; every number in every event could be named, and nobody who was erased stood in a chapter. 85 deliberate faults: 81 fail a test, 3 run without end, 1 changes nothing.
- **Not done:** nobody calls it on a device; the highest number ever given has to be kept by the table's own mark, not by HSDE; the last page of the log is cleared only after the next one has begun.

**Sealing** (`hsde-store::seal`, 2026-12-30, on the build host, with XChaCha20-Poly1305 in place of the kernel):

- **The last 64 bytes of every page are the seal's.** HSDE uses 4,032 of 4,096. So a sealed page is one block and one write, as an open one.
- **Each page is sealed under its name:** what it is, whose chapter, which thing, which page. Moved to any other place, or to another tenant, it does not open.
- **HSDE never sees a key.** It hands over the page and its name. The log, the list and the head have the machine's key, a chapter its tenant's.
- **A page that does not open is damage, never "nothing there",** so nobody begins a new log over it. When the holder of the keys does not answer, that is an error and not damage.
- Tested: every byte of every page changed; every page in every other place; a tenant's key gone; no event readable on the disk. 38 deliberate faults: 36 fail a test, 2 change nothing.
- **Not noticed:** somebody who puts the whole disk back as it was before. That needs a number outside of the disk.

**Keys** (approved by the operator, 2026-12-30)

The kernel session asked what HSDE reads and what it erases at once. It reads **a page**. It erases **a tenant**, or **one person out of many chapters**. A key for each chapter would mean a table of thousands of keys that are really overwritten; HPSF cannot hold it, because it writes to a new place each time.

1. **Two generations of keys for each tenant, and two for the machine.** Random, 32 bytes each, in the kernel's own sealed store, never in HPSF. New pages get the newer one. The tail says which one a page has.
2. **To erase a person:** begin a new generation. Write every chapter of the tenant anew, those with the person without them, and clear the log. Then overwrite the old key. From then on the device cannot read any old block, wherever it still lies.
3. **Requests are gathered.** A round takes 14 days at most and the next one begins when it ends, if somebody asked. So a request waits 14 days at most and is done within the 28. A home with a full year writes 0.9 GB in a round, 64 MB a day (estimate from section 6).
4. **To erase a tenant, or for a factory reset:** overwrite its keys. No event has to be written anew.
5. **The form of `idstore`** (XChaCha20-Poly1305, 40 bytes): it fits the tail. `HQKSEAL1` with 128 bytes does not. Its nonce comes from the name and the content, so it does not hang on good random numbers.

*Limits:* flash can keep an old copy of the key's own block for a while; that copy is sealed under the device's root. So a page for people says **"no longer readable by the device"**, never "destroyed". The chip has commands that clear such leftovers (Sanitize); nothing in heqk uses them yet. On a rented machine the provider's copies of the disk are out of reach. The time of one page on a CM5 is given below.

*The kernel session's answer, 2026-12-30:* it can be built: sealing in place, two generations for the machine and for each tenant, and the factory reset in one step with the numbers of the devices. There is no counter outside of the disk today.

**The operator approved this on 2026-12-30.** Not part of it: the store in a shipped image, the Sanitize command, and a key that can be written into the chip only once.

**The round is built in the store** (`hsde-store::round`, 2026-12-30, on the build host; the kernel's half is not there yet):

- **It can be cut off anywhere and goes on after a start.** Nothing about it is saved: two keys for the machine say that a round is under way, and each page says which key it has. The tenants' keys begin before the machine's and end before it.
- **One step** looks at one page or writes one chapter anew, so other work goes in between.
- **A chapter is written anew** without the events, the counts and the names of those who go. A name stays when an event that is left uses it. Where an erased device was the first to use a place, "nobody" stands instead.
- **A chapter that nobody can read** becomes one that says "damaged", so a round always comes to its end. One from a newer version stops the round, and the old key stays.
- **The old key goes only when the log is clean too:** no page under the old key, and nobody who goes on any page. The last page can be sealed only after one more save, so on a machine where nothing happens a round waits for that.
- **Whoever asks while a round is under way waits for the next one.**
- The memory comes from the caller: twice the largest chapter, its segments once more, its largest segment as events, and 16 bytes for each event of the chapter.
- Tested with a cipher on a disk that keeps every page ever written: power cut at each of the 72 writes and key changes, with up to two more cuts after it (261 starts). After each round no key that was left opened anything about those who went, and nothing of the others was missing. 41 deliberate faults: 35 fail a test, 1 runs without end, 5 change no result. About 250,000 fuzz runs of the rewriting.
- **Out of view at once (2026-12-31):** whoever may ask gets a list of the devices that were erased (`Right::without`), and no answer has them from then on, although their events are still there until the round ends. The answer is the same as to the question with "not this device", in 13,230 random questions, from the log and from chapters.
- **The table of numbers forgets before anything is sealed (2026-12-31).** K-NIR found that the other order leaves the number of an erased device in a chapter after a power cut. Its own test takes two devices out together, with the table, the graph and this round, and the power cut after 19 different numbers of steps.
- **Speed of the cipher on a CM5** (kernel session, 2026-12-31, one core, 64 pages): 44.5 µs to seal a page, 19.4 µs to open it. From that, not measured: about 10 ms to open 500 pages for a question, and about 14 s of one core for a round over a full year of 0.9 GB.
- The kernel's half is on `main` since 2026-12-31 (#3399), for the bench only.
- **Not done:** a caller on a device; the time of a whole round on a CM5.

**One part decides when** (`hsde-store::keeper`, 2026-12-31, on the build host). Whoever runs the store calls it once a second, and again at once while it did something. Each call is one bounded piece of work, the first of these that is due:

| Order | What | When |
|---|---|---|
| 1 | Save | As the intake says: alerts, actions and sign-ins at once, others after 60 seconds or 4,096 events |
| 2 | Seal the log into chapters | After 7 days, or when two thirds of the ring are not sealed. More than the memory takes becomes several chapters |
| 3 | Let go of old chapters, and clear the log of them | When their oldest event may be 364 days old |
| 4 | A round for those who asked | At once if the last one began 14 days ago or longer, otherwise then |

- **Saving comes first,** so alerts are saved also when sealing or a round fails.
- **The order inside a round is kept in one place:** note who goes, let the table of numbers forget, save and seal everything, change the keys, write the chapters anew.
- **After a start in the middle of a round** the table is filled without those who go: a name that is saved before the table forgets lies under the newer key already, and would say until the next round which device brought it. This is a rule for the caller.
- **Two faults were found by the tests.** The first: looking for the places that others still use, it read the wrong columns of a chapter, so the table could have forgotten them. The second is one of order. A round takes the name of a place out of a chapter where only the erased device used it. If somebody else's event with the same place is in the log alone, a power cut then leaves an event that nobody can explain. So the log is sealed before the first chapter is written anew. `round` now says so.
- **The age of a chapter is never too small.** The log begins a new page when the time is taken, so everything after it came later, except what already waited in the intake, and the time is set back by that. Without that, an event could have stayed for 371 days.
- **Two clocks.** Without a trusted time nothing goes for its age, sealing goes by the time since the start, and a round begins as soon as somebody asks.
- **It says** which chapters went for want of room before their year was over, when a request is late (28 days), and when the log has something of a tenant or a source that it was not told of. That is not sealed and not left out unseen.
- **Tested:** four made-up homes for 420 days each, with 199 starts, days switched off and 51 requests. The longest wait was 14.9 days, and no event was older than 365 days. The power was cut, or a single write failed, at each of 301 places, in four ways. After every one no key that was left opened anything about those who went, and nothing of the others was missing. Of 70 deliberate faults 60 fail a test, 3 make it run without end, and 7 change no answer.
- *Limits:*
  - On a machine where nothing happens, sealing and a round wait for the next save.
  - After days switched off an event can be in the log for longer than 8 days (up to 9.6 while it was being built, 7.0 in the last run).
  - A chapter that went for its age or for want of room is no longer reachable, but its old blocks can be opened until the next round changes the keys.
  - A round covers all tenants of the machine.
  - Chapters made without a trusted time count from the last known one. When the clock comes back and that was more than a year ago, all of them go as soon as it is believed (section 7).

**What a year costs** (2026-12-31, `hsde-store/tests/year.rs`, on the build host). One home of the recorded size: 30 devices, 33,900 events a day, about 330 new places a day, 12.4 million events in 365 days. The events are made up, the disk is in memory, and pages are counted, not timed. The cipher's time is reckoned from the kernel's figures for a CM5.

| Events in a chapter, at most | Memory | Disk for the year | Bytes an event | Largest single step writes | A round for one device: pages written | Done after |
|---|---|---|---|---|---|---|
| 4,096 | 2.6 MB | 211 MB | 17.1 | 17 pages | 288,087 | 51 hours |
| 8,192 | 3.7 MB | 168 MB | 13.5 | 17 | 105,358 | 26 hours |
| **16,384** | **5.0 MB** | **151 MB** | **12.2** | **17** | **57,756** | **13 hours** |
| 65,536 | 14.5 MB | 126 MB | 10.2 | 17 | 37,706 | 3.5 hours |

- **For a home, 16,384 is the best of these.** The memory is for the chapters, the intake (1,024 slots) and the list of chapters. The log's ring (8,192 pages, 32 MB) comes on top on the disk. A ring of 1,024 pages needs 5% more disk for the chapters and works as well. Questions need their own memory, which is not in it.
- **Smaller chapters are not cheaper:** the list of all chapters is written with each change, and with 4,096 events it is most of what a round writes.
- **Saving is most of the writing:** 1.04 million pages of the log a year, 1,080 saves a day, against 50,000 pages for sealing. What the file system adds to each save is not in it (section 6).
- **The largest step decides how long an alert can wait for its save.** Chapters, and since 2027-01-01 the list of all chapters too, are written 16 pages at a time, before anything leads to them, and an alert is saved in between (`Catalogue::ahead`). No step writes more than 17 pages, the last one being the head of the list: about 0.07 s with 4 ms for a block on the eMMC (reckoned, not measured). Before, it was up to 75 pages for one home and 97 for four. After a cut, names of pages that were written ahead are never used again.
- **The cipher is no problem:** 46 s for all saves of a year on one core of a CM5, 12 s for sealing, 4 s for a round.
- **All names of a year** (K-NIR's question about one address) are 10,655 of the 36,809 pages: 0.2 s for the cipher, without the disk.
- **Stack:** saving, sealing, ageing and a round run on 36 KB, and not on 32 (Mac, release). The list of chapters used to be made on the stack, 0.7 MB for 4,096 chapters; `Catalogue::load` now fills one that lies elsewhere.
- *Not measured:* a CM5, a real disk, a real home's events.

**Several homes on one device** (tenants; the same day, chapters of 16,384 events, a list with room for 8,192 chapters):

| Homes | Events | Memory | Disk | Chapters | Largest single step writes | A round for one device: pages written | Done after |
|---|---|---|---|---|---|---|---|
| 2, each as large as the one above | 24.7 million in a year | 6.3 MB | 315 MB | 1,686 | 17 pages | 79,477 | 14 hours |
| 4, each as large | 49.5 million in a year | 7.2 MB | 666 MB | 4,020 | 17 | 144,260 | 17 hours |
| 8, each as large | 32.8 million in 121 days | 8.9 MB | 466 MB in that time | 3,296 | 17 | 55,400 | 7 hours |
| 8, together as large as the one above | 12.4 million in a year | 8.9 MB | 169 MB | 816 | 17 | 8,338 | 2 hours |

- **A round only touches homes where somebody goes** (`Gone::any`): the chapters and the key of the others stay as they are.
- **Eight full homes do not fit a year into 8,192 chapters** (reckoned from the 121 days: about 9,900). They need a longer list. It is still written whole with each change, but in pieces, so it costs pages and no longer a long step.
- **Each home reads the whole log once more when it is sealed.** For eight full homes that is 134 s of the cipher for 121 days: little, but it grows with the square of the homes.
- The chapters of all homes are made in one memory before they are written, so that has to have room for one of each.

**A question unpacks only the columns it needs** (2026-12-30). It tests packed numbers first and puts together only events that pass. On the Mac, one core, the same 200,000 made-up events, chapters on a disk in memory:

| Question | Before | Now |
|---|---|---|
| All connections, by port | 11.2 ms | 6.6 ms |
| One device | 4.8 ms | 0.8 ms |
| A device that is not there | 0.1 ms | 0.1 ms |
| The last tenth of the time | 0.7 ms | 0.7 ms |

- The answers still equal those of the log in the 21,600 random questions, and in about 410,000 fuzz runs.
- **Damage in a column that is not read stays unnoticed by that question;** its own numbers are checked as before. The seal's check value is what notices it.
- *Not measured on a CM5.*

## 5. Questions (deliverable 6)

**Typed questions, no SQL on the device.** A question names: tenant, time range (always), kind, filters, groups, what to count, order, limit.

| Can | Cannot |
|---|---|
| Count, sum, smallest, largest, average as sum and count | Free text programs, own functions |
| Exact number of different values, latest per key, top N | Joins of two large kinds |
| Groups by time step, address, device, name, kind | A question without a time range |
| Join with a small table (indicators, devices) | |
| "A, then B from the same device within N minutes" | |

- **Every question has a budget:** time, blocks read, groups kept. Over the budget it stops and says so. It never returns a part as if it were the whole.
- **Exact counts over very many keys** do not fit a fixed memory. The question then runs in several passes (built 2026-12-31, section 5), or is refused with the reason.
- **Totals per hour and day** are added up when a segment closes, beside the events and never instead of them.
- An answer says how fresh it is, and how many events were lost in the time it covers.

**The first questions are built** (`hsde-query`, 2026-12-29, on the build host, over the newest events only):

- Groups by up to three fields with count, sum, first and last time; or the newest events that fit. They cover the three questions in ADR 0089, A6.3.
- **The right comes from the caller.** A question for another kind is refused. What another tenant does changes no number in the answer, but it shares the ring: it can make old events go sooner (see the quota in A6.4, not built).
- **The pages to read are known before the start** and compared with the budget. One page a step, so other work goes in between and the saves go on.
- **An answer says** how many events were lost, where a restart may have cost some, how many have no time, which pages cannot be read, and whether older events are gone. The place of a loss in time is an estimate from the events around it.
- **Tested** with 9,000 random questions against a plain counter that shares no code, with a damaged disk, and with saves during a question.
- **Speed on the Mac:** 50,000 events in 1,000 groups in 14 ms, about 280 ns an event, on one core. Each entry is read twice and checked byte for byte; the lasting layout is to be quicker. *Not measured on a CM5.*
- **Added the same day:**
  - *Seen or concluded* is a field of a question (`Field::Observed`), so names that a connection said and names that were joined can be asked for apart.
  - *Exact number of different values* in each group. It needs 16 bytes for each of them; too many end the question with the reason, or it is counted in several passes. Never an estimate.
  - *"A, then B from the same device within N milliseconds"*, each B with the last A before it. All A and B of the time must fit into the memory, 72 bytes each. Two events of the same millisecond are no pair, because nobody knows their order. Events of the unknown device are counted, not paired.
  - Tested with 1,800 random questions for pairs against a plain search, and the 9,000 above now with these fields.
- **A question still reads the whole log, but not the whole of what is sealed** (section 4). A time in the head of each page would not help: the page has to be fetched to read it. The time of a chapter is in the catalogue since 2026-12-30.
- **Several passes (2026-12-31, on the build host).** A count with more groups or different values than its memory holds reads the same events again, and each pass counts one part of them. Every number stays exact.
  - Either the different values are split, or the groups. Groups that are split come out as a list of the best, as many as the caller has room for, with the number of all groups.
  - The pages of all passes together are known before the start and compared with the budget. One page or block a step, as before.
  - All passes must see the same. When something was erased, aged or became unreadable between two of them, the question ends with that reason and gives no numbers.
  - Not covered: one single group with more different values than the memory holds, when the groups are split. Split the values then.
  - *Not measured on a CM5.*
- **Seal before the oldest event of the log is 8 days old** (K-NIR's rule, ADR 0089). Later, the table of numbers may have given the row of a place away, and its name is lost. Shown on a host with a table that is just large enough.
- **Small tables beside the events (2026-12-31, on the build host).** The caller gives a table that says what a number stands for: the kind of each device, or that a place is on a list. A question can test, group and count by that label, from the log and from chapters.
  - *A place that had several numbers is one again.* The table of numbers gives a place a new number when it comes back after its row went (ADR 0089). A table with the same label for all its numbers answers for the whole year.
  - A segment that has none of the numbers asked for is not read. Up to 64 numbers are looked for one by one, above that only their span.
  - The tables are the caller's memory, 8 bytes a row. They are checked once before the start; one that is not in order is refused.
  - 1,000 places looked for in 200,000 made-up events: 4 ms from chapters, on the Mac. *Not measured on a CM5.*
  - Where a list of bad places comes from, and which one ships, is not part of this.
- **What a question over a year costs (2026-12-31, on the build host, `hsde-query/tests/year.rs`).** The home of section 4 with its 12.4 million made-up events, and 1.1 MB of memory for the question, 0.2 of it for the longest chapter:

  | Question | Pages read, 2026-12-31 | Since 2027-01-01 | Cipher on a CM5 now (reckoned) | Here, one core |
  |---|---|---|---|---|
  | Connections a day, a year | 28,372 | 12,581 | 0.24 s | 0.4 s |
  | Connections of each device, a year | 28,372 | 14,291 | 0.28 s | 0.4 s |
  | Which devices used one place that few use, a year | 28,372 | 8,928 | 0.17 s | 0.03 s |
  | The same for a place that one device always uses | 28,372 | 14,140 | 0.27 s | 0.04 s |
  | Different places of each device, 30 days, 2 passes | 5,970 | 4,296 | 0.08 s | 0.1 s |
  | The 100 places with most connections, 30 days, 6 passes | 17,910 | 12,768 | 0.25 s | 0.3 s |
  | One device by the hour, the last day | 689 | 689 | 0.01 s | 0.01 s |

  - No single step took longer than 0.5 ms here, so saves go in between.
  - The names of places are no longer read for a question: 24% fewer pages over a year. The pages said before the start are since then the most it can be.
  - An address in the question needs its numbers first: 10,655 pages more over a year.
  - **Only the needed parts of a chapter are read (2027-01-01, `hsde-store::partly`).** Of a chapter its front and its notes, of a segment its front, and then the lists and columns that the question looks at. Other kinds cost their front only. The layout on the disk did not change.
    - Nobody reckons beforehand where the parts lie. Whoever looks at bytes that are not there gets "this page first", and the page is read. So what was never read cannot get into an answer.
    - A page that cannot be read costs what needs it, often a few blocks and at most what the chapter has; before, it was always the whole chapter. The answer says so. **Damage in a page that no question reads is not noticed by questions.** An erasing round still reads every chapter whole.
    - In short chapters the saving is small, because several columns share a page. The last day comes from the log, which is read whole.
    - Tested with the 21,600 random questions and those after random starts: the same answers as the log. In 4,140 runs one page that was read was taken away: each time the answer said that something is missing. With other bytes in the pages that were not read, no answer changed. 48 deliberate faults: 47 noticed, one changes nothing.
  - **Several pages with one request (2027-01-02, `hsde-store::ahead`, on the build host).** Read one by one, every page is a request of its own, and a question needs 8,928 to 18,920 of them over a year. The planning figure for an NVMe disk is 10,000 single reads a second, so the waiting would cost more than the cipher. Whoever misses a page now gets the next ones of the same chapter with it, and since later the same day the next ones of the log too. The layout did not change, and no question had to.

    | Over the year, requests to the disk | One page | 8 pages | 16 pages | 32 pages |
    |---|---|---|---|---|
    | Connections a day | 12,581 | 4,576 | 1,574 | 787 |
    | Connections of each device | 14,291 | 4,576 | 1,574 | 787 |
    | Which devices used one place that few use | 8,928 | 2,396 | 1,574 | 787 |
    | The same for a place that one device always uses | 14,140 | 5,626 | 2,487 | 787 |
    | The newest 100 connections to that place | 18,920 | 6,750 | 3,848 | 787 |
    | One device by the hour, the last day (the log alone) | 689 | 87 | 44 | 22 |

    - With 32 pages it is one request for each of the 765 chapters, and 22 for the newest events, which took 689 as long as the log was read page by page. It takes 128 KiB of memory for the sealed pages.
    - The disk gives more than is needed: 25,184 pages in place of 12,581 for the first question. Only what somebody looks at is opened, so the cipher has no more to do than before.
    - It pays when the disk needs longer for one more request than for about 20 more pages. That is so for the planning figure above and for a hard disk. For the eMMC of a CM5 nobody has measured it; the caller chooses how many pages, and with none everything is as before.
    - Any change of a chapter or of the log forgets what was read ahead. With a save a second that costs a question at most one request more for each save.
    - **Whoever writes to the log past the reader must tell it** (`Ahead::forget`): an older state of the newest page looks whole and has fewer entries. 21,690 random questions gave the same answers with 2, 5 and 64 pages.
  - *Not measured:* a CM5, and the time to read from a real disk.
- **Not built:** joins of two large kinds. They are left out on purpose (above).

## 6. Resources (deliverable 8)

**A real rate, from K-NIR's recording:** 29 devices made 886,425 relation events in 20 days. That is about 1,500 a day for each device, and
**about one event a second for 64 devices**. At 29 bytes that is 3 MB a day and 1 GB a year. K-NIR counts connections, DNS questions
and answers; more kinds of events will raise this. A home is therefore limited by **how often we save**, not by how many events come. A large
site is limited by both.

**So the save rule changes:** alerts, actions and sign-ins at once; all others after 60 seconds or 4,096 events, whichever is first.
Ordinary saves then write at most about 0.15 GB a day instead of 1.8 GB with 5 seconds (estimate). The sealed evidence log saves every minute too.

**Disk, estimate,** with 29 bytes an event, prepared answers included (measured on generated data; real data will differ):

| Events a second | A day | 30 days | One year |
|---|---|---|---|
| 1, a home with 64 devices | 2.5 MB | 75 MB | 0.9 GB |
| 100 | 0.25 GB | 7.5 GB | 92 GB |
| 1,000 | 2.5 GB | 75 GB | 0.9 TB |
| 100,000 | 251 GB | 7.5 TB | 92 TB |

So a home can have its year. A large site reaches as far back as its disk, and is told how far.

**How long events are kept** (operator, 2026-12-29)

- **One year at most, every kind.** Longer only for a purpose of its own, written down. The reason for the year belongs into the product's text for people (ADR 0089, A6.4, which also names the articles of the GDPR; not legal advice).
- **A person asks for their data to be deleted:** done in **28 days at most**, in every copy. The operator's limit is 30; one month can have 28 days.
- **HSDE's blocks stay out of the storage snapshots.** Those are kept for 30 days and can be locked for as long, so they would hold on to what was to be deleted for longer than the 28 days.
- **No flows, DNS or sign-ins of HSDE in a shipped image** before one person's data can be erased and that is tested. K-NIR proposed it, the kernel session and the Conductor agree. This needs a number of a device that outlives a restart; the kernel session is asked.
- **A year is only worth something if nobody can push it out.** K-NIR sent a recorded home through `intake` with one device that scans: 1,000 connections a second for an hour take the place of 47 days, so a year is gone in under 8 hours (a model of the disk, temporary layout). Needed before the format is fixed, a limit of places for each device in a lane and one line with a count for what is above it (**built 2026-12-29**), and a share of the kept year for each device (**built 2026-12-30,** `chapter::Loud`).

**Wear.** One small save in HPSF writes about 15 to 28 blocks of 4 KiB (measured with its own test: a path of 12, the data, the commit), so
the save interval matters more than the packing. Estimate with 26 blocks: every second 9.2 GB a day; **every 5 seconds 1.8 GB**; every minute 0.15 GB.

**eMMC.** A block write took about 4 ms on the CM5 (HomePods, 2026-12-21), about 1 MB a second. With each event written twice (newest part,
then segment) that is a ceiling near 17,000 events a second with nothing else on the disk (estimate). **NVMe is needed for more, and is not measured.**

For a home the first draft's 64 MB is too much. **Target: 16 MB,** with smaller segments (8,192 events). Counted on the build host: 5.0 MB, and 1.1 MB for a question over a year (sections 4 and 5).

**Memory, first budget (estimate):**

| Part | 64 MB | 256 MB |
|---|---|---|
| Newest events: 2.8 MB for each open kind and tenant | 5 kinds, 1 tenant: 14 MB | 5 kinds, 8 tenants: 112 MB |
| Queue in | 4 MB | 16 MB |
| One segment being closed | 8 MB | 16 MB |
| Questions, groups and sorting | 24 MB | 80 MB |
| Catalogue and totals | 8 MB | 24 MB |
| Reserve | 6 MB | 8 MB |

Whether a CM5 has this beside the model, storage and Wi-Fi is a question to the kernel session.

## 6a. The parts as one service (added 2027-01-02, build host only)

`hsde-serve` joins the intake, the log, the chapters, the keeper, the door and the questions, in one thread and with memory that is there from the start.
A program around it calls `turn` again and again, and `ask` when somebody asks. It is **the library for phase 5, not phase 5:** nothing runs in heqk, and that still needs the operator's word and the kernel session.

**What was left to the caller before is a rule now:**

- **Saving goes before asking.** A question reads one page or one block a step. Before each step new events come in, and a save that is due is done first. In the test an alert that comes in the middle of a question over months is on the disk in the same step.
- **Erased while a question runs:** the question begins again without the device. The same happens when chapters go or are written anew under it, at most three times; then the answer is "busy".
- **Too many groups for the memory:** up to 16 passes, within the budget of pages. Above it the question is refused.
- **After a failure the store rests for a second.** When nobody knows how a change of the list of chapters ended, the list is opened anew first, and until then nobody gets an answer. Failures are counted until something was written again, as opening the list only reads and would hide a disk that takes nothing.
- **What the owner should see** is in one place: a clock in doubt, failures, an erasure that is late, refusals without a record.

**A fault that only showed when the parts were joined (found and repaired the same day).** The door's records are of all tenants under one source. A loss under a source does not say whose it was, and the
keeper does not seal what it cannot assign. So one lost record of a question, for example while the disk failed for some minutes, would have stopped the sealing for good; the log fills up, and then no event is kept.
Now the door asks for room first (`Intake::room`), so none of its records is ever a loss. Whoever was to be allowed gets no right and asks again; a refusal without a record is counted and shown.

**Open:** one question at a time; the time on a CM5.

## 6b. What a program and the service say to each other (proposal, 2027-01-02, build host only)

`hsde_serve::message`. Nothing stores these bytes, so the form can still change; the kernel's side has to agree first.

| Message | What is in it |
|---|---|
| Question | 112 bytes, 24 for each test, and the small tables that the program brings along |
| "More" | The program's number of the question, and the row from which to go on |
| Piece of an answer | 136 bytes with all counts, among them what may be missing, and as many whole rows as fit: 64 bytes for a group, 88 for an event, 48 for a pair |
| Refusal | One of eight reasons. Only "too many pages" has a number with it |

- **Who asks is not in the question.** The kernel says who sent it. A program cannot name another tenant or a higher role, because there is no place for it.
- **Each message has exactly one form.** What is not used must be zero. What a question *means* is judged by the door and the query, so that a refusal is recorded.
- **A long answer goes over in pieces** and waits a minute for the next one, for the person who asked and with the role they had. **When somebody is erased between two pieces, the rest is not given out,** and the program asks anew.
- **A reason says nothing about the disk.** What failed there is for the owner.

**Checked:** questions of every form there and back, each also with one bit changed; 40 deliberate faults, all noticed; 51 million runs of a fuzzer without a finding.

## 7. Threats (deliverable 3)

| Attack or fault | Answer | Test |
|---|---|---|
| Bad event from the network | Length, kind and ranges checked once, at the door | Fuzz target `hsde_intake`; `a_record_written_by_hand` |
| Flood of events | Bounded queue with a share for each kind; alerts have their own. **What is dropped is counted and shown** | `a_flood_of_one_kind_takes_no_room_from_an_alert`, `a_flood_of_one_device_takes_no_room_from_the_others`, `every_number_is_accounted_for` |
| Very many different addresses, to blow up lists | A column stops using a list above a limit | `a_list_knows_exactly_who_is_there` |
| Expensive question | The pages are known before the start; above the budget it is refused. One page a step, and a run can be dropped at any of them | `what_does_not_fit_is_refused_or_told`, `a_question_reads_only_what_it_needs` |
| One tenant reads another | Tenant from the caller's right, never from the question; own key | `each_tenant_gets_its_own`, `nothing_of_another_tenant_shows`, `no_page_stands_in_for_another` |
| Damaged segment or index | Checksum and encryption tag; left out, **reported in the answer** | `every_byte_of_every_page_is_covered`, `damage_is_an_error_or_a_whole_event` |
| Damaged or old catalogue | HPSF's roots; counters only go up | `a_damaged_catalogue`, `an_old_page_of_the_ring_put_back`, HPSF's power-cut test |
| Service taken over | It can falsify its own data and nothing else: no keys for signing or booting, no device, no network | **Open:** the kernel's gate, when there is a service |
| Clock jumps, or the time is forged | Order by `received`; `occurred` carries its trust. **A clock that does not fit what was known is not believed** until a second source or the owner says so, so it cannot make the year go for its age (since 2027-01-02) | `a_clock_that_goes_back_does_not`, `a_clock_that_jumps` |
| Disk full | Oldest segments go first, by policy; otherwise new events are refused, counted and shown | `a_full_volume_is_not_the_end`, `who_makes_room`, `a_full_ring` |

**A forged time could delete a year (found and closed 2027-01-02, build host only).** Whatever is older than a year goes, and "now" came from the clock without a doubt. The network can set that clock. One answer that says "in two years" would have had every chapter deleted within the hour.

- In one run the time has to go on evenly, an hour more or less and two hours more for each year. After a start it must lie less than 14 days after the last sealing.
- Any other time needs a word from a second source or from the owner (`Keeper::confirm`). Until then the store counts on from the time it knew. After a start it has none, so nothing goes for its age.
- **Corrected the same day:** the first version believed such a time after it had held for 20 hours. That is no proof. A clock that is set wrong once, right after the start, goes on just as evenly, so one wrong answer and a day of waiting would have been enough. The kernel session pointed this out.
- After a long time switched off, what was there before gets chapters of its own, so that new events do not go too early.
- `Keeper::doubts` says that somebody should be asked. **A machine that was off for more than a week or two needs an answer;** until then old events stay longer than a year, and what comes in counts from the last known time, so after the answer it can go earlier than after a year. A second source in the kernel would answer without the owner. There is none yet.
- What is in the log waits up to 20 hours after a start for a time, and is then sealed without one.
- Nothing about it is saved, and the layout on the disk is unchanged. **Still open:** a time that is forged by less than 14 days at each of many starts.
- Somebody who asked to be taken out does not wait for the clock.

**Not covered:** somebody who controls the kernel; reading memory of a running device; what a tenant's own admin exports.

**Audit:** who asked what kind of question, for which tenant and time, is an event itself.

**The door is built** (`hsde-trust`, 2027-01-02, on the build host). A person gets a right only from it:

- **The tenant comes from the sign-in.** A question has no field for it.
- **Roles are those of ADR 0008,** each including the ones before it. A table says which role each kind of event needs, and it begins with "nobody". **Which role may see what was decided by the operator on 2027-01-02:** a viewer sees alerts, actions and connections; an analyst and a responder also the names of places; the admin also who signed in and who asked.
- **No right without a record.** Person, role, form, kinds and time go into the intake before the right is given, refusals too. Without room for the record there is no answer. What was looked for is not recorded, because it can be somebody's address.
- **The right covers what was asked:** these kinds, this time, and not the devices that the owner has erased.
- **30 questions a minute for each person, 8 people in the same minute.** The first above that is recorded, not each one, so nobody fills the disk with records or holds the others up. Both numbers are chosen, not measured.
- Every form of question is tested against two tenants over one log. 35 deliberate faults, all noticed.
- **Not covered:** a power cut can cost the records of the last minute, as with every ordinary event. Whether the sign-in is genuine is decided before the door. Programs that ask (ADR 0095) have no way in yet.
**Deletion:** by key, for a tenant. For one person: segments that hold them are written anew without them; until then a mark hides them.

## 8. Several nodes (Phase 7, outline only)

- Nodes exchange **indicators**, not events. Each carries origin, signature, time, expiry and what kind of evidence stands behind it.
- A receiver counts **independent** origins, sets its own expiry, and **never blocks on foreign word alone**.
- Everything from one origin can be deleted at once.
- Published schemes for trust were shown in simulation only, and colluding nodes stay an open problem. This needs its own decision record.

## 9. How speed is measured (deliverable 9)

- Same events, same computer, same answers, same memory limit without swap, and **the same guarantee when saving**. Results with other guarantees stand in another table.
- 100,000, 1 million and 10 million events, and an hour without a pause. Generated data **and** a set with real distributions whose licence allows it.
- Lookups, counts, groups, tops, repeats, sequences; questions while events come in; several at once; right after a power cut.
- Middle, p95, p99; memory at its highest; bytes written per byte taken in; time to start again. Cold: device restarted. Warm: runs 2 and later.
- Scripts, generator and raw figures are published with the result. Druid only if the comparison is worth the size of its set-up.
- **On a CM5.** Figures from a Mac or from QEMU are not device figures.

## 10. Tests (deliverable 12)

Plain row-by-row counter as the independent second engine; random data and questions against it; fuzz targets for events, segments and
questions; a power cut after every write; every kind of damage; memory at the limit; a full disk; a failed save that was saved after all;
each safeguard removed once to see that a test notices. Then QEMU, then the CM5. **A physical power cut on real disks is its own gate.**

## 11. Outside code (deliverable 11)

| Piece | Licence | Plan |
|---|---|---|
| `lz4_flex` (block format) | MIT | Candidate for old text; needs no operating system, no unsafe code |
| `fastlanes` | Apache-2.0 | Reference for the bit layout only |
| `xorf`, `roaring` | MIT, MIT/Apache-2.0 | Not used: floating point |
| `fsst`, `bitpacking` | Apache-2.0, MIT | Not used: need an operating system |
| Encryption | as in heqk today | No new library, nothing invented |

Licences were read on the crates' pages; `cargo deny` decides before anything is added.

## 12. Road and acceptance (deliverables 10 and 13)

| Phase | Result | Accepted when |
|---|---|---|
| 1b | One small measurement on a CM5: packing, unpacking, two bit layouts, the six questions | Figures exist; format questions are closed |
| 2 | Events, newest part, saving, start after a cut, lookup | Every cut keeps whole saves only; loss is never more than the interval |
| 3 | Segments, questions, budgets | All answers equal the plain counter; no question passes its memory |
| 4 | Trust: rights, tenants, keys, audit | Every row of section 7 has a test that fails without its safeguard |
| 5 | Service on heqk (its library: section 6a) | Needs the operator's word and the kernel session; detection and network speed unchanged |
| 6 | Comparison on the CM5 | Published, also where we lose |
| 7 | Several nodes | Own decision record first |

**First targets, not shown:** lookup under 1 ms (p95), groups under 100 ms (p95) over 24 hours, 16 MB for one home and 64 MB for a large site, no lost event unseen.
**Stop rule after 1b:** if the six questions over one day at the real event rate take more than 1 second on the CM5, the design is wrong and comes back here.

## 13. Decided by the operator, 2026-12-29: yes to all six

1. **The design as a whole,** so that Phase 1b and 2 may start.
2. **How much a power cut may cost:** proposed up to 60 seconds of ordinary events; alerts, actions and sign-ins are saved at once; while more follow, together once a second (decided later the same day). (The first draft said 5 seconds; that wears the disk 12 times more.)
3. **No separate journal,** as HPSF already saves all or nothing.
4. **No SQL on the device,** only typed questions.
5. **How long events are kept: every kind for up to one year, as far as the space allows.** The newest replace the oldest, and the real reach is shown. *Changed by the operator later the same day; the accepted text said 30 days for flows and DNS.* A request to delete one person's data is a different thing: see "How long events are kept" in section 6.
6. **An amendment to ADR 0089:** HSDE is the long memory of the one evidence graph, with its vocabulary. The kernel session and K-NIR have to agree first.
