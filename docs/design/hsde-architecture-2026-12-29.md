<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Security Data Engine (HSDE): architecture for review

**Status:** Phase 1 of the operator's brief of 2026-12-29, for review. **No engine is built, and none is to be built before the operator has
accepted this.** Measured figures and the first idea: [`heqk-event-store-2026-12-29.md`](heqk-event-store-2026-12-29.md).
Words: *measured* = by us or by the named source; *estimate* = calculated here; *target* = wished, not shown.

## 0. The answer in short

- **Feasible in design, not yet shown on a CM5.** The memory and disk budgets below close at 1,000 events a second. The event rate of a real device is not known yet and decides most of this.
- **Faster for our own questions is possible.** A second prototype beat ClickHouse in six of six questions with one thread, in memory, on a Mac, because it prepares the answers that we need. For a question it was not made for, ClickHouse can be faster. It is not shown on a CM5 or with a disk.
- **The main reasons stay:** it can run on heqk; fixed memory; saving that is tested against power cuts; a key for each tenant; nothing in it that we do not need.
- **100,000 events a second, all day, does not fit a CM5 with eMMC** (section 6). As a short burst it is a target to test.
- **The largest cost is testing,** not writing the engine.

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

## 4. Storage format (deliverable 4)

| Part | Choice | Why |
|---|---|---|
| Segment | One tenant, one kind, up to 65,536 events, never changed | Deleting by age or tenant drops whole segments |
| Block | 1,024 values of one column | Fits the working memory |
| Packing | Constant, list with numbers, difference to the smallest value; bits as needed; rare large values beside the block | Whole numbers only; choice by size per block |
| Bit layout | **Open:** plain or interleaved (FastLanes). Published figures show several times faster unpacking without vector instructions, on another processor | To be measured on the A76 **before** the format is fixed |
| Text | List of texts per segment; long rare texts packed with an existing small library | |
| Index | Smallest and largest time per block; the sorted address list, which says exactly whether an address is there | A filter would only save reading that list |
| Prepared answers | A sum per block for counted columns; one line per address: which blocks, last row, bytes, count | Measured: 2.8 bytes an event, and lookups, tops and latest values 3 to 17 times faster |
| Limit for them | A segment with more than a fixed number of different addresses gets no lines (first value 16,384) | In a flood they cost 12.7 bytes an event and help nothing |
| Grouping | A fixed-size table with a secret key for each start | Nobody outside can choose addresses that collide |
| Search over many segments | One coarse filter per hour, on disk | Filters for each segment in memory do not scale |
| Catalogue | Small tree in HPSF: tenant, kind, time, place, checksum | |
| Protection | Each segment is encrypted and checked as a whole block group (ChaCha20-Poly1305 or AES-GCM from the libraries that heqk already uses) under the tenant's key | Deleting the key deletes the data, copies too |
| Changing things | A small table by key (verdicts, blocks, lists) | Events stay as they were |

**No separate journal.** HPSF saves several blocks together or not at all. The newest events are saved as small blocks and replaced by the
full segment in one step. A journal would only shorten the time that a power cut can cost; that time is set by the save interval instead.
*This differs from the brief (4.1), and is a decision for the operator.*

**No background merging of large files.** Small segments of one hour are joined once at most.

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
- **Exact counts over very many keys** do not fit a fixed memory. The question then runs in several passes, or is refused with the reason.
- **Totals per hour and day** are added up when a segment closes, beside the events and never instead of them.
- An answer says how fresh it is, and how many events were lost in the time it covers.

## 6. Resources (deliverable 8)

**Disk, estimate,** with 29 bytes an event, prepared answers included (measured on generated data; real data will differ):

| Events a second | A day | 30 days |
|---|---|---|
| 100 | 0.25 GB | 7.5 GB |
| 1,000 | 2.5 GB | 75 GB |
| 100,000 | 251 GB | 7.5 TB |

**Wear.** One small save in HPSF writes about 15 to 28 blocks of 4 KiB (measured with its own test: a path of 12, the data, the commit), so
the save interval matters more than the packing. Estimate with 26 blocks: every second 9.2 GB a day; **every 5 seconds 1.8 GB**; every minute 0.15 GB.

**eMMC.** A block write took about 4 ms on the CM5 (HomePods, 2026-12-21), about 1 MB a second. With each event written twice (newest part,
then segment) that is a ceiling near 17,000 events a second with nothing else on the disk (estimate). **NVMe is needed for more, and is not measured.**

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

## 7. Threats (deliverable 3)

| Attack or fault | Answer | Test |
|---|---|---|
| Bad event from the network | Length, kind and ranges checked once, at the door | Fuzz target |
| Flood of events | Bounded queue with a share for each kind; alerts have their own. **What is dropped is counted and shown** | Flood test: alerts still arrive |
| Very many different addresses, to blow up lists | A column stops using a list above a limit | Worst-case data |
| Expensive question | Budget, cancel | Budget test for each question |
| One tenant reads another | Tenant from the caller's right, never from the question; own key | Every question against two tenants |
| Damaged segment or index | Checksum and encryption tag; left out, **reported in the answer** | Every byte changed |
| Damaged or old catalogue | HPSF's roots; counters only go up | HPSF's power-cut test |
| Service taken over | It can falsify its own data and nothing else: no keys for signing or booting, no device, no network | Rights checked by the kernel's gate |
| Clock jumps | Order by `received`; `occurred` carries its trust | Jumps back and forward |
| Disk full | Oldest segments go first, by policy; otherwise new events are refused, counted and shown | Full-disk test |

**Not covered:** somebody who controls the kernel; reading memory of a running device; what a tenant's own admin exports.

**Audit:** who asked what kind of question, for which tenant and time, is an event itself.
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
| 5 | Service on heqk | Needs the operator's word and the kernel session; detection and network speed unchanged |
| 6 | Comparison on the CM5 | Published, also where we lose |
| 7 | Several nodes | Own decision record first |

**First targets, not shown:** lookup under 1 ms (p95), groups under 100 ms (p95) over 24 hours, 64 MB for one home, no lost event unseen.
**Stop rule after 1b:** if the six questions over one day at the real event rate take more than 1 second on the CM5, the design is wrong and comes back here.

## 13. For the operator to decide

1. **The design as a whole,** so that Phase 1b and 2 may start.
2. **How much a power cut may cost:** proposed 5 seconds of ordinary events, and alerts at once.
3. **No separate journal,** as HPSF already saves all or nothing.
4. **No SQL on the device,** only typed questions.
5. **How long events are kept:** proposed 30 days for flows and DNS, one year for alerts and sign-ins, as far as the disk allows, and the real reach is shown.
