<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Graph budget, first result: no size passes, and one port scan is why the design has to change (2026-12-17)

**This is the addendum A run of the pre-registration
([`knir-graph-budget-preregistration-2026-12-17.md`](knir-graph-budget-preregistration-2026-12-17.md)), on
the second, reachable recording. It is supporting evidence. The primary recording (UNSW-IoTraffic) is still
blocked and has not been opened.**

By the pre-registered rule, **every table size fails, at 30 and at 90 devices.** The reading fixed in
advance for that outcome is: "the 16-byte, 8-way form is not enough as designed, and D5 is rewritten."
Two causes, both in the design and not in the size:

1. **An edge keyed by destination port lets one host fill the table.** On 2016-09-28 one laptop sent SYNs
   to 65,532 ports of one address. In the reference that is 65,532 edges from one device in one day; 91 %
   of all connection edges in 20 days come from 12 such device-address pairs (exploratory, below).
2. **The node table is too small for 20 days of addresses**, mostly because DNS answers rotate.

## What was run

- **Data.** UNSW IoT traffic traces (TMC 2018, MIT-0), the 20 daily captures 2016-09-23 to 2016-10-12,
  fetched 2026-12-17 from `iotanalytics.unsw.edu.au`. 23,815,728 packets became 886,425 edge events. The
  SHA-256 of the list of the 20 archives' SHA-256 lines (`sha256sum *.tar.gz`, names sorted) is
  `0999a8ae…ef49c`. The device list is the published one without its gateway line.
- **Tool.** `tools/neuro-research/graph_budget.py`. Constants and pass rule as pre-registered; none was
  changed.
- **Result file.** [`knir-graph-budget-results-2026-12-17.json`](knir-graph-budget-results-2026-12-17.json)
  (counts and ratios only).

**A correction to addendum A.** It says the list has 30 devices on 31 addresses, 23 of them IoT. The list
has **29 devices on 30 addresses: 22 IoT and 7 personal**. The device multiples were therefore 30 and 90.
That was a miscount in the text; the run used the list as published.

**One fix to the tool, made after the first run, as the addendum allows.** The first run counted an
(address, port) pair as a node and kept the addresses of answers and of connections apart, where the
pre-registration says the address is the node. Node counts were wrong (38,685 at 40,960 entries, where
the corrected figure is 9,532). Edge keys were not affected; recall moved in the third decimal because
the set an edge falls in is derived from its key's encoding. Fixed in the commit "the node of a
connection is its address", and the run was repeated. Both runs fail at every size. The figures below
are the second run's.

## Result (pre-registered)

Six query days (the end of days 14 to 19). "min" is the lowest value over those days.

**30 devices.** Reference: live edges in the seven-day window, median 14,608, maximum 18,160.

| Entries | KiB | 7-day recall, min | Worst device, min | Walk recall, min | Nodes, max (cap 8,192) | Names, max (cap 2,048) | Pass |
|---|---|---|---|---|---|---|---|
| 10,240 | 160 | 0.5617 | 0.0000 | 0.5707 | 5,535 | 720 | fail |
| 20,480 | 320 | 0.9045 | 0.3333 | 0.9105 | 8,313 | 1,098 | fail |
| **40,960** | 640 | **0.9954** | 0.9231 | 0.9971 | **9,532** | 1,200 | **fail** |
| 81,920 | 1,280 | 1.0000 | 1.0000 | 1.0000 | 9,847 | 1,233 | fail (nodes) |
| 163,840 | 2,560 | 1.0000 | 1.0000 | 1.0000 | 10,232 | 1,257 | fail (nodes) |

**90 devices.** Reference: live edges in the seven-day window, median 31,806, maximum 40,682.

| Entries | KiB | 7-day recall, min | Worst device, min | Walk recall, min | Nodes, max | Names, max | Pass |
|---|---|---|---|---|---|---|---|
| 10,240 | 160 | 0.2517 | 0.0000 | 0.2128 | 3,390 | 535 | fail |
| 20,480 | 320 | 0.5027 | 0.0000 | 0.4750 | 5,688 | 737 | fail |
| **40,960** | 640 | **0.8656** | 0.0000 | 0.8669 | 8,347 | 1,122 | **fail** |
| 81,920 | 1,280 | 0.9925 | 0.6667 | 0.9956 | 9,541 | 1,205 | fail |
| 163,840 | 2,560 | 0.9999 | 0.7500 | 1.0000 | 9,690 | 1,210 | fail |

Also pre-registered to report:

- **The smallest size that passes:** none.
- **At 40,960 entries, the longest window meeting the recall and worst-device criteria:** three days at
  30 devices (recall 0.9995, worst device 0.9965; seven days gives 0.9954 and 0.9231); none at 90 devices
  (one day gives 0.9988 and 0.9832).
- **Evictions of entries still inside the seven-day window**, over the whole replay, at 40,960 entries:
  40,436 of 55,499 evictions at 30 devices. Most of them happened on the day of the scan, which is before
  the first query day: **the recall figures above do not show the worst day.**
- **Names** stay under their cap everywhere (at most 1,257 of 2,048).

**Personal and IoT devices** (descriptive; each device's largest count of its own live edges in a
seven-day window, summed): 7 personal devices 5,861; 22 IoT devices (23 addresses) 7,971. Two cameras
alone account for 6,808 of the IoT figure, and one laptop for 3,509 of the personal one. On this
recording a personal device is not, as a rule, heavier than an IoT device; a few devices of either kind
dominate.

## Why (exploratory, not pre-registered)

These figures were computed after the result was seen, to explain it. They choose nothing.

| Distinct edges in 20 days, 30 devices | |
|---|---|
| asked (device → name) | 1,692 |
| answered (name → address) | 9,687 |
| connected, TCP | 69,591 |
| connected, UDP | 12,014 |
| distinct (device, address) pairs behind the 81,605 connection edges | 6,634 |
| pairs with more than 16 ports | 12, holding 74,123 edges |
| the three largest pairs | 65,532; 4,264; 3,534 ports |
| pairs with one port | 5,968 |
| distinct addresses | 9,530 |
| distinct names | 1,289 |

If a pair kept at most 16 ports and one "many ports" edge, the 81,605 connection edges would be 7,686.

**Reading.**

- **The port on the edge is an exhaustion path.** A port scan is the plainest attack there is, and with
  this key it writes one entry per port. heqk already detects a port scan and can drop it (ADR 0023); the
  graph must record it as one fact ("this device tried 65,532 ports of that address"), not as 65,532
  facts. This is the same rule the report gives for a poisoned graph, met here by measurement: what an
  attacker controls must not set how much the graph stores.
- **Without the fan-out, 20 days of 30 devices is about 19,000 edges** (1,692 + 9,687 + 7,686). That is
  under half of 40,960 entries, before any eviction.
- **Even at that load an 8-way table loses edges.** At 40,960 entries and 30 devices the seven-day window
  holds at most 18,160 live edges, 44 % of the table, and recall is 0.9954: a set of 8 overflows now and
  then while the table is half empty. More ways, or two candidate sets, is the usual answer.
- **Addresses outnumber the node table**: 9,530 in 20 days against 8,192, with `answered` edges (9,687)
  the main source. Either the node table grows, or an `answered` edge is kept only for an address some
  device then connects to.

## What this changes

- **ADR 0089 D5 stands as accepted only as numbers to measure against, and this first measurement says
  the form fails.** D5's table and A1.2's entry layout need an amendment before KN-5 and KN-6 are built on
  them. Nothing in the kernel depends on them yet.
- **Proposed for a second pre-registration** (not run, and not chosen by trying it on this recording):
  1. at most K ports for one (device, address) pair, then one "many ports" edge carrying a count; K fixed
     in advance;
  2. a table with 16 ways, or two candidate sets;
  3. the node cap and the rule for `answered` edges decided together.
- **This recording is now spent as a development set.** It was explored after the result. A second design
  may be tuned on it; the claim that it works has to come from the primary recording, which has not been
  opened, with its constants fixed first.

## Not shown

- Anything about a lived-in home. Seven personal devices in a laboratory for 20 days are not one.
- The skeleton, CPU cost, or the primary recording: see the pre-registration.
- That the scan was an attack. It is a laboratory; someone most likely ran a scanner. The graph cannot
  tell the difference and must not need to.
