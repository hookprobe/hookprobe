<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Graph budget, second result: the edge table now holds; the node cap and the quota cannot both be met (2026-12-17)

**This is the run of the second pre-registration
([`knir-graph-budget-preregistration-2-2026-12-17.md`](knir-graph-budget-preregistration-2-2026-12-17.md)),
on the 20-day recording, which is a development set. The primary recording is still unopened.**

By the pre-registered rule, **no (size, quota) pair passes.** The reading fixed in advance for that
outcome is: say which bound broke, and change the design again. No constant was moved.

What broke is narrow, and it is not the edge table:

- **Quota 2,048 is too small for one real device.** A laptop in the recording holds up to 3,488 edges in
  seven days. Its recall falls to 0.59, as recorded, with no attacker.
- **Quota 4,096 keeps every edge, and lets a scanner push the node count past the cap.** Under the scans
  the table holds 8,920 nodes at 30 devices and 8,971 at 90, against a cap of 8,192.

The two pull against each other: the quota has to be above about 3,500 for the laptop, and below about
3,300 for the node cap (8,192 minus the 4,875 nodes of normal traffic).

## What was run

- **Data, device list:** as in the first result (20 daily captures, 23,815,728 packets, 886,425 edge
  events, 29 devices on 30 addresses).
- **Tool:** `tools/neuro-research/graph_budget2.py` at commit `36f45e2`, which is also the commit of the
  pre-registration. Constants unchanged. The run took under three minutes.
- **Result file:** [`knir-graph-budget-results-2-2026-12-17.json`](knir-graph-budget-results-2-2026-12-17.json).

## Result (pre-registered)

Six query days. Each figure is the lowest (recall) or highest (nodes, names) over those days. The
attacker's own edges are in no recall figure.

**Quota 4,096**

| Devices | Variant | Entries | 7-day recall | Worst device | Walk recall | Nodes (cap 8,192) | Names (cap 2,048) | Entries used | Pass |
|---|---|---|---|---|---|---|---|---|---|
| 30 | recorded | 20,480 | 1.0000 | 1.0000 | 1.0000 | 4,823 | 1,004 | 10,178 | pass |
| 30 | recorded | **40,960** | 1.0000 | 1.0000 | 1.0000 | 4,823 | 1,004 | 10,178 | pass |
| 30 | scans | 20,480 | 1.0000 | 1.0000 | 1.0000 | **8,918** | 1,004 | 14,274 | fail (nodes) |
| 30 | scans | **40,960** | 1.0000 | 1.0000 | 1.0000 | **8,920** | 1,004 | 14,274 | fail (nodes) |
| 90 | recorded | 20,480 | 0.8952 | 0.0000 | 0.9075 | 4,743 | 993 | 20,302 | fail |
| 90 | recorded | **40,960** | 1.0000 | 1.0000 | 1.0000 | 4,875 | 1,004 | 24,220 | pass |
| 90 | scans | 20,480 | 0.7304 | 0.0000 | 0.7215 | 8,226 | 866 | 20,472 | fail |
| 90 | scans | **40,960** | 1.0000 | 1.0000 | 1.0000 | **8,971** | 1,004 | 28,316 | fail (nodes) |

81,920 entries gives the same figures as 40,960 in every row.

**Quota 2,048** fails in every row, including as recorded: 7-day recall 0.80 to 0.85, worst device 0.59.

**Verdict by the rule:** 20,480 fails, 40,960 fails, 81,920 fails, at both quotas.

## What the run does show

1. **The edge table is no longer the problem.** At 40,960 entries and quota 4,096, recall is 1.0000 in
   every variant, at 30 and 90 devices, with **no** eviction of another device's edge inside the window,
   while an attacker sends 265,535 new connections. At most 28,316 of the 40,960 entries are in use.
2. **The port cap does the work the first result asked for.** Live edges in the seven-day window fall
   from 18,160 to 9,490 at 30 devices, and from 40,682 to 22,346 at 90. The 65,532-port scan in the
   recording is five entries.
3. **The quota contains the scanner.** It keeps 4,096 entries and the rest are dropped and counted
   (3,134 to 141,212, depending on table size and device count).
4. **Lazy answers cut the nodes roughly in half**: 4,823 against 9,532 in the first result, with 1,004
   names against 1,200. The 24-hour answer memory held at most 3,444 addresses.
5. **20,480 entries is too small at 90 devices** (it runs full: 20,302 used as recorded).

## The names variant (reported, not judged)

As expected, names pass the cap: 5,100 names with quota 4,096, about 2,900 with quota 2,048. Edge recall
for the other devices is unaffected at 40,960/4,096 (1.0000). So a name flood does not lose anyone's
edges, but it does exhaust the name table.

## Exploratory (not pre-registered)

Read from the reference after the run, to see why 2,048 fails:

- One personal laptop holds 1,582 to **3,488** edges in the window (about 800 names, 1,400 TCP and 1,250
  UDP connection edges, mostly ports 443 and 80, some BitTorrent). The next device holds 988; every other
  device holds under 450.
- The most names one device asked for in seven days is 797.

## What this means for the design

The bound that breaks is the **node table**, and specifically distinct addresses and names from one
device. Three ways out, for the third pre-registration; the first is my recommendation:

1. **Count nodes in the quota, not only edges.** A device may bring at most N addresses and M names of
   its own into the node table (shared ones, which other devices also use, are free). The laptop's
   figures suggest N around 3,000 and M around 1,000 would hold it; 4,875 + 3,000 stays under 8,192 with
   one attacker, but **not with two**. That needs saying plainly: a per-device quota bounds one bad
   device, not several.
2. **Raise the node cap to 16,384.** Costs 128 KiB of node entries, and the 1 MiB budget has room only if
   the edge table stays at 40,960 (640 KiB). It also holds two or three attackers at quota 4,096.
3. **Do both**, and add a global rule: when the node table is above a high-water mark, new nodes are
   admitted only for devices under a small floor. This is the only one of the three that holds for any
   number of bad devices.

For HomePods: the figures that matter for the layout are 40,960 edge entries with 16 candidates per
insert, a per-device entry counter, and a node table that is the tight resource. Nothing here asks for a
kernel change yet.

## Limits

- One recording, already looked at; 29 devices, 2016 traffic, little QUIC. A pass or fail here is a
  design signal, not the D5 answer.
- The 90-device figures repeat the same 30 devices; they share addresses and names more than 90 real
  devices would, so node counts at 90 are optimistic.
- One attacker, two scan shapes, no spoofed source addresses.
- The answer memory is unbounded in the tool (3,444 at most here).
- Whether 16 bytes hold this entry is not tested.
