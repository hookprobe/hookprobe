<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Graph budget, second pre-registration: a table one device cannot fill (2026-12-17)

**Written and committed before the run. Nothing below has been measured yet.**

The first design failed at every size
([`knir-graph-budget-results-2026-12-17.md`](knir-graph-budget-results-2026-12-17.md)): one port scan
filled the table, an 8-entry set overflowed at 44 % load, and the addresses passed the node cap. This
document fixes a revised design and its pass rule before it is run.

## What this run can and cannot show

The 20-day recording (UNSW IoT traffic traces, 2016-09-23 to 2016-10-12, the same 20 archives and device
list as the first result) **has been looked at**: the changes below were designed from it. So it is a
**development set**. A pass here means "worth building behind a bench feature and testing on a recording
nobody has looked at". It does not settle ADR 0089 D5. The primary recording (UNSW-IoTraffic) stays
unopened and is the test; its pre-registration will be amended to this design if this run passes.

## The design under test

Edges as in ADR 0089 Amendment A1.2: `asked` device → name, `answered` name → address, `connected`
device → address with the port and protocol on the edge. Five changes:

1. **Port cap.** At most **4** ports are kept per (device, address, protocol) inside the 7-day window. A
   further port does not add an entry; it refreshes one **"many ports"** edge for that triple. A scan of
   65,535 ports then costs five entries, and the "many ports" edge is itself the finding.
2. **Lazy answers.** A DNS answer is remembered for **24 hours** as address → name (the job the kernel's
   name table already does). The `answered` edge is written only when a device connects to that address.
   Answers nobody uses are not graph edges.
3. **Two candidate sets.** An edge has two sets of 8 entries, both chosen from the hash of its
   (kind, from, to), so all ports of one pair sit in the same 16 entries and can be counted there. A new
   edge goes in the emptier set; when both are full the least recently seen of the 16 is evicted.
4. **Device quota.** A device may hold at most **Q** entries (`asked`, `connected` and "many ports";
   `answered` edges belong to no device). At its quota, a new edge may only replace that device's own
   least recent entry in its two sets; if it has none there, the edge is dropped and counted.
5. **Expiry.** An entry not seen for 7 days is removed (a daily sweep).

The unbounded reference applies rules 1 and 2, because they define what the graph is meant to hold.
Rules 3 to 5 exist only in the bounded table, and are what recall is measured against.

## Fixed in advance

| | |
|---|---|
| Table sizes | 20,480 · **40,960** (the D5 proposal) · 81,920 entries, 16 bytes each |
| Quota Q | 2,048 · 4,096 entries per device |
| Devices | 30 (as recorded) and 90 (each device three times) |
| Windows | 1, 3 and 7 days; the 7-day window is judged |
| Warm-up | 14 days; a query at the end of each later day (six query days) |
| Tool | `tools/neuro-research/graph_budget2.py` at the commit that adds this file; its self-test passes |

**Three variants of each replay:**

- **recorded** — the recording as it is.
- **scans** — one extra device, injected at 12:00 on day 16: SYNs to **200,000** distinct addresses on
  TCP port 23 over one hour, then SYNs to all **65,535** ports of one address over the next hour.
- **names** — one extra device, same time: DNS queries for **50,000** names never seen before, over one
  hour.

The injected device's own edges are not part of any recall figure. The question is what it does to
everyone else.

## Pass rule

A (size, quota) pair **passes** when, at 30 and at 90 devices, in both the **recorded** and the
**scans** variant, the lowest value over the query days meets all of:

- 7-day recall ≥ 0.999,
- the worst single device's 7-day recall ≥ 0.99,
- two-hop walk recall (device → name → address) ≥ 0.999,
- nodes (devices + names + addresses held in the table) ≤ 8,192,
- names ≤ 2,048.

**The names variant is reported and not judged.** With a quota of 2,048 or more and about 1,200 names
already in use, 50,000 new names are expected to pass the 2,048-name cap. A separate name quota is the
likely answer; its size needs the per-device name counts this run will report, so it is not guessed here.

## How the result will be read

- **40,960 passes with some quota:** the D5 edge figure stands on this recording, with these five rules.
  Next: an ADR 0089 amendment that writes the rules down, and the primary run as the test.
- **Only 81,920 passes:** the edge table needs 1.25 MiB on its own, so the 1 MiB budget is wrong and D5
  is renegotiated with HomePods.
- **Nothing passes:** the result says which bound broke, and the design changes again. No constant here
  is moved after the run to turn a fail into a pass.

Also reported, without a threshold: entries used at most, evictions of other devices' edges inside the
window, ports folded into "many ports" edges, what the attacker kept and what was dropped, the largest
number of pending answers, and the reference's live edge counts.

## Not covered

- The 24-hour answer memory is unbounded in the tool; only its largest size is reported. The kernel's
  name table is bounded, and an answer lost there is an `answered` edge this run would not miss.
- A name cap per device, as above.
- Whether 16 bytes hold an entry of this design (a "many ports" count, the owner for the quota) is a
  layout question for the kernel side. This run assumes it.
- Cost per packet. The table scan is 16 entries per new edge; it is not timed here.
- Attackers that spoof many source addresses. The quota is per device as the graph sees it.
