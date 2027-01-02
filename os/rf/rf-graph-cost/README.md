<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# rf-graph-cost

A host model of what RF records would cost the evidence graph. See the workspace
[README](../README.md) for scope, verification status and boundaries.

Backlog item G-2 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md) ("measure
graph cost of RF aggregates": nodes and edges for a stated scenario, refusals counted), at
its first validation level. The RF vocabulary
([ADR 0089 Amendment A9](../../../docs/adr/0089-evidence-graph-and-service-contracts.md),
rule 5) says RF kinds take a quota inside the graph's budget, "set from measurement before
the kinds ship". This is that measurement, on the host.

**It adds no kind to the graph.** The amendment was accepted on 2027-01-02, and no kind of it is
built. The kinds here are a reading of it, used to count with; where this page says "the
draft", it means the text that became the amendment. The graph table
(`os/neuro/neuro-core/src/graphtab.rs`) is not touched and not depended on.

## What it does

| Part | What it is |
|---|---|
| `plan` | The graph writes one RF record would cause: an edge, and with it the two nodes it joins |
| `plan_a9` | The same as Amendment A9.3 accepted it: aggregates stored on use, detections not in the graph |
| `Ledger` | Storage the caller supplies, under the rules ADR 0089 Amendment A2 accepted for the graph's tables (A2.2, A2.3): two candidate sets of 8 for an edge, two buckets of 8 for a node, a repeated edge only updates its count, a node lives while an edge holds it and is charged to the writer that made it, per-writer quotas, a seven-day window. It counts what is held, refused, replaced and pushed out |

Records and what they are counted as:

| Record | Nodes | Edges |
|---|---|---|
| A routine per-band, per-window aggregate | Depends on the form, below | |
| A radio-environment change record | The aggregate, the sensor | observed-by |
| A Remote ID sender heard | The sender (by keyed hash, never the claimed bytes), the sensor | observed-by |
| A rule firing on aggregates | The detection, each aggregate, the sensor | fired-on and observed-by, one each per aggregate |
| A correlator's hypothesis | The explanation | rests-on to each detection or sender, written `Inferred` |
| An operational condition (OP-01 to OP-14) | The alert, and for OP-12 the aggregate | to the sensor and the aggregate (*about*, which the draft did not have, see below) |

Two ways to store a routine aggregate that nothing refers to:

- **Every window:** each one is an observation node with an edge to its sensor.
- **On use:** it refreshes one standing edge from its band to its sensor, whose count and
  last-seen time say how many windows were measured and how recently. It becomes a node
  only when a detection, a change record or an alert refers to it. This is A2.2 rule 5
  ("`answered` is written on use") applied to measurements. **The measured value of a
  window nobody referred to is then not in the graph**; where it is kept, if anywhere, is
  not designed.

## Results

From `tests/scenario.rs`, on tables of Amendment A2's sizes (16,384 nodes, 40,960 edges,
seven-day window, hourly sweep). The figures are pinned by the tests and printed with
`cargo test -p rf-graph-cost -- --nocapture`.

**The scenes are stated, not observed. No site has been surveyed.** A flight here means:
for 20 minutes a sensor has one detection firing on one band's aggregate in every window,
hears one Remote ID sender, and a correlator keeps one hypothesis.

| Scene | Sensors | Bands | Flights a day | Aircraft | Change records a day | Conditions a day |
|---|---|---|---|---|---|---|
| Quiet | 1 | 4 | 4 | 2 | 6 | 1 |
| Busy | 1 | 8 | 48 | 12 | 24 | 4 |

### Held with one-minute windows, the whole table and no quota

| Scene | Form | Nodes held | Edges held | At 16 bytes | Created on a day | Refused in ten days |
|---|---|---|---|---|---|---|
| Quiet | On use | 665 | 1,224 | 29 KiB | 94 nodes, 174 edges (about 4 and 7 an hour) | 0 |
| Busy | On use | 7,610 | 14,370 | 343 KiB | 1,078 nodes, 2,039 edges (about 45 and 85 an hour) | 0 |
| Quiet | Every window | 14,601 | 14,757 | 458 KiB | 240 aggregates an hour arrive | 28,713 |
| Busy | Every window | 16,384, the whole node table | 17,508 | 529 KiB | 480 aggregates an hour arrive | 111,072 |

A week of one-minute windows is 10,080 nodes a band: 40,320 for four bands and 80,640 for
eight. The whole node table is 16,384, and normal network traffic uses about 5,400 of it
(A2.4). **Every window as a node does not fit at any quota.**

### The shortest window that stays inside one device's share

One device's share is 4,096 edges and 4,096 nodes (A2.2 rule 3, A2.3 rule 1). Windows tried:
1, 5, 10, 15, 30 and 60 minutes. "Stays inside" means nothing refused and nothing lost
before seven days, over ten days.

| Scene | On use | Every window |
|---|---|---|
| Quiet | 1 minute | 15 minutes |
| Busy | 5 minutes | 30 minutes |

### Past its share

Quiet scene, every window, one-minute windows, one device's share, six days. A new edge
replaces one of the writer's own in its two sets when it has one there, and is refused
when it has none. So the writer keeps mostly its newest entries:

| Day | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---|---|---|---|---|---|
| Aggregates held of that day's 5,760 | 0 | 2 | 8 | 69 | 590 | 3,402 |

28,883 entries were replaced before they were seven days old and 2,125 writes were
refused. Nothing was pushed out of a full pair of sets.

### Made-up Remote ID senders

One transmitter claiming ten new senders a second for an hour (36,000), in the quiet scene
with aggregates stored on use. `rid-ingest` replaces its oldest entry when its table is
full, so nothing before the graph holds them back.

| | Senders charged to the sensor's share (4,096 and 4,096) | Senders charged apart (1,024 and 1,024; the sensor keeps 3,072 and 3,072) |
|---|---|---|
| Made-up senders stored | 8,490 | 1,022 |
| Refused | 27,510 | 34,978 |
| The sensor's own entries replaced by them | 4,599 | 0 |
| Aggregates held as nodes, before and after | 85, then 31 | None lost |
| Edges from detections to them, before and after | 80, then 20 | None lost |
| Detection writes refused in the seven days after | 92 | 0 |
| A sender not heard before the flood | Not tested | Refused until the made-up ones are seven days old, then stored |

In both cases no write for the scene's two aircraft, heard before the flood, was refused,
and everything is stored again once the made-up senders are seven days old. With 30 other writers holding 6,900
edges in the same table (the load A2.5 item 4 used; what they hold here is made up), the
busy scene past its share and the flood together removed none of their entries.

## Again, with detections in the kernel (2027-01-02)

Amendment A9.3 keeps RF detections in the kernel, out of the graph. `plan_a9` is that
mapping, and `src/a9_scenes.rs` drives the same two scenes with it. It first drives them
with the old mapping and gets the figures above, so the scenes are the same. Aggregates are
stored on use.

**Held with one-minute windows, the whole table and no quota:**

| Scene | Detections are | Nodes held | Edges held | At 16 bytes | Created on a day |
|---|---|---|---|---|---|
| Quiet | Nodes (before) | 665 | 1,224 | 29 KiB | 94 nodes, 174 edges |
| Quiet | In the kernel | 637 | 636 | 19 KiB | 90 nodes, 90 edges |
| Busy | Nodes (before) | 7,610 | 14,370 | 343 KiB | 1,078 nodes, 2,039 edges |
| Busy | In the kernel | 7,272 | 7,273 | 227 KiB | 1,030 nodes, 1,031 edges |

Half the edges go. Nearly all the nodes stay: they are the aggregates.

**The shortest window with nothing refused and nothing lost early** (tried here: 1, 2, 3, 4,
5 and 10 minutes):

| Scene | Detections are | One undivided share | Split: 3,072 for the sensor, 1,024 for senders |
|---|---|---|---|
| Quiet | Nodes, or in the kernel | 1 minute | 1 minute |
| Busy | Nodes (before) | 4 minutes | 5 minutes |
| Busy | In the kernel | 2 minutes | 3 minutes |

**The same flood of made-up senders, quiet scene:**

| | One undivided share | Split |
|---|---|---|
| Made-up senders stored | 3,995 | 1,022 |
| The scene's own writes refused in the seven days after | 532 | 0 |
| Aggregates held as nodes at the end of them | 73 | 595 |

**In an undivided share the flood now does more harm than before.** An aggregate has about
one edge now, so a writer reaches its node quota first, and a writer at its node quota is
refused; only one at its edge quota replaces its own oldest. The flood no longer pushes old
records out. It keeps new ones out for a week. The split prevents both.

**What holds a hypothesis that rests on detections alone** was left open by A9.3: a node
lives only while an edge holds it, and the detection is no longer in the graph to point at.
Decided by the operator on 2027-01-02: it rests on the aggregates those detections fired on
(`rests_on_observation`). That costs the busy scene 6,759 more edges (332 KiB in all), no
node, and no longer window. It is written only for an aggregate the graph holds. Without that
condition a hypothesis brought in measurements that the sensor's quota had refused.

## Several sensors in one share (2027-01-02)

A share for each sensor does not fit beside one misbehaving device once there are two (ADR
0089, below A9.3). Tried here: **one device's share, 4,096 nodes, for everything radio**:
2,560 for the sensors together, 1,024 for Remote ID senders and 512 for hypotheses. Every
sensor sees everything the scene has, which is the dearest case. Ten days; windows of 1, 2, 3,
4, 5, 6, 7.5, 10, 15, 20, 30 and 60 minutes. The shortest with nothing refused or lost early,
and what is held with it:

| Sensors | Quiet | Nodes, edges | Busy | Nodes, edges |
|---|---|---|---|---|
| 1 | 1 minute | 637, 1,196 | 3 minutes | 2,878, 5,244 |
| 2 | 1 minute | 1,240, 2,364 | 7.5 minutes | 2,694, 4,742 |
| 3 | 1 minute | 1,843, 3,532 | 10 minutes | 2,848, 4,916 |
| 4 | 1 minute | 2,446, 4,700 | 30 minutes | 2,325, 3,737 |

- **The nodes stay inside one share; the edges do not always.** Hypotheses were given 4,096
  edges of their own here, and use up to 2,703 of them with these windows. The sum above
  4,096 has to be allowed for, or hypotheses get less.
- **Each sensor needs a part of its own inside the share.** One of two sensors with a fault,
  reporting a change in every band and window, leaves the healthy one 21 aggregates after ten
  days when they draw on the same 2,560. With 1,280 each, the healthy one keeps all 595.
- With a part for each, the parts are fixed when a sensor is enrolled, and a site with four
  sensors in the busy scene is where the share ends: 30-minute windows say little.

Decided by the operator on 2027-01-02: one share for all sensors together, with a fixed part
for each (ADR 0089 A9.3 point 8). The sizes of the parts are not: those above are the
model's.

## What this says for the vocabulary amendment (backlog G-1)

These are the model's findings. The operator decided on them on
2027-01-02, as Amendment A9.3 states. One thing differs from the model since: RF
detections stay in the kernel (A9.3 point 2), and the figures of the first part
count them as nodes; those after it do not.

1. **Store aggregates on use.** One node a window cannot be held for a week.
2. **One device's share per sensor** holds the quiet scene at one-minute windows and the
   busy scene at five-minute windows. A busier site, or more windows per detection, needs
   more or a longer window.
3. **Charge Remote ID senders apart from measurements.** In one share, an hour of made-up
   senders replaces most of what the sensor held. The table cannot tell a real sender
   from a made-up one; apart, the damage stays with the senders.
4. **The draft's lists do not close.** Found while mapping records to writes:
   - An operational alert has no edge. A node lives only while an edge holds it, so the
     model counts one to the sensor (and to the aggregate for OP-12).
   - No edge says which band an observation is of. The band is part of the observation's
     id here, and the `band` node is reached only by the standing edge of the on-use form.
   - A 16-byte entry has no byte for a privacy class or a confidence, and the draft asks
     for both on RF records. The model fits an RF edge in 16 bytes by keeping the writer
     where the graph table keeps a port.
   - ADR 0089 D1's `rests on` points at an edge; a table edge can only point at a node.
     The model points at the node at the far end.
   - "Amendment A3" of ADR 0089 is now the learning record (accepted 2026-12-24). The RF
     draft carried that number until 2026-12-29 and has a name since, `rf-vocabulary`.

## Limits

- **A model of the rules, not the table.** Placement uses the graph table's mixing
  function but is not bit-exact with it, and the table's network rules (port cap, name
  cap) are not here.
- **One order of steps differs from the table, on purpose.** An edge that is pushed out to
  make room may be the last one at a node the new edge needs. The ledger takes hold of
  both nodes before any edge goes, so the node stays, charged to the writer that brought
  it, with the time it was first seen; and a write that finds no place for a node costs
  nobody an edge. The graph table checks the nodes first and takes hold of them last, as
  this ledger did until [`rf-fuzz`](../rf-fuzz/)'s `graph_ledger` check showed what
  follows: tried on a copy of the table, a device at its edge quota that reaches an
  address it already holds on a second port loses the address's first-seen time, and the
  address is charged anew. Whether the table should change is not decided here. None of
  the figures above moved.
- **Stated scenes.** How many bands, windows, flights and conditions a real site has is
  not known. One detection per flight firing on one aggregate per window is an assumption.
- **Not modelled:** assessments, provisional alerts and peers. Nothing in this workspace
  produces them. Several sensors run through the same code but no figure above uses more
  than one.
- **The other writers are stand-ins**, not recorded network traffic.
- Not built into any image, not called by the kernel, not run under QEMU or on a CM5.
  Backlog G-2's second and third levels (a QEMU bench feature, a CM5) are not done.

## Use

```rust
use rf_graph_cost::*;

let mut nodes = [NodeSlot::EMPTY; 64];
let mut edges = [EdgeSlot::EMPTY; 64];
let mut ledger = Ledger::new(&mut nodes, &mut edges, A2_WINDOW_S).unwrap();
ledger.set_quota(1, Quota { nodes: 32, edges: 32 });

let seen = Item::Aggregate(Window { sensor: 7, band: 2, window: 0 });
plan(&seen, Form::OnUse, |write| {
    ledger.write(1, write, 0);
});
assert_eq!((ledger.nodes_held(), ledger.edges_held()), (2, 1));
```
