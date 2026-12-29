# Follow the packet: audit, gaps and proposal

- **Status:** Proposal, with stage P0 implemented in `os/mission-control` on branch `feat/follow-the-packet`. Nothing in `os/kernel` or `os/neuro` is changed.
- **Date:** 2026-12-29. Written against `main` at `e76ad0221`.
- **Governs:** the "Follow the packet" page (`/investigate/trace`). It extends [ADR 0089](../adr/0089-evidence-graph-and-service-contracts.md) and does not replace any part of it.
- **Kernel work:** asked for separately in [follow-the-packet-kernel-request.md](follow-the-packet-kernel-request.md).

An operator picks a device, a connection, a detection, an incident or a destination and follows what happened to
that traffic, step by step. Every step says who saw it, when, and how sure the device is. A step nobody saw is
shown as not seen.

## 1. Audit: what exists

| Part | Where | State |
|---|---|---|
| Evidence graph, its classes and its rules | `docs/adr/0089-*.md` | Accepted. Declared, Observed, Verified, Inferred; the class comes from the writer's capability; no promotion in place |
| Graph table and server | `os/neuro/` (`graphtab`, `graphsrv`, `el0-graph`) | Written. Bench builds only (`graphsrv` feature), not in the shipping image |
| Two-hop walk, explain, labels, access | `os/kernel/kernel/src/http.rs:800` | Bench only; the build states `graph_explain`, `graph_labels`, `graph_access` in `/api/capabilities` |
| Live connections | `/api/flows`, `mcstate.rs:895` | Shipping. The live NAT table: up to 256 rows, no history |
| Detections | `/api/detections`, `mcstate.rs:762` | Shipping. Ring of 256 |
| Incident, its timeline and its linked items | `/api/incidents/:id`, `mcstate.rs:1088`, `mcstate.rs:1415` | Shipping. Edges carry no class, confidence or time |
| Incident page, graph tab | `os/mission-control/src/components/IncidentApp.tsx` | Shipping. A flat row of items joined by "→", which reads as an order the data does not state |
| Evidence graph explorer | `InvestigateApp.tsx` | Shipping. A text field for a node id |

What the kernel **knows but does not serve**, per connection (`nat.rs:54`): the inside link it came in on
(`in_if`), the last packet's time (`last`, in `FlowView`), TCP answer and reset bits (`tcp`, in `FlowView`), the
WAN address used (`wan`), further remote addresses (`remotes`). The outside port follows from the slot.

What the kernel **does not record**: the protocol and source port of a detection (`mcstate.rs:114`), any link
between a detection and a connection, a record of an "allowed" decision, a failed send per connection (only the
total `nat_tx_fail`), traffic between two inside devices as a connection, and anything beyond the WAN port.

## 2. Gaps

| Need | Reusable today | Missing | Owner |
|---|---|---|---|
| Interactive graph, timeline, inspector | `.pcard`, `.tabs`, `Drawer`, `explain.ts` patterns, `parseRuleMsg` | The page itself | Mission Control (P0, this branch) |
| Evidence class on every step | ADR 0089 words | Class, confidence and time on `/api/evidence/graph` edges | Kernel (K6) |
| Ingress and egress interface | `in_if`, egress choice in `apcore.rs` | Fields on `/api/flows` | Kernel (K1) |
| Address translation | The NAT row | Outside address and port on `/api/flows` | Kernel (K1) |
| Last seen, refused, reset | `last`, `tcp` | Fields on `/api/flows` | Kernel (K1) |
| Detection joined to its connection | Address and port match, a guess | Protocol, source port, flow id on a detection | Kernel (K2) |
| "Allowed" as a recorded decision | A NAT row exists only after the checks pass | The device saying so | Kernel (K3) |
| Send failed | `nat_tx_fail` total | A bit per connection | Kernel (K4) |
| More than two hops from a device | `GraphTab::walk` | A bounded, paged walk (section 3.4) | Conductor and K-NIR (P1) |
| The same traffic seen at two points | Nothing | Second observation point, a match rule | Conductor (P2) |

## 3. Proposal

### 3.1 Words: a proposed Amendment A7 to ADR 0089

Not applied. The ADR's owner and the operator decide. Stage P0 needs none of it.

- **Two node kinds:** `interface` (a port of this device, at most 16) and `rule` (a security rule that decided,
  bounded by the loaded rules).
- **Three edge kinds**, each written once per pair and counted, never once per packet: `entered_by`
  (device → interface), `left_by` (address → interface), `decided_by` (device → rule). All Observed, written by
  the kernel.
- **Address translation is not an edge.** It lives as long as the connection. It is a field of the path record.
- **"Unknown" is not a class.** It is the absence of an edge. Only a view may draw it, and only as a gap.

### 3.2 Identity

| Thing | Id | Lives |
|---|---|---|
| Trace | The device's own id: `flow:heqk:<slot>:<first>` or `det:heqk:<seq>` | As long as the device keeps the row |
| Step | `<from> > <to> : <class>` | Inside one trace |
| Node | The existing graph id where there is one: `ip:<address>`, `conn:<address>:<port>`, `rule:<id>` | As in `/api/evidence/graph` |

No packet gets an id and no header is added to anyone's traffic. A connection is the smallest thing followed.

### 3.3 Path data contract, `hookprobe.path/1`

The page builds every view, live or demo, from this one shape (`src/store/journey.ts`). When the kernel serves
it (K5), the page reads it instead of building it. Unknown fields are ignored; a missing field is shown as
"not reported".

```json
{ "format": "hookprobe.path/1", "id": "flow:heqk:12:993", "proto": "tcp",
  "nodes": [{ "id": "ip:10.99.0.7", "kind": "device", "title": "10.99.0.7" }],
  "events": [{ "id": "flow:heqk:12:993", "ts": 1798560000, "from": "ip:10.99.0.7", "to": "gw",
               "verb": "sent to", "evidence": "observed", "confidence": 0.95,
               "source": "connection table", "why": "The gateway holds a connection row for this address." }] }
```

Rules the page enforces, each with a unit test:

1. The class of a step is the class its writer gave it. A join made by the page is Inferred or Unknown, never more.
2. An Inferred step and an Observed step between the same two nodes stay two records. The stronger is drawn, the
   other is listed as an earlier conclusion.
3. An event seen twice counts once. An event that arrives late takes its place in time, and both facts are shown.
4. A step with no time of its own says so. It never borrows one.
5. A journey that ends at a decision has nothing drawn after it. The intended destination is a fact in words.

### 3.4 Traversal, for the graph server (P1)

`WALK2(start, direction, max_depth, window, classes, cursor)`, breadth first, no recursion.

| Bound | Proposed value | When it is reached |
|---|---|---|
| Depth | 4 | The answer says `truncated: "depth"` |
| Edges per node | 16, newest first | `truncated: "fanout"` and a cursor |
| Edges per answer | 128 | `truncated: "answer"` and a cursor |
| Visited nodes | 256, fixed array | `truncated: "visited"` |
| Window | 7 days, the table's own | Older edges are not there |

These are starting values. The time per answer has to be measured on a CM5 before any of them is fixed. A walk
that stops early always says why, so a short answer is never read as a complete one.

### 3.5 What the page can say today, honestly

For a live connection, from the shipping API:

| Step | Class | Why that class |
|---|---|---|
| Device → this gateway | Observed | The device's connection row |
| Gateway → its checks passed | Inferred | The row exists only after the checks pass (`apcore.rs`), but no decision is served |
| Address translated → handed out | Observed | The row is the translation. Internet, tunnel and management connections share the table, so the way out is not named; a failed send is not visible |
| Beyond the gateway | Unknown | Nothing sees it |
| Destination reached | Inferred when bytes came back, otherwise Unknown | A connection may have more than one remote address, and the one listed can change |
| Something came back | Observed, from beyond the gateway | The device counted the bytes. It does not say which address sent them or whether they were a refusal |

For a detection: a DROP ends the journey at the decision. A PASS goes on only when a connection matches by
device, address and port and was already there, and that match is Inferred. Every step after the match is Inferred at
most, and such a journey never ends as "Answered". A detection that names no address draws no traffic.

### 3.6 Page

`/investigate/trace`, served by the existing asset lookup (`http.rs`, `asset_for`), so no route is added.

| File | Holds |
|---|---|
| `store/journey.ts` | The contract, the builder, live adapters, playback. No Solid, no fetch |
| `store/journeyLayout.ts` | Positions, left to right or top to bottom. Pure |
| `store/journeyDemo.ts` | The demo journeys. Pure, fixed for a given clock |
| `components/TraceApp.tsx` | The page |
| `components/JourneyCanvas.tsx`, `JourneyTimeline.tsx`, `JourneyInspector.tsx` | The three linked views |

Entry points: a device's panel in My Network, a detection card, an incident's Graph tab, a connection in Observe,
the gateway on the network map, and "other traffic to this destination" inside a trace.

### 3.7 Resources

- **Device:** no new kernel memory, no new request type. The page polls `/api/flows` and `/api/devices` every
  10 s, the same as Observe, and only while it is open and visible.
- **Browser:** at most 256 connections and 256 detections are kept, in memory only.
- **Image:** the added bytes are in section 5. No new dependency.

### 3.8 Security

- Read only. The page has no action that changes the device; an incident's own page keeps those.
- Uses the signed-in session and the existing routes. It asks for nothing new.
- No payload is shown or requested. Addresses, ports, byte counts and rule names are what Observe shows today.
- Text from the device is always set as text, never as markup.
- Demo data is built in the page, is labelled on every screen, and is never merged with live rows.

### 3.9 Test plan

Unit tests for each rule in 3.3, for layout and for playback. A browser spec for layout, highlighting, timeline
sync, expand and collapse, step inspection, filters, a missing hop, live updates, empty, error and phone. The
bench checks (QEMU, CM5) belong to the kernel request, because stage P0 changes no kernel byte except the
embedded page.

## 4. Stages

| Stage | Content | Needs |
|---|---|---|
| P0 | Page, contract, demo journeys, entry points | Nothing. This branch |
| P1 | Bounded walk of the graph | Conductor and K-NIR; the graph server in the shipping image, which is an operator decision |
| P2 | Interface, translation, decision and failed send per connection | Kernel request K1 to K5 |
| P3 | The same traffic at two points | A second observation point; Amendment A7 |

## 5. Report on stage P0

**Built**

- The page `/investigate/trace` with a picture, a timeline and a details panel that share one selection.
- Playback forward and backward, step by step, at four speeds; a time window; jump to first and last.
- Filters by device, protocol, start time, text and evidence class. A filtered step fades; it never disappears.
- Folding the steps inside the gateway into one box that says how many it holds and how many were not seen directly.
- Live updates every 10 s that change text in place. A connection that ends stays on the page as history. A
  device that stops answering is said, with the time of its last answer. A failed request is never shown as "nothing there".
- Five demo journeys, labelled DEMO DATA: answered, blocked, many hops with a second uplink, a hop nobody saw,
  and late and repeated records.
- Entry points from My Network, Detect, Observe, the incident's Graph tab and the gateway's page.
- The incident's Graph tab no longer joins live items with arrows. The device does not state an order for them.

**Review.** A second reader checked the code against the kernel source and found ten faults; all are fixed and each has a
test where one was possible. The serious ones made the page say more than the device knows: a detection joined to a
connection that started later, "Answered" for a refusal, an answer pinned on one address, and a detection about the device
itself drawn as traffic.

**Changed outside the new files:** `obsLive.refetch` takes an optional row limit (default as before) and
`detectLive` exports its read. No API, ontology, kernel or `os/neuro` change.

**Checks run on 2026-12-29, on a Mac, not on a device**

| Check | Result |
|---|---|
| Unit tests (`npm run test:unit`) | 102 passed, 0 failed |
| Browser suite (`tests/ui/run.sh`), every spec | 618 passed, 0 failed, 10 skipped, in 61 specs; 58 of them are this page's. The skipped ones need the Python package `cryptography`, which this Mac does not have |
| Type check (`astro check`) | 0 errors |
| Production build | Passed, 29 pages |
| Brand check, release check, SPDX check, shipping guard | Passed |
| CI wiring check (`g0_wiring.py`) | Not run: this Mac has no PyYAML |

The browser suite ran on Chromium build 1254, the one installed here. The repository's Playwright names build 1260.

**Not run:** `mc-e2e.sh`, `validate.sh`, QEMU, fuzz and CM5. No kernel source changed, but the page is embedded in
the kernel image, so `mc-e2e.sh` and the image size gate have to pass before this ships. Nothing here is a metal result.

**Size:** the web files grow by 21,954 bytes compressed (gzip -9, as `build.rs` stores them), from 253,667 to 275,621. The last
kernel build on `main` (4b6b119d6, 2026-12-29) had 249,896 bytes left under the 3,137,736 limit, so this takes about 9% of
what is left. This is worked out, not measured on a built kernel.

**Open decisions**

1. The colour of a blocked step. This page uses the critical red border the request asked for. `DESIGN.md` says a
   block by the device is grey, because the work is done.
2. The label. The request asked for "DEMO DATA"; the brand's words are "Sample data" or "Simulated data". The page says
   "DEMO DATA · simulated".
3. Amendment A7 (section 3.1), and whether the graph server goes into the shipping image. Both are needed before P1.
