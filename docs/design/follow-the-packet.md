# Follow the packet: audit, gaps and proposal

- **Status:** Proposal, with stage P0 implemented in `os/mission-control`: twenty-four passes are in `main` (#3312, #3316, #3325, #3337, #3346, #3351, #3354, #3357, #3362, #3369, #3375, #3378, #3388, #3401, #3404, #3418, #3422, #3433, #3443, #3452, #3463, #3485, #3496, #3518). The twenty-fourth is a small one of 2027-01-01, after the kernel side's first run on a CM5: the live specs no longer take a notice about the device for sample data. Nothing in `os/kernel` or `os/neuro` is changed.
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
| Graph table and server | `os/neuro/` (`graphtab`, `graphsrv`, `el0-graph`) | In the shipping image since 2026-12-30 (`graphsrv` feature, #3343). It only observes, holds 7 days, and is empty after a restart |
| Two-hop walk, explain, labels, access | `os/kernel/kernel/src/http.rs:800` | Shipping, the same change. The build states `graph_explain`, `graph_labels`, `graph_access` in `/api/capabilities` |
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
| Interactive graph, timeline, inspector | `.pcard`, `.tabs`, `Drawer`, `explain.ts` patterns, `parseRuleMsg` | The page itself | Mission Control (P0, done) |
| Evidence class on every step | ADR 0089 words | Class, confidence and time on `/api/evidence/graph` edges | Kernel (K6) |
| Ingress and egress interface | `in_if`, egress choice in `apcore.rs` | Fields on `/api/flows` | Kernel (K1) |
| Address translation | The NAT row | Outside address and port on `/api/flows` | Kernel (K1) |
| Last seen, refused, reset | `last`, `tcp` | Fields on `/api/flows` | Kernel (K1) |
| Detection joined to its connection | Address and port match, a guess | Protocol, source port, flow id on a detection | Kernel (K2) |
| "Allowed" as a recorded decision | A NAT row exists only after the checks pass | The device saying so | Kernel (K3) |
| Send failed | `nat_tx_fail` total | A bit per connection | Kernel (K4) |
| From one device to others that share something with it | `/api/evidence/graph`, asked for each chosen address or rule | Done on the page (section 3.4). Still missing: class and time on the links (K6). Who else used an address **or its name** is answered by the network history card since #3449 | Mission Control (done); Kernel (K6) |
| An IPv6 source by its address | A number of the device's own in its place, and the hardware address of an IPv6-only device until a restart | The address, or its /64 | Kernel (K8) |
| A detection that keeps its number | The time of the record, exact to the millisecond | A number that a restart does not give out again | Mission Control finds the record by what it says (done); Kernel (K8) |
| The same traffic seen at two points | Nothing | Second observation point, a match rule | Conductor (P2) |

The kernel's own items cannot be closed from here: the user interface and the kernel ship in one image, so the page
reads a new field in the same change that adds it, once its name is agreed.

## 3. Proposal

### 3.1 Words: no new node or edge kinds

The first version of this document proposed an Amendment A7 to ADR 0089. **It is withdrawn** after K-NIR's review
([their answer](https://github.com/hookprobe/hookprobe/pull/3312), ADR 0089 A6.3b):

| Proposed | Answer | What we do |
|---|---|---|
| `left_by` (address → interface) | No. Up to 48 % more edges, nearly always the same interface | A field of the path record (K1) |
| `entered_by` (device → interface) | Possible, if it answers a question that the path record does not | We have none. The inside link is a field of the connection (K1) |
| `decided_by` (device → rule) | The same | We have none. The device already links a rule to the address it fired on |

- **Address translation is not an edge.** It lives as long as the connection. It is a field of the path record.
- **"Unknown" is not a class.** It is the absence of an edge. Only a view may draw it, and only as a gap.

### 3.2 Identity

| Thing | Id | Lives |
|---|---|---|
| Trace | The device's own id: `flow:heqk:<slot>:<first>` or `det:heqk:<seq>` | As long as the device keeps the row. A restart gives the numbers of detections out again, so the page keeps the time beside the number (`&at=`) and checks source, destination, port and rule. It follows the record to its new number, and never shows another record in its place |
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

### 3.4 Traversal: through one chosen item at a time

The first version proposed a walk of four steps in the graph server. K-NIR measured it on a 20-day recording of 30 devices
(ADR 0089 A6.3b):

| Walk from a device | Of the whole graph (median) | Cut short |
|---|---|---|
| 2 steps | 3 % | 0 % |
| 4 steps, no bounds | 98 % | 0 % |
| 4 steps, the bounds we proposed | 2.5 % | 96 % |

What many devices share joins everything, so such a walk shows the whole network or an arbitrary piece of it. **There is no walk
that runs on by itself, in the graph server or on the page.** The operator goes on through one item they chose.

**On the page today** (`store/graphWalk.ts`, "Show linked evidence"), from the shipping route: an address, then a rule that fired on
it, then another address that rule fired on, and what that one is linked to. The measurement above is of the graph server's graph,
not of this route's; the reason holds here too, because one rule can fire on many devices.

| Bound | Value | When it is reached |
|---|---|---|
| Requests | One for each choice, none before the first | |
| Links away from the start | 4 | Said on the page |
| Items | 96 | Said on the page |
| Rules and targets in one answer, addresses for one rule | 8, 8, 16: the kernel's own (`path_parts`, `render_graph`) | The device does not say when it cut a list. The page says that there can be more |

Nothing is asked twice, and a circle ends. Every link shown is one the device wrote. They come from detections, stopped traffic
included, so the page says "sent traffic to" and not "connected to". It also says what the links leave out: when each was made, how
sure the device is, and that the same rule on two devices does not mean they talked to each other.

**From the graph server, which ships since #3343:**

| Question | Command | On the page |
|---|---|---|
| What did this device have to do with this address before? | `CMD_EXPLAIN`, `GET /api/graph/explain` (A4) | On the page: the "Network history" card, for a detection, where the device states `graph_explain`. The device can name its own devices only, so for a source on the internet, and for a record from before the last restart, the card says that nothing was looked up |
| Who else used this address or name? | `GET /api/graph/users` (#3441, K7), over `CMD_USERS` (format 0.11) | Done by the kernel side (#3449): a button under each address of the network history card, which the trace page shows. **It asks for the name too:** in 34 % of the cases nobody else used the address, but another device had asked for the name. "Other traffic to this address" still says that a service can have several addresses |
| When exactly, and more than 7 days back? | The event store HSDE (A6) | Later. Nothing of it is in heqk |

### 3.5 What the page can say today, honestly

For a live connection, from the shipping API:

| Step | Class | Why that class |
|---|---|---|
| Device → this gateway | Observed | The device's connection row |
| Gateway → let through at first | Inferred | The row is made only after every check let its first packet through (`apcore::forward4`), but no decision is served. A refusal that comes later (a site by its name in HTTPS, a hold, a quarantine) leaves the row as it is, so the page never says "allowed" |
| Address translated → counted before sending | Observed | The row is the translation, and its bytes are counted there, before the sending (`nat::outbound_redirect`, then `wan_tx`). A failed send is counted the same and shows only in a total of the device, so the page does not say "sent". Internet, tunnel and management connections share the table, so the way out is not named |
| Beyond the gateway | Unknown | Nothing sees it |
| Destination reached | Inferred when bytes came back, otherwise Unknown | The row is one for each port of the device (`nat::lookup_or_alloc`), not for each connection. If that port talks to several places, the row lists one of them, and an answer can be from another |
| Something came back | Observed, from beyond the gateway | The device counted the bytes. It does not say which address sent them or whether they were a refusal |

For a detection: a DROP ends the journey at the decision. A PASS goes on only when a connection matches by
device, address and port and was already there, and that match is Inferred. When that connection ends, the path stays and says so;
a connection that ended before the detection is never used. A record that does not say whether the traffic was let through ends in "not seen". Every step after the match is Inferred at
most, and such a journey never ends as "Answered". A detection that names no address draws no traffic,
and the list counts it with a link to Detect. An IPv6 source has no address in the record: the page says "IPv6 source no. N" and never
shows the device's number as if it were an address (`store/sourceName.ts`).

### 3.6 Page

`/investigate/trace`, served by the existing asset lookup (`http.rs`, `asset_for`), so no route is added.

| File | Holds |
|---|---|
| `store/journey.ts` | The contract, the builder, live adapters, playback. No Solid, no fetch |
| `store/graphWalk.ts` | The walk over the evidence graph, link after link. Pure |
| `store/sourceName.ts` | The words for a source, with or without an address. Pure |
| `store/journeyLayout.ts` | Positions, left to right or top to bottom. Pure |
| `store/journeyDemo.ts` | The demo journeys. Pure, fixed for a given clock |
| `components/TraceApp.tsx` | The page |
| `components/JourneyCanvas.tsx`, `JourneyTimeline.tsx`, `JourneyInspector.tsx` | The three linked views |
| `components/JourneyLinked.tsx` | Linked evidence, inside the details |

Entry points: a device's panel in My Network, a detection card, an incident's Graph tab, a connection in Observe,
the gateway on the network map, and "other traffic to this destination" inside a trace.

**How it looks** follows `DESIGN.md` and `brand/10-motion.md`:

| What | How | Rule |
|---|---|---|
| A step that was seen, or seen and checked | A whole line: single, or double; always with the word | A whole line means that somebody saw it. Meaning never rests on a line or a colour alone |
| A step that is concluded, only stated, or not seen | A broken line: dashed, thin and dashed, or dotted; always with the word | A broken line means that nobody saw it |
| Where the path ends | The same box as every other; the word "Destination" says it | One accent in a view, and that is the selection |
| Size | The picture stands at 100 %. When the whole path is wider than its place, the steps inside the gateway come folded into one box. That box shows a stop and a severity if one is inside, and the operator's own choice to open or fold holds for that trace | No word is smaller than 11 px, unless the reader zooms out |
| Blocked | Grey, filled badge | "Blocked by the device: grey, the work is done, so it is no alarm" |
| Dropped at a limit | Grey, outlined badge | The same, told apart by shape and word |
| How serious a rule is | The severity badge of the product, on the edge of the box | The only signal colour in the picture |
| Traffic that moves | One point runs along the step, once, in 480 ms at most, on the brand's standard curve. The next box lights up when the point arrives. The point is full where it was seen, hollow where it is concluded, none where nobody saw it | A movement says something, then stops. With less motion asked for, nothing travels |
| Controls | Step back, Play and Step on are buttons. First, Last, Play back and Speed are quieter. An evidence filter that is on has a quiet background | The request asked for all of them; the brand asks for one thing that stands out |
| Facts | How it ended, the evidence, from and to are large; protocol, times and trace number stand in one small line | The answer first |
| Demo data | "DEMO DATA · simulated data" on the trace and in the banner | The request's words and the brand's |

### 3.7 Resources

- **Device:** no new kernel memory, no new request type. The page polls `/api/flows` and `/api/devices` every
  10 s, the same as Observe, and only while it is open and visible. An incident is read again with each of those polls. Linked evidence costs
  one request for each choice. A page holds one live stream; before the fourth pass it held up to three, and the device has eight connections for everybody.
  The stream makes the page read the detections again only for one it does not hold, and at most once a second (section 5, thirteenth pass).
- **Browser:** at most 256 connections and 256 detections are kept, in memory only, and the list draws 50 rows. With both lists full,
  one answer of the device costs the page 6 to 8 ms, and the page does not grow (measured in section 5, twelfth pass).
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
| P0 | Page, contract, demo journeys, entry points, linked evidence from the shipping route | Nothing. Done |
| P1 | Who else used this address or name, with first and last time | `CMD_USERS` is built on the host (K-NIR), and the graph server is in the image. The route is built (K7, #3441), and the kernel side put a button for it under each address of the network history card (#3449). It shows how often and the last time, not the first |
| P2 | Interface, translation, decision and failed send per connection | Kernel request K1 to K5. K2 is in `main` (#3441) and the page reads it (#3452); K1 and K4 are agreed. K3 and K5 are answered: a row does not mean "allowed", and a row is not one connection, so both need marks on the row. All four come with one speed test on the CM5, with no date |
| P3 | The same traffic at two points | A second observation point and a match rule |

## 5. Report on stage P0

**Built**

- The page `/investigate/trace` with a picture, a timeline and a details panel that share one selection.
- Playback forward and backward, step by step, at four speeds; a time window; jump to first and last.
- Filters by device, protocol, start time, text and evidence class. A filtered step fades; it never disappears.
- Folding the steps inside the gateway into one box that says how many it holds and how many were not seen directly.
- Live updates every 10 s that change text in place. A connection that ends stays on the page as history. A
  device that stops answering is said, with the time of its last answer. A failed request is never shown as "nothing there".
- Six demo journeys, labelled DEMO DATA: answered, blocked, looked up and then flagged, many hops with a second HookProbe
  node and a second uplink, a hop nobody saw, and late and repeated records.
- A point that runs along each step as the timeline moves, a double line for verified steps, and the severity of a rule.
- Linked evidence, through one chosen item at a time (section 3.4), and the network history of a detection where the device has it.
- Entry points from My Network, Detect, Observe, the incident's Graph tab and the gateway's page.
- The incident's Graph tab no longer joins live items with arrows. The device does not state an order for them.

**Review.** A second reader checked the code against the kernel source and found ten faults; all are fixed and each has a
test where one was possible. The serious ones made the page say more than the device knows: a detection joined to a
connection that started later, "Answered" for a refusal, an answer pinned on one address, and a detection about the device
itself drawn as traffic.

**Second pass, the same day,** against the request and the written brand rules. It corrected one more claim: the many-hops
demo called a router "observed" because it had answered a path test. That is inferred, and a unit test now holds every path
test to it. It added the lookup-to-detection demo, the second node, the moving point, severity, the direction and source of
each step, when a box was recorded, and linked evidence. A block changed from red to grey.

**Aligned with K-NIR and the Conductor** (their answers of the same day): no walk of four steps, no Amendment A7, the network history
card reused for a detection, and the kernel request put in the order that helps the graph most.

**Fourth pass, 2026-12-30,** a code review of the page as it was in `main`. What it changed:

- The page said less than it knew, or more: the network history asked about the oldest detections of an incident and called a silent graph
  server "nothing is held"; a missing decision read as "let through"; "nothing was detected" stood beside detections that name no address.
- Things that change while the page is open: a restart that numbers detections afresh, a connection that ends, an incident that grows, a box
  that is replaced, one list that stops answering while the other goes on.
- Times carry their date when it is not today's, and say when the device's clock was not set yet.
- Before and after a folded gateway shows the whole way again. "Other traffic to this address" no longer keeps to one port.
- A saved link that opens without a device says that the demo journey is not what was asked for.
- **Further gaps closed:** a detection's rule opens its linked evidence; a detection lists the others of the same traffic; the incident's Graph
  tab says how its items are linked; the graph explorer opens a connection's traffic where it gave an error; IPv6 sources have their own words
  in the views that name a detection's source; the page says when the device keeps more detections than it sent.

**Fifth pass, 2026-12-30:** the graph server went into the shipping image (#3343), so the network history card is real on a device now. Its two
sentences that were wrong there are corrected: "no network history kept" stood where the device had looked nothing up, and "the last 7 days" did not
say that the graph starts empty at every start. The live spec now reads the card against heqk, and takes each answer the device can honestly give there.

**Sixth pass, 2026-12-30:** the card's counts were read against the source of the graph, and two sentences said more than the device holds.

- "This device connected: TCP port 443, 12 times." The graph counts the first packet of a connection (a TCP SYN, or the first packet of a UDP
  flow after 120 s of silence), where a client's frame comes in and before the decision on it (`graphfeed::frame`, called before the IDS in
  `main.rs`). A start that was blocked or never answered is counted as well, so the card could say "connected" next to a detection that says
  "blocked". It says now "This device started a connection", and one line under the rows says that the graph does not hold whether a start was
  answered or blocked. The sentence about other devices follows the same rule.
- The count is 16 bits and stops at 65,535 (`touch`, a saturating add). The card says "65535 times or more" there.

The time of the last start (`last_s`) was still left out then: it counts seconds since the device started, and the answer does not carry that
clock (K8 part 6).

**Seventh pass, 2026-12-30:** the card says when a connection was last started: "TCP port 443, 12 times, last at 19:02".

- The clock comes from `GET /api/graph` (`feed.since_s`), which is the same tick counter as `last_s` (`graphfeed::now_s`). The page asks for it
  once per reading, and only when a row has a time to show. A unit test reads both lines in the kernel source, so a change there fails here.
- The time shown is the browser's clock at the reading, less the age the device counts. It is to the minute, because the two numbers are whole
  seconds read a moment apart. The device's own time of day is not used, so a device with an unset clock gives the same answer.
- No time is said when the device gives no clock, when the clock is behind the record (the device started again between the two answers), or when
  the age is more than the graph can hold (7 days and one sweep).
- The card is read once and not again, so its last line says when: "as it stood at 19:07".
- When `/api/graph/explain` carries `now_s` itself (K8 part 6), the page takes that and does not ask the second route.

**Eighth pass, 2026-12-30:** the card says how often and when the device asked the name service: "this device asked for names in this domain
3 times, last at 19:01". With the row above it, the card now reads in order: asked at 19:01, started a connection at 19:02.

- It comes from the `asked` list of the same answer, which the card did not read before, matched to a name by its text.
- The graph holds a name as its registered domain and counts each DNS question (`graphfeed.rs`: "one event per query"). So the count is of
  questions for any name in the domain, and one lookup often sends two. The sentence says "names in this domain" for that reason.
- A name the device is said to have asked for, whose question is not in the answer, gets no count: "this device asked for it", as before.
- These are the last times the graph holds, each for its own record. The card does not say that this question led to this connection, or to
  the detection: only the event store could (section 3.4). For the same reason nothing of it is drawn into the journey.

**Ninth pass, 2026-12-30:** the kernel side answered the request (its table is in the kernel request). Five points are built there and not in
`main` yet. The page is made ready for the two whose meaning is plain from the answer, and waits with the others until their source can be read.

- `truncated` on `/api/evidence/graph`: where the answer carries true or false, the page takes it. True: "The device says that it cut a long
  list, so there is more than is shown." False: no warning, even for a list as long as it can be. No word: the page reads the lengths, as before.
- Nobody looked (K8 part 5): the card decides by `device` being null alone. The graph server is not asked then, so it cannot have failed to
  answer, and the card no longer says "did not answer" if such an answer comes without numbers.
- Not done on purpose: `proto` and `src_port` of a detection (K2). The port is there "only when the detection is about the sender of the
  frame". Whether a join by these values is exact depends on what that means in the source, and a guess here could call a guessed join a seen one.

**Tenth pass, 2026-12-30:** the kernel side answered K3 and K5: a row on `/api/flows` does not mean "allowed". Read again in the source,
the page said more than a row proves in three places, and no longer does.

| The page said | It says now | Why |
|---|---|---|
| "Checks passed", step "let through" | "Checks at the start", step "let through at first" | The checks let the first packet through. A connection refused while it runs keeps its row |
| step "handed out" | step "counted before sending" | The bytes are counted before the sending, and a failed send is counted the same |
| ended as "Sent, no answer seen" | ended as "No answer seen" | Nothing says that it left this gateway |
| "The device lists one address for each connection" | "one row for each port of the sending device" | One port to several places is one row |

The classes stay as they were: the page's conclusion is Inferred, the counted bytes are Observed. A unit test holds the three facts against
the kernel source (`nat.rs`, `apcore.rs`), so that a change there is noticed here. A journey that begins at a detection which the device
recorded as let through keeps that word: there the device says it itself, of that one frame.

**Eleventh pass, 2026-12-30:** since #3364 (K-NIR and the Conductor) the network history card carries a button, "Where else did this device
try to go?". The card is on the trace page, so the button is there too, and nothing tested it there. Three browser checks hold it now: it is
offered and nothing is asked of the device before it is pressed; pressing it reads `GET /api/graph/walk` once, for the device that the answer
names; and the journey does not change by it, because nothing of the walk is drawn into the journey. No page code is changed.

**Twelfth pass, 2026-12-30:** the request asks that the page "remain responsive under simultaneous ingestion", and nobody had measured
it. It is measured now, and no fault was found, so no page code is changed. The device in the measurement is made up and its lists are
full: 256 connections, 256 detections and 200 devices. With every answer all connections have carried more, 16 have ended and 16 begun,
and 8 detections are new.

| | The list | One trace, playing back |
|---|---|---|
| The page's working time for one answer | 5.6 ms on average, 7.9 at most | 7.8 ms on average, 29.9 at most |
| The same with the processor slowed six times | 28.8 ms, 39.7 at most | 38.1 ms, 54.2 at most, in several pieces |
| A piece of work that held the page for more than 50 ms | None, at both speeds | None, at both speeds |
| Longest gap between two frames | 17 ms, one frame | 17 ms, one frame |
| From a click to its result on the screen | 65 ms to open a row, 156 slowed | 31 ms to choose a step, 64 slowed |
| Memory after 0, 100, 200, 300 and 400 answers | 2.7, 2.9, 3.0, 3.0, 3.0 MB | 3.1, 3.7, 3.9, 3.9, 3.9 MB |
| Elements and listeners over those 400 answers | The same number throughout | The same number throughout |

The working time is all the page did from its question until 0.35 s after the answer, so the playing back is in it. The 400 answers
follow each other at once, where a device gives one in 10 s. Also then nothing held the page for more than 50 ms; the
longest gap between two frames was 17 ms, and 33 ms slowed.

What this does not say:

- **Nothing about the device.** The device is made up. What three answers every 10 s for each open page cost heqk belongs to the speed test
  on the CM5.
- **Not a slow tablet.** It is Chromium without a window on the build host. "Slowed six times" is the browser's own brake.
- **Not the live stream.** The made-up device has none. What the stream made the page do is in the thirteenth pass.

`os/mission-control/tests/ui/measure-trace.mjs` repeats the measurement. It is a record and not a gate, because a time limit fails on a
busy machine. What makes the cost small is held by 9 browser checks that do not depend on the clock
(`specs/follow-the-packet-full.mjs`): the list draws 50 rows of 512 and says so; a row that stays is moved and not drawn again; an open
trace keeps its boxes and the chosen step while its numbers change; and after 10 more answers the page has as many elements as before.
With two deliberate faults in the page (60 rows, and rows kept by their place), three of those checks failed.

**Thirteenth pass, 2026-12-30:** the twelfth pass left the live stream out, so it was read in the kernel source, and the page asked the
device far more often than it had to.

- heqk sends an `update` on the stream whenever its change counter has moved (`mcserve.rs`). The counter moves with every detection, and
  also with every score sample: once a second in `mcserve::run`, the loop that QEMU runs in CI, and on the 5 s heartbeat of the
  access-point loop in `main.rs`.
- Every `update` carries the device's newest five detections, new or not (`render_update`, `mcstate.rs`).
- The page's store took every `update` with detections as "something is new", and read `/api/detections` (up to 256 rows) and
  `/api/engines` again. Nine pages use that store, the home page among them. So each of them, while open, asked for both with every
  score sample, for as long as the device held one detection; and under attack with every detection, with nothing between two reads.

Now (`store/detectLive.ts`, `store/timing.ts`):

| The stream | Before | Now |
|---|---|---|
| Repeats what the list holds, 6 times in 6 s | The list and the engines read 6 times | The list not read; the engines at most every 5 s |
| Names a detection that the list does not hold | Read at once | Read at once, at most once a second |
| Speaks 12 times at once of new detections | 12 reads | 1 or 2 reads, and the newest is shown |
| Speaks while the list could not be read | Read again | Read again, at most once a second |

A detection is known by its number and its time, because a device that restarts numbers its records afresh. The engines are still read
when nothing is new, as often as the incident list, because they hold one count that no detection moves (Shield DNS). The trace page's
own reading every 10 s is unchanged.

What this does not say: what one such read costs heqk is not measured. That the page keeps to it on heqk itself is checked by CI for the
first time with this pass: the live spec counts, against heqk in QEMU, that in 6 s the list is read no more often than the stream names a
new detection, with two more allowed for the page's own reading and for one still on its way. On a stand-in that speaks once a second as
the kernel source does, that check failed with the old store (6 reads) and passes with the new one (0). Not on a CM5.

In that first run (#3388) heqk, which held detections, spoke 6 times in 6 s, as read in the source; none of the six named a new
detection, and the list was read 0 times. The run does not print what each event named, and the old store was not run against heqk.

Read after the pass: no other reader asks the device more often than every 5 s. The incident list, and the engines when nothing is new,
are read at most every 5 s while the stream speaks; the lists every 10 s or more slowly; the score comes with the stream itself.

**Fourteenth pass, 2026-12-31:** a ping, and the Observe page, where the trace of a connection starts. Read in the kernel source,
because QEMU lists no connection and no test here had a ping:

- The connection table keeps a ping under its identifier, where a TCP or UDP connection has the port of the sending device
  (`nat.rs`: `in_port`, "TCP/UDP src port, or ICMP echo id"). Only an echo request makes a row, and the row ends 30 s after the last one.
- A ping has no port, and the device sends 0 for both (`mcstate.rs`, `flow_row`; `nat.rs` leaves `dport` at 0).

| Where | Before | Now |
|---|---|---|
| Observe, a ping in the table and in its details | `icmp 10.99.0.7:0 → 192.0.2.53:0` | `icmp 10.99.0.7 → 192.0.2.53` |
| Observe, while it is live | Every reading, once in 10 s, drew all rows again, and a button that had the keyboard focus lost it | A reading changes the text of a row; the row and the focus stay |
| Trace of a ping, the destination | "one row for each port of the sending device", and "Port: —" | "one row for each ping identifier of the sending device, not for each address", and "None: a ping has no port" |
| Two records joined that have no port (a ping, or a rule that names none) | "Same device, destination and port" | "Same device and destination" |

The trace page already wrote no port for a ping in its list and its header. A row of Observe has a key of its own now, because two
lookups of one name in one second share an id there; they stay two rows.

What this does not say: a detection without a port is still joined to a ping to the same address, as Inferred and with "probably".
The protocol of a detection (K2) would decide it. Not tried on a device: only an access point lists connections, and QEMU is none.

**Fifteenth pass, 2026-12-31:** the Detect page, where the trace of a detection starts. Read in the page's own code, after the Observe
page had shown the fault:

- Detect reads its list again whenever the stream names a new detection, at most once a second (thirteenth pass). With each reading it
  drew all its cards anew, up to 60 of them.
- So on a device that keeps detecting, which is when an operator works on this page, a link that had the keyboard focus lost it with
  every new detection. "Follow the packet" is one of those links.
- The answer to "Was this right?" (ADR 0089 D6) takes two taps on a card. A new detection between the two threw the first away.

| Where | Before | Now |
|---|---|---|
| Detect, a new detection | Every card drawn again; a link that had the keyboard focus lost it | The new card is added on top; the others stay, and a reading changes only their text |
| Detect, "Was this right?" answered half | Thrown away by the next detection | Kept, and stored for its own detection |
| Detect, a label that is being changed | Closed by the next reading | Kept, unless the label itself has changed on the device |

A card is kept under the id of its detection (`store/rowKeys.ts`, which the Observe page uses too). heqk writes a label anew with every
answer, so the card passes a label on only when it has changed. `OwnerLabel.tsx` is not changed.

What this does not say: a card still moves down when a new one arrives, so a pointer that rests on a link can find another card under it;
the page does not hold the list still. The note "Stored on this device" still goes with the reading that brings the stored label; the
card then says what was marked, and when. Not tried on a device.

**Sixteenth pass, 2026-12-31:** a connection that the device refused. Until now the only blocked journey of a live device was a
detection with a drop. Read in the kernel source (`apcore.rs`, `lanaccess.rs`, `hal/src/lanaccess.rs`, `http.rs`):

- A device on the network is refused private networks upstream (RFC 1918, 169.254/16, IPv6 ULA) unless the owner or a signed policy
  opens them. The packet is dropped, and its sender is answered at once.
- Every refusal is recorded: one row for each device, destination, port and protocol, with the number of packets and the first and
  the last time. `GET /api/lan-access` lists the rows in `blocked`. Protect shows them; the trace page did not know them.
- The list is at most 32 rows, in memory. A full list gives up the row tried longest ago, an exception takes away the rows it
  covers, and a restart empties it.

| Where | Before | Now |
|---|---|---|
| The list of what can be followed | Connections and detections | Refusals too, as "Refusal", with where it was heading and how many packets |
| The journey of a refusal | None | Device, this gateway, the decision. Both steps are Observed: the device recorded them. It ends "Blocked here" |
| After the decision | None | Nothing is drawn: no destination, and no way back, because no record says that the answer to the sender was sent |
| A row the device no longer holds | None | Kept as it was shown, and marked as history |

What it says and does not say: the count is packets, not connections. A row has two times, of the first packet and of the last: the
way in carries the first and the decision the last. Both count back from this page's clock at the reading, because the device sends ages. The device was named by its address at the last try (the seventeenth pass changes that). The trace page
reads the list with every poll, once in 10 s and not while hidden: one more request. A list that cannot be read is said, and what was
shown stays. A device that does not report the list shows no refusal. The page changes no exception and offers none: that stays on
Protect. Not tried on a device: only an access point refuses and records, and QEMU is none.

**Seventeenth pass, 2026-12-31:** one name for a device, and the way from Protect to the journey. Found by reading the pages side by
side: My Network and Protect called a device by the first of label, announced name, host name, announced model and guessed model;
the trace page and Observe knew only label and host name. So a television that announces itself was "Living-room TV" on My Network
and an address on the trace page that My Network links to. Read in the kernel source (`mcstate.rs`, `devpolicy.rs`, `devid.rs`):
the label is the owner's name for the device, else the one in the signed device list; the other four are what the device sent or
what the gateway takes it for.

| Where | Before | Now |
|---|---|---|
| The name of a device on the trace page and on Observe | Label or host name, else the address | The same name as on My Network and Protect: `store/deviceNames.ts` holds the one order, and five places use it |
| A device's box on the trace page | The address | The address, and "Its name": what the name rests on. Only the owner's name is a decision; the others are said to be the device's own word, not checked, or a guess |
| The device of a refused connection | Looked up by its address at the last try, which another device can have by now | Looked up by its hardware address, which the row carries. If its address has changed, both are given: "Address at the last try" and "Address now" |
| The list narrowed to a device | A refusal stood under whoever has the old address now | It stands under the device that tried |
| Protect, a refused row | "3 times", and no way to the journey | "3 packets", as the device counts, and a link "Follow the packet" to the journey of that row |

What it says and does not say: any device can announce any name, so a name is no proof of what a device is; the trace page says
where each name comes from and checks none. A device that the list no longer knows is shown under the address it had, never under
the name of the device that has that address now. The evidence graph knows a device by its address only, so "Show linked
evidence" for a refusal still asks under the address at the last try, and what another device did under that address since
is not told apart there. The link on Protect is underlined, as the brand draws a link; other links inside text on these pages
are not, and this pass does not change them. Not tried on a device.

**Eighteenth pass, 2026-12-31:** a record is named after a device only when that device had the address then. Found while checking
whether Detect and the incident page name a device as the other pages do. They show the address and no name, so nothing is wrong
there. The trace page did more: it looked up who has the address now and put that name on the record. Read in the kernel source
(`dhcpd.rs`, `mcstate.rs`):

- An address belongs to one slot of the lease table, and a hardware address keeps its slot. A slot goes to another device only
  when a new lease is written, and that lease starts then. A lease row of the device list carries this start as `first_seen`.
- The lease table is not kept through a restart. Afterwards the addresses are given out anew, in the order in which the devices
  ask, without regard to the address a device had.
- The detections of before a restart are listed again, at their own times.

So after every restart of the gateway the list held detections whose address has gone to another device since, and the trace page
named each after that device. The same happens on a busy network when the lease of a device that left is given to a new one.

| Where | Before | Now |
|---|---|---|
| A detection or connection older than the lease of the device at its address | The name of that device | The address, and "Who had it then: Not known. The device that has this address now got it after this was recorded." |
| A detection or connection since the lease started | The name | The name, with what it rests on |
| The devices to choose from in the list | The name of the device that has the address now | The same: that is what the list offers |
| Rows of the device list that are no leases | Read by the address | The same: when the gateway first saw an address tells nothing |

What it says and does not say: "not known" is the whole answer. A detection carries an address and no hardware address, so no
record says which device it was; the same device can have had the address before the restart too, and the page cannot tell. A
refused connection carries the hardware address and is not touched by this. The rule is in `store/deviceNames.ts` (`holderAt`),
so another page that names the source of a record can use it; Detect, the incident page, the queue, Home and Intelligence show
the address only, and this pass does not change them. A hardware address on a detection would let every page name it rightly:
that is one more wish for the kernel request, not asked yet. Not tried on a device.

**Nineteenth pass, 2026-12-31:** two more places on the trace page took an address for one device over time, and the page's rule
is now the device's own. Found by looking, after the eighteenth pass, for every place that names a device by its address.

- **The device has this rule itself.** For the network history of a detection it names a device only when the lease began
  before the detection, "or the address has since gone to another device and the answer would show that device's history under
  this detection" (`mcstate.rs`, `explain_mac`, from K-NIR's review of #2941). So that card was right already. The device allows
  one second, because a lease's times are whole seconds (`explain_lease_covers`); the page's rule (`holderAt`) now allows the same.
- **Linked evidence.** For an address the device answers with the places and rules of every detection it keeps from that
  address, of any age and with no time on any (`path_parts`), and beside them the device that has the address now
  (`has_address`). The page wrote that device's name on the address, so "Telnet fired on new-phone" could be about another device.
- **Related records.** Two detections of one address were called "Same source", and a detection from the address of a refused
  connection "Same device", whatever their age.

| Where | Before | Now |
|---|---|---|
| Linked evidence: an address from which the page holds a detection older than the lease | The name of the device that has it now | The address, and under the list "10.99.0.7: the device that has this address now got it after the oldest detection from it, so these links can be another device's." |
| Linked evidence: every detection from the address is since the lease | The name | The same |
| Related: two detections of one address, the older one from before the lease | "Same source, destination and port." | "Same address, destination and port. Whether it was the same device is not known: the address got a new lease after the older record." |
| Related to a refused connection: a detection from before the lease | "Same device and destination." | "Same address and destination.", with the same sentence |
| Related to a refused connection: the refused device does not have that address now | "Same device and destination." | "Same address and destination. Whether it was the same device is not known: the device that was refused does not have this address now." |

What it does not do. The page judges by the detections it holds: the device keeps up to 256 and one answer can hold fewer, so
an older one that was not sent is not seen, and the linked evidence can then keep a name. The device's own link "has address"
stays in the list, because it is true of now. A connection and a detection are joined, as before, only when the connection was
there when the detection was made. An incident is the device's own grouping, one for each source address and of every kept
detection from it (`incident_of`), so after a restart one incident can hold the detections of two devices; the page does not
change what the device groups. Not tried on a device.

**Twentieth pass, 2026-12-31:** a detection is joined to the connection of the frame that raised it. The kernel side built K2
(#3441): a detection carries `proto`, and `src_port` "when it is about the sender". The ninth pass waited with both until
the source could be read. Read now, in `events.rs`, `packet.rs`, `mcstate.rs` and `nat.rs`:

- **Protocol and port are those of one frame,** the one being classified when the rule fired (`set_flow`, in
  `classify_tiers_n`). A rule that names another destination than the frame's says no connection (`set_ctx` clears it), and a
  record listed again after a restart has neither. A missing key is not said.
- **The source port is written only for the sender of that frame,** and only for TCP and UDP whose ports could be read
  (`push_hit`, `has_l4_ports`). So TCP or UDP with no port means that the record is about another address than the sender's,
  or that the ports could not be read.
- **A row of the connection table is one for each port of a device,** and shows the first place that port sent to
  (`lookup_or_alloc`; `for_each_flow`, `remotes[0]`). So address, protocol and source port find one row, and its destination
  has to be compared.

| The detection says | Before | Now |
|---|---|---|
| Protocol and source port | Joined to the connection closest in time among those to the same address and port: with three, often another one | The row of that port and protocol, when it shows the same destination and began before the detection: "A connection with the same protocol, addresses and ports is in the connection table." |
| The same, and the port's row shows another destination | Joined to another connection to the same place, or to none | No join: "The connection table has a row for the same port of the device, with another destination: a row is one for each port of a device and shows the first place that port sent to." |
| TCP or UDP, and no source port | Joined as in the first row | No join: "It names the protocol and no source port, so the page cannot tell which connection it was." |
| A ping, or another protocol without ports | Joined to any row to that address without a port, a ping or not | A ping to a ping: "A ping from the same device to the same address is in the connection table." |
| Nothing | By address and port, the closest in time | The same |

The join stays the page's own: Inferred, drawn dashed, with "probably", and nothing after it is called observed. The device
gives a detection no number of its connection, so the sentence still ends "The device does not say that it is the same
traffic." What the record says itself is shown as its own: the header has the protocol without "if it is the same connection"
and the source with its port, and the detection's box has "Protocol" and "Source port". The list of what to follow can be
narrowed by protocol for a detection that names one.

Two more answers of the same change on the kernel side:

- `/api/graph/explain` says `mac` beside `device`. A device that is named and has no number in the graph was read as "The
  device cannot tell which device on this network this was". The card now shows the device's own sentence for it ("no network
  history kept for this period"), and the first sentence only when `mac` is null.
- A rule whose source is no address now answers with the rule alone, and no longer with an address that does not exist (K8
  part 3). By the source such a rule never links an address, so the page goes on offering no linked evidence from a detection
  that names no address: there is none to show. The request said the page would ask again; reading the source showed that it
  need not.

`truncated` and `now_s`, which the page reads since the ninth pass, are now pinned to the lines that write them.

What it does not do. It does not read `GET /api/graph/users` (who else at home used an address or its name): the kernel side
built that into the network history card in a pull request of its own (#3449), and the trace page shows that card. The detection's
number of its connection (a flow id) is not in the answer, so no join here can be more than Inferred. Not tried on a device:
only an access point lists connections, and QEMU is none, so the join is tested with mocked answers.

**Twenty-first pass, 2027-01-01:** the two pages that lead to the trace page name a device by the trace page's rule. Detect and
the incident page showed an address and nothing else, while the trace page, My Network and Shield had the device's name. Read in `mcstate.rs` first:

- An incident is every detection that the device keeps from one address, whatever its age (`incident_of`). After a restart the
  addresses are given out anew and the older detections are listed again, so one incident can hold records of two devices.
- Its time is that of the newest detection (`render_incident`), so it moves with each new one.
- `evidence` counts its detections, and `related_events` names the newest ten. The list of detections says how many rows it
  wrote and no total, and it can come cut (`render_detections`).

| Where | Before | Now |
|---|---|---|
| Detect, a card | `10.99.0.7 → 203.0.113.9:23` | `laptop · 10.99.0.7 → 203.0.113.9:23` when the device had the address at the time of the detection. The address alone for a detection older than the lease, for a source on the internet and where no row has a name |
| The incident page, header and Case card | `10.99.0.7` | `laptop · 10.99.0.7`, only when the lease of the address covers the oldest detection of the incident |
| An incident with a detection from before the lease | Nothing said | The address alone, and "Whether all of these were one device is not known: the address got a new lease after the oldest of them." |
| The page holds fewer detections than the device counts for the incident | Nothing said | The address alone, and nothing about a new lease: the oldest is not known to the page |
| The incident's time | "opened 19:02", and it moved with every new detection | "newest detection at 19:02" for a heqk incident |

The address always stays beside the name: any device can send any name, and the address is what the gateway itself saw. The
name is the one of `store/deviceNames.ts`, written as text. Both pages read `/api/devices` once when they open, the list alone.
Detect reads it again when a newer detection has come, at most every 30 s, so a device that joined later gets its name, also
when its detection is the first one the page shows. A list that could not be read takes no name away.

What it does not do. The incident queue, Home, the timeline and Observe's list of detections still show the address alone.
Shield has a function of its own with the same words, left as it is. A device that uses IPv6 only is still "Device" and its
hardware address. Not tried on a device.

**Twenty-second pass, 2027-01-01:** the lists that lead to Detect and to an incident name a device by the same rule, and the
live spec has a part for a device that has clients. Read in `mcstate.rs` first: a row of the incident list has no number of
its detections as a field. heqk writes it at the end of the title, "… from 10.99.0.7 (3 detections)", into 96 bytes
(`render_incidents`), so a long rule text can cut it off.

| Where | Before | Now |
|---|---|---|
| The incident queue, a row and the opened incident | `10.99.0.7 · open` | `laptop · 10.99.0.7 · open`, only when the lease of the address covers the oldest detection of the incident |
| The timeline and Home, the line of an incident | `10.99.0.7 · Medium priority · open` | The same rule, by the incident's oldest detection |
| The timeline and Home, the line of a detection | `10.99.0.7 → 203.0.113.9:23` | `laptop · 10.99.0.7 → 203.0.113.9:23` when the device had the address at the time of that detection |
| Observe, a detection | `10.99.0.7` | `laptop · 10.99.0.7`, by the time of that detection |
| A title without the number, or fewer detections held than it counts | | A lease names nobody. A row that is no lease is read as before |
| The field of the queue and of the timeline | Found an incident by title or address | Finds it by the name that the row shows too |

One function decides it for a row of the list (`incidentRowSource`), from the detections that the page holds and the number
in the title. The opened incident has the number as a field (`evidence`), as the incident page does. The timeline and Home
take their lines from one store (`story.ts`), so one change covers both, and the timeline's export has the name in its
detail column.

What it costs a device. The queue did not read the device list or hold the detections before. Now it reads the device list
once when it opens, and the detections once when the queue has an incident. Both are read again only when the queue has
changed (a title changes with every new detection), the device list at most every 30 s. A queue that is read again with
nothing new in it causes no other request. Home, the landing page and the timeline held the device list and the detections
already; they now read the device list again when a newer detection has come, at most every 30 s, as Detect does, so that a
newer record does not get the name of a device that had the address before. The rule is one function now
(`obsLive.devicesFollow`), which Detect, the story and the queue use. Observe reads its lists every 10 s as before.

The live spec (`tests/ui/specs/live/follow-the-packet.mjs`) has a last part, `withClients`, which the kernel side asked for:
it has the CM5 and runs the spec there. The part checks the page against the answers that the device gave to the page's own
requests, and it only reads:

- a detection whose frame names a protocol and a source port is joined to the listed connection of that port, and the join
  is marked as the page's own conclusion;
- a detection from an address whose device has a name: Detect, the trace page and the incident page show the name only as
  far as the lease of the address covers the record;
- the newest listed connection opens with its steps and how it ended, and the newest refused one ends at the decision with
  two recorded steps.

Where the device has nothing of a kind, the part is reported as not on this device (since the twenty-third pass counted
apart, never as passed), and what the page shows without it is checked. That is every part in QEMU, which gives out no
leases, lists no connections and refuses none.

What it does not do. Mission Control's landing page (`/mission`) shows an incident by the title that the device wrote, with
the address alone. Observe's rows of connections and of name lookups show the address alone. The live part has run here
against made-up answers only: five made-up devices, among them one like QEMU. Not tried on a device.

**Twenty-third pass, 2027-01-01:** a part of the live spec that a device lacks is no longer a passed line. The software
factory asked for that on the day the part was written, and gave the runner `t.notHere` for it (#3484). Such a part is
counted apart ("4 not on this device" in QEMU) and never as passed. In a run with `UI_NEEDS_ALL=1`, which the kernel side
uses on the CM5, it fails, so a run on hardware without clients cannot be taken for a proof.

One line of the twenty-second pass passed without having looked: a connection that ended between two readings. It is gone.
The join is now looked for up to three times, and when it is not found the part is not on this device.

What the page shows without a part is still checked, in lines of their own. With no matching connection listed, the newest
detection that names a protocol and a source port is opened, and the page must join none. With no name to give, the card
of a detection starts with its address. With no connection or no refusal listed by the device, the page's list shows none.
Only the live spec changed; no page code.

**Twenty-fourth pass, 2027-01-01: after the first run on a CM5, by the kernel side.** The kernel side ran the live spec
from `main` on its test CM5 with two Wi-Fi clients and `UI_NEEDS_ALL=1`. Its own machines made the traffic: the attack on
port 4444 from the internet side, 240 open connections, and a refused try to reach the home network. By its report 18 of
19 checks passed: the blocked attack with its two steps, the evidence graph, the network history, the live stream, the
device's name in Detect, on the trace page and on the incident, a listed connection and a refused connection; and the page
sent nothing but reads. The one that did not pass was not there to be seen: no alert had its connection still in the
list. The log is the kernel side's and was not read here.

Before that count the kernel side had to mend the spec's first check in its own copy. The fault was the spec's, not the
page's. The spec took every notice in the look of the sample-data notice for demo data. A device that is reached by its
management address says "This address is not on the device certificate" in that look, so the check failed on a correct
page. Two more notices have the look: a signed device list that was refused, and settings that were switched back. The
rule is now the trace page's own DEMO DATA notice or the shell's "Sample data" notice, and nothing else. Both live specs
share it (`notOwnData`); the device spec had the same fault for each of its 28 routes. A spec with made-up answers holds
the rule (`own-data-notices.mjs`): a device that shows all three notices, the same device with a demo journey asked for,
and no device.

The same pull request has one word for the Wi-Fi channel card, which is not part of this page. The kernel side keeps a
channel that the owner chose, with the reason `owner_channel`, and asked for the word: "you chose this channel". The
kernel sends that reason since #3521, of the same evening; by the kernel side's note it is tested on the host and was
not provoked on a device. Two Wi-Fi forms of Mission Control had signed the channel of the moment as the owner's choice.
Since #3523 they start from Auto, so the word is said only of a channel that the owner chose.

**Changed outside the new files:** `obsLive.refetch` takes an optional row limit (default as before) and
`detectLive` exports its read. Since the thirteenth pass `detectLive` reads the list for the stream only when the stream names something
new, for every page that uses it, and `timing.ts` has the function that tells. Since the fourteenth pass the Observe page writes no port
for a ping and keeps its rows through a reading. Since the fifteenth the Detect page keeps its cards through a reading, with
`store/rowKeys.ts`, which is new. Since the sixteenth the trace page reads `/api/lan-access`, which Protect read before it. Since the
seventeenth My Network, Observe, the story and Protect's card of refused connections take the name of a device from
`store/deviceNames.ts`, that card counts packets and links to the journey, and `store/routes.ts` holds the id of a refusal. Since the
twenty-first Detect and the incident page read `/api/devices` (`obsLive.readDevices`, the list alone) and take a device's name from
`store/deviceNames.ts`, and the Case card takes its asset from the page. Since the twenty-second the incident queue, the story
(Home and the timeline) and Observe's detections take it from there too, the queue reads `/api/devices` and `/api/detections`
as said above, and Detect's rule for reading the device list again is `obsLive.devicesFollow`. No API, ontology, kernel or `os/neuro` change.

**Checks run on 2026-12-29 and 2026-12-30**

| Check | First pass (#3312) | Second pass (#3316) | Third pass, the brand review (#3325) | Fourth pass, 2026-12-30 |
|---|---|---|---|---|
| Unit tests | 102 passed | 111 passed | 111 passed | 118 passed |
| Browser suite, sample data and mocked device answers | 630 passed in CI | 662 passed in CI | 676 passed in CI | 709 passed in CI |
| heqk in QEMU with a real browser (gate g3) | Passed in CI, 14 live checks. None of them opened this page | Passed in CI, 22 live checks, 8 of them on this page. The evidence graph answered in 55 ms in QEMU, which is not a CM5 number | Passed in CI, 22 live checks, 8 of them on this page. The evidence graph answered in 56 ms in QEMU, which is not a CM5 number | Passed in CI, 22 live checks, 8 of them on this page. The evidence graph answered in 54 ms in QEMU, which is not a CM5 number |
| Type check, brand lint, licence headers, release check, shipping guard | Passed | Passed | Passed | Passed |

Fifth pass (#3346): 752 browser checks and 23 live checks passed in CI, 9 of the live ones on this page. On heqk in QEMU the card answered that
nothing was looked up, which is right there: the attacker is not a device of the network.

Sixth pass (#3351): 753 browser checks and 23 live checks passed in CI.

Seventh pass (#3354): 758 browser checks and 23 live checks passed in CI. Eighth pass (#3357): 760 and 23. Ninth pass (#3362): 764 and 23. Tenth pass (#3369): 773 and 23, on the second run: in the first, one check of the home page failed, which looks for the heading once, 0.9 s after the page loads, and loads none of the files of that pass.

Eleventh pass (#3375): 777 browser checks and 23 live checks passed in CI, on the first run.

Twelfth pass (#3378): 786 browser checks and 23 live checks passed in CI, on the first run. Before that, on the build host, the new spec
alone passed 16 times of 16, eight of them at once.

Thirteenth pass (#3388): 790 browser checks and 24 live checks passed in CI, on the first run.

Fourteenth pass (#3401): 802 browser checks and 24 live checks passed in CI, on the first run. Its new spec has 11 checks, and 5 of
them fail against the code before.

Fifteenth pass (#3404): 817 browser checks and 24 live checks passed in CI, on the first run.
Its new spec has 15 checks. Against the code before, 3 of them fail and the spec then stops, because the reasons it wants to press are
gone. Alone it passed 16 times of 16, four at once.

Sixteenth pass (#3418): 875 browser checks and 25 live checks passed in CI, on the first run. One of the live checks is new: heqk
itself answered with its list of refused connections, which in QEMU has no rows.
Its new spec has 21 checks. Against the code before, which lists no refusal, its first 3 checks fail and it then stops.

Seventeenth pass (#3422): 884 browser checks and 25 live checks passed in CI, on the first run.
The spec of the sixteenth pass has 9 more checks, 30 in all. Against the code before, 7 of the 9 fail, among them that a refusal
stood under the device that has the old address now, and the spec then stops at the link that is not there.

**Not caught by these checks:** a unit test of the sixteenth pass passes a filter called `only`, and the factory's rule against
skipped tests read that as a test that is not run. The rule's own self-test failed from then on, in every pull request that touches
`tools/`; the pull requests of this page touch none, so theirs stayed green. Another session found it. The factory corrected the
rule in #3424, and since then a pull request that changes a unit test of Mission Control runs that self-test itself.

Eighteenth pass (#3433): 916 browser checks and 25 live checks passed in CI, on the first run. The new spec
`follow-the-packet-earlier` has 8 checks on a made-up device. Against the code before, 3 of the 8 fail: the older detection
stood under the name of the device that has the address now, in the list and in the device's box, and the page did not say that
it is not known who had the address.

Nineteenth pass (#3443): 924 browser checks and 25 live checks passed in CI, on the first run. The spec of the eighteenth pass
has 6 more checks, 14 in all. Against the code before, 4 of the 6 fail: a detection from before the lease was called the same
source, and the linked evidence put the name of the device that has the address now on links from before its lease, without a
word about it. Alone the spec passed 8 times of 8, four at once.

Twentieth pass (#3452): 964 browser checks and 25 live checks passed in CI, on the first run. 158 unit tests passed; the two
new ones read lines of the kernel side's change (#3441). The new spec `follow-the-packet-frame.mjs` has 9 checks. Against the code before,
6 of the 9 fail: the detection was joined to the connection that began last and not to the one of its port, a detection with
TCP and no port was joined all the same, and the record's protocol and port were not shown. Alone the spec passed 8 times of
8, four at once.

Twenty-first pass (#3463): 1,022 browser checks and 25 live checks passed in CI, on the first run. 162 unit tests passed. The
new spec `device-names-on-records.mjs` has 18 checks. Against the code before, 10 of the 18 fail: no card and no incident had
a name, the device list was not read, the incident's time was called "opened", and nothing was said about a new lease. Alone
the spec passed 8 times of 8, four at once.

Twenty-second pass, on the build host before its pull request: 1,131 browser checks passed; 10 more need a Python package
that is missing there and run in CI. 166 unit tests passed; the new one reads three lines of `mcstate.rs`. The new spec
`device-names-in-lists.mjs` has 22 checks. Against the code before, 13 of the 22 fail: no row of the queue, no line of the timeline or of Home and no detection on Observe had a name, no field found one, and the queue read neither list. Alone the spec passed 8 times of 8, four at once. The
live spec's new part cannot run here, because the build host has no heqk to sign in to. It ran against made-up answers of
five devices: an access point with clients (7 lines checked against the answers), one like QEMU (5 lines, four of them "not on
this device"), a lease newer than the detection, a lease between two detections of one incident, and an incident with more
detections than the page holds. All passed. In CI the whole live spec runs against heqk in QEMU.

Twenty-second pass (#3485): 1,143 browser checks and 30 live checks passed in CI, on the first run. It was the first run of
the new part against heqk. Of its 5 lines one had something to look at: all 4 detections named a protocol and a source
port. The other four said "not on this device": 0 connections listed, 2 devices and none with a lease, no refusal. So the
three parts have still met no real client.

Twenty-third pass, on the build host before its pull request: 1,150 browser checks passed; 10 more need a Python
package that is missing there and run in CI. 169 unit tests passed. Only the live spec changed, so the embedded page has the
same size. The part ran against made-up answers of six devices, each with and without `UI_NEEDS_ALL=1`. The access point
and the three lease cases pass 8 of 8 both ways. The one like QEMU has 6 passed and 4 not on this device, and with the
switch those 4 fail. One whose connection ends between two readings has 7 passed and 2 not on this device, and with the
switch those 2 fail. Against heqk in QEMU the whole live spec is expected to print 30 passed and 4 not on this device.
In CI (#3496) it printed exactly that, and 1,162 browser checks passed.

Twenty-fourth pass, on the build host before its pull request: 1,229 browser checks passed; 10 more need a Python
package that is missing there and run in CI. 186 unit tests passed. The embedded page grows by 17 bytes, compressed: the
one word. The live spec's first check ran against a made-up device that is reached by an address not on its certificate:
it passes as mended, and fails with the rule as it was. The new spec passes 9 of 9, and 2 of its checks fail with the rule
as it was. The live specs themselves run against heqk in CI, and on a CM5 by the kernel side. In CI (#3518) 1,241 browser
checks passed, and the live specs printed 30 passed and 4 not on this device.

The live spec passes, 10 of 10, on a stand-in that answers and speaks like the kernel source; CI runs it against heqk on a pull request. No check here or in
CI has a graph that holds a connection or a question: QEMU feeds it none. So the rows of the sixth, seventh and eighth pass, and the reading of
`feed.since_s`, are tested with mocked answers only. That `/api/graph` carries `feed.since_s` on heqk is checked by the kernel's own test
(`mc-e2e.sh`). The two readers of the ninth pass are tested against answers written from the kernel side's description, not against its code.

The first four passes together add 29,196 bytes to the embedded page, compressed; the fourth is 2,730 of them, the fifth adds 80, the sixth 117, the seventh 426, the eighth 162, the ninth 73 and the tenth 187. The eleventh and the twelfth change no page code; the thirteenth adds 103, the fourteenth 221, the fifteenth 241, the sixteenth 1,137, the seventeenth 451, the eighteenth 162, the nineteenth 381, the twentieth 392 and the twenty-first 395. The twenty-second makes it 97 bytes smaller: the code is 566 bytes longer before compression, and Detect's rule moved into the store that three pages share. The size of the shipping image with them has not been
measured here; the kernel build in CI checks it against its limit. **On a CM5 the trace page has been tried once, by the kernel side, on 2027-01-01** (its test CM5 with two Wi-Fi clients): by its report 18 of 19 live checks passed, and the one that did not was a part that was not there to be seen. No check of this page's own ran on hardware, and the run with the mended spec is not in yet. The network
history card has, on the incident page, by HomePods: it answered on five of five incidents (#3343).

**Open**

1. The kernel request: K1, K3, K4 and K5 wait for one speed test on a CM5, with no date, and parts 1, 2 and 4 of K8 need a design on the
   kernel side. K2, `truncated`, `now_s` and part 3 of K8 are built there (#3441) and read by the twentieth pass. K7,
   `GET /api/graph/users`, is built there too, and the network history card reads it (#3449).
2. The trace page on a CM5 with the mended spec: by the kernel side, in its own checks. Its first run did not see one
   part: an alert whose connection is still in the list.
3. Mission Control's landing page shows an incident by the title that the device wrote, and Observe's rows of connections
   and of name lookups show an address, without the device's name.

Decided by the brand rules, and open to change by the operator: a block is grey (the request asked for red), and demo data
carries both "DEMO DATA" and "simulated data".
