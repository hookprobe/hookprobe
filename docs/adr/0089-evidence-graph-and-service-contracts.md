<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0089 — One evidence graph with stated evidence classes, and service contracts in the supervisor

**Status:** ✅ **Accepted by the operator 2026-12-17** (proposed the same day, #2588), with **Amendment A1
(below): ✅ Accepted by the operator 2026-12-17** (#2602, #2609), which corrects D3 as HomePods asked and
adjusts one line of D1, and **Amendment A2 (below): ✅ Accepted by the operator 2026-12-20** (proposed in #2664),
which replaces D5's table with the measured form the operator chose that day (form A) and raises D5's budget to
1,152 KiB. The acceptance is in force when the operator merges the change that carries this
line. **Scope of acceptance:** D1 to D10 as amended by A1, and open item 6 (the bench work on KN-1 to KN-4
and KN-7 continues). Not decided by it: the budget's numbers until they are measured (D5), the list of label
reasons (open item 3) and the D3FEND naming question (open item 4). It authorises nothing in the shipping
image: D10's rule stands, bench-gated until the REL-05 soak. It follows two pieces of evidence, both merged the same day: the K-NIR research report
([`docs/research/knir-kernel-network-graph-2026-12-17.md`](../research/knir-kernel-network-graph-2026-12-17.md),
#2580) and HomePods' answer to it
([`docs/research/knir-homepods-response-2026-12-17.md`](../research/knir-homepods-response-2026-12-17.md),
#2584). It changes no code. `os/kernel/**` is HomePods'; the kernel work it describes is requests KN-1 to
KN-8 of the report as HomePods answered them. It extends [ADR 0023](0023-enforcement-separation.md),
[ADR 0053](0053-operator-write-actions-on-device.md) and
[ADR 0071](0071-heqk-conductor-directed-execution.md); it replaces none. It leaves
[ADR 0048](0048-RESERVED.md) reserved (D9).

## Context

Two gaps have the same shape.

**The supervisor heals components and does not know what depends on what.** It restarts, escalates and
journals (`os/kernel/hal/src/superv.rs`); 1,000 fault injections left none unrecovered. But its table has no
dependency field, and its probes are an echo through the call path: they prove a server and its pages
work, not that a DNS query gets an answer. A server whose upstream is broken would be restarted for a
fault that is not its own.

**The security loop has a reflex and senses, and nothing that joins them.** HomePods' assessment: the
reflex is real and proven on metal; sensing is broad; fusion across sources, a typed target for a model's
claim, a place for an owner's label and a record of outcomes are all missing. Every missing row needs
"typed nodes and edges that say how each fact is known".

The research adds three constraints. No surveyed system (QNX, MINIX 3, seL4, Erlang/OTP, Fuchsia) uses a
graph engine for dependency-aware recovery; a static table does it. Whole-graph learned detectors need
server-class memory and were evaded completely in one study, while walking typed edges from an alert works
and is cheap. And in TLS 1.3 and QUIC a passive gateway never sees the server's certificate.

## Decision

### D1. One graph

The evidence graph heqk serves at `/api/evidence/graph` is the only graph. Recovery records, behaviour
deviations, application identities, model explanations and owner labels become nodes and edges in it. No
second store is created for self-healing, for Neuro or for the Conductor.

Vocabulary, version 1, a closed set. Adding a kind is an amendment to this ADR.

| Node kinds | |
|---|---|
| Existing | device, detection, incident, flow, DNS query, report |
| Added | name (a registered domain), destination (address and port), application identity, behaviour deviation, component (a supervisor row), recovery, explanation, label, proposal |

| Edge kind | From → to | Class it is written with |
|---|---|---|
| includes | incident → detection | Observed (exists) |
| targets | detection → destination | Observed (exists) |
| asked | device → name | Observed |
| answered | name → destination | Observed |
| connected | device → destination (SNI, ALPN, JA4 where seen) | Observed |
| identified as | flow → application identity | Inferred |
| deviated | device → behaviour deviation | Inferred |
| needs | component → component | Declared |
| caused by | recovery → component | Observed |
| restored | recovery → component | Verified |
| rests on | explanation / identity / proposal → any edge | Inferred |
| labelled | owner → detection / incident / identity | Declared |
| held / returned | outcome of an action → detection | Observed |

Names for node kinds follow MITRE D3FEND's artifact classes where one fits, and technique labels are
ATT&CK ids. Storage is the device's own format; STIX and OCSF are export formats only.

### D2. Every edge says how it is known

Each edge carries an **evidence class** and a **confidence** (`u8`, the STIX 2.1 scale of 0 to 100).

| Class | Meaning | Who may write it |
|---|---|---|
| `Declared` | a signed manifest or the owner says so | the build (the supervisor's table), or the owner's capability |
| `Observed` | the data plane or the supervisor saw it | the kernel |
| `Verified` | a signature or a probe confirmed it | the kernel |
| `Inferred` | a rule or a model concluded it | any EL0 server; must name the edges it rests on |

Rules:

1. **The class comes from the writer's capability, never from the record.** A server that may write
   `Inferred` cannot produce an `Observed` edge by setting a field. This is the defence against a poisoned
   graph and against prompt injection through evidence.
2. **No promotion in place.** An `Inferred` edge is never rewritten as `Verified`. A new edge is written
   beside it, and both stay.
3. **An `Inferred` edge never opens an incident, raises an alert or a notification, feeds `decide()` or
   changes Qsecbit.** It may raise the rank of an incident a detection opened. This is the temporal
   engine's contract (`docs/research/neuro/20_TEMPORAL_EVIDENCE_CONTRACT.md`) made general.
4. **Confidence in an analytic and confidence in a fact are separate fields** when both exist.

*(2026-12-22, operator: for the edges of the graph tables of Amendment A2, the class is stored per edge and
the confidence is not. It is a fixed value per edge kind, added by the kernel where the edge is served. See
the KN-5 row of the state table.)*

### D3. Service contracts in the supervisor

The supervisor's table gains, per row (KN-1 to KN-3, as accepted by HomePods):

- `needs`: the rows it cannot work without, checked acyclic by a `const fn` when the kernel is built.
- a **service-level probe** beside the existing echo, with a deadline. Pilot: `el0-lansvc` (a LAN DNS
  query is answered, from cache or upstream) and `el0-tlshost` (a local ClientHello gets a ServerHello).
- a **verify** step: what must hold after a rung before the journal says `Recovered`.

Two rules:

1. **Before acting on a failed probe, probe what the row needs.** If a needed row fails its own probe, the
   dependent is journaled `Blocked` with that row as `cause`, and no rung is spent on it.
2. **The WAN path and detection enter the table as probe-only rows.** Other rows may need them and be
   blocked by them. The supervisor never restarts them; their own failure handling stays where it is.

There is one recovery mechanism, the existing ladder. Failure kinds remain labels for diagnosis.
A reboot stays a privilege of rows marked `critical`.

### D4. Who owns what

- **The kernel (HomePods)** owns the record formats, the capability that writes each evidence class, the
  supervisor's table and the routes Mission Control reads.
- **Neuro / the Conductor** owns the EL0 graph server and its queries.
- Mission Control reads the graph only through the kernel's routes.

The graph server is a supervised component like any other: budgeted, restartable, and `Degrade` when
exhausted. **Nothing in the reflex or in the supervisor depends on it.** If it is down, the device
enforces and heals as it does today and the incident view says the graph is unavailable.

### D5. A budget before a schema

The graph server's RAM on the CM5 is proposed at **1 MiB**, fixed tables, no allocation:

| Table | Entries | Bytes each | Total |
|---|---|---|---|
| Nodes (kind, class, a 64-bit id, first and last seen) | 8,192 | 16 | 128 KiB |
| Names (registered domains; the same 64 bytes as `dnslog::NAME_MAX`) | 2,048 | 64 | 128 KiB |
| Edges (two node indexes, kind, class, confidence, first seen, last-seen delta, count) | 40,960 | 16 | 640 KiB |
| Skeleton: edges an incident reaches, kept after the window evicts them | 4,096 | 16 | 64 KiB |
| Headroom | | | 64 KiB |

A repeated edge of the same kind between the same nodes updates its count and last-seen time instead of
adding an entry. Eviction is oldest first, except the skeleton.

These numbers are a proposal, not a measurement. **The schema is not frozen until a replay shows the
window they give.** The test is the temporal engine's: replay UNSW-IoTraffic (27 devices, six months)
through the tables and against an unbounded reference, and report the retention window in days, the share
of walks from a detection that equal the reference, and the evictions. Target for acceptance: seven days
for 64 devices with every walk from an open incident complete. If 1 MiB does not give that, the operator
chooses between a larger budget and a shorter window with the measured figures in front of them. What is
persisted to the data volume is the skeleton only, and is sized in the same measurement.

### D6. Labels and outcomes are the learning record

An owner's judgement is one edge kind, `labelled`, class `Declared`, written only with the owner's
capability under ADR 0053's rules (session, CSRF token, audit ring). It carries a verdict (right, wrong,
unsure) and a **reason from a closed list** (for example: my own device, expected service, test traffic,
really an attack, other). No free text is stored on the device: text an owner types would reach a model's
context and is an injection path.

Outcomes (`held`, `returned`, `restored`) are written by the kernel. Together, labels and outcomes are the
input ADR 0014 requires for any improvement. **Nothing on the device trains on them.** They leave the
device only by an export the owner starts, and come back only as signed packs.

### D7. Application identity is passive; certificates are enrichment

1. An application identity is a record built from five signals a passive gateway has: the device, the name
   it asked, SNI, the offered ALPN and JA4, and the destination. It carries a confidence and the list of
   signals that were present. "Hidden by ECH" and "name not seen (DoH or a fixed address)" are honest
   values, not failures.
2. A QUIC Initial decoder is added beside `tlshello.rs` in the same fuzzed, allocation-free form (KN-7).
3. Certificates are never assumed. Reading them on TLS 1.2, or fetching them by a rate-limited probe from
   an EL0 server, is KN-8 and waits until the identity record has been shown useful without them.
4. **No TLS interception by default**, and none is designed here.
5. **Only the BSD-licensed JA4 is implemented.** JA4S, JA4X, JA4H and JA4T are under the FoxIO License
   1.1 (non-commercial, patent pending) and are not implemented without a licence from FoxIO. A SHA-256 of
   a certificate or of its public key is used where a fingerprint of the server side is wanted.
6. Answering HTTPS-record queries with no data, which stops browsers using ECH on this network, is an
   owner's option in Shield, **off by default**, shown with its cost (no HTTP/3 discovery, less privacy
   from the network operator, who is the owner).

An identity is `Inferred`. Blocking by identity is an owner's rule, never a default (ADR 0023).

*(2026-12-25, measured: [`knir-app-identity-results-2026-12-25.md`](../research/knir-app-identity-results-2026-12-25.md).
With the name hidden, the DNS join the graph already does names 96 % of connections; the fingerprint, the
remembered address and the device add 3 connections in 15,819. The fingerprint alone is right in 46 %.
No identity record is built on the fingerprint. With DNS hidden too, an earlier `answered` edge to the
same address is right in 92 % of the 71 % it covers: a hint Mission Control can read from the table, not
a new record. Spent 2016 data; KN-8 keeps waiting.)*

### D8. Reasoning proposes through one record

A model's explanation is an `explanation` node with `rests on` edges. A proposed action, whether against a
threat or as a change to a supervisor row's contract, is one HQPROP1 record
(`docs/research/neuro/29_POLICY_COMPILER_SPEC.md`, `docs/design/heqk-neuro-integration.md` §7): signed,
expiring, tightening only, applied only by the owner's authorisation. No planner is in the loop that
detects, decides and restarts. A proposal to *loosen* a recovery contract (a longer deadline, a removed
dependency) is not tightening and so cannot be an HQPROP1 record; it is a change to the table in a pull
request.

### D9. This ADR and ADR 0048

0089 takes the graph's vocabulary and the evidence classes. 0048 stays reserved for the per-device
behaviour profile (BOI / Behavioural Genome), which would consume this vocabulary: a profile is a node
kind, a deviation from it is an `Inferred` edge. They are not merged: 0048 carries questions this ADR does
not (three temporal layers, prediction, a privacy stance) and its adversarial review is not answered here.

### D10. Order and gates

1. **KN-1 to KN-4** together, behind a bench feature. Until the REL-05 soak the CM5 shipping payload stays
   byte-identical to `main`, and each pull request carries the shipping payload hash.
2. **KN-7** (QUIC) beside them; it is independent.
3. **The D5 measurement**, on the build host. It needs no kernel change.
4. **KN-5** (class and confidence in the served JSON), then **KN-6** (a new fixed record, or a join of
   `dnslog` and the flow table; the Neuro records carry a hash and no name, so they are not enough).
5. **KN-8** only on evidence.

Gates, QEMU first (`os/kernel/validate.sh`), then in the next metal batch:

- for each `needs` edge: break the needed row; the dependent is `Blocked`, is not restarted, and returns
  with no rung once the cause recovers;
- detection coverage: a fault with the row's own probe disabled is found by a dependent's probe;
- two faults on one chain;
- the service-level probes fit the access-point loop's budget (longest pass 3.9 ms on the bench), measured
  before they ship;
- the 1,000-injection campaign still leaves none unrecovered, and the ADR 0023 separation matrix is
  unchanged;
- an old warm-reset snapshot is read as "no cause" (the record grows from 1,616 to 1,680 bytes of 2,048);
- no test produces an alert, a notification or an enforcement action from an `Inferred` edge;
- a server with only the `Inferred` capability cannot write any other class.

## Consequences

- A broken upstream stops causing restarts of healthy servers, and the recovery history says why a
  service was down, not only that it was restarted.
- "How do we know this?" has an answer on every edge the incident view shows, including when the answer
  is "a model concluded it".
- An owner's correction becomes data, without any learning on the device.
- The product says which flows it cannot name and why. The incumbents' application control assumes
  decryption; this does not.
- The cost: about 1 MiB of RAM, one more EL0 server to supervise, a vocabulary to keep closed, and a
  measurement before the schema.
- Not covered: federation between devices, a manifest compiler, failure prediction, and certificate
  validation. Each needs its own decision.

## Open (operator decisions)

**State after the acceptance of 2026-12-17:** items 1, 5 and 6 are closed (accepted as written; ownership as
D4; the bench work continues). Item 2 is accepted as the numbers to measure against and stays open until
the measurement exists (A1.2 depends on the same measurement). Items 3 and 4 are open.

**State 2026-12-20:** item 2 has three development-set measurements and a proposed form (Amendment A2). It
closes when A2 is accepted and the primary recording has been run against it.

1. **Accept, amend or reject** D1 to D10.
2. **The budget (D5).** 1 MiB and a seven-day target, or other numbers to measure against.
3. **Label reasons (D6).** The closed list, and whether "other" is enough without text.
   **Decided (operator, 2026-12-24): the list as written, "other" with no text.** See Amendment A3.
4. **D3FEND's names (D1).** The ontology's repository is under the MIT License, copyright The MITRE
   Corporation, and the intel-data register lists it as open. Its README also says use of the knowledge
   graph and website is subject to MITRE's Terms of Use and that the name and logo are trademarks; those
   terms were not read. Proposed: use the class names, never the D3FEND name or logo in the product,
   unless the operator wants the terms reviewed first.
5. **Ownership (D4)** as HomePods proposed, or otherwise.
6. **Whether KN-1 to KN-4 may start on the bench before this ADR is accepted.** They are bench-gated and
   HomePods has accepted them; the ADR's graph half does not constrain them.

## Amendment A1 — `needs` is between probes; the address is the node (✅ Accepted 2026-12-17, #2602, #2609)

### A1.1 · D3: dependencies are declared between probes, not between rows

Asked by HomePods (pull request #2588, and
[`docs/research/knir-homepods-response-2026-12-17.md`](../research/knir-homepods-response-2026-12-17.md) §5).
D3 as written puts `needs` on supervisor rows, and at row level the pilot has a cycle: the LAN's DNS answer
needs the WAN, and the WAN's DHCP, RA and PPPoE parsing runs in `el0-lansvc`. D3's own build-time check
refuses that table.

D3's first bullet is replaced by:

- `needs` is declared between **probes**. A probe is one functional check. Each probe names the row whose
  rungs act when it fails with its needs healthy, or none (a probe-only node). The table of probes is checked
  acyclic when the kernel is built.

Rules 1 and 2 of D3 stand, reading "probe" for "row". The pilot's table is HomePods', built as
`os/kernel/hal/src/svcdeps.rs` behind the bench feature `svcdeps` (#2590, and #2601 for `dns.resolver`):

| Probe | Owner row | Needs |
|---|---|---|
| `lansvc.call` | `el0-lansvc` | none |
| `wan.link` | none (probe-only) | `lansvc.call` |
| `dns.resolver` | none (probe-only) | `wan.link` |
| `dns.upstream` | `el0-lansvc` | `lansvc.call`, `dns.resolver` |
| `tlshost.call` | `el0-tlshost` | none |
| `tls.hello` | `el0-tlshost` | `tlshost.call` |
| `wifi.srv` | `el0-wifi` | none |
| `wifi.link` | `wifi` | `wifi.srv` |
| `detect.tap` | none (probe-only) | none |

**`dns.resolver` was added on 2026-12-17, after HomePods built the service-level probes** (pull request
#2601; their comment on #2602). heqk does not resolve names: a LAN query is forwarded to the upstream
resolver, and `el0-lansvc` only parses it. Without a separate node, a dead resolver would spend rungs
restarting a healthy `el0-lansvc`. `dns.resolver` passes when the resolver answers the device's own
`. IN NS` query, which names no third party; `dns.upstream` passes when that answer walks through
`el0-lansvc`.

**The budget row, measured in QEMU only** (HomePods, `[P-svcdeps]` in #2601; not metal): `lansvc.call`
6.5 ms, `dns.upstream` 0.7 ms, `tlshost.call` 2.8 ms, a full pass of the nine nodes 9.7 ms. A full pass
is longer than the access-point loop's 3.9 ms pass, so **the live wiring resolves one probe per period**,
as `probe_tick` does today. The CM5 number comes with the next metal batch.

**The CM5 number (HomePods, 2026-12-20, image `knir1220b`, comment on #2662):** every node is a target in
turn, one per beat, nine beats = one 135 s cycle (#2661). The worst resolve is `tls.hello` at **1,659 µs**
(one real TLS handshake through `el0-tlshost` per cycle); `dns.upstream` 2 µs; every other node under
1 µs. That is inside the access-point loop's 3.9 ms pass. All nine nodes were healthy, with no restart and
no rung spent. The earlier 1 ms figure was an estimate and is withdrawn.

Consequences for the rest of this ADR:

- **D1:** the `needs` edge runs probe → probe, and "probe" joins the node kinds. `caused by` points at the
  deepest failing probe; `restored` still points at the component whose rung ran.
- **D10:** the gate rows read "for each `needs` edge between probes". One row is added: a probe runs at most
  once in one resolve, and the count is what the access-point loop's budget is checked against. Because a
  full pass does not fit one loop pass, the row that is gated is one probe per period, measured on the CM5.

### A1.2 · D1: the address is the node; port and protocol ride on the `connected` edge

D1 names a "destination (address and port)" node. The budget measurement
([pre-registration](../research/knir-graph-budget-preregistration-2026-12-17.md)) found that a 16-byte edge
entry fits exactly if the address is the node and the `connected` edge carries the port, with the protocol
folded into the edge kind. Two rows of D1's edge table change:

| Edge kind | From → to |
|---|---|
| answered | name → address |
| connected | device → address, with destination port and protocol (SNI, ALPN, JA4 where seen) |

This holds only if the measurement is accepted in that form. The measurement has not been run.
*(2026-12-20: it has now been run three times on a development recording, in this form; see A2.)*

## Amendment A2 — D5: the tables, their rules, and what they hold (✅ Accepted 2026-12-20)

**Status:** ✅ **accepted by the operator 2026-12-20** (proposed in #2664; accepted by the change that carries
this line). The operator chose form A on 2026-12-20 from the two put to them in the third result, and
accepts the budget of A2.1: **1,152 KiB**, 128 KiB above D5's 1 MiB. **Scope of acceptance:** the form (A2.1
to A2.4) and the budget. The numbers stay **provisional until the primary recording has been run against
them** (A2.5): if that run fails the pass rule fixed in addendum B, the operator decides again with its
figures in front of them. It authorises nothing in the shipping image (D10).

Evidence: three pre-registered runs on a 20-day recording of 29 devices, each committed before it was run:
[first](../research/knir-graph-budget-results-2026-12-17.md) (#2629),
[second](../research/knir-graph-budget-results-2-2026-12-17.md) and
[third](../research/knir-graph-budget-results-3-2026-12-20.md) (#2653), with HomePods' layout view on #2629
and #2653. The first two failed their rules and changed the design. The third failed its rule on three
attackers at once and passed everything else in this form.

### A2.1 · Sizes

D5's table is replaced by:

| Table | Entries | Bytes each | Total |
|---|---|---|---|
| Nodes | **16,384** (was 8,192) | 16 | 256 KiB |
| Names | 2,048 | 64 | 128 KiB |
| Edges | 40,960 | 16 | 640 KiB |
| Skeleton | 4,096 | 16 | 64 KiB |
| Headroom | | | 64 KiB |
| **Total** | | | **1,152 KiB** (was 1,024) |

**This raises the budget by 128 KiB.** The results document and the discussion on #2653 said form A "fits
1 MiB". That is true of the three graph tables alone (1,024 KiB) and left out the skeleton and the headroom
D5 already had. The honest total is 1,152 KiB, or 1,088 KiB if the operator drops the headroom. The answer
memory (`peerkey::NameTable`, 4,096 entries, 128 KiB) already exists and is not part of this budget.

### A2.2 · Edge rules

1. **Two candidate sets of 8.** Both come from the hash of (kind, from, to), so every port of one
   device-address pair is in the same 16 entries. A new edge goes in the emptier set; when both are full,
   the least recently seen of the 16 is evicted. This replaces D5's "eviction is oldest first".
2. **Port cap.** At most 4 ports are kept per (device, address, protocol) inside the window. A further port
   refreshes one "many ports" edge for that triple. This is a storage rule. It does not depend on the port
   scan detector firing, and it covers UDP, for which the kernel has no port scan detector.
3. **Edge quota.** A device holds at most 4,096 edges. At quota, a new edge may replace that device's own
   least recent entry in its two sets; otherwise it is dropped and counted.
4. **Expiry.** An entry not seen for 7 days is removed.
5. **`answered` is written on use.** When a device connects to an address and the answer memory still holds
   the name that device was given for it, the name → address edge is written. Answers nobody uses are not
   edges.

### A2.3 · Node rules

1. **Node quota.** A device may create at most 3,072 addresses and 1,024 names. A node is charged to the
   device whose edge created it until its last edge is gone. An edge to a node that exists costs nothing.
2. **Hard caps.** A new node is refused when the node table or the name table is full.
3. **A refused node means the edge is not stored, and is counted** per device and per reason (quota, cap).
4. **No high-water rule.** The one that was measured refused the heaviest honest device first.

### A2.4 · What this holds, and what it does not

Measured on the development recording, at 30 devices and at 90 (each device three times):

- **As recorded:** 7-day recall 1.0000 (0.9999 at 90), every device, every two-hop walk at 0.9994 or better.
- **One misbehaving device** (200,000 addresses in an hour, then every port of one address; or 50,000 new
  names in an hour): no other device loses an edge to a scan. Under the name flood the name table runs
  full and others' new names are refused 41 to 123 times; recall stays at 0.9999 or better.
- **Three at once: not held.** Other devices' 7-day recall falls to 0.95, and 2 to 9 devices fall below 0.99.
  Eight at once: 0.84.

So this form keeps a full week for every device, including one that holds 3,488 edges, and holds **one**
bad device. Two or more at the same time can crowd out honest devices' new edges until the bad devices'
entries age out. That limit follows from the sizes (normal traffic needs about 5,400 nodes; each device
may take 4,096) and the operator chose it knowingly over a smaller per-device share.

Because of that limit, and the "bounded and honest retention" rule: **the refusal counters are part of the
contract.** Mission Control shows when the graph refused edges, for which devices and why. A full graph is
a finding about the network, not a silent gap.

### A2.5 · What is still owed before these numbers are final

1. **The primary recording.** All three runs used one recording, looked at three times. The run that
   decides is UNSW-IoTraffic, unopened, against this form with the pass rule fixed in addendum B of the
   [first pre-registration](../research/knir-graph-budget-preregistration-2026-12-17.md). It needs someone
   who can fetch the dataset's `pcaps.zip`.
2. **Layout and cost (HomePods).** A node entry needs its creator and a reference count inside 16 bytes; an
   edge entry needs the "many ports" kind. Insert costs at most 16 compares. HomePods measures insert and
   touch on the CM5 in a bench build once a Rust table exists. Nothing here changes the shipping image
   (D10).
   **Done 2026-12-21** (HomePods, `GET /api/graphcost`, #2696, comment on #2671), full A2 table on the
   CM5: new edge 166 ns average (4.0 µs worst), touch 37 ns, `asked` + `answered` 388 ns, a scanner at its
   quotas 92 ns, a sweep of the whole table 430 µs, `init` 130 µs. The walk is not timed on the CM5 yet.
3. **D5's "64 devices".** Measured at 30 and at 90 made of the same 30. The 90-device node counts are
   optimistic, because repeated devices share names and addresses.
4. **Hostile devices, measured on the host 2026-12-24** (`os/neuro/neuro-core/tests/graphtab_adversary.rs`,
   the A2 table, 30 honest devices holding 6,900 edges, synthetic traffic; figures pinned by the test):
   - **No attack removed an edge an honest device already held.** 6,900 of 6,900 in every case.
   - **One scanner, 1,000,000 new connections:** it stops at its quotas (3,072 addresses); nothing is
     evicted; a device arriving afterwards stores all it sends.
   - **Made-up sources, 224 device slots scanning:** the node table fills (15,150 addresses). **A device
     that arrives afterwards stores nothing** (190 of 190 refused) until the window frees nodes. The table
     cannot tell a real station from a made-up one: the defence is in the feed, which must give a device
     slot only to a real station. **Answered (HomePods, 2026-12-24, #2664):** today a slot is made only from a data frame the Wi-Fi firmware hands up, so it needs an associated station; no path gives a made-up source address a slot. Wired clients are not in the feed at all. **Condition on adding the wired port:** a wired device gets a slot only once it holds a lease or a neighbour binding, never on its first frame.
   - **One device saying a new name on every connection (1,000,000 names):** it takes every free name
     place (848; its quota is 1,024 of the cap of 2,048). **New names from any device are then refused**
     for as long as it keeps them fresh; connections are still stored (a newcomer keeps 150 of 190 edges).
     **Decided (operator, 2026-12-24): left as it is for now.** The graph loses new names and nothing else;
     no detection or enforcement reads it. The other choice, a full name table giving up the least recent
     name of the device holding the most, changes the table's rules and needs the budget runs again.
   - **Pinning:** a device stays charged for an address it created while another device keeps it alive
     (150 here). It can cost a device only places it took itself; left as it is.
   - Not measured: the same on recorded traffic, and a flood of the feed's own answer memory (HomePods').
5. **A known error in the three runs, found by HomePods (#2664):** the extraction read IPv4 fragments
   after the first as flows. On the 20-day recording that is 135 false UDP events of 886,425; no rule's
   outcome changes (addendum C of the first pre-registration). The primary run skips them, as the kernel's
   feed does.
6. **On the CM5 since 2026-12-21 (HomePods, bench, #2723, #2729):** heqk hosts the server and feeds it from
   real Wi-Fi traffic. One client, 5 minutes: 1,229 events delivered, 0 dropped, 0 malformed, 0 answers
   unused; worst excursion 97 µs of a 5 ms budget; no TCP or UDP throughput difference outside the spread
   of the runs (two and three runs, one flow, one client). The UDP runs were capped at about 42 Mbit/s by the
   AP's own flood rule 132, not by the link, so they do not show the feed's cost at the link's rate; that
   needs a two-way UDP run. Not run on metal: the hourly sweep, slot reuse,
   many clients or many flows at once.
7. **The two-way UDP run (HomePods, CM5, 2026-12-22, #2664):** one client offering about 114 Mbit/s with a
   reverse stream beside it, so rule 132 stayed out (`ids_drop` 0 throughout). Six runs of one flow and
   three of eight flows on each image.
   - Received rate, one flow: 106.6 Mbit/s without the graph, 107.5 with it. Not separable.
   - **Loss, one flow: 0.25 % without the graph, 0.78 % with it.** Eight flows: under 0.05 % on both.
   - The two images were not the same commit and were run one after the other, not in alternation, so the
     loss difference is **not attributed**. It is open until a same-commit pair is run in alternation.
   - The feed's tap is the first thing done with a station's frame, before the IDS verdict: it sees every
     packet a client sends, a flood included. Worst excursion 98 µs; 0 dropped, 0 malformed.
   - **The same commit, alternated (HomePods, 2026-12-22 and 12-23, complete: 12 boots, 24 runs, #2664):**
     without the graph 105.9 Mbit/s and 0.39 % lost (median 0.19 %), with it 105.7 Mbit/s and 0.24 %
     (median 0.26 %). **The graph adds no loss and takes no throughput that this pair can show**; the
     earlier difference is not reproduced. The tap costs 296 ns a frame from a station and 55 ns to one.
   - Limits: one client, one flow, 10 s runs; the receiving host was busy during boots 6 to 12, so the
     second day's loss figures are an upper bound. **Closed for one client. Many clients at once stays open.**

## Amendment A3 — D6: the learning record (list accepted 2026-12-24; in the shipping image since 2026-12-30)

**Decided by the operator, 2026-12-24:** the reasons are the closed list D6 named, and "other" carries no
text. The rest of this amendment is how that is stored; it is built and tested on the host and waits for
the kernel's side.

### A3.1 · The record

`neuro_core::labeltab`, held by the graph server beside the graph tables. **512 records of 16 bytes, 8 KiB.**

| Field | Bytes | Values |
|---|---|---|
| target | 8 | an id the kernel chooses; the server never learns what it names |
| time | 4 | seconds, the kernel's clock |
| target kind | 1 | detection, incident, identity |
| what | 1 | label · held · returned · restored |
| verdict | 1 | right · wrong · unsure (a label only) |
| reason | 1 | my own device · expected service · test traffic · really an attack · other (a label only) |

**A record holds numbers only.** There is no field text could go in, and a label of any other length than
16 bytes is refused.

### A3.2 · Rules

1. **The class follows from the command, never from a byte** (D2 rule 1). `CMD_LABEL` writes `Declared` and
   is reached only by the owner's capability: the kernel sends it from the owner's authenticated route
   (ADR 0053: session, CSRF token, audit ring) and from nowhere else. `CMD_OUTCOME` is the kernel's: `held`
   and `returned` are `Observed`, `restored` is `Verified`. The outcome command cannot write a label.
2. **One record per (target kind, target, what).** A second label for a target replaces the first and is
   counted; the label and the outcomes of one detection sit beside each other. This is not promotion
   (D2 rule 2): a label never becomes an outcome or changes class.
3. **Not aged by the 7-day window.** Labels and outcomes are what a later improvement is measured against
   (ADR 0014). A full table gives up its least recent record and counts it.
4. **Nothing reads a label to decide.** No alert, verdict or score changes because a label exists. Nothing
   on the device trains on them (D6).

### A3.3 · What is built, and what is not

- **Built, host only** (wire format 0.7): `CMD_LABEL`, `CMD_OUTCOME`, `CMD_LABELS` (paged, each record with
  its class). Tests: the table against a plain list over 100,000 random writes; through the wire format,
  the classes, the refusals (off-list values, a pad byte used to claim a class, an outcome trying to be a
  label, 17 bytes), paging, and 600 labels into 512 places. The EL0 server builds for the CM5 target.
- **The budget:** 8 KiB more in the server's state (about 907 KiB of its 1 MiB image window). Inside
  Amendment A2's 1,152 KiB.
- **The owner's route is built on the bench (2026-12-25/26):** `POST /api/graph/label` (#2907, #2931), the
  only sender of `CMD_LABEL`. The id is `epoch << 48 | sequence`; an incident's id is its source's first
  detection and holds over a ring wrap, but a source the ring has forgotten gets a new id. Time is
  wall-clock when the device has a clock. The stored label comes back in the incident's and the
  detection rows' answers. **Not built:** the places that send `CMD_OUTCOME`.
- **Across a restart, the server's half is built (2026-12-25, wire format 0.9, host only):**
  `CMD_LABELS_LOAD` puts back records read with `CMD_LABELS`. Each passes the same closed lists again, and
  loading is accepted only before the first label or outcome of a run, so it cannot put an old label over
  what the owner has said since. **Not built, HomePods':** storing the 8 KiB where nothing else can write
  and loading it at start. Until then a restart of the server forgets the labels.
- **The export the owner starts** is built since 2027-01-01 (A6.3c).
- **Mission Control's control is built (#2923, #2934):** "Was this right?" on the incident view, two taps,
  three verdicts and five reasons, no text box, shown only where the device states `graph_labels`.
  Seen on a CM5 on 2026-12-30, on an incident and on a detection (#3343).

## Amendment A4 — detections stay in the kernel; the graph answers one question about them (proposed 2026-12-25)

D1 lists `targets` (detection → destination) as an edge that exists. It exists **in the kernel**: the
alert ring (`mcstate.rs`, `Det`: sequence, source, destination, port, rule, verdict) already holds every
detection, restores it across a boot, and serves incidents and the attack path. A copy of detections in
the graph server would be a second store of the same fact, and the two would disagree after a restart.

**So detections are not copied into the graph server.** The incident view is a join the kernel makes:

1. the detection, from the alert ring;
2. the device slot of its source, from the feed;
3. **what the graph holds about that device and that destination**, from the server, in one call.

Item 3 was missing: until now the kernel had to page a device's whole walk (thousands of records) and
filter it. It is `CMD_EXPLAIN` (wire format 0.8, `GraphTab::explain`): the device's connections to the
address, the names the address was reached under (said: `Observed`; joined: `Inferred`), which of those
names the device asked for, and how many **other** devices hold a connection to the same address. It
reads and decides nothing. Three passes over the edge table, 4 KiB of stack.

- **Built, host only:** tested against the full walk on the reference workload (every device, up to 40
  addresses each: the same records) and through the wire format. Not timed on the CM5.
- **The join is built on the bench (2026-12-26):** `GET /api/graph/explain?det=<sequence>` (#2941, #2951).
  The address id is made both ways by a gate row. A device is named only if its lease is older than the
  detection, so an address that changed hands shows no history instead of another device's. IPv4
  destinations only; a source that is not a LAN client has no slot. Not timed on the CM5.
- **Mission Control's view is built (#2946):** a "Network history" card on the incident view, read-only,
  shown only where the device states `graph_explain`. An `Inferred` name is shown as "Probably …,
  inferred from a DNS answer" (D2 rule 3 on the page). No time is shown: an edge's time counts from the
  device's start. Seen on a CM5 on 2026-12-30, on five of five incidents (#3343).
- **Known limit:** the graph forgets after 7 days and the alert ring does not. An incident older than the
  window is explained by its detections only; the answer then holds no edges, which is true, not a fault.
- **Recoveries** (`caused by`, `restored` in D1) wait for KN-3: there is no cause to record while the
  dependency verdict is in shadow.

## Amendment A5 — people in the graph: user, session, sign-in (direction accepted 2026-12-28; in the shipping image since 2026-12-30)

[ADR 0092](0092-identity-and-access-on-heqk.md) D8 needs this before a sign-in can be a node. **Direction
accepted by the operator, 2026-12-28; HomePods agreed to the kernel's side the same day.** The step after "it
observes" (A5.4) is a separate decision.

**What this adds to identity and access.** An identity server sees an account and an address. This device also
sees what the machine behind that address did on the network. The graph joins the two, and nothing else here can.

### A5.1 · Three jobs, three places

| | Decides or proves | What the graph adds | What the graph never does |
|---|---|---|---|
| **Authentication** (who are you) | `el0-iam`, or the owner key | Was this device used by this user before? Did it scan, or do detections name it? | Accept a sign-in |
| **Authorization** (may you) | The kernel, from signed roles | At review: which rights were used, by whom, from which device | Give, keep or remove a right |
| **Accounting** (what was done) | The append-only record of ADR 0092 D9 | The story: sign-in, session, action, what followed | **Be the record.** It forgets after 7 days and drops when full |

**This settles a question ADR 0092 leaves open.** Its D4 sends sign-in events to the graph; its D9 asks for a
record that is never changed. The graph cannot be that record. An event goes to the accounting record first; the
graph holds a short-lived copy of the relation, by number. **That record does not exist yet:** ADR 0092 step 1 keeps
its events in memory only. It is to be kept for one year (operator, 2026-12-28).

### A5.2 · Nodes and edges

| Node | Is |
|---|---|
| user | A number from ADR 0092. The owner key is user 0. Never a name |
| session | A digest of the cookie, 4 bytes (HomePods, 2026-12-28). **No part of the cookie itself**; a name, not a proof |

| Edge | From → to | Class | Written when |
|---|---|---|---|
| signed in as | session → user | Verified | The signature or the owner key was checked |
| used from | session → device, or an outside address | Observed | At sign-in, and whenever the source changes |
| refused at | device or address, or "not known" → sign-in | Observed | Counted per source and hour, not one edge per try |
| did | session → action, detection, incident, device or user | Observed | An action was accepted, or refused for lack of a right |

1. **A refused sign-in names no user.** The name typed was not proven, and storing it would let a stranger write
   into somebody else's history.
2. **A device is not a person.** "Used from" joins the two only for the time of that session. A device is named only
   if its lease is older than the sign-in, as in A4. A phone that changes its hardware address is a new device.
3. **A table of its own.** Sign-ins do not share the 40,960 edges: a scanner must not push out who signed in, and
   somebody guessing keys must not push out the traffic. 512 records of 32 bytes, 16 KiB: 384 for sessions, 128
   for refused sign-ins. The server then uses 965,336 bytes of its 1 MiB window, read from the built file.
4. **Only the kernel writes these edges.** `el0-iam` reports to the kernel; it gets no writer of its own, so a
   sign-in server that is taken over cannot write its own history.
5. **One session cannot push out another.** It holds at most 8 sources and 48 actions. Past
   that it gives up its own: the least recent source, but never the first (where it signed in), so a cookie used from
   a new place is always in the answer (HomePods, 2026-12-28). A full table drops the
   session that was quiet longest, whole, so no action is left without its sign-in.

### A5.3 · Questions it answers

| Question | Needs |
|---|---|
| This sign-in came from a device that was scanning ten minutes ago: show both | used from + the alert ring |
| First sign-in of this user from this device in the last 7 days | signed in as + used from |
| One session, two devices: is a cookie stolen? | used from, twice |
| Who blocked this device, from where, and did the threat return? | did + the outcomes of A3 |
| Which other sessions came from the device we now think is compromised? | used from, backwards |

The last one shortens a response the most: it gives the list of sessions to end.

### A5.4 · What may act on it

- **It observes.** D2 rule 3 holds: an `Inferred` edge raises no alert. The detections of ADR 0092 D8 stay in the
  kernel and read the kernel's own counters. If the graph is down, sign-in works as before.
- **Later, one step, by the operator's decision:** a sign-in from a device with a confirmed detection asks for a
  fresh passkey touch. It can only ask for more, never for less, and never for the owner key on the device itself, so it
  cannot lock the owner out. First the false alarms are counted while it only reports.
- **Review of rights** (ADR 0092 D5, every 90 days) needs "last used" per user and right. Seven days of graph cannot
  say that; it is counted from the accounting record. An unused right is shown to the admin, never removed by itself.

### A5.5 · Limits

- **At home today there is one user.** Until roles exist (ADR 0092 step 4) the gain is the device behind the sign-in,
  not the person.
- **"Did" covers Mission Control and the shell inside it.**
- **Mission Control is served over IPv4 only,** so every session has a "used from". If IPv6 comes, its address has to be
  recorded in the same change.
- **In the cloud service there is no local network**, so no device: only an outside address, often shared by many
  people. Most of A5.3 works only on a device at the customer's site.
- **Privacy.** It shows who worked when and from where. Numbers only, 7 days, visible to the tenant's admin; in a
  company the staff have to be told.

### A5.6 · Order, and the proof for each step

| Step | Whose | Proof |
|---|---|---|
| 1. Sign-in accepted or refused, and actions, become events with a session number (ADR 0092 step 1) | HomePods | Its own gate: a guessing run raises one detection, a week of normal use none |
| 2. The table and its commands, on the host | K-NIR | Equal to a plain list over random writes; 100,000 refusals push out no accepted sign-in. **Done 2026-12-28** |
| 3. The feed, and one read route | HomePods | QEMU: scan, then sign in from the same device: the answer shows both |
| 4. "Who and from where" in Mission Control | K-NIR | Browser test; hidden where the device does not offer it. **Done 2026-12-29 against a simulated device** |

**Step 4 as built** (`SignIns.tsx`): "Who signed in" in Administration, under "Identity and access", and a link to it from
an incident's device. The format of `GET /api/graph/access` was agreed with HomePods on #2664 (2026-12-29); the page
was seen on a CM5 on 2026-12-30 (#3343). Shown only where the device states `graph_access`.

**Step 2 as built** (`neuro_core::accesstab`, wire format 0.10): `CMD_ACCESS_EVENTS` writes, `CMD_ACCESS` answers for
one session, a user, a source or a target. It equals a plain list over 100,000 random events, and 18 of its rules
were broken one at a time: a test noticed each. On an x86-64 host a question over a full table takes about 45 µs and a
sign-in into a full table about 28 µs; **not timed on the CM5.** After a restart it is empty; the kernel sends the living
sessions again. The table refuses a name because it has no field for one. It **cannot** tell a digest
from a piece of a cookie: that stays the kernel's duty.

## Amendment A6 — D1: the graph gets a long memory, not a second store (direction accepted by the operator 2026-12-29; HomePods and K-NIR agree, same day)

The operator accepted the design of the event store HSDE
([`hsde-architecture-2026-12-29.md`](../design/hsde-architecture-2026-12-29.md)) on 2026-12-29. D1 says "No second store is created
for self-healing, for Neuro or for the Conductor". **Addition to D1:**

> Events may be kept in one event store on the device's disk (HSDE). It is the long memory of this graph and not a graph of its own.

1. **Vocabulary.** HSDE uses the node and edge kinds of D1. A new kind is an amendment here, never there.
2. **Classes.** D2 holds unchanged. The class comes from the writer's right. An `Inferred` event raises no alert.
3. **One way in for the reader.** Mission Control reads the graph and its history through the kernel's routes (D4).
4. **Nothing depends on it.** If HSDE is down, the graph, the reflex and the supervisor go on. A walk past the window then says that the history is not available.
5. **Limits.** The limits per device of A2.3 also hold for the relations HSDE prepares, and refusals are counted and shown.
6. **What stays where it is:** the sealed evidence log is the record of detections; the record of who did what (ADR 0092 D9, `os/kernel/actlog`) is its own store. HSDE may hold a copy to search.

**After a restart the graph is filled from the last 7 days.** HomePods and K-NIR are for it, as a step of its own with its own
test. The parts below are K-NIR's: what that gives, what it needs, and in which order.

### A6.1 · What the graph gains

1. **It survives a restart.** Today it starts empty, and "Network history" has nothing to say for days. Measured in A6.2.
2. **"Dig deeper" goes past the graph's limits:** single times, more than 4 ports, more than 7 days.
3. **No growth.** An edge is 16 bytes and full, so it cannot hold an event number. It does not have to: device, address
   and time span are the question to HSDE.

### A6.2 · Measured on the 20-day recording

A table that never stopped against one that starts empty and gets only the last 7 days of events; 53 comparisons, 334,369
edges ([result file](../research/knir-graph-refill-results-2026-12-29.json), `examples/graph_refill.rs`).

| Refilled with | Events (median) | Edges missing | Relations missing |
|---|---|---|---|
| Every event of 7 days | 244,416 | 324 (0.10 %) | 0 |
| Only the last of each different event | 14,949 | 695 (0.21 %) | 0 |
| Every event, 1 h of live traffic first | 244,416 | 399 (0.12 %) | 0 |
| Every event, three scanners in the network | 249,967 | 391 of 463,007 | 67 |
| **The planner** (`graphfill`, below) | 17,427 | 399 (0.12 %) | 0 |
| The planner, three scanners | 19,099 | 920 of 463,007 | 521 |

- **An edge is missing because of its port:** the graph keeps 4 ports of a pair, and a refill can keep 4 others. The
  relation (this device reached this address) was lost only with three scanners at once, the case A2.4 does not promise.
- **Counts are lower** where an edge is older than 7 days: the refill has not seen its beginning.
- **A fault found and fixed:** a stored event that came after live ones set "last seen" back (12,177 edges after one hour of
  live traffic, 64 now; those are other ports again). The comment said this could not happen. Engine revision 2.
- **Limits:** one recording, 30 devices, 2016, a development set. On an x86-64 host 5 ms for every event, 1.3 ms for the
  short form; **not run on the CM5.**

**The planner** (`neuro-core/src/graphfill.rs`, built 2026-12-29, on the host) decides what to ask the store and what to send to the graph server, one
question at a time beside live traffic. It needs a fixed room for rows; when an answer does not fit it halves the question by device, place and port.
A device gets at most 8,192 rows of one kind, so a scanner cannot use up the refill (with 4,096 a laptop of the recording would lose 15,000 edges).
Of a place with very many ports it fetches only some, as the graph keeps 4. Erased devices and places are left out. It says what it left out.
With three scanners it sends at most 53,898 events; every event would be 864,684.

### A6.3 · What the graph needs from HSDE

| Need | Why |
|---|---|
| The device's hardware address, the address and the registered domain, not the graph's ids | The ids are made with a key of this start; a slot number belongs to this start. The kernel makes new ones |
| Wall-clock time, or "not known" | The graph counts seconds since start and has no time before it. The kernel starts that count at 8 days, then older events fit; it needs the clock first |
| Said and joined names apart | One is `Observed`, the other `Inferred` (D2) |
| The question "last of each (device, kind, address or name, port) in this span", connections first | 16 times fewer events for the same relations |
| The question "events of this device with this address in this span" | "Dig deeper" |
| "Has this device, or any other, contacted this place before?" | A standing answer; A6.4 says what it is good for |
| One "forget" for both | A device the owner removes must not come back with the next refill |

**Size, from the same recording:** 33,900 of the graph's events a day (median day 25,900, busiest 114,400), 0.39 a second
on average, 611 in the busiest second, 26,800 in the busiest minute (a port scan). Seven days are 6 MB at 24 bytes. These are the
graph's kinds only: no flow ends, no bytes, no alerts.

**HSDE's phase 2 starts with detections only, and a refill needs the graph's own events:** connections, DNS questions and
answers. The bench feed (`graphfeed.rs`) already collects exactly these for the graph server, so a second reader there costs less than a
new record in the packet path. HomePods judges that.

**Tried on HSDE's first question engine (2026-12-29, `hsde-query`, on a host, store in memory):** the 20-day recording through the real way in,
log and engine, "last of each" asked after every day for the 7 days before. **40 questions, every row equal to a plain count**
(`tools/neuro-research/bench/hsdedoor/hsdeask.rs`). What is missing before a refill can use it:

| Gap | Why it matters | Proposed |
|---|---|---|
| A question has 3 fields for a group and 4 tests, each of 32 bits; an IPv6 address alone is 4 | Neither "last of each" nor "this device with this address" can be asked for IPv6 | One number for each address and each name, from a table that lasts over restarts. It also gives names a way in and makes the record smaller |
| Whether the writer saw or concluded an event is stored, but is not a field of a question | Said and joined names come back mixed (D2) | **Closed 2026-12-29:** `Field::Observed` is on `main`. The planner asks all its four questions and gets exactly the rows that a plain count has; said names were made up from joined ones, as the recording has none |
| Above the table's size there is no answer at all. One refill needs 16,651 rows (median), 77,839 at most (the week of a port scan), 56 bytes each | **One scanner would leave the graph empty after a restart** | **Closed 2026-12-29 by the planner of A6.2.** Tried against `hsde-query` itself with a table of 4,096 places (229 KiB): in the week of the port scan 5,560 to 8,659 rows in place of 69,000 to 72,000 (without names, before HSDE had its limit for each device), nothing given up |

**What the planner costs the store:** 4 to 26 questions in a week without a scan, up to 55 with one. Each reads the whole log today: up to 5.0 s
on the host for 20 days of events. A time in the head of a page would not help, as the page has to be fetched to read it (the Conductor). The first and last
time of each segment belong in the catalogue of the lasting layout; it waits for KR-13.

**A lasting number for a device:** there is none in the kernel today. HomePods proposes a small table "number, hardware address": the next number
for each device, none used twice, 0 for "unknown" (2026-12-29, not built). It fits the graph: the feed looks the number up and gives the device its
slot of this start. A device whose row was erased has no slot, so a refill cannot bring it back. The table for addresses and names belongs beside
the store; it needs a limit for each device, or a flood of made-up names fills it for good.

**That table, measured on the 20-day recording** ([result](../research/knir-place-numbers-results-2026-12-29.json), `tools/neuro-research/place_numbers.py`):

| Rule | Numbers given | Places left without one |
|---|---|---|
| Every address of a DNS answer, 3,072 addresses and 1,024 names for a device's life (the limits of A2.3) | 9,647 | **1,172, all of one laptop that does nothing wrong** |
| Only addresses the device connects to, 1,024 addresses and 512 names **a day** | 6,642 | **0** |
| The same, 512 and 256 a day | 6,231 | 411, the same laptop |

- **A number at the first connection, not at the DNS answer:** 5,353 addresses in place of 9,530. The graph keeps a name only for an address it holds anyway.
- **A limit for each day, not for life.** The limits of A2.3 fit a graph of 7 days, not a memory of a year.
- **Size:** at this rate about 100,000 addresses and 24,000 names a year for 30 devices (reckoned from 20 days). A row can go when the last event with its
  number has gone, and has to go when the owner erases what it belongs to. One device that scans every day brings up to 374,000 addresses a year,
  so the table needs a fixed size as well, and a number for "no room", 0.

**Its rules are built, on the host** (`neuro-core/src/placenum.rs`, agreed with the Conductor, who keeps the storage): a share of the table for each device beside
the daily limit; a place counts for the device that brought it; no number twice, also after a power cut; 0 is "unknown" and is counted by reason; rows go by age
and when the owner erases the only device that used them. The recording gives 6,642 numbers and leaves nothing out, as reckoned.
131,072 places take 6 MiB of memory. Names are kept as a keyed hash; their text is the store's. Not on a disk yet, not on heqk.

**After a restart the table is filled from the store alone** (2026-12-30, on a host, `os/neuro/graph-refill-check`). HSDE keeps each place with the events that use it, so there is no
second file that could disagree with them. Tried with more than 200 restarts in 12 made-up days, also with events that are only in the log: every place comes back with its number and its device, no number
is given twice, and every event that is kept can be explained. What that needed:
- **The last use of a place is not saved.** The latest day of the newest chapter that has it is never too early, and `Places::used` adds what is in the log.
- **A place is saved when it is new and when a second device uses it, not once a day:** 1,741 saves in place of 6,853 in that home.
- **When the way into the store is full,** the event gets 0 and the place is offered again (`Places::refused`). Before, later events could have a number that nobody can explain after a power cut.
- **The hash key of names may change with each start,** as the text is in the store.
- **A restart begins the daily limit of a device again.** Its share of the table still holds.

**When the table is full, the newest replaces the oldest** (2026-12-31, on a host, the same test). Before, a full table gave every new place 0, "unknown", until old events went: up to a year. Now a new place takes the row of the
one that was not used for the longest time, if that is more than 8 days; a device that has its share gives up its own rows only. A place that was used in the last 8 days is never replaced, as the graph is filled again from 7.
- **No event loses its name.** The name lies in the chapter with the event. A place that comes back after its row went gets a new number, so one place can have two numbers in old and new events; a question over the whole year has to ask by name or address, not by number.
- **A place that comes back after more than 4 days is saved again.** Otherwise only an old chapter has its name, and the event of today could not be explained after a restart.
- **After a restart the newest is read first:** the log, then the chapters backwards. Of two numbers of one place the higher one stays.
- **For whoever seals the log:** before its oldest event is 8 days old. A row that goes earlier would take a name with it that no chapter has yet. Tried with a table that is just large enough: sealed when the oldest event was 6.5 days old, no name was lost; at 13 days, 1,704 were.

Tried with a home that brings a third more places than its table holds: the same graph as with a table 29 times as large, after a restart and after an erase, and every event has its name in its chapter.

**The day never comes from the clock alone** (2027-01-02, on a host; the same rule as in the store's keeper). "Not used for 8 days" is a question of time. With a day years ahead
every row looks old, so a full table gives up what was used this week, and what is used on that day is never old again. Both are shown in a test. `placenum::Days` goes on from the time of the store's last sealing and counts the
time since the start; only a second source or the owner sets it (`Keeper::confirm`). After weeks switched off it is too early until then, so a place keeps its row too long and never too short. A stored event whose time lies after today counts as today.

**"Who ever tried to reach this address?"** (2026-12-31, on a host, the same test.) Looking back like this after an incident is the reason for the year (A6.4). A place that came back after its row went has several numbers, so
the question goes in two steps: collect every number that the store has with this address or name (`placenum::Numbers`), and give them to HSDE as one small table (`hsde-query`, `Field::Joined`). A new number needs more than 8 days
of silence, so one place has about 40 a year at most. In a home of 40 days, 66 addresses and names had several numbers: which devices, how often, first and last were the same as counted from the plain list of events, in all 66, and also in
the places with one number. **The newest number alone gave a part of the answer in all 66.** An erased device is in no answer from the moment the owner asks, during the round, and after it, and the others stay whole.
*Not built:* a route or a page for it, and collecting the numbers without reading the names of every chapter. It needs the store on the device.

**What a start and an erase cost** (made-up home of the recorded size: 30 devices, 33,900 events a day, 56 days, 25,096 places). Pages of 4 KiB, with the cipher's times that the kernel measured on a CM5 (44.5 µs to seal, 19.4 µs to open).
**Reckoned, and the cipher alone:** reading and writing the disk, and the work on the events, are not in it.

| | Opened | Sealed | Cipher on a CM5 |
|---|---|---|---|
| The table after a start | 3,080 | 0 | 0.06 s |
| The graph filled again from 7 days | 13,730 | 0 | 0.27 s |
| A round that erases one device | 17,893 | 9,614 | 0.8 s |

**Erasing devices from the store, to the end** (2026-12-31, on a host, the same test, with the Conductor's round, `hsde_store::round`). An erase is not done at once: the page of the log
that is being filled cannot be cleared, and old blocks stay on a disk until their key goes. So **the devices that were asked for stand in a note on the disk** until the round says that it is done. The order:
1. Save the note. From then on no answer, no refill and no new chapter shows them, and the graph server forgets them (`CMD_FORGET`).
2. The round, for all that were asked for since the last one: `Places::keep` for the places of every event of the others, in one pass, and `Places::erase`. A number that has no row then is one of theirs; that is
   what the round asks. **The table comes before any sealing:** after a power cut the new key is there already, and the round passes by a chapter that has it, also when that
   chapter still names a device that goes. The round writes the chapters anew under new keys, waits for the log, and overwrites the old keys.
3. Delete the note. After a power cut before that, begin again at 2.

**After a start with a note that is still open, the table is filled without those who go** (found by the Conductor, 2026-12-31). `Places::restore` asks who goes; what they brought was brought by nobody. K-NIR's refill did not do this: when somebody
who stays needed such a place before the table had forgotten, its name was saved with the erased device's number beside it, under the key that stays. After the round an old block still said so. No name and no address that only
the erased device used was readable. The test now does this after every second cut and looks for it in every block of the log that was ever written.

Tried with two devices of the home together, with places that only these two used, and with one that scans; the power cut after 19 different numbers of steps each. With the keys that are left, nothing that only
they used can be read in any page that was ever written, they are in no graph after the next start, and the others keep every place and every edge.
*Limits:* the cipher of this test is not a real one (the Conductor's own test has one, and cuts at every write). The kernel's half of the keys is built since 2026-12-31 for the bench only (#3399, `os/kernel/kernel/src/hsdekeys.rs`); nothing calls it outside of its test. A round takes up to 14 days and a request
waits for the next one, so a device is out of view at once and **no longer readable by the device within 28 days.**

**The note, and all parts together** (2026-12-31, on a host). `neuro_core::leave` is the note: who asked and when, who goes in the round under way, 2,048 bytes, room for 120 devices. It lies on the disk twice. Two rules came out of its tests:
- **The place to write first is the one that nobody needs.** With a fixed order, two power cuts one after the other can tear both.
- **After a start, two places that differ are written once more.** Otherwise a device that is done stays in the second one.

A note that cannot be read is never "nobody asked": the store then shows nothing until the owner has said it again.

`os/neuro/graph-refill-check/tests/leave.rs` runs the Conductor's keeper with the table of place numbers and this note, on the Conductor's disk for tests, with a real cipher. Two devices are erased, the second one a day after the first, so in a round of its own. The power goes at each
of the 333 writes of three weeks, in two ways, and up to twice more soon after: 1,909 cuts. After each, no key that is left opens anything about the two in any page of the log or a chapter that was ever written, the note's two places have forgotten them, and no event of the others is missing or without its name.
*Not in it:* the kernel's feed and a real disk; the table "number, hardware address", whose row has to go as well.

**Where the note lies: beside the keys, not on the store's volume** (2027-01-02, K-NIR's proposal to the Conductor and the kernel session). The store's lasting layout on HPSF (`hsde_store::place`) has numbers for the log and the chapters and for nobody else, and HPSF
never writes over an old block, so a former note with the numbers of erased devices would stay there. Beside the keys a page is overwritten in place, and the two copies are enough against a power cut. Then the note needs no key that the round changes.
It also fits how HPSF treats a full volume: it takes back what a step wrote *there*, and the step is done again, while the note and the keys stay as they are. Tried with that rule at each of the 351 writes of the three weeks (same test, a disk in memory): both devices go, and nobody else
loses an event or a name, also after a restart. The mark up to which place numbers were given (`Places::reserve`) lies there, too.

### A6.3b · K-NIR's answer to "Follow the packet" (2026-12-29; A7 is withdrawn)

[The design](../design/follow-the-packet.md) of Mission Control's trace page proposes new edges (its A7) and a longer walk (its P1). Stage P0 keeps the classes of D2.
Measured on the same recording ([result](../research/knir-graph-walk-results-2026-12-29.json)):

| Walk from a device | Of the whole graph (median) | Cut short |
|---|---|---|
| 2 steps, no bounds | 3 % | 0 % |
| 4 steps, no bounds | **98 %** | 0 % |
| 4 steps, the proposed bounds (16, 128, 256) | 2.5 % | **96 %** |
| 4 steps, not through a place that more than 3 devices use | 51 % | 0 % |

- **No general walk of 4 steps.** Shared places (a time server, a large cloud) join everything, so it shows either the whole home or an arbitrary piece.
  **Instead, a walk through one chosen place,** built 2026-12-29 on the host: `CMD_USERS` (format 0.11) gives each device that connected to an address or asked for a name,
  with the first hour, the last second and how often. **Ask for the name too:** in 13,292 of 38,720 cases (34 %) nobody else used the address, but another device had asked
  for the name. By address alone the answer would be "only this device".
- **`left_by` (address → interface): no.** One more edge for each address, up to 48 % more edges, and in most homes always the same interface.
  It belongs in the path record, as address translation does.
- **`entered_by` (device → interface) and `decided_by` (device → rule): possible.** Both are bounded by devices and rules. Before they are built, the question they answer
  that the path record does not has to be named.

**Mission Control took this over the same day** (#3316): no walk that runs on by itself, no new node or edge kinds. The way out is a field of the path record,
and "who else used this" is asked of the kernel as `GET /api/graph/users` (K7).

### A6.3c · The graph goes into the shipping image (operator, 2026-12-29)

Asked whether the graph goes into the shipped product, the operator said yes, to K-NIR and to HomePods. **It is in the shipping image since 2026-12-30** (#3343).
It is the graph as described here, observe only; no new kinds of edges, and not HSDE.

**What HomePods measured before** (#3343, #2664): the image grows by 81,928 bytes and 167,256 are left. On a CM5, one hour under load:

| | |
|---|---|
| Events | 96,761, none bad, none dropped |
| Slowest call of the server | 196 µs (98 µs in the bench runs of A2.5, with one client; the budget is 5 ms) |
| `GET /api/graph/explain`, 40 detections | 1 to 3 ms each, over the network |
| Faults, timeouts, resets | 0 |
| In a browser on the device | "Network history", "Who signed in", "Was this right?"; an answer still stood on its detection after a restart |

**What is still open**

| Open | What it means until then | Whose |
|---|---|---|
| Reuse of a device's slot, and many clients at once, on the CM5 | On a host and in QEMU only. The full table is measured (below) | HomePods, when more clients are at hand |
| The QUIC tap is not in the shipping image | A name over HTTP/3 is `Inferred` from the DNS answer, never said by the connection | HomePods, with check 3 |
| Wired devices are not in the feed; `explain` takes IPv4 destinations only | For them "Network history" says that nothing is kept | HomePods |
| `CMD_OUTCOME` has no sender (A3) | The learning record holds the owner's answers and not what happened after an action | HomePods |
| Older answers than the newest 64 | The record keeps 512 answers, the device lists at most 256 detections, and the newest 64 answers carry their rule across restarts (`GET /api/graph/answers`, #3512). An answer that is in neither list has no rule any more, so the owner's file leaves it out | HomePods, when it matters |
| After a restart the graph is empty | Up to 7 days of history are gone. The refill works on the host against the real store (A6.5) and waits for the store on the device | Conductor, HomePods |

**Closed on 2027-01-01, seen on a device** (HomePods, #1815: CM5, Chromium, signed in with the owner key, an image of `main` 641ebbee4 with two small kernel changes). The evidence file comes with the final image:
- **"Which devices used this address?"** (`GET /api/graph/users`): the page named the device that had started the connection.
- **"Erase its network history"** (`POST /api/graph/forget`): the page said "Erased", the other device kept its history, and the next connection of the erased one began a new history.
- Protocol and source port of a detection (K2) are on `main` with the same pull request (#3441); the trace page uses them (#3452).

**The times on a full table, on a CM5** (HomePods, 2027-01-01, #1815; `GET /api/graph/fullcost`, five readings over the network that agree within 2 µs but for the filling). The table held 40,957 of 40,960 edges, 7,559 addresses and 1,000 names:

| | One call, worst, 2027-01-01 | With overflow checks, 2027-01-02 |
|---|---|---|
| `explain`, the largest answer (2,004 records, 4 pages) | 257 µs (whole answer 1,063 µs) | 255 µs (1,054 µs) |
| `explain`, another device on the same address (1,004 records) | 240 µs (497 µs) | 239 µs (496 µs) |
| Sweep, nothing old enough | 78 µs | 72 µs |
| Sweep, 19,565 edges removed | 410 µs | 415 to 418 µs |
| Sweep, the other 21,392 removed | 384 µs | 401 to 404 µs |
| Filling the table, 59,856 events | 19 ms | 19.5 to 20 ms |

The overflow checks cost about 5 % in the sweep and nothing that can be seen in `explain` (HomePods, 2027-01-02, #2664: `main` 802453509 with open kernel changes and `graphtab`; five readings within 3 µs but for the filling). A call may take 5,000 µs; the worst one takes 8 % of that. No fault and no timeout. *Not in it:* a real week. The clock was moved, the code is the one that a week would run. The image was `main` with open kernel changes and the bench feature `graphtab`, not the shipping image.

**An hour beside traffic on a CM5, with the alerts and the erase** (kernel session, 2027-01-02, #1815; image `7ef6497f…`, the shipping features and five bench ones). One device erased before the hour: its edges gone, the others
unchanged. Then 97,787 events, none dropped, the longest call 161 µs, no fault and no reset, while the line carried 103 to 112 Mbit/s each way. *Not in it:* an image with exactly the shipping features, which the release gate waits for; more than three devices.

**An `Inferred` edge raises no alert** (D10; HomePods, 2027-01-01, on `main` with #3477). `[P-graph]` in QEMU walks, explains and looks up such an edge, and the ring that every detection passes through has neither gained nor lost an entry. That no verdict changes is covered by the check of the sources (below) and not by this row.

**The owner's export of the learning record** (D6, A3; K-NIR, 2027-01-01). Under Detect, Rules, the card "Your answers" counts right, false alarm and not sure for each rule, the rule with the most false alarms first, and saves the answers as a file. It reads the two lists that carry the answers, and since 2027-01-01 `GET /api/graph/answers` (#3512) for those whose detection is no longer listed; an answer that stands in both counts once. The device names the detection of each kept answer (`id`, #3521), so two answers that look the same stay two. `tests/ui/specs/live/your-answers.mjs` compares the card and its file with the answers of a running device; it only reads, so it can also run on a CM5. Nothing is read before the button is pressed and nothing is sent anywhere. **The file holds no address and no device's name:** the rule, its severity and confidence, the answer, the reason and two times. An incident's title names its source, and that part is cut off. No rule changes by it. **Seen on a device, 2027-01-02** (HomePods, #2664: CM5, Chromium, signed in with the owner key; 7 checks passed, none failed): one answer of an earlier day, whose detection was no longer listed, counted for its rule, and the file had its line and no address. Answers about a listed detection and about an incident were not on that device; heqk in QEMU showed both (2027-01-01). *Found there:* an older answer has the number of its rule only. The card takes the name and the severity when the device sends them; the kernel sends them from #3582 on, null for an incident and for an answer given without a clock.

**Overflow checks in the two servers** (K-NIR, 2027-01-01, asked by HomePods). `el0-graph` and `el0-neuro` are built with them, as the kernel and the other servers are: a number that grows too large stops the server instead of starting at zero. A stopped graph server starts again **empty**, so no input may do this. Tests with the checks on: 400,000 commands with fields at the ends of their ranges for the graph, and six devices over two years of hours for Neuro; none stopped. The tests of `neuro-core` are built with the checks from now on. Cost, built for the CM5: 636 bytes of code for `el0-graph` (its file keeps its size) and 412 for `el0-neuro`. The tests of a flood take the same 0.20 s on a host with and without. On a CM5 the sweep takes about 5 % longer (table above).

**Closed by K-NIR on 2026-12-30:**
- **"Only observes" is checked on every pull request** (`tools/ci/graph_observe_check.py`, gate g0, under a second). It holds two lists against the kernel's sources: what the graph's
  four files may call, and which files may ask the graph for what. A graph that begins to block or alert, or a detector that begins to read the graph, is a new name and fails
  until somebody adds it in review. On this day no rule, verdict or policy read the graph, and the graph called none of them. It reads names in the sources; it does not
  follow a value that an allowed reader passes on.
- **"Where else did this device try to go?"** One button under "Network history" reads the walk that the image already serves, and shows three lists: names the device asked
  for and tried, names it tried without asking, and names it only asked for ("tried": the graph holds a connection's start, not its answer; Mission Control's finding, #3351). The last two are kept apart because an `answered` edge belongs to no device: it says
  that an address has a name, not that this device used it. Tested in a browser against a simulated device, **not seen on a device.**
- **The tests of the graph run in CI.** Until this day nothing in CI ran the tests of `neuro-core`, `neuro-dp`, `neuro-l1` and `neuro-ownnet`, and a pull request
  that changed only `el0-graph` ran no test at all.
- **The refill against the real store.** Events go to a graph and to HSDE (its log and its sealed chapters, the lasting layouts of #3356); a new graph with other slots and
  other place ids is filled from HSDE's answers. For ten made-up devices over 12 days the two graphs hold the same edges with the same times. A port scan is still one, a device that
  reaches thousands of addresses is cut and not left out, and an erased device does not come back although its events are still in the store
  (`os/neuro/graph-refill-check`, runs in CI with the store's tests). **On a disk that is too small,** the store lets go of the scanner's old events first (#3368): the
  others' edges are still all there, and the answers say that something has gone. **The table of place numbers is in it:** every event has
  numbers only, a scanner gets 1,024 new ones a day, and erasing a device to the end is in it too (A6.3). Not in it: the kernel's feed, a disk, encryption.

**A server on the internet is another case.** The yes is about the device at the customer's site. There the graph starts at a device of
the home, and the source of an event has to hold a lease. On a server the sources are strangers without limit: one scanner would fill the tables, and `explain` has no device
to start from. So a server gets a graph of its own, without any incoming connection: **Amendment A8.** An outside source in HSDE needs a limit of its own first: the number
table (A6.3) charges a place to a device of the home, and would charge all strangers to one.

### A6.4 · What is kept, and for how long (operator, 2026-12-29)

The graph server never sees a name or an address, and forgets when the device restarts. HSDE would hold **who visited what, in
plain form, on disk.** The operator decided:

- **As long as there is space, one year at most.** The newest events replace the oldest. The recording of A6.2 would need
  about 300 MB for a year at 24 bytes an event (reckoned, not measured; the graph's kinds only).
- **A person asks for their data to be deleted: done within 30 days at most,** in every copy. On the device itself nothing has to wait.

**This holds for every kind of event,** flows and DNS too, confirmed by the operator the same day. It replaces the 30 days for flows and DNS in
point 5 of the accepted HSDE design. The 30 days are only the time limit for a request to delete, never an age at which events go.

**Checked against the GDPR (text read 2026-12-29; not legal advice):**

| Our rule | What the text says |
|---|---|
| Up to one year | No number is given. Data is kept "for no longer than is necessary" (Art. 5(1)(e)), with a time limit set by whoever is responsible (recital 39), who must be able to show why (Art. 5(2)) and must tell people the period (Art. 13(2)(a)). Network security is a legitimate reason as far as "strictly necessary and proportionate" (recital 49). So a year is allowed **with its reason written down**. For comparison: the French authority recommends six months to one year for access logs, which are not the same as a history of visited places |
| Longer than a year | Not because there is space. Only for a purpose of its own, written down. Not the default |
| 30 days for a request | Erase "without undue delay" (Art. 17(1)) and answer "within one month" (Art. 12(3)). **One month can be 28 days,** so the product should aim at 28 at most. Exceptions exist, for example legal claims (Art. 17(3)) |

The reason for the year, proposed: an attack is often found long after it began, and "has this device ever done this before" needs the
past (doc 122: less than 30 days is not worth building, longer is better). **heqk has no tool today to erase or hand over one person's data**
(`os/kernel/SECURITY.md`), so HSDE must not hold these events in a shipped image before it has one.

What follows from it, proposed: the space is a fixed share, so events never push out the sealed evidence log or the one-year
record of who did what; each device has a quota in it, so a scanner cannot push out the history of the others; Mission Control
shows how far back the data really goes; all of it sealed, and never in an export by default.

**What the longer memory is good for, measured:** "new and rare for this device" came up 3 times in 12.6 days for 21 things
(cameras, plugs, sensors) with the whole memory, 11 times with 7 days. For computers it is useless: 1,889 times.
**The second count, 203 days and 27 devices, failed both rules** ([result](../research/knir-new-or-rare-2026-12-29.md)): 324 times, 0.17 for each device and day.
So it is no reason for a long memory, and no such alert is to be built on this rule. The reason for the year has to rest on looking back after an incident.

Sending it off the device is audited apart: [design audit](../security/hsde-stream-audit-2026-12-29.md). In short: totals
and detections may leave, single events only when the owner turns that on and sealed to the owner's key, and nothing
over device-to-device mesh.

### A6.5 · Order

1. The table takes older events correctly, and the planner of the refill. **Done 2026-12-29, on the host;** against the real store 2026-12-30.
2. HSDE holds the graph's events and answers A6.3. The Conductor's, with HomePods for the feed.
3. The feed starts its clock at 8 days and refills. HomePods'.
4. Proof: QEMU, traffic, restart, the same walk. Then the CM5, on the operator's word.

**What the graph does when the date is wrong** (2027-01-02, K-NIR, on a host; the rule is D6 of ADR 0101, approved by the operator the same day and in force when #3587 is merged). Nothing in the graph goes because of a date: its
week, the labels' ids and the record of sign-ins count from the start of the machine or by their number. Dates come in at one place, the refill, and there two things were missing:

| The date at the refill | Before | Now (`graphfill`) |
|---|---|---|
| Before the newest stored event | Events of earlier weeks came back as this week's: with five days, more than 500 relations of the test home at a wrong time | Refused; the graph stays as it is, and the caller asks again when the clock was set |
| Far ahead | An empty graph. Nothing is lost in the store, but nobody filled it again later | `Clock::moved` says after a correction that the graph has to be emptied and filled again; then everything is back |
| Ahead by less than a week | The same with the oldest days missing | The same: put right after the correction |

The kernel's part, with the feed: give `Refill::new` the time that the store's keeper believes and the time of the newest stored event, keep `Refill::clock`, and ask `moved` when the time is confirmed.
Save the log before the second refill, so that what is live comes back too. Emptying is `CMD_RESET`, as after a fault of the server: the kernel puts the owner's answers and the open sessions back, as it does then; the earlier sign-ins
of this start are gone from the graph and stay in the kernel's own record.
*Not covered:* a wrong date that nobody ever corrects, when it lies after the newest event. Then days are missing in the graph; they are still in the store.

## Amendment A8 — the graph of a server on the internet (operator's yes of 2027-01-02: design, graph side, tests, and the kernel's side for a test build; in no image)

**What the operator said yes to** on 2027-01-02: the design, the graph side and its tests; later that day the kernel's side too, **for a test build only.** An image needs a yes of its own.
A7 was withdrawn (A6.3b), so its number stays unused. The machine is the one of [ADR 0097](0097-root-secret-of-a-cloud-machine.md).

### A8.1 · Two questions, and no visitor

| Question | Why it is worth a place |
|---|---|
| **What did my server connect to by itself?** | A server that was taken over has to call somebody: for its orders, for more tools, to hand over data, to attack others |
| **Who signed in, and from where?** | The other way in. Built for the home (A5) and used here as it is |

**Visitors are not recorded.** There is no command that takes an incoming connection, so none can be sent by mistake. A scan of the whole machine leaves no record, and no personal data
of a visitor is kept. The addresses of those who sign in, or try to, are kept as numbers for 7 days, as at home.

### A8.2 · Nothing is learned, because the machine knows its reasons

Read in the kernel's source on 2027-01-02, for a cloud machine as it is built today (`cloud,mcserve,wpa3,visitors`): Mission Control's node (`mcserve.rs`) is the only one that sends, and it begins these and no others.
The start-up tests that ask for an address and a name come after the point where such a build begins to serve, so they never run there. The kernel session read the same list from its code, and that `node.flush` is the only way out in such a build (#1815, 2027-01-02). Not watched on a real machine yet.

| What | To | Behind it |
|---|---|---|
| The time (SNTP) | UDP 123 of the router, then two fixed public addresses | A part of heqk |
| The owner's alert hook | TCP, the one address and port that the owner set | A setting |
| Its own address (DHCP) | UDP 67 | A part of heqk |

It asks no DNS, fetches no update and renews no list by itself. So each permitted destination is known before it is used.

**A fourth one is coming, and no kernel gives it yet: the one connection of an installed program** (the right `Line`, ADR 0095 A1, decided by the operator on 2027-01-02). Its first use is the external database
behind the sign-in with accounts. For this record it is a setting like the alert hook:

- **Declared** with the purpose `program`, TCP, and exactly the address and port that the owner entered, when the setting is made or read at a start. Not at each opening: the line opens again after
  every failure, and that is the same permission.
- **Withdrawn** when the owner removes the setting or the program. A new address is a withdrawal and a declaration, and the record shows the session behind the new one. This matters here more
  than for the alert hook, because a password goes to that address.
- **The address is a number.** ADR 0095 A1 also allows a name that the kernel resolves. That would begin a connection to a DNS server, and the address could change. Before names are allowed, this list needs
  the DNS server with a purpose of its own, and each resolved address has to be declared before it is used.
- **Nothing else goes through it.** The figures of a machine (ADR 0100 D3) stay on our machines, and a provider's database is not one of them.

That gives a much sharper question than at home:

1. **A declaration comes first** (class `Declared`): one address, one port, one protocol, what it is for, and for a setting also the session that made it and where that one had signed in.
   There is no "any address" and no "any port".
2. **Every connection the machine begins is a start** (`Observed`). If a declaration in force names exactly its place, it is *expected*. If not, it is **odd**, from the first one on. No training, no threshold.
3. **Both questions meet there.** A thief who signs in and sets the alert hook to an address of their own makes an *expected* connection. But the record names the session and the address behind the setting, and A5 says what else that
   session did.

**Odd is not "attack".** It says that no setting and no part of heqk had named this place. The first explanation is a new part of heqk that nobody declared, and that is a fault to mend, too.

### A8.3 · Rules of the table

- **Expected and odd starts have places of their own** (64 each), so neither pushes out the other.
- **The first 32 odd ones stay** for the window. Whoever takes over a server cannot push out how it began by making noise after it. What the other 32 places lose is counted.
- **From the fifth odd port at one address on, they share one record** ("several ports").
- **When there is no place for a declaration** (32), what it would have allowed is shown as odd. Too much is shown then, never too little. One in force is never pushed out.
- **A setting that ended stays readable** for 7 days, with its end. From its end on a start to that place is odd.
- It observes. It blocks nothing and raises no alert (ADR 0023, D10).

### A8.4 · What counts as a start

`neuro_core::outstart` reads the frame at the last place before the network card, so that no part of heqk can send past it, and only once the card has taken it: a frame that it did not take is offered again. A SYN that is sent
again because nobody answered is the same start, known by its sequence number (both from the kernel session). A TCP SYN without ACK, any UDP, an echo request, and any other protocol
inside IP count. Answers do not. **A frame that cannot be read is not passed over:** it counts as odd, "not readable".

UDP counts always because a cloud machine as built today answers nobody over UDP. **HTTP/3, the storage service, HTP or the sensor service would end that** (`storsvc`, `htplive` and `sensorsvc` send from the same loop and are in no cloud build): then this rule
has to change first, or whoever is answered would get in as a start. The kernel session says so before one of them goes into a cloud build.

### A8.5 · Limits, in plain words

- **Who takes over the kernel can also keep it from telling.** This sees a program, a server process or a setting that was turned against the owner. It does not see a kernel that lies. The record of
  the cloud's own network (flow logs) stands outside the machine and does.
- **Data that leaves inside an answer to a visitor is not seen.** The machine did not begin that connection.
- **Somebody who uses only permitted places is not odd:** the session behind the setting is all there is to see.
- **Behind a proxy a sign-in comes from the proxy's address,** and "from where" says little. The line in which the proxy names the visitor's address does not mend that: a program of any other customer of the same
  proxy can write it (ADR 0097 A2, measured 2027-01-02). It is good enough to count senders of a form, and it is **no evidence of who signed in.** So the record keeps the address that the connection came from. If the other one is ever
  shown, then beside it and as "the proxy said", never as the source. An owner who wants to know more reaches Mission Control without the proxy.
- **After a restart nobody knows which session made a setting.** The setting is read from the disk, and its session is gone. The page says so, and does not take it for a part of heqk.
- **Mission Control has to say "tried to connect".** A start is no proof that anybody answered.
- It is in memory only and begins empty after a restart. Keeping it in HSDE falls under A6.4 and its conditions.

### A8.6 · State, and whose turn it is

| Step | Whose | State |
|---|---|---|
| 1. The table, the reader of frames, the commands (`outtab`, `outstart`, `srvgraph`, proposed version 0) | K-NIR | **Done 2027-01-02**, host only |
| 2. Is the list in A8.2 whole, and is there one way out? | Kernel | **Yes to both, 2027-01-02** |
| 2b. The isolated program: `el0-graph` with the feature `server`, in the same window, under a magic of its own. A file of 16,664 bytes, 31 KiB of memory beside stack and IO region | K-NIR | **Built 2027-01-02** for QEMU and the CM5's addresses; **run in a processor emulator the same day,** never under heqk |
| 2c. The kernel's half as a library, `neuro_core::outfeed` (15 KiB): the queue, the addresses, what is told again after a reset, `complete`, and the text of the answer (A8.7). The kernel gives it an id for an address and a way to send one command, and calls it in five places. A setting that ends counts 30 s longer, because a connection that was asked for before may still leave (the kernel's finding) | K-NIR | **Done 2027-01-02,** host only |
| 3. A host for it and the feed, behind a feature of its own (`srvgraph`), in a test build | Kernel | **On `main` since 2027-01-02** (#3582); in no image, `shipping_guard.py` refuses it. A queue and an answer of its own, which `outfeed` is to replace in its next round. Run on an emulated cloud machine by the kernel session and again by K-NIR (below). Not on a real machine |
| 4. "What your server tried to connect to" in Mission Control (`Outgoing.tsx`, on Observe) | K-NIR | **Built 2027-01-02, seen on an emulated cloud machine the same day;** hidden until a device states `graph_outgoing` |
| 5. In an image | Operator | A separate decision |

**Proof of step 1** (`neuro-core/tests/srvgraph.rs`, overflow checks on, made-up traffic): a week with only the clock and the alert hook shows nothing odd; 200,000 answers to strangers leave no record; a first
connection to an unknown place is there at once, and still there after 100,000 other addresses and 65,535 ports; 100,000 refused sign-ins push out neither a session nor a start; 300,000 damaged frames and as many
random commands stop nothing. 25 faults were planted one at a time, and a test noticed each. **Not shown:** anything on a real machine, and no time was measured.

**Proof of step 2b** (`os/neuro/el0-graph/run_server.py`, by hand, in no gate): the built program runs in a processor emulator, with only the memory and the rights that the kernel gives it. 882 commands (full tables, sweeps, sign-ins,
bytes without a meaning) get the library's answer byte for byte, at both addresses. The deepest stack was 13,168 of 32,768 bytes. It refuses another magic and another version, a fault ends as a fault, and nothing is written behind an answer.
The longest call, 400 access events with the tables full, took 6.3 million instructions; the longest with starts 0.8 million. **That is no time:** an emulator knows nothing of a real processor's speed.

**Proof of step 2c** (`neuro-core/tests/outfeed.rs`): a server that fails at each of its commands is told again what is allowed, and the answer is not complete for 7 days; a start before, while and after a place is allowed is told apart inside one
beat; 100,000 starts take no address from a record that is still shown; 640 damaged answers end in "no answer" or in a well-formed one. 21 faults were planted: 19 are noticed, and the other two are checks that stand twice. 14 more in what came with the 30 s are all noticed. The file
`tests/outgoing.json` is written by this test and read by the test of the page, so the two sides cannot drift apart.

**Proof of step 3** (K-NIR, 2027-01-02, #3582 at `1d014b4b5`; `cert-gate.sh` with `SITE=1 SRVGRAPH=1`, a cloud machine in QEMU): 64 visitors, 40 silent connections and 120 quick ones leave nothing in the answer. In it are the address, three time servers and one alert to the owner's
hook, with the session that set it. One connection that nothing allowed is there at its first SYN, and its second SYN is no other. Each answer was complete. The last one is kept as it came (`os/mission-control/tests/unit/fixtures/outgoing-heqk.json`), and the page's test reads it whole.
The kernel's own feed is stricter than A8.7: after a reset of the graph, `complete` stays false until the machine starts again, not for 7 days. **In a browser on that machine** (Chromium, signed in with the owner key): the card shows the odd connection first,
then the allowed ones and the session that set the hook, with no error on the page. **Not shown:** a real machine.

### A8.7 · What the page reads (proposed to the kernel session, 2027-01-02; written by `outfeed`)

`GET /api/graph/outgoing`, for a signed-in owner. `/api/capabilities` states `"graph_outgoing": true` where the route exists.

```json
{ "since": 1767000000, "clock": true, "complete": true,
  "records": [
    { "address": "203.0.113.66", "protocol": "tcp", "port": 4444, "purpose": null, "expected": false,
      "count": 12, "first": 1767000000, "last": 1767000600, "clock": true, "session": null, "source": null } ] }
```

- `protocol`: `tcp`, `udp`, `icmp`, `ip-<number>` for any other, `unread` for a frame that could not be read.
- `purpose`: `time`, `address`, `alert`, `log`, `update`, `program`, or `null` for an odd one.
- `address`: `null` when the device does not know it any more. `port`: `null` for several ports, and where there is none.
- `session`: as in `/api/graph/access`, with `source`, the address where it had signed in. Both `null` for a part of heqk.
- `since`: when the watching began, which is the last start of the machine or of the graph.
- **Times count from the start of the machine** inside the graph and become clock time in the answer. The clock of a cloud machine jumps by decades when it is set for the first time; a sweep on that clock would forget the first minute.
- `complete`: false, for 7 days, as soon as a record was pushed out or refused, a declaration found no place, a start could not be told to the graph, or the graph began again.
  **The page says "only places that are allowed" for a complete answer alone.** A record that it cannot read makes the answer incomplete, too.

## Amendment A9 — RF records in the evidence graph, and how they may alert (✅ Accepted by the operator 2027-01-02)

In force when the operator merges the change that carries this line. It was the draft `rf-vocabulary`, which
[ADR 0099](0099-receive-only-rf-sensing.md) D5 names, and it carries out the operator's decision DEC-02 of 2026-12-24
([record](../architecture/adr-proposals/RATIFICATION_2026-12-24.md)). Detail:
[the schema](../architecture/RF_EVIDENCE_AND_ALERT_SCHEMA.md). **It adds names and rules. No RF kind is in the graph's tables
or in any image.**

### A9.1 · Rules

1. **No second graph.** RF sensing writes to the one graph of D1.
2. **D2, class `Observed`, is widened by one case.** The kernel may write `Observed` for a record received over an enrolled
   sensor's authenticated channel, after an EL0 ingest service has validated its fields. The edge names the sensor. The sensor
   itself holds no class-writing capability. A record relayed by another node stays `Declared` by that peer.
3. **Alerting.**
   - An `Observed` RF record never opens a threat alert.
   - An `Observed` record may open an **operational** alert only for a condition in the closed list of the schema, section 4.
     Adding a condition is an amendment.
   - A detection produced by an authorised deterministic rule may open a **provisional** threat alert, and only through an
     authorised alert rule that records evidence, confidence, provenance and uncertainty.
   - D2 rule 3 is unchanged: an `Inferred` record never opens an alert of any kind.
   - **A guess is no support** *(operator, 2027-01-02)*. An assessment made by a rule counts only detections and `Observed`, `Verified` or
     `Declared` records as its supports. A hypothesis says what to look at; it is never one of the two supports.
   - **A conclusion is no sighting** *(operator, 2027-01-02)*. What a rule or a model concluded is never stored as `Observed`. An assessment made by
     a rule is kept like a detection: as the kernel's record that a rule fired, outside the graph (A4).
4. **No attribution kind.** The vocabulary has no node or edge that binds an RF record to a person, an organisation or an
   intent. A fingerprint is a field on an observation; it is never a key that creates, selects or merges a `device` node.
5. **Aggregation and budget.** Only per-band, per-window aggregates enter the graph. RF kinds take a quota inside the D5
   budget, set from measurement before the kinds ship.
6. **Privacy field.** RF nodes carry a privacy class; `remote_id` stores keyed hashes by default.

Decided with it (operator, 2027-01-02): **the path from observation to alert applies to RF only**, and network detections stay
as they are; **a provisional RF alert does not change Qsecbit.**

### A9.2 · Kinds added to D1's closed set

Names are provisional, to be reconciled with the graph tables.

| Node kinds | |
|---|---|
| Added | sensor, band, `rf_observation`, `remote_id`, assessment, operational alert, peer |
| Used as they are | detection (an RF detection), explanation (a hypothesis), incident (a threat alert, with a `provisional` state) |

| Edge kind | What it says | Class |
|---|---|---|
| observed by | which sensor a record came from | Observed |
| fired on | the observations a detection fired on (a join in the kernel, A9.3 point 2) | Observed |
| about | the sensor, and for OP-12 the observation, that an operational alert is about | Observed |
| supported by / contradicted by | what speaks for and against | the writer's (D2 rule 1) |
| assessed by | the assessment of a detection or hypothesis | `Declared` when the owner made it. Made by a rule, it is a join in the kernel and no edge (A9.1 rule 3) |
| rests on (exists, D1) | the observations and senders a hypothesis rests on (A9.3 point 7) | Inferred, always |
| correlated with | two records that may belong together | Inferred, always |

### A9.3 · How the kinds fit the graph's tables (accepted by the operator 2027-01-02)

The host model of backlog G-2 ([`rf-graph-cost`](../../os/rf/rf-graph-cost/README.md)) and a reading of A2 and A4 found six gaps
in the draft. They are settled like this:

1. **An operational alert gets an edge, *about*.** A node lives only while an edge holds it (A2.3). *About* goes from the alert to
   its sensor, and for OP-12 also to the observation.
2. **RF detections follow A4.** They stay in the kernel and are not copied into the graph server. *Fired on* is therefore answered
   by the kernel, which joins a detection to the observations the graph holds.
3. **The band is part of the observation's id.** No edge names it.
4. **The privacy class is fixed for each kind** and added where the record is served, as confidence is since 2026-12-22 (D2). A
   16-byte entry has no room for it.
5. **An aggregate becomes a node only when something refers to it.** Otherwise it refreshes one standing *observed by* edge from its
   band to its sensor. One node for each window does not fit: four bands at one minute are 40,320 nodes a week, and the table
   has 16,384. The measured value of a window that nothing referred to is then not in the graph.
6. **The quota is one device's share (4,096 edges and 4,096 nodes) for all radio sensors together** (changed the same day, below)**, with Remote ID senders charged apart,** so that
   made-up senders cannot push out measurements. In the model the undivided share held a quiet scene at one-minute
   windows and a busy one at five. Against made-up senders it was split: 3,072 of each for the sensor and 1,024 of each for the senders.
7. **A hypothesis rests on the observations that its detections fired on** *(operator, 2027-01-02, added after the first six)*. Its detections are
   in the kernel (point 2), so an edge to them cannot hold it. *Rests on* stays `Inferred`, and is written only to an observation the graph
   holds already: a guess brings no measurement into the graph. It is still no support for an assessment (A9.1 rule 3).
8. **All radio sensors together have one share, and each has a fixed part of it** *(operator, 2027-01-02)*. This takes the place of "for each sensor" in
   point 6 and settles the proposal below. Remote ID senders and hypotheses have parts of their own in the same share. A sensor at the end of its part is
   refused or replaces an edge of its own (A2.2), and takes nothing from another. How large the parts are, and what the edges above 4,096 get, is settled with the measurement on a device.

**The quota is a starting figure.** The model's scenes are stated, not observed, and nothing was measured on a device. Rule 5 of A9.1
stands: it is measured before the kinds ship. The figures in point 6 counted detections as nodes.
**Taken again without them on 2027-01-02:** the busy scene holds 7,272 nodes and 7,273 edges at one-minute windows (7,610 and 14,370 before), and
14,032 edges with point 7. With the split it fits three-minute windows, and the quiet scene one-minute windows. In an undivided share an hour of made-up
senders now keeps new measurements out for a week; with the split, none.

**One share for all radio sensors together** *(operator, 2027-01-02; it takes the place of "for each sensor" in point 6)*. The split stays: 3,072 of each for what sensors measured and 1,024 of each
for senders, for all sensors together. More sensors need longer windows; the home does not pay for them. Measured twice in the host model, by `os/rf`
([`a9_scenes.rs`](../../os/rf/rf-graph-cost/src/a9_scenes.rs)) and by K-NIR beside a home ([`several_sensors.rs`](../../os/rf/rf-graph-cost/tests/several_sensors.rs)):

- **The home.** In the table: its normal week (about 5,400 nodes), one misbehaving device with its 4,096 (A2.4), and busy sensors at three-minute windows. With a share for each sensor the home lost 44 writes in ten days with two
  sensors and 501 with three. With one share for all: 1. The table begins to refuse nodes at about 13,000, not at 16,384.
- **The sensors.** One share holds the quiet scene at one-minute windows with one to four sensors. The busy scene needs 3, 7.5, 10 and 30 minutes with one, two, three and four.
- **A guess that makes its own sighting.** Without the condition in point 7, one busy sensor at one-minute windows left 2,213 observations in the graph that no sensor had observed. With it: none.

**Each sensor has a fixed part inside the share** *(operator, 2027-01-02; point 8, by `os/rf`)*: without one, a faulty sensor left a healthy one 21 of 595 observations, and with it all. **Still to be settled, with the measurement on a device:**
how large the parts are, and the edges, which go up to 5,244 in the busy scene, above one device's 4,096.

## State of the work against D10's gates (2026-12-20)

**The graph is in the shipping image since 2026-12-30; what is open today is in A6.3c.** Below is the record as it grew.

A record, not a decision. It is what HomePods' bench tests show today, read against D10, so that what is
still open is in one place. Everything below is behind bench features (`svcdeps`, `quictap`); each pull
request carried the shipping payload hash, unchanged.

**Requests**

| Request | State | Evidence |
|---|---|---|
| KN-1 `needs`, acyclic at build time | Done on the bench | `hal::svcdeps` (#2590, #2601); the row-level cycle is refused by a test |
| KN-2 service-level probes | Done on the bench, measured on the CM5 | #2601, #2614, #2623, #2661; the figures under A1.1 |
| KN-3 `Blocked` and `cause` in the journal and `/api/recoveries` | **Open.** Shadow only: the verdict is printed and served by `/api/svcdeps`; nothing is journaled and no rung is withheld | HomePods placed it after the REL-05 soak |
| KN-4 dependency-fault rows | QEMU rows done (`[P-svcdeps]`, `[P-svcdeps-live]`, `[P-wandns]`); CM5 check 1 passed; **checks 2 and 3 open** | #2639, #2661, comment on #2662 |
| KN-5 class and confidence in the served JSON | **Class and confidence: served** per edge by `GET /api/graph/walk` (bench `graphsrv`, #2748). The server gives each edge its class from the kind of event (the record has no class field, D2 rule 1) and it comes back in the walk record. **Confidence: not stored, by decision.** A 16-byte edge has no room. The operator decided 2026-12-22: confidence is a fixed value per edge kind, added by the kernel where it serves the edge; no wider entry, the budget of A2 stands. HomePods proposed the values on #2664 (950 for asked and TCP, 900 for UDP, 600 for `answered`, none measured). `answered` was then measured on the 20-day recording against the name each connection said: 3,361 of 3,666 joins correct (0.917), one laptop at 0.711; the pre-registered rule proposes **900** ([result](../research/knir-answered-confidence-results-2026-12-22.md)); HomePods serves **850**, a judgement below the rule's figure (#2751). The walk is served with class and confidence (#2748). **Next:** the server takes two new events (format 0.4): a name the connection said is `Observed`, a name joined from a DNS answer is `Inferred`, two edges beside each other (rule 2). The kernel's feed sends them since #2772 (bench `graphsrv`, QEMU only): said is the server name of a ClientHello to TCP 443; joined is everything else, after a 3 s wait for the hello; a said name that differs from the join replaces it. QUIC and HTTP Host are not read yet, so those connections are sent as joined. QUIC names are said too since #2775. **Decided (operator, 2026-12-23): a said name is served at 950, a joined name at 850**, so confidence is a function of (kind, class); built in #2778. **Run on the CM5 (HomePods, 2026-12-23, a Pi following a script, not a phone):** every connection that named a service was said and none of them was also joined (TLS and QUIC), the one with no server name was joined, the one that named another service than its answer sent only the said edge; served 950 and 850; 45 events delivered, 0 dropped; the tap 333 ns a frame, worst 5.6 µs. Two said events in that run are unexplained. The old `EV_ANSWERED` event is removed from the format (0.5); nothing sent it since #2776. **What the split costs in edges (K-NIR, 2026-12-24, the 20-day recording, a count, not pre-registered):** the most `answered` edges held in a 7-day window go from 3,137 to 3,780 with 29 devices (said 1,395, joined 2,385 at the end), about 640 more of 40,960 slots; waiting 5 s in place of 3 s changes it by 2 edges. An HTTP Host is a said name too (#2783). **A phone in real use (HomePods, CM5, 2026-12-24, one iPhone, 20 minutes, counts only):** 487 names said (374 of them from QUIC) and 164 joined; where a hello and a waiting join were both there, **67 of 352 (19 %) named another service than the join**, against 8 % of joins on the 2016 recording; 0 events dropped, the tap 259 ns a frame over 111,237 frames. So the join is less often right on present-day traffic than the 850 served for it assumes; one session is not a measurement. **Decided (operator, 2026-12-24): 850 stays for a joined name.** No household or personal traffic is collected for it. Measured the same day on public data in its place: CICIoT2023's benign captures (2023, lab IoT, run by Neuro on the sealed archive, spent data) give 842 of 857 joins correct, 0.98; the pre-registered rule caps at 850, so no change ([result](../research/knir-answered-ciciot2023-2026-12-24.md)). Open: the walk over HTTP serves only what fits one answer (463 of 874 edges), many clients | `neuro_core::graphtab::set_write_class`, `graphsrv` format 0.5, #2748, #2751, #2772, #2775 |
| KN-6 the records an edge store needs | **On the bench:** the server is hosted and fed from traffic, run on the CM5 with one client. **The id-to-name record is on the bench** (#2828): 2,048 names in 128 KiB, the walk shows `name` beside the id on `asked` and `answered` edges; an id two names made shows none, a full set gives up its least recent name (`names_held`, `names_full`, `names_clash`). CM5, real traffic: 33 of 33 name edges carried a name. **Decided (operator, 2026-12-24): the registered-domain rule stays** (two labels, three when the second-to-last has 3 characters or fewer): it can show one owner as two nodes (`www.gnu.org`, `gnu.org`), it never merges two owners, and every id and DNS fingerprint is made from it; no public-suffix table. Open: the sweep and slot reuse on metal, many clients | #2719, #2723, #2725, #2729, #2828; comments on #2664 |
| KN-7 QUIC Initial decoder | Done on the bench: decoder fuzzed, on the datapath for IPv4 and IPv6, load-tested | #2626, #2632, #2636, #2645, #2658 |
| KN-8 certificates | Waiting, as decided | |

**D10's gates**

| Gate | State |
|---|---|
| Break a needed probe: the dependent is `Blocked`, not restarted, and returns with no rung | Passed in QEMU on the real EL0 servers, in shadow. **On metal: open** (check 2, the WAN cable pulled; it needs the operator at the bench) |
| Detection coverage: a fault with the row's own probe disabled is found by a dependent's probe | Passed in QEMU (`[P-svcdeps-live]`, #2673, 2026-12-20). On metal: not run |
| Two faults on one chain | Unit-tested in `hal::svcdeps` and a QEMU row (`[P-svcdeps-live]`, #2673). On metal: not run |
| The probes fit the access-point loop's budget | **Passed on the CM5:** 1,659 µs worst against 3.9 ms |
| The 1,000-injection campaign and the ADR 0023 matrix unchanged | **Not run with the resolver acting.** It cannot be until KN-3 leaves shadow |
| An old warm-reset snapshot reads as "no cause" | **Open**, with KN-3 |
| No alert, notification or enforcement from an `Inferred` edge | **Checked in CI on the sources since 2026-12-30** (A6.3c). The graph server returns edges and decides nothing; nothing in the reflex or the supervisor reads it (D4). The one `Inferred` edge today is a joined name. **Open, HomePods:** a row that shows a walk with `Inferred` edges raises no alert and changes no verdict |
| A server with only the `Inferred` capability cannot write another class | **Passed on the host** (2026-12-24, wire format 0.6): `CMD_EVENTS_INFERRED` applies only a joined name; every other kind is refused, counted (`events_refused`) and stores nothing (`tests/graphsrv.rs`). No such writer exists yet: the kernel is the only caller and uses `CMD_EVENTS`. **Open, HomePods:** route a second writer's channel to this command when one exists |

**D7, as the operator decided for the bench on 2026-12-20** (recorded by HomePods in #2658; repeated here
so the ADR carries it):

- Rule 126 on QUIC is **observe and alert only. No drop.** A per-device shadow decision is counted
  (`would_block_126`) and agrees with TCP enforcement in the seven paired cases tested.
- Four first flights are assembled at once, accepted provisionally; a flight expires after 3 s; a full
  table evicts the oldest. State is 28,480 bytes.
- Open before any promotion: owner allow and block in the paired test, the CM5 measurements with a real
  phone's HTTP/3 over IPv4 and IPv6 (check 3), and an observe-only soak.

**What this leaves, by owner**

- **Operator, at the bench:** check 2 (pull the WAN cable) and check 3 (a phone's HTTP/3).
- **Operator, by decision:** open items 3 and 4. (Amendment A2 and its 128 KiB: accepted 2026-12-20.)
- **HomePods:** KN-3 after the soak, and with it the snapshot gate and the injection campaign; a test for
  detection coverage; a QEMU row for two faults on one chain. (Both rows done
  2026-12-20 in `[P-svcdeps-live]`, #2673.) Also theirs, found on the CM5: with the WAN carrier cut for four minutes the blame went to
  `dns.resolver`, because `wan.link` reads the DHCP lease and a lease outlives a carrier loss. `wan.link`
  gets a carrier check and check 2 is rerun.
- **Neuro (D4 gives it the graph server):** the fixed tables of Amendment A2 in Rust. **Written
  2026-12-20** as `neuro_core::graphtab`, bit-exact against `tools/neuro-research/graph_table_ref.py` on
  the host. It is in no image. Next: HomePods times insert and touch on the CM5 in a bench build (waiting on an in-place initialiser:
  the table is about 900 KB and `const fn new` would put it in the image's `.data`, asked on #2671; done in
  #2678 and timed, see A2.5 item 2). The two-hop walk is `GraphTab::walk` (#2710). **The server is written
  2026-12-21**: `neuro_core::graphsrv` (the wire format and the command handler, tested on the host against
  the reference) and the shell `os/neuro/el0-graph`. It builds for the CM5 target and has not been run: its
  kernel host, its address range and its format in `hal` are HomePods'. Its window as proposed is 1,088 KiB
  (the 899 KiB table and the code in a 1 MiB image, 32 KiB of stack, 32 KiB of IO). The server keeps ids,
  not names: the 128 KiB of name records in A2.1 are the kernel's id-to-name record (KN-6), outside this
  window. KN-6 has started on the bench: the kernel hosts the server (#2723) and feeds it (#2729); see A2.5 item 6. KN-5 can start. One fact the fixed layout adds: a node has two
  buckets of 8 and never moves, so the node table refuses nodes from about 86 % full (14,000 of 16,384),
  not at the cap. The traffic A2 was measured on peaks below 9,000 nodes and is unaffected.
- **Whoever can fetch the dataset:** the primary recording run (A2.5).

