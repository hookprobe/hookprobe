<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0089 — One evidence graph with stated evidence classes, and service contracts in the supervisor

**Status:** ✅ **Accepted by the operator 2026-12-17** (proposed the same day, #2588), with **Amendment A1
(below): ✅ Accepted by the operator 2026-12-17** (#2602, #2609), which corrects D3 as HomePods asked and
adjusts one line of D1. The acceptance is in force when the operator merges the change that carries this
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

1. **Accept, amend or reject** D1 to D10.
2. **The budget (D5).** 1 MiB and a seven-day target, or other numbers to measure against.
3. **Label reasons (D6).** The closed list, and whether "other" is enough without text.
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
