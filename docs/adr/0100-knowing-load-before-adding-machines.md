<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0100 — Knowing the load before adding machines: counts at the source, a recommendation, and a person who acts

**Status:** 🟡 **Proposed 2027-01-02, D3 decided by the operator the same day.** Nothing else of it is accepted, and nothing of it is built but the list of names and its check. The operator asked on that day how
HookProbe gets to know its users, devices, tunnels, load and cost, and how it grows without paying for room it does not
need. This is the conductor's draft of the answer for heqk. The sessions are aligning on it, and the software factory is to propose
instructions; it has answered, and the list follows those. The points the operator has to decide are at the end.
**Deciders:** operator; os-architect; security.
**Relates to:** ADR 0023 (one place enforces), ADR 0047 (heqk everywhere), ADR 0062 (one customer on a tunnel's other
end), ADR 0083 (HTP v2), ADR 0084 D1, D4 and D10 (what a factory run may do), ADR 0089 A8 (the graph of a server),
ADR 0092 (sign-in), ADR 0095 (rights of a program), ADR 0097 (a cloud machine),
[`docs/design/g19-wire-format.md`](../design/g19-wire-format.md).

## Context

A machine that serves many people has to be the right size. Too small, and people are turned away. Too large, and money
is spent on nothing. To choose, somebody has to know eight things at any time: how many people have an account, how many
are signed in, how many devices are enrolled and online, how many tunnels are up and how busy they are, where the
traffic comes from, what is near its limit, whether the same work fits on less, and when to add or remove room.

The count of users alone does not set the size. Ten people with heavy traffic can need more than a thousand who are
idle.

What heqk can say today, read in the source on 2 January 2027:

| Question | Today |
|---|---|
| Memory and cores of a machine | Served, as facts (`GET /api/capabilities`) |
| Memory in use | Served for heqk's own two stores, not for the whole machine (`GET /api/health`) |
| How busy the processor is | **Not served.** Only the walled-off parts are measured (`GET /api/recoveries`) |
| Sessions that are live | Served (`GET /api/session`). A device has one person, the owner |
| People with a session | **No.** The sign-in of ADR 0092 is in no image |
| Visitors of a public website, and how many were turned away | **Not counted.** The door has limits (`os/kernel/kernel/src/mcserve/doors.rs`) and no counter |
| A device's own tunnel | Known inside (`status` in `os/kernel/kernel/src/g19.rs`), shown nowhere |
| Sessions at the other end of the tunnels | Outside this repository |
| History of any of these | **None.** A device answers for now |

The whole list is [`docs/design/machine-figures.md`](../design/machine-figures.md): ten figures are served and seven
are missing.

Three facts limit what can be decided:

1. **heqk has no Linux and begins few connections.** A heqk server begins only connections that are declared (ADR 0089
   A8.2). A provider's agents, functions and machine groups expect their own software on the machine. On heqk each of
   them would be a new connection to the outside and a new secret on the machine.
2. **The first cloud machine is at its free limit.** The free 4 cores and 24 GB are fully used by the machine that runs
   today ([`os/kernel/tools/oci-a1/README.md`](../../os/kernel/tools/oci-a1/README.md)). More room costs money from the
   first step on.
3. **A tunnel is a session with keys.** It cannot be handed to another machine like a web request.

## Decision

Every point below is **proposed**, except D3.

### D1 · Each figure is counted where the truth is, under one name

| Figure | Its source |
|---|---|
| What a machine has and uses | That heqk machine |
| Sign-ins, sessions, people | The sign-in on that machine (ADR 0092) |
| Visitors | The door of the public website on that machine |
| Sessions, handshakes and bytes of tunnels | The other end of the tunnels |
| Devices that belong to a customer, and which are online | The service that the devices report to |

Nobody works one figure out from another. The count of people is not taken from the count of devices or tunnels. An
open socket is not a tunnel: a tunnel is a session that has finished its handshake.

Every figure carries the time of its reading.

The names, units and the form of "not known" for heqk's figures are in
[`docs/factory/machine-figures.json`](../factory/machine-figures.json). A change of a key in the kernel changes that file
in the same pull request.

### D2 · A figure is a count, never a list

No address, no name of a person, no id of a device, a session or a tunnel is part of a figure, or a label on one.

- **Visitors** are two numbers for all of them together. A visitor is never recorded (ADR 0089 A8.1).
- **Regions**, if the operator wants them, are a count for each country. The address it was taken from is not kept.
- **A view of more than one customer** holds counts only. No role sees the data of all customers.
- **A sum is for a whole machine.** Bytes and handshakes are never summed for one session or one customer.

### D3 · The figures of a heqk machine stay on our own machines **[decided 2027-01-02]**

A heqk machine sends its figures to no monitoring service of a provider. It holds no secret for one, and begins no
connection to one.

Where a history is kept is open. heqk's own event store
([`docs/design/heqk-event-store-2026-12-29.md`](../design/heqk-event-store-2026-12-29.md)) could keep it. That store is
in no image, and it goes into none without the operator's word.

### D4 · Three steps, in this order, and each needs its own yes

1. **Count.** The figures are served, kept, and compared by hand with a second source until they are right.
2. **Recommend.** From the figures: hold, look, or more room is needed.
3. **Act.** A machine is added, made larger or smaller, or taken away.

No step begins before the operator has said that the one before it holds. This record proposes steps 1 and 2. Step 3
stays as it is today: a person does it.

### D5 · The recommendation is arithmetic

It is a function of the figures and of limits that the operator has set. The same figures give the same answer. Each
answer names the rule that gave it and the figures it read.

- A figure that is missing or too old gives "hold: not known". It is never read as 0.
- **No model decides.** A model may put an answer into words for a person. It cannot change the answer.
- The limits come from measurement. Nobody writes down how many tunnels a machine can hold before that has been
  measured on that kind of machine.

### D6 · This part never acts on a machine

It does not create, resize, stop or delete a machine. It does not change a name in the DNS or a rule of a firewall. It
holds no secret that could.

The same holds for the software factory: a factory run never does any of these. ADR 0084 D1 and D4 already say it in
other words. The software factory session takes the sentence into ADR 0084, in the pull request that brings the pages into
its backlog.

If a later decision lets software do one named operation, it is a record of its own, with a budget that cannot be
passed, a record of every action, and a way back.

### D7 · It is kept apart from trust and from enforcement

- It holds no key that signs an image, a rule pack, a list or a plan, and it cannot change what a device trusts at its
  start.
- It cannot change a device's policy.
- Its figures are for people and for the recommendation. They are never an input to `decide()` (ADR 0023). Enforcement
  keeps the measurements of its own.

### D8 · A running tunnel is never moved, and an idle processor is no reason to stop a machine **[vision]**

There is one other end today, for one customer (ADR 0062). If there are ever more:

- only a **new handshake** goes to another one, and the device chooses it from its signed settings, as it chooses its
  one other end today;
- a session that is up stays where it is until it ends or the device makes its next handshake;
- a machine is taken away only when it holds no session. A machine that holds many quiet tunnels has an idle processor
  and is still in use.

### D9 · Mission Control shows the figures of its own machine

A page shows a figure that the machine serves, and never a sample. The brand session's proposal of 2 January 2027:

- **No new section.** Load goes on `/admin/health` as one more card, sign-ins on `/admin/identity`. A card for tunnels
  exists only on a machine whose manifest says that it has that part.
- **Three cases, and never a 0.** Before the machine has answered: "Checking…" and a dash. The answer does not hold
  the figure: "Not reported". Nobody counts it: no row.

The pages are built through the factory's backlog (ADR 0084 A4), one small item for each, after the kernel serves the
figure: the planner already refuses an item whose figure the device does not serve.

## What this record does not decide

- What a service on top of heqk counts, and how. That is not in this repository.
- What the machines cost. That needs a look at the provider's account, which no session has.
- A second region, or machines that are added by software.
- The name of this part in the product. The brand session proposes none: the screen is called "Capacity", and the
  operator decides.

## State of the work, 2027-01-02

The list of names is written, and gate g0 checks it: every figure that is called served has its request and its keys in the
kernel's source, for the CM5 image and for the cloud image. The pages are in the factory's backlog, on hold. Nothing else is built, and none of them was asked of a running cloud machine.

Views of the sessions on 2 January: the software factory session agrees with D3, with the order of D4 and with D9. The kernel session agrees, above all with D5 and D7. It counts sessions and people by a number without a name, and keeps counts out of
the graph: the graph holds evidence.
The first long test of a heqk server is the first chance for real figures, so the list should be in place by then.

## Consequences

- The kernel gets seven requests for figures that are missing. None is asked for by this record: each needs the kernel
  session's view and the operator's yes.
- A history needs a place to live, and that place is not chosen.
- Until the figures exist, every statement about load is a measurement by hand on one day.
- Growth gets slower at first and cheaper later: a machine is added because a figure says so.

## Open items (for the operator)

| # | Question | Proposal |
|---|---|---|
| 1 | Is the order of D4 right, with step 3 left to a person? | Yes |
| 2 | Where is the history kept? | heqk's event store, once it may go into an image. The way is drafted in [`hsde-counts-2027-01-02.md`](../design/hsde-counts-2027-01-02.md); the operator said yes to its first three points on 2 January 2027 (one record an hour, viewers may read, the operator's own tenant), as the software factory reports. Nothing of it is built, and the event store in an image keeps its own decision |
| 3 | D2: may a count for each country be kept for devices? | Yes for devices, nothing for visitors |
| 4 | The seven missing figures: which of them are wanted, and when? | `visitors.turned_away`, `machine.uptime_s` and `answer.read_at` first: they are small (the kernel session's view). `machine.cpu.busy_share` has to be measured properly before |
| 5 | The name of this part | None. The screen is called "Capacity" (the brand session's proposal) |
