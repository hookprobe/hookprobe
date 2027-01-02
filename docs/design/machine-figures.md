<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# What one heqk machine says about itself: the list of names

**Status: 2 January 2027, for [ADR 0100](../adr/0100-knowing-load-before-adding-machines.md) (proposed; the operator said yes to this list).**
The list itself is [`docs/factory/machine-figures.json`](../factory/machine-figures.json), beside the backlog, where no factory run may write. Gate g0
checks it (`tools/factory/figures.py`). Nothing collects the figures yet.

## Why a list

To know when a machine needs more room, somebody has to count: memory, processor, people signed in, visitors turned
away. A heqk machine already answers some of this to its own Mission Control, each figure under the name of the screen
that first needed it. A figure that is to be kept over months needs one name that stays, a unit, and a rule for "not
known". Otherwise two readers count the same thing in two ways, and a history breaks when a key is renamed.

This list is **heqk's half**. It names only what a heqk machine serves about itself. What a service on top of heqk
counts (its accounts, its devices, its tunnels) is not described in this repository.

## What is in an entry

| Field | Meaning |
|---|---|
| `name` | The name that stays. Lower case, parts joined by a dot, the source first: `machine`, `signin`, `visitors`, `tunnel`, `answer` |
| `unit` | What is counted, and in what |
| `kind` | `fact` does not change while the machine runs. `level` is the value now. `counter` only goes up, and begins at 0 with each start |
| `state` | `served`: a device answers it today. `missing`: no answer holds it |
| `api` | For `served`: the request, the kernel file that writes the answer, and the keys. The same form as `api` in [`docs/factory/backlog.json`](../factory/backlog.json), so that the same check can read it |
| `not_on` | `["cloud"]` when the cloud image gives no value for it, and `note` says why |
| `not_known` | What the answer looks like when the device cannot say |
| `owner`, `why` | For `missing`: who could serve it, and what it would be good for |
| `store` | How the figure is kept over time: its number, the unit it is stored in and its parts, or why it is not stored. See below |

## Served today

The check finds the request and every key of these ten entries in the kernel's source, and that neither the image for the CM5 nor
the one for a cloud machine leaves the request out. **All ten were asked of a running machine, on the model of an Oracle
machine** (below). None was asked of a real cloud machine.

| Name | Request | What it is |
|---|---|---|
| `machine.memory.total_bytes` | `GET /api/capabilities` | The memory that the machine has |
| `machine.memory.used_bytes` | `GET /api/health` | What is used of heqk's own two stores, and the pressure. Not all of the machine's memory |
| `machine.cores.found`, `machine.cores.running` | `GET /api/capabilities` | Processor cores found, and cores that run. The cloud image works on one core |
| `machine.cpu.part_us` | `GET /api/recoveries` | Processor time of each walled-off part in the last second, with its budget and how often it was held back |
| `machine.storage.used_bytes` | `GET /api/system` | Used and total room of the data volume |
| `machine.restarts` | `GET /api/health` | The last crash, and how many came in a row |
| `machine.frames` | `GET /api/health` | Frames seen, passed on and dropped since the start |
| `signin.sessions_now` | `GET /api/session` | Sessions that are live now |
| `signin.events` | `GET /api/access` | Sign-ins, refused keys, denied requests and changes since the start |

### Asked of a running machine, 2 January 2027

The model of an Oracle machine in QEMU: an emulated Neoverse-N1 with four cores and 2 GiB, which describes itself by ACPI and
has no device tree. A test build with the cloud image's features and `vmgate` (the model has no random numbers). The machine
got a data disk and a certificate as an owner gives them, and the six requests were asked over HTTPS with the owner signed in.

| Figure | On the model |
|---|---|
| `machine.memory.total_bytes`, `machine.cores.found`, `machine.cores.running` | **Not there.** `GET /api/capabilities` has no `hardware` object. They have `not_on` for a cloud machine now |
| `machine.memory.used_bytes` | There: 236,192 of 1,048,576 bytes of the heap, 5,124,096 of 505,413,632 bytes of frames, pressure 22 |
| `machine.cpu.part_us` | There, for seven parts |
| `machine.storage.used_bytes` | `null`, as its entry says |
| `machine.restarts`, `machine.frames` | There |
| `signin.sessions_now`, `signin.events` | There: one session, one sign-in. The rows beside the totals hold the address of whoever signed in, so a reader takes the totals only |

So a cloud machine says how full heqk's own stores are, and not how much memory or how many cores it has. Whether the clock is
set is in the answer already: `clock` in `GET /api/health`, "unsynced" on the model.

### The same machine under load, 2 January 2027

Two runs on the model, each read by the signed-in owner in between: 500 requests on one connection, 100 new connections one
after the other, 12 more sign-ins, then 560 new connections in 2, 4 and 8 lanes side by side. Every request was answered, no
frame was dropped and nothing crashed.

| Figure | What it did |
|---|---|
| `machine.memory.used_bytes` | **Nothing.** Heap, frames and pressure were the same number in every one of 66 readings |
| `machine.cpu.part_us` | The only one that moved. The part that serves HTTPS went from 2 to 3 thousandths of a second at rest to between 24 and 160, mostly 70 to 100, with 213 once, of the 500 it may use. It was never held back |
| `signin.sessions_now` | Rose to 8 and stayed there. The ninth sign-in put the oldest session out. The count of sign-ins went on to 13 in each run, and no count says that five were put out |
| `machine.frames`, `machine.restarts` | Frames went up, none dropped, no crash |

What this says for a recommendation, and what it does not:

- **Memory in use is no sign of load of this kind.** It may still be a sign of something that was not tried here.
- **More lanes brought no more connections:** about 9 new connections in a second with 2, 4 and 8 lanes alike, while the part
  that serves HTTPS used a fifth of its time at most. So the time went somewhere that no figure shows. This is what
  `machine.cpu.busy_share` under Missing is for. The 9 is the speed of an emulated processor on a Mac and says nothing about
  a real machine.
- **A full table of sessions looks like a calm one.** Whoever reads `signin.sessions_now` has to know that 8 is the most.

Not shown by this: a real cloud machine, the image as it ships (without `vmgate`), a public website with visitors, the
tunnel, and load that lasts longer than two minutes.

## Missing

Seven figures that the need for this list asks for have no answer on a device today. Each of them is the kernel's to
serve, and none is asked for here: this page only says that they are missing.

| Name | Why it matters |
|---|---|
| `machine.cpu.busy_share` | Only the walled-off parts are measured, not the machine as a whole |
| `machine.uptime_s` | Every counter begins at 0 with a start. A reader of two values has to know whether a start lay between them |
| `visitors.now`, `visitors.turned_away` | The door of a public website has limits and counts nothing. "Turned away" is the figure that says a website needs more room. No free place and too many new ones are two reasons, counted apart |
| `tunnel.up` | The device knows whether its tunnel is up, and no answer shows it |
| `signin.people_now` | It needs the sign-in of ADR 0092, which is in no image. Until then a device has one person |
| `answer.read_at` | The time of the reading, in every answer that holds a figure. A count without its time looks like now. Only `GET /api/recoveries` carries a time today, and that one is the device's tick counter, not a date |

## How a figure is kept over time

The operator said yes on 2 January 2027 to one record an hour for each figure
([the draft](hsde-counts-2027-01-02.md)). A record holds a number and not a name, and a value of 32 bits. So each entry has `store`,
for served and for missing figures alike. **Nothing writes such a record yet.**

| In `store` | Meaning |
|---|---|
| `number` | 1 to 65,535. The figure's number in a record. It is there once, and it is never used for another figure |
| `unit` | The unit a value is stored in: `count`, `KiB`, `microseconds`, `seconds`, `per_thousand` or `yes_no` (1 or 0). Bytes are always stored in KiB: a level up to 4 TiB, a rise up to 4 TiB in an hour |
| `parts` | For a figure with several values: each part's number (from 1) and its name. A figure without parts has part 0 in a record |
| `parts_of` | The parts are a list in the kernel's source, in its order. The check reads that list: when the kernel adds a name, the gate is red until the figure has the part |
| `each` | For parts that have no names, such as cores: part 1 is the first one, up to `most` |
| `not` | In place of a unit: the figure is not stored, and why |
| `note` | What of the answer is stored and what is left out |

What the 17 entries say:

| Figure | Number | Stored as | Parts |
|---|---|---|---|
| `machine.memory.total_bytes` | 1 | KiB | |
| `machine.memory.used_bytes` | 2 | KiB | 1 the heap, 2 the frames. Their limits are not stored |
| `machine.cores.found`, `machine.cores.running` | 3, 4 | count | |
| `machine.cpu.part_us` | 5 | microseconds | The kernel's nine walled-off parts (`COMPONENTS`), 1 to 9 |
| `machine.storage.used_bytes` | 6 | KiB | `used` only |
| `machine.restarts` | 7 | **Not stored** | It is a text and two numbers. Every record carries the number of its start, so a restart shows there |
| `machine.frames` | 8 | count | 1 seen, 2 passed on, 3 dropped. `hosts_active` is a level and is left out |
| `signin.sessions_now` | 9 | count | |
| `signin.events` | 10 | count | The kernel's seven kinds (`WHAT_NAMES`), 1 to 7 |
| `machine.cpu.busy_share` | 11 | per_thousand | Each core, 256 at most |
| `machine.uptime_s` | 12 | seconds | |
| `visitors.now` | 13 | count | |
| `visitors.turned_away` | 14 | count | 1 no place, 2 too many new ones |
| `tunnel.up` | 15 | yes_no | The yes or no only. Handshakes and records are counters and need a figure of their own |
| `signin.people_now` | 16 | count | |
| `answer.read_at` | 17 | **Not stored** | Every record carries its own time |

**What stays for ever, once it is on `main`:** a figure's number, its kind and its stored unit; a part's number; and no name moves to
another number. A name may be corrected, and figures and parts may be added. Gate g0 compares the list with the one at the common commit
with `main` and is red otherwise. Where git cannot give that commit, the check says that nothing was compared and is not red for it.

**Not decided by this:** whether the limits of the two memory stores and the total of the data volume should be stored too. They
change only with a new image or a new disk, and the answer of the day gives them. Leaving them out can be changed later; a number
given once cannot be taken back.

## Rules for every figure

1. **A count, never a list.** No address, no name of a person, no name of a device. `signin.events` takes the totals
   of `GET /api/access` and leaves the rows beside them, which hold addresses.
2. **A visitor is never recorded** (ADR 0089 A8.1). `visitors.now` and `visitors.turned_away` would be two numbers for
   all visitors together.
3. **"Not known" is said, not guessed, and it is never 0.** In Mission Control, as the brand session proposes: before
   the device has answered, "Checking…" and a dash in place of the number; when the answer does not hold the figure,
   "Not reported"; when nobody counts it, no row at all. A report or a document says "not measured".
4. **A renamed key is a change of this list,** in the same pull request as the kernel's change. So is a new name in a kernel list
   that a figure's parts come from.
5. **A figure that is only in some builds says so.** `machine.storage.used_bytes` is null in the cloud image, which is
   built without the feature `appersist`.
6. **A figure carries the time of its reading.** Whoever keeps a figure keeps that time with it.
7. **A sum is for the whole machine.** Bytes, requests and handshakes are never summed for one session or one customer,
   so that nobody can read one customer's use out of a figure.

## What is open

- **What the check cannot see.** It reads the source. A request that is there and answers `null` on a cloud machine has to be
  found on one, and then gets `not_on`.
- **History.** A device answers for now, and keeps nothing over time. Where a history is kept is one of the open points
  of ADR 0100.
