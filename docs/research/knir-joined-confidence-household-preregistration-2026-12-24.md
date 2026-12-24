<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Pre-registration: the confidence of a joined name, measured on the device (2026-12-24)

**Status: written before any household run exists.** It fixes what a longer run on the CM5 must count and
how its result turns into a value, so that the run is a measurement and not a second anecdote. The run is
HomePods' and the operator's (bench CM5, bench feature `graphsrv`); this document is K-NIR's.

## Why

A joined `answered` edge (a name attached to an address through a DNS answer, class Inferred) is served
at 850 per mille. That value rests on the 2016 recording: 0.917 of joins correct per edge, 0.974 per
connection ([result](knir-answered-confidence-results-2026-12-22.md)). On 2026-12-24 one phone on the CM5
for 20 minutes gave 285 of 352 per connection, 0.81 (#2664). The operator kept 850 until there is more
than one session. This says what "more" is.

## What is counted

The feed's own counters, as they exist since #2772 (`GET /api/graph`):

- `said_same`: a connection said a name, a join was waiting for it, and the two names are the same
  registered domain.
- `said_other`: the same, and the names differ.

Wanted per device as well as in total. Nothing else is needed: no capture, no names leave the device.

## The run

- Household traffic through the CM5's access point, as people use it. Not a script.
- **At least 7 days in a row** on one image. A reboot inside the 7 days is allowed if the counters are
  read before it and added.
- **At least 3 client devices**, at least one of them a phone or a laptop.
- **At least 2,000** connections in `said_same + said_other` in total.
- If any of the three is not met, the run is reported and **no value is proposed**.

## The figure and the rule, fixed now

1. **Precision per connection** = `said_same / (said_same + said_other)`, pooled over all devices.
2. Reported beside it: the same per device, and the lowest device with at least 200 such connections.
3. **Proposed value for a joined name** = the pooled precision in per mille, rounded down to a multiple of
   50, and **never above 850**. Never below 500: under that the proposal is to stop writing joined edges
   for ports where a name could have been said, which is a design question and not a table value.
4. It is a proposal to the operator. No threshold here is moved after the run is read.

## What this cannot show, known now

- **It measures the join on connections that said a name.** The joined edges that are written are for
  connections that said none: other ports, other protocols, a hello that came late. The figure is assumed
  to carry over. Nothing on the device can check a join that no name contradicts.
- **Per connection, not per edge.** On the 2016 recording the per-edge figure was 6 points lower than the
  per-connection one, because busy edges are more often right. The value is served per edge, so this
  figure is likely the kinder of the two. The cap at 850 is there for that reason.
- **One household.** Its mix of services sets the figure. A second household would be a second figure.
- A device that resolves names elsewhere (DNS over HTTPS, a relay) has few waiting joins and adds little.

## Addendum A (2026-12-24): no private device. University captures Neuro already holds, in its place

**Written before any figure under it exists.** The operator's objection, the same day: this asks for
traffic from a private household or the operator's own devices, when the question can be put to public
university captures that Neuro's work already uses. That is right. **The run described above ("The run")
is withdrawn, and so is any series of bench sessions with personal devices.** Nothing is to be collected
from a private machine for this question.

### The question, restated

One number: when a name is attached to an address through a DNS answer, how often is it the name the
connection itself said. It decides one served value, the confidence of a joined `answered` edge (850
today). A joined edge is class Inferred: it opens no incident, raises no alert and feeds no decision (ADR
0089 D2 rule 3). So the number changes a label an operator reads, nothing else.

### The data, fixed now

**CICIoT2023 (University of New Brunswick, Canadian Institute for Cybersecurity, 2023), the four benign
captures** `Benign_Final/BenignTraffic*.pcap`, from the archive pinned in doc 94 and doc 99
(`docs/research/neuro/94_…`, `99_…`). Full packets, 105 lab IoT devices, traffic seven years newer than
the UNSW recording. Docs 94 and 99 spent these files for the kernel's detectors; they have not been read
for names, and this use does not train or tune anything.

The archive is on the operator's capture host. It is not reachable from the session that wrote this, so
the run is for whoever holds the archive (Neuro's runner for docs 94 and 99).

### The method, unchanged

`tools/neuro-research/answered_truth.py` with `--auto-devices` (changed 2026-12-24, before any CICIoT2023
file was read): the repository holds no device list for this dataset, so a device is every MAC that sends
from a private IPv4 address to a public one. Checked on one day of the UNSW recording, where it gives the
same counts as the device list (432 joins judged, 419 correct, both ways). Nothing else in the tool moves.
Definitions and figures are those of
[`knir-answered-confidence-preregistration-2026-12-22.md`](knir-answered-confidence-preregistration-2026-12-22.md):
the join is the answer memory (4,096 in sets of 4, 24 h); the truth is the TLS server name or HTTP Host
of the connection's first data packet; the figure for the table is **edge precision**.

### The rule, fixed now

- At least **200** joins judged: the value proposed for a joined name is the edge precision in per mille,
  rounded down to a multiple of 50, **never above 850**. Fewer: no value is proposed.
- It is a proposal to the operator. No threshold is moved after the run is read.

### What this cannot show, known now

- **A lab, not a home.** Scripted and idle device traffic, no people browsing. The one phone session of
  2026-12-24 (0.81 per connection) was personal browsing, which is where shared front ends are thickest;
  this data may well give a higher figure than a person's phone would.
- **No QUIC truth.** The tool reads TLS over TCP and HTTP; a device that speaks QUIC is judged only on its
  TCP connections.
- The captures are hours, not days: the 24 h answer memory is never full and never ages out.
- If the captures hold fewer than 200 judged joins, the question stays open and 850 stays.

**Run 2026-12-24:** [`knir-answered-ciciot2023-2026-12-24.md`](knir-answered-ciciot2023-2026-12-24.md). Edge precision 0.9825 on 857 joins; the value stays 850.
