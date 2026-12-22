<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Pre-registration: how often an `answered` edge names what the device meant (2026-12-22)

**Status: written and committed before the measurement is run.** The tool is
`tools/neuro-research/answered_truth.py` at this commit. The recording is the 20-day one the graph budget
runs used (29 devices, a development set). It has been read three times for the budget, never for this
question: no figure below has been looked at.

## Why

ADR 0089 D2 gives every edge a confidence. The operator decided on 2026-12-22 that it is a fixed value per
edge kind, served by the kernel. HomePods proposed the values on #2664 and asked whether the measurement
can replace the one that is a guess: `answered`, at 600 per mille. The other kinds are packets the data
plane saw. `answered` is a join: a name is attached to an address because the device was given that
address in a DNS answer within 24 hours.

## Question

When the feed writes `answered(name, address)` for a device's connection, how often is `name` the name the
device meant on that connection?

## What is measured

- **The join**, as ADR 0089 A2.2 and the kernel's feed do it: at a TCP connection's SYN from a listed
  device, the answer memory is asked for (device, address). The memory is the model of the one that
  exists: 4,096 entries in sets of 4, 24 hours, one name per (device, address), the latest answer wins.
  The name is the registered domain of the DNS question.
- **The truth**: what the device said in the first data packet of that connection, within 30 seconds of
  the SYN: the server name of a TLS ClientHello, or the Host header of an HTTP request. Reduced to the
  registered domain by the same rule. An address literal as Host is not a name.
- A connection is **judged** when it has both a joined name and a truth: **match** or **mismatch**.
  A connection with a truth and no joined name is counted (`no_name`) and is not part of the precision: it
  writes no edge.
- A **join** is one (device, address, joined name). It is judged when at least one of its connections has
  a truth. It is **correct** when more of those connections match than mismatch; a tie is wrong.

## The figures, fixed now

1. **Edge precision** = correct joins / judged joins. This is the figure for the table, because the
   confidence is served per edge, not per connection.
2. Connection precision = matches / (matches + mismatches). Reported beside it.
3. Both by source (TLS, HTTP); per device; the lowest device with at least 20 judged joins.
4. The same connection counts with an answer memory of no size limit, to show whether the 4,096-entry
   table changes the answer.
5. The 25 most frequent (joined name, true name) mismatches, as text, to read what the errors are.

## The rule for a proposed value

- If at least **200** joins are judged: the value proposed for `answered` is the edge precision in per
  mille, **rounded down to a multiple of 50**. It is a proposal to HomePods and the operator, not a change.
- If fewer than 200: no value is proposed and 600 stays as the unmeasured guess.
- No threshold is moved and no definition above is changed after the run. If the run shows a definition
  was wrong, that is reported and a new pre-registration is written.

## What this cannot show, known now

- **Only connections that say a name.** TLS with a server name and HTTP with a Host header. Connections in
  other protocols get `answered` edges too and have no truth here. The figure is assumed to carry over to
  them; that is an assumption.
- **A 2016 recording of 29 devices in one lab.** No encrypted ClientHello, no QUIC, little use of shared
  front ends compared with today. Shared addresses are what makes this join wrong, so today's figure may
  be lower. The primary recording (unopened) is the same vintage.
- **The registered-domain rule** hides errors between names of one owner (`a.vendor.com` against
  `b.vendor.com`) and that is intended: the graph's name node is the registered domain.
- **A ClientHello split over two segments** past the server name, or a first data packet lost from the
  capture, gives no truth; counted, not judged.
- TCP only. UDP connections get `answered` edges and are not judged.
- The development recording has shaped the design of the tables. It has not shaped this join, which is the
  kernel's answer memory as it already was.
