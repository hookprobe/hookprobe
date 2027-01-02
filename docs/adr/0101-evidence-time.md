<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0101 — Evidence time carries its uncertainty and its trust

**Status:** ✅ **Accepted by the operator 2027-01-02**, in force from the merge of this file. Until then it was the draft `evidence-time` (2026-12-24,
revised 2027-01-02). The acceptance covers D1 to D7 and the three answers at the end. Two of those need HomePods' agreement (where the estimator runs, which second source comes
first), and the run on a CM5 needs the operator's word of its own. Nothing in the shipping image changes by it.
**Deciders:** operator; os-architect; HomePods (kernel).
**Relates to:** ADR 0066 (sealed export), ADR 0089 (evidence graph, A6.3 and A9), ADR 0092 (identity), ADR 0099 (RF sensing).

## Context

heqk has a firmware RTC marked provisional, strict SNTP and a `clock_synced` flag **[realized]**. It has no PTP
and no numeric uncertainty. Correlating events from two sensors, or an RF event with a network event, is only as
good as the worse clock, and a correlation that hides that is a false claim.

**What was learned since the first version:**

- **An SNTP answer is matched to its question and is not signed.** ADR 0092 and the event store (HSDE) therefore ask for a second
  source before a change of people or the deletion of old events relies on the clock. There is none yet.
- **A bound and trust are two things.** A forged answer can state a very small error. The event store already writes how far each event's time is
  to be trusted (`Clock`: unknown, own, network). It does not write how far off it may be.
- **The rules were run.** [`os/rf/evidence-time`](../../os/rf/evidence-time/README.md) is a host model of D1 to D3; the bench feature `evtime` ran it
  under QEMU (2027-01-01). With made-up drift figures the true time stayed inside every bound, and an old but genuine answer did harm unless it was
  tied to a fresh question. Nothing ran on a board.

## Decision

### D1 · Every evidence timestamp has an uncertainty and a source **[vision]**
A monotonic time with the number of the start it belongs to, a wall-clock estimate, an uncertainty bound and the synchronisation source
(none, RTC, SNTP, PTP, GNSS, owner). When no bound can be stated, the record says "not known" and never zero.

### D2 · Uncertainty only widens without fresh synchronisation **[vision]**
It grows with a stated drift bound and is narrowed only by a successful synchronisation that D5 accepts. The bound includes the way of the
answer: from the question to its arrival.

### D3 · Correlation uses the bounds **[vision]**
Two events are "during the same interval" only if their uncertainty intervals overlap; the resulting edge records
both bounds. Two events on one device are compared by its monotonic time, which needs no synchronisation.

### D4 · Precise time is optional hardware **[vision]**
Hardware timestamping on the CM5 Ethernet controller, or a pulse-per-second input, improve the bound when
present. Nothing requires them.

### D5 · Trust is stated beside the bound: unknown, own, network, confirmed **[vision]**
The first three are the event store's. **Confirmed** is new. A time is confirmed when one of these holds:

1. **Two sources that do not come the same way agree:** their intervals overlap. This is the event store's rule. Two time servers asked over one internet line come the
   same way and count as one, because whoever sits on that line can answer for both.
2. A source whose answer is checked cryptographically and is tied to a fresh question.
3. The owner says so.

Only a confirmed time has a bound in the sense of D2. A time from the network alone is shown, and its bound is "not known".

### D6 · What may rely on which time **[vision]**

| Use | Needs |
|---|---|
| Show a time; order what one device saw | Any; the order comes from the monotonic time |
| Put events of two devices in order, or call them simultaneous | A bound (D3) |
| Delete, expire, or let somebody in because time has passed | Confirmed time, or time counted since the start |

**Units of one node need no world clock to be compared with each other.** Their common time is the node's monotonic clock, handed out over the
authenticated channel with a fresh question each time. That has a bound even when the node does not know the date.

### D7 · A later synchronisation never rewrites sealed evidence **[vision]**
A sealed record keeps the time, bound and trust it was written with. When the clock is set later, that is a record of its own, and a reader works out the better
time from the monotonic one. Lists on a screen may move to the corrected time, as they do today.

## Consequences

- A correlation between two devices can now answer "cannot tell".
- A device that never reaches a second source keeps all its evidence, and says that its time is not confirmed.
- **Units of one node need a small addition to their command format.** `sensor-command` hands out common time as a date with a source, so a node without a date has nothing to send
  today.
- Three fields more in a record. The format is the kernel owner's (ADR 0089 D4).
- Until the drift is measured, no device states a bound.

## Answers to the draft's open items (accepted 2027-01-02)

1. **Where the drift bound comes from.** From a run on a CM5 of at least a day, cold and warm, that compares its counter with its hourly SNTP answers. It needs no
   other device. The bound is twice the largest drift seen. Each board type has its own figure, and a board without one states no bound.
2. **Whether the estimator runs at EL0 over a raw kernel clock read.** In the kernel. It reads no packet, allocates nothing and is integer arithmetic, and the
   kernel writes the records that carry the time. HomePods has to agree.
3. **Which source is the second one.** In this order, as a board has them: a navigation module (GNSS); a server whose
   answer is signed; the board's own RTC, where it kept running and was last set from a confirmed time. Without any of them, the owner. Which one is built first is for HomePods to say.
