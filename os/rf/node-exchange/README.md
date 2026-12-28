<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# node-exchange

What two enrolled nodes tell each other about what their receivers measured: aggregates
only, kept through a break in the link, taken once and in order, and never as anything but
the peer's word. See the workspace [README](../README.md) for scope, verification status
and boundaries.

Backlog item M-1 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md) ("a peer's
record enters as declared-by-peer; replays rejected; partition recovery"), at its first
validation level, and steps M2 and M3 of
[`DISTRIBUTED_RF_NETWORK_INTELLIGENCE.md`](../../../docs/architecture/DISTRIBUTED_RF_NETWORK_INTELLIGENCE.md).
**The item is listed "after E-1"**, the sealed evidence export, which waits on ratification
and on kernel hooks. This crate is the part that needs neither, and it settles nothing
that is open there. It is not the export: that sends a node's evidence to a control plane.

## What it does

| Asked | Here |
|---|---|
| Aggregate observations only | `Summary`: a band's occupancy, a band's noise floor, or one occupied span, over one window. It has no field for an address, an identifier, a position or a message. `Summary::of` makes one from an observation of the node's own sensor unit and refuses a single burst, a list of bursts and a broadcast message. When a span came on air and how regularly is left behind |
| Survives disconnection | `Outbox`: a fixed buffer for one peer. With the link down it goes on taking records, the newest over the oldest, and sends one frame each time a wait runs out; the waits double up to a longest. When the peer answers, the rest follows in order, at most eight on their way at once |
| Declared by the peer, never observed | `Peers` gives out a `Declared`, which names the peer. Nothing outside the crate can make one |
| Replays rejected, re-sequenced by the receiver | Records are numbered within an epoch, one life of the sending node. The next number is taken and no other. What is taken gets this node's own running number and time of receipt |
| Rate limits, malformed records | An allowance for each peer, which every datagram spends from. A record that cannot be read, whose time is too uncertain or whose window ends in the future is set aside and counted; none is kept. Its number is used up, so it does not hold up those behind it |
| No path to enforcement | There is none here: a record opens no alert and leads to no action |

**What is lost is counted.** Each frame says the lowest number its sender still holds.
Whatever lies between the number expected and that one can never arrive, and the next
record taken says how many those were. Two things are not known, and are said to be:
after the peer started again, how much it still held (`restarted`); and before the first
record from a peer this node knows nothing of, how many went missing (`first`).

**A node speaks for itself.** A record that names another origin than the peer whose
channel it came through is refused, so nothing is passed on for a third node.

## What the caller has to do

- **Open the datagram.** The peer's channel authenticates and decrypts. That a record came
  from that peer is the caller's word.
- **Keep an epoch across restarts**, and raise it each time. If one is used twice, the
  peer refuses the new records as repeated; `Heard::NeverSent` is the sign of it.
- **Keep the record, then the position, then send the answer.** The peer lets go of what is
  acknowledged. If the power goes between the first two, the record comes again, with the
  same peer, epoch and number.
- **Set up a new channel when the position was lost**, so that nothing sent before still
  comes in. Otherwise what the node had and forgot could be counted as missing.
- **Set the limits.** There is no default: nothing has been measured.

## Limits

- **Nothing calls this.** No service, channel, storage or supervisor row; not run under
  QEMU and not on a device. Two nodes have never exchanged anything.
- The layout is a proposal. The record formats of the evidence graph are the kernel owner's
  (ADR 0089 D4), and so is what a `peer` is there; this crate writes to no graph.
- An enrolled peer can still lie about what it measured. It moves only its own place, its
  own counts and its own allowance, and its records stay its word.
- Rule firings are not exchanged. The schema has them recorded by the kernel's rule path,
  and what a peer's firing would be here is not decided.
- Two nodes' records are not compared. Each carries its time and how far off that may be;
  step M4 needs a time service on both sides.
- The buffer is in memory. What a node had not sent when its power went is lost, and only
  the change of epoch says so.
