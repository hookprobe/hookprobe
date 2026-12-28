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

## What two nodes measured at once

Step M4 asks that "cross-node correlation produces Inferred edges with the time
uncertainty of both sides". [`together`](src/together.rs) is the arithmetic for that, for
occupied spans. `Together` is told this node's own spans and what its peers declared, in
any order, and adds up for how long a span of each was **surely** on air at once on the
same frequencies. Once that is long enough, and in enough pairs of windows, it gives one
`HeardByBoth`: the proposal that both nodes heard one transmission.

- **Everything not known counts against it.** Two windows overlap for the least their
  starts allow, with both nodes' uncertainties against them. A pause may lie anywhere in a
  window, so a span on air for nine tenths of it is sure of the overlap less a tenth. A
  span whose share on air was not measured is sure of nothing, and two that were each on
  for half the time are not either: they may never have been on air at once.
- **It joins nothing.** The proposal is `Inferred`, opens no alert and establishes no
  identity. Its confidence is 0, which the schema asks of anything not calibrated.
- **It cannot rule out** two transmitters on the same frequencies, one near each node, nor a
  peer that states what it did not measure. Both are named in its `ALTERNATIVES`.
- **The levels are given and not compared.** Two receivers with unlike antennas and gains,
  one of them perhaps uncalibrated, say nothing of distance by their levels.
- A match that can no longer be looked for, because the other side's record was let go, is
  counted as `late`.

A silent peer is not evidence: nothing here says that a node did **not** hear something.

## How the two clocks lie to each other

Two nodes need no source of common time to compare what they measured. They need to know
how their own clocks lie to each other, and they can measure that over the channel between
them. [`clocks`](src/clocks.rs) does: this node asks, the peer says when the question came
and when its answer left, and the four readings bound the difference. Each record carries
its window's start on its sender's steady clock beside the common time, and
`PeerClock::window` gives that window on this node's steady clock, for `together`.

- **A delay widens the bound and cannot make it wrong.** Nothing is assumed of how the time
  on the way divides between the two directions, so whoever delays, loses or repeats a
  datagram gains only a wider bound.
- **The bound widens with time** by the most the two oscillators may differ. At 100 parts in
  a million each that is 720 ms in an hour either way, so a record held through a long
  break is placed poorly. Only another answer narrows it.
- **This node's clock is never set from a peer's.** A peer that lies misplaces its own
  records and nothing else.
- **A steady clock lasts one life of its node.** A record of a life that was not measured
  has no place, and neither has one from before this node started. Its common time is what
  is left.

## One node's whole side

[`node`](src/node.rs) puts the three parts together. A `Node` is told what its own
receivers measured and handed every datagram a peer's channel opened, and says what to
send. It settles what none of the parts does alone:

- **When to ask for a peer's clock**: at once for a new peer and when a record shows that
  a peer started again, then every so often. While no answer comes the questions grow
  rarer, up to that same interval.
- **What becomes of a span whose place is not known yet.** It waits for the next answer.
  If a good answer has come since the span began, what is left is drift, and it is told
  with the place it has. When room is needed the oldest goes, with its place or counted
  as without one. Every span taken is told or counted.
- **Each peer has room of its own**, for records, for spans and for the comparison, so one
  that floods or lies takes none from another.
- **Neither node needs to have been told the time.** Every window is compared on this
  node's steady clock. A record may state that its sender has no common time; such a
  record is not held to the limit on a stated time, and is said not to have been checked.

## What a node keeps across a restart

[`kept`](src/kept.rs) is the small state a node must still have after its power went: its
own epoch, which peer is in which place, and where it stands with each. It holds no
storage and does no input or output. It says which bytes to write to which of two copies,
and reads what the two hold.

- **No epoch is used twice.** A life begins one above the epoch in the store, and nothing
  may leave (`Keeper::may_send`) until that number has been written whole to both copies.
  A start that is cut short uses an epoch up and nothing else.
- **An acknowledgement waits for the store.** The peer lets go of what is acknowledged.
  `Keeper::after` holds an answer back until the store holds the position it speaks for,
  and `Keeper::release` gives it out after the write. An answer for a peer that was
  withdrawn or enrolled anew in between is dropped.
- **A write cut at any byte leaves the state before it or the new one**, if a copy is
  written from its first byte to its last over a whole copy or an erased one. Writes go to
  the two copies in turn; each is numbered and ends in a CRC-32, and a copy counts as whole
  only in the one form its state has.
- **What the next record has still to say is part of the position** (`Owed`): how many
  records are known to be missing, and that the peer started again. Before this change
  both lived only in memory, so a restart between a datagram that showed them and the
  next record taken lost them: the record then called nothing missing, or did not say
  that its sender had started again.
- **One copy lost can take a position back one write**, never the epoch. `Keeper::holds`,
  told at the start which records the node holds, in any order, brings it past them.
- **With both copies lost the node knows nothing** (`Keeper::fresh`). It erases both, begins
  at epoch 1, and every peer has to be enrolled anew over a channel set up anew.

## One life of a node

`Node` says what to send, and `Keeper` what may be sent and what has to be written first.
[`life`](src/life.rs) is the two as one thing, so that the order between them is not the
caller's to get wrong.

- **A life begins from the two copies** (`Start::read`). A store that holds a life before
  is resumed: the caller says which records it holds, and the peers are put back where the
  node stood with them. A store that holds nothing is begun anew, and only over two copies
  that read as erased.
- **`Life::poll` gives nothing until the epoch is whole in both copies**, and then an
  acknowledgement that waited for the store ahead of anything else.
- **A peer can be enrolled while the node runs.** Once the node has sent anything in its
  epoch, that takes the next epoch, written to both copies before anything leaves again:
  the numbers of the epoch before may have been used towards that peer. Before the node
  has sent anything it costs nothing.

What stays the caller's: keep a record taken where it survives before doing the write
`Life::write` names; write those bytes to that copy and no other; tell `Life::written`
only of a write that was read back.

## The records a node took

Keeping a record where it survives, and saying at each start which are held, is
[`held`](src/held.rs): bytes for a store of 116-byte places, and `Ring`, which knows what
each place holds.

- **A record goes into a place that was erased**, and counts as kept once the place was
  read back. A write cut at any byte leaves nothing or the record, with what it said of
  missing records and of the peer starting again.
- **With no place free the node is given no record.** The peer sends it again.
- **A record leaves in the order it was kept, and only when both copies of the node's own
  store stand past it** (`Life::stored`). Let go of sooner, it could be taken a second
  time, or called missing by the next one, after the power went or a copy was lost.
  `Life::level` asks for the write that brings the second copy up when nothing else would.
- **A place that gets another enrolment is marked.** The records of the enrolment before
  stay until they are handed on, and are no longer said to be held: the new enrolment's
  numbers are other numbers.
- **Places are erased in the order their entries were kept** (`Ring::to_erase`), and no
  other erasure counts. A mark erased ahead of the records it sets apart would, with the
  power gone in between, leave them as records of the enrolment the place has now.

A record can be handed on sooner than its place may be erased, and it can be handed on
twice: the power can go between the two. Whoever takes the records compares peer, epoch
and number. What becomes of a record once it is handed on is not decided here.

## A node with its store

The node, the two copies of its store and the places of its records as one value is
[`station`](src/station.rs). The order between the three is no longer the caller's:
`Station::todo` names the one thing to write or erase next, and `Station::done` takes
what was read back.

- **The order is fixed:** a place that is not erased, the oldest entry let go of first, then the record that was taken, then
  the mark of another enrolment, and only then a copy of the node's own store. No copy
  stands past a record that is in no place, and none names an enrolment its places are not
  marked for.
- **One record at a time.** A record is handed to the node only when a place is free and
  no record or mark waits to be written. Otherwise `Station::on_datagram` says `Busy` or `Full` and
  takes nothing: the same datagram can be handed in again, or the peer sends it again.
- **A place changes hands the same way.** `enroll` and `withdraw` wait while a record or
  a mark is to be written, and while a mark is owed and no place is free for it. An
  enrolment that is refused leaves no mark to write.
- **Who the peers are is in both copies before a record is taken.** After a start, and
  after a place changed hands, a record gets `Busy` until both copies of the store hold
  the same. A peer that is in one copy only, with that copy lost, would leave records in
  the places for a peer the node no longer knows, and they would be taken again. Several
  places may change hands before the store is written. An enrolment that changes nothing
  the store holds asks for no write.
- **A start reads both and says what is held** (`Begin::read`, `Begin::resume`). A node
  that knows nothing does not begin until what its places held is handed on and let go of
  (`Begin::left`, `Begin::forget`).
- **Letting go asks for what it needs.** `Station::release` holds a record to both copies
  of the store and, when one is behind, asks for the write that brings it up. A mark whose
  records have all gone is not written, then or later. Until a life has written a copy it
  lets go only of what no enrolment of its own covers.

## What the caller has to do

With `station`, the points below about keeping a record, marking a place, erasing and
saying what is held come down to one: **do what `Station::todo` names, to that place or
copy and no other, read it back and tell `Station::done`.** They stay as written for a
caller that uses the parts.


- **Open the datagram.** The peer's channel authenticates and decrypts. That a record came
  from that peer is the caller's word.
- **Keep an epoch across restarts**, and raise it each time. If one is used twice, the
  peer refuses the new records as repeated; `Heard::NeverSent` is the sign of it. `life`
  does this, given two places to write to.
- **Keep the record, then the position, then send the answer.** The peer lets go of what is
  acknowledged. If the power goes between the first two, the record comes again, with the
  same peer, epoch and number. `life` holds the answer until the position is in the store;
  keeping the record first is the caller's, with the write `Ring::put` gives.
- **Hand the node no record without a place for it** (`Ring::free`), counting what was
  taken and is not kept yet.
- **Erase both copies when the store holds nothing**, read every write back, and
  **say at each start which records are held**: everything `Ring::holds` gives, to
  `Start::holds`. `life` does not begin anew over a copy that is not erased. A node that
  begins anew hands on what its places hold, lets go of it (`Ring::forget`) and erases
  every place before it enrols anyone.
- **Before a place gets another enrolment, or none:** keep what was taken from the one
  before, write the mark `Ring::enrolled` gives, and only then do the write of the node's
  own store that follows.
- **Write a place only when the ring gave it**, read it back and tell `Ring::written`
  whatever came back. Erase what `Ring::to_erase` names.
- **Remember an enrolment.** If the power goes before the write after `Life::enroll`, the
  next life has the peer as the store had it. The caller set the channel up anew, knows it,
  and enrols the peer again.
- **Set up a new channel when the position was lost**, so that nothing sent before still
  comes in. Otherwise what the node had and forgot could be counted as missing.
- **Set the limits**, and the drift of both oscillators. There is no default: nothing has
  been measured.
- **Read the steady clock** before a question or an answer leaves and after one has come.
  `Node` asks for a peer's clock by itself; with the parts alone, ask as often as the bound
  needs.
- **Tell `together` every window on one scale**: common time for both nodes, or this node's
  steady clock for both. `Node` uses the steady clock.
- **Ask `Node::poll` again when `Node::due_us` says**, and after everything that happens.

## Limits

- **Nothing calls this.** No service, channel, storage or supervisor row; not run under
  QEMU and not on a device. Two nodes have never exchanged anything.
- The layout is a proposal. The record formats of the evidence graph are the kernel owner's
  (ADR 0089 D4), and so is what a `peer` is there; this crate writes to no graph.
- An enrolled peer can still lie about what it measured. It moves only its own place, its
  own counts and its own allowance, and its records stay its word.
- Rule firings are not exchanged. The schema has them recorded by the kernel's rule path,
  and what a peer's firing would be here is not decided.
- `together` compares occupied spans only, not occupancy or noise floors. It writes no edge:
  whether a proposal becomes one, and of what kind, is for the graph's owner. It rests on
  the bounds it is given: a clock further off than it says, or an oscillator that drifts
  more than stated, gives a wrong proposal, and nothing here can tell. A window's length is taken as stated. Its
  thresholds have no default, because nothing has been measured. An emitter that pauses
  for more than about half the time is never proposed, however often both nodes hear it.
- `station` has run against arrays only, with up to three peers. It takes one record, writes its
  place, and takes the next: how many records a second that allows on a flash part has not
  been measured. After a start or a change of hands a record waits for up to two writes of
  the store. An enrolment refused because no epoch is left is held
  by the crate's own tests only. One line cannot be reached and is held by nothing: what
  `todo` does when a mark is owed and no place is free for it, which `enroll` and
  `withdraw` do not let happen.
- `held` has kept records in arrays only. That a spent place is not written, and
  that an erasure of another place than the one named counts for nothing, are held by the
  crate's own tests only. The last records a node took stay in their places until its store is
  written once more. If a peer is enrolled anew under a lower epoch than it had, and the
  newer copy of the store is then lost, a record already let go of can be taken again
  once the caller has enrolled the peer again.
- `Node` has been run only against itself, on a made-up link and made-up air. How long a
  place may be off, how often to ask and how much room to keep have no default: nothing
  has been measured. A node that speaks to many peers sends to the lowest slot first.
- A record that states no common time says only when it was measured on its sender's steady
  clock. Without a measurement of that clock it has no place at all.
- No oscillator's drift has been measured, and no clock of a device is read here.
- The buffer is in memory. What a node had not sent when its power went is lost, and only
  the change of epoch says so.
- `kept` has never written to a store. Its promise for a cut write rests on a write that
  changes nothing outside its own copy and goes from the first byte to the last; how a
  flash part behaves when its power goes has not been measured, and a write cut short over
  a damaged copy has only the checksum against it. The checksum is against accidents: who
  can write the store can set an epoch back. Every position kept is a write, and wear is
  not counted. There is room for eight peers, and the layout is a proposal. That an
  answer the store covers waits while another epoch is in one copy only is held by the
  crate's own tests: through `station` no record is taken at such a moment.
- `life` has run one life after another against a made-up store and up to three peers.
  `due_us` and a node with more places than a copy has room for are held by the crate's
  own tests only. While another epoch is being written for one new peer, nothing leaves
  for any peer.
- After a peer starts again, the first record taken of its new life counts as missing its
  own numbers before it and what was known to be missing of the life before. How much
  more that life still held is not known, and the record says so (`restarted`).
