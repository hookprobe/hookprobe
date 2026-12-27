<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# rf-correlate

The third stage of the RF evidence schema: hypotheses. See the workspace
[README](../README.md) for scope, verification status and boundaries.

The crates below this one produce observations (what was measured) and detections (a rule
fired). `Correlator` connects several of those into a candidate explanation, and records
with it the alternatives it could not rule out and what it rests on.

| Hypothesis | What it proposes |
|---|---|
| `ContinuingEmitter` | The firings of one rule with matching settings, window after window, are one transmitter that stayed on air |
| `BroadcastWithControlLink` | A location broadcast and an ExpressLRS control link that overlap in time belong to one flight |
| `ControlLinkWithoutBroadcast` | An ExpressLRS control link has been on air for some time and no location broadcast was received |
| `ControlLinkWithSteadyEmitter` | An ExpressLRS control link and a steady emitter that was seen to come on air have been on air together for some time, and are two links of one system |

**What a hypothesis is not.** It is never grounds for an alert: in the evidence graph it is
`Inferred`, and an `Inferred` record opens no incident and feeds no enforcement decision
(ADR 0089 D2 rule 3). It names no person, organisation or intent, and it is not a device:
two transmitters with the same settings look identical here, and every hypothesis lists
that among its alternatives. "No broadcast was received" is not "no broadcast was sent" —
the sensor may not receive the transport in use, or the transmitter may not broadcast at
all.

**A steady emitter beside a control link is not a video link.** The steady rule matches
every transmitter that never pauses, and two transmitters on air together are, most of the
time, unrelated. Two things keep the fourth hypothesis from pairing a link with the band's
permanent background: the steady emitter must have been seen to come on air (one that was
there when watching began never qualifies), and the two must overlap for two seconds. Its
ceiling is the lowest of the four (20), it is halved when the two did not come on air
within three seconds of each other, and halved again when there is more than one
candidate. Nothing is read from either signal: the pairing rests on times alone.

The correlator learns when the node's own watching began from the first thing receiver 0
is told and from `tick`, so tick it from the start, not only once something is on air.
What another receiver heard says nothing of when the node began to read spectra (method
version 4; before it, a sensor unit's earlier firing could make a span that was there when
the node began look as if it had come on air). A steady emitter that stops and returns is a
new activity. A steady emitter alone forms no hypothesis here: its detector already
follows it.

**More than one receiver, more than one clock.** Every time told to one correlator is on
one timeline. A firing or a broadcast frame timed by another clock is handed over with
`Placed`: which receiver heard it, where it lies on that timeline, and how far that may be
from the truth (`detection_placed`, `broadcast_placed`; the calls without a place mean
receiver 0, known exactly).

- Two things are said to have overlapped only for the time they surely did, with both
  bounds against them. A link heard by a sensor unit and a broadcast heard by the node,
  each known to 2 ms, are paired at 2.5 s where exact times pair them at 2.1 s: the
  broadcast comes every 400 ms, and each bound counts twice. With the link known to 2 s
  it is 6.0 s.
- "No broadcast was heard" gives way to a frame that may have been heard while the link
  was on air. A frame 100 ms before the link's first window withholds the hypothesis if
  the two bounds together reach 100 ms.
- Nothing is dropped as stopped until it surely has.
- A rule's firings are followed for each receiver apart. Two receivers that hear one link
  give two activities and two hypotheses, each resting on its own receiver's firings and
  each stating in `receivers` how many receivers had a matching activity that may have
  been on air at the same time. Nothing joins them: matching settings are a similarity
  inside a hypothesis, not a key. Where a pairing asks how many links there are, one link
  heard twice is counted once. Handed over as one receiver's, the same firings are two
  transmitters at once, at half the confidence.
- A steady emitter another receiver measured comes in with `steady_placed`: its first
  sighting and its latest window, each placed on the shared timeline with a bound, the
  run of the receiver's clock its own times are on, and since when the receiver's reports
  are known to be whole. Whether it was seen to come on air is that receiver's matter and
  is settled when the span is first told: first seen at least a second after its reports
  became whole, with its bound against it. With no such statement it is followed and never
  paired. The detection's own times tell one span from the next and are used for nothing
  else. One steady emitter heard by two receivers gives two pairings, each on its own
  receiver's times, and is counted once where a pairing asks how many there are; two
  spans one receiver tells apart are two.

**Limits.** A bound is the caller's statement: a clock further off than its bound gives a
wrong pairing and nothing here can tell. `receivers` is the count when the hypothesis was
formed; a receiver that reports later is not in it, and the hypothesis is not said again.
"Whole since" is the caller's statement too: it rests on the receiver having measured
every window since, which nothing here can check, and a span another receiver measured is
placed once, with the bound it had when it was first told. Bounds apply at both ends of everything, so a link's own length
is understated by twice its bound although one clock measured both ends. The confidence values and every threshold are placeholders chosen by hand, not
calibrated. Only an ExpressLRS detection counts as a control link; an unknown hopper does
not, because that rule also matches Bluetooth. The caller refers to a broadcasting
transmitter by its own handle; no identifier or position from a frame enters this crate.
A steady emitter's first sighting is good to one window of its detector, and one first
seen within a second of the start of watching is treated as having been there before. A
control transmitter is often switched on well before the aircraft it controls, so links of
one system need not come on air together; the lower confidence for that case is a guess
like the others. A periodic emitter is not taken in: only a steady one is paired with a link. Tested on
synthetic detections and synthetic spectra only.
