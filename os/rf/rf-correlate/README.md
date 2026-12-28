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
| `ControlLinkWithPeriodicEmitter` | The same, for an emitter that switches on and off at a fixed period |
| `EmitterAtTwoReceivers` | The firings of one rule with matching settings at two receivers, on air together for some time, are one transmitter that both heard |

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
ceiling is low (20), it is halved when the two did not come on air
within three seconds of each other, and halved again when there is more than one
candidate. Nothing is read from either signal: the pairing rests on times alone.

**Nor is an emitter that keeps a period.** The periodic rule matches every transmitter
with a fixed frame timing, and there are more of those than of transmitters that never
pause. The fifth hypothesis pairs one with a link on the same two conditions, halved in
the same two cases, under the lowest ceiling of all (16). No frame timing is
compared with anything: the period only tells one such emitter from another where two
receivers measured it. A steady emitter and a periodic one that both came on air beside a
link are two candidates for one place, so each pairing is made at half its confidence
(method version 5; before it, a periodic firing was not taken, and a steady emitter was
counted only against other steady ones).

**Nor have two receivers that hear matching settings been shown to hear one
transmitter.** The sixth hypothesis proposes it once the two activities have surely been
on air together for two seconds, with both receivers' bounds against them. It rests on
each receiver's firings apart (`emitter` and `elsewhere`) and joins nothing: both stay
activities of their own, with their own hypotheses, and no record is made for "the
transmitter". Two transmitters with the same settings, one near each receiver, give the
same hypothesis; that is the first of its alternatives. Its ceiling is 20 for a rule that
names a protocol and half of that for a hopper of unknown protocol, halved when the two
were not first heard within three seconds of each other, and halved when either receiver
had two firings with these settings in one window, which shows that more than one
transmitter has them. It is made once for a pair of activities (method version 6).

| Two receivers, the same link, 137 ms apart on the shared timeline | Proposed |
|---|---|
| Times good to 2 ms | Once, 2.5 s in, confidence 20 |
| Times good to 1 s | Once, 4.4 s in, confidence 20 |
| Times good to 5 s | Not in eight seconds: no two seconds are sure |
| A hopper of unknown protocol | Once, confidence 10 |
| The second receiver first hears it four seconds after the first | Once, confidence 10 |
| First heard 2.9 s apart, each time good to 100 ms: they may have been 3.1 s apart | Once, confidence 10 |
| One receiver has two firings with these settings in each window | Once, confidence 10 |
| Three receivers | Three times, once for each pair, confidence 20 |
| Another packet interval at the second receiver | Never |
| The second receiver's link stops, is dropped, and one begins there again | Again, for the new activity, confidence 10 |

| Beside a link heard from 2.0 s | Proposed |
|---|---|
| A periodic emitter first measured at 2.4 s | With the link at 4.4 s, confidence 16 |
| The same, first measured at 8.0 s | At 10.0 s, confidence 8 |
| The same, there when watching began or within a second of it | Never |
| A steady and a periodic emitter, both first measured at 2.4 s | Both, at 10 and at 8 |
| One periodic emitter measured by two receivers, periods within 50 µs | Both receivers' pairings at 16: counted once |
| The same with periods 51 µs apart, or on stretches of the band that do not meet | At 8 each: two candidates |

In one receiver's spectra a fast periodic emitter is also a train of bursts for the path
that looks for hoppers. In the synthetic scene tried (on for 1.5 ms of every 2.5 ms,
beside a link of 250 packets a second) the link keeps its rule and the pair is proposed,
at 4.4 s with confidence 16, as with an emitter on for 20 ms of every 40 ms. That rests
on [`burst-sorter`](../burst-sorter/) taking a train on one frequency out before it sorts
a band by timing: sorted by timing alone the link was reported as a hopper of unknown
protocol, which is never a control link here, and nothing was paired. Both are tests
(`tests/pipeline.rs`). The sorter's own limits still apply: an emitter of the link's own
interval whose bursts fall exactly between the link's packets is not told from one of the
link's channels.

The correlator learns when the node's own watching began from the first thing receiver 0
is told and from `tick`, so tick it from the start, not only once something is on air.
What another receiver heard says nothing of when the node began to read spectra (method
version 4; before it, a sensor unit's earlier firing could make a span that was there when
the node began look as if it had come on air). A steady or periodic emitter that stops and
returns is a new activity. Alone, neither forms a hypothesis here: its detector already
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
  heard twice is counted once. That the two are one transmitter is itself only proposed,
  by `EmitterAtTwoReceivers`. Handed over as one receiver's, the same firings are two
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
- A periodic emitter another receiver measured comes in with `periodic_placed`, on the
  same statement and the same conditions. Two receivers measured one periodic emitter
  only if their periods agree within the tolerance for packet intervals (50 µs); the
  period held for a span is the one last measured.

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
like the others. A period is good to one frame of the receiver that measured it, so two
receivers with frames longer than the tolerance can measure one emitter and count it
twice; the error is towards less confidence. Which of several emitters beside a link
belongs to it, if any, is not decided here: each is proposed, and says by its confidence
that there were others. `EmitterAtTwoReceivers` compares settings and times and nothing
else: no level, no bearing and no place of a receiver enters it, so it cannot tell one
transmitter between two receivers from two alike, one beside each. It is for firings of
the hop rules only; one steady or periodic emitter at two receivers is counted once where
a pairing asks, and is not proposed as one. Tested on synthetic detections and synthetic spectra only.
