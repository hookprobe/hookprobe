<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# sensor-detect

What a node does with an observation it has taken from a sensor unit. See the workspace
[README](../README.md).

Until this crate the workspace had two halves that met nowhere: the crates that decide what
a list of bursts is (`burst-sorter`, `hop-detector`, `elrs-detector`, `rf-correlate`), and
the crates that carry a unit's records to its node (`sensor-unit`, `sensor-ingest`). This is
the step between them, for one enrolled sensor.

```
record taken ─┬ burst or list → window of bursts → burst-sorter → detectors → Detection
              ├ broadcast ────→ Remote ID or DroneID decoder ─────────────→ Broadcast
              ├ band aggregate ──────────────────────────────────────────→ Band
              ├ noise floor ─────────────────────────────────────────────→ Floor
              │                                                              │
              │              reception::Watch: outside its range for longer than a set time?
              └ span on air → followed across windows → the two rules ────→ Span, Steady, Periodic

one path and one watch a sensor ──→ compare::Compare: what did each other sensor have for
                                    the stretch of time in which this one's rule fired?
```

It is not a backlog item of its own. It is the part of I-1 ("sensor-ingest service against a
simulated unit") after a record is taken, at the first validation level, and it is what lets
the chain be run end to end on one machine.

**Not the service, and not called by the kernel.** It writes no record and raises no alert.

## What it does

- **Bursts.** A burst's time is the unit's monotonic time. Time is cut into windows of
  400 ms on that clock, on a fixed grid. When a window ends its bursts go through
  `spectrum_ingest::classify_window_wide`, the step the pipeline that reads spectra
  takes, now shared. One list of bursts gives one answer whichever way it arrived. The
  width a unit reports for each burst goes with it: a burst more than `width_outlier`
  times as wide as the middle one of its group (4 by default, 0 for none) is not shown to
  the rules, and a window's summary counts them as `set_aside`. The widths are the
  unit's word, like everything else in a record.
- **Lists of bursts.** A record may carry up to 28 bursts. Each is put in the window it
  began in, as if it had come in a record of its own: a list is not held to one window,
  and the detectors cannot tell the two apart.
- **Broadcasts.** A Remote ID payload or a DJI DroneID payload is decoded by the crates that
  already do that. What the message claims about a person or one aircraft (identifiers, the
  operator's and the take-off positions) is left out unless the set-up says the site keeps
  it. The aircraft's own position is passed on either way.
- **Band aggregates** are passed on with their time and nothing more.
- **Noise floors.** A reading of a band's noise floor is passed on the same way. A
  `reception::Watch` follows the readings of the bands it was given a calibrated range
  for, and reports when a floor has been outside its range for longer than a set time,
  and when it has been inside again for longer than a second set time. That is the fact
  behind OP-12 of the evidence schema, "reception degraded in band X", the one condition
  of its list that is about the radio environment.
- **What stays on air.** A unit that has spectra runs `steady_detector::Detector` and
  sends each occupied span it measures, once a window, as an observation of kind 6
  (`on_air::observation_of`). The path reads the span back (`on_air::span_of`), follows it
  across windows with `steady_detector::Follower` and applies the two rules there, with
  the node's thresholds: the unit measures, the node rules. Every span is passed on as
  `Event::Span`, with how many windows in a row the node has seen it; a rule that fires
  on it follows at once as `Event::Steady` or `Event::Periodic`, a detection with the
  record's time and bound. A span of a window already passed is counted and not passed
  on. A new boot starts every count again: its clock is another clock.
- **Time.** Every event carries an `evidence_time::Stamp`: the unit's monotonic time, its
  estimate of common time, and a bound. A window takes its time from the record in it whose
  bound is smallest, and widens the bound by what the unit's oscillator can have mismeasured
  between that record and the moment asked for, plus one frame of the unit's spectrum. A
  window in which no record had a set clock has no estimate and no bound. A rule still
  fires in it: what a rule finds does not rest on common time.
- **Time without a date** (`on_node_time`, ADR 0101 D6). A node that does not know the date
  hands its units its own clock, and `Path` and `compare::Compare` then line them up on
  that. A record on the other kind of clock counts as one without a time; the two are never mixed. In a
  simulation of two units and a node with three oscillators as wrong as they may be, what both
  heard at once was never put in an order, what one heard a second later always came later, and no
  stamp was outside its bound, over a restart of the node too.

- **What did not arrive.** Each window and each firing says how many record numbers were
  passed over around it, and whether the unit had said it dropped observations made in a
  stretch the window overlaps. A unit's report of dropped observations is an event of its
  own, with that stretch.

A window ends when a burst of a later window arrives, when its list is full, when the unit
restarts, when the caller says the sensor is gone, or when a heartbeat says the unit holds
nothing back and is a window past the end.

## What the chain shows

`tests/chain.rs` runs synthetic spectra through `burst-extract`, `sensor-unit`, a link,
`sensor-ingest` and this crate, and the same spectra through `spectrum-ingest`, which reads
them itself. The spectra have a flat floor and no noise; the transmitter is a stand-in that
sends a packet every 4 ms (250 a second).

**Over a clean link both ways find the same thing**: 25 firings in 10 s, the same windows,
groups and rule accounts, for a hopper on no known plan; and 10 in 4 s for a link on the
ExpressLRS 2.4 GHz channel plan, named by both.

**The record rate a unit is allowed, one burst a record.** With the unit allowed fewer
records a second than the link sends packets, it drops its oldest:

| Allowed, records/s | Dropped at the unit, of 1,998 | Firings in 20 windows | With the link's own packet interval |
|---|---|---|---|
| 50 | 1,524 | 21 | 2 |
| 100 | 1,124 | 38 | 2 |
| 150 | 724 | 26 | 17 |
| 200 | 324 | 20 | 20 |
| 240 | 5 | 20 | 20 |
| 260 and 300 | 0 | 20 | 20 |

The rule goes on firing on what is left, and that is the finding: below the link's own rate
a firing states a packet interval that is not the link's, and at 100 a second one link is
often reported as two emitters in one window.

**The same link, up to sixteen bursts a record.** `sensor-unit` puts the bursts that wait
into one record, as many as a 320-byte record holds. A unit that keeps up sends each burst
alone, as before.

| Allowed, records/s | Dropped at the unit, of 1,998 | Records that were lists | Firings in 20 windows | Of those, the firing made on the spectra | Windows that told the link twice |
|---|---|---|---|---|---|
| 5 | 1,404 | 36 | 31 | 0 | 11 |
| 10 | 775 | 76 | 23 | 1 | 3 |
| 16 | 27 | 123 | 20 | 15 | 0 |
| 17 | 0 | 128 | 20 | 20 | 0 |
| 20 | 0 | 152 | 20 | 20 | 0 |
| 50 | 0 | 388 | 20 | 20 | 0 |
| 100 | 0 | 780 | 20 | 20 | 0 |
| 300 | 0 | 0 | 20 | 20 | 0 |

**This link needed 260 records a second with one burst a record, and needs 17 with
sixteen**: sixteen records of bursts and the heartbeat. From there up nothing is dropped
and every firing is the one the pipeline on the spectra makes. Below it the unit still
drops, now in runs of sixteen: every firing states the link's own interval, a window with
a run missing can tell the one link as two emitters, and every firing that differs from
the one made on the spectra is marked as resting on a thinned list (next section).

A list costs when the link loses records. The unit allowed 20 records a second, so that
every record of bursts is a list, and records lost at random:

| Lost on the link | Records lost | Bursts that reached the detectors, of 1,998 | Firings | With the link's interval | The firing made on the spectra | Windows that told the link twice | Records missing in a firing's window |
|---|---|---|---|---|---|---|---|
| 1 in 20 | 8 | 1,921 | 20 | 20 | 13 | 0 | 0 to 2 |
| 1 in 10 | 20 | 1,760 | 20 | 20 | 5 | 0 | 0 to 3 |
| 1 in 5 | 34 | 1,609 | 20 | 19 | 4 | 0 | 0 to 7 |
| 1 in 3 | 64 | 1,362 | 24 | 24 | 0 | 5 | 1 to 14 |
| 1 in 2 | 99 | 932 | 26 | 26 | 0 | 7 | 3 to 15 |

One lost record is now up to sixteen bursts, one after the other. With one burst a
record this link kept twenty right firings up to one record lost in three (table further
down); here one in three tells the link twice in five windows. No firing that differs from
the one made on the spectra went unmarked, but the mark counts records, and how many bursts
a missing record held the node cannot know.

With a drifting clock and every record a list, every time the node stated held the true one
by the same margins as in the time table below: a burst in a list is timed from the
list's first burst by the unit's own counter.

**A firing on a thinned list is said to be one.** The rule's own account is left as it is;
what is known to be missing stands beside it.

A unit's heartbeat states how many observations it has dropped. `sensor-unit` sends its
oldest observation first and drops its oldest, so what it dropped between two heartbeats it
observed after the newest observation it had sent before the first of them, and by the
second. That stretch is reported when the count has risen. The same runs as above, the
unit's heartbeat every second:

| Allowed, records/s | Reports from the unit | Firings with another interval than the link's | Of those, marked when their window ended | Marked in the end | Firings with the link's interval | Of those, marked in the end |
|---|---|---|---|---|---|---|
| 50 | 8 | 19 | 14 | 19 | 2 | 2 |
| 100 | 8 | 36 | 28 | 36 | 2 | 2 |
| 150 | 8 | 9 | 9 | 9 | 17 | 17 |
| 200 | 7 | 0 | | | 20 | 18 |
| 240 | 1 | 0 | | | 20 | 4 |
| 260 and 300 | 0 | 0 | | | 20 | 0 |

No firing with a wrong interval went unmarked. A unit that is behind sends its heartbeat
ahead of its backlog, so most windows knew when they ended; the rest are covered by a
report that came after, which is why the report is an event of its own. The mark is not a
verdict: it says observations made in a stretch were dropped, not which, and the stretch is
a heartbeat period and the unit's backlog wide. Just under the link's rate, with five
observations dropped in eight seconds, it marks four right firings of twenty.

A record the link loses is a record number passed over. With loss at random:

| Lost on the link | Numbers known to be missing | Firings with another interval | Of those, marked | Firings with the link's interval | Of those, marked | Missing in a firing's window, least to most |
|---|---|---|---|---|---|---|
| 1 in 20 | 106 | 0 | | 20 | 20 | 1 to 11 |
| 1 in 10 | 211 | 0 | | 20 | 20 | 5 to 15 |
| 1 in 5 | 435 | 0 | | 20 | 20 | 17 to 28 |
| 1 in 3 | 654 | 0 | | 20 | 20 | 27 to 43 |
| 1 in 2 | 993 | 24 | 24 | 3 | 3 | 39 to 57 |

Here every window misses something, so the mark alone no longer tells a right firing from a
wrong one. The count is what there is to weigh, against about a hundred bursts a window
for this link. Where the line lies is not decided here, and one synthetic link does not
say.

**Records lost at random cost less.**

| Lost on the link | Firings in 20 windows | With the link's own packet interval |
|---|---|---|
| 1 in 20, 1 in 10, 1 in 5, 1 in 3 | 20 | 20 |
| 1 in 2 | 27 | 3 |

**An outage of 3 s in 10.** The unit holds 64 observations, a quarter of a second of this
link. 686 of 2,498 bursts were dropped. The rule fired in all 8 windows before, in 1 window
of the outage (the last quarter second, sent when the link came back) and in all 10 after.

**A restart.** The rule fired 13 times in each boot. The new boot's windows start again
near zero on its own clock and each event names its boot. Until the new boot's clock was
set, a second in, its two windows and their firings had no bound.

**Time.** Twelve seconds each, the unit's clock set from a node whose own time is off
inside a 2 ms bound:

| Oscillator | Node off by | Clock first set | Set every | Times stated with a bound | Without | Largest error, share of its bound |
|---|---|---|---|---|---|---|
| 80 ppm fast | +1.5 ms | at once | 1 s | 60 | 0 | 73 % |
| 80 ppm slow | −1.5 ms | at once | 1 s | 60 | 0 | 73 % |
| 100 ppm fast | −2 ms | 1.5 s in | 5 s | 54 | 6 | 98 % |
| 100 ppm slow | +2 ms | 1.5 s in | 5 s | 54 | 6 | 98 % |

No stated time was outside its bound. The bound rests on the drift figure of the unit's
image: with an oscillator of 1,500 ppm where the image says 100, 20 s after its clock was
last set, a time stated to within 4.1 ms was 30 ms off.

**To a hypothesis.** A link on the ExpressLRS plan and a Remote ID pack heard once a second,
through the whole chain and into `rf-correlate`: 15 firings and 6 broadcasts gave "a
continuing emitter" and then, at 2 s, "a broadcast with a control link", confidence 20 of
100. A hypothesis never opens an alert.

**What stays on air** (`tests/on_air.rs`). A unit-side detector reads made-up spectra, 64
bins of 250 kHz every 400 µs: a carrier 6 MHz wide and, beside it, something 2 MHz wide
that is on for two frames of every eight. Each span goes through `sensor-unit`, the table
and the path. The unit's own detector rules on the same spans, so the two ends can be
compared.

| Scene, 12 windows of 400 ms | What the node fired |
|---|---|
| Every record arrives | Exactly what the unit's detector fired: the same rule in the same window after the same count, with the same time on air, period and level. Frequencies differ by what a kilohertz cuts off |
| The carrier's record of the sixth window is lost | Nothing on the carrier until it has been seen three windows in a row again; the unit, which missed nothing, counted on. The other emitter's firings are untouched |
| The unit restarts before the seventh window | Both ends start again and agree on both boots; no span of the second boot is taken as late |
| The fifth window's records arrive after the sixth's | Two spans counted as late and not ruled on; both counts start again at the sixth window |
| The node asks for six windows in a row, the unit's detector for three | The node fires at six |
| Nine carriers where the node follows eight | The ninth is passed on each window as a span seen once, marked not followed, and never ruled on |
| A span with the receiver at full scale, five windows | Followed and passed on five times; no rule |

Every firing is a detection that names no one and cannot raise an alert alone.

**To the stage after this one.** A "stays on air" firing carries, beside the time of its
window, when the span was first followed (`first_seen`) and since when what the path knows
of the unit is whole (`whole_since`): since then, on this boot, no record number was passed
over, the unit's heartbeats count no dropped observation, and no span came that could not
be followed. `rf-correlate` pairs a steady emitter with a control link only if it was seen
to come on air, and for a unit's span that is: first seen a second or more after
`whole_since`. The same test file hands the path's firings to the correlator beside a link
the node hears from 2.0 s:

| Scene, 20 windows | Paired with the link |
|---|---|
| The carrier comes on air at 2.0 s; no record lost | At 4.4 s, confidence 20, resting on the unit's times in common time with their bounds |
| The carrier was on air before the unit started | Never |
| The carrier was on air all along and its record of one window is lost | Never. The node counts from one again, which looks like something that came on air; `whole_since` moves to the next record. With that statement overwritten, the pair is proposed |
| The carrier comes on air at 2.0 s; another emitter's record is lost at 0 s | At 4.4 s |
| Something that keeps a period comes on air at 2.0 s; no record lost | At 4.4 s, confidence 16, as the other hypothesis |
| It was on air before the unit started, or its record of one window is lost | Never, as for the carrier |
| A carrier and something that keeps a period both come on air at 2.0 s | Both at 4.4 s, at 10 and at 8: two candidates |

A "keeps a period" firing carries the same two times (`first_seen`, `whole_since`) and
goes to `rf-correlate` the same way.
| The same, lost at 1.6 s | Never: the lost record may have been the carrier's own first |
| The unit restarts while the carrier is on air | The new boot's span was first seen before its first record: not seen to come on air |

A unit that stops measuring for a while and says nothing would not be noticed: no record
states that every window was measured.

**Time on air in a slice** (`tests/airtime.rs`). A unit-side meter
([`slice-airtime`](../slice-airtime/)) counts, in each window of 400 ms, the share of the
window anything was on air in each of four alarm slices of made-up spectra, and sends it
as a band aggregate, a record the link already has. The node hands each one to a tally of
the last hour. The transmitter is on air for 160 ms every two seconds in a slice that
allows one device 3.6 s in the hour. A window without a share is not sent: the record
cannot say so.

| Scene, 120 windows | What the node's tally came to |
|---|---|
| Every record arrives | What the unit's own tally came to, in the same window: more than 3.6 s with the 23rd transmission |
| The record of every second transmission is lost | 1.92 s where the unit counted 3.68 s, and nothing said. A lost record is silence |
| The unit restarts half way | Both counts start again and agree; neither comes to the limit |

No firmware that runs a meter exists, and the levels in these records are made up.

`rf-fuzz` holds what must be true for any records as a check, `sensor_detect`, with twelve
seeds; `tools/fuzz/heqk-rf` has its libFuzzer target.

## Reception

`reception::Watch` holds, for each band and gain state it is given, the range the floor was
calibrated to lie in, and three times.

- A reading is **outside** when the floor is above the range, or below it, by more than
  the reading's own measurement uncertainty; **inside** when it lies in the range with the
  uncertainty to spare on both sides. One that could be either is neither, and ends a
  stretch of either kind.
- Readings no further apart than the set gap, in one boot of the unit, make a stretch.
  Outside for longer than the hold time: reception in that band is degraded, from the
  start of the stretch. Inside for longer than the clear time: it is so no longer.
- What was shown stands through a silence and through a restart of the unit. A length is
  stated only within one boot, since a restart starts the unit's clock again.
- Below the range is outside too: a floor that drops is a receiver that hears less.
- A reading from too little of its window, for a band with no range, or for a moment
  before the last one used, is counted and changes nothing.

`spectrum-ingest` states the same fact for spectra a node reads itself, for one band and
with a plainer rule (no uncertainty, over at the first window inside the range). This is
the same fact from a unit's records, where readings can be late, thin or missing.

**It states no cause.** The wording of the condition is fixed by the schema and names no
source and no actor; the module has no word for either, and a test holds it to that. It
raises no alert and writes no record: it reports a change, and what follows is the rule
path's. It has no default range and no default time, since no receiver has been calibrated.

**The 802.15.4 channels** (`tests/channels.rs`): the lowest level of each of the sixteen
channels, as [`channel-occupancy`](../channel-occupancy/) hands it on, through a simulated
unit, a link and the path into a watch with a range a channel. Made-up readings; that
crate's README has the table, and the limit: a level that rises over the level its samples
are counted from leaves the watch with no reading at all.

**The whole way** (`tests/reception.rs`): spectra whose level is stepped at 2 s and back at
4 s, through `burst-extract`, whose learned floor the simulated unit reads every 100 ms and
sends as a record; the node's table, the path and a watch with a range 5 dB either side of
the quiet level, a hold of 300 ms and a clear of 500 ms. Readings are sure to 1.5 dB.

| Step | Furthest floor reported | Said degraded (from, at) | Said restored (from, at) |
|---|---|---|---|
| +3 dB | −101 dBFS | no | |
| +6 dB | −98 dBFS | no: 1 dB outside, sure to 1.5 dB | |
| +7 dB | −97 dBFS | 2.0 s, 2.3 s | 4.0 s, 4.5 s |
| +10 dB | −94 dBFS | 2.0 s, 2.3 s | 4.0 s, 4.5 s |
| +20 dB | −84 dBFS | 2.1 s, 2.4 s | 4.0 s, 4.5 s |
| +40 dB | −64 dBFS | 2.1 s, 2.4 s | 4.0 s, 4.5 s |
| −6 dB | −110 dBFS | no | |
| −7 dB | −111 dBFS | 2.0 s, 2.3 s | 4.0 s, 4.5 s |
| −15 dB | −119 dBFS | 2.0 s, 2.3 s | 4.0 s, 4.5 s |

A step above the extractor's own threshold of 12 dB is one long transmission to it, and its
floor climbs 0.1 dB every 32 frames: the first reading after such a step is not yet
outside, and the fact is said 100 ms later. The delay is the estimator's, not the watch's.

**Why it is worth saying.** A link's packets are 20 dB above the quiet level and the
extractor wants 12 dB over the floor. With the level 10 dB up for two seconds:

| Second of the scene | 0 | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---|---|---|---|---|---|---|
| Bursts that reached the node | 231 | 233 | 0 | 0 | 232 | 233 | 232 |
| Firings | 3 | 2 | 0 | 0 | 3 | 2 | 3 |

Two seconds with no burst and no firing, and nothing in the detections says why. The floor
does. With the level 7 dB up every packet is still seen and the fact is said all the same:
it is about the floor and its range, not about what was missed.

**A reading is an observation like a burst.** It waits in the same buffer, leaves in the
same order and is given up the same way. With that link on air (233 bursts a second) and
70 readings in all:

| Records a second | Bursts in a record | Observations the unit gave up | Readings that reached | Said |
|---|---|---|---|---|
| 400 | 1 | 0 | 70 | degraded and restored, on time |
| 260 | 1 | 0 | 70 | on time |
| 200 | 1 | 178 | 58 | on time; restored 100 ms late |
| 100 | 1 | 778 | 32 | nothing |
| 50 | 1 | 1,078 | 31 | nothing |
| 20 | 1 | 1,258 | 1 | nothing |
| 50 | up to 16 | 0 | 69 | on time |
| 20 | up to 16 | 527 | 61 | on time |
| 10 | up to 16 | 619 | 1 | nothing |

How many readings get through at one rate depends on how the times of the packets, the
readings and the records fall against each other, which in a model is exact and on air is
not. The direction is what the table is for: a unit that is behind gives up readings of
the floor with everything else, and then its node cannot say that reception is degraded.

**Records lost on the link** (no link on air, level 10 dB up):

| One record lost in | Readings that reached, of 70 | Said degraded (from, at) | Said restored (from, at) |
|---|---|---|---|
| 20 | 66 | 2.0 s, 2.3 s | 4.0 s, 4.5 s |
| 10 | 64 | 2.0 s, 2.3 s | 4.0 s, 4.5 s |
| 5 | 61 | 2.3 s, 2.6 s | 4.0 s, 4.5 s |
| 3 | 43 | 2.0 s, 2.3 s | 4.5 s, 5.0 s |
| 2 | 26 | 2.5 s, 2.8 s | 4.6 s, 5.1 s |

A lost reading can only shorten a stretch, so the fact is said late or not at all, never
early and never of a floor that was inside.

**A restart.** A unit that restarts while the floor is up learns it again at the raised
level, which is absolute. The fact said in the first boot stands, is not said twice, and
is restored in the second with no length stated.

## Occupancy that changed (`occupancy`)

The use-case matrix lists "occupancy; change" for the long-range sub-GHz channels, the
ships' calling channel, tyre-pressure bands, cordless telephones and others. A unit
reports, window after window, what share of a band was occupied (`Event::Band`).
`occupancy::Watch` is given the bands to follow and says when one that was quiet has been
occupied for longer than a set time, and the other way round.

The rule is [`channel-occupancy`](../channel-occupancy/)'s, and it is that crate's code
(`change::Track`), so the two cannot drift apart: a share at or above one set share is
occupied, one at or below another is quiet; a band's first stretch is not a change; what
was shown stands through a silence and through a restart of the unit. `rf-fuzz` hands
both the same shares and holds them to the same answers.

**It names nothing.** An aggregate holds a level, a peak and a share, so nothing here
could say what was on air, and the module has no word for it. It raises no condition and
no alert, and has no default share or time. A band is followed by where it is: a unit
that changes its gain changes what it counts as occupied, and the watch does not see it.

## The band an event lies in (`place`)

The path passes frequencies on as numbers. `place::place(&event)` says where those
numbers lie in the table of [`band-plan`](../band-plan/): the narrowest published band
that holds the whole stretch the event states, how many bands hold it, how many it
meets, and how many of the table's stated frequencies it covers. So a person reading an
event sees the band's purpose and edges beside 869 275 kHz.

| Event | The stretch it states |
|---|---|
| A rule fired on bursts | the band its record says the emitter occupies; for a hopping link, the whole plan it hops over |
| A broadcast | the one frequency the unit received it on |
| A band aggregate, a noise floor | its centre and width |
| A span, and either rule firing on spans | the span's centre and width |
| A window's summary, dropped observations | none |

- **A label, not evidence.** It raises no confidence and opens nothing, no rule reads
  it, and nothing hands it back to the path. A test plays one scene twice, asks for
  every place the first time, and gets the same events.
- **A band's purpose is what the plan says the band is for, not what was heard.**
  Something in the alarms band is not thereby an alarm.
- **No band is not a finding.** The table has gaps. A stretch that reaches over a
  band's edge is in no band either; `over_an_edge` says when that is why.
- **A duty-cycle limit in the band found is the plan's figure for one device over an
  hour**, and is not set beside a window's share here.

Tested against the table as it stands, row by row, and in the two end-to-end tests:
every span and rule firing of the made-up 5.8 GHz scene, and every slice aggregate that
crosses the link, gets the row round it.

## Several sensors

A path is one sensor's. `compare::Compare` is given the reports of every sensor of a site
and, for each firing, says what each other sensor has for the same stretch of time. It
answers one question a single sensor cannot: was this heard in one place or in several,
and where it was not heard, was anyone there to hear it.

For each other sensor the answer is one of nine:

| Answer | Meaning |
|---|---|
| `Heard` | It fired the same rule, with a packet interval within the set tolerance, in a band that meets this one, in a window that may have shared time. `surely` says the two windows shared time whatever the two clocks' errors within their bounds |
| `NothingMatching` | It was there for the whole stretch, all it had arrived, and it fired nothing that matches |
| `ReceptionDegraded` | Its noise floor in a band that meets this one was outside its range then |
| `RecordsMissing` | A record of its from around then did not arrive, or it said it dropped observations, or it had not yet said it held nothing back |
| `NotReceiving` | Nothing came from it around then: silent, restarting, or never heard from |
| `NotCovered` | It does not receive the band |
| `NoCommonTime` | Its clock, or this sensor's, was not set, so nothing can be laid side by side |
| `NotKept` | What it said of that stretch is no longer held here |

and `Itself`. Only `NothingMatching` is a sensor that listened and did not hear, and every
doubt goes the other way: a record lost, a unit behind, a clock unset, something forgotten
here, each turns "did not hear" into "its silence says nothing", never the reverse.

**How "was there for the whole stretch" is known.** From record numbers and heartbeats, not
from the absence of bursts. One run of consecutive record numbers of one boot has to have
begun for sure before the stretch, and in it the unit has to have said, for sure after the
stretch, that it holds no observation back. Before and after are meant with both clocks'
bounds and the oscillator's drift over the window.

**When.** A firing is compared once the latest moment its window can have ended is a set
time in the past, by the clock the caller hands to `tick`, so that the other sensors'
records have had that long to arrive. Nothing is kept on the heap: `W` windows a sensor,
four firings a window, four stretches of degraded reception and of dropped observations
a sensor. What has to make room is compared early, and counted.

**What a test shows** (`tests/compare.rs`). Three sensors, each through the node's table,
its own path and its own watch. The records are written by hand from a stand-in link: a
1 ms packet every 4 ms on one of twelve channels for three seconds, in lists of sixteen
bursts, heartbeats every 250 ms. The three units were switched on at different moments, so
their windows do not line up. Sensors 0 and 1 hear the link; sensor 2 hears nothing.

Each of sensor 0's eight firings and sensor 1's nine finds the other with a sure match, and
sensor 2 as `NothingMatching`, a second after its window ended and not before.

What sensor 2 has for sensor 0's eight windows, when something is the matter with it:

| Sensor 2 | For windows 1 to 8 |
|---|---|
| does not receive the band | `NotCovered` × 8 |
| never sent a record | `NotReceiving` × 8 |
| off from 1.5 s, started again at 3.0 s | `RecordsMissing`, `NotReceiving` × 3, `RecordsMissing` × 2, `NothingMatching` × 2 |
| noise floor 14 dB up from 0.5 s to 2.5 s | `ReceptionDegraded` × 4, `NothingMatching` × 4 |
| one heartbeat lost, the one written at 2.0 s | `NothingMatching`, `RecordsMissing` × 3, `NothingMatching` × 4 |
| says from 2.5 s that it dropped seven observations | `NothingMatching`, `RecordsMissing` × 3, `NothingMatching` × 4 |
| says from 1 s to 3 s that it holds five back | `RecordsMissing` × 2, `NothingMatching` × 6 |

One lost heartbeat costs three windows: heartbeats are 250 ms apart and a window is
400 ms, and a window counts as listened to only with an idle heartbeat after its end in the
same run of record numbers.

Clocks, sensor 1's against the scene's:

| Its clock | What sensor 0's firings find |
|---|---|
| never set | `NoCommonTime` × 8 (and sensor 1's firings find it for both others) |
| 150 ms off, says "within 200 ms" | a sure match × 8; one of sensor 1's nine, at an end of the link, only "may have" |
| 390 ms off, says "within 400 ms" | a match × 8, none sure: a window is 400 ms |
| **2 s off, says "within 2 ms"** | `NotReceiving` × 2, `RecordsMissing`, `NothingMatching`, then a sure match × 4 with firings made 2 s earlier |

The last row is the limit the whole comparison rests on, and it is pinned as a test so it
cannot be forgotten: a bound is the unit's own statement, and nothing here can tell a
clock that is further off than it says.

A second link at the same time with a packet every 5 ms is not a match: both sensors find
`NothingMatching` in the other, which is why the answer is not called "nothing". With one
window kept a sensor, the same scene gives `NotKept` instead.

**What stays on air.** The two rules for it fire on a span of the band a unit measured,
not on a window of bursts, so the question for the other sensors is whether they measured
anything there. `Compare` takes the path's `Span`, `Steady` and `Periodic` events through
the same `on_event`, keeps the newest 32 spans of each sensor, and `tick_on_air` gives one
`OnAirCompared` for each firing once its window is surely over and the settle time has
passed. For each other sensor:

| Answer | Meaning |
|---|---|
| `Fired` | The same rule fired there on a span that meets this one in frequency, in a window that may have shared time |
| `Measured` | It measured a span that meets this one in such a window and that rule had not fired on it; what did fire there, if anything, is said |
| `NothingThere` | It measures spans, it was there for the whole stretch, all it had arrived, its floor was in range, and it reported no span there |
| `NoSpans` | The same, but it has never sent a span: nothing says it measures what stays on air |
| the rest | As above: `ReceptionDegraded`, `RecordsMissing`, `NotReceiving`, `NotCovered`, `NoCommonTime`, `NotKept` |

A window that surely shared time is taken before a neighbouring one that only may have,
and within each, a span the rule fired on before one it did not.

Three simulated units on one band (`tests/on_air.rs`), 20 windows, clocks set alike:

| Unit | What it has for each window unit 0's steady rule fired on |
|---|---|
| 1 measures the same carrier; its record of the window at 2.4 s is lost | `Fired` × 3; for the lost window `Fired` in a neighbouring window that may have shared time; `Measured` × 2 while its node counts from one again; `Fired` × 11 |
| 2 measures only another emitter, elsewhere in the band | `NothingThere` × 14, then `RecordsMissing` × 3: for the last windows it had not yet said it held nothing back |

`NothingThere` rests on the unit having measured every window of the stretch, which no
record states: a unit sends no span for a window with nothing in it, and one that stopped
measuring would look the same. Two spans that meet in frequency at one time are not
thereby one emitter. Clocks, spectra and records in that scene are made up, and the three
units' clocks agree exactly, which real ones do not.

## Limits

- **Every part is this workspace's code** and the spectra are a model. The figures say how
  the parts behave together. They say nothing about a receiver, a unit or a real link:
  there is none. Limits, buffer size and clock figures are made up.
- **What stays on air was run on spectra written by hand**: a flat floor with a small
  ripple from a counter, and two emitters 20 dB over it. It shows that the record carries
  what the rules need and that the two ends count alike. It says nothing about a video
  link, a held channel or any other signal on air.
- **A lost span record costs the rule its count.** One record a span a window, and no
  acknowledgement: a link that loses one record in three never lets the node count three
  windows in a row, while the unit sees the emitter all the time. The unit's own count is
  not in the record, by choice: the node rules on what it was handed.
- **Frequencies of a span are good to a kilohertz**, and the node follows at most eight
  spans a sensor; a ninth is passed on unfollowed.
- **A steady or periodic firing from a unit can be given to `rf-correlate`** (above), placed by the
  caller: the path states the times and the caller numbers the receiver. `whole_since`
  rests on record numbers, the unit's own count of what it dropped and the spans the path
  could not follow; it cannot know of a window the unit never measured. A break moves it
  for every span of the unit, since a lost record does not say which span it was.
  `compare::Compare` lays both kinds side
  by side between sensors (above, "What stays on air"), and `rf-correlate` takes none of
  its answers.
- **One transmitter, clean spectra.** No noise, no second emitter, one packet rate. The
  rate table is for a link of 250 packets a second and would move with the link.
- **It follows no transmitter.** A broadcast record names no sender, so two messages cannot
  be said to come from one aircraft, and each is decoded alone. In the chain test every
  broadcast is handed to the correlator under one number.
- **The reception watch was run against one estimator and steps.** The floor was the one
  `burst-extract` learns, on spectra with a flat level that is stepped. A real floor
  drifts with temperature and gain, has spurs, and is estimated by a unit in whatever way
  its firmware does. No range and no time here comes from a receiver: there is none.
- **A floor that leaves its range slowly is said late.** A stretch starts with the first
  reading shown outside by more than its uncertainty.
- **The watch is one sensor's.** It does not ask whether a second sensor heard the same
  band at the same time, which is what would tell a fault of one receiver from something
  on air. It has no need to: it states neither.
- **A fact that stands is not a fact that was looked at lately.** `Status::last_reading`
  says when the band was last read; a sensor that has gone silent is OP-01's to say.
- **Nothing ties a range to the unit's calibration.** OP-07 is "calibration expired or
  missing"; a watch does not know whether the range it was given still holds.
- **It reads no spectra.** What stays on air on one frequency is not a burst, and no record
  type carries what `steady-detector` needs.
- **What is missing is known only in part.** A missing record may have been a heartbeat
  and no burst, or a list of up to 28 bursts: the count is of records. One lost before the
  first record this path saw, or after the last, is not known to be missing. What a unit
  dropped just before it restarted is in no heartbeat. The stretch of a unit's report
  rests on the unit dropping its oldest observation, which the telemetry contract says,
  and on its sending its oldest first, which the contract does not say: that order is
  `sensor-unit`'s choice and another firmware's would need another rule. With lists the
  stretch begins at the time of the newest list's first burst, so it is wider by up to
  that list's length.
- **Lists were measured on one link.** Sixteen to a record, one packet rate, one buffer
  of 64. The record rate a unit needs moves with all three.
- **A burst that arrives for a window already ended is not used.** Records leave a unit
  oldest first, so this needs a link that reorders across a window's end. It is counted.
- **A burst is put in the window it began in.** `spectrum-ingest` puts one in the window
  it ended in. The two agree unless a burst lies across a window's end.
- **A match is not "the same transmitter".** It is the same rule, a like packet interval,
  bands that meet and windows that may have shared time. Two links of one kind at one
  packet rate in one band match, wherever they are. The comparison names no emitter,
  joins nothing, and is no key to anything in the graph.
- **"Listened and did not hear" is not "it was not there".** A sensor can be too far, behind
  a wall or pointed elsewhere, and its band can be the right one with too little gain. The
  comparison knows what a sensor reported and whether its report is whole, and nothing of
  what it could have heard. Where sensors stand is not in any record.
- **The comparison believes every clock's bound.** See the last row of the clock table.
- **It believes the set-up for what each sensor receives**: one band a sensor, given by the
  caller. A unit's band plan is an index in its health record with no table behind it.
- **"All it had arrived" rests on the unit sending its oldest observation first**, which is
  `sensor-unit`'s choice and not in the telemetry contract. A unit that sent its newest
  first would have to be read another way.
- **The comparison was run on hand-written records**, not behind `sensor-unit` and a link
  as the chain test is, on one link of one rate, with made-up clock errors. Its figures
  are the scene's.
- **It compares firings, and for what stays on air the spans beside them.** Broadcasts
  and band aggregates are not laid side by side.
  `rf-correlate` takes each sensor's firings placed in common time with their bound
  (`tests/compare.rs` hands it the three-sensor scene: one hypothesis a sensor, the second
  saying two receivers heard it), and does not take the comparison's answers.
- Not run under QEMU or on a CM5.

## For the documents this follows

Found while building; nothing is changed in them.

- **The record layout** (`sensor-ingest`, a proposal) now names a second protocol for a
  broadcast message, 2 for DJI DroneID. Before, its reader refused every value but 1, so the
  DroneID decoder had no way in from a unit.
- **One record a burst sets the unit's rate** at more records a second than the fastest
  link it is to report sends packets. The layout (a proposal) now has a record that
  carries a list of bursts, and with it the rate is set by the list's length instead.
  The price is in the second table: a record lost is a run of bursts lost. Which length
  to allow, and whether a unit should send lists only when behind, as `sensor-unit` does,
  is for whoever fixes the layout; the telemetry contract leaves size and rate to bench
  measurement.
- **A broadcast record names no sender.** It is in the limits above.
- **The layout (a proposal) now has an observation for a band's noise floor**, kind 5: the
  floor as the observation's value, and the share of the window it was measured in.
  Before, no record carried the fact OP-12 is defined on. Whether a unit reports its
  floor this way, how often, and how it estimates it, is for whoever fixes the layout.
- **The schema says "outside its calibrated range for longer than a set time" and sets
  neither.** The watch takes both from its set-up, with a second time for saying the
  condition is over, a largest gap between readings, and a least share of a window. It
  also takes a reading's uncertainty into account, which the schema does not mention.
  Where the ranges come from (the unit's calibration, the node's set-up, a signed table)
  is open, and so is who raises the alert from the change this reports.
- **The schema asks an assessment for at least two independent supports.** Whether two
  sensors that fired the same rule in the same stretch are two supports or one is for the
  rule path and its owner. `Compare` states what each sensor had and builds nothing on it.
- **No record says which bands a unit receives**, and none says where it stands. The first
  is taken from the set-up here; without the second, "heard here and not there" cannot be
  turned into anything about where a transmitter is.
- **How long to wait for the other sensors' records** before saying what they had is a
  set-up figure here. It belongs with the link's limits, which the telemetry contract
  leaves to bench measurement.
- **The layout (a proposal) now has an observation for a span that stays on air**, kind
  6, so that a unit with spectra can report what `burst-extract` drops as too long. The
  unit sends measurements and the node applies the rules; whether the unit should send
  every occupied span every window, as here, or only spans that have lasted, is a matter
  of the link's rate and is for whoever fixes the layout. Nothing in the telemetry
  contract says which thresholds a unit's detector uses to call a stretch occupied; here
  they are the unit's, and the node cannot see them.
- **Readings of the floor are dropped like bursts.** The contract's back-pressure row has
  one buffer for observations and drops the oldest. A unit that is behind because a band
  is busy then stops saying how the band's floor stands, as the third table shows.
  Whether such a reading should be held apart from bursts, or travel in the health
  record, is for the contract.
- **The heartbeat's count of dropped observations is enough to mark a thinned window, if
  the contract also fixes the order observations leave in.** It says a full buffer drops
  its oldest. Dropping the oldest and sending the oldest first lets a node bound when the
  dropped ones were made. What a marked firing is worth is for the rule path to say.
  (An earlier version of this file said the contract does not say which observation a full
  buffer gives up. It does, in its back-pressure row; what it leaves open is the order.)
- **How exactly a unit times a burst is in no record.** It is a figure of the set-up here.
