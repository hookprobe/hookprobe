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
              └ band aggregate ──────────────────────────────────────────→ Band
```

It is not a backlog item of its own. It is the part of I-1 ("sensor-ingest service against a
simulated unit") after a record is taken, at the first validation level, and it is what lets
the chain be run end to end on one machine.

**Not the service, and not called by the kernel.** It writes no record and raises no alert.

## What it does

- **Bursts.** A burst's time is the unit's monotonic time. Time is cut into windows of
  400 ms on that clock, on a fixed grid. When a window ends its bursts go through
  `spectrum_ingest::classify_window`, the step the pipeline that reads spectra takes, now
  shared. One list of bursts gives one answer whichever way it arrived.
- **Lists of bursts.** A record may carry up to 28 bursts. Each is put in the window it
  began in, as if it had come in a record of its own: a list is not held to one window,
  and the detectors cannot tell the two apart.
- **Broadcasts.** A Remote ID payload or a DJI DroneID payload is decoded by the crates that
  already do that. What the message claims about a person or one aircraft (identifiers, the
  operator's and the take-off positions) is left out unless the set-up says the site keeps
  it. The aircraft's own position is passed on either way.
- **Band aggregates** are passed on with their time and nothing more.
- **Time.** Every event carries an `evidence_time::Stamp`: the unit's monotonic time, its
  estimate of common time, and a bound. A window takes its time from the record in it whose
  bound is smallest, and widens the bound by what the unit's oscillator can have mismeasured
  between that record and the moment asked for, plus one frame of the unit's spectrum. A
  window in which no record had a set clock has no estimate and no bound. A rule still
  fires in it: what a rule finds does not rest on common time.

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

`rf-fuzz` holds what must be true for any records as a check, `sensor_detect`, with ten
seeds; `tools/fuzz/heqk-rf` has its libFuzzer target.

## Limits

- **Every part is this workspace's code** and the spectra are a model. The figures say how
  the parts behave together. They say nothing about a receiver, a unit or a real link:
  there is none. Limits, buffer size and clock figures are made up.
- **One transmitter, clean spectra.** No noise, no second emitter, one packet rate. The
  rate table is for a link of 250 packets a second and would move with the link.
- **It follows no transmitter.** A broadcast record names no sender, so two messages cannot
  be said to come from one aircraft, and each is decoded alone. In the chain test every
  broadcast is handed to the correlator under one number.
- **It finds no reception fault.** An aggregate carries a mean and a peak, not a noise
  floor, so the fact behind OP-12 cannot be read from it.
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
- **It does not compare two sensors**, and `rf-correlate` does not use the bounds yet.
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
- **A broadcast record names no sender**, and **an aggregate carries no noise floor**. Both
  are in the limits above.
- **The heartbeat's count of dropped observations is enough to mark a thinned window, if
  the contract also fixes the order observations leave in.** It says a full buffer drops
  its oldest. Dropping the oldest and sending the oldest first lets a node bound when the
  dropped ones were made. What a marked firing is worth is for the rule path to say.
  (An earlier version of this file said the contract does not say which observation a full
  buffer gives up. It does, in its back-pressure row; what it leaves open is the order.)
- **How exactly a unit times a burst is in no record.** It is a figure of the set-up here.
