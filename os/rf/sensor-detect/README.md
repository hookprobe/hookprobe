<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# sensor-detect

What a node does with an observation it has taken from a sensor unit. See the workspace
[README](../README.md).

Until this crate the workspace had two halves that met nowhere: the crates that decide what
a list of bursts is (`burst-sorter`, `hop-detector`, `elrs-detector`, `rf-correlate`), and
the crates that carry a unit's records to its node (`sensor-unit`, `sensor-ingest`). This is
the step between them, for one enrolled sensor.

```
record taken ─┬ burst ────────→ window of bursts → burst-sorter → detectors → Detection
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

**The record rate a unit is allowed.** One record carries one burst. With the unit allowed
fewer records a second than the link sends packets, it drops its oldest:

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
often reported as two emitters in one window. The unit's count of what it dropped reaches
the node (OP-08), but nothing here ties that count to the firing.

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

`rf-fuzz` holds what must be true for any records as a check, `sensor_detect`, with seven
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
- **One record a burst sets the unit's rate.** The telemetry contract leaves the rate to
  bench measurement. The table above says what the choice costs: a unit must be allowed
  more records a second than the fastest link it is to report sends packets, or the layout
  needs a record that carries several bursts.
- **A broadcast record names no sender**, and **an aggregate carries no noise floor**. Both
  are in the limits above.
- **How exactly a unit times a burst is in no record.** It is a figure of the set-up here.
