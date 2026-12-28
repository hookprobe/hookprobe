<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# emitter-position

The area an emitter lies in, from the times at which several receivers heard the same
burst. See the workspace [README](../README.md) for scope, verification status and
boundaries.

```
cargo test -p emitter-position            # 29 tests
```

[`rf-fuzz`](../rf-fuzz/)'s `emitter_area` check holds both promises below on scenes it
works out from a place it knows, and found nothing that breaks them.

Receive-only arithmetic, `no_std`, whole numbers only, no heap. It is backlog item U-9 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md), the part
a host can do. Nothing calls it yet.

## The promise, and its conditions

`locate` answers with an area, not a point. The area holds the emitter **if**:

1. every receiver's arrival time lies inside the interval it stated;
2. every receiver's antenna is where it says, within the bound it stated;
3. every receiver timed the direct path, not a reflection;
4. the arrivals are of one burst from one emitter;
5. the emitter is inside the searched area and the stated height range;
6. the signal is no slower than the allowance given.

When no such area can be given, none is. The arithmetic can check none of the six: they
are the caller's to establish, and on a real site the third is the hard one.

## How

A burst reaches receiver *i* after travelling the distance *d*ᵢ. Nobody knows when it was
sent, but that time is the same for all receivers, so the difference of two arrival
times fixes the difference of two distances. Each time is an interval, so each
difference is a window.

The searched area is cut into four, and each quarter into four again. For a cell, the
nearest and the farthest it can be from each receiver are exact, over the whole height
range. A cell is thrown away only when, for some pair of receivers, no point of it can
have a distance difference inside the pair's window. A cell that holds the emitter is
never thrown away, so the box round the cells left holds it. Every rounding goes the
way that keeps a cell. `CELLS`, the room for cells at one depth, changes how tight the
box is and never whether the promise holds.

## Answers

| Answer | Meaning |
|---|---|
| `Within(Area)` | The emitter is in this box, under the six conditions |
| `NoBound(TooFewReceivers)` | Fewer than three receivers |
| `NoBound(ReachesEdge)` | Cells are left at the edge of the searched area. A box would be the caller's own assumption about the area, dressed as a measurement |
| `NoBound(TooWide)` | The box is wider than the caller's limit |
| `Inconsistent` | No place in the area and height range fits the times within their bounds |

`Inconsistent` is not a finding about the emitter. A reflection, two emitters taken for
one, a clock worse than its stated bound or a wrongly surveyed mast all end there, or in
a box that is wrong, and the arithmetic cannot tell which.

## What the made-up scenes show

Four masts about 1 km apart, searched area 4 km square, emitter between the masts,
room for 256 cells. These are the arithmetic's figures on scenes built in the tests.
They are not measurements, and a real site will do worse.

| Scene | Box |
|---|---|
| Times good to ±2 ns, height known | 2.9 m by 3.9 m |
| Times good to ±2 ns, height anywhere from 0 to 150 m | 25 m by 29 m |
| Times good to ±10 ns, height 0 to 150 m | Tens of metres |
| Times good to ±300 ns | Hundreds of metres |
| Emitter 1.4 km outside the masts, ±20 ns, height known | A strip about 500 m long, pointing away from the masts |
| Three masts in a line | One box that holds the emitter and its mirror image |
| One mast timed a path 900 m longer | `Inconsistent` |
| One mast timed a path 30 m longer | A box, or none; not the emitter's |

Over 300 made-up scenes (four to six masts, times good to between ±3 ns and ±1 µs, the
air slowing the signal, masts up to 2 m from their stated places) 136 gave a box and
164 gave none. Every box given held the emitter, and no scene whose times were inside
their bounds was called inconsistent.

## Which arrivals can be one burst (`pair`)

`locate` takes the times of *one* burst, and each receiver hears many. `pair::pair`
sorts the arrivals of several receivers into groups from the one thing that holds
wherever the emitter is: a burst cannot reach two antennas at times further apart than
the signal needs to get from one antenna to the other. No searched area is needed.

- Two arrivals at two receivers **can be one burst** when their time intervals allow a
  difference no larger than that (the stated distance, both position bounds, the
  slowest speed allowed, every rounding upward) and their centre frequencies are no
  further apart than the caller allows.
- Arrivals joined that way, in one step or through others, are a knot. A knot is given
  as a group only when it leaves no choice: at most one arrival at each receiver, and
  every two of them can be one burst. Any other knot is counted as unclear and not
  given. Nothing is guessed.
- `Group::receivers` hands a group to `locate`.

**Promised**, under the same conditions as the area plus the caller's frequency
allowance: the arrivals of one burst are never split. A group that holds one of them
holds all that were handed in.

**Not promised**: that a group is one burst. Two emitters on one channel, each heard by
a different receiver at times that fit, make a group like any other, and `locate` then
says "inconsistent" or gives a wrong area. In the crowded scenes of the tests some
groups do hold two bursts.

With bursts about 5 ms apart and masts 5 µs of light apart (6 scenes of 40 bursts, one
mast in five not hearing a burst), every burst heard by two or more masts came out as
exactly its own group, and every area `locate` then gave held the emitter. With a burst
every 2 µs to 100 µs (40 scenes), no burst was split, more than 300 groups were given
and more than 300 arrivals were left unclear. The work grows with the square of the
arrivals handed in.

## Limits

- **The clocks decide.** Times known to ±1 µs at each of two receivers leave their
  distance difference known to ±600 m. [`evidence-time`](../evidence-time/) keeps time
  in microseconds, with a bound that widens until the clock is set again; this crate
  takes nanoseconds because nothing coarser gives an area worth having. No heqk node
  and no sensor unit has been shown to keep time that well, and none has been measured.
- **Reflections.** A reflected path arrives late and nothing here detects it.
- **Levels are not used.** A level turns into a distance only through a model of the
  path, and no bound on that model holds without measuring the site. The backlog item
  names levels; they are left out for that reason, not forgotten.
- **Pairing says "can be", never "is".** See above. A reflection that arrives later
  than the direct path could have breaks its condition too. Nothing feeds `pair` yet:
  [`rf-correlate`](../rf-correlate/) places several receivers' firings in common time
  in microseconds, and no unit reports a burst's arrival in nanoseconds.
- **One burst.** There is no track, no smoothing and no memory between calls.
- **A flat frame.** Coordinates are millimetres in a local flat frame, at most
  10 000 km either side. Turning surveyed positions into that frame is not here.
- **Not validated.** No receiver, clock, antenna position or emitter was measured.

## Boundaries

- It locates a transmitter from the time its signal arrived. It reads nothing the
  signal carries.
- A place is personal data when the emitter is a person's device. This crate attaches
  no identifier to an area and keeps nothing. What may be located, kept and shown is
  for the rule path and the site's legal basis, not for arithmetic to decide.
- An area is computed, not observed: under the evidence schema it is inferred, and it
  opens no alert. This crate builds no record.
