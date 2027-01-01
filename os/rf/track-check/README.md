<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# track-check

Whether two position reports of one sender can both be true, and how many senders had
reports that cannot within one stretch of time. See the workspace
[README](../README.md) for scope, verification status and boundaries.

```
cargo test -p track-check                 # 18 tests
```

`no_std`, no heap, no floating point. The decoders of position broadcasts hand their
places to it: [`ais-decoder`](../ais-decoder/) for ships,
[`adsb-decoder`](../adsb-decoder/) for aircraft and [`adsl-decoder`](../adsl-decoder/) for
light aircraft. Nothing else calls it.

## What it gives

- **`metres_at_least`**: a distance two places are at least apart.
- **`verdict`**: from that distance and the longest the time between the two reports can
  have been, the least speed that joins them. Over the caller's limit, that is an
  **implausible track**.

A place carries its unit in its type, as units to the degree: `Place<600_000>` for
ten-thousandths of a minute of arc, `Place<10_000_000>` for degrees × 10⁷. Places of two
units do not meet, and a unit that cannot hold 180° does not build.

## Every rounding goes toward the smaller distance

- The earth is taken as a sphere of radius 6300 km, about half a per cent under the
  smallest radius of curvature it has. That figure is chosen low by hand and is not a
  geodesy result.
- Sines and cosines are replaced by sums never above them.
- The caller's allowance for each position's own error comes off twice.
- Height is left out: two places are at least as far apart as the ground between them.

Over 20 000 pairs of places the bound was never above the distance on that sphere, and
for places 100 m to about 50 km apart below 70° of latitude it lost under 2 % and 2 m.
The same places in two units gave distances within a metre of each other.

[`rf-fuzz`](../rf-fuzz/)'s `track_pair` check holds the bound, for any two places bytes
can spell, under a way between them that it works out itself with whole numbers on the
same sphere, and the verdict to the speed the distance and the time give.

## "Implausible track" and nothing more

The wording is fixed. A jump can come from a receiver's error, two transmitters set up
with one identity, a wrong position source on board, or reports paired wrongly. Nothing
here says a position was falsified.

No rule fires here. What speed is too much for a kind of sender, and what to do after
such verdicts, are the caller's.

## Several senders at once (`several`)

`verdict` rules on one pair and keeps nothing. `several::Tracker` does the pairing: it
holds the last report of up to `N` senders, rules on each next one against it with the
time between the two receptions and an allowance for the receiver's clock, and says with
every implausible step **how many senders have had one within a set time**, that one
included.

| It is handed | It says |
|---|---|
| a sender's first report, or its first since it was forgotten | `First`: no track yet |
| a report a ship or an aircraft could have reached | `Possible`, with the least speed |
| one it could not | `Implausible`, with the least speed and `together`: 1 or more |
| a report at the same moment as the last, with no allowance set | `Unknown` |
| a place off the globe, or a report received before one already handed in | refused, counted, and nothing else changes |

Several senders with an implausible step inside one minute is the second half of use
case B-2 in the perimeter matrix. It is an observation and no more than the single one
is: a receiver fault or a wrong clock here moves every track at once. The published work
does not let one infer falsification from it, and nothing here names a cause.

**What it holds.** To pair two reports it must know they are one sender's, so it holds a
key for each: a number the caller hands in, which may be the identifier a report claims
or a keyed digest of it. It is compared and nothing else. A key and its place are wiped
when the sender has not been heard for a set time, or when the table is full and it is
the one heard longest ago. No key leaves: what comes out is a verdict on the report just
handed in and a count, and the tracker prints counts only.

**The count is never too high.** A sender is counted once however often it jumps, and a
sender that was wiped is not counted. So with a table too small or a forgetting too
quick the count can be under the number of senders that had such a step. It is never
over it. [`rf-fuzz`](../rf-fuzz/)'s `tracks_several` check holds both, against a second
account kept for every sender.

Limits: the speed, the allowances, the time to forget and the time that counts as
together have no defaults, and none was measured. The reports in the tests are made up;
no receiver was connected. [`ais-decoder`](../ais-decoder/) hands its position reports
to the tracker (`Report::sighting`), and [`adsb-decoder`](../adsb-decoder/) the places
its keeper of several senders makes from pairs of frames (`places::sighting`). Nothing
raises a condition from the count.
