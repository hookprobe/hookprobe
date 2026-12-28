<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# track-check

Whether two position reports of one sender can both be true. See the workspace
[README](../README.md) for scope, verification status and boundaries.

```
cargo test -p track-check                 # 9 tests
```

`no_std`, no heap, no floating point. The decoders of position broadcasts hand their
places to it: [`ais-decoder`](../ais-decoder/) for ships and
[`adsb-decoder`](../adsb-decoder/) for aircraft. Nothing else calls it.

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

No rule fires here: the crate gives a verdict on one pair. Which reports are one
sender's, how much time passed, what speed is too much for that kind of sender, and
what to do after several such verdicts are the caller's.
