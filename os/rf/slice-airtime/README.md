<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# slice-airtime

The time something was on air in a slice of a band within one hour, beside what the band
plan allows one device there. See the workspace [README](../README.md) for scope,
verification status and boundaries.

```
cargo test -p slice-airtime               # 14 tests
```

`no_std`, no heap, no floating point. It is the second half of backlog item U-2 (use
cases V-1 and H-3 of the matrix). Nothing calls it, and no receiver was connected.

## What it does

Five slices of the 863 to 870 MHz band are kept for alarms, and the plan allows one
device there 0.1, 1 or 10 per cent of the time ([`band-plan`](../band-plan/) holds them).
The plan's source defines that share as the sum of one transmitter's time on air over an
observation period, a continuous hour unless an annex says otherwise, and the alarm annex
does not. So one device may be on air for 3.6 s, 36 s or 360 s in an hour.

[`steady-detector`](../steady-detector/) measures, window after window, the share of the
window a span was on air. A `Tally` takes each such span as a `Reading`, adds the time up
for the slice the span lies in over the last hour, and reports:

- **`Change::Above`** when the sum is more than `Config::factor` times one device's
  limit, with the sum, the limit and the stretch the time lies in;
- **`Change::NoLonger`** when the sum has fallen to one device's limit or under it, or
  when the unit started again and the count with it.

`Tally::on_time` lets time pass when no reading comes. `Tally::status` gives the sum of
every slice at any moment.

## The sum is never too high

Every choice goes toward the smaller figure:

- A window that was never reported counts as silence.
- Two spans in one slice in one window count once, by the larger of the two: they may
  have been on air at the same moments.
- A window is counted only if it began after the one before it ended.
- A share is cut to a whole microsecond, after the detector cut it to a whole per cent.
- The hour is kept in 59 parts of one minute. A window is counted in the part it began
  in and may not be longer than a part, so from the start of the oldest part to the end
  of the latest window is at most the hour.
- A span that reaches over a slice's edge is in no slice, and a span that touches the
  edge of what the detector watched is not read at all.

Over 24 made-up scenes with one record in eight lost, the sum was never above what was
on air in the stretch it names, and that stretch never longer than the hour.

## What it is not

- **Not a breach.** The limit is for one device. A receiver cannot tell two devices on
  one channel apart, and ten alarm sensors that each keep their limit are together ten
  times over it. `Above` states how long something was on air and what one device may
  use, and no more.
- **Not a cause.** Nothing here names a source or an intent.
- **Not the alert.** A change is reported. A record, a detection built on it and any
  alert belong to the kernel's rule path; none is built here.
- **Not a threshold.** `Config::factor` has no default. No recording of these slices
  has been read, and how many lawful devices share one at a real site is not known.
- **Not a quiet slice.** `NoLonger` means the sum can no longer be said to be above.

## Limits

- **Short transmissions far apart are not counted at all.** The detector gives a share
  only for a span it already followed from the window before. Something on air for
  160 ms once every two seconds is new to it each time and has no share; a test shows
  the sum stays at 0 for it. Such a transmitter would be eight times over a 1 % limit
  and is not seen by this path. Only what stays on air, or comes back in every window,
  is added up.
- **"On air" is the detector's word.** It means a level over the detector's threshold in
  the span, whatever put it there: a strong transmitter beside the slice, or the
  receiver's own spur. The thresholds were chosen by hand on made-up spectra.
- **One clock.** The times are a unit's monotonic clock in one boot. A restart begins
  the count again, and what was said is withdrawn.
- **The 433 MHz band and the general 863 to 870 MHz slices** have no limit in the data:
  theirs depend on the power used and were not mapped row by row. The remote-key use
  case (V-1) is therefore served only by the noise-floor watch and the steady rule.
- **The source's single-transmission figures** (0.72 s, 3.6 s and 36 s as the longest
  one transmission) are advisory there and are not used.

## Source

CEPT ERC Recommendation 70-03, edition of February 2025: Annex 7 for the slices and
their limits, Appendix 5 for the definition of duty cycle and the observation period.
Read on 2026-12-27. The harmonised standard the annex names (EN 300 220) was not read.
