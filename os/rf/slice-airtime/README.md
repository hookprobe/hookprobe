<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# slice-airtime

The time something was on air in a slice of a band within one hour, beside what the band
plan allows one device there. See the workspace [README](../README.md) for scope,
verification status and boundaries.

```
cargo test -p slice-airtime               # 24 tests
```

`no_std`, no heap, no floating point. It is the second half of backlog item U-2 (use
cases V-1 and H-3 of the matrix). Nothing calls it, and no receiver was connected.

## What it does

Five slices of the 863 to 870 MHz band are kept for alarms, and the plan allows one
device there 0.1, 1 or 10 per cent of the time ([`band-plan`](../band-plan/) holds them).
The plan's source defines that share as the sum of one transmitter's time on air over an
observation period, a continuous hour unless an annex says otherwise, and the alarm annex
does not. So one device may be on air for 3.6 s, 36 s or 360 s in an hour.

Two things measure, window after window, a share of the window on air:

- [`steady-detector`](../steady-detector/), for a span it follows from window to window;
- **`meter::Meter`**, which runs beside the detector on the same spectra and counts, for
  each slice, the frames in which any bin lying wholly in the slice is on air. It follows
  nothing, so a transmitter that sends for a moment now and then is counted like any
  other. It uses the detector's own test and figures: a level at or above the floor of
  the window before plus the detector's threshold. Like the detector it gives no share
  in the first window or in a window whose floor moved.

A `Tally` takes each of these as a `Reading` (`Reading::of_span`, the meter's own, or
`Reading::of_aggregate` for a band record that came from a sensor unit), adds the time up
for the slice it lies in over the last hour, and reports:

- **`Change::Above`** when the sum is more than `Config::factor` times one device's
  limit, with the sum, the limit and the stretch the time lies in;
- **`Change::NoLonger`** when the sum has fallen to one device's limit or under it, or
  when the unit started again and the count with it.

`Tally::on_time` lets time pass when no reading comes. `Tally::status` gives the sum of
every slice at any moment.

## The sum is never too high

Every choice goes toward the smaller figure:

- A window that was never reported counts as silence.
- Two readings of one slice in one window count once, by the larger of the two: two
  spans may have been on air at the same moments, and a span and the slice it lies in
  are the same time on air.
- A window is counted only if it began after the one before it ended.
- A share is cut to a whole microsecond, after the detector cut it to a whole per cent.
- The hour is kept in 59 parts of one minute. A window is counted in the part it began
  in and may not be longer than a part, so from the start of the oldest part to the end
  of the latest window is at most the hour.
- A span that reaches over a slice's edge is in no slice, and a span that touches the
  edge of what the detector watched is not read at all.

Over 24 made-up scenes with one record in eight lost, the sum was never above what was
on air in the stretch it names, and that stretch never longer than the hour.

[`rf-fuzz`](../rf-fuzz/)'s `airtime` check holds the tally to this in a world it keeps:
what is truly on air, with readings that are true measurements of their windows or state
less, reported twice, late, overlapping, from another boot and across restarts. The sum
was never above what was truly on air in its stretch, and the stretch never longer than
the hour. It found no defect. A second check, `airtime_meter`, does the same for the
`meter`, over spectra it makes: the share of a window is never more than was truly on air
in the slice, and a bin that reaches over the slice's edge is not counted. Neither check
has the detector in it: the meter is handed the reports a detector would give.

## What it is not

- **Not a breach.** The limit is for one device. A receiver cannot tell two devices on
  one channel apart, and ten alarm sensors that each keep their limit are together ten
  times over it. `Above` states how long something was on air and what one device may
  use, and no more.
- **Not a cause.** Nothing here names a source or an intent.
- **Not the alert.** A change is reported. A record, a detection built on it and any
  alert belong to the kernel's rule path; none is built here.
- **Not a threshold.** `Config::factor` has no default. One recording of these slices has
  been read, 51 s of one place (below), and how many lawful devices share one at a real site
  is not known.
- **Not a quiet slice.** `NoLonger` means the sum can no longer be said to be above.

## Limits

- **Spans alone miss short transmissions far apart; the meter is there for them.** The
  detector gives a share only for a span it already followed from the window before.
  Something on air for 160 ms once every two seconds is new to it each time and has no
  share: a test shows the sum stays at 0 when only spans are fed, and comes to the limit
  in the right window when the meter's readings are fed too.
- **The meter watches whole bins.** Bins that reach over a slice's edge are left out,
  so a slice the bins do not line up with is watched in part and a slice narrower than
  a bin not at all; `Meter::metered` says which part. It counts the slice, not a
  device, and something strong beside a slice that spills into its bins is counted as
  on air in it.
- **Noise over the whole band is on air in every slice.** On the published recording of 863 to
  870 MHz that [`capture-replay`](../capture-replay/) names, its pieces end to end, 126
  windows at 1024 bins:

  | Slice, MHz | One device's limit | Mean share | With `passing_over(15)` |
  |---|---|---|---|
  | 868.6 to 868.7 | 10 ‰ | 13.4 ‰ | 3.3 ‰ |
  | 869.2 to 869.25 | 1 ‰ | 8.6 ‰ | 2.8 ‰ |
  | 869.25 to 869.3 | 1 ‰ | 9.2 ‰ | 3.3 ‰ |
  | 869.3 to 869.4 | 10 ‰ | 16.5 ‰ | 6.7 ‰ |
  | 869.65 to 869.7 | 100 ‰ | 32.6 ‰ | 19.5 ‰ |

  So with no transmitter known of, two slices were at nine times one device's limit, and a
  `factor` of 8 or less would have spoken there had it gone on for the hour. What is left with the
  setting was not explained. `Meter::passing_over` is off unless asked for: a strong
  transmitter also lifts the whole band, and its time is then left out.
- **Under the threshold is not on air.** A test holds a carrier 10 dB over the noise in
  a slice, under the detector's 13 dB, and the share is 0.
- **"On air" is the detector's word.** It means a level over the detector's threshold,
  whatever put it there: a strong transmitter beside the slice, or the receiver's own
  spur. The thresholds were chosen by hand on made-up spectra.
- **No unit sends a slice's share yet.** `Reading::of_aggregate` reads the band record
  the sensor link already has, and a test of [`sensor-detect`](../sensor-detect/)
  (`tests/airtime.rs`) carries a share from a simulated unit to a node's tally that way.
  The firmware that would run a meter and send it is not written.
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
