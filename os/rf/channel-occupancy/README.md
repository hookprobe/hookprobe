<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# channel-occupancy

The share of the time each 2.4 GHz 802.15.4 channel was occupied, from energy readings a
radio took on one channel at a time. See the workspace [README](../README.md) for scope,
verification status and boundaries.

```
cargo test -p channel-occupancy           # 9 tests
```

`no_std`, no heap, no floating point. It is backlog item U-8 (use case H-4 of the matrix)
at its first level. **Nothing calls it, and no radio was connected**: the firmware that
would give the readings is not written, and the board whose radio it would run on does
not exist yet (step R1).

## What it does

A radio for 802.15.4 can say how much energy is on the channel it is tuned to without
receiving anything. One that goes round the sixteen channels, listens to each for a
stretch and reports what it measured gives a `Reading`:

| Field | What it is |
|---|---|
| `channel` | 11 to 26 |
| `start_us`, `dwell_us` | When it began to listen, on a clock that does not go back, and for how long |
| `samples`, `above` | The samples it took, and how many were at or above a level it was told |
| `lowest_cdb`, `mean_cdb`, `highest_cdb` | The lowest, the mean and the highest of them, hundredths of a dB |

A `Meter` adds the readings up over a window. When the window closes it says of each
channel how long it was listened to and how many samples were taken there, and, if that
was enough, four figures: the share of the samples at or above the level, the mean, the
highest, and the floor.

`Window::aggregate` and `Window::floor` give a channel's figures as the band aggregate
and the noise floor of [`sensor-ingest`](../sensor-ingest/), on the channel's centre, so
they can go the way a sensor unit's observations go.

## No frame, no address

A `Reading` has no field for a frame or for anything read out of one, and this crate has
no parser. What it gives says that there was energy on a channel, not whose. The matrix
also lists a count of the devices on a network for H-4; that needs frames, and is not
here.

## What a figure is, and is not

- **The share is of samples, not of time.** Of the samples taken on a channel in dwells
  that began in the window, how many were at or above the level, cut down to a whole
  part in a thousand. It is 1,000 only when all were.
- **A channel that was listened to too little gets no figure.** Below the least share of
  the window or the fewest samples the caller set, the channel is reported as heard so
  long with so many samples and nothing more. It is never said to be empty.
- **The floor is the lowest level stated in the window**, and is given only when some
  sample there was below the level. A channel that was busy all the while has none.
- **The mean is the mean of the levels as stated**, each dwell by its samples, cut down.
  The levels are in decibels, so it is not a mean of power.
- **Everything in a reading is the radio's word.** One whose own figures do not fit each
  other is refused and counted: more samples above the level than were taken, a mean
  outside the lowest and the highest, samples above the level with no level that high,
  or samples below it with none that low. So is one for a channel the plan does not
  have, one with no samples or no time, one with a dwell longer than was set, and one
  that begins before the reading before it ended. A refused reading changes nothing else.

## The window

A window begins with the first reading after the one before closed. It is closed by the
first reading that begins its length or more later, or by `Meter::close` once that time
has passed. A dwell that runs past the length belongs to the window it began in, and the
window is then as long as that dwell makes it. So every microsecond listened and every
sample lies in exactly one window, and since the radio listens to one channel at a time
the shares of all channels add up to no more than the whole.

## What the caller states

`Setup` has no default, because nothing has been measured: the length of a window, the
longest dwell, the level a sample counts from, the least share of a window and the fewest
samples for a figure, how wide the radio's measurement is, whether its levels are in dBm
or relative to full scale, and how far off a level may be. The last three are for the
radio's maker to state.

## Limits

- **No radio, no firmware, no recording.** The readings in the tests and in the fuzz
  check are made up. What an energy measurement of a real part looks like, how long a
  dwell has to be, and what level tells a transmission from the floor are not known here.
- **The form of a reading is a proposal.** The firmware for the board's radio is not
  written, and whoever writes it may find that the part gives something else.
- The share says nothing of what was on the channel. Wi-Fi and Bluetooth use the same
  band.
- A window that begins less than its length before the end of the clock is never closed.
  The clock is 64 bits of microseconds.
- It raises nothing: no condition, no event and no alert. The matrix's "a new network"
  and "reception degraded" for H-4 are not here.

## Source

The channel plan (11 to 26, 2405 to 2480 MHz, 5 MHz apart) is the one in
[`RF_FREQUENCY_COVERAGE.md`](../../../docs/hardware/RF_FREQUENCY_COVERAGE.md), which has
it from two chip makers' data sheets; the standard itself is paywalled and was not read.
A test shows that every channel lies in a band of [`band-plan`](../band-plan/).
