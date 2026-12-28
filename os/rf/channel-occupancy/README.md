<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# channel-occupancy

The share of the time each 2.4 GHz 802.15.4 channel was occupied, from energy readings a
radio took on one channel at a time. See the workspace [README](../README.md) for scope,
verification status and boundaries.

```
cargo test -p channel-occupancy           # 17 tests
```

`no_std`, no heap, no floating point. It is backlog item U-8 (use case H-4 of the matrix)
at host level. **Nothing calls it, and no radio was connected**: the firmware that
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

## What has changed on a channel (`change`)

`change::Follow` is handed each channel's share window after window, and says when a
channel that was quiet has been occupied for longer than a set time, and the other way
round.

- A share at or above one set share is occupied, one at or below another is quiet, and
  one between the two is neither and ends a stretch.
- Nothing is known of a channel until a first stretch of one kind was long enough. That
  first stretch is not a change: a channel that was busy when the node began to look has
  not become busy.
- After that the two changes take turns, each with the start of its stretch. What was
  shown stands through a silence and through a restart of whatever measures.
- A window in which a channel got no figure says nothing for or against.

**It names nothing.** A network that starts on a channel would show as a change to
occupied, and so would anything else that puts energy there. No frame is read, so nothing
here could tell them apart, and the module has no word for what was on the channel. It
raises no condition and no alert: the schema's list of operational conditions is closed
and has none for this. The two shares and the three times have no default.

The rule for one followed thing is `change::Track`. `Follow` is sixteen of them, and
[`sensor-detect`](../sensor-detect/)'s `occupancy::Watch` uses the same one for any band
a sensor unit reports.

`sensor-detect/tests/channels.rs` runs made-up readings through this crate, a simulated
unit, a link, the node's table and path, and then both this follower and the reception
watch of [`sensor-detect`](../sensor-detect/), a window a second:

| What the readings do from 10 s to 25 s | The follower says | The reception watch says |
|---|---|---|
| Nothing | nothing; all sixteen shown quiet | nothing |
| Channel 15 has four samples in ten at −60 dBm | channel 15 occupied from 10 s, said at 13 s; quiet from 25 s, said at 30 s | nothing |
| Every channel 8 dB up, still under the counting level | nothing | every channel's floor outside its range from 10 s, said at 13 s; inside from 25 s, said at 30 s |
| Every channel 15 dB up, over the counting level | all sixteen occupied from 10 s, and quiet again | **nothing** |
| Channel 15 busy, one record in six lost on the link | the same two things, no earlier | nothing |
| Channel 15 busy, the radio's side restarts at 20 s | occupied in the first boot; quiet in the second, with no figure for how long after | nothing |

The fourth row is a limit and not a result to rely on: see below.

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
- **A level that rises over the counting level looks like sixteen busy channels, and the
  reception watch is then blind.** A channel where every sample is at the level has no
  floor, so no floor reading reaches the watch while it lasts, and the follower says every
  channel became occupied. Nothing here tells that from sixteen channels that are in use.
  All sixteen changing in the same window is what it looks like; no code acts on that.
- The floor handed to the reception watch is the lowest level stated in a window, not an
  estimate of a noise floor. A range for it has to be calibrated for that figure.
- It raises nothing: no condition, no event and no alert. `change` says that a channel's
  occupancy changed, never that a network is new. The matrix's count of devices on a
  network needs frames and is not here.
- The follower's times are in windows that arrived. With records lost on the way a change
  is said later, or not at all while more than one window in a row is missing.

## Source

The channel plan (11 to 26, 2405 to 2480 MHz, 5 MHz apart) is the one in
[`RF_FREQUENCY_COVERAGE.md`](../../../docs/hardware/RF_FREQUENCY_COVERAGE.md), which has
it from two chip makers' data sheets; the standard itself is paywalled and was not read.
A test shows that every channel lies in a band of [`band-plan`](../band-plan/).
