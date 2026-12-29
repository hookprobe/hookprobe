<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# capture-replay

A recording of complex baseband samples, through the whole Layer-3 chain, on a host.

```text
bytes of a recording → samples → iq-spectrum → spectrum-ingest → events
       (this crate)                                              a report, a score
```

Everything in this workspace has been tested on inputs made here. The first input not
made here will be a recording: a receiver's samples written to a file. This crate is the
way such a file gets in. It runs the same stages the tests run and hands on the same
events.

**No recording has been through it.** Every capture in its tests is made by the tests.
It shows that bytes in a stated format reach the pipeline unchanged and that the counts
are right. It says nothing about any receiver or any transmitter. **Not called by the
kernel**: the library is `no_std` and reads the bytes it is handed, and the example beside
it opens a file on a host.

## What it reads

Samples and nothing else, I first and then Q:

| Name | A component is |
|---|---|
| `u8` | an unsigned byte; 128 is taken as zero |
| `i8` | a signed byte |
| `i16le` | a signed 16-bit integer, low byte first |
| `f32le` | a 32-bit binary floating-point number, low byte first, full scale at 1.0 |

No header and no metadata file is read. The format, the sample rate, the tuned frequency
and the time of the first sample are what the caller states. A wrong statement gives
wrong frequencies and times, and nothing shows it.

A floating-point component is multiplied by 32,768, cut toward zero and held to the
16-bit range, with integer arithmetic on its bits; one that is not a number is read as
zero and counted. The bytes may arrive in pieces of any length. A file cut off inside a
sample has the broken sample's bytes counted and everything before them read.

## What it gives

**The events** of `spectrum-ingest`, unchanged.

**A report**, in counts and sums:

- the samples: how many, the mean of I and of Q (a receiver's DC offset), the level
  against full scale, the power in I against the power in Q, and how many sit at the
  format's largest or smallest value;
- the pipeline: frames, windows, bursts, bursts in no group, set aside or lost, the range
  of the noise floor, firings by rule, and how many occupied spans lie over the tuned
  frequency.

The decibel figures are good to two or three tenths.

**A correction**, if asked for (`Report::correction`): the offset of each branch, the part
of Q that is a copy of I, and what Q must be multiplied by to have I's power. Given to a
second run over the same recording (`Settings::correction`), it is taken out of every
sample before the transform. Left alone, nothing is corrected.

**A score** against what the person who made the recording says was on air: for each
statement (a rule, a stretch of time, optionally a band) the windows that lay wholly
inside the stretch and how many the rule fired in, when a reader of the events first
knew, the firings no statement accounts for, and the windows in which nothing was said to
be on air.

## Running it

```bash
cargo run --release -p capture-replay --example synth -- /tmp/made-up.cs16 i16le 3
```

```bash
cargo run --release -p capture-replay --example replay -- /tmp/made-up.cs16 --format i16le --rate 8000000 --centre 866400000 --expect elrs:400:2600:863275000:869575000
```

The first writes a made-up recording (96 MB for three seconds) and prints the options
that fit it. The second prints each firing, then the report and the score. `--windows`
adds a line a window; `--bins` takes 256, 512, 1024 or 2048; `--threshold` is in tenths
of a decibel above the floor; `--expect` may be given more than once. `--correct` reads
the file twice and prints the second run, with the first run's correction taken out. A
fourth argument to `synth`, Q's gain in percent, makes a recording to try that on.

The frame period follows from the sample rate, so the shortest burst is set as a time:
192 µs, the extractor's own default of three frames at the frame period it was chosen
for (`min_duration_us`), and never fewer than three frames.

## What the made-up recordings show

8 MS/s around 866.4 MHz in 256 bins, noise of 6 counts, a made-up link on the EU868 plan
with a packet every 5 ms. The figures are those recordings' and nothing else's.

- **A link on air from 0.4 s to 1.6 s of two seconds** fires its rule in the three
  windows inside the stretch and in no other, with the plan, the packet interval and the
  hop cadence; the score says three of three, first known at 0.8 s.
- **The same samples in each of the four formats** give the same events, and the same
  events however the bytes are cut.
- **Something that never pauses**, a made-up carrier sweeping 3 MHz, is measured by the
  steady path in every window and its rule fires from the third; the score holds it to
  the band it was said to be on. The same over the tuned frequency is counted apart.
- **A DC offset** of 40 counts in each branch, nearly seven times the noise, is measured
  and changes nothing: no span at the tuned frequency and the same firings.
- **Branches of unequal gain** show a second link that is not there. A link has an image
  mirrored about the tuned frequency, and this plan is nearly its own mirror image about
  866.4 MHz, so the image fits the same rule or comes out as an unknown hopper.

  | Q against I | Packet amplitude | I over Q as reported | ExpressLRS firings in four windows | Unknown-hopper firings |
  |---|---|---|---|---|
  | 98 % | 24 | 0.1 dB | 4 | 0 |
  | 90 % | 24 | 0.9 dB | 4 | 0 |
  | 80 % | 24 | 1.9 dB | 5 | 3 |
  | 75 % | 24 | 2.5 dB | 8 | 0 |
  | 98 % | 100 | 0.2 dB | 4 | 0 |
  | 95 % | 100 | 0.4 dB | 4 | 3 |
  | 90 % | 100 | 0.9 dB | 5 | 3 |

  Where the image comes out as the same rule on the same band, the score sees nothing
  wrong. The report's I over Q is the figure to look at before believing a second link.
- **A second run with the first run's correction** finds the link once in every row of
  that table: four ExpressLRS firings in four windows and no unknown hopper. The same
  holds with 5 % and with 10 % of I in Q, which show one and three unknown-hopper
  firings uncorrected, and with a gain, a leak and an offset together. On recordings
  whose branches were alike, the corrected run gives the same firings as the first.
- **A recording that clips** loses the rule. With 4 % of samples at full scale it still
  fires; with 28 % the link is found as two things that hop and not as what it is. The
  same samples in a format that holds them fire the rule in every window.

## Limits

- No recording from a receiver has been read. Nothing here is a detection rate, a
  false-alarm rate or a range.
- A correction is one set of figures for a whole recording and the whole band. A
  receiver whose two branches differ more at one frequency than at another, or whose
  differences drift while it records, is corrected on average and no better.
- **A correction can be wrong with nothing to show it.** It takes the two branches to
  have had equal power and nothing in common on air. One emitter to a side of the tuned
  frequency is like that; something on the tuned frequency that swings along one line is
  not, and in a test it has half of I taken out of a Q that was right. Compare the two
  runs; do not replace the first with the second.
- Clipping is counted and cannot be undone. No gain is applied to the recording as a
  whole.
- A span or a steady firing over the tuned frequency is counted apart, and whether it is
  the receiver's own or an emitter's cannot be told here.
- The score takes the caller's word. A transmitter said to be on that was not gives
  windows without a firing; one left on by mistake gives firings nothing accounts for;
  neither can be told from a fault of the rules. A firing is matched by rule, band and
  window, so two emitters of one rule on one band are one to it. A window that a stretch
  begins or ends in counts for neither side.
- Levels are against the format's full scale and the spectrum's own arbitrary reference.
  Nothing is in dBm: that needs a calibrated receiver.
- The speed is a host's. Nothing here says the chain keeps up with a sample rate on a
  device.
- Formats with a header or a metadata file are not read. Samples wider than 16 bits are
  not read, and a floating-point sample keeps 16 bits.
- The made-up recordings have noise that is roughly bell-shaped and never past three
  times its spread, a sine good to a fifth of a percent, and no filter slope, gain step,
  spur, fading or second emitter.
