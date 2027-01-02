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

Every capture in its tests is made by the tests. **`broadcasts` has read four published
recordings and the pipeline behind `Replay` four published sets, two of them of a band in
use and one of analog video** (below); nothing here has read a
recording from a receiver of our own. The tests show that bytes in a stated format reach the pipeline unchanged and that the counts
are right. They say nothing about any receiver or any transmitter. **Not called by the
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
of a decibel above the floor; `--merge` is how many hertz apart two pieces of a spectrum
may lie and still be one burst (500,000 if not given); `--expect` may be given more than once. `--correct` reads
the file twice and prints the second run, with the first run's correction taken out. A
fourth argument to `synth`, Q's gain in percent, makes a recording to try that on.

The frame period follows from the sample rate, so the shortest burst is set as a time:
192 µs, the extractor's own default of three frames at the frame period it was chosen
for (`min_duration_us`), and never fewer than three frames.

## Ships, aircraft and drones (`broadcasts`)

`broadcasts::Listener` takes the same bytes and reads the positions ships and aircraft send
for anyone to hear: aircraft through `adsb-decoder`'s `pulses`, each ship channel through
`iq-spectrum`'s `channel` and `ais-decoder`'s `signal`, and each channel of light aircraft
through the same `channel` and `adsl-decoder`'s `signal`. It is the one part of this crate that
reads what a transmission carries. Which of the five it looks for follows from the stated
frequency and rate:

| Service | The band must hold | The sample rate must be |
|---|---|---|
| Aircraft | 1090 MHz and 1 MHz to either side | an even number of million a second, up to 20 |
| Ships, each channel | 161.975 or 162.025 MHz and 12.5 kHz to either side | a multiple of some k × 9600 with k from 4 to 20, up to 20 million a second: 1.92 and 2.4 million will do, 2.048 million will not |
| Light aircraft, each channel | 868.2 or 868.4 MHz and 100 kHz to either side | a multiple of some k × 200 000 with k from 2 to 10, up to 20 million a second: 2, 2.4 and 3.2 million will do, 2.048 million will not |

```bash
cargo run --release -p capture-replay --example broadcasts -- /tmp/recording.cu8 --format u8 --rate 2400000 --centre 162000000
```

`broadcasts::DroneIds` reads the DroneID broadcast of DJI aircraft through
[`dji-droneid-signal`](../dji-droneid-signal) and `dji-droneid-decoder`. The recording has to
have 15.36 million samples a second and hold the whole of the 10 MHz the broadcast is in.
Which 10 MHz that is changes, so the frequency is not looked at and the caller's word taken;
the example looks for it in any recording at that rate.

The example prints counts and no address, number or place: those can lead to a person. The
library hands the messages to its caller with the time each was sent, and keeps none.

In the tests two ships send at once on both channels beside a carrier twenty times as
strong on the next channel, three aircraft send within a millisecond, and a ship one count
high in eight-bit samples is read, and two light aircraft send at once on both channels beside
a carrier eight times as strong as the weaker one; in every format, on recordings made by the
tests. **No recording of a light aircraft has been read.** Of the 64 faults
`cargo-mutants` put into the module that compiled, the tests stopped 61, and with one more
test all 64. For DroneID the tests put three frames in
a recording, one with a changed bit and one that ends with it.

### Published recordings

Read with the example on 2026-12-29. They hold real addresses and places, so they are not in
the repository, and only the counts were kept.

| Recording | What came out |
|---|---|
| `modes1.bin` of `antirez/dump1090` (BSD-3-Clause): 1090 MHz, 2 million samples a second, 178 ms | 68 position reports, 64 velocity reports, 9 other frames |
| "AIS IQ" of the Signal Identification Wiki: one ship channel, 48,000 samples a second, 42.9 s; which of the two it is, the file does not say | 11 position reports, from 5 ships |
| `mavic_air_2` and `mini2_sm` of `RUB-SysSec/DroneSecurity` (AGPL-3.0), brought to 15.36 million samples a second by a script that is not here | 13 position frames and one of another type; five bursts cut by the edge of the band were not read |

Every one of those passed its own check sequence. **How many were on air is not known**, so
this is no rate of detection. The recordings were published as examples of a good signal.

### Twelve recordings of drones, through the pipeline

"Radio-Frequency Control and Video Signal Recordings of Drones" by M. Vuorenmaa, J. Marin,
M. Heino, M. Turunen and T. Riihonen, version of 2020-11-05, CC BY 4.0
([doi:10.5281/zenodo.4264467](https://doi.org/10.5281/zenodo.4264467)): one second each around
2.44 GHz at 120 million samples a second, taken in an anechoic chamber with nothing else on
air, and chosen to show the whole hopping pattern. All twelve of its 2.4 GHz files were read on
2026-12-29 with `replay --format i16le --rate 120000000 --centre 2440000000 --bins 1024` and
nothing else set. The files are not in the repository. The interval beside each was worked out
apart from this code, from the gaps between bursts of like length in the first 200 ms.

| Recording | Windows in which the hopping rule fired, of 3 | Interval it gave | Interval worked out apart |
|---|---|---|---|
| DJI Inspire 2 | 3 | 14 ms | 14 ms |
| DJI Matrice 100 | 3 | 14 ms | 14 ms |
| DJI Matrice 210 | 2 | 14 ms | 14 ms |
| DJI Phantom 4 | 3 | 14 ms | 14 ms |
| DJI Phantom 4 Pro Plus | 3 | 14 ms | 14 ms |
| DJI Mavic Pro | 3 | 10 and 20 ms | 10 and 20 ms |
| Parrot Mambo, control | 2 | 15 ms | **7.5 ms** |
| Yuneec Typhoon H, two files | **0 and 0** | none | about 20 ms, wandering |
| DJI Mavic Mini; Parrot Disco; Parrot Mambo, video | 0, 0, 0 | none | no steady one |

- **A missed drone.** The Typhoon H does hop, but each gap is up to a millisecond longer or
  shorter than the last and the differences add up. The rule asks for a steady clock, to 150
  µs. A wider limit was not tried: it would also take more unrelated traffic for a hopper, and
  how much more these recordings cannot say.
- **An interval twice the true one.** The hop detector says that can happen when bursts are
  missed. It did, for the Mambo.
- **One drone is several firings.** The Mavic Pro gave up to five in a window and the Phantom 4
  up to three. A firing is not a count of drones.
- The third window is 0.2 s long, half the others. Both windows without a firing among the
  first seven rows are third ones.
- **What "lost" cost: nothing here.** Up to 10,613 bursts were counted as lost in one file,
  because more than 16 were open at once. With 64 places none were lost, and every window of all
  twelve gave as many firings as before: nearly all that had been lost was too short to count as a burst.
- **A wide link falls into pieces.** With `--merge 3000000` in place of 500,000 the Phantom 4
  and the Mambo's control gave one firing in every window and the Mavic Pro two. But the rule
  then also fired twice, at an interval of 0.6 ms, on the Mambo's video, which does not hop on a
  steady clock; and two narrow links side by side would become one. The setting was left alone.
- The steady and periodic rules fired nowhere. The recordings are too short to try the first.
- **What this is not.** Each drone was the only thing on air, strong, and beside the antenna.
  It says nothing of a range, of a band with other traffic in it, or of false alarms there.

### A band in use, 863 to 870 MHz

"IoT device identification - Background" by A. K. Hagelskjær,
B. H. Grevenkop-Castenskiold, M. H. Jespersen, T. Arildsen, E. de Carvalho and
P. Popovski, 2020-04-29, CC BY 4.0
([doi:10.5281/zenodo.3638139](https://doi.org/10.5281/zenodo.3638139)): 10 million samples a
second around 866.5 MHz, taken in a laboratory of Aalborg University on 2018-11-15, in 102
pieces of half a second. Whether one piece follows the next is not stated. Read on 2027-01-02,
brought to `i16le` with one gain for all pieces by a script that is not here. The files are
not in the repository. **What was on air is not known**, so a firing below is called false
only where the reason for it was found.

- **The hopping rule fired on noise.** About every 17.3 ms, or half that, the whole band rises
  for a moment, as from a switching supply or a motor; what made it is not known. Whatever
  stands out furthest in such a moment comes out as a burst, somewhere else each time and on a
  steady clock, which is what the rule asks for. All but three of the 264 firings in the first
  row below have that interval.
- **`--band-rise 15` takes most of them out.** It passes over each frame in which three
  quarters of the bins stand 1.5 dB over where they usually do. That was 14 to 16 in a hundred
  frames here: time not watched.

  | Hopping-rule firings | 256 bins | 512 bins | 1024 bins |
  |---|---|---|---|
  | as the settings are | 11 | 122 | 131 |
  | with `--band-rise 15` | 0 | 3 | 20 |

- **A link put into it was still found.** A made-up one (1 ms every 10 ms, 200 kHz wide, 13
  frequencies, 15 dB and then 30 dB over the noise in its own width) was added to 34 of the pieces. At
  256 bins its interval came out 33 or 34 times without the setting and 34 with it; at 1024
  bins 27 to 29 times without and 29 to 31 with it.
- **It is off unless asked for, because it can lose a drone.** A transmitter beside the antenna
  lifts the whole band as well. On the twelve recordings above, the Phantom 4 fired in two
  windows with it and in three without, and the Mambo's video, which does not hop on a steady
  clock, in one and in none. The Mavic Pro gave 6 firings and not 12, in the same three
  windows. The other nine gave the same firings.
- **`--narrow` does better at the same thing.** It came a step later and is described under the
  next heading. With `--narrow 500000` and nothing else set, no rule fired at 256 or at 1024
  bins, no frame went unwatched, and the link put in at 15 dB came out 34 times of 34 at both.
- **No light aircraft, and none claimed.** `broadcasts` listened on both channels in every
  piece and read no packet: no false one in 51 s, and nothing to say of a true one.
- The ExpressLRS, steady and periodic rules fired nowhere. Half a second is too short to try
  the steady one; the pieces end to end, through its narrow set-up, gave no firing either.
- **What this is not.** One place, one day, 51 seconds. The 1.5 dB were chosen on this
  recording and tried on no other of a band in use. Nothing here is a false-alarm rate.

### A band in use, 2422 to 2452 MHz

"Wi-Fi and Bluetooth I/Q Recordings in the 2.4 GHz and 5 GHz Bands with Low-Cost Software
Defined Radios" by S. Tschimben, S. Subray, A. Sanders and A. Wunderlich, National Institute
of Standards and Technology, 2022, under that institute's open terms
([doi:10.18434/mds2-2731](https://doi.org/10.18434/mds2-2731)): one second each at 30 million
samples a second around 2437 MHz. Every twelfth capture of its three 2.4 GHz files was read
on 2027-01-02, 45 in all: 15 outdoors, 15 indoors, 15 of Wi-Fi with Bluetooth. The files are not
in the repository. In the half of them that was measured, something was on air for 15 to 94 %
of the time.

- **No rule fired**, at 256, 512 or 1024 bins, with the settings as they are.
- **And indoors none could have.** The same made-up link as above, 400 kHz wide on 13
  frequencies 2 MHz apart, was added to 23 of the captures. Beside the indoor Wi-Fi, on air
  mostly nine tenths of the time and about 42 dB over the quiet level in each hertz, it was
  never found, not even 18 dB above the Wi-Fi. A bin
  was held against its own quiet level alone, so the link and the Wi-Fi under it were one wide
  burst.
- **`--narrow <Hz>` finds it.** Each bin is then also held against the mean level on both
  sides of it, with room left for a signal of that width. In windows of 400 ms in which the link
  was named with its interval, at 256 bins and `--narrow 1000000`:

  | Captures | Link over the quiet level, in its own width | As the settings are | With `--narrow` |
  |---|---|---|---|
  | Wi-Fi with Bluetooth | 20, 30 and 40 dB | 16 of 16 each | 16 of 16 each |
  | outdoors | 20 dB | 7 of 16 | 7 of 16 |
  | outdoors | 30 and 40 dB | 16 of 16 each | 16 of 16 each |
  | indoors | 20, 30 and 40 dB, all under the Wi-Fi | 0 of 14 each | 0 of 14 each |
  | indoors | 50, 55 and 60 dB, 8 to 18 over the Wi-Fi | none fired | 14 of 14 each |

  At 1024 bins the outdoor row at 20 dB is 16 of 16 with it. Without it the list of bursts was
  full before most windows had ended.
- **What it lets through.** On the 45 captures as they came, one firing in one of four
  settings (1024 bins, 1 MHz) and none in the other three. Whether that one was a Bluetooth
  device, which does hop, is not known.
- **The twelve drones are all still there.** With `--narrow` at 1, 2, 4 or 8 MHz every window
  that fired before fires, the Mambo's control link fires in three windows and not two, and the
  Mavic Pro gives 6 firings and not 12. The Typhoon H is still missed.
- **`--band-rise 15` does harm here.** Wi-Fi lifts most of these 30 MHz, so 14 to 45 in a
  hundred frames went unwatched, and at 256 bins the outdoor link at 40 dB was found in 11
  windows and not 16.
- **It is off unless asked for.** A hopper whose packets are wider than the width stated is
  no longer seen whole. At least nine tests that hold the pipeline to exact figures would
  change with it on, most of them for the better and a link at the edge of the threshold for the
  worse; they have not been changed.
- **What this is not.** The link was made up, and each level tried once. No real drone was in
  a band in use. Nothing here is a detection rate.

### Analog video from FPV transmitters

"FPV Analogue Video IQ Dataset" by Y. Mashchenko, 2026, CC BY 4.0
([doi:10.5281/zenodo.19870020](https://doi.org/10.5281/zenodo.19870020)): 48 sweeps from 100 MHz
to 6 GHz in steps of 20 MHz, at 20 million samples a second, indoors. 38 were taken with a video
transmitter on, at 1240, 3445 or 5840 MHz, and 10 with none. Read on 2027-01-02, the step
around each of those frequencies and the steps beside it: all 38, and every second one of the 10.
The files are not in the repository.

**A sweep stays 33 or 65 ms on a step, and the steady rule needs 1.6 s.** So each stay was
repeated to 2 s and given to the pipeline with its settings as they are. That tries the level,
the width and the time on air of a real signal. It cannot try whether a real signal holds still
from one window to the next. Repeating also makes
rhythms that were never on air, so what the hopping rules said is not counted. It was done with a
program that is not here.

| Step | Steady rule fired, transmitter on, 1024 bins (256 bins) | With none on |
|---|---|---|
| 1240 MHz, 25 mW and 1 W, 3 to 27 m, some behind brick walls | 23 of 23 (22 of 23) | 0 of 5 |
| 5840 MHz, 25 mW, 1.5 and 2 m, some behind a panel | 8 of 9 (7 of 9) | 0 of 5 |
| 3440 MHz, transmitter at 3445 MHz, 25 mW | 1 of 6 (2 of 6) | **3 of 5 (3 of 5)** |

- **Real analog video is on air in nearly every frame**: 94 to 100 % of them where the rule
  fired at 1240 and 5840 MHz, with 90 % asked for.
- **3440 MHz says nothing of the video.** Something else was on air there, or in the receiver,
  and the rule fired on that as it is meant to. The video itself lay 5 MHz from the edge of the
  step and was cut by it, and a span that is cut is never ruled on.
- **The one missed at 5840 MHz** is the one its author calls a very weak plateau: at 1024 bins no
  span as wide as the 1 MHz asked for.
- **A short window does not do.** With each stay cut into five windows of 7 or 13 ms in place of
  repeating it, the rule fired in 5 of 23 and 6 of 9. One picture takes longer than that to send,
  and the width of the signal went up and down with it by more than the 1 MHz allowed.
- **The steps beside the transmitter** gave one firing at 1260 MHz in 23, at 1024 bins, and none
  at 1220, 5820 and 5860 MHz. At 3420 MHz it fired once in 6, and
  once in 5 with none on.
- **The file's own faults.** The second half of every record of the longer stays is zeros, and
  was left out. Read with them, every signal is on air half the time. In one sweep looked at, the 1 W
  transmitter drove 87 % of the samples to full scale.
- **What this is not.** One or a few transmitters in two rooms, strong or near. No rate of detection or of
  false alarms and no range follows, and a span that stays on air is still not a drone.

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

- No recording from a receiver of our own has been read, and two sets of a band in use. Nothing here is a detection rate, a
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
