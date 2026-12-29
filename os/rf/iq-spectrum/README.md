<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# iq-spectrum

Turns a stream of complex baseband samples (I and Q) into power spectra in tenths of a
decibel: the step that feeds `burst-extract`. See the workspace [README](../README.md) for
scope, verification status and boundaries.

```text
antenna → tuner and sampler → I/Q samples → iq-spectrum → power spectra → burst-extract → …
          (radio hardware; not here)        (this crate)
```

It measures how much energy is in each slice of the band, frame by frame. It demodulates
nothing and never looks at what a transmission carries.

- `Spectrum<N>` takes samples in any chunk size and calls back once per frame of `N` bins
  (a power of two, 8 to 4096) with the frame's time and its levels, lowest frequency first.
- Frames can overlap (`hop` below `N`); the window is Hann or none.
- A frame's time is the stated start plus the time its first sample lies into the stream.
  The start is the caller's statement and is taken as stated: a stream said to begin so
  late that its samples pass the end of the 64-bit microsecond counter has those frames
  at the end of the counter, and stops nothing.
- The transform is a radix-2 FFT on 32-bit integers with 30-bit fixed-point sines, built
  with integer arithmetic at start-up. Nothing is scaled down between stages, so 16-bit
  input cannot overflow at any supported size.
- `extractor_config()` gives the matching geometry for `burst-extract`.

`tests/iq_link.rs` runs Layer 3 from the sample stream: 1.3 s of synthetic samples at
8 MS/s carrying a link on the EU868 channel plan → spectra → `spectrum-ingest` → a
detection in every window, and nothing on noise alone. `tests/iq_steady.rs` does the same
for `steady-detector`: a carrier that never pauses fires, one that comes in packets is
measured at half the time on air, does not, and has its period found by the second rule. `tests/iq_both.rs` puts a hopping link and
a steady carrier in one stream and runs the whole pipeline: each path finds its own.

## One channel out of a band (`channel`)

`channel::Channel` stands beside the transform and before a reader of one service, such as
`ais-decoder`'s `signal`: it takes the samples of a band, shifts the wanted channel to
nought, puts it through four moving averages, each as long as one turn of a carrier one
channel spacing away, and hands on one sample in so many. What lies a whole number of
spacings off goes; what passes at `x` spacings from the middle is `(sin(πx) / πx)⁴`:

| x | 0 | 0.1 | 0.2 | 0.3 | 0.5 | 0.8 | 1 |
|---|---|---|---|---|---|---|---|
| level, dB | 0 | −0.6 | −2.3 | −5.3 | −15.7 | −51 | nothing |

It has no steep edge. Its sines have 1024 steps to a turn, so what is elsewhere in the band
is found again some 60 dB weaker. A weak channel can be raised by up to 256 on the way out;
samples that then do not fit in 16 bits are held at the edge and counted. The output rate
must divide the sample rate, so 2.4 million samples a second give 48 000 and 2.048 million
do not. The tests hold it to the formula at ten distances from the middle.

**What it is not.** It is a software model: the reference a real-time front end (an FPGA,
or faster code) can be checked against. Its speed has not been measured on any device.
Every input in the tests is synthetic; a real receiver's DC offset, I/Q imbalance, spurs and filter
slopes are not modelled. Levels are on an arbitrary reference, not normalised by frame
length or window. Checked against floating point in its tests only: the sine table, the
window, the transform against a direct Fourier sum, and the decibel conversion.
