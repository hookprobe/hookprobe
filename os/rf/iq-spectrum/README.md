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

**What it is not.** It is a software model: the reference a real-time front end (an FPGA,
or faster code) can be checked against. Its speed has not been measured on any device.
Every input is synthetic; a real receiver's DC offset, I/Q imbalance, spurs and filter
slopes are not modelled. Levels are on an arbitrary reference, not normalised by frame
length or window. Checked against floating point in its tests only: the sine table, the
window, the transform against a direct Fourier sum, and the decibel conversion.
