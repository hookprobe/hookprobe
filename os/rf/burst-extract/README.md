<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# burst-extract

Turns a stream of power spectra into a list of bursts — when each one started, its centre
frequency, how long it lasted and how wide it was — by energy detection. See the workspace
[README](../README.md) for scope, verification status and boundaries.

This is the software half of the Layer-3 front end. The spectra come from a radio's sampler
and a Fourier transform; `iq-spectrum` is a software model of that transform, and the
real-time version is hardware and is not here.

```text
antenna → sampling and FFT → power spectra → burst-extract → burst list → detectors
```

It measures that something transmitted, when and where in the band. It demodulates nothing
and never looks at what a transmission carries.

- `Extractor<N>` reads one frame of `N` bins at a time and reports each burst as it ends.
- A burst's span widens only for a short time after it starts (`settle_us`, 1 ms by
  default). Before this, whatever stayed on air spread: each noise spike near its edge
  widened it, the next was measured from the new edge, and in time it covered the band
  and took every burst for part of itself. With a carrier 1.7 MHz from a hopping link in
  one synthetic sample stream, the link was found in the first 400 ms and never again.
- The shortest burst can be set in frames (`min_frames`, three by default) and as a time
  (`min_duration_us`, none by default): the frames a burst was seen in, times the frame
  period. Both apply. Three frames are 48 µs at one frame period and 384 µs at another, so
  a caller whose frame period follows from a sample rate should set the time.
- A bin can also be held against what is beside it (`narrow_hz`, off by default): it is then
  active only if it stands over the threshold above its floor and above the mean level on both
  sides. A narrow burst is seen on top of a wide one, and nothing wider than about the
  width stated is seen whole. In recorded indoor Wi-Fi a made-up hopping link 8 to
  18 dB stronger than the Wi-Fi was never found without it and always with it; the twelve drone
  recordings lose nothing by it ([`capture-replay`](../capture-replay/) has the figures).
- A frame in which the whole band rises can be passed over (`band_rise_db10`, off by
  default): with three quarters of the bins that far above where they usually stand, no burst
  begins, ends or is measured in it. On a published recording of a band in use, noise of that
  kind made the hop rule fire 131 times at 1024 bins and 20 with the setting at 1.5 dB. A
  transmitter beside the antenna lifts the band too and is then partly missed
  ([`capture-replay`](../capture-replay/) has the figures). `BandRise` is the test by itself;
  it needs 256 bins. Where both would serve, `narrow_hz` did better on that recording, and in a
  band with Wi-Fi this one does harm.
- `Window<M>` keeps the most recent bursts in time order, as the detectors need them, and
  beside each the bandwidth it was measured with (`push_wide`, `widths`; 0 where it is
  not known). The detectors take a burst as a time and a frequency; the width is for the
  step before them that sets aside a burst far wider than its group's others.
- `power_to_db10` converts a linear power reading to tenths of a decibel without floating
  point.

`tests/chain.rs` runs the whole Layer-3 path on a synthetic capture: spectra → bursts →
`burst-sorter` → detectors → an `RfEvidence` record.

**Limits.** Its tests are on synthetic spectra only (modelled noise with rectangular signals
added); real receivers have spurs, gain steps and impulsive noise. A burst's start time is
good to one frame, two when a noise spike directly precedes it, so the frame period must be
well under the detectors' 100–150 µs timing tolerance. A burst within the merge margin of
a continuous carrier is taken for part of it, and one under the carrier cannot be seen by
energy at all. A signal that takes longer than the settling time to show its full width,
and is wider than the margin, is reported as more than one burst. A frame's time is taken as stated: frames are counted
to say when a burst has ended, so a clock that steps back shortens the burst it steps back
in and stops nothing. The thresholds are
starting points; no false-alarm or detection rate is claimed.
