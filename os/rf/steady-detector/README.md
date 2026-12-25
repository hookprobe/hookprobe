<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# steady-detector

Finds emitters that stay on air on one frequency, from the same power spectra the burst
extractor reads. See the workspace [README](../README.md) for scope, verification status
and boundaries.

The hopping detectors see control links: short packets on many channels. A video downlink
is the opposite: one channel, several megahertz wide, on air all the time or nearly so.
`burst-extract` drops anything longer than a packet and only counts it. This crate is the
path for what stays.

```text
power spectra ──► mean level per bin, per window ──► occupied spans ──► followed across windows
                  time on air of each followed span, per frame      ──► rule: steady for N windows
```

It measures that something is on air, where in the band, how wide and for what share of
the time. It demodulates nothing and never looks at what a transmission carries.

- **Spans.** Every window (400 ms by default) it reports each occupied span, steady or
  not: centre, width, level over the floor, and the share of frames it was on air.
- **Time on air.** A frame counts as on air if any bin of the span is well above the
  floor. A signal whose energy moves inside its channel from frame to frame still counts;
  a signal that comes in packets scores its share of air time.
- **Rule `steady-emitter`, version 1.** A span on air for at least 90 % of the frames in
  three windows in a row fires, and keeps firing each window while it stays. Highest
  confidence 50.
- **Plans.** The caller may supply lists of channel centres. A steady emitter on one is
  labelled with the plan and channel. A label raises no confidence.

**It says "an emitter stays on air here", nothing more.** Declared false positives: every
transmitter that sends continuously or nearly so in the band watched (a broadcast, a
wireless camera or video sender, a point-to-point link, a Wi-Fi network under saturating
load) and receiver artefacts wide enough to pass the width limits. A steady emitter is not
a drone.

**No channel plan is built in.** The channel tables for analog video on 5.8 GHz were found
only in GPL-3.0 projects (looked up 2026-12-24). Frequencies are facts, not code, but
whether to copy such a table into this repository is the owner's decision, so none is
here; a deployment can supply one as a `Plan`.

**Limits.**

- Tested on synthetic spectra and synthetic samples only. No recording of a real video
  link, analog or digital, has been used. Whether a real analog video signal keeps some
  part of its channel above the threshold in 90 % of frames has not been measured.
- No detection rate, false-alarm rate or range is claimed. Every threshold is a starting
  value chosen here. On the test model a flat 6 MHz signal is seen as a span from 2 dB
  over the noise in each bin and ruled steady from 6 dB; that is a property of the model.
- The level of a bin is a mean of decibels, which underweights energy that is only
  sometimes in that bin.
- The floor is one number for the whole band: a pass band that is not flat within the
  margin (4 dB by default) shows a span where there is none, and if more than three
  quarters of the band is occupied the floor is wrong.
- A span cut by the edge of the band is reported and never ruled on. Two emitters whose
  spans touch are one span. A gain step restarts the count.
- It needs four windows to fire: one to see a span, three to measure it.
- `first_bin_hz` is the centre of bin 0, as in `burst-extract` and `iq-spectrum`.
- Not called by the kernel.

`tests/rule_vectors.rs` pins the rule's output on frames built with integer arithmetic.
`iq-spectrum/tests/iq_steady.rs` runs it from a synthetic sample stream.
`spectrum-ingest` runs it beside the hopping detectors on the same frames, and
`iq-spectrum/tests/iq_both.rs` runs both from one sample stream.
