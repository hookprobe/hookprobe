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
- **Rhythm.** For a span that comes and goes, the frames between one start and the next
  are kept; their median is its period if four in five of them agree with it. One quiet
  frame inside a transmission is not a pause, and one loud frame alone is not a start.
- **Rule `periodic-emitter`, version 1.** A span on air for between 10 % and 90 % of the
  frames, that comes on at least eight times in a window with evenly spaced starts and
  keeps the same period for three windows in a row, fires, with the period. Highest
  confidence 40. It covers the transmitter that shares its channel in time, which the
  first rule measures and says nothing about.
- **Plans.** The caller may supply lists of channel centres. A steady emitter on one is
  labelled with the plan and channel. A label raises no confidence.
- **Spans measured somewhere else.** `Follower` takes spans one at a time, each with the
  start and length of the window it was measured over, and applies the same two rules. It
  is for a node whose sensor unit has the spectra: the unit runs the `Detector` and sends
  each span it reports, with its time on air, its count of starts and its period; the
  node follows the spans and rules on them with its own thresholds. Detector and follower
  call one implementation of the rules, so they cannot come to differ. A span continues
  the one nearest in centre, within the tolerances, whose window ended where this one's
  began, to within a frame. A window nothing was handed over for is a window nothing is
  known of: the count of windows in a row starts again. A span of a window more than a
  frame before the newest is reported as late and changes nothing. `sensor-detect` is the
  caller.

**It says "an emitter stays on air here", nothing more.** Declared false positives: every
transmitter that sends continuously or nearly so in the band watched (a broadcast, a
wireless camera or video sender, a point-to-point link, a Wi-Fi network under saturating
load) and receiver artefacts wide enough to pass the width limits. A steady emitter is not
a drone.

**The second rule says "an emitter here switches on and off at a fixed period", nothing
more.** Declared false positives: every transmitter with a fixed frame timing in the band
watched (a time-division cellular or fixed-wireless link, a cordless telephone, a wireless
audio or video sender, a network carrying a stream at a steady rate, a pulsed radar) and a
steady emitter interrupted at regular intervals by something else. No frame timing of any
real video link is built in or was used to choose the thresholds; none has been measured
here.

**No channel plan is built in.** The channel tables for analog video on 5.8 GHz were found
only in GPL-3.0 projects (looked up 2026-12-24). Frequencies are facts, not code, but
whether to copy such a table into this repository is the owner's decision, so none is
here; a deployment can supply one as a `Plan`.

**The narrow set-up.** `Config::new` states its widths in megahertz: a span under 1 MHz
is ignored. Below 1 GHz the emitters of interest are tens of kilohertz wide, so
`Config::narrow` states the same things in bins: a span from one bin wide up to 1 MHz, a
gap of two bins bridged, a span followed while its centre moves by at most two bins and
its width by at most four. `tests/narrow_band.rs` runs it on made-up spectra of the
863 to 870 MHz band, 560 bins of 12.5 kHz (backlog U-2, the part a host can do):

| Made-up emitter | Result |
|---|---|
| A carrier 25 kHz wide held on 868.65 MHz | One span a window; `steady-emitter` fires from the third measured window. `band-plan` names the place: the alarm slice 868.6 to 868.7 MHz |
| The same carrier, wide set-up | No span, nothing fires |
| A sensor sending 20 ms every 2 s | No span: its mean over a window is under the threshold |
| A device on air about two fifths of the time, at no fixed period | A span each window, 20 to 65 % on air; neither rule fires |
| Two carriers three bins apart; two bins apart | Two spans; one span |
| A carrier moving two bins a window; three | Followed; a new span each window |
| A span 1.25 MHz wide; 987.5 kHz wide | Reported and not ruled on; ruled on |

These are the set-up's arithmetic and nothing else. The thresholds were chosen on these
spectra by hand. Whether a held channel stands out from a band's ordinary traffic on a
real receiver, and at what false-alarm rate, is what the first recordings are for. The
band's name is a label: a carrier in an alarm slice is not an alarm and not an attack on
one, and a firing there is worded as every other firing is. Not built: the time on air of
a slice over a long stretch, set beside the plan's duty-cycle limit. A span's time on air
is kept in whole per cent of a window, and a limit of 0.1 % is under that.

**Limits.**

- Its tests are on synthetic spectra and synthetic samples. On published recordings of analog
  video it fired on 23 of 23 at 1240 MHz and 8 of 9 at 5840 MHz and on none of five with no
  transmitter on, and the video was on air in 94 to 100 % of frames. Each recording
  was 33 or 65 ms long and was repeated to fill the windows, so how still a real signal
  holds over seconds has not been tried ([`capture-replay`](../capture-replay/) has the
  table, with a third frequency where it fired with the transmitter off). No digital video link has been used.
- A window should be many pictures long. In windows of 7 to 13 ms the width of a real analog
  signal moved by more than the 1 MHz allowed, and most of its firings were lost.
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
- The second rule cannot resolve a period shorter than four frames, an off time shorter
  than two frames, an on time shorter than two frames, or a period so long that fewer than
  eight starts fall in a window (50 ms with the default window). Of more than 49 starts in
  a window, the first 48 intervals are judged. A period is good to one frame.
- The follower believes what it is handed. It cannot tell a span that was not there from
  one whose record was lost, and it has no floor of its own: a gain step on the unit,
  which restarts the detector's count, is seen by the follower only as whatever the
  unit's spans then say.
- `first_bin_hz` is the centre of bin 0, as in `burst-extract` and `iq-spectrum`.
- Not called by the kernel.

`tests/rule_vectors.rs` pins both rules' output on frames built with integer arithmetic.
`iq-spectrum/tests/iq_steady.rs` runs it from a synthetic sample stream.
`spectrum-ingest` runs it beside the hopping detectors on the same frames, and
`iq-spectrum/tests/iq_both.rs` runs both from one sample stream.
