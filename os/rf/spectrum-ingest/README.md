<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# spectrum-ingest

The Layer-3 crates as one pipeline, the way `rid-ingest` is for Layer 1. See the workspace
[README](../README.md) for scope, verification status and boundaries.

```text
spectra ─┬→ burst-extract → window of bursts → burst-sorter → detectors ─┬→ events
         └→ steady-detector ─────────────────────────────────────────────┘
```

The two paths split what is on air between them. A packet is a burst and goes to the
hopping detectors. What stays on air is not a burst, and goes to `steady-detector`, which
reads the same frames.

`Ingest<N, M>` reads power spectra one frame at a time and reports:

| Event | What it states |
|---|---|
| `Window` | What was measured in one window of time: mean level, noise floor, bursts found, bursts lost |
| `Detection` | A rule fired on that window's bursts: the rule, its confidence, and the window it fired on |
| `Span` | A stretch of the band was occupied over one of the steady path's windows, steady or not: centre, width, level, share of time on air |
| `Steady` | The rule for a span that never pauses fired; the record names no protocol |
| `Periodic` | The rule for a span that switches on and off at a fixed period fired; the record carries the period and names no protocol |
| `ReceptionDegraded` / `ReceptionRestored` | The band's noise floor left, or returned to, the range it was calibrated for |

It raises no alert and writes no record; those belong to the kernel's rule path. It does
not follow a hopping emitter from one window to the next: one that stays on air fires once
per window, and deciding that two firings are the same activity is a correlator's work. A
steady emitter is followed, by where it sits in the band and for as long as it stays; that
makes it one span of the band, not a device. A reception event says the floor is outside
its range and nothing else — not why, and not who.

The steady path is on by default and can be left out (`Config::steady = None`). Its
geometry is taken from the spectrum's, so the two cannot disagree. Its windows are counted
in frames and are its own; a window's report counts the spans and firings that ended while
it was open. It follows eight spans at once (`STEADY_TRACKS`); more are still measured and
are counted as lost. With it, `Ingest<N, M>` holds another 8 bytes per bin.

## Where the thresholds stand

`tests/operating_points.rs` puts the pipeline on a model of noisy spectra and reads off
where its thresholds lie. **Every figure is the model's.** A bin of a frame is one reading
of an un-averaged FFT: complex noise of a set mean power with a rectangular signal added as
an amplitude, 400 bins of 200 kHz, a frame every 64 µs. No receiver is in it: no filter
shape, no leakage between bins, no gain steps, no spurs, no fading of the path. The noise
is made with integers, so the figures are the same on every machine; a test pins its mean
and its tail (the 1 % point is 1.5 % out, the 0.01 % point exact, over a million
readings). They are operating points to hold a bench measurement against, not a statement
about any receiver.

**How strong a link has to be.** One link on the ExpressLRS 2.4 GHz plan, 250 packets a
second, ten windows, the default threshold of 12 dB above a bin's floor. The level is the
signal's power in a bin against the mean noise power in a bin.

| Level | Windows of ten the ExpressLRS rule fired in | Unknown-hopper firings | Bursts (1,000 sent) |
|---|---|---|---|
| 8 dB | 0 | 0 | 288 |
| 9 dB | 0 | 11 | 555 |
| 10 dB | 0 | 10 | 851 |
| 11 dB | 0 | 10 | 1,026 |
| 12 dB | 0 | 10 | 1,016 |
| 13 dB and above, to 30 dB | 10 | 0 | 1,001 or 1,002 |

There is no slope to speak of: one decibel takes the rule from never to always. Below it
lies a band of four decibels in which the link is found in every window as something that
hops at the right packet interval, and not as ExpressLRS.

**Noise alone**, ten windows:

| Threshold | Stray bursts | Bursts lost | Rules fired |
|---|---|---|---|
| 9 dB | the list of 256 fills every 95 ms; no window runs its length | | none |
| 10 dB | 1,150 | 366 | none |
| 11 dB | 68 | 0 | none |
| 12 dB (default) | 3 | 0 | none |
| 13 dB | 1 | 0 | none |

Noise made no group and fired no rule at any threshold. What a lower threshold costs is
the list and the tables, not false firings.

**A lower threshold** moves the point at which the ExpressLRS rule fires in every window
from 13 dB to 12 dB (threshold 11 dB) or 11 dB (threshold 10 dB). At 10 dB that is paid
for with about 120 stray bursts a window and bursts lost to a full table.

**Two links at once**, the second with another hop sequence and 150 packets a second: two
groups a window, each rule firing with its own interval, at 20 and 20 dB, 20 and 14,
14 and 20, 26 and 13. With the first link at 13 dB beside one at 26 dB it came out once in
five windows as an unknown hopper.

**A wide emitter that comes and goes**: 20 MHz in the middle of the band, 6 dB above a
link at 20 dB, on air in transmissions of 0.2 to 2.2 ms.

| On air | Windows of five the ExpressLRS rule fired in | Unknown-hopper firings |
|---|---|---|
| 10 % | 5 | 0 |
| 20 % | 4 | 1 |
| 30 % | 1 | 4 |
| 40 % | 0 | 5 |
| 60 % | 0 | the list fills; one window of five runs its length |

Alone it fires nothing: it does not hop. Beside the link it does not hide the link, which
is still found in every window as a hopper at 4 ms, but it takes the ExpressLRS rule away
from one transmission in five upward. The cause is measured, not guessed: the rule asks
that nine in ten of a group's bursts lie within 100 kHz of a channel of the plan, and a
packet that overlaps a wide transmission is measured as one wide burst centred elsewhere.
With every frequency counted as on the plan, the rule fires in all five windows at 30 %.
A burst reaches the sorter and the rules as a time and a frequency, without its width, so
nothing downstream can set such a burst aside. That is not changed here.

**Limits.** Tested on synthetic spectra and synthetic samples only. A reception event lags
a sudden change by a window or more. `finish` does not report the steady path's window in
progress. A burst within the extractor's merge margin of a steady emitter, or under it, is
not seen by the hopping path. While a steady emitter is on air it holds one of the
extractor's sixteen burst slots. Everything the crates underneath cannot do, this cannot
do either.
