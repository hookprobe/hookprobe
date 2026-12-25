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

**Limits.** Tested on synthetic spectra and synthetic samples only. A reception event lags
a sudden change by a window or more. `finish` does not report the steady path's window in
progress. A burst within the extractor's merge margin of a steady emitter, or under it, is
not seen by the hopping path. While a steady emitter is on air it holds one of the
extractor's sixteen burst slots. Everything the crates underneath cannot do, this cannot
do either.
