<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# spectrum-ingest

The Layer-3 crates as one pipeline, the way `rid-ingest` is for Layer 1. See the workspace
[README](../README.md) for scope, verification status and boundaries.

```text
spectra → burst-extract → window of bursts → burst-sorter → detectors → events
```

`Ingest<N, M>` reads power spectra one frame at a time and reports:

| Event | What it states |
|---|---|
| `Window` | What was measured in one window of time: mean level, noise floor, bursts found, bursts lost |
| `Detection` | A rule fired on that window's bursts: the rule, its confidence, and the window it fired on |
| `ReceptionDegraded` / `ReceptionRestored` | The band's noise floor left, or returned to, the range it was calibrated for |

It raises no alert and writes no record; those belong to the kernel's rule path. It does
not follow an emitter from one window to the next: an emitter that stays on air fires once
per window, and deciding that two firings are the same activity is a correlator's work. A
reception event says the floor is outside its range and nothing else — not why, and not
who.

**Limits.** Tested on synthetic spectra only. A reception event lags a sudden change by a
window or more. Everything the crates underneath cannot do, this cannot do either.
