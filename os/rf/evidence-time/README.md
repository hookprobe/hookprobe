<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# evidence-time

Time for evidence records: what a sensor's clock says, as an estimate of common time with
a bound on how wrong it can be. See the workspace [README](../README.md) for scope,
verification status and boundaries.

Backlog item T-1 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md) ("uncertainty
and source attached to every evidence timestamp"; "value widens when unsynchronised"), at
its first validation level, and the fault case "clock drift" of the same document. Written
to
[ADR draft 0092](../../../docs/architecture/adr-proposals/draft-0092-time-with-uncertainty.md).
**That draft is not ratified.** This crate is a model of it to test against. It is not the
time service, and it decides none of the draft's open items.

## What it does

| Draft | Here |
|---|---|
| D1: every timestamp has an uncertainty and a source | `Stamp`: the sensor's monotonic time, an estimate of common time, a bound, and the source the clock was set from (none, RTC, SNTP, PTP, GNSS) |
| D2: uncertainty only widens without fresh synchronisation | `Clock`: the bound grows by the stated drift for as long as has passed. Only a reading the caller marks as authenticated narrows it |
| D3: correlation uses the bounds | `relate`: two moments are before or after one another only if their bounds say so, and otherwise overlap, with both bounds in the answer. `Span::overlap`: for how long two things were both there, at least and at most |
| Schema condition OP-04 | `Clock::condition`: "sensor clock unsynchronised" or "time uncertainty above the configured bound" |

How a reading from a time source is handled:

- **Not authenticated** (the board's RTC, for example): it gives an estimate with **no
  bound**, and only while the clock is not synchronised. This is what heqk's own clock
  does today with its provisional RTC time.
- **The first authenticated reading** is taken whatever it says.
- **After that**, a reading is taken if it is more certain than the clock has become.
- A reading that would move a synchronised clock by more than a configured step is
  refused, as heqk's own clock refuses a step over an hour.
- **Two authenticated readings that cannot both be true** (further apart than their two
  bounds together): the new one is taken, flagged and counted, with a bound wide enough to
  hold what the clock said too. The bound stays right if either of the two was.

Two events on **one** sensor are compared by their monotonic times (`Config::gap`), which
needs no synchronisation and is far tighter than two stamps.

## What the bound rests on

A bound holds if three things do. This crate can check none of them.

1. **The oscillator drifts no more than the figure it was given.** No figure is built in.
   Where heqk's comes from is open in the draft (a measurement on the CM5), and the tests
   use made-up ones. With a figure that is too small the bound is wrong, and the only
   sign is a count of disagreements that keeps rising.
2. **A reading marked authenticated was true to within what it stated.** heqk's strict
   SNTP matches a reply to its request, which a sender off the path cannot forge; it is
   not a cryptographic check. Whether that counts as authenticated is not decided here:
   the caller says.
3. **The monotonic time handed in is the oscillator's**, read when the event happened.

For an event the sensor timed only to within some amount on its own clock, the drift is
taken over that amount too: an event timed early by all of it happened that much further
from where the clock was set. Until 2026-12-28 it was not, and the interval of such a
stamp could end before the event: by 1 µs for an event timed 10 ms early on an oscillator
of 100 parts in a million, by a tenth of the timing error on the worst oscillator a
configuration may state. [`rf-fuzz`](../rf-fuzz/)'s `clock_life` check found it; the
simulations below always timed events exactly. A test with the worked figures is here
now.

Known ways to be wrong inside those limits:

- Two false readings in a row that agree with each other: the first is flagged, the
  second fits the widened bound and is taken as the truth.
- After a disagreement nothing says which side was wrong, or whether the drift figure is.

## Not here

- No clock is read and no time protocol is spoken. The caller hands in monotonic times and
  readings.
- **Nothing in `os/rf` attaches a stamp to a record yet.** `rf_evidence::Provenance` still
  carries only the receive time on the sensor's own clock and how far off that is.
  `Clock::stamp_of` turns one into a stamp; changing the records is for the kernel owner,
  who fixes their formats.
- `rf-correlate` does not use `relate`. It joins what one sensor saw, on that sensor's
  clock. Bounds matter once two sensors, or a sensor and the network path, are compared.
- Not called by the kernel.

## Tests

23, on the host. Seventeen fix the arithmetic and each rule above. Six run the clock against
a simulated true time:

- An oscillator that drifts within the stated figure, set at random times by sources that
  are right to within what they state: true time is inside every bound, for 40 000 steps,
  for events dated forward and back.
- The same run with the clock told a figure ten times too small: true time falls outside
  the bound more than a thousand times. The first test does not pass by having bounds too
  wide to fail.
- An oscillator ten times worse than stated: every second reading disagrees.
- A false time 30 s off: flagged, the bound widens to hold both, the next true reading
  restores it.
- Two sensors with different oscillators: no pair of events is ever put in the wrong
  order, and one moment seen by both is never put in an order.
- Durations: the true overlap of two spans is always between the floor and the ceiling.

In all six an event is timed exactly. `rf-fuzz`'s `clock_life` check keeps a world of its
own and asks for each moment timed exactly, early and late.

Everything is simulated. No oscillator, RTC or time source of a real board is behind any
figure here.

`no_std`, no heap, no floating point, no `unsafe`.
