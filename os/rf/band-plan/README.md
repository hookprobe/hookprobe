<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# band-plan

The bands of the use-case matrix as data. See the workspace [README](../README.md) for
scope, verification status and boundaries.

```
cargo test -p band-plan                   # 12 tests
cargo run -p band-plan --example table    # the two tables of the reference page
```

A span that stays on air, a burst or a noise-floor reading carries a centre frequency
and a width. This crate answers one question about it: in which published band does it
lie? It is backlog item U-1 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md), and its
data is section 4 of
[`PERIMETER_USE_CASE_MATRIX.md`](../../../docs/roadmap/PERIMETER_USE_CASE_MATRIX.md).

The page a person reads is
[`docs/hardware/RF_FREQUENCY_COVERAGE.md`](../../../docs/hardware/RF_FREQUENCY_COVERAGE.md).
Its two tables are printed by the example above, and a test here fails when a row of
the page and a row of the data differ, so the page cannot drift from the table.

## What it holds

- **`BANDS`**: 35 bands, each with its edges in hertz, what the plan sets it aside for,
  a tier (1: needed first; 2: waits), the plan's duty-cycle limit where one was read,
  and the document the figure was read at. Sorted by lower edge, the wider first.
- **`CENTRES`**: 14 services that are one stated frequency (ship and aircraft position
  broadcasts, satellite navigation, the emergency frequency, three default channels of
  a long-range network). No width is given because none was read.
- **`containing(centre, width)`**: the bands that hold the whole span, the narrowest
  first. A span 25 kHz wide at 868.65 MHz is in the alarm slice 868.6 to 868.7 MHz and
  in the 863 to 870 MHz plan that slice is part of. It gives at most as many bands as
  the table holds and then ends, by a count of its own and not only by its ordering.
- **`meeting(centre, width)`**: the bands the span reaches into. A receiver 20 MHz wide
  on 868 MHz meets thirteen.
- **`covering(centre, width)`**: the stated frequencies inside the span.
- **`Mhz`**, and `Display` for a band and a stated frequency: the text of the reference
  page's rows.

Integer arithmetic only, no allocation, no dependency, `no_std`.

## What a label means, and does not

A label says where a frequency lies in a published plan. It does not say what was
transmitting or why. Bands are shared: something on air in an alarm slice is something
on air in an alarm slice. It is not an alarm, and it is not an attack on one. A label
raises no confidence, is no support for a hypothesis, and is never a reason for an
alert. The fixed wording for a raised noise floor stays "reception degraded in band X";
this crate only supplies X.

The duty-cycle limits are the plan's figures for one device, over an observation
period the plan defines: a continuous hour (Appendix 5 of the recommendation). A limit
is context for a person reading a report: nothing in this crate compares a measured
share of air time against it. [`slice-airtime`](../slice-airtime/) sets the time on air
in a slice over an hour beside the limit, and says why that is not a finding against
any one device.

## What is left out, and why

Only figures read at a source are in the table. Left out:

- **Mobile uplinks, and mobile bands outside Europe.** The reference page lists them
  (section 4.3) from the 3GPP tables; the data holds the European downlinks, since a
  downlink's level is the one thing watched.
- **Duty-cycle limits of the general 863 to 870 MHz slices.** They depend on the power
  used and on whether the device listens before it sends; the saved text of the
  recommendation could not be mapped row by row. Only the five alarm slices state one.
- **Widths of the single-frequency services.**
- **Figures read only at a maker's page**: the carriers of two home-automation radios
  in the 868 MHz band, the 802.15.4 channel plans, ultra-wideband channel centres.
  They are on the reference page, marked as such.
- **Channel centres** of Bluetooth, 802.15.4 and Wi-Fi: the bands they lie in are here.

Three sources are stand-ins and say so in their citation: United States rules cited for
maritime and aviation figures where the international texts were not opened, a mirror
for two EU decisions with no second source, and an encyclopaedia page for the
navigation frequencies where the interface documents were not opened. The table is
European where the plan is regional, with one United States band (902 to 928 MHz, where
`elrs-detector` carries channel plans) named as that; nothing selects a region at run
time.

## Limits

- **A span wider than twice its centre is cut at zero.** Its upper edge is still half its
  width above the centre. Until [`rf-fuzz`](../rf-fuzz/)'s `band_lookup` check found it,
  the upper edge was taken from the cut lower one, so such a span could be said to meet a
  band above its end. No receiver here states a span like that.
- `sensor-detect` can name the band an event lies in (its `place` module), and
  `slice-airtime` takes its slices from here. No rule reads a label, and nothing that
  runs on a node or a unit calls either: the kernel calls none of this workspace.
- Not validated against a receiver: a label is only as right as the frequency it is
  given, and no frequency here has come from hardware.
- It is a snapshot of documents read on 2026-12-27. Plans change; a changed figure is a
  change to this table with its source.
