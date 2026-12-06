# Core 0 at idle: the AP loop's wait never waited (CM5, 2026-12-06)

Bench CM5, open board, shipping flavour without `neuro`, plus `soctemp`. Rows: `20261206-m24-idle-deep-rows.txt`.
One board, one evening; temperatures are medians of 120 readings over 10 idle minutes after 3 minutes of settling.

## 1. The worker cores' idle tick is not the cost

The three worker cores wake 1,000 times a second while idle. Built once with 10 wakes a second (a build-time knob,
not kept):

| worker tick | idle SoC median | range |
|---|---|---|
| 1,000 Hz | 43.5 C | 41.9 - 45.2 |
| 10 Hz | 43.5 C | 41.9 - 45.2 |
| 1,000 Hz | 43.5 C | 41.9 - 44.6 |

No difference. The tick stays as it is.

## 2. Core 0 is the cost

The same rows show the AP loop going round 401,000 times in 5 s with the Wi-Fi poll taking 83 % of core 0 and the
`wfe` at the end of the pass taking 15 ns: it returns at once. Every pass makes an excursion to the Wi-Fi server at
EL0, and an exception return leaves the event register set (the same thing M3.5e found on the worker core). So core 0
has been 100 % busy at idle.

Bench feature `idle-deep`: a quiet pass is one with no Wi-Fi event, no WAN frame and nothing queued for the radio.
After 16 quiet passes in a row the loop waits with two `wfe` (the first takes the left-over event, the second waits
for the 19 us event stream); after 64, four events. Any work ends the streak.

| | baseline | `idle-deep` |
|---|---|---|
| loop passes per 5 s, idle | 401,000 | 33,000 |
| core 0 waiting, idle | 0 % | 91 % |
| idle SoC median | 43.0 C (43.5 in section 1) | 41.3, 41.3 (first build), 41.9 (final build) |
| download, 3 runs each, Mbps | 101.3 / 104.2 / 105.1 | 104.4 / 101.8 / 102.1 and 104.1 / 105.9 / 105.2 |
| ping to the AP, 150 packets | 0 % loss, avg 24.6 ms | 0 % loss, avg 24.7 and 25.4 ms |

- The first build waited from the first quiet pass: 105.6 / 106.1 / 107.7 against 108.2 / 109.4 / 109.4 in the
  same half hour. Hence the 16 passes without a wait; the final build is level with the baseline.
- Under load the loop still makes about half the passes of the baseline (120,000 against 270,000 per 5 s): gaps
  longer than 16 passes exist in a loaded link. Throughput does not show it.
- The second ping row has one 160 ms sample (max; mdev 11 ms). The baseline shows the same ~155 ms loop gaps in its
  own rows (`max15xxxxus`), so it is not from this change; it is a separate item.
- Not measured: power at the wall, the enclosure, a 1 h row, Gate-R with the feature.

The feature is bench-only (`shipping_guard`); shipping it is the operator's change.
