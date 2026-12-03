# PS-31: SAE P-256 dudect on the CM5 (2026-12-03)

**Result: PASS.** The SAE code shows no timing difference between a fixed and a random secret on the Cortex-A76, and the method sees a deliberately leaky compare.

| Test | Class 0 (fixed) / 1 (random) samples | Median (CNTPCT ticks, 54 MHz) | max \|t\| | Limit |
|---|---|---|---|---|
| `pwe_hnp`: hunting-and-pecking password element, class = password | 2040 / 1960 | 68,649 (1.27 ms) | 0.87 | < 4.5 |
| `derive_pt`: H2E password element (SSWU), class = password | 2001 / 1999 | 9,938 (184 µs) | 1.74 | < 4.5 |
| `commit`: `Sae::new_h2e`, class = rand / mask | 1993 / 2007 | 43,730 (810 µs) | 1.04 | < 4.5 |
| `control`: early-exit 4 KiB compare, class = equal / one byte differs | 1988 / 2012 | 213 | 76.08 | **> 4.5** |

## Method

dudect (Reparaz, Balasch and Verbauwhede, "Dude, is my code constant time?", DATE 2017).

- Each measurement draws its class at random and times one operation with IRQs masked.
- Welch's t is computed over all samples and over the samples below the 50/75/90/95/99th percentile of the pooled set.
- The worst |t| is reported.

The control has to fail, or a pass would prove nothing.

## Run

- **Image:** bench `ctdudect` on the AP image (`hboot,apmc,wifi-bigtx,appersist,wpa3,ari,wifi-diag,ctdudect`), build `ctdu-717a75b3f`, by OTA.
- **Where it ran:** the AP loop, in 20 ms slices from 180 s after the loop started.
- **Effect on the AP:** it kept serving the bench Pi (10/10 pings). Worst loop gap 592 ms (main: ~594 ms).
- **Afterwards:** main back by OTA. Script result 5/5.

Rows: `20261203-ct-sae-rows.txt`.

## Scope

This covers the compiler's output and the A76 for these three operations, at this sample size. It complements:
- the source review;
- the host ctgrind run, which found no secret-dependent branch or address.

It is not a proof against a stronger timer, more samples, or a cache-sharing attacker on another core.
