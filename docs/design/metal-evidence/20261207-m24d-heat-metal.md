# M2.4 step d: SoC temperature under 12 minutes of engine jobs on three cores (CM5, 2026-12-07)

Bench CM5, 2.4 GHz, open board on the bench (no enclosure, no fan), room temperature not measured. Three worker
cores, re-signed explainer model. Bench feature `heatrow` (with `soctemp`: the real sensor). One run, image
`a849b12763334a9c`.

`[P-model-heat]` runs the explainer's reference job back to back for 12 minutes, each job on three cores with
`LONE2`. Core 0 reads the SoC sensor every 10 s. `model_helpers_follow` is active, so a reading above the limit
would take helpers away in the middle of a job, as in `[P-model-shed]`.

Result line: PASS. 30 jobs, 30 byte-identical to the golden answer.

| two-minute window | mean SoC reading |
|---|---|
| 0 to 2 min | 55.9 C |
| 2 to 4 min | 58.0 C |
| 4 to 6 min | 59.6 C |
| 6 to 8 min | 60.8 C |
| 8 to 10 min | 62.1 C |
| 10 to 12 min | 63.2 C |

- Start 52.3 C (the board had just run `[P-model-real]` and `[P-model-two]`), peak 64.4 C, 63.3 C at the end.
- The budget never left three cores: no shed (limit 80 C), no helper stopped or started.
- Job time 24,627 to 24,640 ms over the 30 jobs: 13 ms spread, no slowdown as the board warmed.
- `[P-model-real]` in the same boot: 73,684 ms, golden.

What this does not show:

- **Not a steady state.** The reading was still rising by about 0.5 C a minute in the last four minutes. Twelve
  minutes are not enough to say where three cores level off, only that the first twelve stay 15 C under the limit.
- **Not the product.** An open board cools better than one in an enclosure. The enclosure run on the final
  hardware (the operator's, with an independent instrument) is still the test that decides the limits.
- **No radio load.** The image is the engine bench image: no AP, no traffic on core 0.
- The sensor's own accuracy is not checked against a second instrument.

The bench returned to `main-844ed6d71` by a power cycle (trial image, not committed).
