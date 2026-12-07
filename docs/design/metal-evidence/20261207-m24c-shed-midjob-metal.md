# M2.4 step c: helpers leave and return in the middle of a job (CM5, 2026-12-07)

Bench CM5, 2.4 GHz, three worker cores, re-signed explainer model. Bench feature `shedmid` (with `soctemp-fake`:
the reading is set by the row, the board was not heated). One run.

`[P-model-shed]` runs the explainer's reference job on three cores and changes the faked SoC reading while it runs.
`model_helpers_follow`, called from core 0's wait loop, keeps the helpers within the budget: one change per call.

| time in the job | event |
|---|---|
| +5.0 s | reading set to 85 C (33 answer tokens written) |
| +6.0 s | budget 2 cores: second helper stopped, clean |
| +7.0 s | budget 1 core: first helper stopped, clean; the job runs on the lead alone |
| +12.0 s | reading set to 45 C (67 answer tokens written) |
| +14.0 s | budget 2 cores: a helper started |
| +15.0 s | budget 3 cores: the second helper started |
| +27.9 s | the job ends: status 0, 586 bytes, byte-identical to the golden answer, 184 answer tokens |

- The lead never stopped. 7.0 s on one core. Both helpers returned OK from `ENGINE_HELP` at the end.
- The budget moves one core per reading and there is one reading a second, so two helpers are gone 2 s after the
  reading crosses 80 C, and back 3 s after it falls to 72 C or below (the first cool reading gives the lead's own
  core back, which the job never gave up).
- The job follows `[P-model-real]` in the same boot, so the engine did not feed the kept prompt again: 27.9 s, all
  of it the answer phase (26.8 s for the same job when the helpers were only taken away, in the first attempt of
  this row). Helpers leaving and returning during the prompt phase is not exercised here.
- `[P-model-real]` in the same boot, three cores throughout: 73,980 ms, golden.
- The follower is under the bench feature: the place it belongs is the wait loop of a shipping job dispatcher,
  which does not exist yet (KR-5). The bench rows' own jobs still take their helpers from the budget at the start
  only.
- First attempt (same evening): the heat and cool times were set for a 74 s job; the job took 26.8 s, so the helpers
  left and the job ended before the reading cooled. The row said FAIL (0 starts). Times changed to 5 s and 12 s.
