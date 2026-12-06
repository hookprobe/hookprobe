# Two exact speed-ups and the two-part flag on every job (CM5, 2026-12-06 evening)

Bench CM5, 2.4 GHz, three worker cores, re-signed models (cheaper product). One run per row; every answer is the
golden one (586 bytes explainer, 85 bytes investigation, byte-identical).

## 1. The Conductor's SwiGLU (#2045) and RMS norm (#2047)

| explainer reference job (`[P-model-real]`) | main before #2045 (f769c8cbe) | main with both (b2f56ed7c) |
|---|---|---|
| total | 76,399 ms | 74,087 ms |
| ms per prompt pass | 743 | 716 |
| ms per answer token | 132 | 129 |

3.0 % on the job. The afternoon's figure for the same job (76.4 s, #2041) repeats (76,399 ms).

## 2. Every job carries the two-part flag when two helpers serve

Suggested by the Conductor (sync note 19:06). Before, only the explainer's reference job carried `LONE2`; now the
four jobs of `[P-model-two]` do as well. Image: main b2f56ed7c plus this change.

| job in `[P-model-two]` | afternoon (#2041, no flag, before the speed-ups) | now (flag, with the speed-ups) |
|---|---|---|
| investigation | 60,677 / 60,670 ms | 57,999 / 57,997 ms |
| explainer | 80,113 / 80,099 ms | 74,077 / 74,033 ms |

The explainer job in this row now equals the reference job (74.06 s). The two columns differ by both changes at
once; by section 1 the speed-ups are about 3 % of it, the rest is the flag (the investigation job has only 22 answer
tokens, so the flag gives it little).

## A bench mistake worth writing down

The first runs of the evening took 102-106 s. Those images were built without `HEQK_ARM_HZ=2400000000`, so the
cluster ran at the firmware's 1.5 GHz setting. They are not in the tables. A real-model bench image needs that
variable; `[P-model-perf] INFO asked the firmware for ARM 2400 MHz` in the log shows it was set.
