# The engine's stage timer on the CM5 — `[P-model-prof]`, 2026-12-08

**Asked by:** the Conductor, sync note 2026-12-08 12:32Z point 3 ("`[P-model-real]` with an engine built with
`prof`, once on one core and once on three, printing the 23 words").

**Images:** the real-model gates image (`smpengine,modelreal,emmchs,soctemp`) plus `prof`; the three-core image adds
`enginepair` (two helpers, `LONE2`). The engine image is built with `conductor-engine-entry/prof`. Every job is
from an empty cache (ENGINE_LOAD zeroed the kept block). Both answers: **586 B, byte-identical**.

| | 3 cores (prof3, ab963439..) | 1 core (prof1, edff85f0..) |
|---|---|---|
| job | 71,956 ms | 174,590 ms |
| prompt phase | 47,538 ms, 70 passes | 130,360 ms, 70 passes |
| answer phase | 24,417 ms, 184 tokens (132 ms each) | 44,229 ms (240 ms each) |

## Per answer token (183 passes of one column), µs per pass

| stage | 3 cores | 1 core | 1 core / 3 cores |
|---|---|---|---|
| embed | 15 | 15 | |
| norm | 1,582 | 1,569 | |
| quantize | 252 | 425 | |
| Wq Wk Wv | 13,170 | 25,241 | 1.92 |
| attention | **34,682 (27.1 %)** | 59,411 (25.1 %) | 1.71 |
| Wo | 6,294 | 12,125 | 1.93 |
| Wgate Wup | 36,514 (28.5 %) | 71,079 (30.0 %) | 1.95 |
| swiglu | 789 | 2,200 | |
| Wdown | 23,875 (18.6 %) | 44,103 (18.6 %) | 1.85 |
| head | 10,548 | 20,345 | 1.93 |
| **all ten** | **127,726** | **236,517** | 1.85 |

## Per prompt pass (70 passes of several columns, up to 16 tokens each), µs per pass

| stage | 3 cores | 1 core |
|---|---|---|
| Wq Wk Wv | 73,905 | 219,683 |
| attention | 198,370 (29.6 %) | 463,304 (25.0 %) |
| Wo | 38,284 | 114,246 |
| Wgate Wup | 218,086 (32.6 %) | 652,281 (35.2 %) |
| Wdown | 112,415 | 333,523 |
| head | 350 | 678 |
| **all ten** | **668,585** | **1,850,367** |

The raw 23 words of each run are in the serial logs (`~/heqk-metal-logs/20261208-prof/`) and in the note on #1815.

## What the rows say

1. **An answer token's matrices are bound by memory bandwidth.** On three cores the matrices (Wqkv, Wo, gate/up,
   down, head) take 90.4 ms of an answer token. The answer token reads every weight once: about 1.1 GB in 90 ms is
   about 12 GB/s, 85 % of the 14.2 GB/s plain read of #2011. A prompt pass spends 443 ms in the matrices for 16
   tokens, 27.7 ms per token: the same weights read once serve 16 columns. So an answer token costs 3.3 times
   a prompt token in the matrices, which is the weight read.
2. **Attention is the second cost and scales worse.** 34.7 ms per answer token on three cores (27 %), and only
   1.71× faster than one core, where the matrices are 1.92×. Per token it costs 2.8 times what it costs in a prompt
   pass (12.4 ms), as the Conductor expected: an answer token attends over the whole prompt.
3. **One core to three:** 1.85× per answer token, 2.77× per prompt pass. The prompt pass is compute-bound and
   splits well; the answer token is bound by the weight read, which three cores share.
