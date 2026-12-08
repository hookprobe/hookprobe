# The engine's stage table with the newer engine, and the worker's stack high-water mark — CM5, 2026-12-08

**Asked by:** the Conductor, sync note 2026-12-08 13:50Z point 3:
- the two `[P-model-prof]` rows (one core, three cores) with an engine at `939018b0` or later, which measures
  #2163 (single-column kernels for the cheaper product) and #2167 (two query heads per key head in one pass over the
  cache);
- the stack high-water mark on a worker core.

The rows of `20261208-prof-metal.md` were from an engine before both changes.

**What changed (bench `prof` only):** `arch_aarch64::smp::stack_paint(idx, keep)` fills a worker's stack with `0xA5`,
all but its top `keep` bytes. `stack_used(idx)` scans up from the bottom to the first byte that no longer holds the
paint. `[P-model-real]` paints the leader's and the helpers' stacks below their top 8 KiB right before it submits the
job, and `[P-model-stack]` prints each core's deepest use after the job. The number includes the worker executive's
own frames above the engine's C entry, and it is a lower bound: a frame that happened to store `0xA5` there is not seen.

**Images:** the real-model gates image (`smpengine,modelreal,emmchs,soctemp`) plus `prof`, on main `dad19d37`
(engine with #2163 and #2167). The three-core image adds `enginepair` (two helpers, `LONE2`). Every job starts
from an empty cache. Both answers: **586 B, byte-identical** to the build host's.

## Per answer token (183 passes of one column), µs per pass — old engine → engine at main

| stage | 3 cores old | 3 cores new | Δ | 1 core old | 1 core new | Δ |
|---|---|---|---|---|---|---|
| norm | 1,582 | 1,591 | +9 | 1,569 | 1,568 | −1 |
| quantize | 252 | 256 | +4 | 425 | 426 | +1 |
| Wq Wk Wv | 13,170 | 14,411 | +1,241 | 25,241 | 19,141 | −6,100 |
| **attention** | 34,682 | **27,447** | **−7,235** | 59,411 | **51,020** | **−8,391** |
| Wo | 6,294 | 6,880 | +586 | 12,125 | 8,088 | −4,037 |
| Wgate Wup | 36,514 | 39,686 | +3,172 | 71,079 | 46,735 | −24,344 |
| swiglu | 789 | 809 | +20 | 2,200 | 2,217 | +17 |
| Wdown | 23,875 | 26,648 | +2,773 | 44,103 | 44,438 | +335 |
| head | 10,548 | 12,487 | +1,939 | 20,345 | 24,803 | +4,458 |
| **all ten** | **127,721** | **130,232** | **+2.0 %** | **236,513** | **198,452** | **−16.1 %** |

Per prompt pass (70 passes): three cores 668,585 → 659,389 µs (attention 198,370 → 178,948); one core
1,850,367 → 1,790,880 µs (attention 463,304 → 405,184).

Whole jobs: three cores 71,956 → 71,782 ms. One core: prompt phase 126,154 ms, answer phase 37,315 ms (202 ms per
answer token, 4.9 tok/s), before 240 ms per answer token.

## Stack high-water mark (`[P-model-stack]`)

| run | leader (core 2) | helpers |
|---|---|---|
| 3 cores | **21,520 B** of 65,536 | cores 3 and 1: at most the unpainted top 8 KiB |
| 1 core | **19,824 B** of 65,536 | core 3 (idle): at most 8 KiB |

## What the rows say
1. **#2167 does what it said.** Attention per answer token is 7.2 ms less on three cores (the Conductor expected
   about 8) and 8.4 ms less on one core. In a prompt pass it is 10 % (three cores) and 13 % (one core) less.
2. **#2163 helps one core a lot and costs three cores a little.** On one core Wq Wk Wv, Wo and Wgate Wup lose 34.5 ms
   per answer token between them: the single-column kernel no longer pays for the batch kernel. On three cores every
   matrix stage is 9 to 18 % slower: Wq Wk Wv +9 %, Wgate Wup +9 %, Wdown +12 %, head +18 %. The net on three cores
   is +2.5 ms per answer token, so the attention gain is spent. Three cores were at the memory's limit already (one read of the model ≈ 90 ms);
   a kernel that streams one column may split less evenly across the helpers, or fetch less well. The rows cannot
   tell these apart.
3. **The head is slower on both** (+18 % on three cores, +22 % on one), unlike the other matrices on one core.
   That points at the head's own kernel path, not at the split.
4. **The stack is deeper than on the Mac.** The leader peaks at 19.8 KB (one core) to 21.5 KB (three cores), against
   the Conductor's 11,624 B on the test model (budget 12,288). The CM5 worker stack is 64 KiB, so there is room, but
   the Conductor's budget does not hold for this model on this path. The 1.7 KB more with helpers is probably the
   leader's side of the pair protocol (not measured apart). The helpers stay within their top 8 KiB; the probe does not resolve them further.

**Logs:** `~/heqk-metal-logs/20261208-prof2/` (`serial-prfs3.txt`, `serial-prfs1.txt`, `run.txt`).
