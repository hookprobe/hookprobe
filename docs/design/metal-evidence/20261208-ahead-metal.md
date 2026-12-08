# The engine's cache hint on the CM5 — `[P-model-ahead]`, 2026-12-08

**Asked by:** the Conductor, sync note 2026-12-08 04:45Z (#2139: `path::AHEAD_256/512/1024`, "not measured on a device yet").

**Image:** gates image (`smpengine,modelreal,enginepair,modeltwo,emmchs,soctemp,aheadbench`), ARM 2.4 GHz, the
explainer reference model (p3, generation 3). Job flag `op::AHEAD_MASK` (0x000C_0000) maps to `path::AHEAD_*`
in the worker engine. Every job carries the bench flag `FRESH`, which empties the kept cache first: each job
feeds the whole prompt (0 tokens reused). Each hint ran twice per core count, interleaved.

**First run, discarded:** it alternated "exact" and "cheaper" ops to defeat the kept cache, as `[P-model-coarse]`
does. The reference model's signed header names the cheaper product, so both ops ran the same product, and every
job reused 1114 prompt tokens. Its answer-token rows stand (130 / 129 / 129 / 131 ms); its prompt rows do not.

## Result (ms per prompt pass / ms per answer token / job ms; round 1, round 2)

| Hint | 3 cores (LONE2) | 2 cores |
|---|---|---|
| none | 711 / 130 / 73,893 ; 711 / 130 / 73,883 | 998 / 130 / 93,893 ; 998 / 130 / 93,902 |
| 256 B | 699 / 129 / 72,847 ; 700 / 129 / 72,845 | 985 / 129 / 92,798 ; 985 / 129 / 92,830 |
| 512 B | 677 / 129 / 71,272 ; 677 / 129 / 71,265 | 955 / 129 / 90,615 ; 955 / 129 / 90,630 |
| 1024 B | 668 / 131 / 70,890 ; 668 / 130 / 70,859 | 942 / 130 / 90,087 ; 942 / 130 / 90,092 |

- The prompt pass gets faster with distance: −1.7 % (256 B), −4.8 % (512 B), −6.0 % (1024 B) on three cores;
  −5.6 % at 1024 B on two. The whole job is −4.1 % at 1024 B on three cores.
- The answer token does not move (129 to 131 ms): the single-column pass is not bound by the same reads.
- The two rounds agree to within 1 ms per pass: the differences are not noise.
- Every answer (16 jobs plus `[P-model-real]`) is byte-identical to the build host's golden answer.

Logs: `~/heqk-metal-logs/20261208-ahead/` on the bench host (`serial-ahd1.txt`, `serial-ahd2.txt`, `bisect.txt`).

## Second run: 2,048 and 4,096 B, one core, the default set (same day, the Conductor's 07:18Z note, #2154)

The job flag is now three bits (`op::AHEAD_MASK` 0x001C_0000 → `path::AHEAD_MASK` 0x1C00). The bench `FRESH`
moved to 0x0040_0000. Core 0 sets `op::AHEAD_DEFAULT` (1,024 B) on every inference job: the node's
`RingExecutor`, `[AP-GOLDEN]` and `[P-model-real]`.

| Row (every job from an empty cache) | ms per prompt pass | ms per answer token | job ms |
|---|---|---|---|
| 3 cores (LONE2), none | 711 | 130 | 73,840 |
| 3 cores (LONE2), 1,024 B | 668 | 131 | 70,933 |
| 3 cores (LONE2), 2,048 B | 666 | 132 | 70,959 |
| 3 cores (LONE2), 4,096 B | 665 | 132 | 70,985 |
| 1 core, none | 1,953 | 238 | 180,591 |
| 1 core, 1,024 B | 1,838 | 237 | 172,330 |

- The gain stops at 1,024 B (2,048 and 4,096 B save 2–3 ms more per prompt pass and lose about as much per answer
  token). **The default stays at 1,024 B.**
- On one core, which shares the bus with no one, the hint saves the same share (−5.9 % per prompt pass, −4.6 % on
  the job). So the hint helps a core that waits on memory; it is not a full bus.
- `[P-model-real]` with the default hint: prompt pass 668 ms, job 70,929 ms (73,9xx before), answer byte-identical.
- All answers are byte-identical to the golden one.

**Mapping (the Conductor's question):** the worker cores map the model windows with 2 MiB L2 blocks in stage 1
(`smp::map_blocks`, `RODATA_BLOCK`), and HBoot's stage 2 maps GB1–GB3 (the window is 0x4000_0000..0xA000_0000) as
1 GiB blocks. No 4 KiB page lies on the model's path.

Log: `serial-ahd3.txt`.
