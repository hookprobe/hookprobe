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
