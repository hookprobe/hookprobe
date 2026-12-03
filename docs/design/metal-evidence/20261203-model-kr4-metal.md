# KR-4 on metal — worker engine without strict-align (2026-12-03)

Image kr4-1 (`smpengine,modelreal,pcsample`, from the #1921 branch), CM5, ARM clock 2400 MHz (`[CPU-CLK]`), reference
ftFg HNX in place on core 2. Build gate: `KR-4 gate: worker engine .text has 1230 byte loads (bound 2000)`.

## Result

`[P-model-real]` PASS, answer **byte-identical** (586 B), 70 prefill passes, 184 answer tokens.

| | strict-align (pcs-1, 2026-12-03 03:07) | KR-4 (kr4-1, 05:04) | factor |
|---|---|---|---|
| Golden job, empty cache | 494,527 ms | **225,315 ms** | 2.19× |
| Prompt phase / per prefill pass | 353,193 ms / 5,045 ms | 180,403 ms / **2,577 ms** | 1.96× |
| Answer phase / per answer token | 141,334 ms / 768 ms | 44,912 ms / **244 ms** | 3.15× |
| `[P-smp-simd]` MAC/s scalar vs NEON | 1.62 G vs 1.34 G | 1.44 G vs **7.55 G** | NEON 5.3× scalar |

The Conductor's prediction (KR-4, A76 cost model): about 175 ms per answer token and 1.7–2.2 s per prefill pass,
so 2.5–3 min per job. Measured: 244 ms and 2.58 s, so 3.75 min. The 4.4× gap is mostly closed. What's left is
1.4× on the answer phase and 1.2–1.5× on prefill against the model.

## PC-sample histogram (KR-4 build), per function, top-24 buckets

Symbols come from an unstripped rebuild whose first LOAD (0x47a90 B of code) is byte-identical to the image's engine.

```
prompt (179,839 samples)  62.9 %  kqp::neon::group_q4k_multi
                          11.5 %  hp::attend_with
                           5.3 %  kqp::neon::group_q6k_multi
                           1.0 %  qwen3::gemm (closure)    1.0 % hp::swiglu    0.8 % hp::rmsnorm
answer (44,770 samples)   45.7 %  kqp::neon::group_q4k
                          18.9 %  kqp::neon::group_q6k
                          15.3 %  hp::attend_with
                           1.2 %  decode::list_allowed
top-24 coverage: prompt 82.5 %, answer 81.1 % (strict-align: 70.2 % / 47.7 %, flat)
```

- **`memset`** (2.7 % of the answer phase under strict-align) is **no longer in the top 24**. Every listed answer
  bucket is ≥ 534 samples (1.19 %), so `memset` is below that per bucket.
- The answer phase is concentrated in the quantised GEMV kernels (`group_q4k` + `group_q6k` = 64.6 %) and attention
  (15.3 %). That's the expected shape for a correct build.

Raw rows: `20261203-model-kr4-rows.txt`. Bench log: `~/heqk-metal-logs/20261203-model-kr4-run1`.
