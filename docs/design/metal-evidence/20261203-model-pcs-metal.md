# [P-model-pcs] on metal — where the A76 worker spends the explainer job (2026-12-03)

Conductor ask #1901. Image pcs-1 (`smpengine,modelreal,pcsample`, PR #1903), CM5, ARM clock 2400 MHz (`[CPU-CLK]`), reference ftFg HNX in place on core 2.
`[P-model-real]` PASS: answer byte-identical (586 B), 70 prefill passes, 184 answer tokens, 494,527 ms (vs 492,958 ms without the sampler: overhead ≈ 0.3 %).

**Method.** Core 2's EL1 physical timer (PPI 30) interrupts at 997 Hz during the one ENGINE_INFER job. Each tick samples ELR into 64-byte buckets over the engine image (base 0xB000_0000), split by phase (prompt until the first answer token, then answer). 352,096 prompt samples and 140,890 answer samples, **0 outside the engine image**. The kernel prints the top 24 buckets per phase. Symbols come from a rebuild of `os/kernel/worker-engine` (`--features cm5`, `strip=false`, debug=1) whose first LOAD segment (0x50630 B of code) is **byte-identical** to the image's stripped engine. Leaves are from `llvm-symbolizer --inlining`.

## Per function (top-24 buckets only; % of all samples in the phase)

```
prompt  202364  57.5%  neuro_kernels::kqp::neon::group_q4k_multi
prompt   44929  12.8%  neuro_kernels::hp::attend_with
answer   48031  34.1%  neuro_kernels::kqp::neon::group_q4k
answer   11314   8.0%  neuro_kernels::hp::attend_with
answer    4069   2.9%  neuro_kernels::kqp::neon::group_q6k
answer    3762   2.7%  memset
```

Coverage of the top 24: prompt 70.2 %, answer 47.7 %. The answer phase is flat, and over half its samples are in buckets below the cut.

## Reading
- **Prompt:** `kqp::neon::group_q4k_multi` (Q4_K multi-row) carries ≥ 57.5 %. Its hottest buckets are the `vld1q_s8` weight loads (kqp.rs), `vdotq_s32` (kqp.rs:480) and `add_terms` → `vaddq_s64` (kqp.rs:372/486). Attention (`hp::attend_with` → `weighted_sum` → `add4`, `vmlal_s32` / `vld1_s16`, hp.rs:433/467) is ≥ 12.8 %.
- **Answer:** the single-row `kqp::neon::group_q4k` is ≥ 34.1 % across 20 buckets (0x3f240..0x3fbc0). Then attention ≥ 8.0 % (the same two buckets as in prompt), `group_q6k` ≥ 2.9 % (likely the output head), and **`memset` 2.7 %** (compiler_builtins `set_bytes_words`). A memset this hot in the per-token loop is worth finding: a scratch or logits buffer zeroed every token is the first suspect.
- No single hot spot explains the ~4.4× gap. The answer phase looks like the Q4_K GEMV plus a long tail. A full (untruncated) histogram, or call-site attribution for `memset`, is the next instrument if the Conductor wants it.

## Buckets (offset from 0xB000_0000, symbolised)

```
prompt +0x41c40  27591  7.8%  neuro_kernels::kqp::neon::group_q4k_multi  [vaddq_s64@generated.rs:1937:14 <- add_terms@kqp.rs:372:44 <- group_q4k_multi@kqp.rs:486:25]
prompt +0x41b40  18949  5.4%  neuro_kernels::kqp::neon::group_q4k_multi  [vdotq_s32@generated.rs:9881:14 <- group_q4k_multi@kqp.rs:480:52]
prompt +0x419c0  18746  5.3%  neuro_kernels::kqp::neon::group_q4k_multi  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
prompt +0x41900  18408  5.2%  neuro_kernels::kqp::neon::group_q4k_multi  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
prompt +0x41840  18328  5.2%  neuro_kernels::kqp::neon::group_q4k_multi  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
prompt +0x340c0  16280  4.6%  neuro_kernels::hp::attend_with  [vmlal_s32@generated.rs:29891:14 <- add4@hp.rs:467:26 <- weighted_sum@hp.rs:433:26]
prompt +0x33280  16047  4.6%  neuro_kernels::hp::attend_with  [int16x4_t>>@mod.rs:1736:9 <- int16x4_t>@mod.rs:1831:25 <- vld1_s16@generated.rs:10021:5]
prompt +0x41a80  15212  4.3%  neuro_kernels::kqp::neon::group_q4k_multi  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
prompt +0x418c0   8466  2.4%  neuro_kernels::kqp::neon::group_q4k_multi  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
prompt +0x41800   8034  2.3%  neuro_kernels::kqp::neon::group_q4k_multi  [<4>@generated.rs:56436:14 <- group_q4k_multi@kqp.rs:465:111]
prompt +0x41a40   7366  2.1%  neuro_kernels::kqp::neon::group_q4k_multi  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
prompt +0x41980   7109  2.0%  neuro_kernels::kqp::neon::group_q4k_multi  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
prompt +0x41880   7086  2.0%  neuro_kernels::kqp::neon::group_q4k_multi  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
prompt +0x41c00   7016  2.0%  neuro_kernels::kqp::neon::group_q4k_multi  [vmovl_s32@generated.rs:31922:14 <- add_terms@kqp.rs:367:75 <- group_q4k_multi@kqp.rs:486:25]
prompt +0x41b00   7001  2.0%  neuro_kernels::kqp::neon::group_q4k_multi  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
prompt +0x41940   6545  1.9%  neuro_kernels::kqp::neon::group_q4k_multi  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
prompt +0x41ac0   6136  1.7%  neuro_kernels::kqp::neon::group_q4k_multi  [vdotq_s32@generated.rs:9881:14 <- group_q4k_multi@kqp.rs:480:62]
prompt +0x41a00   6023  1.7%  neuro_kernels::kqp::neon::group_q4k_multi  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
prompt +0x41c80   5360  1.5%  neuro_kernels::kqp::neon::group_q4k_multi  [spec_next@range.rs:1100:12 <- next@range.rs:1185:14 <- group_q4k_multi@kqp.rs:455:18]
prompt +0x33f80   4717  1.3%  neuro_kernels::hp::attend_with  [int16x4_t>>@mod.rs:1736:9 <- int16x4_t>@mod.rs:1831:25 <- vld1_s16@generated.rs:10021:5]
prompt +0x41b80   4615  1.3%  neuro_kernels::kqp::neon::group_q4k_multi  [vpaddq_s32@generated.rs:14418:9 <- per_row@kqp.rs:397:44 <- group_q4k_multi@kqp.rs:483:54]
prompt +0x41bc0   4373  1.2%  neuro_kernels::kqp::neon::group_q4k_multi  [vmull_s32@generated.rs:33615:14 <- vmull_high_s32@generated.rs:13669:5 <- add_terms@kqp.rs:368:30]
prompt +0x33fc0   4312  1.2%  neuro_kernels::hp::attend_with  [int16x4_t>>@mod.rs:1736:9 <- int16x4_t>@mod.rs:1831:25 <- vld1_s16@generated.rs:10021:5]
prompt +0x34040   3573  1.0%  neuro_kernels::hp::attend_with  [int16x4_t>>@mod.rs:1736:9 <- int16x4_t>@mod.rs:1831:25 <- vld1_s16@generated.rs:10021:5]
answer +0x340c0   5720  4.1%  neuro_kernels::hp::attend_with  [vmlal_s32@generated.rs:29891:14 <- add4@hp.rs:467:26 <- weighted_sum@hp.rs:433:26]
answer +0x33280   5594  4.0%  neuro_kernels::hp::attend_with  [int16x4_t>>@mod.rs:1736:9 <- int16x4_t>@mod.rs:1831:25 <- vld1_s16@generated.rs:10021:5]
answer +0x3f500   4359  3.1%  neuro_kernels::kqp::neon::group_q4k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
answer +0x40580   4069  2.9%  neuro_kernels::kqp::neon::group_q6k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
answer +0x505c0   3762  2.7%  memset  [set_bytes_words@impls.rs:0:15 <- set_bytes@impls.rs:383:9 <- memset@mod.rs:44:9]
answer +0x3f240   3532  2.5%  neuro_kernels::kqp::neon::group_q4k  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
answer +0x3fbc0   3162  2.2%  neuro_kernels::kqp::neon::group_q4k  [vrshlq_s64@generated.rs:51592:14 <- add_terms@kqp.rs:368:19 <- group_q4k@kqp.rs:429:21]
answer +0x3fa80   2930  2.1%  neuro_kernels::kqp::neon::group_q4k  [vmovl_u16@generated.rs:31964:14 <- u8x4@kqp.rs:385:31 <- group_q4k@kqp.rs:430:106]
answer +0x3f7c0   2912  2.1%  neuro_kernels::kqp::neon::group_q4k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
answer +0x3f580   2851  2.0%  neuro_kernels::kqp::neon::group_q4k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
answer +0x3f300   2641  1.9%  neuro_kernels::kqp::neon::group_q4k  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
answer +0x3f700   2387  1.7%  neuro_kernels::kqp::neon::group_q4k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
answer +0x3f640   2315  1.6%  neuro_kernels::kqp::neon::group_q4k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
answer +0x3f880   2253  1.6%  neuro_kernels::kqp::neon::group_q4k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
answer +0x3fb80   2232  1.6%  neuro_kernels::kqp::neon::group_q4k  [vaddq_s32@generated.rs:1916:14 <- group_q4k@kqp.rs:430:137]
answer +0x3f480   2025  1.4%  neuro_kernels::kqp::neon::group_q4k  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
answer +0x3f9c0   2015  1.4%  neuro_kernels::kqp::neon::group_q4k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
answer +0x3f900   1937  1.4%  neuro_kernels::kqp::neon::group_q4k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
answer +0x3f2c0   1806  1.3%  neuro_kernels::kqp::neon::group_q4k  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
answer +0x3f940   1763  1.3%  neuro_kernels::kqp::neon::group_q4k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
answer +0x3f740   1759  1.2%  neuro_kernels::kqp::neon::group_q4k  [vdotq_s32@generated.rs:9881:14 <- group_q4k@kqp.rs:423:58]
answer +0x3f540   1723  1.2%  neuro_kernels::kqp::neon::group_q4k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
answer +0x3f3c0   1722  1.2%  neuro_kernels::kqp::neon::group_q4k  [int8x16_t>>@mod.rs:1736:9 <- int8x16_t>@mod.rs:1831:25 <- vld1q_s8@generated.rs:10010:5]
answer +0x3f840   1707  1.2%  neuro_kernels::kqp::neon::group_q4k  [uint8x16_t>>@mod.rs:1736:9 <- uint8x16_t>@mod.rs:1831:25 <- vld1q_u8@generated.rs:10098:5]
```

Raw rows: `20261203-model-pcs-rows.txt` (serial capture). Bench log: `~/heqk-metal-logs/20261202-model-pcs-run1`.
