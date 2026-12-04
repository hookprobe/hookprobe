# M1.5 / KR-6 on the CM5: two resident models, one arena (2026-12-04)

Bench image `smpengine,modelreal,enginepair,modeltwo` (branch `m15-two-models`, image sha256 `ad69507c8e3ae7a6…`),
by OTA into the trial slot; the bench returned to `main-73ae82696` by an IN1 cycle afterwards. Rows:
`20261204-m15-two-models-rows.txt`. Full log: `~/heqk-metal-logs/20261204-m15-two-models/` on fortress.

## What was on the device

| Item | Value |
|---|---|
| Explainer (ftFg), signed `model_id` | `15b0cd0b…`, model volume p3 (MBR type 0xDB), window 1 at 0x4000_0000 (1,104 MiB) |
| Investigation model (ftM), signed `model_id` | `c4e9d5f3…`, second model volume (MBR type 0xDC, LBA 12,582,912), window 2 at 0xB020_0000 (1,104 MiB) |
| Arena | one, 474 MiB at 0x8500_0000, on core 2; cores 3 and 1 help (KR-5 / M1.2) |
| Memory used | 2 × 1,104 + 474 = 2,682 MiB of GB1..GB3 (3,072 MiB) |

The second volume was added once with `tools/flash/add-model-volume.py --volume2` over rpiboot mass storage. The MBR
changed only in the new entry (`sfdisk` dumps before and after differ by that one line), and LBA 1..12,582,912
(p1, DataVolume, keystore window, p3) hashed the same before and after.

## Result: `[P-model-two] PASS`

| Job, in order | Model | Time | Answer |
|---|---|---|---|
| Explain (`[P-model-real]`) | ftFg | 93.3 s | 586 B, byte-identical to the build host |
| Investigate, first call | ftM | 75.0 s | 85 B, byte-identical (`lookup_reputation` on `R1`) |
| Explain | ftFg | 93.3 s | 586 B, byte-identical |
| Investigate | ftM | 75.0 s | 85 B, byte-identical |
| Explain | ftFg | 93.3 s | 586 B, byte-identical |

- Every job followed a job on the other model and started from an empty cache (0 prompt tokens not fed again), as
  the Conductor's `Kept` block requires at a change of model.
- A load of the investigation model into slot 1 under the explainer's `model_id` was refused (status 0x20009).
- Both helpers returned OK after every job.
- The Conductor's estimate for the investigation's first call on two cores was 124 s; with three cores it is 75 s.

## Two things this run shows that are not about KR-6

1. **The model read took 186.5 s per model (6 MB/s).** This bench image was built without `emmchs`, so the eMMC ran
   in its legacy mode. With the shipped 8-bit HS52 ladder the same read is about 28 s. The next two-model image
   includes `emmchs`.
2. **The model verify is 1.6× faster after the ARM clock is raised.** The first model is verified at the firmware's
   1,500 MHz (7,982 ms); the clock goes to 2,400 MHz later in the same boot, and the second model verifies in
   4,986 ms. Raising the clock before the first verify saves about 3 s of every load, before any change to the
   hashing itself (M1.4).

## Not covered here

- The model upload path (`modelup`, HQMSIG1) knows only the first volume. A signed upload into the second volume is
  the next step before this can leave the bench.
- Which volume holds which role is fixed by the volume type (0xDB explainer, 0xDC investigation); the ids are read
  from the two signed headers and must differ. A signed statement of a model's role would be stronger; asked of the
  Conductor on #1815.
