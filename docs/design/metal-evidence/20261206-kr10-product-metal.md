# KR-10 on the CM5: the models run under the product their signed header names (2026-12-06)

Image: main fbfdfcefb (KR-10 kernel side, #2029), `smpengine,modelreal,enginepair,modeltwo,emmchs,soctemp`,
sha256 `f3ccd43d96c40daa…`, by OTA (trial boot, nothing committed; an IN1 power cycle brought main back). Rows:
`20261206-kr10-product-rows.txt`. Full logs on fortress: `~/heqk-metal-logs/20261206-kr10-metal/` and
`~/heqk-metal-logs/20261206-kqf-stage/`.

## The models

The Conductor re-signed the two gate models with `feature::PRODUCT_KQF` in `required_features` (same payload, new
17,954-byte prefix; copied to fortress on the operator's word, conductor note 2026-12-06 15:30). Prefix hashes and
the whole-file hashes matched the Conductor's lists. Staged with one rpiboot entry into the inactive half of each
model volume and activated:

| volume | half A (active, generation 3) | half B (kept) |
|---|---|---|
| 1 (MBR 0xDB), explainer | re-signed, container sha256 `9d97ef34…` | role-signed, `33ebe21c…` |
| 2 (MBR 0xDC), investigation | re-signed, container sha256 `f4db318f…` | role-signed, `70b4f8b2…` |

## Result

Nothing in a job names a product. The worker engine takes it from the header it verified at the load; core 0 adds
the two-part flag (`LONE2`) to the explainer's reference job because two helpers serve it.

| three worker cores | role-signed files, exact product (this morning) | re-signed files (this run) |
|---|---|---|
| explainer reference job (`[P-model-real]`) | 93.4 s | **76.4 s** |
| ms per prompt pass / per answer token | 934 / 152 | 743 / 132 |
| against the one-core figure of 225 s | 2.41 times | 2.94 times |
| investigation job (`[P-model-two]`, no flag) | 75.6 s | **60.7 s** |
| explainer job inside `[P-model-two]` (no flag) | 93.9 s | 80.1 s |
| answers | golden | golden: 586 bytes and 85 bytes, byte-identical to the build host's |

Both model volumes were read and verified by the kernel as before (1,155,242,240 B each in 24.7 s); roles held
(slot 1 refused under the explainer's id). The figures match the bench rows that forced the product per job
(79.7 s, and 75.8 s with the flag, #2024).

## What this means for images

- An image from before KR-10 refuses these files at the load (the header asks for a feature it does not offer).
  The role-signed files are still in half B of each volume for such an image; a bench build that needs them must
  activate that half again.
- The shipping image does not load a model volume yet (the engine job is a bench feature until KR-5 ships).

## Not shown

- One run. The investigation job and the jobs inside `[P-model-two]` did not carry the two-part flag.
- The release files of KR-9 are not re-signed (they wait for the vendor model key pair).
