# KR-6 follow-up on the CM5: role-signed models, each loaded under its own turn (2026-12-04)

Bench image `smpengine,modelreal,enginepair,modeltwo,emmchs` built from PR #1981 (image sha256 `92e978a29255ca67…`),
by OTA into the trial slot; the bench returned to `main-73ae82696` by an IN1 off / 5 s / on afterwards. Rows and the
staging log: `20261204-m15b-signed-roles-rows.txt`. Full logs on fortress: `~/heqk-metal-logs/20261204-m15b-signed-roles/`
and `~/heqk-metal-logs/20261204-role-signed-stage/`.

## What was on the device

The Conductor's role-signed prefixes (main 895b8c088, files of #1979) joined with the unchanged payloads; both whole
files match `SHA256SUMS.role-whole`.

| Volume | File | Signed role | Container sha256 | Half, generation |
|---|---|---|---|---|
| p3 (MBR 0xDB) | `ftFg-q4km-4096-cm5-explainer.hnx` | `TURN_EXPLAIN` | `33ebe21caea74f51…` | B, gen 2 |
| second volume (MBR 0xDC) | `ftM-q4km-4096-cm5-investigation.hnx` | `TURN_INVESTIGATE` | `70b4f8b21748330c…` | B, gen 2 |

Staged with `tools/flash/add-model-volume.py --stage-model` and `--activate` (`--volume2` for the second) in one
rpiboot mass-storage entry: each write read back with the host cache dropped, the sectors before each volume hashed
the same before and after. Half A of each volume keeps the earlier file without a signed role.

## Result: `[P-model-two] PASS`

The kernel offers `TURN_EXPLAIN` when it verifies the first volume and `TURN_INVESTIGATE` for the second; the worker
engine offers the same bit per slot. The row reports what each signed header states:
"model 1 signed for the explainer's turn, model 2 signed for the investigation turn".

| Job, in order | Model | Time | Answer |
|---|---|---|---|
| Explain (`[P-model-real]`) | ftFg | 93.6 s | 586 B, byte-identical to the build host |
| Investigate, first call | ftM | 75.2 s | 85 B, byte-identical |
| Explain | ftFg | 93.6 s | byte-identical |
| Investigate | ftM | 75.2 s | byte-identical |
| Explain | ftFg | 93.6 s | byte-identical |

- Times are the same as with the files without a role (93.5 s and 75.2 s, #1978): the role is two header bits.
- Read 24.7 s per model, verify 752 ms, a flipped byte refused in 377 ms, as before.
- `[P-model-pair] PASS`: 192,550 pieces on the two helpers (about 192,500 expected).

## Not shown on metal

The refusals (a model signed for the other turn in each slot, and an investigation on a lone explainer-signed model)
are proven in the QEMU half of `[P-model-two]` only. On the bench both models were in their own volume.
