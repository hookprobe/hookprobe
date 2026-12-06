# An engine helper on a core that hosts an EL0 task (M3.5, CM5, 2026-12-06)

Image: main 789633c45 + this change, `smpengine,modelreal,enginepair,modeltwo,emmchs,lendhelp,soctemp` (`lendhelp`
brings `coarse-bench` and the worker's lending), by OTA (trial boot, nothing committed; an IN1 power cycle brought
main back). Rows: `20261206-lend-helper-rows.txt`. Full log on fortress: `~/heqk-metal-logs/20261206-lendhelp/`.

## The question

With `wifi-lend` the Wi-Fi server's core runs jobs while the server waits (M3.5e), measured with an integer spin.
An engine helper is a different job: it uses FP/SIMD and the lead's arena, and on that core it is interrupted every
millisecond, the task runs at EL0, and the helper resumes. No image has the access point and an engine job yet, so
the row uses the EL0 probe task of `[P-smp-el0]` in a new mode: it gives the core back at once, for ever
(`svc #0x4c` in a loop). That is the server with nothing to do, which is the server's state most of the time.

Core 1 (the second helper) enters the task; then the explainer's reference job runs on three cores, once under each
matrix product, each from a whole prompt. It runs right after `[P-model-coarse]`, whose three-core rows are the
plain comparison in the same boot.

## Result

| three cores | plain (`[P-model-coarse]`) | second helper under an EL0 task |
|---|---|---|
| cheaper: ms per prompt pass / per answer token / job | 745 / 152 / 80,254 ms | 746 / 152 / 80,242 ms |
| exact: ms per prompt pass / per answer token / job | 936 / 152 / 93,626 ms | 936 / 152 / 93,579 ms |
| answer | golden 586 bytes | golden 586 bytes, both jobs |
| helper interrupted for the task | n/a | 80,040 and 93,349 times (once a millisecond) |

So a helper that shares its core with a waiting EL0 task costs nothing that this row can see, and its FP/SIMD state
crossed 173,000 interrupts and visits to EL0 without a wrong byte. Afterwards the task was stopped from core 0 and
the core recovered; `[P-model-two]` passed after it (four more jobs).

The first build of the row ran its job right after `[P-model-real]` and found that job's kept prompt (one prompt
pass); it is not the row above. Its answer phase read the same: 152 ms per token, golden bytes, 28,764 interrupts.

## What this does not show

- The helper next to a server that has work. During a full download a spin job got about half of that core
  (M3.5e); a helper would then be a slow third core, and by the two-part rows the answer phase does not need it.
- A server fault under an engine job. `[P-model-lost]` covers the rule for a lost helper core; the two together on
  the Wi-Fi core still need the image with both.
- One run per product, explainer model only.
