# A helper core that dies inside a piece; an answer token in two parts (CM5, 2026-12-06)

Image: main 949d6bce4 + this change, `smpengine,modelreal,enginepair,modeltwo,emmchs,helplost,coarse-bench,soctemp`,
sha256 `5f2def44a359fc6d…`, by OTA (trial boot, nothing committed; an IN1 power cycle brought main back). Rows:
`20261206-helper-lost-rows.txt`. Full log on fortress: `~/heqk-metal-logs/20261206-helplost/`. One run.

## `[P-model-lost]`: the Conductor's lost-helper word (#2021)

Before #2021 a lead waited without end for a piece whose helper core was gone; core 0 could only end the job by its
deadline and reset both workers. The rule now (`model_pair_lost` in the kernel):

1. The lost core is parked in its fault stub (`smp::worker_faulted`).
2. Core 0 stops every other helper and collects its Done (it finishes the piece it has).
3. Only then core 0 sets the word (`smp::pair_lost`, the `u32` at offset 24 of the mate page).
4. The lead's job returns `REFUSED | HELPER` (0x10306), value 0. The parked core is recovered and the job run again.

The row makes a helper die in the middle of a piece: 5 s into the explainer's reference job on three cores, core 0
takes the lead's arena out of the first helper's tables (bench feature `helplost`; it is the one place where a
running worker's tables are changed, and `shipping_guard` forbids the feature).

| Step | Measured |
|---|---|
| Helper core 3 after its arena went | data abort (translation fault, ESR 0x96000006) at an arena address, parked in under 1 ms; 21,572 pieces helped before |
| Helpers inside `engine_help` at the fault / when the word was set | 2 / 1 (the one left is the parked core's stale count) |
| Other helper out, word set | under 1 ms after the fault |
| Lead's job after the word | back in under 1 ms: status 0x10306, value 0 |
| Core 3 | recovered in place (`recover_worker` Ok) |
| The same job again on three cores | golden 586 bytes, 70 prompt passes, 0 prompt tokens reused, 93.4 s (the undisturbed job: 93.4 s); both helpers stopped with OK |

`[P-model-two]` after it in the same boot passed (four more jobs on the recovered pair).

## An answer token in two parts at most (`path::LONE2`, #2022)

Two more three-core rows in `[P-model-coarse]` (worker ops `ENGINE_INFER_LONE2`, `ENGINE_INFER_COARSE_LONE2`, bench
only). Same boot, nothing else running, every job from a whole prompt, all eight answers the golden 586 bytes.

| three cores | ms per prompt pass | ms per answer token | job |
|---|---|---|---|
| exact | 934 | 152 | 93.5 s |
| exact, answer token in two parts | 934 | 136 | 90.4 s |
| cheaper | 738 | 152 | 79.7 s |
| cheaper, answer token in two parts | 737 | 131 | 75.8 s |

For comparison, two cores: exact 1330 / 135 / 118.1 s, cheaper 1033 / 130 / 96.4 s. So with the cap an answer token
on three cores costs what it costs on two, the prompt phase keeps all three cores, and the job is 3.0 s (exact) and
3.9 s (cheaper) shorter. The one- and two-core rows repeat last night's figures within 1 %.

## What this does not show

- A helper on the Wi-Fi server's lent core. This row loses a plain worker core; the rule is the same, the cause of
  the fault is not. No image has the AP and an engine job yet.
- A helper that dies between pieces (the Conductor: setting the word is then harmless but still ends the job).
- More than one run, and only the explainer model.
