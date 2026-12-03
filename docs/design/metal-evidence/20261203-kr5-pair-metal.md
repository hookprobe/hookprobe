# KR-5: one engine job on two worker cores, CM5 metal (2026-12-03)

**Result: PASS.**

The reference explainer job ran on core 2 (lead) with core 3 as helper (`ENGINE_HELP`):
- **Time:** **140.1 s**, against 225.0 s on one core (#1921, same image otherwise): **1.60×**.
- **Answer:** byte-identical to the build host's (586 B).
- **Helper:** ran **49,667** matrix halves. The Conductor predicted about 49,800 (conductor #1939, `Mate` word at offset 8).

| | One core (#1921) | Two cores (this run) |
|---|---|---|
| Total | 225.3 s | 140.1 s |
| Prompt phase | — | 111.0 s (70 prefill passes, 1585 ms each) |
| Answer phase | 244 ms/token | 29.1 s, 184 tokens, **158 ms/token** (6.3 tok/s) |
| Answer | 586 B, identical | 586 B, identical |

The Conductor estimated 1.5× from the packed kernels' share of the time (68 % of a prompt pass, 65 % of an answer token). The measured 1.60× is above that estimate.

## Run

- **Image:** bench `smpengine,modelreal,enginepair` (#1936, #1940), build `kr5-47f09e8ef`, CM5 at 2.4 GHz, by OTA. Proven boot layout (one `.dtb`).
- **Model:** p3 re-added from the ftFg container (`390732bc…`, half A, gen 1) with `tools/flash/add-model-volume.py`, after the day's USB reflash.
- **Model load:** 1,155,242,240 B read in 186.5 s, kernel-verified, admitted in place.
- **Gates passed in the same boot:** all of them (`[P-model-window]`, `[P-model-arenas]` with the pair set, `[P-smp-*]`), plus `model-pair: core 3 helps core 2`.
- **Afterwards:** the helper returned `OK` after its stop. IN1 cycle back to main.

Rows: `20261203-kr5-pair-rows.txt`.

## Cost noted

- Pairing maps core 2's stack and arena read-write in core 3's tables. That gives up worker separation between the two cores, so `enginepair` stays a bench feature.
- Before it can ship, a reset of both workers outside the bench path is needed, plus a decision.
- The board runs one explanation at a time instead of two.
