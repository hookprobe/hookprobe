<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Factory model spend: what is needed (estimate, 2026-12-13)

For [ADR 0084](../adr/0084-software-factory-and-lessons.md). Volumes are measured from this repository over
2026-11-13 to 2026-12-13. **Cost per run is not measured**: the heal agent had never invoked a model (the last
200 autoheal runs all skipped the agent job), so every figure below is a ceiling from the per-run caps, not an
expected spend. *Update 2026-12-15:* factory runs since 2026-12-13 use a free model through the gateway, which
reports usage but no price (`free_unmetered`), so cost is still not measured; recommendation 4 below was not
done before `mc-ui-fix` and the review step were enabled (both run on the free model).

## Measured volumes (30 days, `main`)

| Fact | Count |
|---|---|
| Commits to `main` | 1,753 (721 touching `docs/`) |
| Failed workflow runs on `main` | 108 (build-heqk 54, ci 35, secrets-scan 12, nightly 4, CodeQL 3) |
| Autoheal issues opened | 42, over 32 distinct failure signatures |
| Signatures the classifier routes to **autofix** | 20 (25 issues) |
| … of those: g2 build error 6, g3 build error 3, g3/g2 e2e 4, g1 clippy 3, g4 dependency 3, g2 QEMU phase 1 | |
| Signatures routed to a person or unclassified | 12 |
| Issues filed by people (not autoheal) | 3 |

## Ceiling by task type

| Task type | Runs a month | Cap per run | Ceiling a month | Basis |
|---|---|---|---|---|
| gate-heal (exists) | 20 signatures × 2 attempts = 40 | $5 (`HEAL_MAX_BUDGET_USD`) | **$200** | measured signature count; both attempts used every time |
| docs-fix (F3) | 20 (`FACTORY_MAX_RUNS_PER_MONTH`) | $3 (`FACTORY_MAX_BUDGET_USD`) | **$60** | demand is set by labelling; 3 human issues last month, so 20 is generous |
| **Needed now** | | | **$260** | |
| cleanup (F6) | 4 (weekly) | $3 | $12 | schedule |
| mc-ui-fix (F5) | 20 | $5 | $100 | UI work needs g3 context; same cap as heal |
| independent review step (D2) | one per run above, 84 | $1 | $84 | diff-only read, no tools |
| **All of ADR 0084 built** | | | **about $460** | |

If `os/kernel/` becomes a protected path for gate-heal (the open D5 question in the ADR), the kernel build,
clippy and QEMU signatures go to a person instead: about 10 of the 20. Gate-heal then needs about $100, and
"needed now" is about $160.

## What this does not tell you

- **Expected spend.** A run that fixes a one-line doc or lint error should cost a small fraction of its cap; a
  kernel build error may hit it. There is no measurement yet. The first month of real runs is the measurement.
- **Value.** Whether a $5 attempt at a kernel build error produces a mergeable fix is unknown. The drill
  (`tools/ci/heal/drill.sh honest`) is the cheapest first data point.
- **CI minutes.** Each heal attempt re-runs a gate (up to 120 min for the agent job, plus regate). Not costed
  here.

## Recommendation

1. **Set the hard limit on the model key itself**, on a key used only by the factory: **$300 a month** to
   start. The workflow counters (`attempts < 2`, runs per month) are soft controls written by the workflows
   they limit; the key's limit is the only one an error in those workflows cannot exceed.
2. Keep the per-run caps as they are ($5 heal, $3 docs-fix).
3. **Record the cost of every run** (the agent's reported cost, or tokens), so the next estimate is measured.
   **Built, unverified against a live run** (2026-12-13): each heal and factory run records the cost its agent
   reports (`tools/factory/cost.py`) in its `meta.json`, in the heal lifecycle event and in its issue comment;
   `tools/factory/spend.py month` sums a month; and both workflows refuse to start a model once the recorded
   month reaches `FACTORY_MAX_USD_PER_MONTH` (default 300). That cap is a second soft control, not a
   replacement for recommendation 1. The recorded figure is the agent's client-side estimate, not the bill,
   and no priced run has produced one yet (free-model runs report usage only). See `README.md`, "What a run cost".
4. Re-estimate after 30 days of live runs and before enabling `mc-ui-fix` or the review step.
