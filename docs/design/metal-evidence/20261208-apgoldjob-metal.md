# The golden window as a Conductor job — `[AP-GOLDJOB]`, CM5, 2026-12-08

**Asked by:** the Conductor, sync note 2026-12-08 07:18Z point 6 ("what is left there is the same answer through a
Conductor job", `STATUS.md`).

**Image:** the shipping feature line without `neuro`/`ari`, plus `apgoldjob` (implies `apgolden`, `apmodel`,
`apjoin`). 5,071,232 B. Never commits (bench-nocommit).

**What changed against `[AP-GOLDEN]`:** the joined job's context is the golden window (1,202 B) instead of the
issuer's fixture (`jobissue::context_job_for`, the same `ContextJob` encoder, intent "Assess this window."). The
harness (EL0, admitted from the store) builds the explainer prompt from it itself; core 0 builds nothing. The
direct engine job of `[AP-GOLDEN]` is not run.

## First run (agj1, d81c02e6..): FAIL, and what it found

The node's call ended at once with ERROR 0x0301: the worker core answered `UNKNOWN_OP`. The engine on the worker
cores is admitted from the artifact store (ADR 0074 kind 2). The bench's stored engine was uploaded before the
cache hint existed (#2152). Since #2159 the node sets the hint bits on every inference job, and such an engine
refuses every one of them. **Every device holding an engine package older than #2152 would have answered no
inference job.**

**Fix (this PR):** `RingExecutor::poll` sees `UNKNOWN_OP` on a hinted job, sets `NO_HINT` for the rest of the boot,
and submits the same job again without the hint (the prompt is still in the window slot). The hint changes only
the time, never the answer.

## Second run (agj2, 564befb4..): PASS

1. `[AP-MODEL]` model read in 25.8 s over 4,407 loop passes (longest 6.0 ms), stepped verify 784 ms over 185
   passes (longest 4.1 ms), admitted in place on worker core 1 in 240 ms.
2. `[AP-JOIN] PASS` OpenSession(6), one signature, one call to the node on worker core 1 that ran to a signed
   FINAL, 2 frames back, `Finished (1, 0, 5, 2)` (kind 1: verified by the harness), 181.2 s, longest loop pass
   4.2 ms; engine jobs 2 (the refused hinted one and the rerun). Owner object 926 B, `"outcome":"verified"`,
   model `heqk-engine::00b1d48869710cab`.
3. `[AP-GOLDJOB] PASS` **answer 586 B, byte-identical to the build host's 586 B**, FINAL hash and node signature
   check, shown answer decoded; cache hint dropped (the stored engine is older than the hint).
4. Replay record high-water 22 → 24, written to P0Replay and read back.
5. The image rebooted to the previous slot; the committed image came back (`[HBoot-AB] PASS`).

The job time (181 s, against 153 s for `[AP-GOLDEN]`) has no cache hint and no kept prompt prefix from an earlier
job: this was the boot's only inference. It is not a performance row.

## What is still open

- The stored engine on the bench is older than #2152; uploading the current engine package gives the hint back. Not
  done here (store package = signing, operator).
- `[AP-GOLDEN]` (the direct engine job, bench only) sets the hint without the fallback; with the old stored engine
  it would refuse too. `apgoldjob` does not run it.
