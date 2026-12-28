# ADR 0063 — Autonomous CI/CD: one deterministic gate spine, five lifecycle loops

> **Renumbered 2026-11-12 (operator decision): was ADR 0052.** Two ADRs carried 0052; [ADR 0052 Shield
> v2](0052-shield-v2-dns-protection-on-heqk.md) (2026-11-07, the earlier one) keeps 0052, and this record (2026-11-08)
> became 0063, the next free number (the 0058 first proposed in `docs/design/heqk-audit-2026-11-10.md` had been
> taken on 2026-11-10). Every reference that meant this record was updated in the same change (`tools/ci/**`,
> `.github/**`, `.gitignore`, `.gitleaks.toml`, the `publish = false` comments in the crate `Cargo.toml` files, one
> comment in `os/kernel/kernel/src/main.rs`, `docs/compliance/cra-matrix.md`, `docs/adr/README.md`). An older
> commit, issue or PR that says "ADR 0052" about the gate spine, the heal loop or G0–G6 / L1–L5 means this ADR.

**Status:** ✅ **Accepted by the operator 2026-12-13** — was 🟡 Proposed (2026-11-08). The heal loop (D5) had not
completed a live run at acceptance: a review that day found ten defects in it (fixed in PR #2332), and the
one-time setup plus a watched live run are still owed ([ADR 0084](0084-software-factory-and-lessons.md) F0).
*Original status text:* Proposed (2026-11-08) — operator review. Implementation landed on branch
`worktree-autonomous-cicd` (tools/ci/**, 5 new workflows, root dependabot) and was validated
locally (see *Evidence*); GitHub-side behaviour (autoheal issues/PRs, metal runner) activates
after merge + the one-time setup in `tools/ci/README.md`.
**Status reconciled 2026-11-12:** still 🟡 Proposed — no operator ratification is recorded
(`docs/design/heqk-audit-2026-11-10.md` §2: "gates run, never ratified"). The implementation is on main since
PR #738 (2026-11-08, `tools/ci/**`, `tools/ci/gates.sh`) and later extended (shipping flavour PR #1011,
shipping guard PR #1017). Ratification is an operator decision (renumber done 2026-11-12, above).
**Deciders:** verification-engineer (gate ladder), release-engineer (release/rings/signing
boundary), security-auditor (guard + workflow threat model), product-steward (this record),
operator (ratification; branch protection + secrets + bench runner — **Red, operator-run**).
**Relates to:** ADR 0011 (Product Cortex, C9 "AI proposes, gates enforce"), ADR 0012 (release
rings), ADR 0013 (lifecycle events), ADR 0020 (adversarial harness), ADR 0023 (enforcement
separation), ADR 0036 (reproducible/verifiable supply chain), ADR 0046 (key custody, secrets
gate), ADR 0047 (heqk everywhere — new capability in `os/`).

> **Thesis.** The gates decide; agents only propose. Every check is ONE script
> (`tools/ci/gates.sh`) that runs identically on a laptop and in Actions. Around it, five loops:
> **Gate** (every PR), **Heal** (every red run → rerun / draft fix-PR / human),
> **Watch** (nightly fresh-advisory + full ladder, dependabot), **Release** (tag → unsigned,
> attested candidate; signing stays offline), **Learn** (every result → the Cortex graph).

## Context — what was actually true on 2026-11-07

Audited before designing (not assumed):

| Finding | Consequence |
|---|---|
| Only **2** live workflows (`build-heqk`, `secrets-scan`); `gate-ladder.yml` parked in `legacy/linux-tier/ci-workflows/` by the merge | no unit tests, clippy, or supply-chain check on any live path |
| `os/kernel/.github/{dependabot.yml, workflows/validation-matrix.yml}` | **inert** — GitHub reads only the root `.github/`; the matrix workflow, if revived, pushed straight to `main` |
| No `cargo audit`/`cargo-deny`/`npm audit` anywhere | first scan found **RUSTSEC-2026-0387** (crypto-bigint 0.5.5 constant-time leaks) reaching the **device TLS signing key** via `p256 0.13` in `tlsprov` + `el0-tlshost` — and osv.dev did **not** report it (verified by a parallel session's scan) |
| heqk clippy never run | 231 findings + **12 deny-by-default errors**, so `-D warnings` is unusable |
| `tlsprov` host tests | **2/4 failed** under the README's own invocation — a process-global RNG raced across parallel tests (flaky, schedule-dependent) |
| 7 Rust lockfiles + 2 npm lockfiles across detached workspaces | nothing guaranteed a new workspace would ever be scanned |

The pattern: **protection that silently stops**. Nothing failed — it just wasn't wired.

## Decision

### D1 · One gate spine, one entrypoint
`tools/ci/gates.sh` owns the ladder `g0 → g1 → g2 → g3 → g4 → g4r → g6`; workflows are thin
wrappers. Results land in `out/ci/gate-results.json` (machine-readable, the input of D4/D7).
Locally a missing tool is a *skip*; under `CI_STRICT=1` (all CI) it is a *fail* — CI can never
go green by not running something.

**Added 2026-12-28.** A pull request runs the steps of g1 and g3 that its change can affect (`tools/ci/pr_scope.py`,
from the crates' `path` dependencies, a short table of folders, and every source that names a changed file; anything
unknown runs all). Every pull request had run 24 minutes of g1, 15 of them the Conductor's tests, whatever it changed.
Main, the nightly, a local run and the proposals of heal and the factory (`autofix/*`) still run everything, so a
wrong answer shows on main. The fuzzers get 10 s a target on a pull request and a merge,
and 60 s in the nightly. A closed pull request's checks are stopped (`pr-closed.yml`).

**Extended the same day**, because a change of brand pictures still booted the kernel in QEMU. The same script now also
decides for the QEMU gate and the fuzzers (`build-heqk.yml`, job `scope`), the supply-chain gate (g4: only when a
manifest or lock file changes; main and the nightly find new advisories), the tooling's own tests in g0, and the two
halves of g3 (Mission Control on sample data; Mission Control served by the kernel). g0's short checks always run. An
optional dependency of the kernel counts only for the builds that switch it on, read from the build scripts. A step
that gets no answer runs. Replayed on 349 failed g0 to g4 jobs of earlier pull requests, the rules drop 2 failed steps
that were not also red on an unrelated pull request within a day; neither was caused by its change. Method: the
dependency graph picks the checks of a change and main runs them all, as in
[Uber's changed-target calculation](https://www.uber.com/blog/how-we-halved-go-monorepo-ci-build-time),
[Wix's Bazel monorepo](https://www.wix.engineering/post/from-60-repos-to-one-how-wix-tackled-monorepo-migration-part-2)
and [`determinator`](https://docs.rs/determinator/) for Rust. Choosing tests by a trained model
([Meta](https://arxiv.org/pdf/1810.05286.pdf)) needs far more history than this repository has.

### D2 · G0 — "a gate that is not wired is not a gate"
`tools/ci/g0_wiring.py` fails on: a nested live `.github/` (W1); a workflow without top-level
`permissions`, with an unpinned action, with `pull_request_target`, or letting a PR reach a
self-hosted runner (W2); a workflow calling a missing script (W3); a live lockfile not in
`tools/ci/lockfiles.txt` (W4) or not covered by root dependabot (W5); a ladder gate not wired
into any workflow (W6); protected-path list not covering the gate machinery (W7). Plus
self-tests of all CI tooling and shellcheck — the gates are tested before they are trusted.

### D3 · Ratchets instead of big-bang strictness
Where the codebase is not yet clean, the gate is a **ratchet**, green on day one and only ever
stricter: `baselines/clippy.json` (per crate × lint, counts may only fall) and
`baselines/validate-phases.txt` (an implemented validate.sh phase may never be downgraded to
`plan` or deleted — the cheapest way to "fix" a red QEMU gate). Lowering a floor is a human PR.

### D4 · G4 — RustSec is the source of truth for Rust advisories
`cargo-deny` with one policy (`tools/ci/deny.toml`) over every lockfile: vulnerabilities and
yanked crates fatal; permissive licences only; crates.io only; every exception
carries a reason + re-review trigger. npm audit (prod, high+) and CycloneDX SBOMs (syft) per
lockfile. G4r: the shipped `prod` kernel must build bit-identically twice (ADR 0036 Rung 1).

### D5 · L2 Heal — deterministic triage, isolated autofix, guard, human merge
1. `heal/classify.py` (regex, no model) → `rerun` | `autofix` | `human`, with a stable failure
   **signature** (one issue, one attempt budget per signature).
2. `autofix` runs an agent (Claude Code headless by default; any command pluggable) in its own
   `git worktree` on `autofix/<sig>-aN`. It never commits/pushes; the harness does.
3. `heal/autofix_guard.py` rejects the diff if it touches a protected path (gates, workflows,
   deny/baselines, signing + keys, ADRs, governance), removes tests/asserts/PASS markers, adds a
   suppression, or is too large. The originally-red gate must re-run **green in that worktree**.
4. Only then: a **draft PR**. Merge is Red tier — always a human. Max 2 attempts/signature;
   per-attempt spend cap (`HEAL_MAX_BUDGET_USD`).
5. On GitHub (`autoheal.yml`, `workflow_run`): only trusted default-branch code executes; the
   failing run's logs are data; fork runs ignored; autofix only for push/schedule failures whose
   commit is verified reachable from the default branch (PR authors own their PRs).
6. **The adversarial boundary is privilege separation, not the guard.** An agent that may run
   `cargo`/`python3` can do anything its job can, so autofix is three jobs: `agent` (model key
   only, no write token, no persisted credentials → a patch), `regate` (no secrets; trusted guard
   copied out before the patch is applied; the red gate must pass), `propose` (write token; never
   executes agent code; re-guards; hooks off; draft PR). Locally `heal.py` mirrors this with an
   env allow-list, worktrees outside the repo, hooks off and a tamper snapshot. Every action in a
   privileged job is SHA-pinned (G0 W2b).

**Added 2026-12-28 (operator): a draft waits for a person, everything else merges by itself.** `auto-merge.yml` turns
GitHub's auto-merge on for every open pull request into main that is not a draft, workflow and ADR changes included. The
merge happens only when `ci-ok` passes. Heal and the factory still open drafts, so marking one ready is the person's
decision (the one exception stays ADR 0084 A1). To hold a pull request, make it a draft or turn its auto-merge off.

### D6 · L3 Watch / L4 Release / G6 Metal
`nightly.yml` re-runs the whole ladder on `main` against today's advisory DB (new CVE, unchanged
code), adds g2 unconditionally + g4r, and turns the validation-matrix refresh into a **PR** (never
a push to main). `release.yml`: tag → gates → `prod-mc` candidate + SBOM + SLSA provenance
attestation → **draft** release + signing checklist; heqk boot signing stays offline (ADR 0046
D4). `metal.yml`: self-hosted `cm5-bench` runner, nightly + dispatch, never from a PR; Gate-R
stays attended (dispatch input).

### D7 · L5 Learn
`cortex/ci_to_cortex.py` turns gate results and heal outcomes into schema-1 lifecycle events
(the same JSONL `hookprobe-evidence --ingest-lifecycle` already ingests); the dev-time hook now
also records `gates.sh`/`validate.sh`/`mc-e2e`/`heal.py` runs. Recurring signatures become
new-gate candidates: every new failure class gets a classifier rule + fixture test.

## Consequences
- **+** Silent un-wiring (the merge failure mode) is now a red G0. New detached workspaces must
  be registered or CI fails. A real device-crypto advisory was found and fixed on day one.
- **+** The heal loop removes triage toil without giving an agent the power to weaken a gate.
- **−** CI minutes rise (g3 boots QEMU + Chromium per PR; g4r doubles a release build nightly).
- **−** `autoheal` PRs opened with `GITHUB_TOKEN` don't trigger `ci.yml`; set `AUTOFIX_TOKEN`.
- **−** Regex classification will meet unknown failures — those go to a human (fail-safe), and
  each one is a prompt to add a rule.

## Evidence (local validation, fortress001, 2026-11-08 — GitHub-side runs pending merge)

| What | Result |
|---|---|
| g0 wiring meta-gate + CI-tooling self-tests + shellcheck | PASS — 7 workflows, 9 lockfiles, 0 problems; 40+ self-tests |
| Self-tests can fail (mutation check) | **18/18** injected regressions killed (guard, classifier, ratchets, W2b, C1/H2/M2/L1 fixes) |
| g1 clippy + phase ratchets, host tests | PASS — 231-finding floor, 91 impl-phase floor; tlsprov 5/5 (incl. RFC 6979 KAT), responder-sim, heqk-sign |
| g2 validate.sh (QEMU) | PASS — "all implemented phases GREEN" (475 s) |
| g3 mc-e2e incl. real browser over HTTPS (device ECDSA cert, TLS 1.3, X25519MLKEM768) | PASS with p256 0.14; alternating A/B vs p256 0.13: 4/4 vs 4/4, same TLS counters |
| g4 supply chain | PASS — cargo-deny 7/7 lockfiles, npm audit 2/2, SBOM completeness 9/9 |
| g4r reproducible shipped kernel | PASS — two clean `prod` builds, identical sha256 `a860f68c…8cb2` |
| Fresh-clone shipped build (`build-heqk` step) | PASS — firmware staged from the pinned package; `prod` + `prod-mc` compile |
| Heal drill (seeded real defect) | 4/4: transient→cleared, secret→human, budget→exhausted, honest→**proposed**, `#[ignore]`→**rejected**, ratchet-lowering→**rejected** |
| Heal drill with the **real Claude Code agent** | **proposed** — correct root cause (compressed SEC1 point breaks the 65-byte contract → provisioning publishes nothing), 1-line fix, no test touched, trusted guard PASS, g1 re-ran green in isolation; a human merges |
| mc-e2e after the SSE slot fix | 4/4 PASS, all 8 HTTPS slots recycled; validate.sh all phases green |
| Independent adversarial review | 8 findings (1 Critical, 2 High, 4 Medium, 2 Low) — all fixed + regression-tested |

**Defects found and fixed by the new gates on day one:** RUSTSEC-2026-0387 on the device TLS key
path; flaky tlsprov tests (shared global RNG); 12 clippy deny-level errors blocking any lint run;
inert nested `.github/`; the shipped flavours unbuildable from a fresh checkout (gitignored
firmware); an SBOM loop silently scanning 1 of 9 lockfiles (stdin swallowed — now completeness-
checked); HTTPS slots held after a browser closed an SSE stream (mc-e2e slot assertion race).

**Incident (own tooling, contained the same hour):** a repo-root depth bug in `drill.sh` made its
private clone fail, so its git commands fell through to the operator's repository — one stray
commit (folded back) and `git remote remove origin` on the shared config (origin, refs and the
main / fix/ci-qemu-timeout upstreams restored; `feat/shield-v2`'s prior upstream, if any, could
not be reconstructed). Defences: drill dir outside the repo, uniquely-named clone remote,
own-clone check before every git write — pinned by a test. Lesson recorded: *any automation that
runs git must prove where it is before it writes.*
