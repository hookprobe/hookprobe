# tools/ci — the HookProbe gate spine and heal loop (ADR 0063)

One deterministic gate ladder, run **identically** on a developer box and in GitHub Actions,
plus an autonomous loop that turns red runs into reruns, draft fix-PRs, or human escalations.
**AI proposes, the gates enforce** (ADR 0011 C9): no model ever decides whether a gate passes.

```
             ┌──────────── deterministic GATE SPINE  (tools/ci/gates.sh) ────────────┐
             │ g0 wiring+hygiene → g1 static/unit → g2 QEMU → g3 MC e2e → g4 supply   │
             │ chain → g4r reproducible → g6 metal (self-hosted CM5)                  │
             └───────────────────────────────────────────────────────────────────────┘
   L1 GATE          L2 HEAL               L3 WATCH            L4 RELEASE        L5 LEARN
  ci.yml          autoheal.yml          nightly.yml          release.yml       gate+heal events
  every PR        on any red run        + dependabot.yml     on v* tag         → Cortex graph
                                         + metal.yml
```

## Run it

```bash
tools/ci/gates.sh --list           # the ladder
tools/ci/gates.sh pr               # g0 g1 g4          (what every PR must pass)
tools/ci/gates.sh full             # g0 g1 g2 g3 g4    (everything QEMU can prove)
tools/ci/gates.sh nightly          # full + g4r        (+ reproducible build)
tools/ci/gates.sh g3               # one gate
```

Results: `out/ci/gate-results.json` + `out/ci/logs/<gate>.log` (+ `out/ci/sbom/`, `repro.json`).
Locally a missing tool is a **skip**; under `CI_STRICT=1` (always in CI) it is a **fail**.

| gate | proves | tools |
|---|---|---|
| g0 | CI is actually wired (W1–W7), CI tooling self-tests, shellcheck | python3 + PyYAML, shellcheck |
| g1 | clippy ratchet (no new findings), validate.sh phase ratchet (no impl phase lost), host unit tests (tlsprov, responder-sim, heqk-sign) | nightly + stable Rust, clippy |
| g2 | heqk boots in QEMU and every implemented phase PASSes (`os/kernel/validate.sh`) | qemu-system-aarch64 |
| g3 | heqk serves Mission Control end to end, incl. the real-browser HTTPS leg (device ECDSA key + X25519MLKEM768) | qemu, mtools, node, Playwright |
| g4 | no known-vulnerable / yanked crate (RustSec via cargo-deny, `deny.toml`), licences + sources policy, npm audit (high+), CycloneDX SBOMs | cargo-deny, npm, syft |
| g4r | the shipped `prod` kernel builds bit-for-bit identically twice (ADR 0036 (retired 2026-11-12, no successor; R1 gate now in 0063) R1) | nightly Rust |
| g6 | `mc-e2e-metal.sh` on the CM5 bench (self-hosted runner, never from a PR) | bench |

### Ratchets (why the gates are green on day one and only get stricter)
- `baselines/clippy.json` — heqk had 231 clippy findings when the gate landed. A PR may not add one
  (per crate × lint); when it removes some, `clippy_ratchet.py --update` locks the lower floor in.
- `baselines/validate-phases.txt` — the 91 implemented validate.sh phases. Flipping one to `plan`
  or deleting its row is the cheapest way to "fix" a red QEMU gate — the ratchet forbids it.
  New phases: `phase_ratchet.py --update`.

## The heal loop

```bash
tools/ci/heal/heal.py                       # run the PR gates, heal what's red (agent: claude if installed)
tools/ci/heal/heal.py --gates g1 --agent none          # classify + render the agent prompt only
tools/ci/heal/heal.py --results out/ci/gate-results.json   # heal an existing run
tools/ci/heal/heal.py --push                # also push autofix/* + open a DRAFT PR
python3 tools/ci/heal/classify.py out/ci/gate-results.json # just classify
```

1. **classify.py**: deterministic regex rules → `rerun` (infra, QEMU-on-TCG budget) · `autofix`
   (build/test/e2e/QEMU regression, reachable vulnerable dependency, new clippy/shellcheck finding)
   · `human` (leaked secret → rotate, licence/policy, CI wiring, downgraded phase, unknown).
2. **autofix** happens in an isolated `git worktree` on `autofix/<signature>-aN`. The agent gets
   `prompt.md` (evidence, rules, protected paths). It may not commit; the harness does.
3. **autofix_guard.py** rejects the diff if it touches `protected-paths.txt` (gates, workflows,
   deny/baselines, every script `gates.sh` runs, the Mission Control UI specs and unit tests g3 runs
   (ADR 0084 D7), signing + keys, ADRs), removes tests/asserts/PASS
   markers, adds an assertion that cannot fail (`assert True`, `assert_eq!(x, x)`), adds a suppression
   (`#[ignore]`, `#[allow]`, `|| true`, `continue-on-error`, …), or is too big to review. An assertion
   it merely *edited* is printed as a `FLAG` line and carried into the draft PR body for the reviewer.
4. The originally red gate must re-run **green in that worktree**. Only then is it `proposed`.
5. A human merges. Always. Max 2 attempts per signature; `HEAL_MAX_BUDGET_USD` caps spend. An attempt
   is one run in which a model was started: a dry run (`--agent none`), a missing model key or a gate
   that is already green spends none.

On GitHub, `autoheal.yml` runs `triage_run.py` on every failed `ci`/`nightly`/`build-heqk`/
`secrets-scan` run: one deduplicated issue per failure signature, a single rerun for transient
failures (triage is never queued behind another run; only the agent job is serialised, per signature),
and (only for code verified to be on the default branch, with `secrets.ANTHROPIC_API_KEY`, and only
when the failed job maps by name to a gate the loop can re-run, `g0`–`g4r`) an autofix **split by privilege** — the adversarial boundary, since
an agent that can run `cargo`/`python3` can do anything its job can:

| job | executes agent code? | holds |
|---|---|---|
| `agent` | yes (model + its tools) | the model credentials only (the API key, the optional gateway token) — no write token, no persisted git credentials |
| `regate` | yes (build.rs, tests) | **nothing** — applies the patch, trusted guard, red gate must pass |
| `review` | **no** (reads the patch as text) | the model credentials only, exactly as `factory.yml`'s review job — the independent review (ADR 0084 D2, P1) |
| `propose` | **no** | write token — only after the review's `no-objection`: re-guards from a clean checkout, pushes `autofix/*`, DRAFT PR |

The `review` job (built, not yet seen live) is the factory's reviewer on a heal patch: `tools/factory/run.py
heal-review` gives a second model, with no tools and one turn, the failure being fixed (gate, signature, the
failed run's log excerpt from triage's `decisions.json`, fenced as untrusted), the guard's rules, whether the
patch touches `os/kernel/` (ADR 0084 D5: then the kernel owner must review it) and the patch, and parses the same
`refuse` / `no-objection` contract. It refuses a fix that turns the gate green by weakening a test or a check,
disabling a gate, or editing outside the failure's cause. A refusal ends the run `review_rejected`: nothing is
pushed, and the attempt still counts. The draft PR carries the reviewer's notes (defused) and, for a kernel
patch, the D5 line written from the applied change itself. A heal attempt with no reported cost now counts at
$5 plus `FACTORY_REVIEW_BUDGET_USD` (default $1) against the monthly dollar cap; the attempt comment's cost line
is the agent's and the review's reported costs summed, or `unreported` if either is unknown.
`tools/ci/heal/drill.sh` drives `heal.py` directly and does not run the workflow jobs, so it does not exercise
the review; `trace_drill.py` does (`review-rejects`).

**Already proposed** (ADR 0084 P1, built 2026-12-14, not yet seen live). Before any model starts, triage reads
the open pull requests (the triage job gained `pull-requests: read`, nothing else) and looks for a heal of the
same failure signature: a branch of this repository named `autofix/<signature>-r<run id>`, the name the
`propose` job gives every heal branch (a fork's branch, or one that only starts the same way, does not count).
If one is open, triage writes `proposal_ok=false` and `open_pr=<n>`, comments the reason on the tracking issue
(no attempt marker), and the `agent` job does not start: the run ends `already_proposed` ("an open heal
proposal for this signature exists: #N"), the trace's `run.blocked` has `route: already_proposed`, `stopped_at:
triage` and `open_pr`, and no attempt is spent. A list that cannot be read is a refusal too (fail closed; the run
ends `escalated` and says why). The path overlap of a heal cannot be checked that early (a heal declares no
paths), so the late check in `propose` against open `factory/*` pull requests stays. `trace_drill.py
already-proposed` runs it with stand-ins.

Set `secrets.AUTOFIX_TOKEN` (GitHub App / fine-grained PAT) so the draft PR's own `ci.yml` runs
(PRs opened with `GITHUB_TOKEN` do not trigger workflows). Use a dedicated, spend-limited model key.

Every heal run leaves a trace ([ADR 0085](../../docs/adr/0085-factory-trace-contract.md) step T3, built, not
yet seen live): each autoheal job writes its events with `tools/factory/trace.py --kind heal` (triage_run.py and
heal.py through `--trace`) and uploads `heal-trace-<job>`; `record`, which now runs whenever triage ran, merges and
checks them with `heal/heal_trace.py record`, publishes `heal-trace` (90 days) and states the head digest in the
attempt comment (`<!-- heal-trace sha256:… -->`) and in its job summary. No job gained a secret or a permission for
it, and no trace step can fail a job. `python3 -I tools/ci/heal/trace_drill.py` (about a minute; no model, no
network) runs the workflow's own scripts with stand-ins and checks the published trace; the `review` job's
`review.ended` names the patch digest it judged, with the verdict and `touches_kernel`.

### Issue-driven factory runs (ADR 0084)
`factory.yml` generalises the same three-job split to work that starts from an issue labelled `factory:<type>`
(first type: `docs-fix`). The harness is `tools/factory/run.py`; the task types are data in
`tools/factory/types/`, checked by g0 (`run.py types check`). It reuses `autofix_guard.py` and
`protected-paths.txt` unchanged and adds a per-type path scope. How to run one, the four end states and the
caps: [`docs/factory/README.md`](../../docs/factory/README.md). Not yet run live.
`factory-cleanup.yml` (ADR 0084 D8, not yet run live) is the weekly finder of the `cleanup` type: it runs
`tools/factory/find.py` (no model) and files at most one issue, with no label; a person adds `factory:cleanup`. It
holds `GITHUB_TOKEN` with `contents: read` and `issues: write` only; g0 W6 checks that it stays wired.
`factory-watch.yml` (ADR 0084 A5) looks once a week whether approved films still show what is there and which faults
the tests of `os/apps` and `os/rf` do not notice (`tools/factory/watch.py`, no model), and files at most one issue, with no label.
`factory-archive.yml` (ADR 0085 A1.1/A1.3, built 2026-12-15, not yet run live) collects the week's factory and heal
traces read-only (`tools/factory/archive.py`) and opens one pull request under `docs/factory/traces/archive/`,
never auto-merged; only its `propose` job holds `AUTOFIX_TOKEN`. g0 W6 checks that it stays wired.

### Fire drill — prove the heal loop end to end
```bash
tools/ci/heal/drill.sh            # triage + honest + cheat-ignore + cheat-protected
tools/ci/heal/drill.sh claude     # + the real Claude Code agent fixing a seeded defect (costs $)
```
Seeds a real defect (tlsprov publishes a compressed point) in a private clone under `$TMPDIR`
and checks every verdict: transient → `transient_cleared`, leaked secret → `escalated_to_human`,
spent budget → `budget_exhausted`, honest fix → `proposed`, `#[ignore]` / ratchet-lowering
"fixes" → `rejected_by_guard`. It can never write to the operator's repository (incident
2026-11-08: clone outside the repo, uniquely named remote, own-clone check before every write).

## Shipped-flavour firmware
`prod` / `prod-mc` embed the licensed CYW43455 Wi-Fi firmware, which is gitignored.
`tools/ci/stage-firmware.sh` fetches the RPi firmware-nonfree 20260519 package, verifies the
`.deb` **and** the extracted `.bin` against pinned sha256s (7.45.265, the metal-proven blob), and
runs `os/kernel/cm5-boot/stage-wifi-firmware.sh`. `repro.sh`, `release.yml` and `build-heqk.yml`
call it; it is a no-op when the pinned blob is already staged.

## Adding things
- **New lockfile / detached workspace** → add it to `lockfiles.txt` **and** `.github/dependabot.yml`
  (G0 W4/W5 fail until you do).
- **New gate** → add `gate_<id>` to `gates.sh`, wire it in a workflow, add its regex to
  `g0_wiring.py` `REQUIRED_WIRING` (W6), add a classifier rule + fixture test.
- **A dependency exception** (`deny.toml` ignore / licence) → a human PR with a reason and a
  re-review trigger. It is a protected path, never an autofix.

## One-time GitHub setup (operator)
1. Branch protection on `main`: require **`ci-ok`**, `heqk QEMU gate`, and the secrets-scan jobs.
2. Secrets: `ANTHROPIC_API_KEY` (dedicated, spend-limited; enables autofix and factory runs), optionally `AUTOFIX_TOKEN`.
   Optional variables for factory runs: `FACTORY_MAX_RUNS_PER_MONTH` (default 20), `FACTORY_MAX_BUDGET_USD` (default 3).
   Without an Anthropic key, both loops can instead reach a **free** model through a gateway: the secret
   `FACTORY_GATEWAY_TOKEN` (`gh secret set FACTORY_GATEWAY_TOKEN`, which prompts for the value) and the variables
   `FACTORY_MODEL_BASE_URL` and `FACTORY_MODEL`. The host is allow-listed and the model must end with `:free`
   (`tools/factory/gateway.py`); neither vendor supports non-Claude models, and cost is recorded as 0. Commands, limits
   and how to switch back: [`docs/factory/README.md`](../../docs/factory/README.md), "Running on a gateway".
3. Register the bench host as a self-hosted runner labelled `cm5-bench` with `HEQK_METAL=1`, in a
   runner group restricted to `.github/workflows/metal.yml@refs/heads/main`; create the
   `metal-bench` environment with a required reviewer. Then set the repository variable
   `METAL_BENCH_RUNNER=true` (`gh variable set METAL_BENCH_RUNNER --body true`); without it
   `metal.yml` is skipped rather than queueing for a runner that does not exist.
4. A tag ruleset protecting `v*` (only maintainers may create release tags).
5. Optional: an ARM64 gate runner (an Apple Silicon Mac in an aarch64 Ubuntu VM) for `arm-gates.yml`, which runs g0 g1 g2 on
   main pushes and g4r nightly, never on PRs. Setup and the local gate box: [`runner/README.md`](runner/README.md).
   Enable it with `gh variable set ARM_GATES_RUNNER --body true`.
