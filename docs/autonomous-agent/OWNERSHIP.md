# Ownership, protected paths and task registry

Established 2026-11-17 from repository evidence before any change was made.

## 1. Kernel boundary — read-only, owned by homepods

| Evidence | Finding |
|---|---|
| `git log -200 -- os/kernel` | 200/200 commits by the `homepods` GitHub account (also signs as "Andrei Toma", same noreply id `3350272+homepods`) |
| CLAUDE.md, layout | `os/kernel/` is "ONE self-contained nightly no_std Cargo workspace (never split it)" |
| `.gitmodules` | None exists |
| `.github/CODEOWNERS` | The brand files only (ADR 0091). Everywhere else ownership is by convention, not enforced by GitHub |

> **Scoped exception (operator decision 2026-12-13, ADR 0084 D5):** the CI **gate-heal** loop (ADR 0063 L2) may
> draft a kernel patch for a failing gate and open it as a **draft** pull request, which the kernel owner reviews and
> merges. It never touches the trust root, signing, keys or release identity (`tools/ci/heal/protected-paths.txt`).
> This exception covers gate-heal only; the rule below is unchanged for this agent and every other one.

**The agent never modifies, refactors, reverts or commits anything under `os/kernel/**`**,
including kernel tests, build config, `boot-abi`, `hboot`, `hal/src/release.rs` and
`os/kernel/tools/`. It reads the kernel to learn its interfaces (HTTP API served to Mission
Control, upload bundle formats, IPC) and files any kernel need in
[HOMEPODS_HANDOFF.md](HOMEPODS_HANDOFF.md).

## 2. Protected paths — never changed by the agent

Canonical list: `tools/ci/heal/protected-paths.txt` (ADR 0063 L2, enforced by
`tools/ci/heal/autofix_guard.py`). The agent applies it to all of its own work, not only to
autofix, plus the kernel tree:

| Group | Paths |
|---|---|
| Kernel (owner: homepods) | `os/kernel/**` |
| Gate machinery | `.github/`, `tools/ci/`, `tools/build/git-hooks/`, `os/kernel/validate.sh`, `os/kernel/tools/` |
| Build-time code and lint config | `*build.rs`, `*/.cargo/*`, `.cargo/*`, `*clippy.toml`, `*rust-toolchain*`, `.gitattributes`, `*/.gitattributes` |
| Secret and supply-chain policy | `.gitleaks.toml` |
| Signing, keys, trust anchors (Red tier) | `os/build/heqk-sign/`, `os/build/make-cm5-heqk-image.sh`, `os/build/make-cm5-heqk-disk.sh`, `os/kernel/hboot/src/attest_keys.rs` |
| Governance | `docs/adr/`, `LICENSE`, `LICENSING.md`, `SECURITY.md`, `CLAUDE.md`, `.claude/` |
| Frozen | `legacy/**` (bug and security fixes only, ADR 0047; agent treats as read-only unless asked) |

When ownership of a path is unclear, the agent treats it as protected and asks.

The agent's own guard: before every commit, run
`python3 tools/ci/heal/autofix_guard.py --base origin/main` from the worktree. A1 (protected
path), A2 (tests removed), A3 (suppression added) or A6 (PASS marker edited) blocks the commit.

## 3. Governance tiers (CLAUDE.md, Cortex contract C9)

| Tier | Covers | Agent may |
|---|---|---|
| Green | docs, analysis | do autonomously |
| Amber | code, ADR, roadmap changes | prepare on an isolated branch; operator reviews |
| Red | commits, releases, flashing, merging | **only with operator approval** |

> **Operator decision (2026-11-17):** the agent may commit and push to its own non-`main`
> branches and open draft PRs. It never pushes to `main`, never merges, never force-pushes; the
> operator reviews and merges. Releases, signing and flashing stay Red (operator only).

## 4. Writable scope for the agent

Everything not listed above. In practice: `os/mission-control/**` (except files another
session is changing, see §5), `onboarding/**` (same caveat), `tools/{flash,diagnostics}/`,
`appliance/**`, `docs/**` except `docs/adr/`, `os/{drivers,networking,security,provisioning}/`
index READMEs, `assets/**`.

## 5. Task ownership registry (retired 2026-12-15)

Retired by the operator (ADR 0084, decision D8 of 2026-12-15). Its hand-kept table was last current in
November 2026; it is in git history. Factory runs are governed by the overlap checks (an open `factory/*` or
`autofix/*` pull request touching the same file blocks a run, at the claim and before a push; see
`docs/factory/README.md`, "Path overlap"). People and sessions coordinate through pull requests.

## 6. Working-copy rules

- The main checkout `~/Documents/hookprobe` belongs to the other session. This agent never
  checks out, stashes or commits there.
- Agent worktrees live in `~/Documents/hookprobe-worktrees/<task>`, one per branch.
- Prove location (`git rev-parse --show-toplevel`, branch) before every git write.
