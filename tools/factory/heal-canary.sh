#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# =============================================================================
# tools/factory/heal-canary.sh — the controlled heal failure drill (phase 15; docs/factory/live-proofs.md).
#
# Operator-run. Makes a disposable branch canary/heal-<date> from origin/main with ONE deliberately failing,
# non-production check: an integration test of the host-only responder simulator (never shipped) whose helper has
# a one-character defect. Pushes the branch and dispatches ci.yml on it. The test fails g1 as a cargo test
# (`test result: FAILED`), which tools/ci/heal/classify.py routes to `autofix` (test_failure); the fix is in an
# unprotected file and changes no assertion, so the autofix guard would let a correct repair through.
#
# main is never touched: the branch is made in a temporary worktree, and nothing is merged.
#
#   tools/factory/heal-canary.sh [--date YYYYMMDD] [--yes] [--dry-run]    plan, confirm, push, dispatch
#   tools/factory/heal-canary.sh --cleanup [--date YYYYMMDD] [--yes]      delete the branch; list what is left
#
# autoheal.yml heals this branch only while the repository variable FACTORY_HEAL_CANARY is `on` (set it first:
# gh variable set FACTORY_HEAL_CANARY --body on; delete it afterwards), and only because the branch is exactly
# origin/main plus the one commit this script makes (triage_run.py canary_decision checks it). With the variable
# unset autoheal records the failure and its signature, then stops: steps 1-2 of the drill's ten.
# docs/factory/live-proofs.md, "Phase 15".
#
# Writes: one branch on the remote, one workflow dispatch (gh workflow run). No model is started by this script;
# autoheal starts one only while FACTORY_HEAL_CANARY is on (and the kill switch FACTORY_AGENTS=off still stops it).
# =============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DATE="$(date -u +%Y%m%d)"
YES=0
DRY=0
CLEANUP=0
REMOTE=origin
TEST_REL="onboarding/enrollment/responder-sim/tests/heal_canary.rs"
CASE_REL="tools/factory/eval/heal_case/heal_canary.rs"   # its bytes; heal_case/case.json names TEST_REL as subject

while [ $# -gt 0 ]; do
  case "$1" in
    --date) DATE="${2:?--date needs YYYYMMDD}"; shift 2 ;;
    --yes) YES=1; shift ;;
    --dry-run) DRY=1; shift ;;
    --cleanup) CLEANUP=1; shift ;;
    -h|--help) sed -n '3,26p' "$0"; exit 0 ;;
    *) echo "heal-canary: unknown argument $1" >&2; exit 2 ;;
  esac
done
case "$DATE" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;; *) echo "heal-canary: --date must be YYYYMMDD" >&2; exit 2 ;; esac
BRANCH="canary/heal-$DATE"

confirm() {
  [ "$YES" = 1 ] && return 0
  printf '%s [y/N] ' "$1"
  read -r ans
  case "$ans" in y|Y|yes) return 0 ;; *) echo "not done"; exit 1 ;; esac
}

if [ "$CLEANUP" = 1 ]; then
  echo "heal-canary cleanup: delete $REMOTE/$BRANCH (and any local branch of that name)."
  confirm "Delete the branch?"
  git -C "$ROOT" push "$REMOTE" --delete "$BRANCH" || echo "  (no remote branch $BRANCH)"
  git -C "$ROOT" branch -D "$BRANCH" 2>/dev/null || true
  echo "Left for a person to close (read-only listing):"
  gh pr list --state open --search "head:autofix/ $BRANCH" --json number,title,headRefName \
    -q '.[] | "  PR #\(.number) \(.headRefName): \(.title)"' || true
  gh issue list --state open --label ci-autoheal --search "heal_canary" --json number,title \
    -q '.[] | "  issue #\(.number): \(.title)"' || true
  exit 0
fi

cat <<EOF
heal-canary: the controlled heal failure drill (phase 15)

  1. git fetch $REMOTE main; a temporary worktree at $REMOTE/main (your checkout is not touched)
  2. add $TEST_REL
     (a host-only test of the responder simulator, never shipped; its helper adds with wrapping_sub)
  3. commit "test(canary): deliberately failing heal canary ($DATE)" and push it as $REMOTE/$BRANCH
  4. open a DRAFT pull request "[DO NOT MERGE] heal canary $DATE" from $BRANCH (GitHub never merges a draft;
     if it cannot be opened, the branch is deleted and nothing is dispatched)
  5. gh workflow run ci.yml --ref $BRANCH        (g1 fails: test result: FAILED -> test_failure -> autofix)
  6. autoheal.yml triages the failed run. It heals it (agent, judge, regate, review, a DRAFT PR against $BRANCH)
     only while vars.FACTORY_HEAL_CANARY is 'on'; otherwise it stops after recording the signature.
     See docs/factory/live-proofs.md, "Phase 15", for the eleven steps.

  Cleanup afterwards: tools/factory/heal-canary.sh --cleanup --date $DATE
                      gh variable delete FACTORY_HEAL_CANARY
EOF
[ "$DRY" = 1 ] && { echo "(dry run: nothing done)"; exit 0; }
confirm "Push $BRANCH and dispatch ci.yml on it?"

if git -C "$ROOT" ls-remote --exit-code --heads "$REMOTE" "$BRANCH" >/dev/null 2>&1; then
  echo "heal-canary: $REMOTE/$BRANCH already exists; clean it up first (--cleanup --date $DATE)" >&2
  exit 1
fi
git -C "$ROOT" fetch -q "$REMOTE" main
WT="$(mktemp -d "${TMPDIR:-/tmp}/heal-canary-XXXXXX")"
trap 'git -C "$ROOT" worktree remove --force "$WT" >/dev/null 2>&1 || rm -rf "$WT"' EXIT
git -C "$ROOT" worktree add -q --detach "$WT" "$REMOTE/main"
mkdir -p "$WT/$(dirname "$TEST_REL")"
# The seeded case is the heal evaluation fixture's (tools/factory/eval/heal_case/): the bytes it recognises as the
# known failure, so the fixture judges the heal of this branch (docs/factory/README.md, "The heal evaluation fixture").
cp "$WT/$CASE_REL" "$WT/$TEST_REL"   # from origin/main, the fixture that will judge it
git -C "$WT" add "$TEST_REL"
git -C "$WT" -c core.hooksPath=/dev/null commit -q -m "test(canary): deliberately failing heal canary ($DATE)" \
  -m "Disposable branch for the controlled heal drill (docs/factory/live-proofs.md, phase 15). Never merge."
git -C "$WT" -c core.hooksPath=/dev/null push -q "$REMOTE" "HEAD:refs/heads/$BRANCH"
# A DRAFT pull request from the branch, opened at once: GitHub's "Compare & pull request" banner offered the branch,
# and twice (#2605, #2620, 2026-12-17) a pull request from it reached main within seconds, putting the failing test
# on main. GitHub never merges a draft, whatever the bypass rights, until a person first marks it ready for review.
# If the draft cannot be opened, the branch is deleted and nothing is dispatched.
if ! PR_URL="$(gh pr create --draft --base main --head "$BRANCH" \
      --title "[DO NOT MERGE] heal canary $DATE (phase 15 drill, deliberately failing test)" \
      --body "A disposable branch for the controlled heal drill (docs/factory/live-proofs.md, phase 15). It adds a deliberately failing host test. **Never mark this ready and never merge it:** it would put the failing test on main. It is closed when the drill's clean-up deletes the branch (tools/factory/heal-canary.sh --cleanup --date $DATE).")"; then
  echo "heal-canary: could not open the guarding draft pull request; deleting $BRANCH, nothing dispatched" >&2
  git -C "$ROOT" push -q "$REMOTE" --delete "$BRANCH" || true
  exit 1
fi
echo "guard:   draft pull request $PR_URL (never merge it)"
gh workflow run ci.yml --ref "$BRANCH"
echo "pushed $BRANCH and dispatched ci.yml on it."
echo "watch:   gh run list --workflow ci.yml --branch $BRANCH; then gh run list --workflow autoheal.yml"
echo "cleanup: tools/factory/heal-canary.sh --cleanup --date $DATE"
