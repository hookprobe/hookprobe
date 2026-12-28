#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# tests/ui/pictures.sh — which pages of Mission Control look different from the base commit? (gate g3)
#
#   os/mission-control/tests/ui/pictures.sh [BASE]     BASE: a commit; default the pull request's base, or main
#
# It builds the base in a temporary folder, pictures every page of both builds at 1440 and 390 px and writes what
# changed to out/ci/pictures (in CI also to the job summary). A record, not a gate: a page may well be meant to
# change, so it always exits 0 and says when it could not compare.
set -uo pipefail
UI="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ROOT="$(cd "$UI/../.." && pwd)"; cd "$ROOT" || exit 0
PW_DIR="${PW_DIR:-$ROOT/os/kernel/tools/mc-e2e/node_modules}"
OUT="${CI_OUT:-$ROOT/out/ci}/pictures"
not() { echo "  [pictures] not compared: $1"; [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "Mission Control pictures: not compared, $1." >> "$GITHUB_STEP_SUMMARY"; exit 0; }

BASE="${1:-}"
if [ -z "$BASE" ] && [ -n "${GITHUB_BASE_REF:-}" ]; then      # CI checks out the merge commit: its first parent is the base
  git fetch -q --depth=2 origin "$(git rev-parse HEAD)" 2>/dev/null
  BASE="HEAD^1"
elif [ -z "$BASE" ]; then
  [ -z "${CI:-}" ] || not "this is not a pull request"
  BASE="$(git merge-base origin/main HEAD 2>/dev/null)"
fi
BASE="$(git rev-parse -q --verify "$BASE^{commit}")" || not "the base commit is not here"
DRAWN=(os/mission-control/src os/mission-control/public os/mission-control/astro.config.mjs os/mission-control/package-lock.json brand/dist)
git diff --quiet "$BASE" -- "${DRAWN[@]}" && { echo "  [pictures] nothing that draws a page changed since ${BASE:0:9}"; exit 0; }
[ -d "$PW_DIR/playwright" ] || not "Playwright is not installed"
[ -f "$UI/dist/index.html" ] || not "Mission Control is not built"

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
git archive "$BASE" os/mission-control brand | tar -x -C "$TMP" || not "the base commit could not be read"
WAS="$TMP/os/mission-control"
if cmp -s "$WAS/package-lock.json" "$UI/package-lock.json" && [ -d "$UI/node_modules" ]; then ln -s "$UI/node_modules" "$WAS/node_modules"
else (cd "$WAS" && npm ci --no-audit --no-fund >/dev/null 2>&1) || not "the packages of the base did not install"; fi
(cd "$WAS" && PUBLIC_API_BASE='' npm run build > "$TMP/build.log" 2>&1) || { tail -5 "$TMP/build.log"; not "the base does not build"; }
node "$UI/tests/ui/pictures.mjs" "$PW_DIR" "$WAS/dist" "$UI/dist" "$OUT" || not "the browser stopped"
exit 0
