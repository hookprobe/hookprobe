#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# =============================================================================
# tools/factory/drill.sh — local drill of .github/workflows/factory.yml (ADR 0084, lesson 0003).
#
# Runs the workflow's own `run:` scripts, job by job, for one `issues: labeled` event:
#   claim → agent → judge → regate → review → propose → record
# in scratch clones under a temporary directory, against a local bare repository. `gh`, `npm` and the
# model are stand-ins on PATH. No model is started, nothing leaves the machine, and the operator's
# checkout, branches and remotes are not touched (the fixture is built by copying files, not by cloning).
#
#   tools/factory/drill.sh                 every scenario
#   tools/factory/drill.sh success manual  named scenarios
#   tools/factory/drill.sh --list          the scenario names
#   tools/factory/drill.sh --keep --verbose blocked-overlap    keep the directory, print every step's output
#
# Exit 0 = every scenario ended in the state it must, with the one record comment it must.
# What this shows and what it cannot: docs/factory/README.md, "The drill".
# =============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec python3 -I "$ROOT/tools/factory/drill.py" "$@"
