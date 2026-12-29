#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""L2 heal loop (ADR 0063): a test that fails and then passes on the same commit is unsteady. Say so, once per test.

The heal loop re-runs a failed gate before it starts a model. When the gate passes there is nothing to repair, and the
failure's issue is closed. Without this step nobody learns that the test cannot be trusted: it fails again a day later,
costs every pull request a run, and is "nothing to fix" once more.

    unsteady.py --repo owner/name --issue N --run-url URL [--dry-run]

It reads the tracking issue that triage wrote (its body and comments by the workflow's own account only), takes the names
of the failed tests from it, and opens one issue per test with the label `unsteady-test`, or adds to the one there is and
opens it again. It starts no model and changes no code. A failure on a pull request is not looked at: its log comes from
code that is not merged.

Names come from a log, so they are DATA: only the narrow forms below are taken, never executed, and at most MOST tests.
"""
import argparse
import json
import re
import subprocess
import sys

LABEL = "unsteady-test"
MOST = 3
BOTS = {"github-actions", "github-actions[bot]", "app/github-actions"}
CLOSED = "passed when the heal loop re-ran it"
FORMS = (
    re.compile(r"^thread '(?P<test>[A-Za-z_][\w:]{2,119})' \([^)]{1,20}\) panicked at (?P<place>[\w./-]{1,160}\.rs):\d", re.M),
    re.compile(r"^(?:FAIL|ERROR): (?P<test>test_\w{1,115}) \((?P<place>[\w.]{1,160})\)", re.M),
)
RUN = re.compile(r"^- run: (https://github\.com/[\w./-]{1,200})$", re.M)


def occurrences(issue: dict) -> list:
    """The texts of the failure since it was last found to be nothing, the oldest first."""
    texts = [issue.get("body") or ""] if (issue.get("author") or {}).get("login") in BOTS else []
    for c in issue.get("comments") or []:
        if (c.get("author") or {}).get("login") in BOTS:
            body = c.get("body") or ""
            texts = [] if CLOSED in body else [*texts, body]
    return texts


def tests(texts: list) -> dict:
    """{(test, place): the runs it failed in}, the ones that failed most often first, at most MOST."""
    found = {}
    for t in texts:
        run = RUN.search(t)
        for form in FORMS:
            for m in form.finditer(t):
                if m["test"] != "main":
                    runs = found.setdefault((m["test"], m["place"]), [])
                    if run and run[1] not in runs:
                        runs.append(run[1])
    return dict(sorted(found.items(), key=lambda x: (-len(x[1]), x[0]))[:MOST])


def title(test: str) -> str:
    return f"[unsteady test] {test}"


def body(test: str, place: str, runs: list, issue: int, run_url: str) -> str:
    return "\n".join([
        f"`{test}` (`{place}`) failed on the default branch and passed on the same commit when the heal loop ran it again.",
        "Nothing in the code changed in between, so the test, or what it tests, depends on time, order or load.", "",
        "- failed in:", *(f"  - {r}" for r in runs or ["(not recorded)"]), f"- passed in: {run_url}", f"- failure: #{issue}", "",
        "_Noted by tools/ci/heal/unsteady.py (ADR 0063). It opens this issue again when it happens again._"])


def gh(*args):
    p = subprocess.run(["gh", *args], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:3])}: {p.stderr.strip()[:300]}")
    return p.stdout


def note(repo: str, number: int, run_url: str, call=gh) -> list:
    """What was done, one line for each test."""
    issue = json.loads(call("issue", "view", str(number), "--repo", repo, "--json", "author,body,comments"))
    found = tests(occurrences(issue))
    if not found:
        return [f"#{number} names no test"]
    call("label", "create", LABEL, "--repo", repo, "--color", "FBCA04", "--force", "--description", "Fails and passes on the same commit")
    known = {i["title"]: i for i in json.loads(call("issue", "list", "--repo", repo, "--state", "all", "--label", LABEL, "--limit", "200",
                                                   "--json", "number,title,state"))}
    done = []
    for (test, place), runs in found.items():
        text, there = body(test, place, runs, number, run_url), known.get(title(test))
        if there is None:
            url = call("issue", "create", "--repo", repo, "--title", title(test), "--label", LABEL, "--body", text).strip()
            done.append(f"{test}: opened {url}")
            continue
        if there["state"].upper() != "OPEN":
            call("issue", "reopen", str(there["number"]), "--repo", repo)
        call("issue", "comment", str(there["number"]), "--repo", repo, "--body", "Again.\n\n" + text)
        done.append(f"{test}: added to #{there['number']}")
    return done


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--issue", required=True, type=int)
    ap.add_argument("--run-url", required=True)
    ap.add_argument("--dry-run", action="store_true", help="read, and only print what would be written")
    a = ap.parse_args()

    def dry(*args):
        if args[:2] in (("issue", "view"), ("issue", "list")):
            return gh(*args)
        print("would run: gh " + " ".join(args))
        return ""
    for line in note(a.repo, a.issue, a.run_url, dry if a.dry_run else gh):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
