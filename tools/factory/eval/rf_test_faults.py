#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The fault check of the `rf-test` task type (ADR 0084 Amendment A6): does the new test notice what no test did?

    rf_test_faults.py --root DIR --base SHA --head SHA [--event F] [--github-output F]   (factory.yml regate)
    rf_test_faults.py --root DIR --test os/rf/PART/tests/x.rs --event F [--show]         (by hand; F: {"issue": {"body": ...}})

The issue lists faults that `cargo mutants` put into one part of os/rf and that no test of it noticed (watch.py gaps). They are
put in again, one at a time, and ONLY the new test file runs. It must pass on the code as it is and fail on at least
NEED_PERCENT of those faults, and on at least NEED_CAUGHT of them (all, if there are fewer). A share, not all: some
faults change nothing that anybody can notice, and one short file need not cover the whole list.

THIS RUNS THE TEST, which an agent wrote: only in factory.yml regate (no secret, no write token) or by hand on a file you
trust. The issue is untrusted text: its rows are only compared with the faults that cargo mutants lists itself.

Exit 0 pass, 4 the test is too weak, 1 no verdict. Every non-zero exit fails the step. The output is counts and the name of
the part. Which faults are left is printed with --show, by hand only: it must not reach a later author run.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

TEST_RX = re.compile(r"^os/rf/(?P<part>[a-z][a-z0-9-]{0,40})/tests/(?P<name>[A-Za-z0-9][A-Za-z0-9_-]{0,80})\.rs$")
ROW_RX = re.compile(r"^\| `(?P<file>[A-Za-z0-9_./+-]{1,100})` line (?P<line>[0-9]{1,6}):(?P<col>[0-9]{1,4}) \| `(?P<what>[^`|]{1,160})` \|\s*$", re.M)
FAULT_RX = re.compile(r"^(?P<file>[A-Za-z0-9_./-]+\.rs):(?P<line>[0-9]+):(?P<col>[0-9]+): (?P<what>.+)$")
MOST = 60              # rows of an issue that are looked at (watch.py writes 25)
NEED_PERCENT, NEED_CAUGHT = 30, 2
TIMEOUT = 1500
WEAK_EXIT, ERROR_EXIT = 4, 1


class Harness(Exception):
    """No verdict: a fault of the tools or of the input, not a judgement of the test."""


def told(text):
    """A fault's words as watch.py writes them into an issue (find.docs_fix.plain, cut at 160)."""
    text = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in text)
    return (text if len(text) <= 160 else text[:159] + "~").replace("`", "'").replace("|", "/")


def named(body, part):
    """Pure. The rows of the issue that lie in the source of `part`: [(file, line, column, what)]."""
    return [(m["file"], int(m["line"]), int(m["col"]), m["what"]) for m in ROW_RX.finditer(body or "") if m["file"].startswith(f"{part}/src/")][:MOST]


def chosen(listed, rows):
    """Pure. For each row one fault of `cargo mutants --list`: the same words in the same file, at the row's place or, when
    the code has moved since, at the nearest. The same words elsewhere are other faults, which another test may notice."""
    free = [(m, line) for line in listed.splitlines() if (m := FAULT_RX.match(line))]
    out = []
    for file, line, col, what in rows:
        alike = [(abs(int(m["line"]) - line), abs(int(m["col"]) - col), i) for i, (m, _) in enumerate(free) if m["file"] == file and told(m["what"]) == what]
        if alike:
            out.append(free.pop(min(alike)[2])[1])
    return out


def judge(part, caught, missed, unviable):
    """Pure. The verdict on counts. The sentence is one of the two that run.py lets through (MUTATION_NOTE_RX)."""
    run = caught + missed
    if not run:
        return {"result": "weak", "note": f"no executed code of {part} could be changed: nothing shows that the test can fail"}
    ok = caught * 100 >= NEED_PERCENT * run and caught >= min(NEED_CAUGHT, run)
    return {"result": "pass" if ok else "weak",
            "note": f"the new test failed on {caught} of {run} single-change copies of {part}; {unviable} did not load"}


def added(root, base, head):
    p = subprocess.run(["git", "-c", "core.quotePath=false", "diff", "--no-renames", "--name-only", "--diff-filter=A", "-z", base, head, "--"],
                       cwd=root, capture_output=True, text=True)
    files = [f for f in p.stdout.split("\0") if f]
    if p.returncode or len(files) != 1:
        raise Harness("the change does not add exactly one file")
    return files[0]


def mutants(root, part, *args, timeout=TIMEOUT):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CARGO_MUTANTS", "GITHUB_"))}
    try:
        return subprocess.run(["cargo", "mutants", "-p", part, "--colors", "never", *args], cwd=os.path.join(root, "os/rf"), env=env,
                              capture_output=True, text=True, errors="replace", timeout=timeout)
    except FileNotFoundError:
        raise Harness("cargo is not there")
    except subprocess.TimeoutExpired:
        raise Harness("the faults took too long")


def check(root, test, body):
    m = TEST_RX.match(test)
    if not m or not os.path.isfile(os.path.join(root, test)):
        raise Harness("not a test file of os/rf")
    part = m["part"]
    rows = named(body, part)
    listing = mutants(root, part, "--list")
    if listing.returncode:
        raise Harness("cargo mutants could not list the faults")
    faults = chosen(listing.stdout, rows)
    if not faults:
        return judge(part, 0, 0, 0)
    with tempfile.TemporaryDirectory() as out:
        done = mutants(root, part, "--profile", "release", "--no-shuffle", "-o", out,
                       *(x for f in faults for x in ("--re", "^" + re.escape(f) + "$")), "--", "--test", m["name"])
        if done.returncode == 4:
            raise Harness("the new test does not pass on the code as it is")
        if done.returncode not in (0, 2, 3):
            raise Harness(f"cargo mutants ended with {done.returncode}")
        got = {}
        for name in ("caught", "missed", "timeout", "unviable"):
            with open(os.path.join(out, "mutants.out", name + ".txt"), encoding="utf-8") as fh:
                got[name] = [line for line in fh.read().splitlines() if line]
    if sum(map(len, got.values())) != len(faults):
        raise Harness("not every fault was tried")
    res = judge(part, len(got["caught"]) + len(got["timeout"]), len(got["missed"]), len(got["unviable"]))
    return dict(res, survivors=got["missed"])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", required=True, help="the checkout, with the change applied")
    ap.add_argument("--test")
    ap.add_argument("--base")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--event", default=os.environ.get("GITHUB_EVENT_PATH"), help="the event that started the run: its issue names the faults")
    ap.add_argument("--github-output")
    ap.add_argument("--show", action="store_true", help="by hand only: list the faults the test did not notice")
    a = ap.parse_args(argv)
    try:
        with open(a.event or "", encoding="utf-8") as fh:
            body = (json.load(fh).get("issue") or {}).get("body")
        res = check(a.root, a.test or added(a.root, a.base or "", a.head), body if isinstance(body, str) else "")
    except Harness as e:
        res = {"result": "error", "note": str(e)}
    except Exception as e:  # noqa: BLE001  (a fault of the harness is a failed check, never a pass)
        res = {"result": "error", "note": f"harness error: {type(e).__name__}"}
    print(f"rf-test fault check: {res['result'].upper()}: {res['note']}")
    if a.show:
        print("\n".join("  not noticed: " + s for s in res.get("survivors", [])))
    if a.github_output:
        with open(a.github_output, "a", encoding="utf-8") as fh:
            fh.write(f"result={res['result']}\nnote={res['note']}\n")
    return {"pass": 0, "weak": WEAK_EXIT}.get(res["result"], ERROR_EXIT)


if __name__ == "__main__":
    sys.exit(main())
