#!/usr/bin/env python3
"""L2 heal loop — deterministic failure classifier (ADR 0063).

Turns a red gate log into ONE decision the rest of the loop can act on:

    rerun    transient infra (network, runner, QEMU-on-TCG budget) — retry, don't "fix" code
    autofix  a code-level failure an agent may attempt (build error, failing test, reachable
             vulnerable dependency, new clippy finding, e2e/QEMU phase regression)
    human    anything that is a DECISION, not a defect: a leaked secret (rotate!), a licence
             or policy rejection, CI wiring, a downgraded phase, an unknown failure

Deterministic regex rules, first match wins, ordered by severity. No model is involved in
classification — the AI only ever sees failures this file has already routed to `autofix`
(C9: AI proposes, the gates decide). Every decision carries a stable `signature` so the same
failure is tracked by one issue and one attempt budget, never a storm of duplicates.

    classify.py out/ci/gate-results.json          (local: gates.sh output)
    classify.py --log path/to/job.log [--gate g4] (CI: a downloaded job log)
"""
import argparse
import hashlib
import json
import os
import re
import sys

# (category, action, gate-hint or None, [regexes]) — ORDER MATTERS (first match wins).
RULES = [
    ("secret_leak", "human", "secrets", [
        r"SECRET TRIPWIRE", r"leaks? found", r"WRN leaks found", r"Secret detected"]),
    ("vulnerable_dependency", "autofix", "g4", [
        r"error\[(?:vulnerability|yanked)\]", r"found \d+ (?:high|critical) severity vulnerabilit",
        r"\b\d+ (?:high|critical)\b.*vulnerabilit"]),
    ("supply_chain_policy", "human", "g4", [
        r"error\[(?:rejected|unlicensed|unmaintained|banned|wildcard|source-not-allowed|unsound|notice)\]",
        r"failed to satisfy license requirements"]),
    ("ci_wiring", "human", "g0", [r"FAIL: W\d+ "]),
    # ADR 0067 D11: a heqk driver file without a row in docs/security/driver-provenance.md (#1495). A person must
    # read the file's cited sources and assign its class, so this is a decision, not an autofix.
    ("driver_provenance", "human", "g0", [r"provenance: FAIL driver files with no row"]),
    ("shell_lint", "autofix", "g0", [r"\bSC\d{4} \((?:error|warning)\)"]),
    ("phase_downgrade", "human", "g1", [r"RATCHET VIOLATION: phase \S+ (?:was downgraded|.*GONE)"]),
    ("clippy_regression", "autofix", "g1", [r"RATCHET VIOLATION(?: \([^)]*\))?: [\w@.-]+: ", r"ERROR-LEVEL: "]),
    ("toolchain_env", "human", None, [
        r"is not installed for the toolchain", r"can't find crate for `(?:core|std)`",
        r"required tool '\S+' not installed", r"command not found",
        r"\.\.\. skip \(no [\w./ -]+",  r"No such file or directory.*qemu",
        # apt on the runner (#1240: a partial package index; tools/ci/apt-install.sh already retried 3x)
        r"E: Unable to locate package ", r"has no installation candidate", r"apt-install: FAILED"]),
    ("infra_transient", "rerun", None, [
        r"Could not resolve host", r"Connection (?:reset|refused|timed out)", r"ETIMEDOUT|ECONNRESET|EAI_AGAIN",
        r"\b(?:502|503|504) (?:Bad Gateway|Service Unavailable|Gateway Time-out)",
        # forms seen in the 2026-11-08 GitHub release-CDN outage (gitleaks / syft downloads → 504)
        r"curl: \(\d+\) The requested URL returned error: 5\d\d", r"HTTP status=5\d\d",
        r"could not download asset",
        r"API rate limit exceeded", r"The runner has received a shutdown signal",
        r"No space left on device", r"failed to download",
        # cargo's real warning only: a bare "spurious network error" also matched the dtolnay toolchain
        # STEP NAME present in every log, turning any unclassified failure into a "transient" rerun.
        r"warning: spurious network error \(",
        r"The operation was canceled",
        # a lost runner: the job has no log, and triage_run.runner_lost() writes this line from its step list (#2867)
        r"The hosted runner lost communication with the server",
        # forms seen in the 2026-12-18 runner network outage (~20:00-22:00Z): git and cargo-deny could not reach
        # github.com (#2643 triaged `unknown`, #2647 / #2651 `gate_step` on cargo-deny's advisory-db fetch)
        r"Failed to connect to \S+ port \d+", r"Couldn't connect to server", r"SSL connection timeout",
        r"RPC failed; curl \d+", r"failed to fetch advisory database"]),
    ("qemu_budget", "rerun", "g2", [r"TIMEOUT after \d+s", r"qemu.*timed out"]),
    ("build_error", "autofix", None, [
        r"error\[E\d{4}\]", r"error: could not compile", r"GAP: build broken", r"UI build failed",
        # npm dependency resolution (a peer conflict, e.g. solid-js 2 vs @astrojs/solid-js, #1481 / #1486): the
        # install never starts, so the QEMU gate's embedded UI build used to triage as "unknown"
        r"npm (?:ERR!|error) code ERESOLVE", r"npm (?:ERR!|error) Could not resolve dependency"]),
    ("test_failure", "autofix", "g1", [r"test result: FAILED", r"panicked at "]),
    ("qemu_phase_regression", "autofix", "g2", [r"VERDICT: REGRESSION", r"FAIL — (?:verifier|WiFi crypto KAT)"]),
    ("e2e_failure", "autofix", "g3", [r"MC-E2E: FAIL", r"^\s+FAIL\s{2}\S"]),
    # Last resort before `unknown`: gates.sh prints `  [FAIL]   <step>` for every failed step. Matched on that line,
    # not on `shipping-guard: FAIL` (its unit tests print those in every g0 log). #1962 / #1964 (2026-12-04): a feature
    # name the shipping guard could not resolve (`emmchshboot`) was triaged `unknown` with only post-job git noise.
    # build-heqk runs the guard as a workflow step (no gates.sh [FAIL] line): its `cargo tree failed` error is never
    # printed by the guard's self-tests, so it is safe to match there too.
    ("shipping_guard", "human", "g1", [r"^\s*\[FAIL\]\s+shipping-flavou?r guard", r"shipping-guard: ERROR cargo tree failed"]),
    ("gate_step", "human", None, [r"^\s*\[FAIL\]\s+\S"]),
]

# Post-job lines of actions/checkout (credential cleanup): the tail of EVERY log, never the failure.
_TAIL_NOISE = re.compile(r"Post job cleanup|\[command\]/usr/bin/git|includeif\.gitdir|git-credentials-|"
                         r"Cleaning up orphan processes|##\[(?:end)?group\]")

_NOISE = [
    (re.compile(r"\x1b\[[0-9;]*m"), ""),                                  # ANSI colour
    # `gh run view --log` prefixes every line with "<job>\t<step>\t<timestamp> " — the timestamp sits
    # MID-line, so a start-anchored pattern missed it and every run got a new signature (duplicate
    # issues #868/#876, #872/#874 on 2026-11-08). Drop the job/step columns, then any timestamp.
    (re.compile(r"^[^\t\n]*\t[^\t\n]*\t"), ""),                          # job \t step \t
    (re.compile(r"\d{4}-\d\d-\d\dT[\d:.]+Z\s*"), ""),                    # GH log timestamps (anywhere)
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "0x?"),
    (re.compile(r"\b\d+(\.\d+)?s\b"), "?s"),                              # durations
    (re.compile(r"/tmp/[\w.-]+"), "/tmp/?"),
    (re.compile(r"\(\d+\)"), "(?)"),                                      # thread ids
    (re.compile(r"\s+"), " "),
]


def normalize(line: str) -> str:
    s = line
    for rx, rep in _NOISE:
        s = rx.sub(rep, s)
    return s.strip()


_GH_PREFIX = (
    re.compile(r"^[^\t\n]*\t[^\t\n]*\t"),          # `gh run view --log`: "<job>\t<step>\t"
    re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+Z ?"),    # then "<timestamp> " — ONE space, keep the line's own indent
)


_COLOUR = re.compile(r"\x1b\[[0-9;]*m")


def strip_gh_prefix(line: str) -> str:
    """The raw line as the tool printed it, without the gh job/step/timestamp prefix. Rule patterns are matched
    against THIS (a start-anchored `^\\s+FAIL\\s{2}` never matched a real CI log line before, so every mc-e2e failure
    collapsed to the same `MC-E2E: FAIL (?)` evidence and one signature: #1028, #1065, #1166)."""
    for rx in _GH_PREFIX:
        line = rx.sub("", line, count=1)
    return _COLOUR.sub("", line)   # cargo in colour prints `error<codes>: could not compile`, which no rule matches


def _e2e_check(line: str):
    """`  FAIL  <check>[: detail]` -> `<check>` (the stable part; the detail carries live counters)."""
    m = re.match(r"\s*FAIL\s{2}(\S.*)", line)
    if not m:
        return None
    return re.split(r":\s|\s—\s", m.group(1), maxsplit=1)[0].strip()[:100]


def classify_text(text: str, gate_hint: str = None) -> dict:
    """Pure: log text → decision dict. Unit-tested against fixtures."""
    lines = [strip_gh_prefix(l) for l in text.splitlines()]
    for cat, action, gate, pats in RULES:
        rxs = [re.compile(p, re.M) for p in pats]
        hits = [l for l in lines if any(r.search(l) for r in rxs)]
        if not hits:
            continue
        evidence = [normalize(h)[:300] for h in hits[:12]]
        ids = sorted(set(re.findall(r"\b(RUSTSEC-\d{4}-\d{4}|GHSA-[\w-]{14}|CVE-\d{4}-\d{4,})\b", text)))
        if cat == "vulnerable_dependency" and not ids:
            ids = sorted(set(re.findall(r"ID: (\S+)", text)))
        key = "|".join(sorted(set(evidence[:5]))) + "|" + ",".join(ids)
        if cat == "e2e_failure":
            # one issue per failing CHECK: the same check failing again dedups, a different check gets its own issue
            checks = sorted({c for c in (_e2e_check(h) for h in hits) if c})
            if checks:
                key = "e2e|" + "|".join(checks[:5])
        return {
            "category": cat,
            "action": action,
            "fixable": action == "autofix",
            "gate": gate_hint or gate or "?",
            "signature": f"{cat}-" + hashlib.sha256(key.encode()).hexdigest()[:12],
            "ids": ids,
            "evidence": evidence,
            "hits": len(hits),
        }
    tail = [l for l in lines if l.strip() and not _TAIL_NOISE.search(l)]
    return {"category": "unknown", "action": "human", "fixable": False, "gate": gate_hint or "?",
            "signature": "unknown-" + hashlib.sha256("\n".join(normalize(l) for l in tail[-20:]).encode()).hexdigest()[:12],
            "ids": [], "evidence": [normalize(l)[:300] for l in tail[-12:]], "hits": 0}


# What the agent is shown of a red log (heal.render_prompt). The last lines alone often hold only the fallout: the
# cause is where the patterns above matched, which can be hundreds of lines earlier.
LOG_TAIL_LINES = 80                    # the last lines, always
LOG_MAX_LINES = 2 * LOG_TAIL_LINES     # windows and tail together (the "left out" markers come on top)
LOG_BEFORE, LOG_AFTER = 5, 10          # context of a match; compiler and panic messages follow their first line
LOG_LINE_CAP = 500                     # characters of a line shown only for its window


def log_excerpt(text: str) -> str:
    """Pure: the windows around the lines RULES match, merged and in log order, then the last lines; a marker says
    how much was left out between them. When not everything fits, the first match of every rule (in RULES' order of
    severity) goes before any second one. With no match outside the last lines, the last lines alone."""
    lines = text.splitlines()
    start = max(0, len(lines) - LOG_TAIL_LINES)
    tail = lines[start:]
    if not start:
        return "\n".join(tail)
    stripped = [strip_gh_prefix(l) for l in lines]
    found = []   # (which match of its rule, the rule's rank, line)
    for rank, (_, _, _, pats) in enumerate(RULES):
        rxs = [re.compile(p, re.M) for p in pats]
        hits = (i for i, l in enumerate(stripped) if any(r.search(l) for r in rxs))
        found += [(k, rank, i) for k, i in enumerate(hits)]
    keep, room = set(), LOG_MAX_LINES - LOG_TAIL_LINES
    for _, _, i in sorted(found):
        new = set(range(max(0, i - LOG_BEFORE), min(start, i + LOG_AFTER + 1))) - keep
        if len(keep) + len(new) <= room:
            keep |= new
    if not keep:
        return "\n".join(tail)
    out, after = [], 0
    for i in sorted(keep) + [start]:
        if i > after:
            out.append(f"[... {i - after} lines left out ...]")
        if i < start:
            out.append(lines[i][:LOG_LINE_CAP])
        after = i + 1
    return "\n".join(out + tail)


def classify_results(path: str) -> list:
    with open(path) as f:
        doc = json.load(f)
    out = []
    for g in doc.get("gates", []):
        if g.get("status") != "fail":
            continue
        log = g.get("log", "")
        text = open(log, errors="replace").read() if os.path.exists(log) else ""
        out.append(classify_text(text, g["gate"]))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("results", nargs="?", help="gate-results.json from tools/ci/gates.sh")
    ap.add_argument("--log", action="append", default=[], help="raw log file (repeatable)")
    ap.add_argument("--gate", help="gate hint for --log")
    ap.add_argument("--out", help="write decisions JSON here")
    a = ap.parse_args()
    decisions = []
    if a.results:
        decisions += classify_results(a.results)
    for lp in a.log:
        decisions.append(classify_text(open(lp, errors="replace").read(), a.gate))
    if not decisions:
        print("no failing gates to classify")
    for d in decisions:
        print(f"[{d['gate']}] {d['category']} -> {d['action'].upper()}  sig={d['signature']} ids={d['ids']}")
        for e in d["evidence"][:4]:
            print(f"      {e}")
    if a.out:
        with open(a.out, "w") as f:
            json.dump(decisions, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
