#!/usr/bin/env python3
"""G0 component watch — every heqk component states how it is watched (ADR 0092 D7).

`docs/security/component-watch.toml` answers five questions for each component:

  alive      which test proves that it does its work, not only that it answers
  normal     which exported number describes normal use
  events     which record of its failures or security events the owner can read later
  detection  which rule or alert reads them
  failure    what happens to requests when it stops

An answer is either evidence, `{ file = "...", symbol = "..." }`, or an open gap, `{ gap = "what is missing" }`.
This check fails when:

  C1  a component the supervisor knows (`COMPONENTS` in hal/src/superv.rs) is not in the table, or the table repeats one
  C2  an answer is missing, empty, or has neither or both forms
  C3  the evidence is not there: the file does not exist, or the symbol is not in it outside a comment line
  C4  a gap is not in the baseline (`tools/ci/baselines/component-gaps.txt`): a new component comes with its answers
  C5  the baseline lists a gap that is closed: take the line out, so it cannot come back

It proves that what the table names exists. It does not prove that a probe or a rule is good: the test row does that.
"""
import argparse
import os
import re
import sys
import tomllib

TABLE = "docs/security/component-watch.toml"
BASELINE = "tools/ci/baselines/component-gaps.txt"
SUPERVISOR = "os/kernel/hal/src/superv.rs"
QUESTIONS = ("alive", "normal", "events", "detection", "failure")
# Not components: the catch-all name and the fault-injection harness.
NOT_WATCHED = {"other", "el0-harness"}


def supervised(text: str) -> list:
    """The component names in the supervisor's table."""
    m = re.search(r"pub const COMPONENTS:[^=]*=\s*\[(.*?)\];", text, re.S)
    return re.findall(r'"([^"]+)"', m.group(1)) if m else []


def has_symbol(text: str, symbol: str) -> bool:
    """The symbol stands in the file on a line that is not only a comment, and is not part of a longer name."""
    pat = re.compile(r"(?<![\w-])" + re.escape(symbol) + r"(?![\w-])")
    return any(pat.search(line) for line in text.splitlines() if not line.lstrip().startswith(("//", "#")))


def problems(table: dict, names: list, baseline: set, read) -> tuple:
    """(list of problems, set of open gaps). `read(path)` returns a file's text, or None."""
    out, gaps, seen = [], set(), set()
    if not names:
        out.append(f"C1 no COMPONENTS found in {SUPERVISOR}")
    for c in table.get("component", []):
        name = c.get("name", "")
        if not name or name in seen:
            out.append(f"C1 component name missing or repeated: {name!r}")
            continue
        seen.add(name)
        for q in QUESTIONS:
            a = c.get(q)
            gap = a.get("gap") if isinstance(a, dict) else None
            file, symbol = (a.get("file"), a.get("symbol")) if isinstance(a, dict) else (None, None)
            if gap and not (file or symbol):
                gaps.add(f"{name} {q}")
            elif file and symbol and gap is None:
                text = None if os.path.isabs(file) or ".." in file.split("/") else read(file)
                if text is None:
                    out.append(f"C3 {name} {q}: no file {file}")
                elif not has_symbol(text, symbol):
                    out.append(f"C3 {name} {q}: {symbol!r} is not in {file}")
            else:
                out.append(f"C2 {name} {q}: needs file and symbol, or a gap")
    out += [f"C1 {n}: the supervisor runs it and the table does not have it"
            for n in names if n not in seen and n not in NOT_WATCHED]
    out += [f"C4 {g}: a new gap; answer it (the baseline only gets shorter)" for g in sorted(gaps - baseline)]
    out += [f"C5 {g}: closed or renamed; remove it from {BASELINE}" for g in sorted(baseline - gaps)]
    return out, gaps


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--gaps", action="store_true", help="print the open gaps")
    a = ap.parse_args()

    def read(path):
        try:
            with open(os.path.join(a.root, path), encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    try:
        table = tomllib.loads(read(TABLE) or "")
    except tomllib.TOMLDecodeError as e:
        print(f"component watch: {TABLE}: {e}")
        return 1
    baseline = {s for line in (read(BASELINE) or "").splitlines() if (s := line.split("#")[0].strip())}
    bad, gaps = problems(table, supervised(read(SUPERVISOR) or ""), baseline, read)
    for b in bad:
        print(b)
    if a.gaps:
        for c in table.get("component", []):
            for q in QUESTIONS:
                if isinstance(c.get(q), dict) and c[q].get("gap"):
                    print(f"{c['name']:18} {q:10} {c[q]['gap']}")
    total = len(table.get("component", [])) * len(QUESTIONS)
    print(f"component watch: {'FAIL' if bad else 'ok'} ({total - len(gaps)} of {total} answers have evidence, "
          f"{len(gaps)} open gaps, {len(bad)} problems)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
