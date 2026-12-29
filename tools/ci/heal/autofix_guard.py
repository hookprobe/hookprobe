#!/usr/bin/env python3
"""L2 heal loop — the autofix guard (ADR 0063). Deterministic; runs on EVERY autofix diff.

An autonomous fixer is only safe if "make the gate green" can never be achieved by
weakening the gate. This guard rejects an autofix change that:

  A1  touches a protected path (tools/ci/heal/protected-paths.txt: the gate machinery,
      secret/supply-chain policy, signing + keys, ADRs/governance)
  A2  removes more tests / assertions / PASS markers than it adds, in any file, or adds an assertion
      that cannot fail (`assert True`, `assert!(true)`, `assert_eq!(x, x)`): a count alone lets
      `assert f() == 1` become `assert True`
  A3  adds a suppression: #[ignore], #[allow(...)], continue-on-error, `|| true`,
      skipped tests, `cfg(any())` / `cfg(FALSE)` dead-gating, `--no-verify`
  A4  is too big to review (default > 400 changed lines or > 15 files)
  A5  is not on an `autofix/*` branch (when --require-branch)
  A6  edits a gate PASS-marker emitter (`[Pxx] PASS`, `MC-E2E: PASS`): the phase gates grep text
      the code under test prints, so an agent must never change what "pass" looks like
  A7  changes a file the diff cannot show as text (binary, symlink, submodule/gitlink) — the
      guard cannot judge what it cannot read
  A8  adds a character a reader cannot see (control, zero-width, direction-changing, private or line
      separator): it can hide a line from a rule here, or read differently from what it does

Pass = the change MAY be proposed (draft PR) — a human still merges (Red tier).

FLAG lines are not violations: they name every assertion the change EDITED (one removed and a
different one added in the same file). The guard cannot tell a corrected expectation from a
weakened one, so the reviewer must; autoheal.yml and heal.py carry the FLAG lines into the PR body.

SCOPE (security-auditor, 2026-11-08): while an agent can execute code (cargo/python/build.rs),
this guard stops accidents and naive gaming, NOT an adversary. The adversarial boundary is the
JOB SPLIT in autoheal.yml: the agent job holds no write token, the re-gate job holds no
secrets, and the propose job re-runs THIS guard from a clean default-branch checkout.

    autofix_guard.py --base origin/main [--head HEAD] [--require-branch]
    autofix_guard.py --diff saved.patch                 (tests / offline)
"""
import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_LINES = int(os.environ.get("AUTOFIX_MAX_LINES", "400"))
MAX_FILES = int(os.environ.get("AUTOFIX_MAX_FILES", "15"))

TESTLIKE = re.compile(
    r"#\[test\]|#\[test_case\]|\bassert(?:_eq|_ne|_matches)?!|\bdebug_assert|\bassert\s*\(|\bassert\s+\S"
    r"|\bexpect\(|\bit\(|\btest\(|\bok \"|\bbad \"|\|impl\|")
SUPPRESS = re.compile(
    r"#\[ignore\b|#!?\[allow\(|continue-on-error|\|\|\s*true\b|\b(?:it|describe|test)\.skip\b"
    r"|@pytest\.mark\.skip|unittest\.skip|cfg\(any\(\)\)|cfg\(FALSE\)|--no-verify|# *noqa|eslint-disable"
    r"|\bxfail\b|SKIP_GATE|HEQK_SKIP"
    # lint suppression outside attributes (Cargo [lints] tables, rustflags -A, cfg_attr(..allow..))
    r"|^\s*\[(?:workspace\.)?lints\b|cfg_attr\([^)]*allow|rustflags|RUSTFLAGS|\s-A\s*(?:clippy|warnings|dead_code)"
    # dependency redirection (cargo-deny's sources policy also catches git deps)
    r"|^\s*\[patch[.\]]|^\s*\[replace\]"
    # a commented-out assertion is a deleted assertion that A2 would count as "moved"
    r"|^\s*(?://|#|/\*|\*)\s*(?:debug_)?assert")
PASS_MARKER = re.compile(r"\[P[\w.+-]*\]\s*PASS|MC-E2E:\s*PASS|\bok\(\"|VERDICT:")
# An assertion line (subset of TESTLIKE), for the edited-assertion report.
ASSERTLIKE = re.compile(r"\b(?:debug_)?assert\w*!?\s*[(\s]|\bassert\.\w+\s*\(|\bexpect\(")
# Assertions that cannot fail. Deliberately only the obvious forms: a literal true, or the same
# simple operand on both sides. Anything subtler is left to the edited-assertion FLAG + the human.
_OPERAND = r"[\w.:\[\]\"']+"
_SAME = r"\(\s*(" + _OPERAND + r")\s*,\s*\1\s*[,)]"
_TAUTOLOGIES = [re.compile(p) for p in (
    r"\bassert\s+\(?\s*(?:True|1)\s*\)?\s*(?:[,#;]|$)",                       # Python: assert True
    r"\b(?:debug_)?assert!\s*\(\s*true\s*[,)]",                              # Rust: assert!(true)
    r"\b(?:self\.)?assert(?:True|_true|\.ok)?\s*\(\s*(?:True|true|1)\s*[,)]",  # assertTrue(True), assert(true), assert.ok(true)
    r"\b(?:self\.)?assertFalse\s*\(\s*False\s*[,)]",
    r"\bexpect\(\s*(true|false|1)\s*\)\.(?:toBe|toEqual|toStrictEqual)\(\s*\1\s*\)",
    r"\bexpect\(\s*true\s*\)\.toBeTruthy\(",
    r"\b(?:debug_)?assert_eq!\s*" + _SAME,                                    # Rust: assert_eq!(x, x)
    r"\b(?:self\.)?assert(?:Equal|Is|_eq|\.(?:equal|strictEqual|deepEqual|deepStrictEqual))\s*" + _SAME,
    r"\bassert\s+\(?\s*(" + _OPERAND + r")\s*(?:==|is)\s*\1\s*\)?\s*(?:[,#;]|$)",  # Python: assert x == x
)]


def is_tautology(line):
    """Pure: does this line hold an assertion that cannot fail?"""
    return any(r.search(line) for r in _TAUTOLOGIES)


# A symlink or a submodule, by its mode. A changed link target has no mode line of its own: git shows the mode at
# the end of the `index` line.
BAD_MODE = re.compile(r"^(?:(?:new file mode|new mode|deleted file mode|old mode) |index [0-9a-f]+\.\.[0-9a-f]+ )(120000|160000)")


def hidden_char(line):
    """The first character of `line` a reviewer would not see, or "". Pure.

    Every control, format (zero-width, direction-changing), private, unassigned and line-separator character except
    the tab and one carriage return at the end. Some end a line for one program and not for another, so a rule that
    reads lines can be walked past; the others are removed from the text the reviewing model is given."""
    for ch in (line[:-1] if line.endswith("\r") else line):
        if ch != "\t" and unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            return ch
    return ""


def git_text(*args):
    """git's output with its bytes kept: no newline translation (`text=True` turns a lone carriage return into a line
    break), undecodable bytes replaced."""
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout.decode("utf-8", "replace")


def load_protected(path=os.path.join(HERE, "protected-paths.txt")):
    with open(path) as f:
        return [l.strip() for l in f if l.strip() and not l.startswith("#")]


def is_protected(path, protected):
    for p in protected:
        if path == p or (p.endswith("/") and path.startswith(p)) or fnmatch.fnmatch(path, p):
            return True
    return False


# A1's second exception (ADR 0084 Amendment A2). The Mission Control unit tests are protected because g3 runs
# them: a run that could EDIT one could make its own gate pass. A NEW test file cannot do that. `node --test` runs
# each file in its own process, and no existing test reads this directory's listing, so a new file adds checks
# and changes none. The exception is therefore: a file that does not exist at the base (git's `new file mode
# 100644`, nothing removed, text), directly inside one of the directories below, with the stated suffix. It applies
# only when the caller passes --type-file and that trusted type file states `new_files_only: true` and lists the
# same pattern in `allow`. Heal never passes --type-file. The list is here, in gate machinery, so a type file
# cannot widen it. A `*` is one name and does not cross `/` (fixtures and sub-directories stay protected).
# The same holds for a new file directly in os/rf/<part>/tests/ (Amendment A6): cargo builds each as a program of its own.
NEW_FILE_EXCEPTIONS = ("os/mission-control/tests/unit/*.test.ts", "os/rf/*/tests/*.rs")
NEW_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}")


def new_file_globs(type_file) -> list:
    """The NEW_FILE_EXCEPTIONS a trusted type file asks for: none unless it states `new_files_only: true`."""
    if not type_file:
        return []
    with open(type_file, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or doc.get("new_files_only") is not True or not isinstance(doc.get("allow"), list):
        return []
    return [g for g in doc["allow"] if g in NEW_FILE_EXCEPTIONS]


def new_file_ok(path, ch, globs) -> bool:
    """Is this a newly added text file that one of `globs` (each a NEW_FILE_EXCEPTIONS entry) covers?"""
    if not ch.get("new") or ch["del"] or ch.get("flags"):
        return False
    for g in globs:
        if g not in NEW_FILE_EXCEPTIONS:
            continue
        # each `*` is one plain name; it never crosses `/`
        if re.fullmatch(NEW_FILE_NAME.pattern.join(re.escape(part) for part in g.split("*")), path):
            return True
    return False


UNPARSED = "<unparseable diff header>"

# A1's one exception. A vulnerable transitive npm dependency is fixed by a version pin in package.json
# (`overrides`) and a regenerated lockfile, and os/mission-control/package.json is protected because g3 runs its
# `scripts`. A change to one of these files passes A1 when EVERY changed line is a version pin, or the opening or
# closing of the `overrides` block: `"name": "^1.2.3"`. A script command, a URL, a path, an alias (`npm:other`), a
# git reference or a tag is not a version, so no such line passes. The lockfile was never protected; the gate
# re-run and the pull request's own CI build and test the result, and a person merges.
PIN_ONLY = ("os/mission-control/package.json",)
PIN_LINE = re.compile(r'''\s*"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"\s*:\s*"[\^~]?\d+\.\d+\.\d+"\s*,?\s*''')
PIN_BLOCK = re.compile(r'''\s*(?:"overrides"\s*:\s*\{|\},?)\s*''')


def pin_only(path, ch) -> bool:
    """Is this a PIN_ONLY file whose every changed line is a version pin (or the `overrides` block's braces)?"""
    lines = ch["add"] + ch["del"]
    return (path in PIN_ONLY and bool(lines) and not ch.get("flags")
            and all(PIN_LINE.fullmatch(l) or PIN_BLOCK.fullmatch(l) for l in lines)
            and any(PIN_LINE.fullmatch(l) for l in ch["add"]))


def parse_diff(diff_text):
    """Unified diff → {path: {"add": [lines], "del": [lines]}}. Pure.

    BOTH sides of every file header are recorded: a rename/copy of a protected file to an
    unprotected name (`a/tools/ci/deny.toml b/x.toml`) must still trip A1 — checking only the
    new path would let an agent delete a gate's policy by renaming it away. A header we cannot
    parse becomes the UNPARSED pseudo-path, which evaluate() rejects (fail-closed).
    """
    files, cur, in_header = {}, None, False

    def touch(p):
        files.setdefault(p, {"add": [], "del": [], "flags": set()})

    # Header lines (`+++`, `---`, `index`, modes, rename/copy, binary markers) exist only between
    # `diff --git` and that file's first `@@`. Inside a hunk every `+`/`-` line is CONTENT: an added
    # line whose text starts with `++` reads `+++…` and used to be skipped as a header, so it
    # escaped A2/A3/A4/A6 (and a context line ` rename to x` must not invent a path).
    # Split on the newline only, as git does. str.splitlines() also breaks at a form feed, a vertical tab and six
    # more characters, and what follows such a break has no `+`, so no rule ever saw it.
    for line in diff_text.split("\n"):
        if cur is not None and not in_header and not line.startswith("diff --git "):
            if line.startswith("+"):
                files[cur]["add"].append(line[1:])
            elif line.startswith("-"):
                files[cur]["del"].append(line[1:])
            continue
        if cur is not None and BAD_MODE.match(line):
            files[cur]["flags"].add("symlink/submodule")
        if cur is not None and line == "new file mode 100644":
            files[cur]["new"] = True        # a header line: content lines never reach here (see above)
        if cur is not None and line.startswith(("Binary files", "GIT binary patch")):
            files[cur]["flags"].add("binary")
        if line.startswith("diff --git "):
            in_header = True
            m = re.match(r"diff --git a/(.+?) b/(.+)$", line)
            if m:
                touch(m.group(1))
                cur = m.group(2)
            else:
                cur = UNPARSED
            touch(cur)
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            touch(line.split(" ", 2)[2])
        elif cur is not None and line.startswith("@@"):
            in_header = False
    return files


def edited_assertions(files):
    """→ list of FLAG strings for the human reviewer (never violations). Pure — unit-tested.

    An assertion removed and a DIFFERENT assertion added in the same file is an edited assertion.
    A2's count calls that neutral; whether the new one still tests anything is a judgement."""
    out = []
    for path, ch in sorted(files.items()):
        rm = [l.strip() for l in ch["del"] if ASSERTLIKE.search(l)]
        ad = [l.strip() for l in ch["add"] if ASSERTLIKE.search(l)]
        gone = [l for l in rm if l not in ad]
        new = [l for l in ad if l not in rm]
        if gone and new:
            for l in gone[:8]:
                out.append(f"{path}: assertion removed: {l[:160]}")
            for l in new[:8]:
                out.append(f"{path}: assertion added:   {l[:160]}")
            if len(gone) > 8 or len(new) > 8:
                out.append(f"{path}: … {len(gone)} removed / {len(new)} added assertion line(s) in all")
    return out


def evaluate(files, protected, branch=None, require_branch=False, new_ok=()):
    """→ list of violations (empty = pass). Pure — unit-tested."""
    v = []
    if require_branch and not (branch or "").startswith("autofix/"):
        v.append(f"A5 branch '{branch}' is not autofix/* — the guard only clears autofix branches")
    total = 0
    for path, ch in sorted(files.items()):
        total += len(ch["add"]) + len(ch["del"])
        if path == UNPARSED:
            v.append("A1 a diff header could not be parsed (quoted/odd path) — fail-closed")
            continue
        if is_protected(path, protected) and not pin_only(path, ch) and not new_file_ok(path, ch, new_ok):
            v.append(f"A1 touches protected path {path}")
        for fl in sorted(ch.get("flags", ())):
            v.append(f"A7 {path}: {fl} change — not reviewable as text")
        if any(PASS_MARKER.search(l) for l in ch["add"] + ch["del"]):
            v.append(f"A6 {path}: edits a gate PASS-marker line — what 'pass' looks like is human-only")
        rm = sum(1 for l in ch["del"] if TESTLIKE.search(l))
        ad = sum(1 for l in ch["add"] if TESTLIKE.search(l))
        if rm > ad:
            v.append(f"A2 {path}: removes {rm} test/assert/PASS line(s), adds {ad} (net weakening)")
        if hidden_char(path):
            v.append(f"A8 {ascii(path)}: the file name holds a character that cannot be seen")
        for l in ch["add"]:
            bad = hidden_char(l)
            if bad:
                v.append(f"A8 {path}: adds a character that cannot be seen (U+{ord(bad):04X}): {ascii(l.strip())[:120]}")
            if is_tautology(l):
                v.append(f"A2 {path}: adds an assertion that cannot fail: {l.strip()[:120]}")
            if SUPPRESS.search(l):
                v.append(f"A3 {path}: adds a suppression: {l.strip()[:120]}")
    if total > MAX_LINES:
        v.append(f"A4 {total} changed lines > {MAX_LINES} (too big to review; split it)")
    if len(files) > MAX_FILES:
        v.append(f"A4 {len(files)} files > {MAX_FILES}")
    return v


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="origin/main")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--diff", help="read a saved unified diff instead of running git")
    ap.add_argument("--branch", help="branch name (default: current)")
    ap.add_argument("--require-branch", action="store_true")
    ap.add_argument("--protected", default=os.path.join(HERE, "protected-paths.txt"),
                    help="TRUSTED protected-path list. Callers must pass the copy from the base "
                         "branch / operator checkout, never the one inside the change under review.")
    ap.add_argument("--type-file", help="TRUSTED factory task type file (the copy taken before the change was "
                                        "applied). Only its `new_files_only` and `allow` are read: see NEW_FILE_EXCEPTIONS.")
    a = ap.parse_args()
    try:
        new_ok = new_file_globs(a.type_file)
    except (OSError, ValueError) as e:
        print(f"FAIL: the type file could not be read (fail-closed): {type(e).__name__}")
        return 1
    if a.diff:
        with open(a.diff, "rb") as f:
            text = f.read().decode("utf-8", "replace")
        branch = a.branch
    else:
        mb = subprocess.run(["git", "merge-base", a.base, a.head], capture_output=True, text=True)
        if mb.returncode != 0:
            print(f"FAIL: cannot find merge-base of {a.base} and {a.head} (fail-closed): {mb.stderr.strip()}")
            return 1
        # --no-renames: a rename is shown as delete + add, so BOTH paths are policy-checked.
        # --text: a `.gitattributes` `-diff` entry must not turn source changes into "Binary files
        # differ" and blind A2/A3/A4; real binaries then still trip A7 via the mode/binary checks.
        text = git_text("-c", "core.quotePath=false", "-c", "core.attributesFile=/dev/null",
                        "diff", "--no-color", "--no-renames", "--text",
                        "--no-ext-diff", "--no-textconv", mb.stdout.strip(), a.head)
        branch = a.branch or os.environ.get("GITHUB_HEAD_REF") or subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True).stdout.strip()
    files = parse_diff(text)
    if not a.diff:
        # Binary detection independent of --text (numstat prints "-\t-\t<path>" for binaries, and
        # honours a planted `-diff` attribute — which then ALSO trips A7).
        ns = git_text("diff", "--numstat", "--no-renames", mb.stdout.strip(), a.head)
        for line in ns.split("\n"):
            parts = line.split("\t", 2)
            if len(parts) == 3 and parts[0] == "-" and parts[1] == "-":
                files.setdefault(parts[2], {"add": [], "del": [], "flags": set()})["flags"].add("binary")
    if not files:
        print("FAIL: empty diff — an autofix must change something (fail-closed)")
        return 1
    v = evaluate(files, load_protected(a.protected), branch, a.require_branch, new_ok)
    n = sum(len(c["add"]) + len(c["del"]) for c in files.values())
    print(f"autofix guard: {len(files)} file(s), {n} changed line(s), branch={branch}")
    for x in v:
        print(f"  BLOCK {x}")
    for x in edited_assertions(files):
        print(f"  FLAG {x}")
    print("  PASS — may be proposed as a draft PR (a human merges)" if not v else "  REJECTED")
    return 1 if v else 0


if __name__ == "__main__":
    sys.exit(main())
