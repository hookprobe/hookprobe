#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Two weekly looks at things that no gate can see (ADR 0084, Amendment A5). No model in here. Standard library only.

    watch.py films     --root DIR [--all]            approved films whose proof has changed since the film was made
    watch.py parts     --root DIR --week N [--count K] [--part P]   the parts whose tests are measured this week, or P alone
    watch.py gaps      --root DIR --part P --missed FILE [--tried N]   what the measurement of one part found
    watch.py file      --repo OWNER/NAME FILE...     file AT MOST ONE new issue from the findings in these files

films   A film names its proof for every scene (ADR 0096, D5): a claim, a file, or `file:symbol`. Gate g0 sees whether
        the file is there and the claim approved, on every change. It does not see that a function which the film
        explains does something else today, or that a screen it shows was changed. This does: the text of the symbol, or
        for a real screen (`footage`) the whole file, now and when the film was last drawn. An approval draws nothing, so
        what changed before the yes is told too. Only approved films, unless --all: a proposal is still being worked on. That something changed does not say that the film is
        wrong. A person looks.
gaps    `cargo mutants` put faults into one part, one at a time, and ran its tests. The faults that no test noticed are
        listed. Some of them change nothing that anybody could notice; a person decides.
file    The marker and the rules of find.py: an issue of the workflow token that begins with the marker counts, open or
        closed, so nothing is filed twice and what was declined stays declined. The issue has no label, so it starts nothing.

Exit: 0 done, with or without findings; 1 an error, said on stderr.
"""
import argparse
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import find  # noqa: E402

FILMS = "brand/films/"
# Workspaces whose parts take turns, and the members without tests of their own: checks for the others.
TURNS = {"os/rf": {"rf-fuzz"}}
NAME_RX = re.compile(r"^[a-z][a-z0-9-]{0,40}$")
MISSED_RX = re.compile(r"^(?P<file>[A-Za-z0-9_./-]+\.rs):(?P<line>\d+):(?P<col>\d+): (?P<what>.+)$")
SHOWN = 25
# The parts of a film project that say something about the film. Whoever changes them draws nothing.
PAPERS = ("state", "stage", "looks", "review", "answers", "delivers", "sources", "references", "brief")
LABEL = "factory:rf-test"
WRITES = "os/rf/"         # the only parts for which that type may write a test
# A crate with a lockfile of its own, measured by hand only (`--part`): the run tells the result and files nothing.
ALONE_RX = re.compile(r"^os/kernel/[a-z][a-z0-9-]{0,40}$")
# What may stand before the word that declares: `pub const unsafe extern "C" fn` is a function, `const LIMIT` is a constant.
BEFORE = r"(?:export |default |pub(?:\([a-z]+\))? |async |unsafe |extern (?:\"[^\"\n]*\" )?(?=fn )|const (?=(?:async |unsafe |extern |fn )))*"
DECLARES = r"^(?P<indent>\s*)" + BEFORE + r"(?:fn|struct|enum|union|trait|mod|const|static|type|def|class|function|interface|let)\s+(?:mut\s+)?{}\b"


# ---------------------------------------------------------------- films
def symbol(text, name):
    """The lines of `text` that declare `name`, up to the end of its block. None: it is not there."""
    lines, rx = text.splitlines(), re.compile(DECLARES.format(re.escape(name)))
    for i, line in enumerate(lines):
        m = rx.match(line)
        if not m:
            continue
        if line.rstrip().endswith(";") or line.rstrip().endswith("}") and line.count("{") == line.count("}"):
            return line
        python = line.rstrip().endswith(":")
        for j in range(i + 1, len(lines)):
            rest = lines[j][len(m["indent"]):].rstrip()
            if lines[j].startswith(m["indent"]) and rest[:1] in ("}", "]", ")"):
                # `) -> bool {` ends the parameters, not the function; so does `)` with `where` or `{` on the next line
                after = next((ln.strip() for ln in lines[j + 1:] if ln.strip()), "")
                python = python or rest[0] == ")" and rest[-1] == ":"
                if rest[-1] in "{([<:" or rest[0] == ")" and rest[-1] != ";" and re.match(r"where\b|\{", after):
                    continue
                return "\n".join(lines[i:j + 1])
            if python and lines[j].strip() and len(lines[j]) - len(lines[j].lstrip()) <= len(m["indent"]):
                return "\n".join(lines[i:j]).rstrip()        # Python: the block ends where the indent does
        return "\n".join(lines[i:])
    return None


def refs(film):
    """(scene, file, symbol or None) for every proof that can go out of date without a gate seeing it."""
    for s in film.get("scenes") or []:
        for ref in s.get("proof") or []:
            file, _, name = ref.partition(":")
            if "/" in file and (name or s.get("kind") == "footage"):
                yield s.get("id", "?"), file, name or None


def stale(film, then, now):
    """Pure. `then` and `now` give the text of a file, or None. A list of (scene, reference, what happened)."""
    out = []
    for scene, file, name in refs(film):
        old, new = then(file), now(file)
        if name:
            old, new = (None if t is None else symbol(t, name) for t in (old, new))
        ref = f"{file}:{name}" if name else file
        if new is None:
            out.append((scene, ref, "is not there any more" if old is not None else "was not there when the film was made, and is not there now"))
        elif old != new:
            out.append((scene, ref, "has changed" if old is not None else "was not there when the film was made"))
    return out


def drawn(root, head, path):
    """The commit at which the film was last drawn: more than its papers changed, or its report names other finished files."""
    report = path.rsplit("/", 1)[0] + "/report.md"

    def at(commit, file):
        there = find.git(root, "ls-tree", commit, "--", file)
        return find.git(root, "cat-file", "blob", f"{commit}:{file}") if there else ""

    def film(commit):
        project, measured = at(commit, path), at(commit, report)
        return {k: v for k, v in json.loads(project or "{}").items() if k not in PAPERS}, re.findall(r"SHA-256 `([0-9a-f]+)", measured)
    commits = find.git(root, "log", "--format=%H", head, "--", path, report).split()
    for new, old in zip(commits, commits[1:]):
        if film(new) != film(old):
            return new
    return commits[-1]


def films(root, every=False):
    head = find.docs_fix.commit(root, "HEAD")
    tree = [p for p in find.git(root, "ls-tree", "-r", "-z", "--name-only", head).split("\0") if p]
    have, out = {}, []

    def at(commit):
        have.setdefault(commit, set(p for p in find.git(root, "ls-tree", "-r", "-z", "--name-only", commit).split("\0") if p))
        return lambda p: find.git(root, "cat-file", "blob", f"{commit}:{p}") if p in have[commit] else None
    for path in tree:
        if not (path.startswith(FILMS) and path.endswith("/film.json")):
            continue
        film = json.loads(at(head)(path))
        if not every and film.get("state") != "approved" and film.get("stage") not in ("approved", "distributed"):
            continue
        made = drawn(root, head, path)
        rows = stale(film, at(made), at(head))
        if rows:
            out.append({"id": find.finding_id("film", path, made), "title": f"film: what \"{film.get('name', '?')}\" shows has changed since it was made",
                        "body": [f"**The film `{path}` names proof that is no longer what it was** (weekly look, `tools/factory/watch.py films`; no model). The film was last drawn in {made[:12]}.", "",
                                 "| Scene | Proof | |", "|---|---|---|", *(f"| {find.safe(a)} | `{find.safe(b, 120)}` | {c} |" for a, b, c in rows), "",
                                 "This does not say that the film is wrong. Somebody who knows the film looks: does it still show what the product does? If yes, close this. If not, change the project, and take the film down until the new one is approved."]})
    return out


# ---------------------------------------------------------------- weak tests
def members(root):
    out = []
    for space, without in TURNS.items():
        with open(os.path.join(root, space, "Cargo.toml"), encoding="utf-8") as fh:
            found = re.search(r"^members\s*=\s*\[(.*?)\]", fh.read(), re.S | re.M)
        names = re.findall(r'"([^"]+)"', found[1]) if found else []
        if not names or not all(NAME_RX.match(n) for n in names):
            raise ValueError(f"the members of {space} cannot be read")
        out += [f"{space}/{n}" for n in sorted(names) if n not in without]
    return out


def turn(parts, week, count):
    """`count` parts for this week; after all had their turn it begins again."""
    count = min(count, len(parts))
    return [parts[(week * count + i) % len(parts)] for i in range(count)]


def gaps(root, part, missed, tried=None):
    if part not in members(root):
        raise ValueError("not a part that takes turns")
    rows = []
    for line in missed.splitlines():
        m = MISSED_RX.match(line.strip())
        if line.strip() and not m:
            raise ValueError("a line of the measurement is not in the expected form")
        if m:
            rows.append((m["file"], f"{m['line']}:{m['col']}", m["what"]))
    if not rows:
        return []
    rows.sort(key=lambda r: (r[0], *map(int, r[1].split(":"))))
    what = "\n".join(sorted(f"{f} {w}" for f, _, w in rows))      # without line numbers: moving code is not a new finding
    clean = lambda t: find.docs_fix.plain(t, 160).replace("`", "'").replace("|", "/")
    more = [f"", f"And {len(rows) - SHOWN} more; the run has the whole list."] if len(rows) > SHOWN else []
    return [{"id": find.finding_id("test-gap", part, what), "title": f"test gap: {part}, {len(rows)} fault(s) that no test of it notices",
             "body": [f"**Faults were put into `{part}` one at a time, and its own tests still passed with these** (weekly look, `cargo mutants`, no model). "
                      + (f"{tried} faults were tried." if tried else ""), "",
                      "| Where | The fault |", "|---|---|", *(f"| `{find.safe(f, 100)}` line {n} | `{clean(w)}` |" for f, n, w in rows[:SHOWN]), *more, "",
                      "Not every line needs a test. A fault that changes nothing anybody can notice, or that another part's tests catch, may stay. Whoever owns this part decides. "
                      "If all may stay, close this, and the same list is not filed again.",
                      *(["", f"A person can have the factory write one test file for them: the label `{LABEL}`."] if part.startswith(WRITES) else [])]}]


# ---------------------------------------------------------------- one issue
def file_one(repo, findings, gh=None, say=print):
    if not find.run.REPO_RX.match(repo or ""):
        raise ValueError("the repository name could not be read")
    for f in findings:
        if not (isinstance(f, dict) and re.fullmatch(r"[0-9a-f]{64}", str(f.get("id"))) and isinstance(f.get("title"), str) and isinstance(f.get("body"), list)):
            raise ValueError("a finding is not in the expected form")
    done = find.filed_ids(repo, gh) if findings else set()
    todo = [f for f in find.unique(findings) if f["id"] not in done]
    say(f"{len(findings)} finding(s), {len(todo)} of them new")
    if not todo:
        return ""
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as fh:
        fh.write("\n".join([find.MARKER.format(todo[0]["id"]), *todo[0]["body"], ""]))
    try:
        url = (gh or find.gh)("issue", "create", "--repo", repo, "--title", todo[0]["title"][:find.TITLE_CAP], "--body-file", fh.name).strip()
    finally:
        os.unlink(fh.name)
    say(f"filed {find.docs_fix.plain(url, 200)}; {len(todo) - 1} wait for the next run")
    return url


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("films", "parts", "gaps"):
        sub.add_parser(name).add_argument("--root", required=True)
    sub.choices["films"].add_argument("--all", action="store_true")
    sub.choices["parts"].add_argument("--week", type=int, required=True)
    sub.choices["parts"].add_argument("--count", type=int, default=3)
    sub.choices["parts"].add_argument("--part", default="")
    sub.choices["gaps"].add_argument("--part", required=True)
    sub.choices["gaps"].add_argument("--missed", required=True)
    sub.choices["gaps"].add_argument("--tried", type=int)
    f = sub.add_parser("file")
    f.add_argument("--repo", required=True)
    f.add_argument("files", nargs="*")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "films":
            print(json.dumps(films(a.root, a.all)))
        elif a.cmd == "parts":
            parts = members(a.root)
            alone = ALONE_RX.match(a.part) and os.path.isfile(os.path.join(a.root, a.part, "Cargo.lock"))
            if a.part and a.part not in parts and not alone:
                raise ValueError("not a part that takes turns")
            print(json.dumps([a.part] if a.part else turn(parts, a.week, a.count)))
        elif a.cmd == "gaps":
            with open(a.missed, encoding="utf-8") as fh:
                print(json.dumps(gaps(a.root, a.part, fh.read(), a.tried)))
        else:
            found = []
            for path in sorted(a.files):
                with open(path, encoding="utf-8") as fh:
                    found += json.load(fh)
            file_one(a.repo, found)
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as e:
        print(f"ERROR: watch.py {a.cmd}: {find.docs_fix.plain(e, 400)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
