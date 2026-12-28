#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The cleanup run's finder (ADR 0084 D8, F6). Deterministic; no model in here. Stdlib only.

    find.py dead-refs --root DIR [--json] [--limit N]
                        every dead reference in the tracked documentation, from the HEAD tree of DIR
    find.py file-issue --repo OWNER/NAME --findings FILE
                        file AT MOST ONE issue for the first finding no earlier issue carries (open or closed);
                        .github/workflows/factory-cleanup.yml runs this once a week

What it looks at: the tracked `docs/**/*.md` files, except docs/adr/ (decisions as they were taken), docs/factory/
(the factory's own record), docs/research/ (dated research), docs/PATHS.md (the old -> new path table of the
repository merge) and every document whose path carries a date (DATED_RX: a plan, review, status report or evidence
as of that date), whose text is a record and is not rewritten to match today's tree. Outside fenced code blocks and table rows that
begin with a date (a log entry, DATED_ROW_RX),
on a line that does not say (with the line before it, when that one continues the paragraph) that the name is gone
or not yet there (docs_fix.EXEMPT_RX: removed, deleted, historical, no
longer, not in this repository, git show; and EXTRA_EXEMPT_RX: renamed, moved, formerly, superseded, retired,
planned, proposed, gitignored, untracked, not tracked, branch, not yet, will be, to be written/added/created,
writes, written by/to, "(new", "(now", "(done", "now `"):

    link    a relative markdown link (`[text](target)`, `[id]: target`) whose target is not a file or directory of
            the tree (docs_fix.resolve_link: a URL with a scheme and a bare `#anchor` are not judged; `/x` is from
            the repository root; a target that climbs out of the repository is dead)
    path    a backticked token that looks like a repository path (run.PATH_TOKEN_RX), has a `/`, starts with a
            directory that exists at the top of the tree, and is not a file or directory of the tree.
            `path:line` is judged by its path part. The form lesson 0005 prescribes, "`P` inside `D`", is judged
            as D/P.

Not judged, because they are not a claim that a path exists today (each would be a false positive):
    a token next to `<`, `>`, `$`, `{`, `}`, `*`, `?`, `[`, `]`, `%`, `=`, `@` or a quote (a placeholder, a variable,
    a brace or glob pattern, a parameter, a string argument of a command); a code span or link written with an
    ellipsis (`os/build/...`, `os/build/…`); a token one of whose segments is a build output or dependency directory
    (BUILD_SEGMENTS); a file token that is the start of a tracked name (`docs/adr/0075` for `docs/adr/0075-….md`;
    a file name cut at a comma); a code span right after the name of another project (UPSTREAM_WORDS: QEMU
    `docs/specs/x.rst`, U-Boot `tools/x.c`, their prebuilt `tools/x`); and build output: a path the checkout's .gitignore files ignore and that the history
    of HEAD never tracked (generated_paths; a removed directory that is ignored now, legacy/linux-tier/, is still
    reported).

Each finding is {file, line, kind, token, id}. `id` is sha256 of "kind\\0file\\0token": not the line number, so an
edit elsewhere in the document does not change it, and the same token twice in one file is one id. Existence is
decided from `git ls-tree -r HEAD` alone, the text from the HEAD blobs: nothing on disk answers for a path.

file-issue lists the repository's issues, open and closed, and takes the ids from those written by the workflow
token (github-actions[bot]) that begin with the marker `<!-- factory-finding <id> -->`. A finding that was filed
once is never filed again, closed-not-fixed included: a declined finding stays declined. It files the first
unfiled finding (in the finder's order: by document, then line) and nothing else. The issue gets no label: a person starts the factory run by adding
`factory:cleanup` (an event made with the workflow token starts no workflow, and the claim refuses a labeller that
is not a person with write access). Any `gh` failure files nothing and exits 1 saying why.

Exit: 0 done (whether or not anything was found or filed); 1 an error, said on stderr.
"""
import argparse
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
# run.py sits beside this file and docs_fix.py in eval/, in the checkout and in factory.yml judge's trusted copy
for _p in (os.path.join(HERE, "eval"), HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import docs_fix  # noqa: E402
import run  # noqa: E402

SCAN_PREFIX = "docs/"
EXCLUDED = ("docs/adr/", "docs/factory/", "docs/research/")
# docs/PATHS.md is the old -> new path table of the 2026-11-07 repository merge: its old paths are gone by design.
EXCLUDED_FILES = ("docs/PATHS.md",)
# A document whose path carries a date (`…-2026-11-05.md`, `metal-evidence/20261108-….md`) is a dated record: a
# plan, a review, a status report or evidence, true as of its date and naming files that were still to be written.
DATED_RX = re.compile(r"(?<!\d)(?:\d{4}-\d{2}-\d{2}|20\d{6})(?!\d)")
# Beyond docs_fix.EXEMPT_RX: words that say, on the same line, that the name is an old one, or a file still to be
# written. Finder only (a docs-fix patch is judged by docs_fix's own rule).
EXTRA_EXEMPT_RX = re.compile(r"(?i)\b(?:renamed|moved|formerly|superseded|retired|planned|proposed|gitignored|"
                             r"untracked|not tracked|branch(?:es)?|not yet|will be|to be (?:written|added|created))\b"
                             r"|\b(?:writes|written (?:by|to))\b|\((?:new|now|done)\b|\bnow\s+`")
# A code span right after one of these words names a file in ANOTHER project's tree (QEMU `docs/specs/x.rst`,
# U-Boot `tools/x.c`, their prebuilt `tools/x`), which shares a top-level name with this one.
UPSTREAM_WORDS = {"qemu", "qemu's", "u-boot", "u-boot's", "upstream", "upstream's", "vendor", "vendor's", "their",
                  "prebuilt", "linux", "linux's", "friendlyelec", "friendlyelec's", "rockchip", "rockchip's", "edk2",
                  "tf-a", "openwrt", "buildroot", "zephyr"}
LAST_WORD_RX = re.compile(r"([A-Za-z0-9'_-]+)\s*$")
KINDS = ("link", "path")
KIND_WORDS = {"link": "relative markdown link", "path": "backticked repository path"}
# A character next to a token that makes it a pattern, a placeholder or a parameter, not a path.
SKIP_AROUND = set("<>${}*?[]%=@\"'")
ELLIPSIS_RX = re.compile(r"\.\.\.|…")
BUILD_SEGMENTS = {"target", "out", "dist", "node_modules", ".astro", "__pycache__", "build-out"}
MARKER = "<!-- factory-finding {} -->"
MARKER_RX = re.compile(r"<!-- factory-finding ([0-9a-f]{64}) -->")
ISSUES_JQ = ('.[] | select((.body // "") | startswith("<!-- factory-finding ")) | '
             '{number, state, login: (.user.login // ""), head: ((.body // "")[0:100])}')
LABEL = "factory:cleanup"
TITLE_CAP = 200
FIELD_CAP = 70
QUOTE_CAP = 160
SAFE_RX = re.compile(r"[^A-Za-z0-9._/~+-]")


# ---------------------------------------------------------------- pure: the rules
def finding_id(kind: str, file: str, token: str) -> str:
    return hashlib.sha256(f"{kind}\0{file}\0{token}".encode("utf-8", "replace")).hexdigest()


def scanned(path: str) -> bool:
    return (path.startswith(SCAN_PREFIX) and path.endswith(".md") and not path.startswith(EXCLUDED)
            and path not in EXCLUDED_FILES and not DATED_RX.search(path))


DATED_ROW_RX = re.compile(r"^\s*\|\s*\**\d{4}-\d{2}-\d{2}\b")


def exempt(line: str) -> bool:
    return bool(docs_fix.EXEMPT_RX.search(line) or EXTRA_EXEMPT_RX.search(line))


def context(lines: list, i: int) -> str:
    """Line i (0-based) with the line before it when that one continues the same paragraph (not blank, not a table
    row, not a heading, not a list item start on line i): a sentence that says a name is gone may break before it."""
    cur = lines[i]
    prev = lines[i - 1] if i > 0 else ""
    if (not prev.strip() or prev.lstrip().startswith(("|", "#")) or cur.lstrip().startswith(("|", "#", "- ", "* "))
            or re.match(r"\s*\d+\.\s", cur)):
        return cur
    return prev + " " + cur


def short_form(path: str, tree: tuple) -> bool:
    """Is `path` the start of a tracked name in its own directory (`docs/adr/0075` for `docs/adr/0075-x.md`, or a
    file name cut at a comma by the token rules)? Then it names something that exists, written short."""
    if path.endswith("/"):
        return False
    p = path
    return any(f.startswith(p) and f[len(p)] != "/" for f in tree[0] if len(f) > len(p))


def top_dirs(tree: tuple) -> set:
    return {d for d in tree[1] if d != "." and "/" not in d}


def _path_tokens(span: str, tops: set) -> list:
    """The repository-path tokens of one code span that the finder judges (module docstring)."""
    if ELLIPSIS_RX.search(span):
        return []
    out = []
    for m in run.PATH_TOKEN_RX.finditer(span):
        before, after = span[m.start() - 1:m.start()], span[m.end():m.end() + 1]
        if before in SKIP_AROUND or after in SKIP_AROUND:
            continue
        for c in run.path_candidates("", m.group(0)):
            p = c.rstrip("/")
            segs = p.split("/")
            if len(segs) < 2 or segs[0] not in tops or BUILD_SEGMENTS & set(segs):
                continue
            out.append(c)
    return out


def _link_judged(target: str) -> bool:
    t = target.strip()
    if t.startswith("<") and t.endswith(">"):
        t = t[1:-1]
    return not (ELLIPSIS_RX.search(t) or any(ch in t for ch in "<>${}*?[]"))


def scan_doc(doc: str, text: str, tree: tuple, generated=None) -> list:
    """Pure. The findings in one document. `generated(path)` says that a path is build output the tree never held
    (default: nothing is)."""
    out, seen = [], set()
    tops = top_dirs(tree)
    gen = generated or (lambda p: False)

    def add(n, kind, tok, **extra):
        if (n, kind, tok) not in seen:
            seen.add((n, kind, tok))
            out.append(dict({"file": doc, "line": n, "kind": kind, "token": tok, "id": finding_id(kind, doc, tok)},
                            **extra))
    fenced = docs_fix.fenced_lines(text)
    lines = [ln.removesuffix("\r") for ln in text.split("\n")]      # numbered as docs_fix.fenced_lines numbers them
    for n, line in enumerate(lines, 1):
        if n in fenced or DATED_ROW_RX.match(line) or exempt(context(lines, n - 1)):
            continue
        for target in docs_fix.link_targets(line):
            if not _link_judged(target):
                continue
            res = docs_fix.resolve_link(doc, target)
            if res is None:
                continue
            if res == "" or not (docs_fix.exists(res, tree) or gen(res)):
                add(n, "link", target.strip(), resolved=res)
        inside = {m.group(1).strip(): m.group(2).strip().strip("/") for m in docs_fix.INSIDE_RX.finditer(line)}
        for sm in docs_fix.CODE_SPAN_RX.finditer(line):
            span = sm.group(2).strip()
            word = LAST_WORD_RX.search(line[:sm.start()])
            if word and word.group(1).lower() in UPSTREAM_WORDS:
                continue
            base = inside.get(span)
            for c in _path_tokens(span, tops):
                if docs_fix.exists(c, tree) or (base and docs_fix.exists(posixpath.join(base, c), tree)) \
                        or short_form(c, tree) or gen(c):
                    continue
                add(n, "path", c)
    return out


def sort_key(f: dict) -> tuple:
    return (f["file"], f["line"], KINDS.index(f["kind"]), f["token"])


def scan(docs: dict, tree_files, generated=None) -> list:
    """Pure. {path: text} of the documents, the tree's files -> every finding, in a fixed order."""
    tree = docs_fix.tree_index(tree_files)
    found = []
    for doc in sorted(docs):
        if scanned(doc):
            found += scan_doc(doc, docs[doc], tree, generated)
    return sorted(found, key=sort_key)


# ---------------------------------------------------------------- git
def git(root: str, *args, stdin: str = None) -> str:
    p = subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=root, input=stdin, capture_output=True,
                       text=True, errors="replace")
    if p.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {docs_fix.plain(p.stderr.strip(), 300)}")
    return p.stdout


def read_tree(root: str, ref: str = "HEAD", only=None) -> tuple:
    """(commit, tree files, {doc: text}) of `ref`, read with git only. `only`: read just these documents."""
    sha = docs_fix.commit(root, ref)
    files = [p for p in git(root, "ls-tree", "-r", "-z", "--name-only", sha).split("\0") if p]
    docs = {}
    for path in files:
        if scanned(path) and (only is None or path in only):
            docs[path] = git(root, "cat-file", "blob", f"{sha}:{path}")
    return sha, files, docs


def generated_paths(root: str, sha: str, paths) -> set:
    """The paths among `paths` that are build output: ignored by the checkout's .gitignore files
    (`git check-ignore --no-index`) AND never tracked in the history of `sha`. A path that was tracked once and is
    ignored now (legacy/linux-tier/, removed and then ignored) is a removed path, not build output."""
    paths = sorted({p for p in paths if p})
    if not paths:
        return set()
    p = subprocess.run(["git", "-c", "core.quotePath=false", "check-ignore", "--no-index", "--stdin", "-z"], cwd=root,
                       input="\0".join(paths) + "\0", capture_output=True, text=True, errors="replace")
    if p.returncode not in (0, 1):
        raise RuntimeError(f"git check-ignore failed: {docs_fix.plain(p.stderr.strip(), 300)}")
    ignored = {x for x in p.stdout.split("\0") if x}
    return {x for x in ignored if not git(root, "log", "-1", "--format=%H", sha, "--", x).strip()}


def dead_refs(root: str, ref: str = "HEAD", only=None) -> tuple:
    """(commit, findings, {doc: text}) of the tree at `ref` (`only`: of these documents alone): a first pass finds
    the candidates, then the ones that are build output (generated_paths) are dropped by a second pass with that
    answer."""
    sha, files, docs = read_tree(root, ref, only)
    first = scan(docs, files)
    cands = [f.get("resolved") if f["kind"] == "link" else f["token"] for f in first]
    gen = generated_paths(root, sha, cands)
    return sha, (scan(docs, files, gen.__contains__) if gen else first), docs


# ---------------------------------------------------------------- the issue
def safe(text, cap: int = FIELD_CAP) -> str:
    """A file name or token as it may appear in an issue title or inside a code span: path characters only, cut."""
    s = SAFE_RX.sub("?", str(text))
    return s if len(s) <= cap else s[:cap - 1] + "~"


def quoted(line: str) -> str:
    """The document's line as an indented code block line: printable ASCII, cut. Nothing in it is rendered."""
    s = docs_fix.plain(str(line).replace("\t", "    ").strip(), QUOTE_CAP)
    return "    " + s


def issue_title(f: dict) -> str:
    t = f"cleanup: {safe(f['file'])} line {int(f['line'])} names {safe(f['token'])}, which is not in the repository"
    return t[:TITLE_CAP]


def issue_body(f: dict, line_text: str, commit: str) -> str:
    """The issue text: the marker first (the only place a marker counts), the evidence, what is expected, and how a
    run starts. Every value from the tree is reduced to path characters or quoted as code."""
    tok, doc = safe(f["token"]), safe(f["file"])
    why = (f"the link resolves to `{safe(f.get('resolved') or '(outside the repository)')}`, which is not a file or "
           "directory of the tree" if f["kind"] == "link" else "it is not a file or directory of the tree")
    return "\n".join([
        MARKER.format(f["id"]),
        "**A dead reference, found by the weekly cleanup run** (`tools/factory/find.py dead-refs`, ADR 0084 D8; "
        "deterministic, no model).",
        "",
        f"- document: `{doc}`",
        f"- line: {int(f['line'])}",
        f"- kind: {KIND_WORDS.get(f['kind'], 'reference')}",
        f"- names: `{tok}`",
        f"- why: {why} (`git ls-tree -r` of commit {commit[:12] if re.fullmatch(r'[0-9a-f]{40}', commit) else 'unknown'})",
        "",
        "The line as it reads:",
        "",
        quoted(line_text),
        "",
        "**What is expected.** One of two fixes, decided from the tree: point the reference at the file that exists "
        "now, when the tree holds one that is plainly what was meant; or, when it has none, say plainly that the "
        "target was removed (keep the name, drop the link). Never a guessed path. This finding only: one concern "
        "per pull request.",
        "",
        f"A person starts the factory run by adding the label `{LABEL}`.",
        "",
    ])


# ---------------------------------------------------------------- GitHub (file-issue)
def gh(*args) -> str:
    p = subprocess.run(["gh", *args], capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:2])} failed (exit {p.returncode}): "
                           f"{docs_fix.plain(p.stderr.strip(), 300)}")
    return p.stdout


def filed_ids(repo: str, gh_fn=None) -> set:
    """The ids already filed: from every issue, open or closed, written by the workflow token, whose body BEGINS
    with the marker. A marker anywhere else, or in an issue written by anyone else, does not count (so nobody can
    suppress a finding by writing its marker). Raises when the list cannot be read."""
    out = set()
    for doc in run.json_stream((gh_fn or gh)("api", "--paginate", f"repos/{repo}/issues?state=all&per_page=100",
                                             "-q", ISSUES_JQ)):
        if not isinstance(doc, dict) or not isinstance(doc.get("head"), str) or not isinstance(doc.get("login"), str):
            raise ValueError("the issue list is not in the expected shape")
        m = MARKER_RX.match(doc["head"])
        if m and doc["login"] == run.BOT_LOGIN:
            out.add(m.group(1))
    return out


def unique(findings: list) -> list:
    """The first finding of each id, in order."""
    seen, out = set(), []
    for f in findings:
        if f["id"] not in seen:
            seen.add(f["id"])
            out.append(f)
    return out


def load_findings(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list) or not isinstance(doc.get("lines"), dict):
        raise ValueError("the findings file is not `find.py dead-refs --json` output")
    for f in doc["findings"]:
        if not (isinstance(f, dict) and f.get("kind") in KINDS and isinstance(f.get("file"), str)
                and isinstance(f.get("token"), str) and type(f.get("line")) is int
                and re.fullmatch(r"[0-9a-f]{64}", str(f.get("id"))) and f["id"] == finding_id(f["kind"], f["file"], f["token"])):
            raise ValueError("a finding in the findings file is not in the expected shape")
    return doc


def file_issue(repo: str, doc: dict, gh_fn=None, say=print) -> str:
    """File at most one issue. Returns its URL, or "" when there was nothing new to file. Raises on any failure,
    before anything is filed when the list of filed findings cannot be read."""
    if not run.REPO_RX.match(repo or ""):
        raise ValueError("the repository name could not be read")
    findings = unique(doc["findings"])
    if not findings:
        say("no dead references found; nothing filed")
        return ""
    done = filed_ids(repo, gh_fn)
    todo = [f for f in findings if f["id"] not in done]
    say(f"{len(findings)} distinct finding(s), {len(findings) - len(todo)} already filed (open or closed)")
    if not todo:
        say("every finding has been filed before; nothing filed")
        return ""
    f = todo[0]
    line_text = doc["lines"].get(f["id"], "")
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as tf:
        tf.write(issue_body(f, line_text, str(doc.get("commit") or "")))
        body_file = tf.name
    try:
        url = (gh_fn or gh)("issue", "create", "--repo", repo, "--title", issue_title(f), "--body-file", body_file).strip()
    finally:
        os.unlink(body_file)
    say(f"filed {docs_fix.plain(url, 200)} for {safe(f['file'])} line {f['line']} ({f['kind']} {safe(f['token'])}); "
        f"{len(todo) - 1} more unfiled finding(s) wait for later runs (one per run)")
    return url


# ---------------------------------------------------------------- CLI
def as_json(sha: str, findings: list, limit: int = None, docs: dict = None) -> dict:
    """The --json document: every finding (cut to `limit`) and, per id, the text of its first line (for the issue)."""
    shown = findings if limit is None else findings[:limit]
    lines = {}
    if docs is not None:
        for f in shown:
            if f["id"] not in lines:
                lines[f["id"]] = (docs[f["file"]].splitlines() or [""])[f["line"] - 1]
    return {"commit": sha, "count": len(findings), "distinct": len({f["id"] for f in findings}),
            "findings": shown, "lines": lines}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("dead-refs")
    d.add_argument("--root", required=True, help="the repository (only git reads it)")
    d.add_argument("--json", action="store_true")
    d.add_argument("--limit", type=int)
    fi = sub.add_parser("file-issue")
    fi.add_argument("--repo", required=True)
    fi.add_argument("--findings", required=True, help="`find.py dead-refs --json` output")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "dead-refs":
            if a.limit is not None and a.limit < 0:
                raise ValueError("--limit must not be negative")
            sha, findings, docs = dead_refs(a.root)
            if a.json:
                print(json.dumps(as_json(sha, findings, a.limit, docs), sort_keys=True))
            else:
                shown = findings if a.limit is None else findings[:a.limit]
                for f in shown:
                    print(f"{docs_fix.plain(f['file'])}:{f['line']}: {f['kind']} {docs_fix.plain(f['token'])} "
                          f"[{f['id'][:12]}]")
                print(f"dead references: {len(findings)} in {len({f['file'] for f in findings})} document(s), "
                      f"{len({f['id'] for f in findings})} distinct" + (f" ({len(shown)} shown)" if len(shown) < len(findings) else ""))
            return 0
        file_issue(a.repo, load_findings(a.findings))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as e:
        print(f"ERROR: find.py {a.cmd}: {docs_fix.plain(e, 400)}; nothing was filed" if a.cmd == "file-issue"
              else f"ERROR: find.py {a.cmd}: {docs_fix.plain(e, 400)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
