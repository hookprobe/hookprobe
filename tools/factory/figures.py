# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0100: docs/factory/machine-figures.json, the list of what one heqk machine says about itself, is valid (gate g0).

A figure that is called `served` has its request and every key in the kernel's source, in the image for the CM5 and in the
one for a cloud machine (or it says `"not_on": ["cloud"]` and why). One that is `missing` has an owner and a reason. Each name
is there once. The check reads the source: what a running machine answers, it cannot know.

`store` says how a figure is kept over time (docs/design/hsde-counts-2027-01-02.md): its number, the unit it is stored in and
its parts, or why it is not stored. A record holds the number and not the name, so a number is there once, and what was on
`main` keeps its number, its kind, its unit and its parts for ever. That second half is checked against the list as it is at
the common commit with `origin/main`; where git cannot say, the check says so and does not guess.

Usage: figures.py check
"""
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import plan  # noqa: E402
import run  # noqa: E402

LIST = "docs/factory/machine-figures.json"
CLOUD = "tools/ci/cloud-features.txt"
NAME_RX = re.compile(r"(?:machine|signin|visitors|tunnel|answer)(?:\.[a-z][a-z0-9_]*)+")
KINDS = ("fact", "level", "counter")
BASE = {"name", "unit", "kind", "state", "store"}
# The unit a value is stored in. A value has 32 bits, so bytes are never stored as bytes.
UNITS = ("count", "KiB", "microseconds", "seconds", "per_thousand", "yes_no")
MOST = 0xFFFF  # a figure's number and a part's number each have 16 bits; part 0 means "no parts"
PART_RX = re.compile(r"[a-z][a-z0-9_-]*")
LIST_RX = r"pub const {}: \[&str; [A-Za-z0-9_]+\] = \[([^\]]*)\];"
SERVED, MISSING = BASE | {"api", "not_known"}, BASE | {"owner", "why"}
MAY = {"note", "not_on"}


def number(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= MOST


def kernel_list(src, name):
    """The names of `pub const NAME: [&str; N] = [...]` in a kernel file, or None."""
    m = re.search(LIST_RX.format(re.escape(name)), src or "")
    return re.findall(r'"([^"]*)"', m.group(1)) if m else None


def store_problems(f, read) -> list:
    """How the figure is kept over time: a number, and a unit with its parts or the reason why it is not stored."""
    s = f.get("store")
    if not isinstance(s, dict) or not number(s.get("number")):
        return [f"`store` must have a `number` from 1 to {MOST}"]

    def sentence(k):
        return isinstance(s.get(k), str) and bool(s[k].strip())
    if "not" in s:
        return [] if set(s) == {"number", "not"} and sentence("not") else ["a figure that is not stored has `number` and `not`, which says why"]
    if s.get("unit") not in UNITS or not set(s) <= {"number", "unit", "parts", "parts_of", "each", "note"} or ("note" in s and not sentence("note")):
        return [f"`store` has a `unit` of {', '.join(UNITS)}, and may have parts, parts_of, each and a note"]
    out = []
    if str(f.get("name", "")).endswith("_bytes") and s["unit"] != "KiB":
        out.append("bytes are stored in KiB: a value has 32 bits")
    parts, each = s.get("parts"), s.get("each")
    if "for each" in str(f.get("unit", "")) and parts is None and each is None:
        out.append("the unit says `for each`, so `store` names the parts")
    if (parts is not None and each is not None) or ("parts_of" in s and parts is None):
        return out + ["`store` has `parts` or `each`, never both, and `parts_of` only beside `parts`"]
    if each is not None and not (isinstance(each, dict) and set(each) == {"what", "most"} and number(each["most"])
                                 and isinstance(each["what"], str) and PART_RX.fullmatch(each["what"])):
        out.append("`each` must be {what: a word, most: how many at most}")
    if parts is None:
        return out
    if not isinstance(parts, list) or not parts or not all(isinstance(p, dict) and set(p) == {"number", "name"} and number(p["number"])
                                                            and isinstance(p["name"], str) and PART_RX.fullmatch(p["name"]) for p in parts):
        return out + ["`parts` must be a list of {number, name}"]
    numbers, names = [p["number"] for p in parts], [p["name"] for p in parts]
    if numbers != sorted(set(numbers)) or len(set(names)) != len(names):
        out.append("the parts have rising numbers, and each number and each name once")
    if "parts_of" in s:
        of = s["parts_of"]
        if not (isinstance(of, dict) and set(of) == {"file", "list"} and re.fullmatch(r"os/kernel/(?:hal|kernel)/src/[a-z0-9_/]+\.rs", str(of["file"]))
                and re.fullmatch(r"[A-Z][A-Z0-9_]*", str(of["list"]))):
            return out + ["`parts_of` must be {file: os/kernel/hal|kernel/src/*.rs, list: THE_NAME}"]
        theirs = kernel_list(read(of["file"]), of["list"])
        if theirs is None:
            out.append(f"{of['file']} has no list {of['list']}")
        elif [(p["number"], p["name"]) for p in parts] != [(i + 1, n) for i, n in enumerate(theirs)]:
            out.append(f"the parts must be {of['list']} of {of['file']} in its order, numbered from 1: {', '.join(theirs)}")
    elif f.get("state") == "served":
        keys = {k for a in f.get("api") or [] if isinstance(a, dict) for k in a.get("keys") or []}
        out += [f"the part {n!r} is no key of the answer" for n in names if n not in keys]
    return out


def since_main(old, new) -> list:
    """What was on main stays: no number goes, none changes its kind or its unit, no part goes, and no name moves to another number."""
    def stores(doc):
        figs = doc.get("figures") if isinstance(doc, dict) else None
        return {f["store"]["number"]: f for f in (figs if isinstance(figs, list) else [])
                if isinstance(f, dict) and isinstance(f.get("store"), dict) and number(f["store"].get("number"))}

    def parts(f):
        p = f["store"].get("parts")
        return {x["number"]: x.get("name") for x in (p if isinstance(p, list) else []) if isinstance(x, dict) and number(x.get("number"))}
    was, now, out = stores(old), stores(new), []
    names_now = {f.get("name"): n for n, f in now.items()}
    for n, o in sorted(was.items()):
        c = now.get(n)
        if c is None:
            out.append(f"number {n} ({o.get('name')}) was on main and is gone: a number is never taken away and never used again")
            continue
        for what, a, b in (("kind", o.get("kind"), c.get("kind")), ("stored unit", o["store"].get("unit"), c["store"].get("unit")),
                           ("`each`", (o["store"].get("each") or {}).get("what"), (c["store"].get("each") or {}).get("what"))):
            if a is not None and a != b:
                out.append(f"number {n} ({c.get('name')}): its {what} was {a} on main and is {b}")
        if names_now.get(o.get("name"), n) != n:
            out.append(f"the name {o.get('name')} had number {n} on main and has {names_now[o.get('name')]} now")
        old_parts, new_parts = parts(o), parts(c)
        back = {v: k for k, v in new_parts.items()}
        for k, v in sorted(old_parts.items()):
            if k not in new_parts:
                out.append(f"number {n} ({c.get('name')}): part {k} ({v}) was on main and is gone")
            elif back.get(v, k) != k:
                out.append(f"number {n} ({c.get('name')}): the part {v} had number {k} on main and has {back[v]} now")
    return out


def on_main(root=None, env=None) -> tuple:
    """(the list's text at the common commit with main, where from). The text is None when there is nothing to compare with."""
    root, env = run.ROOT if root is None else root, os.environ if env is None else env

    def git(*a):
        try:
            r = subprocess.run(["git", "-C", root, *a], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return r.stdout.strip() if r.returncode == 0 else None
    head = git("rev-parse", "HEAD")
    if not head:
        return None, "no git history here, so nothing was compared"
    base = None
    for ref in (env.get("CI_SCOPE_BASE"), "origin/main"):
        mb = git("merge-base", ref, "HEAD") if ref and git("rev-parse", "-q", "--verify", ref + "^{commit}") else None
        if mb and mb != head:
            base = mb
            break
    base = base or git("rev-parse", "-q", "--verify", "HEAD~1^{commit}")
    if not base:
        return None, "no commit of main to compare with"
    if git("cat-file", "-e", f"{base}:{LIST}") is None:
        return None, f"the list is new, it is not in {base[:9]}"
    text = git("show", f"{base}:{LIST}")
    return (text, base[:9]) if text else (None, f"could not read the list of {base[:9]}, so nothing was compared")


def figure_problems(f, read) -> list:
    if not isinstance(f, dict) or f.get("state") not in ("served", "missing"):
        return ["`state` must be served or missing"]
    served = f["state"] == "served"
    want, may = (SERVED, MAY) if served else (MISSING, set())
    if not want <= set(f) <= want | may:
        return [f"a {f['state']} figure has the keys {', '.join(sorted(want))}" + (" and may have note, not_on" if served else "")]
    out = [f"`{k}` must be a sentence" for k in sorted(set(f) - {"api", "not_on", "store"}) if not isinstance(f[k], str) or not f[k].strip()]
    if not NAME_RX.fullmatch(str(f["name"])):
        out.append("`name` must be the source and then what is counted, joined by dots")
    if f["kind"] not in KINDS:
        out.append(f"`kind` must be one of {', '.join(KINDS)}")
    if served:
        if "not_on" in f and (f["not_on"] != ["cloud"] or "note" not in f):
            out.append('`not_on` can only be ["cloud"], with a `note` that says why')
        out += plan.api_problems(f["api"], read)
        if "not_on" not in f:
            out += [p for p in plan.api_problems(f["api"], read, CLOUD) if p not in out]
    return out + store_problems(f, read)


def problems(doc, read) -> list:
    if not isinstance(doc, dict) or set(doc) != {"schema", "status", "about", "figures"} or doc["schema"] != 1 \
            or not isinstance(doc["figures"], list) or not doc["figures"]:
        return [f"{LIST} must be {{schema: 1, status, about, figures: [...]}}"]
    if not read(CLOUD):
        return [f"{CLOUD} does not exist"]
    out, seen, numbers = [], set(), {}
    for i, f in enumerate(doc["figures"]):
        name = f.get("name") if isinstance(f, dict) else None
        out += [f"{name or f'figure {i + 1}'}: {p}" for p in figure_problems(f, read)]
        if isinstance(name, str) and name in seen:
            out.append(f"{name}: is there twice")
        seen.add(name if isinstance(name, str) else i)
        n = f["store"].get("number") if isinstance(f, dict) and isinstance(f.get("store"), dict) else None
        if number(n) and numbers.setdefault(n, i) != i:
            out.append(f"{name}: the number {n} is there twice")
    return out


def main(argv=None) -> int:
    if (sys.argv[1:] if argv is None else argv) != ["check"]:
        print(__doc__)
        return 2
    try:
        doc = json.loads(plan.read_tree(LIST) or "")
    except ValueError as e:
        doc, bad = None, [f"{LIST} is no JSON: {e}"]
    else:
        bad = problems(doc, plan.read_tree)
    before, where = on_main()
    if before is not None and doc is not None:
        try:
            bad += since_main(json.loads(before), doc)
        except ValueError:
            where = f"the list of {where} is no JSON, so nothing was compared"
        else:
            where = f"compared with main at {where}"
    for b in bad:
        print(f"FAIL: {b}")
    n = len(doc["figures"]) if not bad else 0
    print(f"machine figures: {n} figure(s), {len(bad)} problem(s); numbers: {where}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
