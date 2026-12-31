#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""What holds the software, the brand and the films together: code -> claim -> film, picture, page, scenario, and code -> guide. No model in here.

    links.py check   --root DIR [--base REF]   gate g0. A claim about us names the code that makes it true, and that code is
                                               there. With REF it also tells what the change touches further down the line;
                                               that part never fails
    links.py claims  --root DIR --month M      claims and guides whose code changed since somebody last compared them, and techniques
                                               of the motion library that show something which changed (a finding for watch.py file)
    links.py figures --root DIR                the same connections as numbers, for section 10 of the monthly report
    links.py show    --root DIR [ID]           the chain of one claim, or of all
    links.py waiting --root DIR                what waits for a person, in all three factories; and what the films wait for
    links.py parts   --root DIR                every part of the three factories, how much is in it, and what reads it
    links.py news    --root DIR [--days N]     new tests and new runs on the device that no claim names: what we could say or show next
    links.py since   --root DIR --list FILE    for a list of guides kept elsewhere ({page: {"compared": COMMIT, "code": [FILE:NAME]}}):
                                               which of the named code is not what it was at COMMIT, as JSON

It reads what is there already: the claims, assets, pages and productions in brand/records/ (ADR 0091), the films in
brand/films/ (ADR 0096), the tests of os/kernel/validate.sh. Its own file is docs/factory/connections.json: for each claim,
and for each guide whose steps stand on it, the code as `file:name`. The name is looked for anywhere in the file, so moving a function inside it changes nothing.
A comparison ignores lines that hold only a comment.

That code has changed does not say that a claim, a guide or a film is wrong. A person looks.

Exit: 0 nothing wrong; 1 findings of `check`, or an error, said on stderr.
"""
import argparse
import collections
import datetime
import functools
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import find  # noqa: E402
import lessons  # noqa: E402
import watch  # noqa: E402

MAP = "docs/factory/connections.json"
CLAIMS, FILMS, MOVES, IDEAS, GATE, RUNS = "brand/records/claims/", "brand/films/", "brand/records/techniques/", "brand/storyboards/", "os/kernel/validate.sh", "docs/design/metal-evidence/"
NO_CODE = ("Planned", "Read at the source", "Retired")      # nothing of ours is there yet, somebody else's product, or gone
LIVE = ("draft", "review", "approved", "published", "restricted")
REF_RX = re.compile(r"(?:os|tools|onboarding)/[A-Za-z0-9_./-]+:[A-Za-z_][A-Za-z0-9_]*")
DAY_RX = re.compile(r"20\d\d-\d\d-\d\d")
ROW_RX = re.compile(r'^\s*"[^"|]+\|(\[[^\]|]+\] PASS)\|impl\|[^|]*\|(.*?)"?$', re.M)
DECLARED = r"^\s*(?:export |default |pub(?:\([a-z]+\))? |async |unsafe )*(?:fn|struct|enum|union|trait|mod|const|static|type|function|class)\s+(?:mut\s+)?{}\b"
CODE = ("os/kernel/", "os/mission-control/src/")          # where a name that has moved is looked for
SHOWN = 20


# ---------------------------------------------------------------- reading
def disk(root):
    def read(rel):
        try:
            with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except (OSError, ValueError):
            return None
    return read


@functools.lru_cache(maxsize=4096)
def blob(root, sha, rel):
    """The text of a file in one commit, or None."""
    try:
        return find.git(root, "cat-file", "blob", f"{sha}:{rel}")
    except RuntimeError:
        return None


def at(root, sha):
    """Reads files as they were in one commit."""
    return lambda rel: blob(root, sha, rel)


def names(root, sha):
    return [p for p in find.git(root, "ls-tree", "-r", "-z", "--name-only", sha).split("\0") if p]


def records(root, folder):
    """{id: record} for every JSON file directly in a folder of brand/records. Whether a record is complete is the brand check's question."""
    out, base = {}, os.path.join(root, "brand", "records", folder)
    for name in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        if name.endswith(".json") and not name.startswith("."):
            with open(os.path.join(base, name), encoding="utf-8") as fh:
                rec = json.load(fh)
            if isinstance(rec, dict):
                out[name[:-5]] = rec
    return out


def films(root):
    out, base = {}, os.path.join(root, FILMS)
    for name in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        path = os.path.join(base, name, "film.json")
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                out[name] = json.load(fh)
    return out


IDEA_RX = re.compile(r"^## (\d+) · (.+?)\s*$(.*?)(?=^## |\Z)", re.S | re.M)
NAMED_RX = re.compile(r"(?<![\w/.-])((?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_-]+\.(?:rs|tsx?|py)):([A-Za-z_]\w*)")
SHORT = ("os/kernel/kernel/src/", "os/kernel/hal/src/", "os/mission-control/src/components/")      # where a scenario's `rules.rs:NAME` is


def scenarios(read, files):
    """The film ideas in brand/storyboards: {number: {"file", "title", "claims", "code": [FILE:NAME, as it is written]}}. `files`: what is in the folder."""
    out = {}
    for path in sorted(f for f in files if f.startswith(IDEAS) and f.endswith(".md")):
        for number, title, text in IDEA_RX.findall(read(path) or ""):
            stands = re.search(r"^\*\*Stands on:\*\*(.*)$", text, re.M)
            if stands:                                   # another numbered heading is no scenario
                out[number] = {"file": path, "title": title, "claims": re.findall(r"`([a-z][a-z0-9-]*)`", stands.group(1)),
                               "code": list(dict.fromkeys(f"{f}:{n}" for f, n in NAMED_RX.findall(text)))}
    return out


def ideas(root):
    base = os.path.join(root, IDEAS)
    return scenarios(disk(root), [IDEAS + f for f in os.listdir(base)] if os.path.isdir(base) else [])


WRITTEN = ("brand", ".claude/skills")                      # pages that people write by hand and that may name code
PARTS = {                                                # what reads a part, so that no part is an island. A folder that is not here is told
    "brand/records/claims/": "tied to code, films, pictures and pages",
    "brand/records/assets/": "tied to claims by what each picture says",
    "brand/records/techniques/": "tied to the pages and to the code of the films that they show",
    "brand/records/references/": "sources of the techniques; tools/brand/library.py reads them",
    "brand/films/": "each scene is tied to its claim or its code",
    "brand/storyboards/": "scenarios are tied to claims and code, the other pages to the code they name",
    "brand/briefs/": "read by tools/brand/make.py",
    "brand/templates/": "read by tools/brand/export.py and channels.py; their records are in brand/records/assets/",
    "brand/motion-library/": "pictures of the techniques; tools/brand/library.py compares them",
    "brand/logo/": "listed in brand/assets.json",
    "brand/dist/": "made by tools/brand/build.py; gate g0 compares it",
    ".claude/skills/": "tied to the code they name",
    "docs/factory/lessons/": "given to each factory run whose files they name, and to the film skills",
    "tools/factory/types/": "the work that a factory run may do",
}


def pages(read, files):
    """{page: [FILE:NAME]}: code that a page of the brand or a skill names, outside of the scenarios."""
    out = {}
    for path in sorted(f for f in files if f.endswith(".md") and f.startswith(tuple(w + "/" for w in WRITTEN))):
        text = read(path) or ""
        for one in IDEA_RX.finditer(text) if path.startswith(IDEAS) else []:
            if "**Stands on:**" in one.group(3):
                text = text.replace(one.group(0), "")
        if named := list(dict.fromkeys(f"{f}:{n}" for f, n in NAMED_RX.findall(text))):
            out[path] = named
    return out


def written(root):
    here = [os.path.relpath(os.path.join(at_, n), root).replace(os.sep, "/") for w in WRITTEN for at_, _, names_ in os.walk(os.path.join(root, w)) for n in names_]
    return pages(disk(root), here)


def strangers(root):
    """Folders of the brand that this file does not know: something new, and nobody is told when the product behind it changes."""
    have = [f"{base}{d}/" for base in ("brand/", "brand/records/") if os.path.isdir(os.path.join(root, base)) for d in sorted(os.listdir(os.path.join(root, base)))
            if os.path.isdir(os.path.join(root, base, d)) and not d.startswith(".")]
    return [d for d in have if d != "brand/records/" and d not in PARTS]


def parts(root):
    """One line for each part: how much is in it, in which states, and what reads it."""
    out = []
    for part, reads in PARTS.items():
        folder = part.split("/")
        if part == FILMS:
            things = films(root)
        elif part.startswith("brand/records/"):
            things = records(root, folder[2])
        elif part == IDEAS:
            things = {f"scenario {n}": {} for n in ideas(root)}
        else:
            things = {n: {} for n in os.listdir(os.path.join(root, part)) if not n.startswith((".", "README"))} if os.path.isdir(os.path.join(root, part)) else {}
        states = collections.Counter(t["state"] for t in things.values() if t.get("state"))
        out.append(f"{part:30}{len(things):4}  {reads}" + (f" ({', '.join(f'{s} {n}' for s, n in sorted(states.items()))})" if states else ""))
    return out + [f"{d:30}   ?  NOT CONNECTED: add it to PARTS in tools/factory/links.py, with what reads it" for d in strangers(root)]


def whole(read, ref):
    """`rules.rs:NAME` with its folder, or None when no such file is there."""
    file, name = ref.split(":")
    return next((f"{p}{file}:{name}" for p in (("",) if "/" in file else SHORT) if read(p + file) is not None), None)


def table(root, part="claims"):
    """`claims`: {claim: [FILE:NAME] or {"none": why}}. `guides`: {file: {"checked": day, "code": [FILE:NAME]}}."""
    with open(os.path.join(root, MAP), encoding="utf-8") as fh:
        doc = json.load(fh)
    if doc.get("schema") != 1 or not isinstance(doc.get("claims"), dict) or not isinstance(doc.get("guides", {}), dict):
        raise ValueError(f"{MAP} is not in the expected form")
    return doc.get(part, {})


def guides(root):
    """{guide: [FILE:NAME]}, of the entries that are in form; `problems` names the others."""
    return {g: e["code"] for g, e in table(root, "guides").items() if isinstance(e, dict) and named(e.get("code"))}


def named(code):
    return isinstance(code, list) and bool(code) and all(isinstance(r, str) and REF_RX.fullmatch(r) and ".." not in r for r in code)


# ---------------------------------------------------------------- the chain
def needs_code(rec):
    return rec.get("state") in LIVE and rec.get("status") not in NO_CODE


def users(root):
    """{claim: [what stands on it]}, for everything that is not withdrawn."""
    out = collections.defaultdict(list)
    for folder, word in (("assets", "picture"), ("pages", "page"), ("productions", "production")):
        for name, rec in records(root, folder).items():
            if rec.get("state") in LIVE:
                for claim in rec.get("claims") or (rec.get("brief") or {}).get("claims") or []:
                    out[claim].append(f"{word} {name}")
    for name, film in films(root).items():
        for claim in dict.fromkeys(p for s in film.get("scenes") or [] for p in s.get("proof") or [] if "/" not in p):
            out[claim].append(f"film {name}")
    return out


def refs(entry):
    return entry if isinstance(entry, list) else []


def plain_code(text):
    """A declaration without the lines that hold only a comment, and without the space around the others."""
    return None if text is None else [ln.strip() for ln in text.splitlines() if ln.strip() and not re.match(r"\s*(?://|#(?!\[)|\*|/\*)", ln)]


def code(read, ref):
    file, name = ref.split(":")
    text = read(file)
    return plain_code(watch.symbol(text, name)) if text is not None else None


def moved(root, name):
    """Other files that declare a name: probably where it went."""
    rx, out = re.compile(DECLARED.format(re.escape(name)), re.M), []
    for base in CODE:
        for folder, dirs, files in os.walk(os.path.join(root, base)):
            dirs[:] = [d for d in dirs if d not in ("target", "node_modules", "dist", ".git")]
            for f in files:
                if f.endswith((".rs", ".ts", ".tsx")):
                    rel = os.path.relpath(os.path.join(folder, f), root)
                    if rx.search(disk(root)(rel) or ""):
                        out.append(rel)
    return sorted(out)


# ---------------------------------------------------------------- the motion library
PATH_RX = re.compile(r"(?<![\w/])(?:brand|tools|assets)/[\w./-]+\.\w+")
JOURNEY, DOTS, PAGES = "tools/brand/film_journey.py", "brand/channels.json", "os/mission-control/src/pages/"
DEVICE_RX = re.compile(r"^# ── the device(?:: measured| ──).*?(?=^# ── |\Z)", re.S | re.M)


def shown(rec):
    """What the example of a technique shows and the fingerprint of its code does not cover: {what: a function that reads it}.
    The record says it: the assets that it names, the sample data, and the pages of Mission Control that it opens."""
    text, out = " ".join(a for a in rec.get("assets") or [] if isinstance(a, str)), {}
    page = (rec.get("example") or {}).get("page") or {}
    if os.path.basename(JOURNEY) in text:
        out[f"the device in {JOURNEY}"] = lambda read: DEVICE_RX.findall(read(JOURNEY) or "")
    for path in dict.fromkeys(PATH_RX.findall(text) + ([page["answers"]] if page.get("answers") else [])):
        if path == DOTS:
            out[f"the dot grid in {DOTS}"] = lambda read: field(("dots",))(read(DOTS))
        else:
            out[path] = lambda read, p=path: read(p)
    for screen in (rec.get("example") or {}).get("screens") or []:
        route = str(screen.get("open", "")).split("?")[0].strip("/")
        out[f"the page /{route}/"] = lambda read, r=route: page_code(read, r)
    return out


def page_code(read, route):
    """The code of one page of Mission Control: its file, and the parts that this file takes from components/."""
    for file in (f"{PAGES}{route}.astro", f"{PAGES}{route}/index.astro".replace("//", "/")):
        if (text := read(file)) is not None:
            parts = [read(f"os/mission-control/src/components/{n}.tsx") for n in re.findall(r"from '(?:\.\./)+components/(\w+)'", text)]
            return [plain_code(t) for t in [text, *parts]]
    return None


def moves(root):
    """The techniques that count as tested, with what they show."""
    return {n: shown(r) for n, r in records(root, "techniques").items() if r.get("state") in ("tested", "approved")}


def changed_moves(root):
    """[(technique, [what it shows that is not what it was when the technique was last drawn and looked at])]"""
    new, out = disk(root), []
    for name, things in moves(root).items():
        sha = history(root, f"{MOVES}{name}.json", field(("tested",))) if things else None
        rows = [what for what, value in things.items() if value(at(root, sha)) != value(new)] if sha else []
        if rows:
            out.append((name, rows))
    return out


# ---------------------------------------------------------------- g0
def problems(root):
    claims, given, out, read = records(root, "claims"), table(root), [], disk(root)
    for name in sorted(claims):
        if needs_code(claims[name]) and name not in given:
            out.append(f"{MAP}: the claim {name} has no code. Add \"{name}\": [\"FILE:NAME\"] with the function or limit that makes it true, "
                       "or {\"none\": \"why no single place does\"}")
    for name, entry in given.items():
        if name not in claims:
            out.append(f"{MAP}: there is no claim {name}")
        if isinstance(entry, dict) and set(entry) == {"none"} and str(entry["none"]).strip():
            continue
        if not named(entry):
            out.append(f"{MAP}: {name} is a list of FILE:NAME, or {{\"none\": \"why\"}}")
            continue
        out += [f"{g}. If the product no longer does this, {CLAIMS}{name}.json is not true either" for g in gone(root, read, name, entry)]
    for name, entry in table(root, "guides").items():
        if not name.endswith(".md") or ".." in name or read(name) is None:
            out.append(f"{MAP}: there is no guide {name}")
        if not isinstance(entry, dict) or set(entry) != {"checked", "code"} or not DAY_RX.fullmatch(str(entry["checked"])) or not named(entry["code"]):
            out.append(f"{MAP}: the guide {name} has \"checked\", the day when somebody last compared it, and \"code\", a list of FILE:NAME")
            continue
        out += [f"{g}. Then read the guide again: does the step still work?" for g in gone(root, read, name, entry["code"])]
    return out


def gone(root, read, name, entry):
    out = []
    for ref in entry:
        if code(read, ref) is None:
            there = [f for f in moved(root, ref.split(":")[1]) if f != ref.split(":")[0]]
            hint = f" Probably now {there[0]}:{ref.split(':')[1]}" if len(there) == 1 else f" The name is in {', '.join(there[:3])}" if there else ""
            out.append(f"{MAP}: {name} names {ref}, which is not there any more.{hint or ' Name what does its work now'}")
    return out


def difference(root, base):
    """(the commit where the change began, the files that it changes)"""
    fork = find.git(root, "merge-base", find.docs_fix.commit(root, base), "HEAD").strip()
    return fork, {p for p in find.git(root, "diff", "--no-renames", "--name-only", "-z", fork).split("\0") if p}


def loose_ideas(root, changed):
    """The same for a scenario: whoever writes the page corrects it."""
    read, claims, out = disk(root), records(root, "claims"), []
    for number, idea in ideas(root).items():
        if idea["file"] in changed:
            out += [f"{idea['file']}: scenario {number} stands on {c}, and there is no such claim" for c in idea["claims"] if c not in claims]
            out += [f"{idea['file']}: scenario {number} names {ref}, which is not there" for ref in idea["code"] if not there(read, ref)]
    return out + [f"{page}: names {ref}, which is not there" for page, named in written(root).items() if page in changed for ref in named if not there(read, ref)]


def there(read, ref):
    return bool(at_ := whole(read, ref)) and code(read, at_) is not None


def unfounded(root, changed):
    """A film that this change writes and that names code which is not there. Whoever moves code is only told (`touched`): the film is not theirs."""
    read = disk(root)
    return [f"{FILMS}{name}/film.json: scene {s} names {f}:{n}, which is not there" for name, film in films(root).items()
            if f"{FILMS}{name}/film.json" in changed for s, f, n in watch.refs(film) if n and code(read, f"{f}:{n}") is None]


def touched(root, base):
    """One line for each claim, each film and each thing in the motion library that the change from `base` to the files on disk reaches."""
    fork, changed = difference(root, base)
    old, new, on, given, out = at(root, fork), disk(root), users(root), table(root), []
    claims = records(root, "claims")
    for name in sorted(claims):
        why = [r.split(":")[1] for r in refs(given.get(name)) if r.split(":")[0] in changed and code(old, r) not in (None, code(new, r))]
        if f"{CLAIMS}{name}.json" in changed and said(old(f"{CLAIMS}{name}.json")) != said(new(f"{CLAIMS}{name}.json")):
            why.append("the claim itself")
        if why:
            out.append(f"claim {name} ({', '.join(why)}): \"{claims[name].get('claim', '')}\" Used by: {', '.join(on.get(name, [])) or 'nothing yet'}")
    for name, film in films(root).items():
        if f"{FILMS}{name}/film.json" not in changed:
            rows = [f"scene {s} shows {os.path.basename(f)}{f':{n}' if n else ''}" for s, f, n in watch.refs(film)
                    if f in changed and (code(old, f"{f}:{n}") != code(new, f"{f}:{n}") if n else old(f) != new(f))]
            if rows:
                out.append(f"film {name}: {'; '.join(rows)}")
    for name, entry in guides(root).items():
        why = [r.split(":")[1] for r in entry if r.split(":")[0] in changed and code(old, r) not in (None, code(new, r))]
        if why and name not in changed:
            out.append(f"guide {name} ({', '.join(why)}): do its steps still work?")
    for number, idea in ideas(root).items():
        full = [w for w in (whole(old, r) for r in idea["code"]) if w]
        why = [r.split(":")[1] for r in full if r.split(":")[0] in changed and code(old, r) not in (None, code(new, r))]
        if why and idea["file"] not in changed:
            out.append(f"scenario {number}, {idea['title']} ({', '.join(why)}): is its fact still the same?")
    for page, named in written(root).items():
        why = [r.split(":")[1] for r in (whole(old, n) for n in named) if r and r.split(":")[0] in changed and code(old, r) not in (None, code(new, r))]
        if why and page not in changed:
            out.append(f"page {page} names {', '.join(why)}: is what it says still right?")
    show = collections.defaultdict(list)                 # one line for each thing: ten techniques can show the same device
    for name, things in moves(root).items():
        for what, value in things.items():
            if f"{MOVES}{name}.json" not in changed and value(old) != value(new):
                show[what].append(name)
    out += [f"{d} is new, and nothing connects it yet: add it to PARTS in tools/factory/links.py, with what reads it" for d in strangers(root) if any(f.startswith(d) for f in changed)]
    return out + [f"motion library: {what} is shown by {', '.join(who)}" for what, who in show.items()]


def said(text):
    try:
        rec = json.loads(text)
        return [rec.get(k) for k in ("claim", "status", "state")]
    except (TypeError, ValueError, AttributeError):
        return None


# ---------------------------------------------------------------- over time
@functools.lru_cache(maxsize=512)
def commits(root, path):
    return find.git(root, "log", "--format=%H", "--", path).split()


def history(root, path, value):
    """The commit that last changed `value(text of path)`, or None; value never raises."""
    row = commits(root, path)
    for new, old in zip(row, row[1:]):
        if value(blob(root, new, path)) != value(blob(root, old, path)):
            return new
    return row[-1] if row else None


def field(*keys):
    def value(text):
        try:
            doc = json.loads(text)
            for k in keys[:-1]:
                doc = doc.get(k, {})
            return [doc.get(k) for k in keys[-1]]
        except (TypeError, ValueError, AttributeError):
            return None
    return value


def changed_claims(root):
    """[(claim, [names whose code is not what it was when somebody last compared])]. Whoever compares sets `checked` in the record."""
    given, claims, new, out = table(root), records(root, "claims"), disk(root), []
    for name in sorted(claims):
        if not needs_code(claims[name]) or not refs(given.get(name)):
            continue
        # Naming the code is not comparing it, so the day of the record counts. Code that was somewhere else on that day counts from the day it was named.
        looked, noted = history(root, f"{CLAIMS}{name}.json", field(("checked", "evidence", "claim", "status"))), history(root, MAP, field("claims", (name,)))
        rows = []
        for ref in given[name]:
            then = None
            for sha in (looked, noted):
                if sha and then is None:
                    then = code(at(root, sha), ref)
            if then is not None and then != code(new, ref):
                rows.append(ref)
        if rows:
            out.append((name, rows))
    return out


def changed_guides(root):
    """[(guide, [names whose code is not what it was when somebody last compared])]. Whoever compares sets `checked` in the map."""
    new, out = disk(root), []
    for name, entry in guides(root).items():
        looked, noted = history(root, MAP, field("guides", name, ("checked",))), history(root, MAP, field("guides", (name,)))
        rows = [r for r in entry if (then := code(at(root, looked), r) or code(at(root, noted), r)) is not None and then != code(new, r)] if looked else []
        if rows:
            out.append((name, rows))
    return out


def since(root, path):
    """The same for guides that are kept elsewhere: {guide: {"changed": [...]}}, or {"error": why}. The list names the commit that each was compared with."""
    with open(path, encoding="utf-8") as fh:
        doc, new, out = json.load(fh), at(root, "HEAD"), {}          # not from disk: a small checkout is enough
    for name, entry in doc["guides"].items():
        if not re.fullmatch(r"[0-9a-f]{40}", str(entry.get("compared"))) or not named(entry.get("code")):
            out[name] = {"error": "needs \"compared\", a full commit id, and \"code\", a list of FILE:NAME"}
            continue
        then = at(root, entry["compared"])
        lost = [r for r in entry["code"] if code(then, r) is None]
        out[name] = {"error": f"not at {entry['compared'][:9]}: {', '.join(lost)}"} if lost else {"changed": [r for r in entry["code"] if code(then, r) != code(new, r)]}
    return out


def where(ref):
    file, name = ref.split(":")
    return f"`{find.safe(name)}` in `{find.safe(file, 120)}`"


def claims_finding(root, month):
    rows, claims, on, drawn, read = changed_claims(root), records(root, "claims"), users(root), changed_moves(root), changed_guides(root)
    clean = lambda t: find.docs_fix.plain(t, 200).replace("|", "/").replace("`", "'")  # noqa: E731
    body = []
    if rows:
        body += ["**What we say about the product, and the code that makes it true, may no longer fit together.**", "",
                 "| We say | The code that changed | Used by |", "|---|---|---|",
                 *(f"| {clean(claims[n]['claim'])} (`{find.safe(n)}`) | {', '.join(where(r) for r in named)} | {clean(', '.join(on.get(n, [])) or 'nothing yet')} |" for n, named in rows[:SHOWN]),
                 "", "This does not say that a sentence is wrong. Is it still true? Then set `checked` in its record to today. "
                 "If not, propose a new record and tell whoever owns the films, pictures and pages beside it.", ""]
    if drawn:
        body += ["**The motion library shows something that has changed since it was drawn.**", "", "| Technique | What changed |", "|---|---|",
                 *(f"| `{find.safe(n)}` | {clean(', '.join(what))} |" for n, what in drawn[:SHOWN]),
                 "", "Draw the example again and look. If it is still right, `tested` in its record says so.", ""]
    if read:
        body += ["**A guide tells people to do something, and the code behind its steps has changed.**", "", "| Guide | The code that changed |", "|---|---|",
                 *(f"| `{find.safe(n, 120)}` | {', '.join(where(r) for r in refs)} |" for n, refs in read[:SHOWN]),
                 "", f"Do the steps still work? Correct the guide if not. Then set its `checked` in `{MAP}` to today.", ""]
    if not body:
        return []
    left = sum(max(len(part) - SHOWN, 0) for part in (rows, drawn, read))
    body += [(f"{left} more are not in the tables. " if left else "") + "`python3 -I tools/factory/links.py claims` compares them, without a model, and files at most one issue a month."]
    return [{"id": find.finding_id("claims", MAP, month), "body": body,
             "title": f"brand and films: the product behind {', '.join(f'{len(part)} {word}(s)' for part, word in ((rows, 'sentence'), (drawn, 'technique'), (read, 'guide')) if part)} has changed ({month})"}]


def wanted(root):
    """{claim: who waits for it}: approved, ours, and with less proof than a film needs to say it without a note beside it."""
    claims, on = records(root, "claims"), users(root)
    for number, idea in ideas(root).items():
        for c in idea["claims"]:
            on[c].append(f"scenario {number}")
    return {status: {n: on.get(n, []) for n in sorted(claims) if claims[n].get("status") == status and claims[n].get("state") in LIVE}
            for status in ("Built, not proven", "Tested in QEMU")}


def waiting(root):
    """What only a person can decide: {what: [ids]}."""
    held = lambda folder, *states: sorted(n for n, r in records(root, folder).items() if r.get("state") in states)  # noqa: E731
    return {"claims to approve": held("claims", "review"), "pictures to approve": held("assets", "review"), "techniques to approve, tested and watched": held("techniques", "tested"),
            "films to look at": sorted(n for n, f in films(root).items() if f.get("state") in ("proposed", "review")),
            "lessons to approve": [name[:-3] for name, fm, _ in lessons.load(os.path.join(root, "docs", "factory", "lessons")) if fm["status"] == "candidate"]}


def new_proof(root, days, today=None):
    """Tests and runs on the device since `days` ago that no claim names: what we could say or show next."""
    today = today or datetime.datetime.now(datetime.timezone.utc)
    sha = find.git(root, "rev-list", "-1", f"--before={(today - datetime.timedelta(days=days)).isoformat()}", "HEAD").strip()
    if not sha:
        return {"tests": {}, "runs": []}
    named = [e for rec in records(root, "claims").values() for e in rec.get("evidence") or []]
    old, new = (dict(ROW_RX.findall(t or "")) for t in (at(root, sha)(GATE), disk(root)(GATE)))
    had = set(names(root, sha))
    runs = [p for p in names(root, "HEAD") if p.startswith(RUNS) and p.endswith(".md") and p not in had and p not in {e.get("file") for e in named}]
    return {"tests": {r: new[r] for r in new if r not in old and r not in {e.get("ref") for e in named}}, "runs": [p[len(RUNS):] for p in runs]}


def figures(root, days=31):
    claims, given, on, shows = records(root, "claims"), table(root), users(root), films(root)
    ours = [n for n in claims if needs_code(claims[n])]
    scenes = [(f, s) for f, film in shows.items() for s in film.get("scenes") or []]
    return {"claims": len(ours), "with_code": sum(bool(refs(given.get(n))) for n in ours), "changed": [n for n, _ in changed_claims(root)], "redraw": [n for n, _ in changed_moves(root)],
            "guides": len(guides(root)), "reread": [n for n, _ in changed_guides(root)],
            "unused": sorted(n for n in ours if n not in on), "ideas": {n: v for n in ours if n not in on and (v := [k for k, i in ideas(root).items() if n in i["claims"]])},
            "waits": {k: len(v) for k, v in waiting(root).items()}, "wanted": {k: list(v) for k, v in wanted(root).items()},
            "films": dict(collections.Counter(f.get("state", "?") for f in shows.values())),
            "scenes": len(scenes), "loose": [f"{f}/{s.get('id', '?')}" for f, s in scenes if not s.get("proof")],
            "techniques": dict(collections.Counter(r.get("state", "?") for r in records(root, "techniques").values())),
            "waiting": {n: on[n] for n in sorted(on) if claims.get(n, {}).get("status") == "Planned"},
            "new": {k: len(v) for k, v in new_proof(root, days).items()}, "strangers": strangers(root)}


def show(root, only=None):
    claims, given, on, told = records(root, "claims"), table(root), users(root), ideas(root)
    if only and only not in claims:
        raise ValueError(f"there is no claim {only}")
    for name in [only] if only else sorted(claims):
        rec, entry = claims[name], given.get(name)
        print(f"{name} [{rec.get('status')}, {rec.get('state')}]\n  we say   {rec.get('claim')}")
        print(f"  code     {', '.join(refs(entry)) or (entry or {}).get('none') or 'none: ' + str(rec.get('status')).lower()}")
        print(f"  proof    {', '.join(dict.fromkeys(e.get('file', '?') for e in rec.get('evidence') or []))}\n  used by  {', '.join(on.get(name, [])) or 'nothing yet'}")
        if ready := [f"{n} ({i['title']})" for n, i in told.items() if name in i["claims"]]:
            print(f"  ideas    scenario {', '.join(ready)}")


def check(root, base):
    bad = problems(root)
    try:
        bad += [b for look in (unfounded, loose_ideas) for b in look(root, difference(root, base)[1])] if base else []
    except RuntimeError:
        pass                                             # no such commit: said below
    print("\n".join(bad + [f"connections: {'FAIL' if bad else 'ok'} ({len(bad)} finding(s))"]))
    if base:
        try:
            rows = [find.docs_fix.plain(r, 400) for r in touched(root, base)]
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as e:
            rows = []
            print(f"what this change touches further down the line: not checked ({find.docs_fix.plain(e, 200)})")
        if rows:
            print(f"\nThis change touches {len(rows)} thing(s) that the brand, a film, an idea or a guide stands on. Nothing fails for that. Is each still true?")
            print("\n".join(f"  {r}" for r in rows))
            if os.environ.get("GITHUB_ACTIONS") == "true":
                text = "\n".join(rows[:SHOWN]).replace("%", "%25").replace("\n", "%0A")
                print(f"::notice title=Is this still true?::{text}")
    return 1 if bad else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("check", "claims", "figures", "show", "news", "since", "waiting", "parts"):
        sub.add_parser(name).add_argument("--root", default=os.path.join(HERE, "..", ".."))
    sub.choices["check"].add_argument("--base", default="")
    sub.choices["claims"].add_argument("--month", required=True)
    sub.choices["show"].add_argument("id", nargs="?")
    sub.choices["news"].add_argument("--days", type=int, default=31)
    sub.choices["since"].add_argument("--list", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "check":
            return check(a.root, a.base)
        if a.cmd == "show":
            show(a.root, a.id)
        elif a.cmd == "news":
            new = new_proof(a.root, a.days)
            print("\n".join([f"{k}  {find.docs_fix.plain(v, 160)}" for k, v in new["tests"].items()] + new["runs"]))
        elif a.cmd == "waiting":
            print("\n".join(f"{what}: {', '.join(ids) or 'none'}" for what, ids in waiting(a.root).items()))
            for status, rows in wanted(a.root).items():
                print(f"\n{status}. A proof here lets a film, a picture or a page say more:")
                print("\n".join(f"  {n}: {', '.join(on) or 'nobody waits for it'}" for n, on in rows.items()))
        elif a.cmd == "parts":
            print("\n".join(parts(a.root)))
        elif a.cmd == "since":
            print(json.dumps(since(a.root, a.list)))
        elif a.cmd == "figures":
            print(json.dumps(figures(a.root)))
        else:
            if not re.fullmatch(r"20\d\d-(0[1-9]|1[0-2])", a.month):
                raise ValueError("the month is written like 2026-12")
            print(json.dumps(claims_finding(a.root, a.month)))
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as e:
        print(f"ERROR: links.py {a.cmd}: {find.docs_fix.plain(e, 400)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
