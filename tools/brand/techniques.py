# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The rules of the motion library: what an entry must say, and when it may call itself tested or approved.

An entry is one record, brand/records/techniques/ID.json, and what we learned it from is another, brand/records/references/ID.json.
records.py asks here for rule K2 (the entry is whole) and lint.py for rule A2 (the entry is true: its example, its picture and its code
are the ones that somebody looked at). library.py finds, draws and compares. The words are in brand/11-motion-library.md. Standard library only.
"""
import ast
import builtins
import hashlib
import json
import os
import pathlib
import re
import symtable

import story

PICTURES, KIT = "brand/motion-library", "tools/brand/film_kit.py"
CATEGORIES = {"camera": "Camera", "systems": "Things that move by a rule", "effects": "Light, air and matter", "graphics": "Words and drawings", "transitions": "From one place to the next", "sound": "Sound"}
ENGINES = ("Blender", "Chromium", "film_sound.py")       # what makes our films today. Anything else is a new dependency, and stands in `needs`
TECHNIQUE = {"id": str, "state": str, "version": str, "name": str, "category": str, "also": list,        # `also`: other names that people look for
             "purpose": str, "feels": str, "looks": str, "use": str, "avoid": str, "assets": list, "inputs": list, "behaves": str, "camera": str, "light": str, "sound": str,
             "build": str, "engines": list, "needs": list, "reuse": str, "cost": str, "brand": str, "movements": list, "licence": str, "origin": str, "references": list, "checks": list}
REFERENCE = {"id": str, "state": str, "title": str, "creator": str, "link": str, "shows": str, "works": str, "adapt": str, "ours": str, "needs": list, "licence": str, "read": str, "checked": str}
EMPTY = ("also", "assets", "needs", "movements", "references")      # these lists may be empty: there is nothing to name
# A state, and the fields it asks for. An agent may write the first two. Only the operator writes `approved`, in a pull request that they approve.
STATES = {"proposed": (), "tested": ("example", "preview", "tested"), "approved": ("example", "preview", "tested", "approval"), "deprecated": ("reason",)}
KNOWN = {"found": (), "studied": (), "dropped": ("reason",)}        # of a reference: its page was read, its film was watched and measured, we do not use it
MORE = {"techniques": ("example", "preview", "tested", "approval", "reason", "supersededBy"), "references": ("reason",)}
SHAPES = {"example": {"file": str, "name": str, "seconds": (int, float)}, "preview": {"file": str, "sha256": str}, "tested": {"day": str, "with": str, "code": str, "seen": str}}
MOVEMENT = ("id", "name", "says", "does", "timing", "still")      # what a movement of brand/motion.json means and shows
FREE = ("state", "approval", "tested", "reason", "supersededBy", "also", "references")      # an approved entry may still change in these: they are not its meaning
WHOLE = {"techniques": TECHNIQUE, "references": REFERENCE}


def form(rec: dict, kind: str) -> list:
    fields = WHOLE[kind]
    out = [f"{k} is missing" for k in fields if k not in rec] + [f"{k} is not a {t.__name__}" for k, t in fields.items() if k in rec and not isinstance(rec[k], t)]
    out += [f"there is no field {k}" for k in rec if k not in fields and k not in MORE[kind]]
    if out:
        return out
    out += [f"{k} is empty" for k, t in fields.items() if not (rec[k] if t is list else rec[k].strip()) and not (t is list and k in EMPTY)]
    out += [f"{k} holds text" for k, t in fields.items() if t is list and not all(isinstance(v, str) and v.strip() for v in rec[k])]
    for k, need in SHAPES.items() if kind == "techniques" else ():
        if k in rec and not (isinstance(rec[k], dict) and all(isinstance(rec[k].get(n), t) for n, t in need.items())):
            out.append(f"{k} has {', '.join(need)}")
    return out


def seal(rec: dict) -> str:
    """A fingerprint of what the operator approves: every word of the meaning, and the picture. The code may be repaired as long as the picture stays."""
    return hashlib.sha256(json.dumps({k: v for k, v in rec.items() if k not in FREE}, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]


def movement_seal(p: dict, motion: dict) -> str:
    """The same for a movement of the brand: what it says, what one sees, and the times and distances it is made with. Where it is used may change."""
    said = {**{k: p.get(k) for k in MOVEMENT}, "times": {x["id"]: x.get("value", x.get("ms")) for x in motion["timing"]}, "words": motion["words"]}
    return hashlib.sha256(json.dumps(said, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]


def approval_findings(yes, now: str, pull) -> list:
    if not (isinstance(yes, dict) and pull.fullmatch(str(yes.get("pullRequest")))):
        return ["approval names the pull request that the operator approved: {\"pullRequest\": \"https://github.com/hookprobe/...\"}"]
    return [] if yes.get("seal") == now else [f"it is not what was approved. Take the change back, or write a new entry. The seal of this one is {now}"]


def movement_findings(motion: dict, pull) -> list:
    """A movement that the operator approved says and shows what they approved. A new meaning needs a new yes, and is proposed until then."""
    out = []
    for p in motion.get("primitives", []):
        if p.get("state") not in ("proposed", "approved", "deprecated"):
            out.append(f"the movement {p['id']} is proposed, approved or deprecated")
        elif p["state"] == "approved":
            out += [f"the movement {p['id']}: {e}" for e in approval_findings(p.get("approval"), movement_seal(p, motion), pull)]
    return out


def state_findings(rec: dict, kind: str, recs: dict, pull) -> list:
    states = STATES if kind == "techniques" else KNOWN
    if rec["state"] not in states:
        return [f"the state is one of {', '.join(states)}"]
    out, yes = [f"the state {rec['state']} needs {f}" for f in states[rec["state"]] if not rec.get(f)], rec.get("approval")
    out += approval_findings(yes, seal(rec), pull) if yes else []
    then = rec.get("supersededBy")
    if then and (then == rec["id"] or recs.get(then, {}).get("state") not in ("tested", "approved")):
        out.append(f"supersededBy names an entry that nobody can use: {then}")
    return out


def record_findings(rec: dict, name: str, kind: str, kinds: dict, root: str, rules: dict, words, day) -> list:
    """K2: the entry is whole, and what it names is there."""
    if kind == "references":
        out = [] if rec["link"].startswith("https://") else ["link is an https address"]
        out += [] if day(rec["checked"]) else ["checked is the day somebody opened the link, such as 2026-12-29"]
        out += [f"the link has the record {o}" for o, twin in kinds["references"].items() if o < name and twin.get("link") == rec["link"]]
        said = (rec["works"], rec["adapt"], rec["ours"])
    else:
        out = [] if rec["category"] in CATEGORIES else [f"the category is one of {', '.join(CATEGORIES)}"]
        out += [] if re.fullmatch(r"\d+\.\d+\.\d+", rec["version"]) else ["version is three numbers, such as 0.1.0"]
        out += [f"{e} is not an engine we have: {', '.join(ENGINES)}. Name it in needs" for e in rec["engines"] if e not in ENGINES]
        if rec["needs"] and rec["state"] in ("tested", "approved"):
            out.append("it needs something that we do not have: the operator decides on that first, and until then it is proposed")
        motion = os.path.join(root, "brand/motion.json")
        ids = {p["id"] for p in json.loads(pathlib.Path(motion).read_text(encoding="utf-8"))["primitives"]} if os.path.isfile(motion) else set()
        out += [f"there is no movement {m} in brand/motion.json" for m in rec["movements"] if m not in ids]
        out += [f"there is no reference {r} that we use" for r in rec["references"] if kinds.get("references", {}).get(r, {"state": "dropped"}).get("state") == "dropped"]
        said = [rec[k] for k, t in TECHNIQUE.items() if t is str and k not in ("id", "state", "version", "category", "build", "licence", "origin")] + rec["checks"]
    return out + [e.split(": ", 1)[1] for e in words("\n\n".join(said), rules, "entry")]


# ── A2: the entry is true ─────────────────────────────────────────────────────────────────────────────────────────────
def code(root: str, example: dict):
    """A checksum of all the code that draws one example: the function, what stands around the functions, and the kit. None: there is no such example.
    The code of the other examples does not count, so work on one leaves the others tested."""
    try:
        with open(os.path.join(root, example["file"]), encoding="utf-8") as fh:
            text = fh.read()
        with open(os.path.join(root, KIT), encoding="utf-8") as fh:
            kit = fh.read()
        tree, lines = ast.parse(text), text.split("\n")
    except (OSError, SyntaxError):
        return None
    listed = next((n.value for n in tree.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "EXAMPLES" and isinstance(n.value, ast.Dict)), None)
    names = {k.value: v.id for k, v in zip(listed.keys, listed.values)} if listed else {}
    if example["name"] not in names:
        return None
    others = set(names.values()) - {names[example["name"]]}
    cut = [(n.lineno - 1, n.end_lineno) for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in others]
    cut.append((listed.lineno - 1, listed.end_lineno))
    kept = [ln for i, ln in enumerate(lines) if not any(a <= i < b for a, b in cut)]
    return hashlib.sha256(("\n".join(ln for ln in kept if ln.strip()) + kit).encode()).hexdigest()[:16]


def load(root: str, kind: str = "techniques") -> dict:
    import records       # it asks this module too
    return {k: v for k, v in records.load(root)[0].get(kind, {}).items() if not form(v, kind)}


def findings(root: str) -> list:
    import records
    out, recs, motion = [], load(root), pathlib.Path(root, "brand/motion.json")
    out += movement_findings(json.loads(motion.read_text(encoding="utf-8")), records.PULL) if motion.is_file() else []
    for name, rec in recs.items():
        at, ex, pic = f"{name}:", rec.get("example"), rec.get("preview")
        if rec["state"] not in ("tested", "approved") or not ex or not pic or not rec.get("tested"):
            continue
        now, path = code(root, ex), os.path.join(root, pic["file"])
        if now is None:
            out.append(f"{at} {ex['file']} has no example {ex['name']}")
        elif now != rec["tested"]["code"]:
            out.append(f"{at} the code of the example is not what was tested. Draw it again with tools/brand/library.py render, look at it, and record what you saw")
        if not pic["file"].startswith(PICTURES + "/") or not os.path.isfile(path):
            out.append(f"{at} the picture {pic['file']} is not in {PICTURES}/")
        elif hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest() != pic["sha256"]:
            out.append(f"{at} the picture is not the one that was looked at")
    shown = {r["preview"]["file"] for r in recs.values() if r.get("preview")}
    folder = os.path.join(root, PICTURES)
    out += [f"{PICTURES}/{f} belongs to no entry" for f in sorted(os.listdir(folder)) if f"{PICTURES}/{f}" not in shown] if os.path.isdir(folder) else []
    for rel, film in story.films(root):
        for s in film.get("scenes") or [] if isinstance(film, dict) else []:
            for t in s.get("techniques", []):
                if recs.get(t, {}).get("state") not in ("proposed", "tested", "approved"):
                    out.append(f"{film.get('id')}: scene {s.get('id')} names the technique {t}, which is {recs.get(t, {}).get('state', 'missing')}")
    return out


# ── tables for brand/11-motion-library.md ─────────────────────────────────────────────────────────────────────────────
def rows(kinds: dict, category: str) -> list:
    here = [r for r in kinds.get("techniques", {}).values() if not form(r, "techniques") and r["category"] == category]
    at = lambda r: f"[{r['name']}](records/techniques/{r['id']}.json) `{r['id']}`"
    pic = lambda r: f"[picture](motion-library/{os.path.basename(r['preview']['file'])})" if r.get("preview") else "—"
    return [[at(r), r["purpose"], r["use"], r["avoid"], pic(r), f"{r['state']} {r['version']}"] for r in sorted(here, key=lambda r: (list(STATES).index(r["state"]) if r["state"] != "approved" else -1, r["name"]))]


def reference_rows(kinds: dict) -> list:
    return [[f"[{r['title'].replace('|', '/')}]({r['link']})", r["creator"], r["shows"], r["adapt"], "Nothing" if not r["needs"] else ", ".join(r["needs"]), r["state"]]
            for r in sorted(kinds.get("references", {}).values(), key=lambda r: (r["creator"].lower(), r["title"])) if not form(r, "references") and r["state"] != "dropped"]


# ── the device of "Follow the Dot" ────────────────────────────────────────────
def needs(source):
    """The names that a piece of Python uses and does not make itself."""
    used, made = set(), set(dir(builtins))

    def look(table, top):
        for s in table.get_symbols():
            if top and (s.is_assigned() or s.is_imported() or s.is_namespace()):
                made.add(s.get_name())
            elif top or s.is_global():
                used.add(s.get_name())
        for inner in table.get_children():
            look(inner, False)
    look(symtable.symtable(source, "the device", "exec"), True)
    return used - made


def device_source(text, given):
    """The device out of film_journey.py: its two parts, and before them the plain constants of that file which they use.
    `given` are the names that the caller brings. What nobody brings is an error here, and not in the middle of a drawing."""
    parts = [re.search(rf"^# ── {a}.*?(?=^# ── )", text, re.S | re.M) for a in ("the device: measured", "the device ──")]
    if not all(parts):
        raise ValueError("film_journey.py has no device in the places where we look for it")
    source = "\n".join(p.group(0) for p in parts)
    while missing := sorted(needs(source) - set(given)):
        lines = [re.search(rf"^{name} = .+$", text, re.M) for name in missing]
        if not all(lines):
            raise ValueError("the device in film_journey.py uses names that nobody gives it: " + ", ".join(n for n, line in zip(missing, lines) if not line))
        source = "\n".join(line.group(0) for line in lines) + "\n" + source
    return source
