#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""From a worked storyboard to a film project, without copying by hand (ADR 0096).

    storyboard.py check [NAME ...]      what a film would refuse, for all storyboards or for these
    storyboard.py open NAME             what the storyboard does not say and a film needs
    storyboard.py start NAME            writes brand/films/NAME/film.json, and says what is still open in it

NAME is the page brand/storyboards/worked-NAME.md. It invents nothing: what is not on the page is left out of the project and named.
The rules are those of story.py, which the film engine and gate g0 use. No model, no drawing. Standard library only.
"""
import argparse
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import story  # noqa: E402

FOLDER = "brand/storyboards"
FIELDS = {"shows": ("shows",), "place": ("place",), "position, camera": ("position", "camera"), "camera": ("camera",), "light": ("light",), "particles": ("particles",), "sound": ("sound",), "becomes": ("becomes",)}
NUMBER = r"(\d+(?:\.\d+)?)"
OPEN = "to be written"
LESS = {"Tested in QEMU": "Works in QEMU", "Built, not proven": "Not yet tested end to end"}      # the words that brand/02-voice.md asks for


def plain(text):
    """Without the marks of Markdown: a project is read by a program and by a person."""
    return re.sub(r"\s+", " ", re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text).replace("`", "").replace("**", "")).strip()


def section(text, title):
    found = re.search(rf"^## {re.escape(title)}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not found:
        raise ValueError(f"there is no section “{title}”")
    return found.group(1)


def table(text, first):
    """The rows of the table whose first column has this title."""
    out, on = [], False
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.startswith("|") else None
        if not cells:
            on = False
        elif cells[0] == first:
            on = True
        elif on and not set(cells[0]) <= set("-: "):
            out.append(cells)
    return out


def bullets(text):
    """{field: its text} of a shot: `- **field:** text`, which may go on in the next lines."""
    out = {}
    for m in re.finditer(r"^- (.*?)(?=^- |^\S|\Z)", text, re.M | re.S):
        for name, said in re.findall(r"\*\*([a-z, ]+):\*\*\s*(.*?)(?=\s\*\*[a-z, ]+:\*\*|\Z)", m.group(1), re.S):
            out[name] = said.strip()
    return out


def shots(text):
    """[(id, from, to, {field: text})] of the headings `### 3 · `id`, 5 to 9`."""
    parts = re.split(rf"^### \d+ · `([a-z0-9-]+)`(?:, {NUMBER} to {NUMBER})?[^\n]*\n", text, flags=re.M)
    return [(parts[i], parts[i + 1], parts[i + 2], bullets(parts[i + 3])) for i in range(1, len(parts), 4)]


def number(text):
    value = float(text)
    return int(value) if value == int(value) else value


def scene(row, fields, usual):
    """One shot as an entry of `scenes`. What the page leaves out is taken from the shot of this name in template.md, and else stays open."""
    _, name, times, kind, proof = row
    a, b = re.fullmatch(rf"{NUMBER} to {NUMBER}", times).groups()
    out = {"id": name.strip("`"), "from": number(a), "to": number(b), "kind": kind, "proof": re.findall(r"`([^`]+)`", proof)}
    for field, keys in FIELDS.items():
        said = plain(fields.get(field, ""))
        if said and len(keys) == 2:                      # "Low above the field. A slow drift": where it stands, and then what it does
            first, _, rest = said.partition(". ")
            out.update(zip(keys, (first, rest)) if rest else {"camera": said}.items())
        elif said:
            out[keys[0]] = said
    how = fields.get("moves, techniques", "")
    out["moves"] = [m for m in re.findall(r"`([^`]+)`", re.sub(r"\[[^\]]*\]\([^)]*\)", "", how)) if "." in m]
    out["techniques"] = re.findall(r"records/techniques/([a-z0-9-]+)\.json", how)
    for key in ("place", "position", "light", "particles", "needs", "tool"):
        said = plain(usual.get(key, "") or (usual.get("position, camera", "").partition(". ")[0] if key == "position" else ""))
        if key not in out and said:
            out[key] = said.rstrip(".") if key in ("needs", "tool") else said
    if kind == "footage":
        out.setdefault("tool", "Chromium")
    return out


def read(root, name):
    """The film project that this storyboard describes, and the labels, which have no times on the page."""
    with open(os.path.join(root, FOLDER, f"worked-{name}.md"), encoding="utf-8") as fh:
        text = fh.read()
    with open(os.path.join(root, FOLDER, "template.md"), encoding="utf-8") as fh:
        usual = {i: f for i, _, _, f in shots(fh.read())}
    title, long = re.search(r"^# Worked out: (.+)$", text, re.M), re.search(r"for (\d+) seconds", text)
    if not title or not long:
        raise ValueError("it does not say its name (`# Worked out: …`) and how long it is (`for 45 seconds`)")
    drawn, words, wrong = shots(section(text, "The shots")), section(text, "The words"), []
    rows, by_name = table(section(text, "The shots"), "#"), {i: (a, b, f) for i, a, b, f in drawn}
    if [r[1].strip("`") for r in rows] != [d[0] for d in drawn]:
        wrong.append("the table of the shots and the shots below it do not have the same names in the same order")
    scenes = [scene(r, by_name.get(r[1].strip("`"), (0, 0, {}))[2], usual.get(r[1].strip("`"), {})) for r in rows]
    for s in scenes:
        a, b, _ = by_name.get(s["id"], (None, None, {}))
        if a is not None and (number(a), number(b)) != (s["from"], s["to"]):
            wrong.append(f"shot {s['id']}: the table says {s['from']} to {s['to']}, and its heading {number(a)} to {number(b)}")
    film = {"id": name, "name": title.group(1).strip(), "seconds": int(long.group(1)), "fps": 30, "seed": 7, "state": "proposed", "stage": "pre-production",
            "story": {r[0].strip("`"): plain(r[1]) for r in table(section(text, "The idea"), "Entry")},
            "pictures": [{"see": plain(r[0]), "means": plain(r[1])} for r in table(section(text, "What the pictures stand for"), "We see")], "scenes": scenes, "words": []}
    marks = re.search(r"^Marks in the corner:(.*?)(?=\n\n|\Z)", words, re.M | re.S)
    times = [(" ".join(said.split()), a, b) for said, when in re.findall(rf'"([^"]+)"((?:,?\s+(?:and\s+)?from\s+{NUMBER}\s+to\s+{NUMBER})+)'.replace("(\\d", "(?:\\d"), marks.group(1) if marks else "")
             for a, b in re.findall(rf"{NUMBER}\s+to\s+{NUMBER}", when)]
    for i, (said, a, b) in enumerate(times):
        film["words"].append({"id": f"mark-{i + 1}", "place": "mark", "in": number(a), "out": number(b), "parts": [{"after": 0, "style": "label", "text": said}]})
        for s in scenes:                                 # a page with made-up data has to say so for as long as it is seen
            if s["kind"] == "footage" and number(a) < s["to"] and number(b) > s["from"] and "sample" in said.lower():
                s["sample"] = True
    for r in table(words, "`id`"):
        said = plain(r[3])
        film["words"].append({"id": r[0].strip("`"), "place": "head", "in": number(r[1]), "out": number(r[2]), "parts": [{"after": 0, "style": "head", "text": said}]})
        needs = story.READ + len(said.split()) * story.PER_WORD
        if abs(float(r[4].split()[0]) - needs) > 0.06:
            wrong.append(f"“{said}” needs {needs:.1f} s to read, and the table says {r[4]}")
    return film, [(plain(r[0]), plain(r[1])) for r in table(words, "Where")], wrong


def missing(film, labels):
    """What the storyboard does not say and a film needs."""
    out = [f"`story.{k}`: {q}" for k, q in story.STORY.items() if k not in film["story"]]
    for s in film["scenes"]:
        lacks = [k for k in story.SCENE if k not in s]
        out += [f"shot {s['id']}: {', '.join(lacks)}"] if lacks else []
    if len(film["scenes"]) > 1:
        out.append("`join` for each shot but the last: from, to, what goes across, by which means, what that tells")
    out += [f"the label “{said}” ({where}): when it comes and goes" for where, said in labels]
    return out + ["`voice`, `sources` and `formats`", "the logo and the lines under it at the end"]


def findings(root, name, words=None):
    """What a film made from this page would be refused for. What the page leaves open is no fault: a storyboard is not a film yet."""
    try:
        film, _, out = read(root, name)
    except (OSError, ValueError, AttributeError, IndexError) as e:
        return [f"{name}: it cannot be read as a storyboard: {e}"]
    whole = json.loads(json.dumps(film))
    whole.update(voice=f"{OPEN} by hand", sources=[{"part": OPEN, "source": OPEN}])
    for key in story.STORY:
        whole["story"].setdefault(key, f"{OPEN} by hand")
    for s in whole["scenes"]:
        for key in story.SCENE:
            s.setdefault(key, OPEN)
        s["join"] = [s["to"], s["to"], OPEN, OPEN, OPEN]
    out = [f"{name}: {e}" for e in out] + story.findings(root, whole, words)
    with open(os.path.join(root, "brand", "motion.json"), encoding="utf-8") as fh:
        moves = {m["id"] for m in json.load(fh)["primitives"]}
    for s in film["scenes"]:
        out += [f"{name}: shot {s['id']}: there is no movement {m} in brand/motion.json" for m in s["moves"] if m not in moves]
        out += [f"{name}: shot {s['id']}: there is no technique {t}" for t in s["techniques"] if not os.path.exists(os.path.join(root, "brand", "records", "techniques", f"{t}.json"))]
    out += [f"{name}: {e}" for e in proven(root, film)[0]]
    for w in film["words"]:
        if w["out"] > film["seconds"]:
            out.append(f"{name}: “{w['parts'][0]['text']}” stays until {w['out']} s, and the film ends at {film['seconds']} s")
    return out


def proven(root, film):
    """A drawing or a page of something that is not proven on hardware says so for as long as it is seen (brand/02-voice.md).
    Two lists: what is wrong, and the words that no claim needs any more, because it has been proven since. Those are only told: a proof must not turn a gate red."""
    out, asks = [], set()
    for s in film["scenes"]:
        for ref in s["proof"]:
            path = os.path.join(root, "brand", "records", "claims", f"{ref}.json")
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as fh:
                status = json.load(fh)["status"]
            if status not in LESS:
                continue
            asks.add(LESS[status])
            if s["kind"] in ("architecture", "footage") and not any(w["in"] <= s["from"] and w["out"] >= s["to"] for w in film["words"] if LESS[status] in w["parts"][0]["text"]):
                out.append(f"shot {s['id']}: {ref} is “{status}”, and the words “{LESS[status]}” are not there from {s['from']} to {s['to']}")
    there = {words for words in LESS.values() if any(words in w["parts"][0]["text"] for w in film["words"])}
    return out, [f"the words “{words}” are there, and no claim of this film needs them any more" for words in sorted(there - asks)]


def names(root):
    return sorted(os.path.basename(p)[len("worked-"):-3] for p in glob.glob(os.path.join(root, FOLDER, "worked-*.md")))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check").add_argument("name", nargs="*")
    for cmd in ("open", "start"):
        sub.add_parser(cmd).add_argument("name")
    a = ap.parse_args(argv)
    if a.cmd == "check":
        todo = a.name or names(a.root)
        found = [f for n in todo for f in findings(a.root, n)]
        notes = [f"note: {n}: {e}" for n in todo if not found for e in proven(a.root, read(a.root, n)[0])[1]]
        print("\n".join([*found, *notes, f"{len(todo)} storyboard(s), {len(found)} finding(s)"]))
        return 1 if found else 0
    if a.name not in names(a.root):
        raise SystemExit(f"there is no {FOLDER}/worked-{a.name}.md")
    film, labels, _ = read(a.root, a.name)
    if a.cmd == "start":
        wrong = findings(a.root, a.name)
        if wrong:
            raise SystemExit("not started, the storyboard has to be corrected first:\n  " + "\n  ".join(wrong))
        path = os.path.join(a.root, story.FOLDER, a.name, "film.json")
        if os.path.exists(path):
            raise SystemExit(f"{os.path.relpath(path, a.root)} is there already")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(film, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        print(f"written: {os.path.relpath(path, a.root)}. Gate g0 refuses it until the list below is done.")
    print("Still open:\n  " + "\n  ".join(missing(film, labels)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
