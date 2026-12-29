# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The story of a film: is it there, is it whole, and does every scene stand on something true? (ADR 0096)

film.py asks before it draws, and lint.py asks in gate g0 (rule A1). The same data is written out for people to read:
brand/films/ID/README.md, a generated file. Standard library only.
"""
import glob
import json
import os
import re

FOLDER = "brand/films"
STORY = {"subject": "What it is about", "meaning": "What that means to a person", "idea": "The idea in one sentence", "arc": "What changes from the beginning to the end",
         "carries": "What carries the viewer from scene to scene", "feeling": "What the viewer should feel", "takeaway": "What the viewer should understand", "why": "Why this idea fits"}
SMALL = ("idea", "takeaway")                             # a moving picture of one screen needs no more (ADR 0096, D8)
SCENE = {"id": str, "from": (int, float), "to": (int, float), "shows": str, "kind": str, "camera": str, "light": str, "sound": str, "becomes": str, "tool": str}
KINDS = {"footage": "A real screen or device", "architecture": "A drawing of what the code does", "illustration": "A picture for an idea", "planned": "Not there yet, and it says so"}
SAYS = {"footage": ("sample data",), "planned": ("aim", "planned", "pre-release")}      # the words that a viewer must be able to read
READ, PER_WORD, LONGEST = 1.0, 1 / 3, 9                  # seconds to notice words, seconds to read one, words in a sentence


def said(film, a, b):
    """Every word that is on screen at some time between a and b."""
    return " ".join(p.get("text", "") for g in film.get("words", []) if g["in"] < b and g["out"] > a for p in g["parts"]).lower()


def findings(root, film, words=None):
    out, story, end = [], film.get("story") or {}, film.get("seconds", 0)
    say = lambda text: out.append(f"{film.get('id', '?')}: {text}")
    for key in SMALL if film.get("small") else STORY:
        if len(str(story.get(key, "")).split()) < 4:
            say(f"the story does not answer: {STORY[key].lower()} (`story.{key}`)")
    claims = {os.path.basename(p)[:-5]: p for p in glob.glob(os.path.join(root, "brand/records/claims/*.json"))}
    at = 0
    scenes = film.get("scenes") or []
    if not scenes:
        say("there is no storyboard (`scenes`)")
    for i, s in enumerate(scenes):
        name = s.get("id", f"number {i + 1}")
        lacks = [k for k, kind in SCENE.items() if not isinstance(s.get(k), kind) or s.get(k) == ""]
        if lacks and not (film.get("small") and set(lacks) <= {"camera", "light", "sound", "becomes", "tool"}):
            say(f"scene {name} lacks {', '.join(lacks)}")
            continue
        if abs(s["from"] - at) > 0.05:
            say(f"scene {name} starts at {s['from']} s, and the one before ends at {at} s")
        at = s["to"]
        if s["kind"] not in KINDS:
            say(f"scene {name}: `kind` is one of {', '.join(KINDS)}")
        elif s["kind"] != "planned" and not s.get("proof"):
            say(f"scene {name} is {s['kind']} and names no proof")
        for ref in s.get("proof", []):
            if ref in claims:
                with open(claims[ref], encoding="utf-8") as fh:
                    rec = json.load(fh)
                if rec["state"] not in ("approved", "published"):
                    say(f"scene {name} stands on the claim {ref}, which is not approved")
            elif not os.path.exists(os.path.join(root, ref.split(":")[0])):
                say(f"scene {name}: there is no claim and no file {ref}")
        need = SAYS.get(s["kind"]) if s["kind"] == "planned" or s.get("sample") else None
        if need and not any(w in said(film, s["from"], scenes[i + 1]["to"] if s["kind"] == "planned" and i + 1 < len(scenes) else s["to"]) for w in need):
            say(f"scene {name} is {s['kind']}{' with made-up data' if s.get('sample') else ''}, and no word on screen says so ({' or '.join(need)})")
    if scenes and abs(at - end) > 0.05:
        say(f"the scenes end at {at} s and the film at {end} s")
    for g in film.get("words", []):
        for p in g["parts"]:
            n = len(p.get("text", "").split())
            for sentence in re.split(r"(?<=[.?!])\s", p.get("text", "")):
                if p["style"] == "head" and len(sentence.split()) > LONGEST:
                    say(f"“{sentence}” has more than {LONGEST} words")
            if n and g["out"] - g["in"] - p["after"] < READ + n * PER_WORD - 0.01:
                say(f"“{' '.join(p['text'].split())}” is on screen for {g['out'] - g['in'] - p['after']:.1f} s; reading takes {READ + n * PER_WORD:.1f} s")
        if words:
            out += [f"{film['id']}: {e}" for p in g["parts"] if p.get("text") for e in words(p["text"])]
    return out


def films(root):
    for path in sorted(glob.glob(os.path.join(root, FOLDER, "*", "film.json"))):
        with open(path, encoding="utf-8") as fh:
            yield os.path.relpath(path, root), json.load(fh)


def all_findings(root, words=None):
    out = []
    for rel, film in films(root):
        if rel.split("/")[-2] != film.get("id"):
            out.append(f"{rel}: the folder has the name of the film, {film.get('id')}")
        out += [f"{rel}: {e}" for e in findings(root, film, words)]
    return out


def page(film):
    """The story and the storyboard, for a person to read."""
    clock = lambda s: f"{int(s // 60)}:{s % 60:04.1f}"
    cell = lambda s: str(s).replace("\n", " ").replace("|", "\\|")
    link = lambda p: f"[`{p}`](../../records/claims/{p}.json)" if "/" not in p and "." not in p else f"[`{p.split('/')[-1]}`](../../../{p.split(':')[0]})"
    story, rows, small = film["story"], [], film.get("small")
    shape = f"{film['page']['size'][0]} by {film['page']['size'][1]}, as MP4 and GIF" if small else ", ".join(f.replace("x", ":") for f in film["formats"])
    out = ["<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->", "<!-- Generated by tools/brand/build.py from film.json. Do not edit. -->", f"# {film['name']}", "",
           f"{film['seconds']} seconds, {shape}. State: **{film['state']}**. Rules: [Motion](../../10-motion.md), [ADR 0096](../../../docs/adr/0096-story-first-creative-work-and-motion.md).", "",
           "## The story", "", "| Question | Answer |", "|---|---|"]
    out += [f"| {q} | {cell(story[k])} |" for k, q in STORY.items() if story.get(k)]
    if film.get("pictures"):
        out += ["", "## What the pictures stand for", "", "| We see | It means |", "|---|---|"] + [f"| {cell(p['see'])} | {cell(p['means'])} |" for p in film["pictures"]]
    if film.get("answers"):
        out += ["", "## Questions about the idea", ""] + [f"**{a['q']}** {a['a']}\n" for a in film["answers"]]
        out.pop() if out[-1] == "" else None
    out += ["", "## The storyboard", ""]
    out += ["| Time | We see | Words | Truth |", "|---|---|---|---|"] if small else ["| Time | We see | Words | Camera and light | Sound | Becomes | Truth |", "|---|---|---|---|---|---|---|"]
    for s in film["scenes"]:
        text = " / ".join("“" + " ".join(w for p in g["parts"] for w in p.get("text", "").split()) + "”" for g in film["words"] if s["from"] <= g["in"] < s["to"])
        made = "" if small else f"{cell(s['camera'])}. {cell(s['light'])} | {cell(s['sound'])} | {cell(s['becomes'])} | "
        rows.append(f"| {clock(s['from'])} to {clock(s['to'])} | **{cell(s['id'])}.** {cell(s['shows'])} | {cell(text) or 'none'} | {made}{KINDS[s['kind']]}. {', '.join(map(link, s.get('proof', [])))} |")
    out += rows
    tools = list(dict.fromkeys(s["tool"] for s in film["scenes"] if s.get("tool")))
    out += ["", "**Made with:** " + "; ".join(tools) + "." if tools else "", ""]
    out += ["## Where everything comes from", "", "| Part | Source and right |", "|---|---|"] + [f"| {cell(a['part'])} | {cell(a['source'])} |" for a in film.get("sources", [])] + [""]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).rstrip("\n") + "\n"
