# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The story of a film: is it there, is it whole, and does every scene stand on something true? (ADR 0096)

film.py asks before it draws, and lint.py asks in gate g0 (rule A1). The same data is written out for people to read:
brand/films/ID/README.md, a generated file. Standard library only.
"""
import glob
import hashlib
import json
import os
import re

FOLDER = "brand/films"
# The questions before the storyboard (ADR 0096, D1, D3, D6). The first seven are the operator's own.
STORY = {"subject": "What the subject really stands for", "meaning": "Why it matters to a person", "conflict": "The conflict, the chance or the change that makes it interesting",
         "takeaway": "What the audience should discover", "feeling": "What it should feel", "idea": "The idea in one sentence: the picture that carries it", "arc": "The journey from the beginning to the end",
         "carries": "What moves from scene to scene, how its look changes, and why the camera follows it", "direction": "How camera, composition, light, movement and sound tell it", "why": "Why this idea fits"}
SMALL = ("idea", "takeaway")                             # a moving picture of one screen needs no more (ADR 0096, D8)
# The storyboard (ADR 0096, D8). The number is the place in the list, the words are in `words`, the voice is one for the whole film.
SCENE = {"id": str, "from": (int, float), "to": (int, float), "shows": str, "kind": str, "place": str, "position": str, "camera": str, "light": str, "particles": str, "sound": str, "becomes": str, "needs": str, "tool": str}
SHORT = {"id", "from", "to", "shows", "kind"}            # what a scene of a small picture has
ASKED = {"shows": "Subject", "place": "Environment", "position": "Camera position", "camera": "Camera movement", "light": "Lighting", "particles": "Particles", "becomes": "Becomes the next scene", "sound": "Sound", "needs": "Assets", "tool": "Tool"}
KINDS = {"footage": "A real screen or device", "architecture": "A drawing of what the code does", "illustration": "A picture for an idea", "planned": "Not there yet, and it says so"}
SAYS = {"footage": ("sample data",), "planned": ("aim", "planned", "pre-release"), "architecture": ("illustration",)}      # the words that a viewer must be able to read
STAGES = ("planning", "pre-production", "production", "post-production", "review", "approved", "distributed")      # ADR 0091 has the words. Planning is the creative direction
READ, PER_WORD, LONGEST = 1.0, 1 / 3, 9                  # seconds to notice words, seconds to read one, words in a sentence
# The questions before anybody shows a result to the operator (ADR 0096, D9). The last one is the operator's own.
QUESTIONS = ("Does the audience understand what the main thing stands for, with the sound off?", "Does the conflict mean something to them?", "Does every place and every passage feel physically convincing?",
             "Can somebody follow it who does not know our trade?", "Does the evidence explain itself on the screen?", "Is the part of every place in the story clear?", "Does the end give something to the heart and to the head?",
             "Is it unmistakably HookProbe, before the logo appears?", "Would it stand beside the work of a professional film studio?", "Is every scene true, and does the viewer know what is a picture for an idea?",
             "Is this merely an animation of something, or have we created a compelling visual experience that makes people understand and feel something?")
PAPER = ("story", "pictures", "answers", "references", "scenes", "voice", "sources", "delivers", "looks", "review", "stage", "state")      # what people read. A change here changes no picture


def said(film, a, b):
    """Every word that is on screen at some time between a and b."""
    return " ".join(p.get("text", "") for g in film.get("words", []) if g["in"] < b and g["out"] > a for p in g["parts"]).lower()


def drawn(film):
    """A checksum of the part of a project that makes the pictures and the sound."""
    return hashlib.sha256(json.dumps({k: v for k, v in film.items() if k not in PAPER}, sort_keys=True).encode()).hexdigest()


def wants(rows, keys):
    """The rows of a list that have an empty or missing entry."""
    return [i + 1 for i, r in enumerate(rows or []) if any(not str(r.get(k, "")).strip() for k in keys)]


def findings(root, film, words=None):
    out, story, end, small = [], film.get("story") or {}, film.get("seconds", 0), film.get("small")
    say = lambda text: out.append(f"{film.get('id', '?')}: {text}")
    for key in SMALL if small else STORY:
        if len(str(story.get(key, "")).split()) < 4:
            say(f"the story does not answer: {STORY[key].lower()} (`story.{key}`)")
    scenes, stage = film.get("scenes") or [], film.get("stage")
    if small and len(scenes) > 1:
        say("a small picture has one scene; a film with more needs its whole story")
    if not small:
        if not film.get("pictures") or wants(film["pictures"], ("see", "means")):
            say("it does not say what the pictures stand for (`pictures`, each with `see` and `means`)")
        if stage not in STAGES:
            say(f"`stage` is one of {', '.join(STAGES)}")
        if stage == "planning":                          # the creative direction comes before the storyboard (ADR 0096, D8)
            if scenes:
                say("it has scenes and is still in planning: first the creative direction, then the storyboard")
            return out
        if len(str(film.get("voice", "")).split()) < 3:
            say("it does not say whose voice tells it, or why there is none (`voice`)")
        if not film.get("sources") or wants(film["sources"], ("part", "source")):
            say("it does not say where its material comes from (`sources`)")
    for name, keys in (("looks", ("day", "shown", "who", "answer", "why")), ("review", ("day", "who", "answers"))):
        if wants(film.get(name), keys):
            say(f"`{name}`, number {wants(film[name], keys)[0]}: it needs {', '.join(keys)}")
    for r in film.get("review") or []:
        if [a.get("q") for a in r.get("answers") or []] != list(QUESTIONS) or wants(r["answers"], ("a", "why")):
            say(f"the review of {r.get('day')} does not answer each of the {len(QUESTIONS)} questions with a reason")
    if film.get("state") == "approved" and not film.get("review") and not small:
        say("it is approved and has no review")
    claims, at = {os.path.basename(p)[:-5]: p for p in glob.glob(os.path.join(root, "brand/records/claims/*.json"))}, 0
    if not scenes:
        say("there is no storyboard (`scenes`)")
    for i, s in enumerate(scenes):
        name, last = s.get("id", f"number {i + 1}"), i + 1 == len(scenes)
        lacks = [k for k, kind in SCENE.items() if (k in SHORT or not small) and (not isinstance(s.get(k), kind) or s.get(k) == "")]
        if lacks:
            say(f"scene {name} lacks {', '.join(lacks)}")
            continue
        if not small and not last and not (isinstance(s.get("join"), list) and len(s["join"]) == 4 and s["join"][0] <= s["to"] <= s["join"][1] and all(s["join"][2:])):
            say(f"scene {name} does not say how it passes into the next one (`join`: from, to, what goes across, by which means)")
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
        mixed = s["kind"] == "architecture" and any(o.get("kind") == "footage" for o in scenes)      # beside a real screen a drawing says that it is one
        need = SAYS[s["kind"]] if s["kind"] == "planned" or mixed else SAYS["footage"] if s.get("sample") else None
        if need and not any(w in said(film, s["from"], scenes[i + 1]["to"] if s["kind"] == "planned" and not last else s["to"]) for w in need):
            say(f"scene {name} is {s['kind']}{' with made-up data' if s.get('sample') else ' beside a real screen' if mixed else ''}, and no word on screen says so ({' or '.join(need)})")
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
    for w in film.get("labels", []):                     # a small word beside a thing: the eye is there already
        if w["out"] - w["in"] < READ + len(w["text"].split()) * PER_WORD / 2 - 0.01:
            say(f"the label “{w['text']}” is there for {w['out'] - w['in']:.1f} s only")
        if words:
            out += [f"{film['id']}: {e}" for e in words(w["text"])]
    return out


def ready(film):
    """What is missing before the final film may be drawn: a yes of the operator to the rough one (ADR 0096, D6)."""
    if film.get("small") or any(x["who"] == "The operator" and x["answer"].startswith("Yes") for x in film.get("looks") or []):
        return []
    return [f"{film['id']}: the operator has not said yes to the idea and the rough film (`looks`). Draw it with --draft and show it first"]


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
    """The creative rationale, the storyboard and what came of them, for a person to read."""
    clock = lambda s: f"{int(s // 60)}:{s % 60:04.1f}"
    cell = lambda s: str(s).replace("\n", " ").replace("|", "\\|")
    link = lambda p: f"[`{p}`](../../records/claims/{p}.json)" if "/" not in p and "." not in p else f"[`{p.split('/')[-1]}`](../../../{p.split(':')[0]})"
    story, scenes, small = film["story"], film.get("scenes") or [], film.get("small")
    shape = f"{film['page']['size'][0]} by {film['page']['size'][1]}, as MP4 and GIF" if small else ", ".join(f.replace("x", ":") for f in film.get("formats", {}))
    out = ["<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->", "<!-- Generated by tools/brand/build.py from film.json. Do not edit. -->", f"# {film['name']}", "",
           f"{film['seconds']} seconds, {shape}. State: **{film['state']}**{'' if small else ', stage: **' + film['stage'] + '**'}. Rules: [Motion](../../10-motion.md), [ADR 0096](../../../docs/adr/0096-story-first-creative-work-and-motion.md).", ""]

    def table(title, head, rows, before=None):
        if rows:
            out.extend(["## " + title, "", *([before, ""] if before else []), "| " + " | ".join(head) + " |", "|" + "---|" * len(head), *("| " + " | ".join(r) + " |" for r in rows), ""])
    table("The story" if small else "The creative direction", ("Question", "Answer"), [(q, cell(story[k])) for k, q in STORY.items() if story.get(k)])
    table("What the pictures stand for", ("We see", "It means"), [(cell(p["see"]), cell(p["means"])) for p in film.get("pictures", [])])
    if film.get("answers"):
        out += ["## Questions about the idea", ""] + [line for a in film["answers"] for line in (f"**{a['q']}** {a['a']}", "")]
    table("What we looked at", ("What", "What we take", "What we leave"), [(cell(r["what"]), cell(r["take"]), cell(r["leave"])) for r in film.get("references", [])])

    def words_of(s):
        heads = ["“" + " ".join(w for p in g["parts"] for w in p.get("text", "").split()) + "”" for g in film.get("words", []) if s["from"] <= g["in"] < s["to"] and any(p.get("text") for p in g["parts"])]
        beside = [w["text"] for w in film.get("labels", []) if s["from"] <= w["in"] < s["to"]]
        return " / ".join(heads) + ((". " if heads else "") + "Beside the things: " + ", ".join(beside) if beside else "") or "none"
    truth = lambda s: f"{KINDS[s['kind']]}. {', '.join(map(link, s.get('proof', [])))}".rstrip()
    if small:
        table("The storyboard", ("Time", "We see", "Words", "Truth"), [(f"{clock(s['from'])} to {clock(s['to'])}", f"**{cell(s['id'])}.** {cell(s['shows'])}", cell(words_of(s)), truth(s)) for s in scenes])
    elif scenes:
        out += ["## The storyboard", ""]
        for i, s in enumerate(scenes, 1):
            rows = [("Time", f"{clock(s['from'])} to {clock(s['to'])}, {s['to'] - s['from']:.1f} seconds"), *((ASKED[k], cell(s[k])) for k in ("shows", "place", "position", "camera", "light", "particles")), ("Words on screen", cell(words_of(s))),
                    *((ASKED[k], cell(s[k])) for k in ("becomes", "sound")), ("Voice", cell(film["voice"]) if i == 1 else "As in scene 1"), *((ASKED[k], cell(s[k])) for k in ("needs", "tool")), ("Truth", truth(s))]
            out += [f"### {i}. {s['id'].capitalize()}", "", "| | |", "|---|---|", *(f"| **{a}** | {b} |" for a, b in rows), ""]
        table("The passages", ("From", "To", "When", "What goes across", "By which means"), [(s["id"], n["id"], f"{clock(s['join'][0])} to {clock(s['join'][1])}", cell(s["join"][2]), cell(s["join"][3])) for s, n in zip(scenes, scenes[1:])])
    table("Where everything comes from", ("Part", "Source and right"), [(cell(a["part"]), cell(a["source"])) for a in film.get("sources", [])])
    table("What this project delivers", ("Asked for", "Where it is", "State"), [(cell(d["what"]), cell(d["where"]), cell(d["state"])) for d in film.get("delivers", [])])
    table("What the operator said", ("Day", "Shown", "Who", "Answer", "Why the maker showed it"), [tuple(cell(x[k]) for k in ("day", "shown", "who", "answer", "why")) for x in film.get("looks", [])])
    for r in film.get("review", []):
        table(f"Review of {r['day']}", ("Question", "Answer", "Why"), [(cell(a["q"]), cell(a["a"]), cell(a["why"])) for a in r["answers"]], f"By {r['who']}.")
        if r.get("changed"):
            out += ["**Changed after it:** " + "; ".join(r["changed"]) + ".", ""]
    return "\n".join(out).rstrip("\n") + "\n"
