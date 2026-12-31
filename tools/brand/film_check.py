# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Judge a finished film. film_measure.py measured it; this file says what is right, in words. Standard library only.

A machine sees sizes, colours, flashes and loudness. It does not see whether the film is good: the questions at the end of
the report are for a person, and nobody but a person may answer them (ADR 0096, D9).
"""
import hashlib
import os

import story


def contrast(value):
    return f"{value:.1f}:1"


def runs(flags):
    """Every run of true values: (how long, where it begins)."""
    out, run = [], 0
    for i, f in enumerate([*flags, False]):
        if f:
            run += 1
        elif run:
            out.append((run, i - run))
            run = 0
    return out


def longest(found):
    """The longest of them, and the first of two that are equal."""
    return max(found, key=lambda r: r[0], default=(0, 0))


def judge(film, name, form, motion, facts, seen, sidecar, colours):
    """[(part, what, result, right)] for one file."""
    rows, fps, end = [], film["fps"], film["seconds"]
    say = lambda part, what, result, right: rows.append((part, what, str(result), bool(right)))
    say("File", "Size", "{} × {}".format(*facts["size"]), facts["size"] == form["size"])
    say("File", "Pictures a second", facts["fps"], facts["fps"] == fps)
    say("File", "Length", f"{facts['seconds']:.2f} s, sound {facts['audio_seconds']:.2f} s", abs(facts["seconds"] - end) < 1.5 / fps and abs(facts["audio_seconds"] - end) < 0.1)
    say("File", "Codec", f"H.264 profile {facts['profile']}, {facts['audio']} {facts['rate']} Hz × {facts['channels']}", facts["video"] == "avc1" and facts["profile"] in (77, 100) and facts["audio"] == "mp4a" and (facts["rate"], facts["channels"]) == (48000, 2))
    say("File", "Index in front, no edit list", f"{'yes' if facts['index first'] else 'no'}, {'one is there' if facts['edit list'] else 'none'}", facts["index first"] and not facts["edit list"])

    dark, at = longest(runs([v < 0.0008 for v in seen["light"]]))
    say("Pictures", "Longest black stretch", f"{dark / fps:.1f} s", dark / fps <= 0.5)
    last_words = max(g["in"] + max(p["after"] for p in g["parts"]) for g in film["words"])
    quiet = runs([v < 0.00004 for v in seen["change"][1:]])                # a picture may stand still after the last words. One before them is judged by itself, not hidden by a longer one at the end
    frozen = [r for r in quiet if r[0] / fps > 2.0 and r[1] / fps < last_words - 0.1]
    still, at = longest(frozen or quiet)
    say("Pictures", "Longest stretch without movement", f"{still / fps:.1f} s from {at / fps:.1f} s", not frozen)
    say("Pictures", "Flashes in one place within a second", f"{seen['flashes']:.0f}" + (f", at {seen['flash_at']:.1f} s" if seen["flashes"] else ""), seen["flashes"] <= 3)

    for w in seen["words"]:
        if w["id"] in film.get("marks", []):
            continue
        say("Words", f"Contrast of “{w['id']}”", contrast(w["contrast"]), w["contrast"] >= 4.5)
    top, right, bottom, left = form["safe"]
    wide, high = form["size"]
    air = lambda w: 0.12 * (w["box"][3] - w["box"][1]) / w["lines"]       # the box of a line is taller than its letters
    out = [w["id"] for w in sidecar["words"] if w["box"][0] < left - 1 or w["box"][1] + air(w) < top or w["box"][2] > wide - right + 1 or w["box"][3] - air(w) > high - bottom]
    say("Words", "In the free area", "all" if not out else "not: " + ", ".join(out), not out)
    say("Words", "Lines", max(w["lines"] for w in sidecar["words"]), all(w["lines"] <= 7 for w in sidecar["words"]))

    ground, lit = colours["ground"], colours["lit"]
    off = max(abs(a - b) for a, b in zip(seen["ground"], ground))
    say("Brand", "Ground of the last picture", "#{:02X}{:02X}{:02X}, wanted #{:02X}{:02X}{:02X}".format(*seen["ground"], *ground), off <= 2)
    say("Brand", "Lit dot in the last picture", f"{seen['near']['lit']} pixels of #{lit[0]:02X}{lit[1]:02X}{lit[2]:02X}", seen["near"]["lit"] >= 60)
    say("Brand", "No red in the last picture", f"{seen['near']['event']} pixels", seen["near"]["event"] == 0)

    mix = motion["sound"]["mix"]
    say("Sound", "Loudness", f"{seen['sound']['lufs']} LUFS", seen["sound"]["lufs"] is not None and abs(seen["sound"]["lufs"] - mix["lufs"]) <= 1)
    say("Sound", "Highest point", f"{seen['sound']['peak']} dB", seen["sound"]["peak"] <= mix["peak"] + 0.3)
    return rows


def places(motion, name, facts, small):
    """[(place, result, right)]: where this file may be posted by its shape, length and size."""
    rows = []
    for p in motion["platforms"]:
        if p["format"] != name:
            continue
        f = small if p.get("small") and small else facts
        mb, rate, why = f["bytes"] / 1e6, f["bytes"] * 8 / 1e6 / f["seconds"], []
        if "seconds" in p and not p["seconds"][0] <= f["seconds"] <= p["seconds"][1]:
            why.append(f"{f['seconds']:.0f} s, allowed are {p['seconds'][0]} to {p['seconds'][1]} s")
        if "mb" in p and mb > p["mb"]:
            why.append(f"{mb:.1f} MB, allowed are {p['mb']} MB")
        if "mbit" in p and rate > p["mbit"]:
            why.append(f"{rate:.1f} Mbit/s, allowed are {p['mbit']}")
        if "fps" in p and not p["fps"][0] <= f["fps"] <= p["fps"][1]:
            why.append(f"{f['fps']} pictures a second")
        rows.append((p["name"], "; ".join(why) or f"fits: {f['seconds']:.0f} s, {mb:.1f} MB, {rate:.1f} Mbit/s" + (" (the small copy)" if f is small else ""), not why))
    return rows


def changed(root, sidecar, film=None):
    """Which sources are different from the ones that made the file."""
    out = []
    if "drawn" in sidecar and film is not None and sidecar["drawn"] != story.drawn(film):
        out.append("film.json")
    for rel, was in sidecar.get("sources", {}).items():
        path = os.path.join(root, rel)
        now = None
        if os.path.exists(path):
            with open(path, "rb") as fh:
                now = hashlib.sha256(fh.read()).hexdigest()
        if now != was:
            out.append(rel)
    return out


def report(film, results, root, words=None):
    """The report as Markdown, and whether everything is right."""
    lacks = story.findings(root, film, words)
    good = not lacks and all(ok for r in results.values() for *_, ok in r["rows"] + r["places"])
    out = ["<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->", f"# Check of {film['name']}", "", f"**{'Every measurement is right.' if good else 'Something is wrong: look for “no”.'}** Made by `tools/brand/film.py check`. State of the film: {film['state']}.", "",
           "## Story", "", "The story is complete: every scene has its proof, and every line stays long enough to be read." if not lacks else "\n".join(f"- no: {e}" for e in lacks), ""]
    for name, r in results.items():
        out += [f"## {name.replace('x', ':')}", "", f"`{r['file']}`, SHA-256 `{r['sha'][:16]}…`, made with {', '.join(r['with'])}.", ""]
        if r["changed"]:
            out += ["Changed since this file was made: " + ", ".join(f"`{c}`" for c in r["changed"]) + ".", ""]
        out += ["| Part | Measured | Result | Right |", "|---|---|---|---|"] + [f"| {a} | {b} | {c} | {'yes' if ok else '**no**'} |" for a, b, c, ok in r["rows"]]
        out += ["", "| Place | Result | Right |", "|---|---|---|"] + [f"| {a} | {b} | {'yes' if ok else '**no**'} |" for a, b, ok in r["places"]] + [""]
    out += ["## For a person", "", "Whoever made the film does not answer these for the operator. If one answer is no, the film goes back.", ""] + [f"- [ ] {q}" for q in story.questions(film)] + [""]
    return "\n".join(out), good
