#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""What we know about ourselves, one JSON file each: brand/records/<kind>/<id>.json. The kinds are claims (what we may say), assets (what we may
show), productions (work that makes assets), pages (why a page exists), techniques (how we move) and references (whom we learned that from).
The formats are in brand/08-brand-brain.md. techniques.py holds the rules of the last two.

    tools/brand/records.py             check the records (rules K2 and K3); exit 1 on any finding
    tools/brand/records.py --due       list the records somebody should look at again; never fails
    tools/brand/records.py --used      list where each asset is used, and files with the same content; never fails
    tools/brand/records.py --root DIR  check the records of another repository, with its evidence, our words, our claims and our assets

lint.py runs the same check in gate g0. pages.py compares the page records with a built site. A folder without records passes. Standard library only, no network.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import techniques  # noqa: E402

FOLDER, KINDS = "brand/records", ("assets", "claims", "pages", "productions", "references", "techniques")
FIELDS = {"claims": {"id": str, "state": str, "claim": str, "status": str, "evidence": list, "checked": str, "never": list, "about": str},
          "assets": {"id": str, "state": str, "name": str, "kind": str, "file": str, "for": str, "rights": dict, "claims": list, "review": str},
          "pages": {"id": str, "state": str, "path": str, "purpose": str, "audience": str, "intent": str, "topic": str, "claims": list, "review": str},
          "productions": {"id": str, "state": str, "stage": str, "brief": dict, "deliverables": list, "roles": dict}}
# A state, and the field it asks for. The field stays when the record moves on.
STATES = {"draft": (), "review": (), "approved": ("approval",), "published": ("approval", "published"), "archived": (),
          "rejected": ("reason",), "restricted": ("restriction",), "superseded": ("supersededBy",)}
EXTRA = {"claims": ("link",), "assets": ("sha256",), "pages": ("next",),
         "productions": ("sets", "scenes", "shots", "equipment", "schedule", "decisions", "result")}      # and the fields that a state asks for
LIVE = ("draft", "review", "approved", "published", "restricted")
HEIR = ("approved", "published", "restricted", "superseded")     # a record that may take the place of another
# What a status needs, and where proof of each kind is kept. A run on the device is a written record of that run.
OTHERS = "Read at the source"     # the status of a fact about somebody else
PROOF = {"Proven on hardware": ("hardware",), "Tested in QEMU": ("qemu", "hardware"), "Built, not proven": ("code", "qemu", "hardware"),
         "Planned": ("plan",), OTHERS: ("source",), "Retired": ("code", "qemu", "hardware", "plan")}
GATE = "os/kernel/validate.sh"
PLACES = {"code": ("os/",), "qemu": (GATE, "os/kernel/tools/"), "plan": ("README.md", "docs/"), "source": ("docs/research/",),
          "hardware": ("docs/design/metal-evidence/", "docs/design/heqk-peer-review-2026-11-06.md")}      # the second is older than the folder
ASSETS = ("logo", "icon", "font", "picture", "photo", "screenshot", "diagram", "video", "sound", "animation", "slides", "document", "print", "component", "template")
RIGHTS = ("owner", "licence", "source")
INTENTS = ("learn", "compare", "act", "find")
PATH = re.compile(r"/(?:[a-z0-9._-]+/)*")
STAGES = ("brief", "planning", "pre-production", "production", "post-production", "review", "approved", "distributed", "archived")
ROLES = ("operator", "brand-manager", "designer", "creative-producer", "content-editor", "search-manager", "website-administrator", "reviewer")
BRIEF = {"objective": str, "audience": str, "message": str, "claims": list}
LINKS = (("sets", "scenes", "scenes"), ("scenes", "shots", "shots"), ("shots", "equipment", "equipment"))     # what holds what in a production
US, OURS = "HookProbe", ("trademark", "LicenseRef-HookProbe-HRL-1.0", "CERN-OHL-S-2.0")      # who that is, and which licence covers what: LICENSING.md
USABLE = ("approved", "published", "restricted")
BITMAP = re.compile(r"\.(?:png|jpe?g|gif|webp|avif|bmp|tiff?|ico)$", re.I)       # the gate cannot read one, so the record holds its checksum
SPDX = re.compile(r"SPDX-License-Identifier:\s*([\w.-]+)")
FAILED = re.compile(r"(?<!\b0 )\bFAIL|\bBAD\b")
PULL = re.compile(r"https://github\.com/hookprobe/[\w.-]+/pull/\d+")
WORDS, REF, DUE, DUE_LINK = 25, 8, 90, 30       # words in a claim; letters in a ref; days until a claim, or one about a competitor, is due


def once(pairs) -> dict:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError(f"{next(k for k in keys if keys.count(k) > 1)} is there twice")
    return dict(pairs)


def load(root: str) -> tuple:
    """-> ({kind: {file name without .json: record}}, [(path, what is wrong with the file)])"""
    out, bad, base = {}, [], os.path.join(root, FOLDER)
    for kind in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        if kind.startswith("."):
            continue
        if kind not in KINDS or not os.path.isdir(os.path.join(base, kind)):
            bad.append((f"{FOLDER}/{kind}", f"there is no such kind of record. Kinds: {', '.join(KINDS)}"))
            continue
        out[kind] = {}
        for name in sorted(os.listdir(os.path.join(base, kind))):
            rel = f"{FOLDER}/{kind}/{name}"
            if name.startswith("."):
                continue
            if not name.endswith(".json"):
                bad.append((rel, "a record is one .json file"))
                continue
            try:
                with open(os.path.join(root, rel), encoding="utf-8") as fh:
                    data = json.load(fh, object_pairs_hook=once)
                if not isinstance(data, dict):
                    raise ValueError("a record is one object")
                out[kind][name[:-5]] = data
            except (OSError, ValueError) as e:
                bad.append((rel, f"cannot be read: {e}"))
    return out, bad


def day(text):
    try:
        return datetime.date.fromisoformat(text) if len(text) == 10 else None
    except (TypeError, ValueError):
        return None


def digest(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def form(rec: dict, kind: str = "claims") -> list:
    """What is wrong with the fields of one record. The rest can be read safely only when this is empty."""
    if kind in techniques.WHOLE:
        return techniques.form(rec, kind)
    fields, extra = FIELDS[kind], {f for need in STATES.values() for f in need} | set(EXTRA[kind])
    out = [f"{k} is missing" for k in fields if k not in rec]
    out += [f"{k} is not a {t.__name__}" for k, t in fields.items() if k in rec and not isinstance(rec[k], t)]
    out += [f"there is no field {k}" for k in rec if k not in fields and k not in extra]
    if out:
        return out
    if kind == "pages":
        out += ["claims holds text"] if not all(isinstance(c, str) for c in rec["claims"]) else []
        return out + [f"{k} is empty" for k in ("purpose", "audience", "topic") if not rec[k].strip()]
    if kind == "productions":
        return production_form(rec)
    if kind == "assets":
        out += [f"rights has no field {k}" for k in rec["rights"] if k not in RIGHTS + ("consent",)]
        if not all(isinstance(v, str) for v in [*rec["rights"].values(), *rec["claims"]]):
            out.append("rights and claims hold text")
        return out + [f"{k} is empty" for k in ("name", "for") if not rec[k].strip()]
    for e in rec["evidence"]:
        if not isinstance(e, dict) or set(e) != {"file", "ref", "shows"} or not all(isinstance(v, str) for v in e.values()):
            return ["each evidence has file, ref and shows"]
    if not rec["evidence"]:
        out.append("evidence is empty")
    if not rec["never"] or not all(isinstance(n, str) and n.strip() for n in rec["never"]):
        out.append("never lists the stronger wordings that are not true, at least one")
    return out


def production_form(rec: dict) -> list:
    out = [f"brief needs {k}, {'a list' if t is list else 'text'}" for k, t in BRIEF.items() if not isinstance(rec["brief"].get(k), t) or not rec["brief"][k] and t is str]
    out += [f"brief has no field {k}" for k in rec["brief"] if k not in BRIEF] + [f"roles needs {k}" for k in ("owner", "approver") if not isinstance(rec["roles"].get(k), str)]
    lists = {"deliverables": ("what",), "sets": ("id",), "scenes": ("id",), "shots": ("id", "shows"), "equipment": ("id",), "schedule": ("day", "set"), "decisions": ("day", "what", "why")}
    for k, need in lists.items():
        if not isinstance(rec.get(k, []), list) or not all(isinstance(x, dict) and all(isinstance(x.get(n), str) and x[n].strip() for n in need) for x in rec.get(k, [])):
            out.append(f"each of {k} has {' and '.join(need)}")
    return out + ([] if rec["deliverables"] else ["deliverables is empty"])


SEALED = {"rights": ("file", "rights", "sha256"), "path": ("path", "purpose", "claims"), "stage": ("brief", "roles")}      # a field that only this kind has: what is approved


def seal(rec: dict) -> str:
    """A fingerprint of what was approved: the sentence and its status, the file and its rights, the page and what it states, or the brief."""
    held = next((v for k, v in SEALED.items() if k in rec), None)
    what = json.dumps([rec.get(k) for k in held], sort_keys=True, ensure_ascii=False) if held else f"{rec['status']}\n{rec['claim']}"
    return hashlib.sha256(what.encode("utf-8")).hexdigest()[:16]


def state_findings(rec: dict, recs: dict) -> list:
    state = rec["state"]
    if state not in STATES:
        return [f"the state is one of {', '.join(STATES)}"]
    out = [f"the state {state} needs {f}" for f in STATES[state] if not rec.get(f)]
    pull = rec.get("approval")
    if pull and not (isinstance(pull, dict) and PULL.fullmatch(str(pull.get("pullRequest")))):
        out.append("approval names the pull request: {\"pullRequest\": \"https://github.com/hookprobe/...\"}")
    elif pull and not pull.get("seal"):
        out.append(f"approval has no seal. For this record it is \"seal\": \"{seal(rec)}\"")
    elif pull and pull["seal"] != seal(rec):
        what = {"rights": "the file or its rights are", "path": "the address, the purpose or the claims are", "stage": "the brief or the roles are"}
        out.append(f"{next((v for k, v in what.items() if k in rec), 'the claim or its status is')} not what was approved. Take the change back, and write a new record that replaces this one")
    seen = rec.get("published")
    if seen and not (isinstance(seen, dict) and str(seen.get("where", "")).startswith("https://") and day(seen.get("since"))):
        out.append("published says where (an https address) and since (a day)")
    then = rec.get("supersededBy")
    if then and (then == rec["id"] or then not in recs):
        out.append(f"supersededBy names a record that does not exist: {then}")
    elif then and recs[then].get("state") not in HEIR:
        out.append(f"supersededBy names a record that may not be used: {then} is {recs[then].get('state')}")
    if "link" in rec and not str(rec["link"]).startswith("https://"):
        out.append("link is an https address")
    return out


def text_findings(rec: dict, rules: dict, words) -> list:
    text, out = rec["claim"], []
    if not text.endswith(".") or re.search(r"[.!?]\s", text) or len(text.split()) > WORDS:
        out.append(f"the claim is one sentence of at most {WORDS} words, with a full stop")
    if ("link" in rec) != (rec["status"] == OTHERS):
        out.append(f"a fact about somebody else, and no other claim, has a link and the status \"{OTHERS}\"")
    if (rec["about"] in {t["canonical"] for t in rules["terms"]}) == ("link" in rec) or not rec["about"].strip():
        out.append(f"about is a name from the list of names, or with a link the name of somebody else; not {rec['about']}")
    if not day(rec["checked"]):
        out.append("checked is a day, such as 2026-12-28")
    out += [f"the claim says what never forbids: {n}" for n in rec["never"] if n.lower() in text.lower()]
    return out + [e.split(": ", 1)[1] for e in words(text, rules, "claim")]


def proof_findings(rec: dict, read) -> list:
    status, out = rec["status"], []
    if status not in PROOF:
        return [f"the status is one of {', '.join(PROOF)}"]
    if not any(e["shows"] in PROOF[status] for e in rec["evidence"]):
        out.append(f"\"{status}\" needs evidence that shows {' or '.join(PROOF[status])}")
    if (status == "Planned") != bool(re.search(r"\bplanned\b", rec["claim"])):
        out.append("a planned claim, and no other, says \"planned\" in its sentence")
    for e in rec["evidence"]:
        rel, ref, shows = e["file"], e["ref"], e["shows"]
        if shows not in PLACES:
            out.append(f"shows is one of {', '.join(PLACES)}")
        elif rel != os.path.normpath(rel) or not rel.startswith(PLACES[shows]):
            out.append(f"{rel} is not a place for proof that shows {shows}: {', '.join(PLACES[shows])}")
        elif read(rel) is None:
            out.append(f"the evidence {rel} does not exist")
        elif len(ref.strip()) < REF:
            out.append(f"the ref \"{ref}\" is too short to find one place")
        else:
            lines = [ln for ln in read(rel) if ref in ln]
            if not lines:
                out.append(f"{rel} no longer holds \"{ref}\"")
            elif shows in ("qemu", "hardware") and all(FAILED.search(ln) for ln in lines):
                out.append(f"{rel} reports a failure at \"{ref}\"")
            elif rel == GATE and not any("|impl|" in ln for ln in lines):
                out.append(f"\"{ref}\" is not a test that runs")
    return out


def asset_findings(rec: dict, name: str, kinds: dict, root: str, rules: dict, words) -> list:
    """An asset in use has a file, an owner, a licence and an origin, and states only what we may say."""
    rel, rights, state, out = rec["file"], rec["rights"], rec["state"], []
    path, live = os.path.join(root, rel), state in LIVE
    if rec["kind"] not in ASSETS:
        out.append(f"the kind is one of {', '.join(ASSETS)}")
    if not day(rec["review"]):
        out.append("review is the day somebody looks at it again, such as 2027-12-31")
    if rel != os.path.normpath(rel) or rel.startswith(("/", "..")):
        return out + ["file is a path in this repository"]
    there = os.path.isfile(path)
    if live and state != "draft" and not there:
        out.append(f"the file {rel} does not exist")
    if state == "rejected" and there:
        out.append(f"it is rejected, and {rel} is still there")
    if state in USABLE and not all(rights.get(k, "").strip() for k in RIGHTS):
        out.append(f"nobody may use it before its rights are known: {', '.join(k for k in RIGHTS if not rights.get(k, '').strip())}")
    if rights.get("owner") == US and rights.get("licence") and rights["licence"] not in OURS:
        out.append(f"what is ours has one of our licences: {', '.join(OURS)}")
    if rights.get("owner", US) != US and (rights.get("licence") in OURS[:2] or "https://" not in rights.get("source", "")):
        out.append("what belongs to others has their licence, and source gives the https address it came from")
    if "sha256" in rec and not BITMAP.search(rel):
        out.append("only a bitmap needs sha256: the gate reads every other file itself")
    if there and live and not BITMAP.search(rel):
        with open(path, encoding="utf-8", errors="replace") as fh:
            said = SPDX.search(fh.read(2000))
        if said and rights.get("licence") and said[1] != rights["licence"]:
            out.append(f"the file says {said[1]}, and the record says {rights['licence']}")
    for other, twin in kinds["assets"].items() if there and live else []:
        if other < name and not form(twin, "assets") and twin["state"] in LIVE:
            if os.path.isfile(os.path.join(root, twin["file"])) and digest(os.path.join(root, twin["file"])) == digest(path):
                out.append(f"the same picture has the record {other}")
    for c in rec["claims"] if live else []:
        claim = kinds.get("claims", {}).get(c, {"state": "missing"})
        if claim.get("state") not in USABLE:
            out.append(f"it states the claim {c}, which is {claim.get('state')}" + (f". Use {claim['supersededBy']}" if claim.get("supersededBy") else ""))
    return out + [e.split(": ", 1)[1] for e in words(f"{rec['name']}. {rec['for']}", rules, "asset")]


def stated(rec: dict, claims: list, kinds: dict) -> list:
    """The claims a page or a production states: they exist, and once it is approved they may be used."""
    if rec["state"] not in LIVE:
        return []
    out, need = [], USABLE if rec["state"] in USABLE else LIVE
    for c in claims:
        claim = kinds.get("claims", {}).get(c, {"state": "missing"}) if isinstance(c, str) else {"state": "missing"}
        if claim.get("state") not in need:
            out.append(f"it states the claim {c}, which is {claim.get('state')}" + (f". Use {claim['supersededBy']}" if claim.get("supersededBy") else ""))
    return out


def page_findings(rec: dict, name: str, kinds: dict, rules: dict, words) -> list:
    out, then = stated(rec, rec["claims"], kinds), rec.get("next", "/")
    if not PATH.fullmatch(rec["path"]):
        out.append("path is the address of the page on the site, with a slash at both ends")
    if rec["intent"] not in INTENTS:
        out.append(f"intent is one of {', '.join(INTENTS)}")
    if not day(rec["review"]):
        out.append("review is the day somebody looks at it again, such as 2027-12-31")
    if not isinstance(then, str) or not (PATH.fullmatch(then) or then.startswith("https://")):
        out.append("next is an address: on the site, or with https")
    out += [f"the page {rec['path']} has the record {o}" for o, twin in kinds["pages"].items() if o < name and rec["state"] in LIVE and twin.get("state") in LIVE and twin.get("path") == rec["path"]]
    return out + [e.split(": ", 1)[1] for e in words(f"{rec['purpose']}. {rec['topic']}", rules, "page")]


def production_findings(rec: dict, kinds: dict, rules: dict, words) -> list:
    """A stage, two people, and no loose end: a set holds scenes that exist, a scene shots, a shot equipment."""
    out, roles, stage = stated(rec, rec["brief"]["claims"], kinds), rec["roles"], rec["stage"]
    if stage not in STAGES:
        return out + [f"the stage is one of {', '.join(STAGES)}"]
    out += [f"{k} is one of the roles: {', '.join(ROLES)}" for k, v in sorted(roles.items()) if v not in ROLES]
    if roles["owner"] == roles["approver"]:
        out.append("the owner does not approve the work: name another role")
    ids = {k: [x["id"] for x in rec.get(k, [])] for k in ("sets", "scenes", "shots", "equipment")}
    out += [f"{k} has {i} twice" for k, all_ in ids.items() for i in sorted({i for i in all_ if all_.count(i) > 1})]
    for of, field, to in LINKS:
        held = [(x["id"], i) for x in rec.get(of, []) for i in x.get(field, [])]
        out += [f"{at} names {i}, which is not in {to}" for at, i in held if i not in ids[to]]
        out += [f"nothing in {of} uses {i}" for i in ids[to] if of in rec and i not in [i for _, i in held]]
    out += [f"the schedule names {x['set']}, which is not in sets" for x in rec.get("schedule", []) if x["set"] not in ids["sets"]]
    out += [f"{x} is not a day" for x in [d["due"] for d in rec["deliverables"] if "due" in d] + [d["day"] for d in rec.get("schedule", []) + rec.get("decisions", [])] if not day(x)]
    done = STAGES.index(stage) >= STAGES.index("approved")
    if done and rec["state"] not in USABLE + ("archived",):
        out.append(f"the stage {stage} needs an approved record")
    for d in rec["deliverables"]:
        asset = kinds.get("assets", {}).get(d.get("asset"), {})
        if "asset" in d and not asset:
            out.append(f"{d['what']}: there is no asset {d['asset']}")
        elif done and asset.get("state") not in USABLE:
            out.append(f"{d['what']}: at the stage {stage} it is an approved asset")
    return out + [e.split(": ", 1)[1] for e in words(f"{rec['brief']['objective']}. {rec['brief']['message']}", rules, "production")]


def findings(root: str, rules: dict, words, shared: dict = None) -> list:
    """K2: a record is complete and its links hold. K3: the proof of a claim is there and is strong enough for the status.
    `shared` holds our records when `root` is another repository: its pages state our claims."""
    kinds, bad = load(root)
    known = {k: {**(shared or {}).get(k, {}), **kinds.get(k, {})} for k in KINDS}
    out, cache = [f"K2 {rel}: {what}" for rel, what in bad], {}

    def read(rel):
        if rel not in cache:
            try:
                with open(os.path.join(root, rel), encoding="utf-8") as fh:
                    cache[rel] = fh.read().split("\n")
            except (OSError, UnicodeDecodeError):
                cache[rel] = None
        return cache[rel]
    for kind, recs in kinds.items():
        for name, rec in recs.items():
            at, wrong = f"{FOLDER}/{kind}/{name}.json", form(rec, kind)
            if not wrong:
                if rec["id"] != name or not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name):
                    wrong.append("the id is the name of the file: small letters, digits and hyphens")
                if kind in techniques.WHOLE:             # they have states of their own: nobody publishes a technique
                    wrong += techniques.state_findings(rec, kind, recs, PULL) + techniques.record_findings(rec, name, kind, known, root, rules, words, day)
                    out += [f"K2 {at}: {w}" for w in wrong]
                    continue
                wrong += state_findings(rec, recs) + {"claims": lambda: text_findings(rec, rules, words), "assets": lambda: asset_findings(rec, name, {**known, "assets": recs}, root, rules, words),  # noqa: B023
                                                      "pages": lambda: page_findings(rec, name, known, rules, words), "productions": lambda: production_findings(rec, known, rules, words)}[kind]()  # noqa: B023
                if kind == "claims" and (rec["state"] not in STATES or rec["state"] in LIVE):      # a claim that nobody may use any more needs no proof
                    out += [f"K3 {at}: {w}" for w in proof_findings(rec, read)]
            out += [f"K2 {at}: {w}" for w in wrong]
    return out


def label(e: dict) -> str:
    """A run on the device by its day, a test in QEMU by its name, anything else by its file."""
    name = os.path.basename(e["file"])
    run = re.search(r"(20\d\d)-?(\d\d)-?(\d\d)", name) if e["shows"] == "hardware" else None
    return "-".join(run.groups()) if run else f"`{e['ref'] if e['file'] == GATE else name}`"


def rows(kinds: dict, rules: dict) -> list:
    """The table of brand/02-voice.md: strongest proof first. A draft is not in it, and a limit stands beside its claim."""
    order, out = [c["status"] for c in rules["claims"]], []
    for rec in kinds.get("claims", {}).values():
        if form(rec) or rec["status"] not in order or rec["state"] not in LIVE[1:]:
            continue
        proof = [f"[{rec['link'].split('/')[2]}]({rec['link']}), {rec['checked']}"] if "link" in rec else dict.fromkeys(f"[{label(e)}](../{e['file']})" for e in rec["evidence"])
        out.append([order.index(rec["status"]), rec["id"], rec["claim"], rec["status"], ", ".join(proof), standing(rec)])
    return [[f"`{r[1]}`"] + r[2:] for r in sorted(out)]


def standing(rec: dict) -> str:
    """The state, with what a reader must know beside it."""
    more = {"restricted": rec.get("restriction"), "superseded": f"take `{rec.get('supersededBy')}`"}.get(rec["state"])
    return rec["state"] + (f": {more}" if more else "")


def asset_rows(kinds: dict, templates: bool) -> list:
    """The tables of brand/04-applications.md: the templates, or the pictures. The logo has a list of its own, brand/assets.json."""
    out = []
    for rec in kinds.get("assets", {}).values():
        if not form(rec, "assets") and rec["kind"] != "logo" and (rec["kind"] == "template") == templates and rec["state"] not in ("draft", "rejected"):
            file, r = f"`{os.path.basename(rec['file'])}`", rec["rights"]
            whose = [("Ours" if r.get("owner") == US else r.get("owner")) or "Owner not known", r.get("licence", "").replace("LicenseRef-HookProbe-", "") or "licence not known"]
            out.append([rec["name"], f"[{file}]({os.path.relpath(rec['file'], 'brand')})" if rec["state"] in LIVE else file, rec["for"], ", ".join(whose), standing(rec)])
    return sorted(out, key=lambda r: (r[4].startswith("superseded"), r[0]))


def due(kinds: dict, today: datetime.date) -> list:
    out = [f"{name}: look at it again since {rec['review']}. {rec.get('file') or rec['path']}" for kind in ("assets", "pages") for name, rec in kinds.get(kind, {}).items()
           if not form(rec, kind) and rec["state"] in LIVE and day(rec["review"]) and day(rec["review"]) < today]
    out += [f"{name}: draw it again and look, it was tested on {rec['tested']['day']}" for name, rec in kinds.get("techniques", {}).items() if rec.get("state") == "approved" and not (today - day(rec["tested"]["day"])).days <= 365]
    return out + [f"{name}: checked {rec['checked']}. {rec.get('claim', '')}" for name, rec in kinds.get("claims", {}).items() if rec.get("state") in LIVE and stale(rec, today)]


def stale(claim: dict, today: datetime.date) -> bool:
    """Nobody has compared the claim with its proof for too long, or the day lies ahead."""
    last = day(claim.get("checked"))
    return bool(last) and not 0 <= (today - last).days <= (DUE_LINK if "link" in claim else DUE)


def main(argv=None) -> int:
    import lint         # lint imports this module, so not at the top
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=None, help="repository root (default: found from this file)")
    ap.add_argument("--due", action="store_true", help="list the records somebody should look at again; exit 0")
    ap.add_argument("--used", action="store_true", help="list where each asset is used, and files with the same content; exit 0")
    a = ap.parse_args(argv)
    ours = lint.tk.repo_root()
    root = os.path.abspath(a.root) if a.root else ours
    if a.due:
        late = due(load(root)[0], datetime.date.today())
        print("\n".join(late + [f"due: {len(late)}"]))
        return 0
    if a.used:
        print("\n".join(lint.used(root)))
        return 0
    errs = findings(root, json.loads(lint.read(ours, "brand/rules.json")), lint.check_text, None if root == ours else load(ours)[0])
    print("\n".join(errs + [f"records: {'FAIL' if errs else 'ok'} ({len(errs)} finding(s))"]))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
