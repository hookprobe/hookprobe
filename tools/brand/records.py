#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""What we may say in public, one JSON file each: brand/records/claims/<id>.json. The format is in brand/08-brand-brain.md.

    tools/brand/records.py             check the records (rules K2 and K3); exit 1 on any finding
    tools/brand/records.py --due       list the claims whose proof somebody should look at again; never fails
    tools/brand/records.py --root DIR  check the records of another repository, with its evidence and our words

lint.py runs the same check in gate g0. A folder without records passes. Standard library only, no network.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys

FOLDER, KINDS = "brand/records", ("claims",)
FIELDS = {"id": str, "state": str, "claim": str, "status": str, "evidence": list, "checked": str, "never": list, "about": str}
# A state, and the field it asks for. The field stays when the record moves on.
STATES = {"draft": (), "review": (), "approved": ("approval",), "published": ("approval", "published"), "archived": (),
          "rejected": ("reason",), "restricted": ("restriction",), "superseded": ("supersededBy",)}
EXTRA = {f for need in STATES.values() for f in need} | {"link"}
LIVE = ("draft", "review", "approved", "published", "restricted")
HEIR = ("approved", "published", "restricted", "superseded")     # a record that may take the place of another
# What a status needs, and where proof of each kind is kept. A run on the device is a written record of that run.
PROOF = {"Proven on hardware": ("hardware",), "Tested in QEMU": ("qemu", "hardware"), "Built, not proven": ("code", "qemu", "hardware"),
         "Planned": ("plan",), "Retired": ("code", "qemu", "hardware", "plan")}
GATE = "os/kernel/validate.sh"
PLACES = {"code": ("os/",), "qemu": (GATE, "os/kernel/tools/"), "plan": ("README.md", "docs/"),
          "hardware": ("docs/design/metal-evidence/", "docs/design/heqk-peer-review-2026-11-06.md")}      # the second is older than the folder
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


def form(rec: dict) -> list:
    """What is wrong with the fields of one claim. The rest can be read safely only when this is empty."""
    out = [f"{k} is missing" for k in FIELDS if k not in rec]
    out += [f"{k} is not a {t.__name__}" for k, t in FIELDS.items() if k in rec and not isinstance(rec[k], t)]
    out += [f"there is no field {k}" for k in rec if k not in FIELDS and k not in EXTRA]
    if out:
        return out
    for e in rec["evidence"]:
        if not isinstance(e, dict) or set(e) != {"file", "ref", "shows"} or not all(isinstance(v, str) for v in e.values()):
            return ["each evidence has file, ref and shows"]
    if not rec["evidence"]:
        out.append("evidence is empty")
    if not rec["never"] or not all(isinstance(n, str) and n.strip() for n in rec["never"]):
        out.append("never lists the stronger wordings that are not true, at least one")
    return out


def seal(rec: dict) -> str:
    """A fingerprint of what was approved: the sentence and its status."""
    return hashlib.sha256(f"{rec['status']}\n{rec['claim']}".encode("utf-8")).hexdigest()[:16]


def state_findings(rec: dict, recs: dict) -> list:
    state = rec["state"]
    if state not in STATES:
        return [f"the state is one of {', '.join(STATES)}"]
    out = [f"the state {state} needs {f}" for f in STATES[state] if not rec.get(f)]
    pull = rec.get("approval")
    if pull and not (isinstance(pull, dict) and PULL.fullmatch(str(pull.get("pullRequest")))):
        out.append("approval names the pull request: {\"pullRequest\": \"https://github.com/hookprobe/...\"}")
    elif pull and not pull.get("seal"):
        out.append(f"approval has no seal. For this sentence and status it is \"seal\": \"{seal(rec)}\"")
    elif pull and pull["seal"] != seal(rec):
        out.append("the claim or its status is not what was approved. Take the change back, and write a new record that replaces this one")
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
    if rec["about"] not in {t["canonical"] for t in rules["terms"]}:
        out.append(f"about is a name from the list of names, not {rec['about']}")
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


def findings(root: str, rules: dict, words) -> list:
    """K2: a record is complete and its links hold. K3: the proof is there and is strong enough for the status."""
    kinds, bad = load(root)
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
            at, wrong = f"{FOLDER}/{kind}/{name}.json", form(rec)
            if not wrong:
                if rec["id"] != name or not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name):
                    wrong.append("the id is the name of the file: small letters, digits and hyphens")
                wrong += state_findings(rec, recs) + text_findings(rec, rules, words)
                if rec["state"] not in STATES or rec["state"] in LIVE:      # a claim that nobody may use any more needs no proof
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
        proof = dict.fromkeys(f"[{label(e)}](../{e['file']})" for e in rec["evidence"])
        out.append([order.index(rec["status"]), rec["id"], rec["claim"], rec["status"], ", ".join(proof), rec["state"] + (f": {rec.get('restriction')}" if rec["state"] == "restricted" else "")])
    return [[f"`{r[1]}`"] + r[2:] for r in sorted(out)]


def due(kinds: dict, today: datetime.date) -> list:
    out = []
    for name, rec in kinds.get("claims", {}).items():
        last = day(rec.get("checked"))
        if rec.get("state") in LIVE and last and not 0 <= (today - last).days <= (DUE_LINK if "link" in rec else DUE):
            out.append(f"{name}: checked {last}. {rec.get('claim', '')}")
    return out


def main(argv=None) -> int:
    import lint         # lint imports this module, so not at the top
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=None, help="repository root (default: found from this file)")
    ap.add_argument("--due", action="store_true", help="list the claims whose proof somebody should look at again; exit 0")
    a = ap.parse_args(argv)
    ours = lint.tk.repo_root()
    root = os.path.abspath(a.root) if a.root else ours
    if a.due:
        late = due(load(root)[0], datetime.date.today())
        print("\n".join(late + [f"due: {len(late)}"]))
        return 0
    errs = findings(root, json.loads(lint.read(ours, "brand/rules.json")), lint.check_text)
    print("\n".join(errs + [f"records: {'FAIL' if errs else 'ok'} ({len(errs)} finding(s))"]))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.exit(main())
