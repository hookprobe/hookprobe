# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The record check must fail when it should: every rule has a wrong record that fails and a right one that passes."""
import contextlib
import copy
import datetime
import io
import json
import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import lint  # noqa: E402
import records  # noqa: E402

ROOT = lint.tk.repo_root()
RULES = json.loads(lint.read(ROOT, "brand/rules.json"))
RUN, GATE = "docs/design/metal-evidence/run.md", records.GATE
FILES = {RUN: "ok  30 attempts detected\nBAD the 31st attempt\nOTA: FAIL (5/7)\n31 PASS | 0 FAIL | 0 MISSING\n",
         GATE: '"Pone|[P-one] PASS|impl|Validation|it works"\n"Ptwo|[P-two] PASS|plan|Validation|not yet"\n',
         "os/kernel/kernel/src/rules.rs": "124 => brute force\n", "README.md": "Passkey signing is still to come.\n"}
HARDWARE = {"file": RUN, "ref": "30 attempts detected", "shows": "hardware"}
QEMU = {"file": GATE, "ref": "[P-one] PASS", "shows": "qemu"}
CODE = {"file": "os/kernel/kernel/src/rules.rs", "ref": "124 => brute force", "shows": "code"}
PLAN = {"file": "README.md", "ref": "Passkey signing is still to come", "shows": "plan"}
GOOD = {"id": "brute-force", "state": "review", "claim": "HookProbe OS notices repeated login attempts on a service.", "status": "Proven on hardware",
        "evidence": [HARDWARE], "checked": "2026-12-28", "never": ["stops every attack"], "about": "HookProbe OS"}
PULL = {"approval": {"pullRequest": "https://github.com/hookprobe/hookprobe/pull/1", "seal": records.seal(GOOD)}}
HRL = "LicenseRef-HookProbe-HRL-1.0"
PAGE = {"id": "page", "state": "review", "name": "A web page", "kind": "template", "file": "brand/templates/page.html", "for": "The website",
        "rights": {"owner": "HookProbe", "licence": HRL, "source": "Written here as code"}, "claims": [], "review": "2027-12-31"}


def sealed(rec) -> dict:
    return {**rec, "state": "approved", "approval": {**PULL["approval"], "seal": records.seal(rec)}}


class Records(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        for rel, text in FILES.items():
            self.write(rel, text)

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def found(self, *recs):
        for rec in recs:
            self.write(f"{records.FOLDER}/claims/{rec['id'] if isinstance(rec.get('id'), str) else 'x'}.json", json.dumps(rec))
        return records.findings(self.root, RULES, lint.check_text)

    def one(self, **change):
        rec = {**copy.deepcopy(GOOD), **change}
        return self.found({k: v for k, v in rec.items() if v is not None})

    def says(self, rule, words, **change):
        out = self.one(**change)
        self.assertEqual({e.split()[0] for e in out}, {rule}, (change, out))
        self.assertTrue(any(words in e for e in out), (words, out))

    def test_nothing_to_check_passes(self):
        self.assertEqual(self.found(), [])
        os.makedirs(os.path.join(self.root, records.FOLDER, "claims"))
        self.write(f"{records.FOLDER}/claims/.DS_Store", "")
        self.assertEqual(self.found(), [])

    def test_a_right_record_passes_in_every_status_and_state(self):
        for status, ev in (("Proven on hardware", HARDWARE), ("Tested in QEMU", QEMU), ("Tested in QEMU", HARDWARE), ("Built, not proven", CODE), ("Retired", CODE)):
            self.assertEqual(self.one(status=status, evidence=[ev]), [], status)
        self.assertEqual(self.one(status="Planned", evidence=[PLAN], claim="Passkey signing is planned."), [])
        for state, more in (("draft", {}), ("approved", PULL), ("published", {**PULL, "published": {"where": "https://hookprobe.com/", "since": "2027-01-02"}}),
                            ("archived", {}), ("rejected", {"reason": "It is not what we do."}), ("restricted", {"restriction": "Only in talks."})):
            self.assertEqual(self.one(state=state, **more), [], state)
        self.assertEqual(sorted(records.PROOF), sorted(c["status"] for c in RULES["claims"]))

    def test_hardware_needs_a_run_on_the_device(self):
        self.says("K3", "needs evidence that shows hardware", evidence=[QEMU])
        self.says("K3", "needs evidence that shows hardware", evidence=[CODE])
        self.says("K3", "needs evidence that shows qemu or hardware", status="Tested in QEMU", evidence=[CODE])
        self.says("K3", "is not a place for proof that shows hardware", evidence=[{**QEMU, "shows": "hardware"}])      # a test in QEMU, called a run

    def test_the_proof_is_there_and_is_no_failure(self):
        self.says("K3", "does not exist", evidence=[{**HARDWARE, "file": "docs/design/metal-evidence/gone.md"}])
        self.says("K3", "no longer holds", evidence=[{**HARDWARE, "ref": "40 attempts detected"}])
        self.says("K3", "too short", evidence=[{**HARDWARE, "ref": "ok"}])
        self.says("K3", "reports a failure", evidence=[{**HARDWARE, "ref": "the 31st attempt"}])
        self.says("K3", "reports a failure", evidence=[{**HARDWARE, "ref": "OTA: FAIL"}])
        self.assertEqual(self.one(evidence=[{**HARDWARE, "ref": "31 PASS | 0 FAIL"}]), [])
        self.says("K3", "not a test that runs", status="Tested in QEMU", evidence=[{**QEMU, "ref": "[P-two] PASS"}])
        for way in ("docs/design/metal-evidence/../../../README.md", "/etc/hosts", "docs/design/metal-evidence"):
            self.assertEqual({e.split()[0] for e in self.one(evidence=[{**HARDWARE, "file": way}])}, {"K3"}, way)

    def test_a_plan_is_never_in_the_present_tense(self):
        self.says("K3", "says \"planned\"", status="Planned", evidence=[PLAN], claim="HookProbe OS signs with a passkey.")
        self.says("K3", "says \"planned\"", claim="Detection of login attempts is planned.")

    def test_fields(self):
        for k in records.FIELDS["claims"]:
            out = self.one(**{k: None})
            self.assertTrue(out and all(e.startswith("K2 ") for e in out), (k, out))
        self.says("K2", "there is no field owner", owner="me")
        self.says("K2", "is not a list", evidence="a run")
        self.says("K2", "each evidence has", evidence=[{"file": RUN}])
        self.says("K2", "evidence is empty", evidence=[])
        self.says("K2", "at least one", never=[])
        self.says("K2", "checked is a day", checked="yesterday")
        self.says("K2", "about is a name", about="Hookprobe")
        self.assertIn("K3", {e.split()[0] for e in self.one(status="Works")})

    def test_the_sentence(self):
        self.says("K2", "one sentence", claim="HookProbe OS notices logins. It is good.")
        self.says("K2", "one sentence", claim="HookProbe OS notices logins")
        self.says("K2", "one sentence", claim="HookProbe OS notices " + "very " * 25 + "many logins.")
        self.says("K2", "what never forbids", claim="HookProbe OS stops every attack.")
        self.says("K2", "", claim="HookProbe OS is unhackable.")
        self.says("K2", "", claim="Hookprobe notices repeated login attempts.")

    def test_states(self):
        self.says("K2", "the state is one of", state="done")
        for state, need in (("approved", "approval"), ("published", "published"), ("rejected", "reason"), ("restricted", "restriction"), ("superseded", "supersededBy")):
            self.says("K2", f"the state {state} needs {need}", state=state)
        self.says("K2", "names the pull request", state="approved", approval={"pullRequest": "https://example.com/pull/1"})
        self.says("K2", "published says where", state="published", published={"where": "our site", "since": "2027-01-02"}, **PULL)
        self.says("K2", "link is an https address", link="a page")

    def test_links_between_records(self):
        old = {**GOOD, "state": "superseded", "supersededBy": "logins"}
        self.assertEqual([e.split()[0] for e in self.found(old)], ["K2"])
        for state, more in (("draft", {}), ("review", {}), ("archived", {}), ("rejected", {"reason": "It is not what we do."})):
            out = self.found(old, {**GOOD, "id": "logins", "state": state, **more})
            self.assertTrue(len(out) == 1 and "may not be used" in out[0], (state, out))
        self.assertEqual(self.found(old, {**GOOD, "id": "logins", "state": "approved", **PULL}), [])
        self.assertEqual(len(self.found({**old, "supersededBy": GOOD["id"]})), 1)

    def test_an_approved_claim_does_not_change(self):
        self.assertEqual(self.one(state="approved", **PULL), [])
        self.says("K2", "is not what was approved", state="approved", claim="HookProbe OS notices every repeated login attempt.", **PULL)
        self.says("K2", "is not what was approved", state="approved", status="Tested in QEMU", **PULL)
        self.says("K2", f'"seal": "{records.seal(GOOD)}"', state="approved", approval={"pullRequest": PULL["approval"]["pullRequest"]})

    def test_a_claim_that_nobody_may_use_needs_no_proof(self):
        gone = [{**HARDWARE, "file": "docs/design/metal-evidence/gone.md"}]
        self.assertEqual(self.one(state="archived", evidence=gone), [])
        self.assertEqual({e.split()[0] for e in self.one(state="draft", evidence=gone)}, {"K3"})

    def test_files(self):
        self.write(f"{records.FOLDER}/claims/other.json", json.dumps(GOOD))
        self.write(f"{records.FOLDER}/claims/twice.json", '{"id": "twice", "state": "draft", "state": "approved"}')
        self.write(f"{records.FOLDER}/claims/list.json", "[]")
        self.write(f"{records.FOLDER}/claims/broken.json", "{")
        self.write(f"{records.FOLDER}/claims/notes.txt", "")
        self.write(f"{records.FOLDER}/plans/x.json", "{}")
        out = "\n".join(self.found())
        for part in ("other.json: the id is the name", "twice.json: cannot be read: state is there twice", "list.json: cannot be read", "broken.json: cannot be read",
                     "notes.txt: a record is one .json file", "plans: there is no such kind"):
            self.assertIn(part, out)

    def test_due(self):
        kinds = {"claims": {"new": GOOD, "gone": {**GOOD, "state": "archived"}, "rival": {**GOOD, "link": "https://example.com/"}, "typo": {**GOOD, "checked": "2062-12-28"}}}
        on = lambda d: [x.split(":")[0] for x in records.due(kinds, datetime.date.fromisoformat(d))]  # noqa: E731
        self.assertEqual(on("2026-12-30"), ["typo"])
        self.assertEqual(on("2027-02-01"), ["rival", "typo"])
        self.assertEqual(on("2027-04-01"), ["new", "rival", "typo"])

    def test_the_command(self):
        def run(*args):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                return records.main(["--root", self.root, *args]), out.getvalue()
        self.one(checked="2020-01-01")
        self.assertEqual(run()[0], 0)
        code, text = run("--due")
        self.assertEqual((code, "brute-force: checked 2020-01-01" in text), (0, True))
        self.one(evidence=[QEMU])
        self.assertEqual(run()[0], 1)

    def test_two_hundred_records_take_under_a_second(self):
        for i in range(200):
            self.write(f"{records.FOLDER}/claims/c{i}.json", json.dumps({**GOOD, "id": f"c{i}"}))
        start = time.process_time()         # our own work, not that of a busy computer
        self.assertEqual(self.found(), [])
        self.assertLess(time.process_time() - start, 1)

    def test_the_table_shows_what_may_be_used_and_survives_a_broken_record(self):
        kinds = {"claims": {"a": {**GOOD, "id": "a", "status": "Tested in QEMU", "evidence": [QEMU, {**QEMU, "ref": "[P-two] PASS"}]}, "b": GOOD, "c": {**GOOD, "state": "rejected"}, "d": {"id": 4},
                            "e": {**GOOD, "state": "draft"}, "f": {**GOOD, "id": "f", "status": "Planned", "state": "restricted", "restriction": "Only in talks."}}}
        rows = records.rows(kinds, RULES)
        self.assertEqual([r[0] for r in rows], ["`brute-force`", "`a`", "`f`"])
        self.assertEqual([r[4] for r in rows], ["review", "review", "restricted: Only in talks."])
        self.assertEqual(rows[1][3], "[`[P-one] PASS`](../os/kernel/validate.sh), [`[P-two] PASS`](../os/kernel/validate.sh)")
        self.assertEqual(records.label({"file": "docs/design/metal-evidence/20261209-x.md", "ref": "x", "shows": "hardware"}), "2026-12-09")


class Assets(unittest.TestCase):
    write, found = Records.write, Records.found

    def setUp(self):
        Records.setUp(self)
        self.write(PAGE["file"], f"<!-- SPDX-License-Identifier: {HRL} -->")

    def has(self, words, *recs, rule="K2"):
        for rec in recs:
            self.write(f"{records.FOLDER}/assets/{rec['id']}.json", json.dumps(rec))
        out = records.findings(self.root, RULES, lint.check_text)
        for rec in recs:
            os.remove(os.path.join(self.root, f"{records.FOLDER}/assets/{rec['id']}.json"))
        self.assertEqual(len(out), 1 if words else 0, out)
        self.assertTrue(not words or out[0].startswith(rule) and words in out[0], (words, out))

    def test_a_right_asset_passes(self):
        self.has("", PAGE)
        self.has("", sealed(PAGE))
        self.has("", {**PAGE, "state": "draft", "file": "brand/templates/not-yet.html"})
        self.has("", {**PAGE, "rights": {}})                             # unknown rights are left out, and it waits
        theirs = {"owner": "The maker", "licence": "OFL-1.1", "source": "https://example.com/font"}
        self.write("assets/font.woff2", "x")
        self.has("", sealed({**PAGE, "kind": "font", "file": "assets/font.woff2", "rights": theirs}))

    def test_nobody_uses_an_asset_without_its_rights(self):
        for gone in records.RIGHTS:
            rec = {**PAGE, "rights": {k: v for k, v in PAGE["rights"].items() if k != gone}}
            self.has(f"rights are known: {gone}", sealed(rec))
            self.has(f"rights are known: {gone}", {**rec, "state": "restricted", "restriction": "Only in talks."})
        self.write("assets/own.svg", "<svg/>")
        self.has("one of our licences", {**PAGE, "file": "assets/own.svg", "rights": {**PAGE["rights"], "licence": "MIT"}})
        self.has("belongs to others", {**PAGE, "rights": {**PAGE["rights"], "owner": "The maker"}})
        self.has("the file says", {**PAGE, "rights": {**PAGE["rights"], "licence": "trademark"}})

    def test_the_fields_of_an_asset(self):
        for k in set(records.FIELDS["assets"]) - {"id"}:
            self.has(f"{k} is missing", {x: v for x, v in PAGE.items() if x != k})
        self.has("rights has no field price", {**PAGE, "rights": {**PAGE["rights"], "price": "1"}})
        self.has("there is no field evidence", {**PAGE, "evidence": []})
        self.has("the kind is one of", {**PAGE, "kind": "thing"})
        self.has("review is the day", {**PAGE, "review": "soon"})
        self.has("does not exist", {**PAGE, "file": "brand/templates/gone.html"})
        for way in ("../x.html", "/etc/hosts", "brand/./templates/page.html"):
            self.has("a path in this repository", {**PAGE, "file": way})
        self.has("still there", {**PAGE, "state": "rejected", "reason": "Not ours."})
        self.has("only a bitmap needs", {**PAGE, "sha256": "0"})

    def test_an_approved_asset_keeps_its_file_and_its_rights(self):
        for change in ({"rights": {**PAGE["rights"], "source": "Bought"}}, {"sha256": "1"}):
            self.assertNotEqual(records.seal(PAGE), records.seal({**PAGE, **change}))
        self.has("the file or its rights are not what was approved", {**sealed(PAGE), "rights": {**PAGE["rights"], "source": "Bought"}})
        self.assertEqual(records.seal(PAGE), records.seal({**PAGE, "claims": ["x"], "review": "2028-01-01", "name": "Another"}))

    def test_one_picture_has_one_record_and_leads_to_its_successor(self):
        self.has("the same picture has the record page", PAGE, {**PAGE, "id": "twin"})
        self.write("brand/templates/copy.html", f"<!-- SPDX-License-Identifier: {HRL} -->")
        self.has("the same picture has the record page", PAGE, {**PAGE, "id": "twin", "file": "brand/templates/copy.html"})
        old = {**PAGE, "id": "old", "state": "superseded", "supersededBy": "page"}
        self.has("may not be used", old, PAGE)
        self.has("", old, sealed(PAGE))

    def test_an_asset_states_only_what_we_may_say(self):
        says = {**PAGE, "claims": ["brute-force"]}
        self.has("the claim brute-force, which is missing", says)
        self.found({**GOOD, "state": "approved", **PULL})
        self.has("", says)
        better = {**GOOD, "id": "logins"}
        self.found({**GOOD, "state": "superseded", "supersededBy": "logins"}, {**better, "state": "approved", "approval": {**PULL["approval"], "seal": records.seal(better)}})
        self.has("which is superseded. Use logins", says)
        self.has("", {**says, "state": "archived"})

    def test_the_two_tables(self):
        kinds = {"assets": {"a": PAGE, "b": {**PAGE, "kind": "picture", "file": "assets/x.svg", "rights": {}}, "c": {**PAGE, "kind": "logo"}, "d": {**PAGE, "state": "draft"},
                            "e": {"id": 4}, "f": {**PAGE, "name": "An old page", "state": "superseded", "supersededBy": "page"}}}
        self.assertEqual(records.asset_rows(kinds, True), [["A web page", "[`page.html`](templates/page.html)", "The website", "Ours, HRL-1.0", "review"],
                                                           ["An old page", "`page.html`", "The website", "Ours, HRL-1.0", "superseded: take `page`"]])
        self.assertEqual(records.asset_rows(kinds, False), [["A web page", "[`x.svg`](../assets/x.svg)", "The website", "Owner not known, licence not known", "review"]])

    def test_an_asset_is_due_on_its_day(self):
        on = lambda d: len(records.due({"assets": {"page": PAGE}}, datetime.date.fromisoformat(d)))  # noqa: E731
        self.assertEqual([on("2027-12-31"), on("2028-01-01")], [0, 1])


class Others(unittest.TestCase):
    """A fact about somebody else: their name, their page, and a note with the words that stand on it."""
    setUp, write, found, one, says = Records.setUp, Records.write, Records.found, Records.one, Records.says
    RIGHT = {"claim": "Their product is open source.", "status": records.OTHERS, "about": "Their product", "link": "https://example.com/",
             "evidence": [{"file": "docs/research/market.md", "ref": "their product is open source", "shows": "source"}]}

    def test_a_fact_about_somebody_else(self):
        self.write("docs/research/market.md", "their product is open source\n")
        self.assertEqual(self.one(**self.RIGHT), [])
        self.says("K2", "has a link", **{**self.RIGHT, "link": None, "about": "HookProbe OS"})
        self.says("K2", "has a link", link="https://example.com/", about="Their product")
        self.says("K2", "about is a name", **{**self.RIGHT, "about": "HookProbe OS"})
        self.says("K2", "about is a name", **{**self.RIGHT, "about": " "})
        self.says("K3", "needs evidence that shows source", **{**self.RIGHT, "evidence": [PLAN]})
        self.assertEqual(records.rows({"claims": {"x": {**GOOD, **self.RIGHT}}}, RULES)[0][3], "[example.com](https://example.com/), 2026-12-28")


SITE_PAGE = {"id": "how", "state": "review", "path": "/how/", "purpose": "Explain how it works", "audience": "security engineers", "intent": "learn", "topic": "detection",
             "claims": ["brute-force"], "next": "/buy/", "review": "2027-03-31"}
WORK = {"id": "film", "state": "review", "stage": "production", "brief": {"objective": "People remember the name", "audience": "People at events", "message": "One true sentence", "claims": ["brute-force"]},
        "deliverables": [{"what": "A film", "asset": "page", "due": "2027-01-31"}], "roles": {"owner": "brand-manager", "approver": "operator"},
        "sets": [{"id": "desk", "scenes": ["hand"]}], "scenes": [{"id": "hand", "shots": ["s1"]}], "shots": [{"id": "s1", "shows": "The device", "equipment": ["camera"]}],
        "equipment": [{"id": "camera"}], "schedule": [{"day": "2027-01-20", "set": "desk"}], "decisions": [{"day": "2027-01-02", "what": "Back to planning", "why": "No light"}]}


class Work(unittest.TestCase):
    """Pages and productions: they state only what we may say, and no part of them hangs loose."""
    write, found = Records.write, Records.found

    def setUp(self):
        Records.setUp(self)
        self.found({**GOOD, "state": "approved", **PULL})
        self.write(PAGE["file"], "<!-- a page -->")
        self.write(f"{records.FOLDER}/assets/page.json", json.dumps(PAGE))

    def has(self, words, rec, **change):
        kind, rec = "pages" if "path" in rec else "productions", {k: v for k, v in {**copy.deepcopy(rec), **change}.items() if v is not None}
        self.write(f"{records.FOLDER}/{kind}/{rec.get('id', 'x')}.json", json.dumps(rec))
        out = records.findings(self.root, RULES, lint.check_text)
        os.remove(os.path.join(self.root, f"{records.FOLDER}/{kind}/{rec.get('id', 'x')}.json"))
        self.assertEqual(len(out), 1 if words else 0, (words, out))
        self.assertTrue(not words or out[0].startswith("K2 ") and words in out[0], (words, out))

    def test_a_right_record_passes(self):
        for rec in (SITE_PAGE, WORK):
            self.has("", rec)
            self.has("", sealed(rec))
        self.has("", SITE_PAGE, next=None, claims=[])
        self.has("", {k: WORK[k] for k in records.FIELDS["productions"]})          # a small job stays small

    def test_a_page(self):
        for k in set(records.FIELDS["pages"]) - {"id", "path"}:
            self.has(f"{k} is missing", SITE_PAGE, **{k: None})
        for words, change in (("a slash at both ends", {"path": "/how"}), ("a slash at both ends", {"path": "https://example.com/"}), ("intent is one of", {"intent": "sell"}), ("review is the day", {"review": "soon"}),
                              ("next is an address", {"next": "buy"}), ("purpose is empty", {"purpose": " "}), ("claim nothing, which is missing", {"claims": ["nothing"]}), ("'unhackable'", {"purpose": "Show an unhackable device"}),
                              ("claims holds text", {"claims": [1]}), ("no field price", {"price": "1"})):
            self.has(words, SITE_PAGE, **change)
        self.has("the purpose or the claims are not what was approved", {**sealed(SITE_PAGE), "purpose": "Sell it"})
        self.write(f"{records.FOLDER}/pages/a.json", json.dumps({**SITE_PAGE, "id": "a"}))
        self.has("the page /how/ has the record a", SITE_PAGE)

    def test_an_approved_page_states_only_approved_claims(self):
        self.found(GOOD)                            # the claim goes back to review
        self.has("", SITE_PAGE)
        self.has("which is review", sealed(SITE_PAGE))
        self.has("which is review", sealed(WORK))

    def test_a_production(self):
        for words, change in (("the stage is one of", {"stage": "soon"}), ("owner is one of the roles", {"roles": {"owner": "me", "approver": "operator"}}), ("does not approve the work", {"roles": {"owner": "operator", "approver": "operator"}}),
                              ("roles needs approver", {"roles": {"owner": "operator"}}), ("brief needs message", {"brief": {k: v for k, v in WORK["brief"].items() if k != "message"}}), ("deliverables is empty", {"deliverables": []}),
                              ("brief has no field price", {"brief": {**WORK["brief"], "price": "1"}}), ("each of shots has id and shows", {"shots": [{"id": "s1"}]}), ("desk names foot, which is not in scenes", {"sets": [{"id": "desk", "scenes": ["hand", "foot"]}]}),
                              ("nothing in shots uses lamp", {"equipment": [{"id": "camera"}, {"id": "lamp"}]}), ("equipment has camera twice", {"equipment": [{"id": "camera"}] * 2}), ("the schedule names roof", {"schedule": [{"day": "2027-01-20", "set": "roof"}]}),
                              ("soon is not a day", {"deliverables": [{"what": "A film", "due": "soon"}]}), ("there is no asset film", {"deliverables": [{"what": "A film", "asset": "film"}]})):
            self.has(words, WORK, **change)

    def test_a_finished_production_ends_in_approved_assets(self):
        done = sealed({**WORK, "stage": "approved"})
        self.has("it is an approved asset", done)
        self.write(f"{records.FOLDER}/assets/page.json", json.dumps(sealed(PAGE)))
        self.has("", done)
        self.has("the stage approved needs an approved record", WORK, stage="approved")

    def test_another_repository_states_our_claims(self):
        with tempfile.TemporaryDirectory() as site:
            os.makedirs(os.path.join(site, records.FOLDER, "pages"))
            with open(os.path.join(site, records.FOLDER, "pages/how.json"), "w", encoding="utf-8") as fh:
                json.dump(sealed(SITE_PAGE), fh)
            self.assertEqual(len(records.findings(site, RULES, lint.check_text)), 1)
            self.assertEqual(records.findings(site, RULES, lint.check_text, records.load(self.root)[0]), [])

    def test_a_page_is_due_on_its_day(self):
        self.assertEqual(len(records.due({"pages": {"how": SITE_PAGE}}, datetime.date(2027, 4, 1))), 1)


class Ours(unittest.TestCase):
    def test_the_gate_runs_the_record_check(self):
        with open(os.path.join(ROOT, "tools/brand/lint.py"), encoding="utf-8") as fh:
            self.assertIn("records.findings(root, rules, check_text)", fh.read())

    def test_our_claims_hold(self):
        self.assertEqual(records.findings(ROOT, RULES, lint.check_text), [])
        self.assertGreaterEqual(len(records.load(ROOT)[0]["claims"]), 25)


if __name__ == "__main__":
    unittest.main()
