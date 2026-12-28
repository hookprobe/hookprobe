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
        for k in records.FIELDS:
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
        start = time.perf_counter()
        self.assertEqual(self.found(), [])
        self.assertLess(time.perf_counter() - start, 1)

    def test_the_table_shows_what_may_be_used_and_survives_a_broken_record(self):
        kinds = {"claims": {"a": {**GOOD, "id": "a", "status": "Tested in QEMU", "evidence": [QEMU, {**QEMU, "ref": "[P-two] PASS"}]}, "b": GOOD, "c": {**GOOD, "state": "rejected"}, "d": {"id": 4},
                            "e": {**GOOD, "state": "draft"}, "f": {**GOOD, "id": "f", "status": "Planned", "state": "restricted", "restriction": "Only in talks."}}}
        rows = records.rows(kinds, RULES)
        self.assertEqual([r[0] for r in rows], ["`brute-force`", "`a`", "`f`"])
        self.assertEqual([r[4] for r in rows], ["review", "review", "restricted: Only in talks."])
        self.assertEqual(rows[1][3], "[`[P-one] PASS`](../os/kernel/validate.sh), [`[P-two] PASS`](../os/kernel/validate.sh)")
        self.assertEqual(records.label({"file": "docs/design/metal-evidence/20261209-x.md", "ref": "x", "shows": "hardware"}), "2026-12-09")


class Ours(unittest.TestCase):
    def test_the_gate_runs_the_record_check(self):
        with open(os.path.join(ROOT, "tools/brand/lint.py"), encoding="utf-8") as fh:
            self.assertIn("records.findings(root, rules, check_text)", fh.read())

    def test_our_claims_hold(self):
        self.assertEqual(records.findings(ROOT, RULES, lint.check_text), [])
        self.assertGreaterEqual(len(records.load(ROOT)[0]["claims"]), 25)


if __name__ == "__main__":
    unittest.main()
