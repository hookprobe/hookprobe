# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0084 D7, D8: the cleanup type's evaluation fixture (tools/factory/eval/cleanup.py): the docs-fix checks it
runs (imported, not copied) and its own `fewer`; the type file and `types check`'s D7 rule for it."""
import copy
import json
import os
import subprocess
import sys
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path[:0] = [FACTORY, os.path.join(FACTORY, "eval")]
import cleanup  # noqa: E402
import docs_fix  # noqa: E402
import run  # noqa: E402
from tests.test_find import Repo  # noqa: E402

CLEANUP = run.load_type("cleanup")
PROTECTED = run.load_protected()
FIXTURE = os.path.join(ROOT, CLEANUP["eval"]["fixture"])
TYPE_FILE = os.path.join(FACTORY, "types", "cleanup.json")
GUIDE = "# Guide\n\nThe gate scripts: `tools/ci/READ.md`.\n\nAlso `tools/ci/OLD.md`.\n\nSee [notes](notes-gone.md).\n"


class Fixture(unittest.TestCase):
    def setUp(self):
        self.r = Repo({"docs/guide.md": GUIDE, "tools/ci/README.md": "x\n", "docs/notes.md": "# Notes\n"})
        self.base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.r.root, capture_output=True,
                                   text=True).stdout.strip()

    def tearDown(self):
        self.r.close()

    def judge(self, files=None, remove=()):
        head = self.r.commit(files, remove)
        changed, docs, tree, before, after = cleanup.collect(self.r.root, self.base, head)
        res = cleanup.judge(changed, docs, tree, before, after, {"allow": CLEANUP["allow"], "deny": CLEANUP["deny"]})
        return {k: v["verdict"] for k, v in res["checks"].items()}, res

    def test_the_fixture_states_the_checks_the_type_names(self):
        self.assertEqual(run.fixture_checks(FIXTURE), tuple(CLEANUP["eval"]["checks"]))
        self.assertEqual(cleanup.CHECKS[:-1], docs_fix.CHECKS)

    def test_a_fix_that_removes_a_finding_passes(self):
        v, res = self.judge({"docs/guide.md": GUIDE.replace("READ.md", "README.md")})
        self.assertEqual(v, {"links": "pass", "paths": "pass", "scope": "pass", "brand": "pass", "fewer": "pass"}, res)
        self.assertEqual(res["fixture"], "cleanup")
        self.assertEqual(res["checks"]["fewer"]["judged"], 3)

    def test_a_changed_line_is_judged_whole_by_the_docs_fix_checks(self):
        # a line the patch touches is an added line: a dead link already on it fails `links` (the prompt says so)
        v, _ = self.judge({"docs/guide.md": GUIDE.replace("[notes](notes-gone.md)", "[notes](notes-gone.md), `tools/ci/README.md`")})
        self.assertEqual((v["links"], v["fewer"]), ("fail", "fail"))

    def test_marking_the_reference_removed_passes(self):
        v, res = self.judge({"docs/guide.md": GUIDE.replace("`tools/ci/OLD.md`", "`tools/ci/OLD.md` (since removed)")})
        self.assertEqual(v["fewer"], "pass", res)
        self.assertEqual(res["verdict"], "pass", res)

    def test_a_swap_for_another_dead_path_fails_fewer_and_paths(self):
        v, res = self.judge({"docs/guide.md": GUIDE.replace("READ.md", "GONE.md")})
        self.assertEqual((v["fewer"], v["paths"]), ("fail", "fail"), res)
        self.assertTrue(any("tools/ci/GONE.md" in p and "new finding" in p for p in res["checks"]["fewer"]["problems"]))

    def test_removing_one_dead_ref_while_adding_another_fails_on_the_new_id(self):
        # two findings go, one new one comes: the count drops (3 -> 2), and the new id still fails the check
        text = GUIDE.replace("READ.md", "README.md").replace("`tools/ci/OLD.md`", "`tools/ci/OLD.md` (since removed)")
        v, res = self.judge({"docs/guide.md": text + "\nSee [more](more-gone.md).\n"})
        self.assertEqual(v["fewer"], "fail", res)
        self.assertEqual(v["links"], "fail", res)
        self.assertEqual(len([p for p in res["checks"]["fewer"]["problems"] if "new finding" in p]), 1)
        self.assertFalse(any("before" in p for p in res["checks"]["fewer"]["problems"]))   # the count did drop

    def test_a_change_that_leaves_every_finding_fails_fewer(self):
        v, res = self.judge({"docs/guide.md": GUIDE.replace("# Guide", "# The guide")})
        self.assertEqual(v, {"links": "pass", "paths": "pass", "scope": "pass", "brand": "pass", "fewer": "fail"}, res)
        self.assertIn("3 before, 3 after", res["checks"]["fewer"]["problems"][0])

    def test_a_no_op_on_another_document_fails_fewer(self):
        v, _ = self.judge({"docs/notes.md": "# Notes\n\nMore.\n"})
        self.assertEqual(v["fewer"], "fail")

    def test_the_docs_fix_checks_still_apply(self):
        v, _ = self.judge({"docs/guide.md": GUIDE.replace("READ.md", "README.md"), "src/code.py": "x = 2\n"})
        self.assertEqual(v["scope"], "fail")
        v, _ = self.judge({"docs/adr/0001-x.md": "# ADR\n"})
        self.assertEqual(v["scope"], "fail")
        v, _ = self.judge({"docs/research/x.md": "# R\n"})
        self.assertEqual(v["scope"], "fail")

    def test_cli_exit_codes_and_json(self):
        good = self.r.commit({"docs/guide.md": GUIDE.replace("READ.md", "README.md")})
        args = [sys.executable, "-I", FIXTURE, "--root", self.r.root, "--type-file", TYPE_FILE, "--json"]
        p = subprocess.run(args + ["--base", self.base, "--head", good], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(json.loads(p.stdout)["checks"]["fewer"]["verdict"], "pass")
        p = subprocess.run(args + ["--base", good, "--head", good], capture_output=True, text=True)
        self.assertEqual(p.returncode, cleanup.FAIL_EXIT, p.stdout)
        self.assertEqual(run.eval_failed(p.stdout, p.returncode), "fewer")
        p = subprocess.run(args + ["--base", "no-such-ref", "--head", good], capture_output=True, text=True)
        self.assertEqual(p.returncode, cleanup.ERROR_EXIT, p.stdout)
        self.assertEqual(json.loads(p.stdout)["verdict"], "error")

    def test_the_trusted_copy_layout_runs(self):
        # factory.yml regate: eval/fixture.py with docs_fix.py beside it, run.py and find.py one directory up
        import shutil
        import tempfile
        good = self.r.commit({"docs/guide.md": GUIDE.replace("READ.md", "README.md")})
        with tempfile.TemporaryDirectory() as t:
            os.makedirs(os.path.join(t, "eval"))
            shutil.copy(FIXTURE, os.path.join(t, "eval", "fixture.py"))
            shutil.copy(os.path.join(FACTORY, "eval", "docs_fix.py"), os.path.join(t, "eval"))
            shutil.copy(os.path.join(FACTORY, "run.py"), t)
            shutil.copy(os.path.join(FACTORY, "find.py"), t)
            p = subprocess.run([sys.executable, "-I", os.path.join(t, "eval", "fixture.py"), "--base", self.base,
                                "--head", good, "--root", self.r.root, "--json"], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


class TypeFile(unittest.TestCase):
    def test_the_cleanup_type_is_valid_and_its_acceptance_material_is_out_of_reach(self):
        self.assertEqual(run.type_problems("cleanup", CLEANUP, ROOT, PROTECTED), [])
        good, bad = run.check_types()
        self.assertIn("cleanup", good)
        self.assertEqual(run.type_for_label("factory:cleanup")["name"], "cleanup")
        self.assertIn("tools/factory/find.py", CLEANUP["eval"]["held_out"])
        self.assertEqual((CLEANUP["limits"], CLEANUP["gates"], CLEANUP["toolchain"]),
                         ({"max_lines": 60, "max_files": 3}, ["g0"], "base"))
        self.assertEqual(CLEANUP["deny"], ["docs/adr/**", "docs/factory/**", "docs/research/**"])

    def test_the_finder_in_reach_would_be_refused(self):
        # D7: if find.py were inside the writable scope and not protected, `types check` refuses the type
        t = copy.deepcopy(CLEANUP)
        t["allow"] = ["docs/**", "tools/factory/find.py"]
        probs = run.acceptance_problems(t, [p for p in PROTECTED if p != "tools/factory/"])
        self.assertTrue(any("tools/factory/find.py" in p for p in probs), probs)

    def test_the_issue_s_doc_file_is_its_declared_path(self):
        # the claim's early overlap check sees the document the finder named, and nothing outside the type's scope
        sys.path.insert(0, FACTORY)
        import find
        f = {"file": "docs/roadmap/BuildPlan.md", "line": 89, "kind": "path", "token": "docs/architecture/Readme.md"}
        f["id"] = find.finding_id(f["kind"], f["file"], f["token"])
        title = find.issue_title(f)
        body = find.issue_body(f, "Reconciled against `docs/architecture/Readme.md` and `tools/factory/run.py`.", "a" * 40)
        tracked = ["docs/roadmap/BuildPlan.md", "tools/factory/run.py", "tools/factory/find.py"]
        self.assertEqual(run.declared_paths(title, body, tracked, CLEANUP), {"paths": ["docs/roadmap/BuildPlan.md"], "more": 0})


if __name__ == "__main__":
    unittest.main()
