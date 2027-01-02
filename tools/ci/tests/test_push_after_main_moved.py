"""A finished change is not lost on its last metres (2026-12-29: repair 52480805039, both ways, and the nightly 52506657464):
a fetch that hangs, and a push that GitHub refuses because main's workflow files changed while the job ran. The lines are
taken from the workflows and run in a real repository."""
import os
import subprocess
import tempfile
import unittest

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
MARK = '-- .github/workflows; then git checkout -q --detach "origin/$DEFAULT_BRANCH"; fi'


def workflow(name):
    with open(os.path.join(ROOT, ".github", "workflows", name + ".yml"), encoding="utf-8") as f:
        return yaml.safe_load(f)


def git(cwd, *args):
    ident = ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.hooksPath=/dev/null")
    return subprocess.run(("git", *ident, *args), cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class PushAfterMainMoved(unittest.TestCase):
    def propose(self, name):
        steps = [s for s in workflow(name)["jobs"]["propose"]["steps"] if s.get("id") == "pr"]
        self.assertEqual(len(steps), 1)
        return steps[0]

    def two_commits(self, up, changed):
        os.makedirs(os.path.join(up, ".github", "workflows"))
        git(up, "init", "-q", "-b", "main")
        got = []
        for text, paths in (("one\n", (".github/workflows/a.yml", "code.rs", "other.rs")), ("two\n", changed)):
            for p in paths:
                with open(os.path.join(up, p), "w", encoding="utf-8") as f:
                    f.write(text)
            git(up, "add", "."), git(up, "commit", "-qm", text.strip())
            got.append(git(up, "rev-parse", "HEAD"))
        return got

    def run_line(self, name, changed, base_sha=""):
        """The commit the change is put on, as `old` or `new`, after main got a change to the file `changed`."""
        lines = [ln.strip() for ln in self.propose(name)["run"].splitlines() if ln.strip().endswith(MARK)]
        self.assertEqual(len(lines), 1, name)
        with tempfile.TemporaryDirectory() as d:
            up, here = os.path.join(d, "up"), os.path.join(d, "here")
            old, new = self.two_commits(up, [changed])
            git(d, "clone", "-q", up, here)
            git(here, "checkout", "-q", "--detach", old)
            env = {"PATH": os.environ["PATH"], "HOME": d, "DEFAULT_BRANCH": "main", "BASE_SHA": base_sha}
            subprocess.run(["bash", "-c", "set -euo pipefail\n" + lines[0]], cwd=here, env=env, check=True)
            return {old: "old", new: "new"}[git(here, "rev-parse", "HEAD")]

    def test_a_changed_workflow_moves_the_change_to_todays_main(self):
        for name in ("autoheal", "factory"):
            self.assertEqual(self.run_line(name, ".github/workflows/a.yml"), "new", name)

    def test_any_other_change_on_main_leaves_the_tested_base(self):
        for name in ("autoheal", "factory"):
            self.assertEqual(self.run_line(name, "code.rs"), "old", name)

    def test_the_commit_of_a_canary_or_a_pull_request_stays(self):
        self.assertEqual(self.run_line("autoheal", ".github/workflows/a.yml", base_sha="set"), "old")

    def test_the_move_comes_after_the_trusted_copies_and_before_the_patch_and_the_guard(self):
        for name in ("autoheal", "factory"):
            text = self.propose(name)["run"]
            at = [text.index(x) for x in ("cp tools/ci/heal/autofix_guard.py", MARK, "BASE=$(git rev-parse HEAD)",
                                          "am --no-verify", '/autofix_guard.py" --protected')]
            self.assertEqual(at, sorted(at), name)
            self.assertIn("DEFAULT_BRANCH", self.propose(name)["env"], name)

    def nightly_step(self, job, changed, dirty, tonight="tonight"):
        """The nightly's step with a new, uncommitted `dirty`: (the commit it ends on, the file's text, its exit code). `self.proposes`:
        whether the next step runs."""
        steps = workflow("nightly")["jobs"][job]["steps"]
        names = [s.get("name", "") for s in steps]
        i = names.index("Today's main as the base, if its workflows changed")
        self.assertIn("create-pull-request@", steps[i + 1]["uses"])
        self.assertEqual((steps[i]["id"], steps[i + 1]["if"]), ("base", "steps.base.outputs.new == 'yes'"))
        with tempfile.TemporaryDirectory() as d:
            up, here = os.path.join(d, "up"), os.path.join(d, "here")
            old, new = self.two_commits(up, changed)
            git(d, "clone", "-q", up, here)
            git(here, "reset", "-q", "--hard", old)
            with open(os.path.join(here, dirty), "w", encoding="utf-8") as f:
                f.write(tonight + "\n")
            said = os.path.join(d, "said")
            env = {"PATH": os.environ["PATH"], "HOME": d, "GITHUB_OUTPUT": said}
            rc = subprocess.run(["bash", "-e", "-c", steps[i]["run"]], cwd=here, env=env, capture_output=True).returncode
            self.proposes = False
            if os.path.exists(said):
                with open(said, encoding="utf-8") as f:
                    self.proposes = f.read() == "new=yes\n"
            with open(os.path.join(here, dirty), encoding="utf-8") as f:
                text = f.read().strip()
            self.assertEqual(git(here, "branch", "--show-current"), "main")   # create-pull-request takes it as the base
            return {old: "old", new: "new"}[git(here, "rev-parse", "HEAD")], text, rc

    def test_the_nightlys_new_files_move_to_todays_main(self):
        wf = [".github/workflows/a.yml"]
        for job in ("matrix", "readiness-propose"):
            self.assertEqual(self.nightly_step(job, wf, "code.rs"), ("new", "tonight", 0), job)
            self.assertEqual(self.nightly_step(job, ["other.rs"], "code.rs"), ("old", "tonight", 0), job)
            at, text, rc = self.nightly_step(job, wf + ["code.rs"], "code.rs")   # main changed the same file
            self.assertEqual((at, text), ("old", "tonight"), job)
            self.assertNotEqual(rc, 0, job)

    def test_a_night_with_the_same_numbers_proposes_nothing(self):
        for job in ("matrix", "readiness-propose"):
            # main moved on meanwhile, with and without a change to the workflows (2027-01-02, run 53284557945)
            for changed, at in ((["other.rs"], "old"), ([".github/workflows/a.yml"], "new")):
                self.assertEqual(self.nightly_step(job, changed, "code.rs", tonight="one"), (at, "one", 0), job)
                self.assertFalse(self.proposes, job)
                self.nightly_step(job, changed, "code.rs")
                self.assertTrue(self.proposes, job)

    def test_a_fetch_without_data_ends(self):
        for name in ("autoheal", "factory", "ci", "nightly"):
            env = workflow(name)["env"]
            self.assertEqual((env["GIT_HTTP_LOW_SPEED_LIMIT"], env["GIT_HTTP_LOW_SPEED_TIME"]), ("1000", "60"), name)


if __name__ == "__main__":
    unittest.main()
