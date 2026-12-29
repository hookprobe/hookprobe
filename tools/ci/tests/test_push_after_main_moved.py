"""A finished repair is not lost on its last metres (both happened to run 52480805039 on 2026-12-29): a fetch that
hangs, and a push that GitHub refuses because main's workflow files changed while the model worked. The lines are taken
from the workflows and run in a real repository."""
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

    def run_line(self, name, changed, base_sha=""):
        """The commit the change is put on, as `old` or `new`, after main got a change to the file `changed`."""
        lines = [ln.strip() for ln in self.propose(name)["run"].splitlines() if ln.strip().endswith(MARK)]
        self.assertEqual(len(lines), 1, name)
        with tempfile.TemporaryDirectory() as d:
            up, here = os.path.join(d, "up"), os.path.join(d, "here")
            os.makedirs(os.path.join(up, ".github", "workflows"))
            git(up, "init", "-q", "-b", "main")
            for p in (".github/workflows/a.yml", "code.rs"):
                with open(os.path.join(up, p), "w", encoding="utf-8") as f:
                    f.write("one\n")
            git(up, "add", "."), git(up, "commit", "-qm", "one")
            old = git(up, "rev-parse", "HEAD")
            with open(os.path.join(up, changed), "w", encoding="utf-8") as f:
                f.write("two\n")
            git(up, "commit", "-qam", "two")
            new = git(up, "rev-parse", "HEAD")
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

    def test_a_fetch_without_data_ends(self):
        for name in ("autoheal", "factory", "ci", "nightly"):
            env = workflow(name)["env"]
            self.assertEqual((env["GIT_HTTP_LOW_SPEED_LIMIT"], env["GIT_HTTP_LOW_SPEED_TIME"]), ("1000", "60"), name)


if __name__ == "__main__":
    unittest.main()
