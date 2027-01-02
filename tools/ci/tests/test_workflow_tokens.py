# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""In nightly.yml a job that can write to the repository runs nothing that the repository or a dependency wrote, and every
action in every workflow is named by its commit."""
import glob
import os
import re
import subprocess
import tempfile
import unittest

import yaml

FLOWS = os.path.join(os.path.dirname(__file__), "..", "..", "..", ".github", "workflows")
# the whole vocabulary of a proposing job: take files over, move to today's main, say whether anything is new
PLAIN = re.compile(r"(set -euo pipefail|for f in [\w./ -]+; do|done|cp \"\$RUNNER_TEMP/in/\$f\" \"[\w./$]+\"|if \[ -L .* exit 1; fi"
                   r"|git diff -U0 > \"\$RUNNER_TEMP/diff\"|if grep -qiE '[^']+' \"\$RUNNER_TEMP/diff\"; then echo .*; exit 1; fi"
                   r"|git fetch -q --depth=1 origin main|if ! git diff --quiet HEAD FETCH_HEAD -- \.github/workflows; then git checkout -q -B main FETCH_HEAD; fi"
                   r"|if git diff --quiet; then echo \"nothing new tonight\"; else echo \"new=yes\" >> \"\$GITHUB_OUTPUT\"; fi)")


def jobs(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)["jobs"]


def writes(job):
    return "write" in str(job.get("permissions", ""))


class WorkflowTokens(unittest.TestCase):
    nightly = os.path.join(FLOWS, "nightly.yml")

    def test_a_nightly_job_with_a_write_token_executes_no_code(self):
        writers = {n: j for n, j in jobs(self.nightly).items() if writes(j)}
        self.assertEqual(sorted(writers), ["matrix", "readiness-propose"])
        for name, job in writers.items():
            for step in job["steps"]:
                for line in str(step.get("run", "")).splitlines():
                    self.assertRegex(line.strip(), "^" + PLAIN.pattern + "$", name)

    def test_a_nightly_job_that_executes_has_no_secret_and_keeps_no_credentials(self):
        for name, job in jobs(self.nightly).items():
            if writes(job):
                continue
            self.assertNotIn("secrets.", str(job), name)
            for step in job["steps"]:
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    self.assertIs(step.get("with", {}).get("persist-credentials"), False, name)

    def proposed(self, name, text, link=False):
        """Do the steps before "Today's main" take a file with this content?"""
        job = jobs(self.nightly)[name]
        runs = [s["run"] for s in job["steps"] if "run" in s]
        self.assertIn("RUNNER_TEMP/diff", runs[1])
        files = re.search(r"for f in (.*); do", runs[0]).group(1).split()
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            for f in files:
                for at in (os.path.join(d, "in", f), os.path.join(repo, f), os.path.join(repo, "os/kernel", f)):
                    os.makedirs(os.path.dirname(at), exist_ok=True)
                    with open(at, "w", encoding="utf-8") as o:
                        o.write("score 76\nsee https://example.org\n")
            git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.hooksPath=/dev/null"]
            for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "one"]):
                subprocess.run(git + args, cwd=repo, check=True, capture_output=True)
            new = os.path.join(d, "in", files[0])
            with open(new, "w", encoding="utf-8") as o:
                o.write(text)
            if link:
                os.replace(new, os.path.join(d, "real"))
                os.symlink(os.path.join(d, "real"), new)
            return all(subprocess.run(["bash", "-eo", "pipefail", "-c", r], cwd=repo, env={**os.environ, "RUNNER_TEMP": d},
                                      capture_output=True).returncode == 0 for r in runs[:2])

    def test_a_proposal_brings_no_link_no_script_and_no_binary_file(self):
        old = "see https://example.org\n"
        for name in ("matrix", "readiness-propose"):
            self.assertTrue(self.proposed(name, "score 77\n" + old), name)
            self.assertFalse(self.proposed(name, "score 77\n" + old, link=True), name)
            for bad in ("see https://example.com", "www.example.com", "[x](y)", '<img src="//example.com/x">', "<SCRIPT>", "&#104;ttp", "a\0b"):
                self.assertFalse(self.proposed(name, "score 77\n" + old + bad + "\n"), f"{name}: {bad!r}")

    def test_every_action_is_named_by_its_commit(self):
        for path in sorted(glob.glob(os.path.join(FLOWS, "*.yml"))):
            for name, job in jobs(path).items():
                for uses in [job.get("uses", "")] + [s.get("uses", "") for s in job.get("steps", [])]:
                    if uses and not uses.startswith("./"):
                        self.assertRegex(uses, r"@[0-9a-f]{40}$", f"{os.path.basename(path)}: {name}")


if __name__ == "__main__":
    unittest.main()
