"""pr_heal.py (ADR 0084 Amendment A3): a red pull request that is not a draft is repaired on its own branch; when main
was the cause, main is merged in and no model runs. The end-to-end checks are trace_drill.py's pull-request scenarios."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HEAL = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "heal"))
sys.path.insert(0, HEAL)
import pr_heal as ph  # noqa: E402

SHA, MAIN = "a" * 40, "b" * 40
PR = {"number": 7, "state": "open", "draft": False, "base": "main", "ref": "feat/x", "sha": SHA, "repo": "o/r", "author": "x"}
RUN = {"name": "ci", "head_sha": SHA, "created_at": "2026-12-28T11:00:00Z"}


def answers(prs=(PR,), main=(), calls=None):
    """A `gh` that answers plan(), push() and refresh(). `main`: (created_at, {gate: conclusion}), any order."""
    def run(*a):
        if calls is not None:
            calls.append(a)
        path = next(x for x in a[1:] if x.startswith("repos/")) if a[0] == "api" else ""
        if "/commits/main" in path:
            return json.dumps({"sha": MAIN})
        if "branch=main" in path:
            return "\n".join(json.dumps({"id": i, "created_at": t, "head_sha": MAIN, "status": "completed",
                                         "conclusion": "x", "run_attempt": 1}) for i, (t, _) in enumerate(main))
        if "head_sha=" in path:
            return json.dumps({"id": 900, "created_at": RUN["created_at"], "head_sha": SHA, "status": "completed",
                               "conclusion": "failure", "run_attempt": 1})
        if "/jobs?" in path:
            i = int(path.split("/runs/")[1].split("/")[0])
            said = {"g1": "failure", "ci-ok": "failure"} if i == 900 else main[i][1]
            return "\n".join(json.dumps({"name": f"{g} · x", "conclusion": c}) for g, c in said.items())
        if path.endswith("/pulls/7"):
            return json.dumps(prs[0])
        if "/pulls" in path and "update-branch" not in path:
            return "\n".join(map(json.dumps, prs))
        return "{}"
    return run


class Who(unittest.TestCase):
    def test_who_is_left_alone(self):
        self.assertEqual(ph.not_eligible(PR, "o/r", "main", SHA), "")
        for kw, word in (({"draft": True}, "draft"), ({"draft": None}, "draft"), ({"state": "closed"}, "open"),
                         ({"repo": "x/r"}, "fork"), ({"base": "feat/y"}, "base"), ({"ref": "canary/1"}, "canary"),
                         ({"ref": "main"}, "branch name"), ({"ref": "--force"}, "branch name"), ({"ref": "a b"}, "branch name"),
                         ({"author": "dependabot[bot]"}, "Dependabot"), ({"ref": "dependabot/npm/x"}, "Dependabot"),
                         ({"sha": MAIN}, "newer commit")):
            self.assertIn(word, ph.not_eligible(dict(PR, **kw), "o/r", "main", SHA), kw)


class Route(unittest.TestCase):
    def plan(self, main=(), prs=(PR,), run=RUN, gates=("g1",)):
        return ph.plan("o/r", run, list(gates), "main", answers(prs, main))

    def test_its_own_failure_is_repaired(self):
        p = self.plan([("2026-12-28T10:00:00Z", {"g1": "success"})])
        self.assertEqual((p["route"], p["pr"], p["branch"], p["head"], p["main"]), ("repair", "7", "feat/x", SHA, MAIN))
        self.assertEqual(self.plan()["route"], "repair")     # main has no verdict for this gate

    def test_main_was_the_cause(self):
        red, green = ("2026-12-28T10:00:00Z", {"g1": "failure"}), ("2026-12-28T12:00:00Z", {"g1": "success"})
        self.assertEqual(self.plan([red])["route"], "wait")
        self.assertEqual(self.plan([green, red])["route"], "update")
        self.assertEqual(self.plan([("2026-12-28T10:30:00Z", {"g1": "success"}), red, green])["route"], "repair")
        # a run of main that says nothing about the gate (cancelled) is skipped, not read as green
        self.assertEqual(self.plan([("2026-12-28T10:40:00Z", {"g3": "success"}), red, green])["route"], "update")
        # red on main now, and it was green when this was checked: main broke since, not this pull request's cause to fix
        self.assertEqual(self.plan([("2026-12-28T12:00:00Z", {"g1": "failure"})])["route"], "wait")

    def test_anything_unreadable_or_ambiguous_is_no(self):
        self.assertEqual(self.plan(run=dict(RUN, name="build-heqk"))["route"], "no")
        self.assertEqual(self.plan(run=dict(RUN, head_sha="x"))["route"], "no")
        self.assertEqual(self.plan(prs=(PR, dict(PR, number=8)))["route"], "no")
        self.assertEqual(self.plan(prs=())["route"], "no")

        def broken(*_):
            raise RuntimeError("HTTP 502")
        self.assertEqual(ph.plan("o/r", RUN, ["g1"], "main", broken)["route"], "no")

    def test_refresh_updates_only_what_main_broke(self):
        for main, want in (([("2026-12-28T10:00:00Z", {"g1": "failure"}), ("2026-12-28T12:00:00Z", {"g1": "success"})], 1),
                           ([("2026-12-28T10:00:00Z", {"g1": "success"})], 0)):
            calls = []
            self.assertEqual(ph.refresh("o/r", "main", answers(main=main, calls=calls)), 0)
            puts = [c for c in calls if "PUT" in c]
            self.assertEqual(len(puts), want)
            for c in puts:
                self.assertEqual(c[-1], f"expected_head_sha={SHA}")


class Push(unittest.TestCase):
    def push(self, paths="src/a.py", flags="", pr=PR):
        log = []
        why = ph.push("o/r", "7", "feat/x", SHA, MAIN, "main", "body", flags, answers([pr], calls=log),
                      lambda *a: (log.append(("git",) + a), paths)[1])
        return why, [c for c in log if c[:2] != ("api", "repos/o/r/pulls/7")]

    def test_a_plain_repair_is_pushed_and_never_forced(self):
        why, log = self.push()
        self.assertEqual(why, "")
        self.assertIn(("git", "push", "--no-verify", "-q", "origin", "HEAD:refs/heads/feat/x"), log)
        self.assertFalse([c for c in log if c[:2] == ("pr", "ready")])

    def test_kernel_and_edited_assertions_become_a_draft_before_the_push(self):
        for kw in ({"paths": "src/a.py\nos/kernel/net/src/x.rs"}, {"flags": "    tests/x.rs: assert_eq!(1, 2)"}):
            why, log = self.push(**kw)
            names = [c[:2] for c in log]
            self.assertLess(names.index(("pr", "ready")), names.index(("git", "push")), kw)
            self.assertIn("is a draft now", log[-1][-1])

    def test_nothing_is_pushed_when_the_pull_request_changed(self):
        for pr in (dict(PR, sha=MAIN), dict(PR, draft=True), dict(PR, state="closed"), dict(PR, ref="feat/y")):
            why, log = self.push(pr=pr)
            self.assertTrue(why)
            self.assertEqual(log, [])


class Base(unittest.TestCase):
    def test_the_same_commit_in_every_checkout(self):
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null", GIT_AUTHOR_NAME="t",
                       GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")

            def g(where, *a):
                return subprocess.run(["git", "-C", where, *a], env=env, check=True, capture_output=True, text=True).stdout.strip()

            def commit(rel, text):
                with open(os.path.join(d, "one", rel), "w", encoding="utf-8") as f:
                    f.write(text)
                g(d + "/one", "add", "-A")
                g(d + "/one", "commit", "-qm", rel)
                return g(d + "/one", "rev-parse", "HEAD")
            g(d, "init", "-q", "-b", "main", "one")
            root = commit("a", "1\n")
            g(d + "/one", "checkout", "-qb", "feat")
            head = commit("b", "2\n")
            clash = commit("a", "3\n")
            g(d + "/one", "checkout", "-q", "main")
            main = commit("a", "4\n")
            g(d, "clone", "-q", "one", "two")
            made = []
            for where in ("one", "two"):
                old = os.getcwd()
                os.chdir(os.path.join(d, where))
                try:
                    made.append(ph.merged_base(head, main))
                    self.assertEqual(ph.merged_base(head, root), head)       # main already in it
                    with self.assertRaisesRegex(RuntimeError, "conflicts with main"):
                        ph.merged_base(clash, main)
                finally:
                    os.chdir(old)
            self.assertEqual(made[0], made[1])
            self.assertEqual(g(d + "/one", "rev-list", "--parents", "-1", made[0]).split()[1:], [head, main])
            self.assertEqual(g(d + "/one", "show", made[0] + ":a"), "4")


class Triage(unittest.TestCase):
    def test_a_merge_from_main_starts_no_model(self):
        import heal_trace
        out = {"action": "update", "is_default_branch": "false"}
        self.assertEqual(heal_trace.route(out, {"gate": "g1"}, {"pull_request": {"why": "main broke it"}}),
                         ("nothing", "main broke it"))

    def test_green_main_does_not_stop_the_repair_of_a_pull_request(self):
        sys.path.insert(0, os.path.join(HEAL, "..", "..", "factory"))
        import run as factory_run
        with patch.object(factory_run, "main_fixed", side_effect=AssertionError("asked")):
            self.assertEqual(factory_run.heal_propose_stop(None, {"PR_NUMBER": "7", "GATE": "g1"}), "")


if __name__ == "__main__":
    unittest.main()
