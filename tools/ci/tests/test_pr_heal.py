"""pr_heal.py (ADR 0084 Amendment A3): a red pull request that is not a draft is repaired on its own branch; when main
was the cause, main is merged in and no model runs. The end-to-end checks are trace_drill.py's pull-request scenarios."""
import contextlib
import io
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


class Unstack(unittest.TestCase):
    """2026-12-29, #3213: built on #3199, which was squash-merged. Nine files in conflict, and nothing in question."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.origin, work, self.n = os.path.join(tmp.name, "o.git"), os.path.join(tmp.name, "w"), 0
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", self.origin], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", work], check=True)
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        os.chdir(work)
        for k, v in (("user.name", "t"), ("user.email", "t@example.org"), ("commit.gpgsign", "false")):
            ph.git("config", k, v)
        ph.git("remote", "add", "origin", self.origin)
        self.save("start", a="1\n", b="1\n")
        ph.git("switch", "-q", "-c", "one")
        self.save("part 1", a="1\none\n")
        self.save("part 2", a="1\none, better\n")
        ph.git("push", "-q", "origin", "one:refs/pull/1/head")
        ph.git("switch", "-q", "-c", "two")
        self.save("two", a="1\none, better, and two\n")
        ph.git("switch", "-q", "main")
        self.save("elsewhere", b="2\n")

    def save(self, message, **files):
        for name, text in files.items():
            with open(name, "w", encoding="utf-8") as f:
                f.write(text)
        ph.git("add", "-A")
        ph.git("commit", "-q", "-m", message)

    def squash(self, **edited):
        ph.git("merge", "-q", "--squash", "one")
        self.save("The first (#1)", **edited)

    def go(self, pr=None, mergeable="false", late=False):
        ph.git("push", "-q", "origin", "main", "two")
        pr = dict(PR, number=2, ref="two", sha=ph.git("rev-parse", "two"), **(pr or {}))
        if late:
            ph.git("switch", "-q", "two")
            self.save("somebody was quicker", c="x")
            ph.git("push", "-q", "origin", "two")

        def hub(*a):
            return mergeable if a[-1] == ".mergeable" else json.dumps(pr)
        with contextlib.redirect_stdout(io.StringIO()) as said:
            failed = ph.unstack("o/r", "main", hub)
        new = ph.git("ls-remote", "origin", "refs/heads/two").split()[0]
        return failed, said.getvalue(), new, pr["sha"]

    def test_main_is_merged_in_without_a_question(self):
        self.squash()
        self.save("later", b="3\n")
        main, two = ph.git("rev-parse", "main"), ph.git("rev-parse", "two")
        with self.assertRaisesRegex(RuntimeError, "conflicts with main"):
            ph.merged_base(two, main)
        failed, said, new, old = self.go()
        self.assertEqual((failed, ph.git("show", f"{new}:a"), ph.git("show", f"{new}:b")), (0, "1\none, better, and two", "3"), said)
        for part in (old, main):
            self.assertEqual(ph.git("merge-base", new, part), part)
        self.assertEqual(ph.git("diff", "--name-only", main, new), "a")

    def left(self, word, **kw):
        failed, said, new, old = self.go(**kw)
        self.assertEqual((failed, new), (0, old))
        self.assertIn(word, said)

    def test_a_real_conflict_stays(self):
        self.save("the same line", a="1\nsomething else\n")
        self.left("a real conflict")

    def test_a_real_conflict_behind_it_stays(self):
        self.squash()
        self.save("the same line", a="1\nsomething else\n")
        self.left("conflicts with main")

    def test_a_squash_that_somebody_edited(self):
        self.squash(a="1\none, edited while merging\n")
        self.left("was changed while it was merged")

    def test_who_is_left_alone(self):
        self.squash()
        for kw in ({"mergeable": "null"}, {"mergeable": "true"}, {"pr": {"draft": True}}, {"pr": {"base": "one"}}):
            self.left("", **kw)

    def test_a_push_in_between_stays(self):
        self.squash()
        failed, said, new, old = self.go(late=True)
        self.assertEqual((failed, ph.git("log", "-1", "--format=%s", new)), (1, "somebody was quicker"))
        self.assertIn("could not be pushed", said)

    def test_the_workflow_runs_it_from_main(self):
        with open(os.path.join(HEAL, "..", "..", "..", ".github", "workflows", "auto-merge.yml"), encoding="utf-8") as f:
            text = f.read()
        self.assertLess(text.index("pr_heal.py conflicts"), text.index("pr_heal.py unstack"))
        self.assertEqual(text.count("ref: ${{ github.event.repository.default_branch }}"), text.count("uses: actions/checkout"))


class Elsewhere(unittest.TestCase):
    """A test that fails outside the change is run once more first (2026-12-28: one unsteady Conductor test turned three
    unrelated pull requests red, and each went through the long way)."""
    ROOT = os.path.normpath(os.path.join(HEAL, "..", "..", ".."))
    LOG = ("2026-12-28T22:57:00.1Z test result: FAILED. 3 passed; 1 failed\n"
           "2026-12-28T22:57:00.2Z   [FAIL] host tests: heqk Conductor (os/conductor)\n"
           "2026-12-28T22:57:00.3Z   [ok]   host tests: heqk-tlsprov\n")

    def decision(self, *steps, category="test_failure", action="autofix"):
        return {"category": category, "action": action, "steps": list(steps)}

    def why(self, decisions, *changed):
        return ph.elsewhere(decisions, list(changed), self.ROOT)

    def test_only_what_the_change_cannot_have_broken(self):
        conductor = "host tests: heqk Conductor (os/conductor)"
        d = [self.decision(conductor)]
        self.assertIn(conductor, self.why(d, "docs/adr/a.md", "os/kernel/iam/src/lib.rs", "os/conductor-notes.md"))
        for mine in ("os/conductor/hsp-sync/src/lib.rs", "os/neuro/neuro-l1/src/lib.rs"):   # its own, and a crate it is built from
            self.assertEqual(self.why(d, "docs/adr/a.md", mine), "")
        signed = self.decision("host tests: signed identity changes (ADR 0092 D9)")
        self.assertEqual(self.why([signed], "os/kernel/passkey/src/lib.rs"), "")
        self.assertTrue(self.why([signed], "os/kernel/tlsprov/src/lib.rs"))
        # one of two is the change's own
        self.assertEqual(self.why(d + [signed], "os/kernel/idlog/src/lib.rs"), "")
        self.assertTrue(self.why(d + [self.decision(category="infra_transient", action="rerun")], "docs/a.md"))

    def test_anything_not_understood_goes_the_usual_way(self):
        d = self.decision("host tests: heqk Conductor (os/conductor)")
        for decisions in ([], [self.decision()], [self.decision("a step nobody knows")], [d, self.decision("a step nobody knows")],
                          [dict(d, category="build_error")], [d, self.decision(category="gate_step", action="human")],
                          [self.decision(category="infra_transient", action="rerun")]):
            self.assertEqual(self.why(decisions, "docs/a.md"), "", decisions)
        self.assertEqual(self.why([d]), "")

    def triage(self, attempt=1, changed="docs/a.md", main="green"):
        import triage_run
        run = {"id": 5, "name": "ci", "event": "pull_request", "head_sha": SHA, "head_branch": "feat", "run_attempt": attempt, "html_url": "u"}
        jobs = [{"id": 1, "name": "g1 · tests"}]
        plan = {"route": "repair" if main == "green" else "wait", "why": "", "pr": "7", "branch": "feat", "head": SHA, "main": SHA}

        def gh(*a, input_text=None):
            line = " ".join(a)
            if "/files" in line:
                if changed is None:
                    raise RuntimeError("no answer")
                return changed + "\n"
            if "/jobs" in line:
                return json.dumps(jobs)
            if a[:2] == ("pr", "view"):
                return json.dumps({"comments": []})
            if "/actions/runs/5" in line:
                return json.dumps(run)
            return "[]"
        got = {}
        with tempfile.TemporaryDirectory() as d, patch.object(triage_run, "gh", gh), patch.object(triage_run.pr_heal, "plan", return_value=plan), \
                patch.object(triage_run, "fetch_job_log", return_value=self.LOG), patch.object(triage_run, "write_outputs", got.update), \
                patch.object(triage_run, "agents_allowed", return_value=(False, "off")), \
                patch.object(sys, "argv", ["triage_run.py", "--repo", "o/r", "--run-id", "5", "--logs-dir", d]):
            self.assertEqual(triage_run.main(), 0)
        return got["action"]

    def test_triage_uses_it_once(self):
        self.assertEqual(self.triage(), "rerun")
        self.assertEqual(self.triage(attempt=2), "autofix")          # it failed again: the usual way
        self.assertEqual(self.triage(changed="os/conductor/x.rs"), "autofix")
        self.assertEqual(self.triage(changed=None), "autofix")
        self.assertEqual(self.triage(main="red"), "wait")

    def test_the_trace_says_why(self):
        import heal_trace
        self.assertEqual(heal_trace.route({"action": "rerun"}, {}, {"elsewhere": "outside"})[0], "rerun")
        self.assertIn("outside", heal_trace.route({"action": "rerun"}, {}, {"elsewhere": "outside"})[1])


class Nudge(unittest.TestCase):
    def test_a_restart_uses_the_jobs_own_token_and_an_update_does_not(self):
        """AUTOFIX_TOKEN may not restart a run (autoheal 52403707409); a push with the job's own token starts no checks."""
        with open(os.path.join(HEAL, "..", "..", "..", ".github", "workflows", "autoheal.yml"), encoding="utf-8") as f:
            job = f.read().split("\n  nudge:\n")[1].split("\n  # ----")[0]
        self.assertIn("GH_TOKEN: ${{ needs.agent.outputs.status == 'already_green' && github.token || secrets.AUTOFIX_TOKEN }}", job)
        self.assertIn("actions: write", job)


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
