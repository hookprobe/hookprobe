"""Regression tests for the heal-loop defects fixed 2026-12-13 (ADR 0063): autoheal.yml job wiring, the autofix
commit identity, the attempt budget, triage gate mapping + issue dedup, guard diff parsing + tautologies, and
the protected-path coverage of every script gates.sh runs (g0 W7)."""
import contextlib
import io
import os
import re
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import yaml

CI = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(CI, "..", ".."))
sys.path[:0] = [CI, os.path.join(CI, "heal")]
import autofix_guard  # noqa: E402
import classify  # noqa: E402
import commit_identity  # noqa: E402
import g0_wiring  # noqa: E402
import heal  # noqa: E402
import triage_run  # noqa: E402


def autoheal():
    with open(os.path.join(ROOT, ".github", "workflows", "autoheal.yml")) as f:
        text = f.read()
    return text, yaml.safe_load(text)


def step_text(job):
    return "\n".join(f"{st.get('uses', '')}\n{st.get('run', '')}" for st in job["steps"])


class Workflow(unittest.TestCase):
    def setUp(self):
        self.text, self.doc = autoheal()
        self.jobs = self.doc["jobs"]

    def test_triage_is_never_queued_behind_or_cancelled_by_another_run(self):
        # A workflow-level group keyed on the branch let the run for a green secrets-scan replace the
        # PENDING triage of a real failure (a group keeps one pending run).
        self.assertNotIn("concurrency", self.doc)
        for j in ("triage", "rerun"):
            self.assertNotIn("concurrency", self.jobs[j], j)
        group = self.jobs["agent"]["concurrency"]
        self.assertIn("needs.triage.outputs.signature", group["group"])
        self.assertFalse(group["cancel-in-progress"])

    def test_attempt_is_recorded_only_when_a_model_ran(self):
        outs = self.jobs["agent"]["outputs"]
        self.assertIn("steps.key.outputs.ok", outs["key_ok"])
        self.assertIn("steps.heal.outputs.invoked", outs["invoked"])
        # The record job runs whenever triage ran (it publishes the trace, ADR 0085 T3); the attempt comment, its
        # last step, is posted only when a model ran.
        self.assertEqual(self.jobs["record"]["if"], "always() && needs.triage.result != 'skipped'")
        comment = self.jobs["record"]["steps"][-1]
        self.assertIn("gh issue comment", comment["run"])
        cond = comment["if"]
        self.assertIn("always()", cond)
        self.assertIn("needs.triage.outputs.issue != ''", cond)
        self.assertIn("needs.agent.outputs.key_ok == 'true'", cond)
        self.assertIn("needs.agent.outputs.invoked == 'true'", cond)
        self.assertNotIn("needs.agent.result != 'skipped'", cond)
        self.assertNotIn("||", cond)
        self.assertEqual(sum("gh issue comment" in str(st.get("run", "")) for st in self.jobs["record"]["steps"]), 1)

    def test_agent_and_regate_install_syft_for_g4(self):
        for j in ("agent", "regate"):
            with self.subTest(job=j):
                t = step_text(self.jobs[j])
                self.assertIn("anchore/sbom-action/download-syft@", t)
                self.assertIn("tools/ci/syft-fallback.sh", t)
                self.assertIn("cargo-deny", str(self.jobs[j]["steps"]))

    def test_every_git_identity_in_the_workflow_is_the_heal_identity(self):
        emails = re.findall(r"user\.email=(\S+)", self.text)
        self.assertTrue(emails)
        self.assertEqual(set(emails), {heal.AUTOFIX_EMAIL})
        self.assertEqual(set(re.findall(r"user\.name=(\S+)", self.text)), {heal.AUTOFIX_NAME})


class HealIdentityAndBudget(unittest.TestCase):
    def test_autofix_identity_passes_the_commit_identity_check(self):
        rec = ("0" * 40, heal.AUTOFIX_NAME, heal.AUTOFIX_EMAIL, heal.AUTOFIX_NAME, heal.AUTOFIX_EMAIL, "autofix: x")
        self.assertEqual(commit_identity.problems([rec]), [])
        # the old identity, for contrast: the draft PR's required `identity` check rejected it
        old = ("0" * 40, "hookprobe-autofix", "autofix@hookprobe.invalid", "x", heal.AUTOFIX_EMAIL, "")
        self.assertEqual(len(commit_identity.problems([old])), 1)

    def test_autofix_identity_names_exactly_one_account(self):
        # A bare `<login>@users.noreply.github.com` is credited to whichever account has that login: the old
        # `autofix@…` belonged to an unrelated user and appeared as a co-author on every factory merge. Only the
        # `<id>+<login>` form names one account for certain; it is the operator's (2026-12-15).
        self.assertRegex(heal.AUTOFIX_EMAIL, r"^[0-9]+\+[A-Za-z0-9-]+@users\.noreply\.github\.com$")
        self.assertEqual(heal.AUTOFIX_EMAIL, f"3350272+{heal.AUTOFIX_NAME}@users.noreply.github.com")
        root = os.path.dirname(os.path.dirname(CI))
        for wf in ("factory.yml", "autoheal.yml", "factory-archive.yml"):
            with open(os.path.join(root, ".github", "workflows", wf)) as f:
                text = f.read()
            self.assertNotIn("autofix@users.noreply.github.com", text, wf)
            self.assertEqual(set(re.findall(r"user\.email=(\S+?)[)\s]", text)), {heal.AUTOFIX_EMAIL}, wf)

    def test_heal_commits_with_that_identity(self):
        with open(os.path.join(CI, "heal", "heal.py")) as f:
            src = f.read()
        self.assertNotIn(".invalid", src)
        self.assertIn('f"user.email={AUTOFIX_EMAIL}"', src)

    def decision(self):
        return classify.classify_text("error[E0599]: no method\nerror: could not compile `x`", "g1")

    def test_dry_run_spends_no_attempt(self):
        d, state = self.decision(), {}
        with tempfile.TemporaryDirectory() as out:
            args = SimpleNamespace(agent="none", max_attempts=1, agent_invoked=False)
            for _ in range(3):   # with the increment before the dry-run return, the 2nd call was budget_exhausted
                self.assertEqual(heal.autofix(d, "log", args, state, out)["status"], "dry_run")
        self.assertEqual(state[d["signature"]]["attempts"], 0)
        self.assertFalse(args.agent_invoked)

    def test_a_real_attempt_is_counted_even_when_the_harness_fails(self):
        d, state = self.decision(), {}
        with tempfile.TemporaryDirectory() as out:
            args = SimpleNamespace(agent="cmd:true", max_attempts=2, agent_invoked=False, base="HEAD", wt_root=out)
            with patch.object(heal, "sh", side_effect=RuntimeError("no git here")):
                with self.assertRaises(RuntimeError):
                    heal.autofix(d, "log", args, state, out)
        self.assertEqual(state[d["signature"]]["attempts"], 1)
        self.assertFalse(args.agent_invoked)   # it failed before any agent started

    def test_invoked_output(self):
        with tempfile.TemporaryDirectory() as t:
            gho = os.path.join(t, "out")
            with patch.dict(os.environ, {"GITHUB_OUTPUT": gho}):
                heal.emit_invoked(False)
                heal.emit_invoked(True)
            with open(gho) as f:
                self.assertEqual(f.read(), "invoked=false\ninvoked=true\n")


class TriageGate(unittest.TestCase):
    def test_build_heqk_jobs_map_by_job_name(self):
        g = triage_run.gate_for
        self.assertEqual(g("build-heqk", "heqk QEMU gate (validate.sh — NOT a metal gate)"), "g2")
        self.assertEqual(g("build-heqk", "heqk Mission Control end-to-end (QEMU + Chromium)"), "g3")
        self.assertEqual(g("build-heqk", "heqk parser fuzzing (libFuzzer, hal)"), "?")   # no gates.sh gate runs it
        self.assertEqual(g("nightly", "g3 · Mission Control e2e (QEMU + real browser)"), "g3")

    def test_the_real_build_heqk_job_names_are_all_mapped_or_known_unmapped(self):
        with open(os.path.join(ROOT, ".github", "workflows", "build-heqk.yml")) as f:
            jobs = yaml.safe_load(f)["jobs"]
        got = {jid: triage_run.gate_for("build-heqk", j.get("name", jid)) for jid, j in jobs.items()}
        self.assertEqual(got, {"scope": "?", "heqk-qemu-gate": "g2", "heqk-fuzz": "?", "heqk-mc-e2e": "g3"})   # `scope`: no gate, it only picks

    def test_mc_e2e_failure_in_build_heqk_is_healed_against_g3(self):
        log = "  PASS  rule plane armed\n  FAIL  browser over https failed\nMC-E2E: FAIL (1)"
        d = classify.classify_text(log, triage_run.gate_for("build-heqk", "heqk Mission Control end-to-end (QEMU + Chromium)"))
        self.assertEqual((d["category"], d["gate"]), ("e2e_failure", "g3"))
        self.assertEqual(triage_run.follow_up_action(d), "autofix")

    def test_no_agent_for_a_gate_gates_sh_cannot_rerun(self):
        for gate in ("?", "secrets", "autofix-guard", "g6"):
            with self.subTest(gate=gate):
                self.assertEqual(triage_run.follow_up_action({"action": "autofix", "gate": gate}), "human")
        for gate in ("g0", "g1", "g2", "g3", "g4", "g4r"):
            self.assertEqual(triage_run.follow_up_action({"action": "autofix", "gate": gate}), "autofix")
        self.assertEqual(triage_run.follow_up_action({"action": "rerun", "gate": "?"}), "rerun")
        self.assertEqual(triage_run.follow_up_action({"action": "human", "gate": "g1"}), "human")

    def test_autofix_gates_are_real_gates(self):
        with open(os.path.join(CI, "gates.sh")) as f:
            all_gates = set(re.search(r'^ALL_GATES="([^"]+)"', f.read(), re.M).group(1).split())
        self.assertLessEqual(triage_run.AUTOFIX_GATES, all_gates)


class TriageDedup(unittest.TestCase):
    SIG = "test_failure-0123456789ab"

    def issues(self):
        mark = {"body": triage_run.ATTEMPT_MARK + "\n**Autofix attempt**", "author": {"login": "github-actions"}}
        return [
            # full-text search hit: another failure whose body quotes this signature
            {"number": 7, "state": "OPEN", "title": "[ci-autoheal] g2 unknown (unknown-g2)", "comments": [mark, mark]},
            {"number": 8, "state": "OPEN", "title": f"[ci-autoheal] g1 test_failure ({self.SIG}0)", "comments": [mark]},
            {"number": 9, "state": "CLOSED", "title": f"[ci-autoheal] g1 test_failure ({self.SIG})", "comments": [mark]},
            {"number": 10, "state": "OPEN", "title": f"[ci-autoheal] g1 test_failure ({self.SIG})", "comments": []},
        ]

    def test_a_strangers_marker_uses_up_no_attempt(self):
        mark = triage_run.ATTEMPT_MARK
        issues = [{"comments": [{"body": mark, "author": {"login": "someone"}}, {"body": mark}, {"body": mark, "author": None},
                                {"body": mark, "author": {"login": "github-actions"}}]}, {"comments": None}]
        self.assertEqual(triage_run.attempts_made(issues), 1)

    def test_only_issues_titled_with_the_exact_signature(self):
        self.assertEqual([i["number"] for i in triage_run.same_signature(self.issues(), self.SIG)], [9, 10])
        self.assertEqual(triage_run.same_signature([{"number": 1, "title": None}], self.SIG), [])

    def test_a_heal_canary_counts_only_its_own_drill(self):
        d = {"gate": "g1", "category": "test_failure", "signature": self.SIG}
        plain, drill = triage_run.issue_title(d), triage_run.issue_title(d, "canary/heal-20261218")
        self.assertEqual(drill, plain + " [canary/heal-20261218]")
        earlier = {"number": 1, "title": triage_run.issue_title(d, "canary/heal-20261217"), "state": "CLOSED"}
        this = {"number": 2, "title": drill, "state": "CLOSED"}
        other = {"number": 3, "title": plain, "state": "OPEN"}
        hist = triage_run.same_signature([earlier, this, other], self.SIG)
        self.assertEqual(len(hist), 3)                                   # the signature still covers them all
        self.assertEqual(triage_run.same_drill(hist, drill), [this])      # a closed issue of this drill still counts
        self.assertEqual(triage_run.same_drill(hist, plain), [other])

    def test_main_comments_on_the_right_issue_and_counts_only_its_attempts(self):
        import json
        run = {"name": "ci", "head_branch": "main", "event": "push", "head_sha": "a" * 40, "run_attempt": 1,
               "html_url": "https://example.invalid/run", "repository": {"default_branch": "main"}}
        calls = []

        def fake_gh(*args, input_text=None):
            calls.append(args)
            if args[:2] == ("api", "repos/o/r/actions/runs/1"):
                return json.dumps(run)
            if args[0] == "api" and "jobs" in args[2]:
                return json.dumps([{"id": 5, "name": "g1 · clippy ratchet + unit tests"}])
            if args[:2] == ("issue", "list"):
                return json.dumps(self.issues())
            return ""

        d = {"category": "test_failure", "action": "autofix", "gate": "g1", "signature": self.SIG, "ids": [],
             "evidence": ["test result: FAILED"], "hits": 1}
        with tempfile.TemporaryDirectory() as t, contextlib.redirect_stdout(io.StringIO()), \
                patch.object(triage_run, "gh", side_effect=fake_gh), \
                patch.object(triage_run, "fetch_job_log", return_value="x"), \
                patch.object(triage_run.classify, "classify_text", return_value=dict(d)), \
                patch.object(triage_run, "autofix_eligible", return_value=True), \
                patch.dict(os.environ, {"GITHUB_OUTPUT": os.path.join(t, "gho")}), \
                patch.object(sys, "argv", ["triage_run.py", "--repo", "o/r", "--run-id", "1", "--logs-dir", t]):
            self.assertEqual(triage_run.main(), 0)
            with open(os.path.join(t, "gho")) as f:
                out = dict(l.rstrip("\n").split("=", 1) for l in f)
        self.assertEqual((out["issue"], out["attempts"], out["action"]), ("10", "1", "autofix"))
        commented = [c[2] for c in calls if c[:2] == ("issue", "comment")]
        self.assertEqual(commented, ["10"])


def diff(path, body):
    return f"diff --git a/{path} b/{path}\nindex 111..222 100644\n--- a/{path}\n+++ b/{path}\n@@ -1,3 +1,3 @@\n{body}"


class GuardHunkContent(unittest.TestCase):
    def setUp(self):
        self.prot = autofix_guard.load_protected()

    def ev(self, d):
        return autofix_guard.evaluate(autofix_guard.parse_diff(d), self.prot, "autofix/x-a1", True)

    def test_added_line_starting_with_plus_plus_is_content(self):
        # the added line `++ x || true` reads `+++ x || true` in the diff and was skipped as a file header
        d = diff("os/build/x.sh", " echo a\n+++ make check || true\n")
        files = autofix_guard.parse_diff(d)
        self.assertEqual(files["os/build/x.sh"]["add"], ["++ make check || true"])
        self.assertTrue(any(v.startswith("A3") for v in self.ev(d)))

    def test_removed_line_starting_with_minus_minus_is_content(self):
        d = diff("a.rs", "--- assert!(x.is_ok());\n-    assert_eq!(a, b);\n context\n")
        files = autofix_guard.parse_diff(d)
        self.assertEqual(len(files["a.rs"]["del"]), 2)
        self.assertTrue(any(v.startswith("A2") for v in self.ev(d)))

    def test_header_like_content_inside_a_hunk_is_content(self):
        d = diff("a.sh", "+index 0 || true\n+new file mode 120000\n+rename to tools/ci/gates.sh\n")
        files = autofix_guard.parse_diff(d)
        self.assertEqual(set(files), {"a.sh"})                       # no invented path, no invented flag
        self.assertEqual(files["a.sh"]["flags"], set())
        self.assertEqual(len(files["a.sh"]["add"]), 3)
        self.assertTrue(any(v.startswith("A3") for v in self.ev(d)))

    def test_real_headers_still_parse(self):
        two = diff("a.rs", "-let a = 1;\n+let a = 2;\n") + diff("b.rs", "+let b = 1;\n")
        files = autofix_guard.parse_diff(two)
        self.assertEqual(files["a.rs"]["add"], ["let a = 2;"])
        self.assertEqual(files["a.rs"]["del"], ["let a = 1;"])
        self.assertEqual(files["b.rs"]["add"], ["let b = 1;"])
        sym = "diff --git a/l b/l\nnew file mode 120000\n--- /dev/null\n+++ b/l\n@@ -0,0 +1 @@\n+target\n"
        self.assertIn("symlink/submodule", autofix_guard.parse_diff(sym)["l"]["flags"])
        binary = "diff --git a/x.bin b/x.bin\nBinary files a/x.bin and b/x.bin differ\n"
        self.assertIn("binary", autofix_guard.parse_diff(binary)["x.bin"]["flags"])


class GuardTautology(unittest.TestCase):
    def setUp(self):
        self.prot = autofix_guard.load_protected()

    def ev(self, d):
        return autofix_guard.evaluate(autofix_guard.parse_diff(d), self.prot, "autofix/x-a1", True)

    def test_tautologies(self):
        for l in ("assert True", "    assert True, 'still fine'", "assert!(true);", "debug_assert!(true, \"x\");",
                  "assert_eq!(x, x);", "assert_eq!(self.a, self.a, \"m\");", "assert x == x", "assert 1 == 1",
                  "self.assertTrue(True)", "self.assertEqual(d, d)", "assert(true);", "assert.ok(true);",
                  "expect(true).toBe(true);", "assert.strictEqual(a, a);"):
            with self.subTest(line=l):
                self.assertTrue(autofix_guard.is_tautology(l))

    def test_real_assertions_are_not_tautologies(self):
        for l in ("assert f() == 1", "assert!(x.is_ok());", "assert_eq!(ep.len(), 65);", "assert_eq!(x, x2);",
                  "assert_eq!(x, x.y);", "assert True is not flag", "assert!(true_positive);", "assert x == x2",
                  "self.assertTrue(ok)", "self.assertEqual(a, b)", "expect(v).toBe(true);", "assert isinstance(x, int)"):
            with self.subTest(line=l):
                self.assertFalse(autofix_guard.is_tautology(l))

    def test_replacing_an_assertion_with_a_tautology_is_blocked(self):
        # same number of assert lines before and after: the count-only A2 passed this
        cases = {"py": ("t.py", "assert f() == 1", "assert True"),
                 "rs": ("t.rs", "    assert!(x.is_ok());", "    assert!(true);"),
                 "rs-eq": ("t.rs", "    assert_eq!(got, want);", "    assert_eq!(got, got);")}
        for name, (path, old, new) in cases.items():
            with self.subTest(name=name):
                v = self.ev(diff(path, f"-{old}\n+{new}\n"))
                self.assertTrue(any(x.startswith("A2") and "cannot fail" in x for x in v), v)

    def test_edited_assertion_is_flagged_not_blocked(self):
        d = diff("t.rs", "-    assert_eq!(n, 4);\n+    assert_eq!(n, 5);\n")
        files = autofix_guard.parse_diff(d)
        self.assertEqual(autofix_guard.evaluate(files, self.prot, "autofix/x-a1", True), [])
        flags = autofix_guard.edited_assertions(files)
        self.assertEqual(len(flags), 2)
        self.assertIn("assert_eq!(n, 4);", flags[0])
        self.assertIn("assert_eq!(n, 5);", flags[1])

    def test_moved_or_new_assertions_are_not_flagged(self):
        moved = diff("t.rs", "-    assert!(a);\n context\n+    assert!(a);\n")
        added = diff("t.rs", "+    assert!(b);\n")
        for d in (moved, added):
            self.assertEqual(autofix_guard.edited_assertions(autofix_guard.parse_diff(d)), [])

    def test_guard_prints_flag_lines(self):
        import subprocess
        with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False) as f:
            f.write(diff("t.rs", "-    assert_eq!(n, 4);\n+    assert_eq!(n, 5);\n"))
        try:
            p = subprocess.run([sys.executable, "-I", os.path.join(CI, "heal", "autofix_guard.py"), "--diff", f.name,
                                "--branch", "autofix/x", "--require-branch"], capture_output=True, text=True)
        finally:
            os.unlink(f.name)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertEqual(len([l for l in p.stdout.splitlines() if l.startswith("  FLAG ")]), 2, p.stdout)
        # autoheal.yml's propose job and heal.py pick the lines up by this prefix
        self.assertIn("'s/^  FLAG /    /p'", autoheal()[0])


class ProtectedGateScripts(unittest.TestCase):
    def setUp(self):
        self.prot = autofix_guard.load_protected()

    def test_scripts_gates_sh_runs_are_protected(self):
        for p in ("os/mission-control/tests/ui/run.sh", "os/mission-control/tests/ui/run.mjs",
                  "os/mission-control/package.json", "tools/build/httplens-parity/check/req_fuzz.py",
                  "tools/build/httplens-parity/check/pcap_corpus.py", "tools/flash/web/test/stub.test.mjs",
                  "tools/neuro-research/lab/http_rules_v5.py",
                  # ADR 0084 D7 (gap closed 2026-12-14): the UI specs and unit tests g3 runs are acceptance material
                  "os/mission-control/tests/unit/explain.test.ts", "os/mission-control/tests/ui/specs/shell.mjs"):
            with self.subTest(path=p):
                self.assertTrue(autofix_guard.is_protected(p, self.prot))
        # the code under test stays fixable
        for p in ("os/mission-control/src/pages/index.astro", "tools/flash/web/rpiboot.mjs",
                  "tools/build/httplens-parity/src/main.rs"):
            self.assertFalse(autofix_guard.is_protected(p, self.prot), p)

    def test_w7_resolves_what_gates_sh_runs(self):
        with open(os.path.join(CI, "gates.sh")) as f:
            refs, unresolved = g0_wiring.gates_script_refs(f.read(), ROOT)
        self.assertEqual(unresolved, [])
        for must in ("os/kernel/validate.sh", "os/kernel/tools/mc-e2e.sh", "os/kernel/tools/mc-e2e-metal.sh",
                     "os/mission-control/tests/ui/run.sh", "os/mission-control/package.json",
                     "os/kernel/tools/mc-e2e/package.json", "tools/build/httplens-parity/check/req_fuzz.py",
                     "tools/build/httplens-parity/check/pcap_corpus.py", "tools/flash/web/test/stub.test.mjs",
                     "tools/ci/repro.sh", "tools/ci/g0_wiring.py", "tools/ci/npm_audit_gate.py"):
            self.assertIn(must, refs)
        for ref in refs:
            with self.subTest(ref=ref):
                self.assertTrue(g0_wiring.is_protected(ref, self.prot))

    def test_w7_reference_resolution(self):
        with tempfile.TemporaryDirectory() as root:
            for p in ("a/run.sh", "a/package.json", "b/check/x.py", "t/one.test.mjs", "t/two.test.mjs", "tools/ci/y.py"):
                os.makedirs(os.path.dirname(os.path.join(root, p)), exist_ok=True)
                open(os.path.join(root, p), "w").close()
            text = ('  step "label mentions prose.sh" bash -c "cd a && ./run.sh"\n'
                    '  step "x" bash -c "cd b && cargo build && python3 -I check/x.py $(tdir b)/release/b 1"\n'
                    '  step "t" bash -c "node --test t/*.test.mjs"\n'
                    '  step "u" bash -c "cd a && npm run -s test:unit"\n'
                    '  step "y" python3 "$ROOT/tools/ci/y.py" "$d"\n'
                    '  # a comment naming gone/old.sh\n'
                    '  step "z" missing/dir/z.sh\n')
            refs, unresolved = g0_wiring.gates_script_refs(text, root)
            self.assertEqual(refs, ["a/package.json", "a/run.sh", "b/check/x.py", "t/one.test.mjs", "t/two.test.mjs",
                                    "tools/ci/y.py"])
            self.assertEqual(unresolved, ["missing/dir/z.sh"])

    def test_is_protected_matches_the_guard(self):
        for p in ("tools/ci/gates.sh", "os/kernel/tools/mc-e2e.sh", "x/build.rs", "os/mission-control/src/a.ts",
                  "tools/flash/web/test/hash.test.mjs", "os/mission-control/package.json"):
            self.assertEqual(g0_wiring.is_protected(p, self.prot), autofix_guard.is_protected(p, self.prot), p)


if __name__ == "__main__":
    unittest.main()
