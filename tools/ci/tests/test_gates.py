"""Self-tests for the gate spine tooling: wiring meta-gate, ratchets, Cortex feed (ADR 0063)."""
import json
import os
import shutil
import subprocess
import sys
import contextlib
import io
import tempfile
import unittest
from unittest import mock

CI = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(CI, "..", ".."))
sys.path[:0] = [CI, os.path.join(CI, "cortex")]
import clippy_ratchet  # noqa: E402
import g0_wiring  # noqa: E402
import phase_ratchet  # noqa: E402

GOOD_WF = """
name: x
on: [push]
permissions: { contents: read }
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@nightly
      - run: tools/ci/gates.sh g0
"""


class Wiring(unittest.TestCase):
    def test_good_workflow(self):
        self.assertEqual(g0_wiring.check_workflow("x.yml", GOOD_WF), [])

    def test_bad_workflows(self):
        cases = {
            "unpinned action": GOOD_WF.replace("checkout@v4", "checkout@main"),
            "no permissions": GOOD_WF.replace("permissions: { contents: read }\n", ""),
            "pull_request_target": GOOD_WF.replace("on: [push]", "on: [pull_request_target]"),
            "PR reaches metal": GOOD_WF.replace("on: [push]", "on: [pull_request]").replace(
                "ubuntu-24.04", "[self-hosted, linux, cm5-bench]"),
            "broken yaml": "name: x\non: [push\n",
        }
        for name, wf in cases.items():
            with self.subTest(name=name):
                self.assertTrue(g0_wiring.check_workflow("x.yml", wf), f"{name} not caught")

    def test_g1_job_needs_full_history(self):
        g1 = GOOD_WF.replace("tools/ci/gates.sh g0", "tools/ci/gates.sh g1")
        self.assertTrue(any("W2c" in e for e in g0_wiring.check_workflow("x.yml", g1)))
        ok = g1.replace("      - uses: actions/checkout@v4\n",
                        "      - uses: actions/checkout@v4\n        with: { fetch-depth: 0 }\n")
        self.assertEqual(g0_wiring.check_workflow("x.yml", ok), [])

    def test_g2_job_needs_dtc(self):
        g2 = GOOD_WF.replace("tools/ci/gates.sh g0", "tools/ci/gates.sh g2")
        self.assertTrue(any("W2d" in e for e in g0_wiring.check_workflow("x.yml", g2)))
        ok = g2.replace("tools/ci/gates.sh g2", "tools/ci/apt-install.sh qemu-system-arm device-tree-compiler && tools/ci/gates.sh g2")
        self.assertEqual(g0_wiring.check_workflow("x.yml", ok), [])

    def test_bare_on_key_parsed(self):  # YAML 1.1 turns `on:` into True
        self.assertEqual(g0_wiring.check_workflow("x.yml", GOOD_WF.replace("on: [push]", "on:\n  push: {}")), [])

    def test_every_real_workflow_is_clean(self):
        wdir = os.path.join(ROOT, ".github", "workflows")
        for fn in sorted(os.listdir(wdir)):
            with self.subTest(workflow=fn), open(os.path.join(wdir, fn)) as f:
                self.assertEqual(g0_wiring.check_workflow(fn, f.read()), [])

    def test_script_refs(self):
        self.assertEqual(g0_wiring.script_refs("run: tools/ci/gates.sh g1 && os/kernel/tools/mc-e2e.sh"),
                         ["os/kernel/tools/mc-e2e.sh", "tools/ci/gates.sh"])


class PhaseRatchet(unittest.TestCase):
    def test_parse_and_check(self):
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
            f.write('PHASES=(\n  "P0|[P0] PASS|impl|x|boot"\n  "P1|[P1] PASS|plan|x|sched"\n)\n')
        ph = phase_ratchet.parse_phases(f.name)
        os.unlink(f.name)
        self.assertEqual(ph, {"P0": "impl", "P1": "plan"})
        self.assertEqual(phase_ratchet.check(ph, ["P0"]), ([], []))
        errs, _ = phase_ratchet.check(ph, ["P0", "P1"])
        self.assertIn("downgraded", errs[0])
        errs, _ = phase_ratchet.check({"P1": "plan"}, ["P0"])
        self.assertIn("GONE", errs[0])
        self.assertEqual(phase_ratchet.check({"P0": "impl", "P9": "impl"}, ["P0"])[1], ["P9"])

    def test_real_validate_sh_parses(self):
        ph = phase_ratchet.parse_phases(os.path.join(ROOT, "os/kernel/validate.sh"))
        self.assertGreater(sum(1 for s in ph.values() if s == "impl"), 50)
        self.assertEqual(ph.get("P8sep"), "impl")  # the ADR 0023 separation keystone


def msg(crate, code, level="warning", file="kernel/src/x.rs"):
    return json.dumps({"reason": "compiler-message", "target": {"name": crate},
                       "message": {"level": level, "code": {"code": code},
                                   "spans": [{"is_primary": True, "file_name": file, "line_start": 1}]}})


class ClippyRatchet(unittest.TestCase):
    def test_collect_filters(self):
        lines = [msg("kernel", "clippy::op_ref"), msg("kernel", "clippy::op_ref"), msg("smoltcp", "dead_code"),
                 msg("kernel", "dead_code", file="target/x/out/policy_key.rs"), "noise",
                 json.dumps({"reason": "compiler-message", "target": {"name": "kernel"},
                             "message": {"level": "warning", "code": None, "spans": []}})]
        counts, errors = clippy_ratchet.collect(lines)
        self.assertEqual(dict(counts), {("kernel", "clippy::op_ref"): 2})
        self.assertEqual(errors, [])

    def test_compare(self):
        base = {"kernel": {"clippy::op_ref": 2}}
        c, _ = clippy_ratchet.collect([msg("kernel", "clippy::op_ref")] * 3)
        self.assertTrue(clippy_ratchet.compare(c, base)[0])           # 2 -> 3 rises
        c, _ = clippy_ratchet.collect([msg("kernel", "clippy::new_lint")])
        v, impr = clippy_ratchet.compare(c, base)
        self.assertTrue(v and impr)                                    # new lint; op_ref fell
        _, errs = clippy_ratchet.collect([msg("kernel", "clippy::x", level="error")])
        self.assertTrue(errs)

    def test_codeless_compile_error_marks_the_feature_set_broken(self):
        # borrowck's "lifetime may not live long enough" carries no code; it must still count as "did not build"
        # (#1739: a broken base otherwise reads as 0 findings and every head finding as new).
        e = json.dumps({"reason": "compiler-message", "target": {"name": "kernel"},
                        "message": {"level": "error", "code": None,
                                    "spans": [{"is_primary": True, "file_name": "kernel/src/http.rs", "line_start": 1067}]}})
        counts, errs = clippy_ratchet.collect([e], "netsvc")
        self.assertEqual(dict(counts), {})
        self.assertEqual(len(errs), 1)
        self.assertTrue(errs[0].startswith("kernel@netsvc:"))


def codeless_error(fs, crate="kernel"):
    return f"{crate}@{fs}: error at kernel/src/http.rs:1067"


class ClippyRatchetMain(unittest.TestCase):
    """main() against a base commit, with cargo and git replaced: `run_clippy` answers per source tree."""
    BASE = "b" * 40

    def run_main(self, results, ancestors=()):
        """results: {source dir basename or "head": (counts, errors) | RuntimeError} -> (rc, stdout, mocks)."""
        tr = tempfile.mkdtemp()
        self.addCleanup(clippy_ratchet.shutil.rmtree, tr, ignore_errors=True)
        root = tempfile.mkdtemp()
        self.addCleanup(clippy_ratchet.shutil.rmtree, root, ignore_errors=True)
        calls = []

        def fake_clippy(src_root, featuresets, target_root):
            name = "head" if src_root == root else os.path.basename(src_root)
            calls.append((name, list(featuresets), os.path.relpath(target_root, tr)))
            r = results[name]
            if isinstance(r, Exception):
                raise r
            return clippy_ratchet.collections.Counter(r[0]), list(r[1])

        def fake_git(_root, *args):
            # only `rev-parse -q --verify <base>~<n>` is asked of git once the base is resolved
            n = int(args[-1].rsplit("~", 1)[1])
            return mock.Mock(stdout=(ancestors[n - 1] + "\n") if n <= len(ancestors) else "", returncode=0)

        out = io.StringIO()
        with mock.patch.object(clippy_ratchet, "run_clippy", side_effect=fake_clippy), \
                mock.patch.object(clippy_ratchet, "resolve_base", return_value=self.BASE), \
                mock.patch.object(clippy_ratchet, "git", side_effect=fake_git), \
                mock.patch.object(clippy_ratchet, "export_tree", autospec=True, side_effect=lambda r, sha, d: d) as exp, \
                mock.patch.dict(os.environ, {"CI_TARGET_ROOT": tr}), \
                mock.patch.object(sys, "argv", ["clippy_ratchet.py", "--root", root]), \
                contextlib.redirect_stdout(out):
            rc = clippy_ratchet.main()
        exported = [(c.args[1], os.path.relpath(c.args[2], tr)) for c in exp.call_args_list]
        return rc, out.getvalue(), calls, exported

    def test_equal_head_and_base_pass(self):
        c = {("kernel@netsvc", "clippy::op_ref"): 2}
        rc, out, _, exported = self.run_main({"head": (c, []), "base-src": (c, [])})
        self.assertEqual(rc, 0, out)
        self.assertEqual(exported, [(self.BASE, "base-src")])

    def test_new_finding_vs_base_fails(self):
        rc, out, _, _ = self.run_main({"head": ({("kernel@netsvc", "clippy::op_ref"): 3}, []),
                                       "base-src": ({("kernel@netsvc", "clippy::op_ref"): 2}, [])})
        self.assertEqual(rc, 1)
        self.assertIn("RATCHET VIOLATION (new vs base)", out)

    def test_head_compile_error_without_a_code_fails_against_the_base(self):
        # A syntax error / "lifetime may not live long enough" carries no code: it is in no count, so compare()
        # sees no violation. The head not compiling must still fail the gate (it used to return 0).
        c = {("kernel@netsvc", "clippy::op_ref"): 2}
        rc, out, _, _ = self.run_main({"head": ({}, [codeless_error("netsvc")]), "base-src": (c, [])})
        self.assertEqual(rc, 1, out)
        self.assertIn("ERROR-LEVEL: " + codeless_error("netsvc"), out)
        self.assertNotIn("RATCHET VIOLATION", out)

    def test_broken_base_falls_back_to_the_nearest_ancestor_that_compiles(self):
        # The base does not compile with mcserve; ~1 does not either, ~2 does. export_tree is autospecced, so a
        # call without the destination directory raises TypeError here as it did in production.
        a1, a2 = "1" * 40, "2" * 40
        head = {("kernel@netsvc", "clippy::op_ref"): 2, ("kernel@mcserve", "clippy::op_ref"): 4}
        results = {"head": (head, []),
                   "base-src": ({("kernel@netsvc", "clippy::op_ref"): 2}, [codeless_error("mcserve")]),
                   "base-1-src": ({}, [codeless_error("mcserve")]),
                   "base-2-src": ({("kernel@mcserve", "clippy::op_ref"): 4}, [])}
        rc, out, calls, exported = self.run_main(results, ancestors=(a1, a2))
        self.assertEqual(rc, 0, out)
        self.assertIn("compared with its ancestor " + a2[:12], out)
        self.assertEqual(exported, [(self.BASE, "base-src"), (a1, "base-1-src"), (a2, "base-2-src")])
        # each ancestor is linted from the tree it was exported to, only for the broken feature set, in its own
        # target dir (never the head's or the base's)
        self.assertEqual(calls[2:], [("base-1-src", ["mcserve"], "base-1"), ("base-2-src", ["mcserve"], "base-2")])
        self.assertEqual(len({c[2] for c in calls}), len(calls))

    def test_ancestor_counts_are_the_floor_for_the_broken_feature_set(self):
        results = {"head": ({("kernel@mcserve", "clippy::op_ref"): 5}, []),
                   "base-src": ({}, [codeless_error("mcserve")]),
                   "base-1-src": ({("kernel@mcserve", "clippy::op_ref"): 4}, [])}
        rc, out, _, _ = self.run_main(results, ancestors=("1" * 40,))
        self.assertEqual(rc, 1)
        self.assertIn("kernel@mcserve: clippy::op_ref 4 -> 5", out)

    def test_no_ancestor_compiles_fails_closed(self):
        broken = ({}, [codeless_error("mcserve")])
        results = {"head": ({}, []), "base-src": broken, "base-1-src": broken,
                   "base-2-src": RuntimeError("clippy did not run")}
        rc, out, _, exported = self.run_main(results, ancestors=("1" * 40, "2" * 40))
        self.assertEqual(rc, 1)
        self.assertIn("fail-closed", out)
        self.assertEqual(len(exported), 3)



class OnlyWhatChanged(unittest.TestCase):
    """`gates.sh --changed`: a developer's branch is checked like its pull request, and never less than that unsaid."""

    def test_changed(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*a):
                subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.org", *a], check=True, capture_output=True)

            def gates():
                r = subprocess.run(["bash", os.path.join(d, "tools/ci/gates.sh"), "--changed", "--list"], capture_output=True, text=True,
                                   env={**os.environ, "CI_OUT": os.path.join(d, "..", os.path.basename(d) + "-out")})
                return r.returncode, r.stdout
            self.addCleanup(shutil.rmtree, d + "-out", True)
            os.makedirs(os.path.join(d, "tools/ci"))
            shutil.copy(os.path.join(CI, "gates.sh"), os.path.join(d, "tools/ci"))
            git("init", "-q")
            git("add", "-A")
            git("commit", "-qm", "one")
            self.assertEqual(gates()[0], 2, "there is no origin/main to compare with")
            git("update-ref", "refs/remotes/origin/main", "HEAD")
            self.assertEqual(gates()[0], 0)
            with open(os.path.join(d, "new.txt"), "w") as f:
                f.write("x")
            code, out = gates()
            self.assertEqual(code, 2, "a file that is not committed would be passed over")
            self.assertIn("new.txt", out)


if __name__ == "__main__":
    unittest.main()
