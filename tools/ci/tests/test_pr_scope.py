"""pr_scope.py: a pull request skips a step only when its change cannot reach it. CI wiring: only pull requests skip."""
import os
import re
import subprocess
import sys
import tempfile
import unittest

CI = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(CI, "..", ".."))
sys.path.insert(0, CI)
import cargo_test_parallel as ctp  # noqa: E402
import pr_scope as s  # noqa: E402


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


class Scope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph = s.crates(ROOT)

    def scope(self, *paths):
        return " ".join(a for a in s.AREAS if a in s.scope(ROOT, list(paths))) or "none"

    def test_real_files(self):
        for path, want in (("docs/design/heqk-parity-gaps.md", "none"),
                           ("docs/research/neuro/data/attack-ids.json", "conductor"),
                           ("docs/hardware/RF_FREQUENCY_COVERAGE.md", "rf"),
                           ("os/rf/band-plan/src/tests.rs", "rf"),
                           ("os/mission-control/src/store/capabilities.ts", "ui"),
                           ("brand/dist/tokens.css", "ui"),
                           ("tools/factory/find.py", "factory")):
            self.assertEqual(self.scope(path), want, path)

    def test_a_crate_needs_the_areas_of_everything_that_links_it(self):
        self.assertLessEqual({"kernel", "conductor", "ui"}, s.scope(ROOT, ["os/kernel/htp-noise/src/lib.rs"]))
        self.assertLessEqual({"kernel", "ui"}, s.scope(ROOT, ["os/kernel/kernel/src/main.rs"]))
        users = [c for c, deps in self.graph.items() if c.startswith("os/kernel/") and any(d.startswith("os/conductor/") for d in deps)]
        self.assertTrue(users)                       # the kernel links Conductor crates: changing one tests the kernel
        dep = next(d for d in self.graph[users[0]] if d.startswith("os/conductor/"))
        self.assertLessEqual({"kernel", "conductor", "ui"}, s.scope(ROOT, [dep + "/src/anything.rs"]))

    def test_every_path_dependency_is_followed(self):
        for c, deps in self.graph.items():
            for d in deps:
                self.assertLessEqual(next((a for p, a in s.CRATE_AREAS if (c + "/").startswith(p)), s.ALL),
                                     s.crate_areas(d, self.graph), (c, d))

    def test_what_is_not_known_needs_everything(self):
        for path in ("tools/ci/gates.sh", ".github/workflows/ci.yml", "os/kernel/rust-toolchain.toml", "deny.toml", "new/thing.x"):
            self.assertLessEqual({"kernel", "conductor", "ui"}, s.scope(ROOT, [path]), path)
        self.assertEqual(s.scope(ROOT, ["tools/ci/gates.sh"]), set(s.ALL))
        self.assertEqual(s.scope(ROOT, ["docs/a.md", "new/thing.x"]), set(s.ALL))     # one unknown file is enough
        self.assertEqual(s.scope(ROOT, []), set(s.ALL))

    def test_an_unreadable_diff_needs_everything(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(CI, "pr_scope.py"), "--root", ROOT, "--base", "no-such-ref"],
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.split()), (0, list(s.AREAS)))


class Wiring(unittest.TestCase):
    def gate(self, area, env):
        """in_scope from gates.sh itself, run alone."""
        src = read("tools", "ci", "gates.sh")
        fn = src[src.index('SCOPE=""\n'):src.index("need() {")]
        return subprocess.run(["bash", "-c", f'ROOT="$1"\n{fn}\nin_scope {area} "the step"', "x", ROOT],
                              env={"PATH": os.environ["PATH"], **env}, capture_output=True, text=True)

    def test_without_a_base_every_step_runs(self):
        for area in s.AREAS:
            self.assertEqual(self.gate(area, {}).returncode, 0)
            self.assertEqual(self.gate(area, {"CI_SCOPE_BASE": ""}).returncode, 0)
            self.assertEqual(self.gate(area, {"CI_SCOPE_BASE": "no-such-ref"}).returncode, 0)

    def test_a_skipped_step_says_so(self):
        with tempfile.TemporaryDirectory() as t:
            fake = os.path.join(t, "python3")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\necho conductor\n")
            os.chmod(fake, 0o755)
            env = {"CI_SCOPE_BASE": "x", "PATH": t + ":" + os.environ["PATH"]}
            self.assertEqual(self.gate("conductor", env).returncode, 0)
            r = self.gate("kernel", env)
            self.assertEqual(r.returncode, 1)
            self.assertIn("not needed: the step", r.stdout)
            with open(fake, "w") as f:
                f.write("#!/bin/sh\nexit 1\n")                # no answer at all: the step runs
            self.assertEqual(self.gate("kernel", env).returncode, 0)

    def test_every_area_is_used_by_a_gate_and_no_other(self):
        used = set(re.findall(r"in_scope ([a-z]+) ", read("tools", "ci", "gates.sh")))
        self.assertEqual(used, set(s.AREAS))

    def test_only_a_pull_request_that_is_not_a_proposal_skips(self):
        ci = read(".github", "workflows", "ci.yml")
        line = next(ln for ln in ci.splitlines() if ln.strip().startswith("CI_SCOPE_BASE:"))
        self.assertIn("github.event_name == 'pull_request' && !startsWith(github.head_ref, 'autofix/')", line)
        self.assertTrue(line.rstrip().endswith("|| '' }}"))
        for wf in ("nightly.yml", "build-heqk.yml", "factory.yml", "autoheal.yml", "arm-gates.yml", "release.yml"):
            self.assertNotIn("CI_SCOPE_BASE", read(".github", "workflows", wf), wf)

    def test_a_closed_pull_request_stops_the_runs_that_carry_its_number(self):
        closed = read(".github", "workflows", "pr-closed.yml")
        names = re.search(r"workflow: \[(.*)\]", closed)[1].split(", ")
        self.assertIn("group: ${{ matrix.workflow }}-pr-${{ github.event.pull_request.number }}", closed)
        for n in names:
            group = re.search(r"^  group: (.*)$", read(".github", "workflows", n + ".yml"), re.M)[1]
            self.assertTrue(group.startswith(n + "-${{ github.event_name == 'pull_request' && "
                                             "format('pr-{0}', github.event.pull_request.number) || github."), (n, group))


class ParallelTests(unittest.TestCase):
    def test_programs(self):
        art = '{"reason":"compiler-artifact","profile":{"test":%s},"executable":%s,"manifest_path":"/w/a/Cargo.toml"}'
        self.assertEqual(ctp.programs(["   Compiling x", art % ("true", '"/t/a-1"'), art % ("false", '"/t/bin"'),
                                       art % ("true", "null"), '{"reason":"build-finished","success":true}']), [("/t/a-1", "/w/a")])

    def run_with(self, build, tests, doc=0):
        with tempfile.TemporaryDirectory() as t:
            arts = []
            for name, body in tests.items():
                p = os.path.join(t, name)
                with open(p, "w") as f:
                    f.write("#!/bin/sh\n" + body)
                os.chmod(p, 0o755)
                arts.append('{"reason":"compiler-artifact","profile":{"test":true},"executable":"%s","manifest_path":"%s/Cargo.toml"}' % (p, t))
            with open(os.path.join(t, "cargo"), "w") as f:
                f.write("#!/bin/sh\ncase \"$*\" in *--doc*) exit %d;; esac\ncat <<'E'\n%s\nE\nexit %d\n" % (doc, "\n".join(arts), build))
            os.chmod(os.path.join(t, "cargo"), 0o755)
            r = subprocess.run([sys.executable, "-I", os.path.join(CI, "cargo_test_parallel.py"), "--jobs", "2", "--", "--workspace"],
                               env={"PATH": t + ":" + os.environ["PATH"]}, capture_output=True, text=True)
            return r.returncode, r.stdout

    def test_one_failure_fails_and_shows_its_output_while_the_rest_still_run(self):
        ok, bad = "echo 'test result: ok. 3 passed; 0 failed'\n", "echo why it broke; echo 'test result: FAILED. 1 passed; 1 failed'; exit 101\n"
        rc, out = self.run_with(0, {"a": ok, "b": ok})
        self.assertEqual((rc, "2 test programs, 6 tests passed; failed: none" in out), (0, True), out)
        rc, out = self.run_with(0, {"a": bad, "b": ok, "c": ok})
        self.assertEqual(rc, 1)
        self.assertIn("why it broke", out)
        self.assertIn("3 test programs, 7 tests passed; failed: a;", out)

    def test_a_build_error_no_program_or_a_doc_test_failure_is_never_a_pass(self):
        ok = "echo 'test result: ok. 3 passed; 0 failed'\n"
        self.assertEqual(self.run_with(101, {"a": ok})[0], 1)
        self.assertEqual(self.run_with(0, {})[0], 1)
        self.assertEqual(self.run_with(0, {"a": ok}, doc=101)[0], 1)


if __name__ == "__main__":
    unittest.main()
