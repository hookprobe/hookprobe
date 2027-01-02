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
        """The rules alone. Which sources name a file changes with any pull request, so that half has a test tree."""
        unused = s.unused_edges(ROOT)
        for path, want in (("docs/design/heqk-gate-status.md", ""),
                           ("docs/research/neuro/data/attack-ids.json", "conductor"),
                           ("os/rf/band-plan/src/tests.rs", "rf fuzz"),
                           ("os/mission-control/src/store/capabilities.ts", "ui device"),
                           ("os/mission-control/tests/unit/journey.test.ts", "tools ui"),
                           ("os/mission-control/src/styles/shell.css", "ui brand"),
                           ("brand/dist/tokens.css", "ui brand"),
                           ("brand/02-voice.md", "brand"),
                           ("docs/factory/traces/archive/2026-12/index-2026-12-27.jsonl", "tools"),
                           ("os/kernel/heqk-validation.html", ""),
                           ("os/conductor/hsp-link/src/lib.rs", "conductor"),
                           (".github/workflows/factory-plan.yml", "tools"),
                           ("os/kernel/certreq/src/lib.rs", "kernel device qemu"),  # the HTTPS server links it
                           ("os/kernel/rootsecret/src/lib.rs", "kernel"),
                           ("os/kernel/inbox/src/form.rs", "kernel fuzz"),
                           ("os/kernel/iam/tests/desk.rs", "kernel"),
                           ("os/kernel/idhost/src/lib.rs", "kernel fuzz"),
                           ("os/kernel/idlog/src/lib.rs", "kernel fuzz"),
                           ("tools/factory/find.py", "factory tools")):
            self.assertEqual(s.place(path, self.graph, unused), set(want.split()), path)
        self.assertIn("rf", s.scope(ROOT, ["docs/hardware/RF_FREQUENCY_COVERAGE.md"]))      # a test of os/rf reads it

    def test_a_source_that_names_the_file_needs_its_area(self):
        digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        with tempfile.TemporaryDirectory() as t:
            for rel, text in (("os/rf/a/src/lib.rs", f'const T: &str = include_str!("table.md");\nconst H: &str = "{digest}";\n'),
                              ("os/conductor/b/src/lib.rs", "// see table.md\n"),
                              ("tools/ci/tests/test_x.py", 'EXAMPLE = "engine.rs"\n'),
                              ("os/kernel/README.md", "table.md\n")):
                os.makedirs(os.path.dirname(os.path.join(t, rel)), exist_ok=True)
                with open(os.path.join(t, rel), "w") as f:
                    f.write(text)
            for cmd in (["init", "-q"], ["add", "-A"]):
                subprocess.run(["git", "-C", t, *cmd], check=True)
            for path, want in (("docs/table.md", {"rf"}),               # not the comment, not the document
                               ("docs/other.md", set()),
                               ("docs/factory/traces/" + digest, set()),
                               ("os/kernel/z/src/engine.rs", set())):   # to a test of the tooling, an example
                self.assertEqual(s.readers(t, [path]), want, path)

    def test_a_crate_needs_the_areas_of_everything_that_links_it(self):
        self.assertLessEqual({"kernel", "conductor", "device", "qemu"}, s.scope(ROOT, ["os/kernel/htp-noise/src/lib.rs"]))
        self.assertLessEqual({"kernel", "device", "qemu"}, s.scope(ROOT, ["os/kernel/kernel/src/main.rs"]))
        # the QEMU builds link the Conductor's core: changing it tests the kernel
        self.assertLessEqual({"conductor", "qemu"}, s.scope(ROOT, ["os/conductor/conductor-core/src/anything.rs"]))
        # the shipped flavours build Neuro, and the fuzzers compile the kernel's own parsers
        self.assertIn("qemu", s.scope(ROOT, ["os/neuro/el0-neuro/src/main.rs"]))
        # the evidence graph ships since #3343: its server and its tables are built and asked in QEMU
        self.assertLessEqual({"qemu", "device"}, s.scope(ROOT, ["os/neuro/el0-graph/src/main.rs"]))
        self.assertLessEqual({"kernel", "qemu", "device"}, s.scope(ROOT, ["os/neuro/neuro-core/src/graphsrv.rs"]))
        # the graph filled from the event store: a change to either side runs it, and one to the store boots no image for it
        self.assertIn("conductor", s.scope(ROOT, ["os/neuro/neuro-core/src/graphfill.rs"]))
        self.assertEqual({"conductor"}, s.scope(ROOT, ["os/conductor/hsde-query/src/lib.rs"]))
        self.assertIn("fuzz", s.scope(ROOT, ["os/kernel/kernel/src/dnswire.rs"]))
        self.assertIn("fuzz", s.scope(ROOT, ["os/kernel/hal/src/lib.rs"]))

    def test_every_path_dependency_is_followed(self):
        for c, deps in self.graph.items():
            for d in deps:
                self.assertLessEqual(set(s.own_areas(c)), s.crate_areas(d, self.graph), (c, d))

    def test_an_optional_dependency_counts_where_a_build_switches_it_on(self):
        unused = s.unused_edges(ROOT)
        self.assertEqual(set(unused), set(s.BUILDS))
        link, core = (s.KERNEL, "os/conductor/hsp-link"), (s.KERNEL, "os/conductor/conductor-core")
        self.assertTrue(all(link in unused[a] for a in s.BUILDS))        # storage: behind `storsvc`, which no check builds
        self.assertNotIn(core, unused["qemu"])                           # validate.sh builds `smpboot`
        doc = {"features": {"default": ["a"], "a": ["dep:x", "b"], "b": ["y/feat", "z?/feat"], "c": ["dep:w"]}}
        on, deps = s.switched_on(doc, ["a"])
        self.assertLessEqual({"x", "y"}, deps)
        self.assertFalse({"z", "w"} & deps)

    def test_features_that_cannot_be_read_switch_everything_on(self):
        with tempfile.TemporaryDirectory() as t:
            for rel in {f for fs in s.BUILDS.values() for f in fs} | {s.KERNEL + "/Cargo.toml"}:
                os.makedirs(os.path.dirname(os.path.join(t, rel)), exist_ok=True)
                with open(os.path.join(t, rel), "w") as f:
                    f.write('[dependencies]\nx = { path = "../x", optional = true }\n' if rel.endswith(".toml") else "# nothing here\n")
            self.assertEqual(s.unused_edges(t)["device"], set())

    def test_a_name_in_a_comment_is_not_a_reader(self):
        for line, comment in (("// see docs/a.md", True), ("  /// brand/x.html", True), (" * a.md", True), ("# a.md", True),
                              ('#[path = "a.rs"]', False), ('let a = "a.md"; // x', False)):
            self.assertEqual(bool(s.COMMENT.match(line)), comment, line)

    def test_a_manifest_or_lock_file_needs_the_supply_chain_gate(self):
        for path in ("os/kernel/Cargo.lock", "os/mission-control/package-lock.json", "os/conductor/hsp-link/Cargo.toml"):
            self.assertIn("deps", s.scope(ROOT, [path]), path)
        with open(os.path.join(ROOT, "tools", "ci", "lockfiles.txt")) as f:
            names = {"Cargo.lock" if ln.startswith("cargo") else "package-lock.json" for ln in f if ln.strip() and ln[0] != "#"}
        self.assertLessEqual(names, set(s.DEPS))

    def test_what_is_not_known_needs_everything(self):
        for path in ("tools/ci/gates.sh", ".github/workflows/ci.yml", "os/kernel/rust-toolchain.toml", "deny.toml", "new/thing.x"):
            self.assertLessEqual({"kernel", "conductor", "device"}, s.scope(ROOT, [path]), path)
        self.assertEqual(s.scope(ROOT, ["tools/ci/results.py"]), set(s.ALL))
        self.assertEqual(s.scope(ROOT, ["docs/a.md", "new/thing.x"]), set(s.ALL))     # one unknown file is enough
        self.assertEqual(s.scope(ROOT, []), set(s.ALL))

    def test_the_kernel_jobs_read_nothing_that_does_not_start_them(self):
        """Every file of the CI that is placed without `qemu` or `fuzz` is named nowhere in what those jobs run."""
        runs = [(".github", "workflows", "build-heqk.yml"), ("os", "kernel", "validate.sh"), ("tools", "detbench", "run.sh"), ("tools", "fuzz", "run.sh"),
                ("os", "build", "make-cm5-heqk-image.sh"), ("os", "build", "make-cm5-heqk-disk.sh"), ("tools", "ci", "ap-size-gate.sh"), ("tools", "ci", "stage-firmware.sh")]
        text = "\n".join(ln for f in runs for ln in read(*f).splitlines() if not s.COMMENT.match(ln))
        files = [f for f in os.listdir(CI) if os.path.isfile(os.path.join(CI, f))]
        elsewhere = [f for f in files if not {"qemu", "fuzz"} <= s.scope(ROOT, ["tools/ci/" + f]) and not f.endswith(".md")]
        self.assertIn("gates.sh", elsewhere)
        for f in elsewhere:
            if f != "pr_scope.py":                           # it decides whether they run, and changes nothing in them
                self.assertNotIn(f, text)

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
        used |= set(re.search(r"for area in ([a-z ]+);", read(".github", "workflows", "build-heqk.yml"))[1].split())
        self.assertEqual(used, set(s.AREAS))

    def test_only_a_pull_request_that_is_not_a_proposal_skips(self):
        ci = read(".github", "workflows", "ci.yml")
        line = next(ln for ln in ci.splitlines() if ln.strip().startswith("CI_SCOPE_BASE:"))
        self.assertIn("github.event_name == 'pull_request' && !startsWith(github.head_ref, 'autofix/')", line)
        self.assertTrue(line.rstrip().endswith("|| '' }}"))
        for wf in ("nightly.yml", "factory.yml", "autoheal.yml", "arm-gates.yml", "release.yml"):
            self.assertNotIn("CI_SCOPE_BASE", read(".github", "workflows", wf), wf)

    def test_the_kernel_checks_skip_only_on_a_pull_request_that_got_an_answer(self):
        wf = read(".github", "workflows", "build-heqk.yml")
        self.assertIn("if: github.event_name == 'pull_request' && !startsWith(github.head_ref, 'autofix/')\n", wf)
        for area in ("qemu", "fuzz"):
            self.assertIn("if: ${{ !cancelled() && !contains(needs.scope.outputs.skip, '%s') }}" % area, wf)
        # each scope step: no answer fails the step, and a failed step has no `skip`
        steps = wf + read(".github", "workflows", "ci.yml")
        self.assertEqual(steps.count('got="$(python3 -I tools/ci/pr_scope.py'), 3)
        self.assertEqual(steps.count('[ -n "$got" ] || exit 1'), 3)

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
