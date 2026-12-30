# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0084 D7 and P2: the docs-fix evaluation fixture (tools/factory/eval/docs_fix.py), the `eval` field of a task
type and the `types check` rule that a type's acceptance material is out of its run's reach, the Mission Control
specs and unit tests as protected paths, and what regate's evaluation step hands on (run.py eval-result,
final_state, trace.py eval_verdicts)."""
import copy
import importlib.util
import glob
import json
import os
import subprocess
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path[:0] = [FACTORY, os.path.join(FACTORY, "eval"), os.path.join(ROOT, "tools", "ci", "heal")]
import autofix_guard  # noqa: E402
import docs_fix  # noqa: E402
import run  # noqa: E402
from tests.test_run import facts  # noqa: E402

TR = __import__("agentstream")._trace_module()
DOCS_FIX = run.load_type("docs-fix")
PROTECTED = run.load_protected()
FIXTURE = os.path.join(ROOT, DOCS_FIX["eval"]["fixture"])
GATE_EVAL_SPECS = ("os/mission-control/tests/ui/", "os/mission-control/tests/unit/")
# the protected list as it was before ADR 0084 D7's gap was closed
PROTECTED_BEFORE = [p for p in PROTECTED if p not in GATE_EVAL_SPECS]


def git(cwd, *args) -> str:
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@t",
                           "-c", "commit.gpgsign=false", *args], cwd=cwd, check=True, capture_output=True,
                          text=True).stdout.strip()


BASE_FILES = {
    "docs/guide.md": "# Guide\n\nSee [the other](other.md). A dead one that was here before: [old](gone.md).\n",
    "docs/other.md": "# Other\n",
    "docs/sub/deep.md": "# Deep\n",
    "os/kernel/tools/policy-sign.py": "print(1)\n",
    "tools/factory/run.py": "x = 1\n",
    "legacy/readme.md": "legacy\n",
    "src/code.py": "x = 1\n",
}


class Repo:
    """A throwaway repository: one base commit, then the change a test makes, committed as HEAD."""

    def __init__(self, files=None):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        git(self.root, "init", "-q", "-b", "main")
        self.write(files or BASE_FILES)
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "base")
        self.base = git(self.root, "rev-parse", "HEAD")

    def write(self, files):
        for rel, text in files.items():
            p = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)

    def append(self, rel, text):
        with open(os.path.join(self.root, rel), "a", encoding="utf-8") as f:
            f.write(text)

    def commit(self):
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "--allow-empty", "-m", "change")
        return git(self.root, "rev-parse", "HEAD")

    def judge(self, type_file=None):
        head = self.commit()
        changed, docs, files = docs_fix.collect(self.root, self.base, head)
        scope = {"allow": DOCS_FIX["allow"], "deny": DOCS_FIX["deny"]} if type_file else None
        return docs_fix.judge(changed, docs, files, scope, docs_fix.collect_brand(self.root, self.base, docs))

    def cli(self, *extra):
        head = self.commit()
        p = subprocess.run([sys.executable, "-I", FIXTURE, "--base", self.base, "--head", head, "--root", self.root,
                            "--json", *extra], capture_output=True, text=True)
        return p.returncode, p.stdout

    def close(self):
        self.tmp.cleanup()


class Fixture(unittest.TestCase):
    def setUp(self):
        self.repo = Repo()
        self.addCleanup(self.repo.close)

    def verdicts(self, res):
        return {k: v["verdict"] for k, v in res["checks"].items()}

    def test_the_fixture_states_the_checks_the_type_names(self):
        self.assertEqual(run.fixture_checks(FIXTURE), docs_fix.CHECKS)
        self.assertEqual(tuple(DOCS_FIX["eval"]["checks"]), docs_fix.CHECKS)

    # ADR 0090: the brand's names, read from the base commit; a count may fall and never rise
    RULES = {"terms": [{"canonical": "HookProbe", "never": ["Hookprobe", "Hook Probe"]},
                       {"canonical": "heqk", "never": ["HEQK"]}],
             "banned": [{"mode": "never", "examples": ["unhackable", "military-grade"], "why": "w", "instead": "i"},
                        {"mode": "review", "examples": ["simple"], "patterns": [r"\bsimply the best\b"], "why": "w", "instead": "i"}]}

    def branded(self, guide="# Guide\n\nHookprobe was the old spelling here.\n"):
        files = dict(BASE_FILES, **{"brand/rules.json": json.dumps(self.RULES), "docs/guide.md": guide})
        return Repo(files)

    def brand(self, repo):
        res = repo.judge()
        return res["checks"]["brand"]["verdict"], res["checks"]["brand"]["problems"]

    def test_without_a_rules_file_nothing_is_judged(self):
        self.repo.append("docs/guide.md", "Hookprobe is unhackable.\n")
        res = self.repo.judge()
        self.assertEqual((res["checks"]["brand"]["verdict"], res["checks"]["brand"]["judged"]), ("pass", 0))

    def test_a_wrong_name_or_a_banned_word_may_not_be_added(self):
        for line in ("Hookprobe again.", "The Hook Probe device.", "HEQK boots.", "It is unhackable.", "Military-Grade.",
                     "It is simply the best."):
            r = self.branded()
            r.append("docs/guide.md", line + "\n")
            verdict, probs = self.brand(r)
            self.assertEqual(verdict, "fail", line)
            self.assertIn("more time(s) than before", probs[0])
        r = self.branded()
        r.write({"docs/new.md": "# New\n\nHookprobe.\n"})                 # a new document counts from zero
        self.assertEqual(self.brand(r)[0], "fail")

    def test_what_was_there_may_stay_or_go_and_honest_uses_pass(self):
        r = self.branded()
        r.append("docs/guide.md", "HookProbe and heqk, a simple device. See `tools/Hookprobe/x.py` and Hookprobe-old.\n")
        self.assertEqual(self.brand(r), ("pass", []))                        # the old line is untouched; paths are not words
        r = self.branded()
        r.write({"docs/guide.md": "# Guide\n\nHookProbe is the spelling here.\n"})
        self.assertEqual(self.brand(r), ("pass", []))                        # the fix itself
        r = self.branded()
        r.write({"docs/guide.md": "# Guide\n\nHookprobe was the old spelling here, as said.\n"})
        self.assertEqual(self.brand(r), ("pass", []))                        # an edited line that keeps its one old word
        r = self.branded()
        r.append("docs/guide.md", "Write HookProbe, never `Hookprobe` or \"unhackable\".\n```\nHEQK\n```\n")
        self.assertEqual(self.brand(r), ("pass", []))                        # naming a word is not using it
        r = self.branded("# Guide\n\nIt is unhackable.\n")
        r.write({"docs/guide.md": "# Guide\n\nUnhackable is what it is.\n"})
        self.assertEqual(self.brand(r), ("pass", []))                        # another case is not another word
        r = self.branded()
        r.write({"docs/guide.md": "# Guide\n\nHookprobe was the old spelling here. Hookprobe.\n"})
        self.assertEqual(self.brand(r)[0], "fail")                           # one became two

    def test_rules_that_cannot_be_read_give_no_verdict(self):
        for bad in ("{not json", json.dumps({"terms": []}), json.dumps({"terms": [], "banned": [{"mode": "never"}]}),
                    json.dumps({"terms": [], "banned": [{"mode": "review", "examples": [], "patterns": ["("]}]})):
            r = Repo(dict(BASE_FILES, **{"brand/rules.json": bad}))
            r.append("docs/guide.md", "More.\n")
            rc, out = r.cli()
            self.assertEqual((rc, json.loads(out)["verdict"]), (docs_fix.ERROR_EXIT, "error"), bad)

    def test_the_words_are_matched_as_the_brand_lint_matches_them(self):
        spec = importlib.util.spec_from_file_location("brand_lint_for_test", os.path.join(ROOT, "tools", "brand", "lint.py"))
        sys.path.insert(0, os.path.join(ROOT, "tools", "brand"))
        try:
            lint = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(lint)
        finally:
            sys.path.pop(0)
        with open(os.path.join(ROOT, "brand", "rules.json"), encoding="utf-8") as f:
            rules = json.load(f)
        self.assertEqual(docs_fix.brand_word("Hookprobe"), lint.literal("Hookprobe"))
        text = ("Hookprobe and HEQK and QSECBIT, an unhackable next-gen box.\nSee tools/Hookprobe.py and Mission control.\n"
                "HookProbe OS on heqk with Mission Control is fine.\n")
        ours = sum(docs_fix.brand_counts(text, docs_fix.brand_patterns(rules)).values())
        self.assertEqual(ours, len(lint.word_hits(text, rules)))
        self.assertGreaterEqual(ours, 5)
        self.assertEqual([p.pattern for p in docs_fix.BRAND_SKIP], [p.pattern for p in lint.SKIP])

    def test_a_valid_link_passes_and_a_dead_link_fails(self):
        self.repo.append("docs/guide.md", "And [deep](sub/deep.md), [root](/docs/other.md#x), [dir](sub/).\n")
        self.assertEqual(self.verdicts(self.repo.judge()), {"links": "pass", "paths": "pass", "scope": "pass", "brand": "pass"})
        self.repo.append("docs/guide.md", "But [this](sub/nope.md) is dead.\n")
        res = self.repo.judge()
        self.assertEqual(self.verdicts(res)["links"], "fail")
        self.assertIn("docs/guide.md:5", res["checks"]["links"]["problems"][0])
        self.assertIn("docs/sub/nope.md does not exist", res["checks"]["links"]["problems"][0])

    def test_urls_anchors_and_mail_are_not_judged(self):
        self.repo.append("docs/guide.md", "[a](https://example.com/x) [b](mailto:a@b) [c](#top) [d](HTTP://X/y) "
                                          "[e](<other.md>) [f](//host/path)\n")
        res = self.repo.judge()
        self.assertEqual(self.verdicts(res)["links"], "pass")
        self.assertEqual(res["checks"]["links"]["judged"], 1)   # only <other.md>

    def test_a_pre_existing_dead_link_in_unchanged_lines_never_fails_a_run(self):
        self.repo.append("docs/guide.md", "A new line with no link.\n")
        res = self.repo.judge()
        self.assertEqual(res["verdict"], "pass")
        self.assertEqual(res["checks"]["links"]["judged"], 0)

    def test_a_backticked_dead_path_fails(self):
        self.repo.append("docs/guide.md", "Run `tools/factory/nope.py` first; `tools/factory/run.py` is fine.\n")
        res = self.repo.judge()
        self.assertEqual(self.verdicts(res)["paths"], "fail")
        self.assertEqual(len(res["checks"]["paths"]["problems"]), 1)
        self.assertIn("`tools/factory/nope.py`", res["checks"]["paths"]["problems"][0])

    def test_a_path_inside_os_kernel_written_short_fails_lesson_0005(self):
        self.repo.append("docs/guide.md", "Sign with `tools/policy-sign.py`.\n")
        self.assertEqual(self.verdicts(self.repo.judge())["paths"], "fail")

    def test_the_root_path_and_the_inside_form_of_lesson_0005_pass(self):
        self.repo.append("docs/guide.md", "Sign with `os/kernel/tools/policy-sign.py` (`tools/policy-sign.py` "
                                          "inside `os/kernel/`).\n")
        res = self.repo.judge()
        self.assertEqual(self.verdicts(res)["paths"], "pass")
        self.assertEqual(res["checks"]["paths"]["judged"], 3)

    def test_a_line_that_says_the_path_was_removed_passes(self):
        for line in ("`docs/architecture/Readme.md` was removed in #1386.\n",
                     "Delete `docs/architecture/Readme.md` (done).\n",
                     "Read it with `git show 2600afdb3^:docs/architecture/Readme.md`.\n",
                     "The historical `tools/old.sh` is gone.\n",
                     "`legacy/x/run.sh` is not in this repository.\n"):
            with self.subTest(line=line):
                self.repo.append("docs/other.md", line)
                self.assertEqual(self.verdicts(self.repo.judge())["paths"], "pass")

    def test_tokens_that_are_not_repository_paths_are_not_judged(self):
        self.repo.append("docs/guide.md", "`security/formal/run.sh` `/path/to/proverif` `kernel/src/x.rs` `a/b` "
                                          "`docs/*.md` `tools/factory/<name>.py` `https://x.io/tools/a` "
                                          "`--flag` `os/kernel/` `{{PROTECTED}}`\n")
        res = self.repo.judge()
        self.assertEqual(self.verdicts(res)["paths"], "pass", res["checks"]["paths"]["problems"])

    def test_fenced_code_is_not_judged(self):
        self.repo.append("docs/guide.md", "```sh\ncat `tools/nope.sh` [x](nope.md)\n```\nafter\n")
        self.assertEqual(self.repo.judge()["verdict"], "pass")

    def test_scope_a_file_that_is_not_markdown_fails(self):
        self.repo.append("src/code.py", "y = 2\n")
        res = self.repo.judge()
        self.assertEqual(self.verdicts(res)["scope"], "fail")
        self.assertIn("src/code.py: not a .md file", res["checks"]["scope"]["problems"][0])

    def test_scope_markdown_outside_the_type_s_scope_fails(self):
        self.repo.append("legacy/readme.md", "more\n")
        self.assertEqual(self.verdicts(self.repo.judge())["scope"], "fail")
        self.repo.write({"docs/adr/0001-x.md": "# ADR\n"})
        res = self.repo.judge(type_file=True)
        self.assertTrue(any("docs/adr/0001-x.md: outside" in p for p in res["checks"]["scope"]["problems"]))

    def test_hostile_tokens_execute_nothing_and_never_leave_the_repository(self):
        canary = os.path.join(self.repo.root, "canary")
        self.repo.append("docs/guide.md",
                         f"[x](../../../../etc/passwd) [y](%2e%2e/%2e%2e/%2e%2e/etc/passwd) `$(touch {canary})` "
                         f"`; touch {canary}` [z]($(touch {canary})) `docs/\x1b[31mred` `os/" + "a" * 5000 + "`\n"
                         "[ref]: ../../outside.md\n" + "`docs/x` " * 2000 + "\n")
        res = self.repo.judge()
        self.assertFalse(os.path.exists(canary))
        self.assertEqual(res["verdict"], "fail")
        probs = res["checks"]["links"]["problems"]
        self.assertTrue(any("climbs out of the repository" in p for p in probs))
        for c in res["checks"].values():
            self.assertLessEqual(len(c["problems"]), docs_fix.PROBLEMS_CAP)
            for p in c["problems"]:
                self.assertTrue(all(32 <= ord(ch) < 127 for ch in p), p)
                self.assertLessEqual(len(p), 400)

    def test_a_file_on_disk_but_not_in_the_tree_cannot_answer_for_a_path(self):
        self.repo.append("docs/guide.md", "`docs/etc/passwd`\n")
        head = self.repo.commit()
        os.symlink("/etc", os.path.join(self.repo.root, "docs", "etc"))   # present on disk, never committed
        changed, docs, files = docs_fix.collect(self.repo.root, self.repo.base, head)
        self.assertEqual(docs_fix.judge(changed, docs, files)["checks"]["paths"]["verdict"], "fail")

    def test_cli_exit_codes(self):
        rc, out = self.repo.cli()
        self.assertEqual((rc, json.loads(out)["verdict"]), (0, "pass"))
        self.repo.append("docs/guide.md", "`tools/nope.sh`\n")
        rc, out = self.repo.cli("--type-file", os.path.join(ROOT, "tools", "factory", "types", "docs-fix.json"))
        self.assertEqual((rc, json.loads(out)["verdict"]), (docs_fix.FAIL_EXIT, "fail"))
        self.assertEqual(run.eval_failed(out, rc), "paths")
        p = subprocess.run([sys.executable, "-I", FIXTURE, "--base", "no-such-ref", "--head", "HEAD", "--root",
                            self.repo.root, "--json"], capture_output=True, text=True)
        self.assertEqual(p.returncode, docs_fix.ERROR_EXIT)
        self.assertEqual(json.loads(p.stdout)["verdict"], "error")
        self.assertEqual(run.eval_failed(p.stdout, p.returncode), "error")
        p = subprocess.run([sys.executable, "-I", FIXTURE, "--base", "0" * 40, "--head", "HEAD", "--root",
                            self.repo.root], capture_output=True, text=True)
        self.assertEqual(p.returncode, docs_fix.ERROR_EXIT)
        self.assertIn("ERROR:", p.stdout)


def mc_ui_fix_mod():
    import mc_ui_fix
    return mc_ui_fix


class Pure(unittest.TestCase):
    def test_added_lines_counts_new_file_line_numbers(self):
        diff = ("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -3,0 +4,2 @@\n+one\n+two\n@@ -9 +11 @@\n-old\n+new\n"
                "\\ No newline at end of file\n")
        self.assertEqual(docs_fix.added_lines(diff), [(4, "one"), (5, "two"), (11, "new")])

    def test_resolve_link(self):
        r = docs_fix.resolve_link
        self.assertEqual(r("docs/a/b.md", "../c.md#x"), "docs/c.md")
        self.assertEqual(r("docs/a/b.md", "/tools/x.py"), "tools/x.py")
        self.assertEqual(r("docs/b.md", "../../x"), "")
        self.assertEqual(r("docs/b.md", "my%20file.md"), "docs/my file.md")
        for t in ("https://x", "mailto:a", "#top", "", "<>", "ftp://y", "//cdn/x"):
            self.assertIsNone(r("docs/b.md", t), t)

    def test_a_form_feed_does_not_end_an_added_line(self):
        for mod in (docs_fix, mc_ui_fix_mod()):
            self.assertEqual(mod.added_lines("@@ -0,0 +1,2 @@\n+a\x0cb\u2028c\n+d\r\n"), [(1, "a\x0cb\u2028c"), (2, "d")])

    def test_fenced_lines(self):
        text = "a\n```\nb\n````\nc\n```\nd\n~~~\ne\n"
        # a longer fence closes a shorter one; the next fence opens a block that runs to the end
        self.assertEqual(docs_fix.fenced_lines(text), {2, 3, 4, 6, 7, 8, 9})


# ---------------------------------------------------------------- the type schema and the D7 rule
def mk(**kv):
    t = copy.deepcopy(DOCS_FIX)
    t.update(kv)
    return t


def mc_ui_fix(allow):
    return mk(name="mc-ui-fix", label="factory:mc-ui-fix", allow=allow, deny=[], gates=["g3"], toolchain="heqk")


class TypesD7(unittest.TestCase):
    def test_docs_fix_passes(self):
        self.assertEqual(run.type_problems("docs-fix", DOCS_FIX, ROOT, PROTECTED), [])
        self.assertEqual(run.acceptance_problems(DOCS_FIX, PROTECTED), [])

    def test_eval_is_required_and_well_formed(self):
        t = mk()
        del t["eval"]
        self.assertIn("missing `eval`", run.type_problems("docs-fix", t, ROOT, PROTECTED))
        for ev in ({}, {"fixture": "x.py", "checks": ["a"], "held_out": []},
                   dict(DOCS_FIX["eval"], fixture="tools/ci/x.py"), dict(DOCS_FIX["eval"], checks=[]),
                   dict(DOCS_FIX["eval"], checks=["links", "links"]), dict(DOCS_FIX["eval"], checks=["Bad Name"]),
                   dict(DOCS_FIX["eval"], held_out=["/abs/**"]), dict(DOCS_FIX["eval"], held_out="tools/**"),
                   dict(DOCS_FIX["eval"], extra=1)):
            with self.subTest(ev=ev):
                self.assertTrue(run.type_problems("docs-fix", mk(eval=ev), ROOT, PROTECTED))

    def test_a_missing_fixture_or_a_check_it_does_not_run_is_refused(self):
        probs = run.type_problems("docs-fix", mk(eval=dict(DOCS_FIX["eval"], fixture="tools/factory/eval/nope.py")),
                                  ROOT, PROTECTED)
        self.assertTrue(any("does not exist" in p for p in probs), probs)
        probs = run.type_problems("docs-fix", mk(eval=dict(DOCS_FIX["eval"], checks=["links", "spelling"])),
                                  ROOT, PROTECTED)
        self.assertTrue(any("'spelling'" in p for p in probs), probs)

    def test_held_out_material_the_run_could_edit_is_refused(self):
        t = mk(eval=dict(DOCS_FIX["eval"], held_out=["docs/eval-cases/**"]))
        probs = run.type_problems("docs-fix", t, ROOT, PROTECTED)
        self.assertEqual(len(probs), 1, probs)
        self.assertIn("docs/eval-cases/**: acceptance material the run could edit (D7)", probs[0])
        # denied by the type: out of reach
        self.assertEqual(run.acceptance_problems(mk(eval=t["eval"], deny=["docs/eval-cases/**"]), PROTECTED), [])
        # a protected path: out of reach too (the guard refuses every run that touches it)
        self.assertEqual(run.acceptance_problems(t, PROTECTED + ["docs/eval-cases/"]), [])

    def test_a_fixture_inside_the_scope_is_refused_unless_protected(self):
        t = mk(allow=["docs/**", "tools/factory/eval/**"])
        self.assertEqual(run.acceptance_problems(t, PROTECTED), [])   # tools/factory/ is protected
        unprot = [p for p in PROTECTED if p != "tools/factory/"]
        probs = run.acceptance_problems(t, unprot)
        self.assertTrue(any(p.startswith("`eval.fixture` tools/factory/eval/docs_fix.py: acceptance material") for p in probs), probs)

    def test_what_a_gate_executes_counts_as_acceptance_material(self):
        t = mk(allow=["tools/**"], gates=["g0"])
        unprot = [p for p in PROTECTED if p not in ("tools/ci/", "tools/factory/")]
        probs = run.acceptance_problems(t, unprot)
        self.assertTrue(any(p.startswith("gate g0 executes or reads tools/ci/: acceptance material") for p in probs), probs)

    def test_mc_ui_fix_scoped_to_src_with_g3_passes(self):
        t = mc_ui_fix(["os/mission-control/src/**"])
        self.assertEqual(run.type_problems("mc-ui-fix", t, ROOT, PROTECTED), [])
        # even before the gap was closed: src/** never reached the specs
        self.assertEqual(run.acceptance_problems(t, PROTECTED_BEFORE), [])

    def test_mc_ui_fix_scoped_to_the_whole_ui_is_refused(self):
        t = mc_ui_fix(["os/mission-control/**"])
        before = run.acceptance_problems(t, PROTECTED_BEFORE)
        for spec in GATE_EVAL_SPECS:
            self.assertTrue(any(f"gate g3 executes or reads {spec}: acceptance material the run could edit (D7)" in p
                                for p in before), before)
        # with the specs and unit tests protected, the typecheck's and the build's settings are still in reach
        after = run.type_problems("mc-ui-fix", t, ROOT, PROTECTED)
        self.assertTrue(after)
        self.assertFalse(any(spec in p for spec in GATE_EVAL_SPECS for p in after), after)
        self.assertTrue(any("os/mission-control/tsconfig.json" in p for p in after), after)

    def test_every_gate_has_an_acceptance_entry_and_each_is_repository_relative(self):
        self.assertEqual(sorted(run.GATE_ACCEPTANCE), sorted(run.KNOWN_GATES))
        for g, paths in run.GATE_ACCEPTANCE.items():
            for p in paths:
                self.assertFalse(p.startswith(("/", ".")) or ".." in p.split("/"), p)
                self.assertTrue(glob.glob(os.path.join(ROOT, p)), f"{g}: {p} is not in the tree")

    def test_the_brand_gate_is_acceptance_material_no_type_can_reach(self):
        # ADR 0090 D4/D5: g0 runs the brand lint. What it runs and checks against is protected, and no type's scope
        # reaches it; a type whose scope did would be refused by `types check`.
        brand = ("tools/brand/", "brand/", "tokens.json", "DESIGN.md")
        for p in brand:
            self.assertIn(p, run.GATE_ACCEPTANCE["g0"])
            self.assertIn(p, PROTECTED)
        with open(os.path.join(ROOT, "tools", "ci", "gates.sh"), encoding="utf-8") as f:
            self.assertIn("tools/brand/lint.py", f.read())
        good, bad = run.check_types()
        self.assertEqual(bad, [])
        for t in good.values():
            for p in brand:
                self.assertFalse(run.reachable(run._as_glob(p), t), (t["name"], p))
        wide = dict(good["docs-fix"], allow=["docs/**", "brand/**"])
        # refused either way: as a scope the guard rejects wholly, or (were it not protected) as g0's own material
        self.assertTrue(any("lies wholly inside a protected path" in p
                            for p in run.type_problems("docs-fix", wide, ROOT, PROTECTED)))
        unprotected = [p for p in PROTECTED if p != "brand/"]
        self.assertTrue(any("gate g0 executes or reads brand/" in p
                            for p in run.type_problems("docs-fix", wide, ROOT, unprotected)))

    def test_glob_helpers(self):
        self.assertTrue(run.globs_overlap("os/mission-control/**", "os/mission-control/tests/unit/"))
        self.assertFalse(run.globs_overlap("os/mission-control/src/**", "os/mission-control/tests/unit/"))
        self.assertTrue(run.globs_overlap("docs/**", "docs/a.md"))
        self.assertFalse(run.globs_overlap("docs/a.md", "docs/b.md"))
        self.assertTrue(run.glob_covers("docs/adr/**", "docs/adr/x/**"))
        self.assertFalse(run.glob_covers("docs/adr/x/**", "docs/adr/**"))
        self.assertTrue(run.protected_covers("os/mission-control/tests/unit/**", PROTECTED))
        self.assertFalse(run.protected_covers("os/mission-control/src/**", PROTECTED))


# ---------------------------------------------------------------- the protected-path additions (D7 gap closed)
class ProtectedSpecs(unittest.TestCase):
    def test_the_ui_specs_and_unit_tests_are_protected(self):
        for p in GATE_EVAL_SPECS:
            self.assertIn(p, PROTECTED)
        for path in ("os/mission-control/tests/ui/a-new-helper.mjs", "os/mission-control/tests/ui/specs/shell.mjs", "os/mission-control/tests/ui/specs/live/x.mjs",
                     "os/mission-control/tests/unit/explain.test.ts",
                     "os/mission-control/tests/unit/fixtures/device-answer/a.json"):
            self.assertTrue(autofix_guard.is_protected(path, PROTECTED), path)
        for path in ("os/mission-control/src/pages/index.astro", "os/mission-control/tests/uix/x.mjs"):
            self.assertFalse(autofix_guard.is_protected(path, PROTECTED), path)

    def test_every_tracked_spec_and_unit_test_is_covered(self):
        out = subprocess.run(["git", "ls-files", "os/mission-control/tests"], cwd=ROOT, capture_output=True,
                             text=True, check=True).stdout.split()
        self.assertTrue(out)
        self.assertEqual([p for p in out if not autofix_guard.is_protected(p, PROTECTED)], [])


# ---------------------------------------------------------------- what the evaluation step hands on
class Handoff(unittest.TestCase):
    def test_eval_failed(self):
        ok = json.dumps({"checks": {"links": {"verdict": "fail"}, "paths": {"verdict": "pass"},
                                    "scope": {"verdict": "fail"}}})
        self.assertEqual(run.eval_failed("", 0), "")
        self.assertEqual(run.eval_failed(ok, 4), "links,scope")
        self.assertEqual(run.eval_failed(ok, 1), "error")
        self.assertEqual(run.eval_failed("not json", 4), "error")
        hostile = json.dumps({"checks": {"x; rm -rf /": {"verdict": "fail"}, "$(id)": {"verdict": "fail"}}})
        self.assertEqual(run.eval_failed(hostile, 4), "error")

    def test_final_state(self):
        # the judge job (gap S1): the fixture judges before any gate runs; a failing fixture stops the run there
        skip = dict(regate_result="skipped", regate_apply="", regate_gates="")
        st, why = run.final_state(facts(judge_result="failure", judge_eval="failure", judge_eval_failed="paths", **skip))
        self.assertEqual((st, why), ("flawed", "evaluation fixture: paths"))
        st, why = run.final_state(facts(judge_result="failure", judge_eval="failure", judge_eval_failed="links,paths", **skip))
        self.assertEqual((st, why), ("flawed", "evaluation fixture: links, paths"))
        for bad in ("error", "", "PATHS", "paths; @everyone", "a,b,c,d,e,f"):
            st, why = run.final_state(facts(judge_result="failure", judge_eval="failure", judge_eval_failed=bad, **skip))
            self.assertEqual(st, "blocked", bad)
            self.assertIn("evaluation fixture", why)
        # the fixture passed; a failing gate (regate job) is named
        st, why = run.final_state(facts(regate_result="failure", regate_gates="failure"))
        self.assertEqual((st, why), ("flawed", "gate(s) g0 did not pass with the change"))
        # what the regate job says cannot overrule the fixture's verdict: the judge's failure decides
        st, why = run.final_state(facts(judge_result="failure", judge_eval="failure", judge_eval_failed="paths",
                                        regate_result="success", regate_gates="success"))
        self.assertEqual((st, why), ("flawed", "evaluation fixture: paths"))
        self.assertEqual(run.final_state(facts(judge_eval="success"))[0], "success")

    def test_trace_eval_verdicts(self):
        doc = {"verdict": "fail", "checks": {"links": {"verdict": "pass"}, "paths": {"verdict": "fail"},
                                             "Bad Key": {"verdict": "fail"}, "scope": {"verdict": "maybe"}}}
        self.assertEqual(TR.eval_verdicts(json.dumps(doc)),
                         {"verdict": "rejected", "checks": {"links": "pass", "paths": "fail"}})
        self.assertEqual(TR.eval_verdicts(""), {"verdict": "not_run", "checks": {}})
        self.assertEqual(TR.eval_verdicts("{garbage")["verdict"], "unknown")


if __name__ == "__main__":
    unittest.main()
