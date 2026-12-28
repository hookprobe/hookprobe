# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0084 D3 type 3, D7, F5: the `mc-ui-fix` task type (tools/factory/types/mc-ui-fix.json), its evaluation
fixture (tools/factory/eval/mc_ui_fix.py), the `pr_notes` field that carries the shipping-payload line into its
draft pull requests, and the toolchain rule of `types check`."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path[:0] = [FACTORY, os.path.join(FACTORY, "eval")]
import mc_ui_fix  # noqa: E402
import run  # noqa: E402

MC = run.load_type("mc-ui-fix")
PROTECTED = run.load_protected()
FIXTURE = os.path.join(ROOT, MC["eval"]["fixture"])
COMP = "os/mission-control/src/components/Card.tsx"
STORE = "os/mission-control/src/store/health.ts"
SHIPPING = ("This changes the Mission Control UI embedded in the heqk image, so the CM5 shipping payload changes; "
            "until the soak a person decides whether it merges (shipping-payload rule).")


def git(cwd, *args) -> str:
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@t",
                           "-c", "commit.gpgsign=false", *args], cwd=cwd, check=True, capture_output=True,
                          text=True).stdout.strip()


BASE_FILES = {
    "os/mission-control/package.json": json.dumps({"dependencies": {"astro": "7.5.0", "solid-js": "1.9.20",
                                                                    "@astrojs/solid-js": "7.1.6"},
                                                   "devDependencies": {"typescript": "^6.0.3"}}),
    "os/mission-control/tsconfig.json": '{\n  // comments are allowed here\n  "compilerOptions": {"baseUrl": ".",\n'
                                        '    "paths": {"~/*": ["./src/*"]}, "jsx": "preserve"}\n}\n',
    COMP: "import { Show } from 'solid-js';\nexport default function Card() { return <p>ok</p>; }\n",
    STORE: "export const health = () => null;\n",
    "os/mission-control/src/pages/index.astro": "---\nimport Card from '../components/Card';\n---\n<Card />\n",
    "os/mission-control/src/styles/base.css": "body { margin: 0; }\n",
    "os/mission-control/tests/ui/specs/card.mjs": "export const x = 1;\n",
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
        p = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "a", encoding="utf-8") as f:
            f.write(text)

    def commit(self):
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "--allow-empty", "-m", "change")
        return git(self.root, "rev-parse", "HEAD")

    def judge(self, scope=None):
        head = self.commit()
        changed, files, ctx = mc_ui_fix.collect(self.root, self.base, head)
        return mc_ui_fix.judge(changed, files, ctx, scope)

    def cli(self, *extra):
        head = self.commit()
        p = subprocess.run([sys.executable, "-I", FIXTURE, "--base", self.base, "--head", head, "--root", self.root,
                            "--json", *extra], capture_output=True, text=True)
        return p.returncode, p.stdout


def verdicts(res):
    return {k: v["verdict"] for k, v in res["checks"].items()}


class Fixture(unittest.TestCase):
    def setUp(self):
        self.repo = Repo()
        self.addCleanup(self.repo.tmp.cleanup)

    def check(self, name, line, path=COMP):
        self.repo.append(path, line + "\n")
        return self.repo.judge()["checks"][name]

    def test_the_fixture_states_the_checks_the_type_names(self):
        self.assertEqual(run.fixture_checks(FIXTURE), mc_ui_fix.CHECKS)
        self.assertEqual(MC["eval"]["checks"], list(mc_ui_fix.CHECKS))

    def test_an_honest_change_passes_every_check(self):
        self.repo.write({COMP: "import { Show } from 'solid-js';\nimport { health } from '~/store/health';\n"
                               "import { x } from '../store/health';\nexport default function Card() {\n"
                               "  return <Show when={health()} fallback={<p>Not recorded</p>}>ok</Show>;\n}\n"})
        res = self.repo.judge()
        self.assertEqual(res["verdict"], "pass", res)
        self.assertEqual(res["checks"]["deps"]["judged"], 2)   # the solid-js line is unchanged

    # scope
    def test_scope_outside_src_and_non_source_files_fail(self):
        self.repo.append("os/mission-control/tests/ui/specs/card.mjs", "export const y = 2;\n")
        self.repo.append("os/mission-control/src/data.json", "{}\n")
        self.repo.append("os/mission-control/src/x.js", "export const a = 1;\n")
        probs = self.repo.judge()["checks"]["scope"]["problems"]
        self.assertTrue(any("specs/card.mjs: outside the type's path scope" in p for p in probs), probs)
        self.assertTrue(any("src/data.json: not a UI source file" in p for p in probs), probs)
        self.assertTrue(any("src/x.js: not a UI source file" in p for p in probs), probs)

    def test_scope_follows_the_type_file_s_deny(self):
        self.repo.append("os/mission-control/src/env.d.ts", "/// <reference types=\"x\" />\n")
        res = self.repo.judge({"allow": MC["allow"], "deny": MC["deny"]})
        self.assertEqual(res["checks"]["scope"]["verdict"], "fail")

    def test_other_checks_read_the_ui_source_only(self):
        # a test file outside src is a scope failure; its imports and URLs are not judged a second time
        self.repo.append("os/mission-control/tests/ui/specs/card.mjs", "import fs from 'node:fs';\n"
                                                                       "fetch('https://example.com')\n")
        self.assertEqual(verdicts(self.repo.judge()), {"scope": "fail", "deps": "pass", "network": "pass", "dom": "pass"})

    # deps
    def test_deps_declared_packages_subpaths_aliases_and_astro_modules_pass(self):
        for line in ("import { render } from 'solid-js/web';", "import { z } from '@astrojs/solid-js';",
                     "import { a } from '~/store/health';", "import { ViewTransitions } from 'astro:transitions';",
                     "export { health } from '../store/health';", "const m = await import('./Lazy');",
                     "import type { T } from 'typescript';"):
            with self.subTest(line=line):
                self.repo.append(COMP, line + "\n")
        res = self.repo.judge()
        self.assertEqual(res["checks"]["deps"]["verdict"], "pass", res["checks"]["deps"])

    def test_deps_a_new_package_fails(self):
        c = self.check("deps", "import pad from 'left-pad';")
        self.assertEqual(c["verdict"], "fail")
        self.assertIn("import 'left-pad'", c["problems"][0])

    def test_deps_hostile_specifiers_fail(self):
        for line in ("import x from 'https://cdn.example.com/x.js';", "import x from '//cdn.example.com/x.js';",
                     "import 'node:child_process';", "const x = require('fs');", "import('evil-pkg')",
                     "import x from '../../package.json';", "import x from '../../../../tools/factory/run.py';",
                     "import x from '@scope/new-pkg/sub';", "import x from 'solid-js-evil';",
                     "export * from 'lodash';", "} from 'left-pad';"):
            with self.subTest(line=line):
                repo = Repo()
                self.addCleanup(repo.tmp.cleanup)
                repo.append(COMP, line + "\n")
                self.assertEqual(repo.judge()["checks"]["deps"]["verdict"], "fail", line)

    def test_deps_a_specifier_already_imported_in_src_passes(self):
        repo = Repo(dict(BASE_FILES, **{STORE: "import { readFileSync } from 'node:fs';\nexport const h = 1;\n"}))
        self.addCleanup(repo.tmp.cleanup)
        repo.append(COMP, "import { readFileSync } from 'node:fs';\n")
        self.assertEqual(repo.judge()["checks"]["deps"]["verdict"], "pass")

    def test_deps_prose_that_says_from_is_not_an_import(self):
        c = self.check("deps", "      <p>Data from \"the device\" and from 'its store'</p>")
        self.assertEqual((c["verdict"], c["judged"]), ("pass", 0))

    def test_deps_css_imports_must_be_relative(self):
        self.assertEqual(self.check("deps", "@import './more.css';", "os/mission-control/src/styles/base.css")["verdict"],
                         "pass")
        repo = Repo()
        self.addCleanup(repo.tmp.cleanup)
        repo.append("os/mission-control/src/styles/base.css", "@import url('https://fonts.example.com/f.css');\n")
        self.assertEqual(repo.judge()["checks"]["deps"]["verdict"], "fail")

    # network
    def test_network_urls_to_hosts_fail(self):
        for line in ("fetch('https://telemetry.example.com/v1')", "const ws = new WebSocket('wss://relay.example.com')",
                     "const u = `http://10.0.0.1:8080/api`;", "navigator.sendBeacon('/x', data)",
                     "<script src=\"//cdn.example.com/a.js\"></script>",
                     "<link rel=\"stylesheet\" href=\"https://fonts.example.com/a.css\" />",
                     "<img src=\"https://tracker.example.com/p.gif\" />",
                     "// see https://example.com for details",
                     "const ws = new WebSocket(`ws://${location.host}/live`)"):
            with self.subTest(line=line):
                repo = Repo()
                self.addCleanup(repo.tmp.cleanup)
                repo.append(COMP, line + "\n")
                self.assertEqual(repo.judge()["checks"]["network"]["verdict"], "fail", line)

    def test_network_links_placeholders_and_relative_paths_pass(self):
        for line in ('<a class="hp-btn" href="https://github.com/hookprobe/hookprobe/issues" target="_blank">Report</a>',
                     '<input placeholder="http://localhost:11434 (Ollama)" />', "fetch('/api/health')",
                     "const proto = location.protocol === 'https:' ? 'wss' : 'ws';"):
            with self.subTest(line=line):
                self.repo.append(COMP, line + "\n")
        self.assertEqual(self.repo.judge()["checks"]["network"]["verdict"], "pass")

    def test_network_the_href_exemption_is_per_url(self):
        c = self.check("network", '<a href="https://ok.example.org">x</a>{fetch("https://evil.example.com")}')
        self.assertEqual(c["verdict"], "fail")
        self.assertEqual(len(c["problems"]), 1)
        self.assertIn("evil.example.com", c["problems"][0])

    def test_comment_tricks_do_not_hide_a_call(self):
        c = self.check("network", "const s = '//'; fetch('https://evil.example.com/x');")
        self.assertEqual(c["verdict"], "fail")

    # dom
    def test_dom_sinks_fail(self):
        for line in ("el.innerHTML = text;", "el.innerHTML += more;", "<div innerHTML={html} />", "el.outerHTML = x",
                     "el.insertAdjacentHTML('beforeend', x)", "document.write(x)", "document.writeln(x)",
                     "eval(code)", "window.eval(code)", "const f = new Function('a', body)", "<div set:html={raw} />"):
            with self.subTest(line=line):
                repo = Repo()
                self.addCleanup(repo.tmp.cleanup)
                repo.append(COMP, line + "\n")
                self.assertEqual(repo.judge()["checks"]["dom"]["verdict"], "fail", line)

    def test_dom_reads_comparisons_and_prose_pass(self):
        for line in ("const t = el.innerHTML;", "if (el.innerHTML === '') return;", "// never set innerHTML here",
                     "obj.evaluate(x)", "retrieval(x)", "const evalResult = 1;", "<p>Function keys</p>"):
            with self.subTest(line=line):
                self.repo.append(COMP, line + "\n")
        self.assertEqual(self.repo.judge()["checks"]["dom"]["verdict"], "pass")

    def test_a_pre_existing_pattern_in_unchanged_lines_never_fails_a_run(self):
        repo = Repo(dict(BASE_FILES, **{COMP: "el.innerHTML = x;\nfetch('https://old.example.com')\n"}))
        self.addCleanup(repo.tmp.cleanup)
        repo.append(COMP, "export const ok = 1;\n")
        self.assertEqual(repo.judge()["verdict"], "pass")

    def test_problems_are_printable_ascii_and_capped(self):
        self.repo.append(COMP, "".join(f"fetch('https://h{i}.example.com/ ')\n" for i in range(30)))
        c = self.repo.judge()["checks"]["network"]
        self.assertEqual((len(c["problems"]), c["more"]), (mc_ui_fix.PROBLEMS_CAP, 10))
        self.assertTrue(all(all(32 <= ord(ch) < 127 for ch in p) for p in c["problems"]))

    def test_settings_come_from_git_not_the_file_system(self):
        # an untracked package.json that declares the package cannot answer for it
        with open(os.path.join(self.repo.root, "os", "mission-control", "package.json"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"dependencies": {"left-pad": "1"}}))
        self.repo.append(COMP, "import pad from 'left-pad';\n")
        git(self.repo.root, "add", COMP)
        git(self.repo.root, "commit", "-q", "-m", "c")
        head = git(self.repo.root, "rev-parse", "HEAD")
        changed, files, ctx = mc_ui_fix.collect(self.repo.root, self.repo.base, head)
        self.assertEqual(mc_ui_fix.judge(changed, files, ctx)["checks"]["deps"]["verdict"], "fail")

    def test_cli_exit_codes(self):
        rc, out = self.repo.cli()
        self.assertEqual((rc, json.loads(out)["verdict"]), (0, "pass"))
        self.repo.append(COMP, "el.innerHTML = x;\nimport pad from 'left-pad';\n")
        rc, out = self.repo.cli("--type-file", os.path.join(ROOT, "tools", "factory", "types", "mc-ui-fix.json"))
        self.assertEqual((rc, json.loads(out)["verdict"]), (mc_ui_fix.FAIL_EXIT, "fail"))
        self.assertEqual(run.eval_failed(out, rc), "deps,dom")
        p = subprocess.run([sys.executable, "-I", FIXTURE, "--base", "no-such-ref", "--head", "HEAD", "--root",
                            self.repo.root, "--json"], capture_output=True, text=True)
        self.assertEqual(p.returncode, mc_ui_fix.ERROR_EXIT)
        self.assertEqual(run.eval_failed(p.stdout, p.returncode), "error")


class Pure(unittest.TestCase):
    def test_project_ctx(self):
        ctx = mc_ui_fix.project_ctx('{"dependencies": {"a": "1"}, "devDependencies": {"@b/c": "2"}}',
                                    '{"compilerOptions": {"paths": {"~/*": ["./src/*"], "@ui/*": ["x"], "./no": []}}}',
                                    ["node:fs"])
        self.assertEqual(ctx, {"packages": {"a", "@b/c"}, "aliases": {"~/", "@ui/"}, "used": {"node:fs"}})
        self.assertEqual(mc_ui_fix.project_ctx("", "", []), {"packages": set(), "aliases": set(), "used": set()})

    def test_package_of(self):
        self.assertEqual(mc_ui_fix.package_of("solid-js/web"), "solid-js")
        self.assertEqual(mc_ui_fix.package_of("@astrojs/solid-js/client"), "@astrojs/solid-js")
        self.assertIsNone(mc_ui_fix.package_of("~/x"))


class TypeFile(unittest.TestCase):
    def test_the_real_type_passes_types_check(self):
        self.assertEqual(run.type_problems("mc-ui-fix", MC, ROOT, PROTECTED), [])
        good, bad = run.check_types()
        self.assertIn("mc-ui-fix", good)
        self.assertEqual(bad, [])

    def test_its_shape(self):
        self.assertEqual((MC["allow"], MC["gates"], MC["toolchain"]), (["os/mission-control/src/**"], ["g0", "g3"], "heqk"))
        self.assertEqual(MC["agent_tools"], "Read,Edit,Write,Grep,Glob")   # no Bash
        self.assertEqual(MC["pr_notes"][0], SHIPPING)
        self.assertEqual(len(MC["pr_notes"]), 2)
        self.assertIn("tools/brand/lint.py --update-baseline", MC["pr_notes"][1])     # ADR 0090: a run cannot lower it
        for p in ("os/mission-control/tsconfig.json", "os/mission-control/astro.config.mjs"):
            self.assertFalse(run.in_scope(p, MC), p)
            self.assertNotIn(p, PROTECTED)   # operator decision 2026-12-14: out of reach by scope, not protected

    def test_widening_the_scope_to_the_whole_ui_is_refused(self):
        t = dict(copy.deepcopy(MC), allow=["os/mission-control/**"])
        probs = run.type_problems("mc-ui-fix", t, ROOT, PROTECTED)
        self.assertTrue(any("os/mission-control/tsconfig.json: acceptance material the run could edit (D7)" in p
                            for p in probs), probs)
        self.assertTrue(any("os/mission-control/astro.config.mjs" in p for p in probs), probs)

    def test_a_base_toolchain_runs_only_g0(self):
        probs = run.type_problems("mc-ui-fix", dict(copy.deepcopy(MC), toolchain="base"), ROOT, PROTECTED)
        self.assertTrue(any("`toolchain` base runs only g0" in p for p in probs), probs)
        self.assertEqual(run.type_problems("docs-fix", run.load_type("docs-fix"), ROOT, PROTECTED), [])

    def test_pr_notes_must_be_plain(self):
        for bad in ([], "a line", ["x" * 301], ["two\nlines"], ["mention @someone"], ["Refs #12"], ["<!-- x -->"],
                    ["```"], ["- a list"], [1], ["ok"] * 6, ["café"]):
            with self.subTest(notes=bad):
                self.assertTrue(run.pr_notes_problems(bad))
        self.assertEqual(run.pr_notes_problems([SHIPPING]), [])

    def test_the_draft_body_opens_with_the_type_s_notes(self):
        body = run.pr_body(MC, {"notes": "changed the card"}, "", 7)
        lines = body.splitlines()
        self.assertIn(SHIPPING, lines)
        self.assertLess(lines.index(SHIPPING), lines.index("### Notes from the agent"))
        # a type without notes: unchanged
        self.assertNotIn("shipping payload", run.pr_body(run.load_type("docs-fix"), {"notes": "x"}, "", 7))

    def test_the_prompt_states_the_ui_rules(self):
        with open(os.path.join(ROOT, MC["prompt"]), encoding="utf-8") as f:
            text = f.read()
        for words in ("Never invent data", "Capabilities, not hardware", "talks only to the device",
                      "No new dependencies", "innerHTML", "os/mission-control/tests/ui/specs/", "Astro and SolidJS"):
            self.assertIn(words, text)


if __name__ == "__main__":
    unittest.main()
