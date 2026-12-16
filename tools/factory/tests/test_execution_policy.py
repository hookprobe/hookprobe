# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""VAE v1 M6: the kill switch (vars.FACTORY_AGENTS) and docs/factory/execution-policy.md.

The switch: read by the claims that could start a model (factory.yml claim, autoheal.yml triage), by no CI
workflow, and `off` stops a factory claim before any API call. The policy: every `file:line` it names exists and
every drill it names is a drill scenario. No test here starts a model or opens a connection."""
import glob
import json
import os
import re
import sys
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path.insert(0, FACTORY)
import run  # noqa: E402

POLICY = os.path.join(ROOT, "docs", "factory", "execution-policy.md")
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")
# The workflows that start a model, and the one job of each that reads the switch.
MODEL_WORKFLOWS = {"factory.yml": "claim", "autoheal.yml": "triage", "factory-probe.yml": "gate"}
CI_WORKFLOWS = ("ci.yml", "build-heqk.yml", "nightly.yml", "arm-gates.yml", "metal.yml", "release.yml")


class GhMustNotBeCalled:
    def __init__(self):
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        raise AssertionError(f"gh was called with the kill switch off: {args}")


def event():
    return {"action": "labeled", "label": {"name": "factory:docs-fix"}, "sender": {"login": "maintainer"},
            "issue": {"number": 7, "state": "open", "title": "t", "body": "b"}}


def jobs_of(text: str) -> dict:
    """job id -> its text, by indentation (stdlib only: no YAML parser)."""
    body = text[text.index("\njobs:\n") + len("\njobs:\n"):]
    out, cur = {}, None
    for line in body.splitlines():
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            cur = m.group(1)
            out[cur] = ""
        elif cur:
            out[cur] += line + "\n"
    return out


class KillSwitch(unittest.TestCase):
    def test_values(self):
        for v in (None, "", "on", " ON ", "On"):
            self.assertEqual(run.kill_switch({} if v is None else {"FACTORY_AGENTS": v}), "", v)
        self.assertEqual(run.kill_switch({"FACTORY_AGENTS": "off"}), "kill switch: FACTORY_AGENTS=off")
        self.assertEqual(run.kill_switch({"FACTORY_AGENTS": " OFF"}), "kill switch: FACTORY_AGENTS=off")
        for v in ("0", "false", "no", "of"):   # fail closed: a mistyped switch is not an open one
            self.assertIn("neither on nor off", run.kill_switch({"FACTORY_AGENTS": v}), v)

    def test_off_stops_the_claim_before_any_api_call(self):
        gh, facts = GhMustNotBeCalled(), {}
        res = run.claim(event(), "o/r", "", gh, env={"FACTORY_AGENTS": "off"}, facts=facts)
        self.assertEqual((res["proceed"], res["state"], res["type"], res["issue"]), ("false", "blocked", "docs-fix", "7"))
        self.assertTrue(res["reason"].startswith("kill switch: FACTORY_AGENTS=off"), res["reason"])
        self.assertEqual(facts["stopped_at"], "kill_switch")
        self.assertNotIn("budget", facts)
        self.assertEqual(gh.calls, [])

    def test_a_label_that_is_not_a_type_still_says_nothing(self):
        ev = dict(event(), label={"name": "bug"})
        self.assertEqual(run.claim(ev, "o/r", "", GhMustNotBeCalled(), env={"FACTORY_AGENTS": "off"})["type"], "")

    def test_the_trace_records_the_stop(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            path = os.path.join(t, "claim.jsonl")
            facts = {}
            res = run.claim(event(), "o/r", "", GhMustNotBeCalled(), env={"FACTORY_AGENTS": "off"}, facts=facts)
            run.trace_claim(run.job_trace(path, "claim", res["type"], res["issue"]), event(), res, facts)
            with open(path) as f:
                evs = [json.loads(ln) for ln in f if ln.strip()]
        names = [e["op"]["name"] for e in evs]
        self.assertIn("run.blocked", names)
        self.assertNotIn("model.request", names)
        self.assertNotIn("budget.checked", names)
        blocked = next(e for e in evs if e["op"]["name"] == "run.blocked")
        self.assertEqual(blocked["attrs"]["stopped_at"], "kill_switch")
        self.assertIn("FACTORY_AGENTS=off", blocked["attrs"]["reason"])


class Workflows(unittest.TestCase):
    def test_only_the_model_claims_read_the_switch(self):
        for path in sorted(glob.glob(os.path.join(WORKFLOWS, "*.yml"))):
            name = os.path.basename(path)
            with open(path, encoding="utf-8") as f:
                text = f.read()
            readers = {j for j, body in jobs_of(text).items() if "FACTORY_AGENTS" in body}
            self.assertEqual(readers, {MODEL_WORKFLOWS[name]} if name in MODEL_WORKFLOWS else set(), name)
            if name in MODEL_WORKFLOWS:
                self.assertEqual(text.count("FACTORY_AGENTS: ${{ vars.FACTORY_AGENTS }}"), 1, name)
        for name in CI_WORKFLOWS:
            self.assertTrue(os.path.exists(os.path.join(WORKFLOWS, name)), name)

    def test_every_workflow_that_holds_a_model_credential_reads_the_switch(self):
        for path in sorted(glob.glob(os.path.join(WORKFLOWS, "*.yml"))):
            with open(path, encoding="utf-8") as f:
                text = f.read()
            if "secrets.ANTHROPIC_API_KEY" in text or "secrets.FACTORY_GATEWAY_TOKEN" in text:
                self.assertIn(os.path.basename(path), MODEL_WORKFLOWS)


class Policy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(POLICY, encoding="utf-8") as f:
            cls.text = f.read()
        cls.rows = [ln for ln in cls.text.splitlines() if ln.startswith("| ") and not ln.startswith("| Limit")
                    and not ln.startswith("|---")]

    def test_every_row_has_its_columns(self):
        self.assertGreaterEqual(len(self.rows), 14)
        for ln in self.rows:
            cells = [c.strip() for c in ln.strip("|").split(" | ")]
            self.assertEqual(len(cells), 5, ln[:80])
            self.assertTrue(cells[1], ln[:80])
        limits = " ".join(ln.split(" | ")[0] for ln in self.rows).lower()
        for must in ("kill switch", "wall time", "model turns", "tool calls", "spend per run", "spend per day",
                     "spend per month", "retries", "concurrency", "patch files and size", "permitted paths",
                     "cancellation", "no silent restart"):
            self.assertIn(must, limits)

    def test_every_enforced_in_path_exists(self):
        refs = 0
        for ln in self.rows:
            enforced = ln.strip("|").split(" | ")[2]
            last = None
            for tok in re.findall(r"`([^`]+)`", enforced):
                m = re.fullmatch(r"((?:\.github|tools|docs)/[\w./-]+)(?::(\d+))?", tok)
                if m:
                    last, line = m.group(1), m.group(2)
                    self.assertTrue(os.path.isfile(os.path.join(ROOT, last)), last)
                elif re.fullmatch(r":\d+", tok):   # `:N` shorthand: another line of the file named just before it
                    self.assertIsNotNone(last, ln[:80])
                    line = tok[1:]
                else:
                    continue
                if line:
                    refs += 1
                    with open(os.path.join(ROOT, last), encoding="utf-8") as f:
                        self.assertLessEqual(int(line), len(f.read().splitlines()), f"{last}:{line}")
            # a row with no path is a gap and says so
            if "`" not in enforced:
                self.assertIn("**Gap**", ln)
        self.assertGreaterEqual(refs, 20)

    def test_the_named_symbols_exist_where_they_are_named(self):
        for path, line, sym in re.findall(r"`((?:\.github|tools)/[\w./-]+):(\d+)` \(`([\w.-]+)`", self.text):
            with open(os.path.join(ROOT, path), encoding="utf-8") as f:
                self.assertIn(sym, f.read(), f"{path}: {sym}")

    def test_every_named_drill_exists(self):
        import drill
        sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
        import trace_drill
        named = re.findall(r"`drill: ([\w-]+)`", self.text)
        self.assertIn("blocked-kill-switch", named)
        for n in named:
            self.assertIn(n, drill.SCENARIOS, n)
        for n in re.findall(r"`heal drill: ([\w-]+)`", self.text):
            self.assertIn(n, trace_drill.SCENARIOS, n)
        self.assertIn("the claim is not given the kill switch", drill.MUTATIONS)

    def test_the_values_are_the_codes(self):
        t = self.text
        self.assertIn(f"default {run.DEFAULT_MAX_RUNS})", t)
        self.assertIn(f"default {run.DEFAULT_BUDGET_USD}, at most {int(run.MAX_BUDGET_USD)}", t)
        self.assertIn(f"default {run.DEFAULT_REVIEW_BUDGET_USD}, at most {int(run.MAX_REVIEW_BUDGET_USD)}", t)
        self.assertIn(f"default {int(run.DEFAULT_MAX_USD_PER_MONTH)}, at most {int(run.MAX_USD_PER_MONTH)}", t)
        self.assertIn(f"(the reviewer {run.REVIEW_TIMEOUT} s)", t)
        self.assertIn(f"at most {run.REVIEW_DIFF_CAP} characters", t)
        for name in ("docs-fix", "cleanup", "mc-ui-fix"):
            ty = run.load_type(name)
            self.assertIn(f"{name} {ty['max_turns']}", t)
            self.assertIn(f"{name} {ty['max_tool_calls']}", t)


if __name__ == "__main__":
    unittest.main()
