# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0084 Amendment A4: the `mc-ui-feature` type, the backlog's checker and the planner (tools/factory/plan.py,
.github/workflows/factory-plan.yml). gh is a stand-in throughout: nothing here reaches GitHub, and no model starts."""
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path.insert(0, FACTORY)
import plan  # noqa: E402
import readiness  # noqa: E402
import run  # noqa: E402

REPO = "o/r"
UI = "os/mission-control/src/"
TREE = {
    "docs/design/heqk-parity-gaps.md": "# Gaps\n| # | Gap |\n|---|---|\n| **G32** | x |\n",
    "docs/adr/0055-owner.md": "# ADR\n## Decision\n",
    plan.HTTP_RS: 'match p {\n "/api/devices" => a,\n #[cfg(feature = "bench")] "/api/graph" => b,\n #[cfg(feature = "neuro")]\n "/api/neuro" => c,\n}',
    plan.SHIPPING: "# comment, bench\nhboot,neuro\n",
    "os/kernel/kernel/src/mcstate.rs": 'write!(out, ",\\"policy\\":\\"{}\\"", p); opt(out, "vendor", v);',
    UI + "a.tsx": "x", UI + "env.d.ts": "x",
}
TYPE = run.load_type("mc-ui-feature")
PROTECTED = run.load_protected()


def item(id_="one", **kw):
    return dict({"id": id_, "state": "ready", "type": "mc-ui-feature", "title": "Show it",
                 "source": {"file": "docs/design/heqk-parity-gaps.md", "ref": "G32"}, "after": [], "build": "Build it.",
                 "accept": ["It shows.", "Absent is not zero."], "paths": [UI + "a.tsx", UI + "new.tsx"],
                 "api": [{"path": "/api/devices", "file": "os/kernel/kernel/src/mcstate.rs", "keys": ["policy", "vendor"]}]}, **kw)


def hold(id_="held", **kw):
    return dict({"id": id_, "state": "hold", "title": "Later", "source": {"file": "docs/adr/0055-owner.md", "ref": "Decision"},
                 "owner": "kernel", "reason": "Needs the kernel."}, **kw)


def problems(*items):
    return plan.backlog_problems({"schema": 1, "items": list(items)}, {"mc-ui-feature": TYPE}, PROTECTED, TREE.get,
                                 lambda d: d + "/" == UI)


class Type(unittest.TestCase):
    def test_the_type(self):
        fix = run.load_type("mc-ui-fix")
        for k in ("allow", "deny", "gates", "toolchain", "agent_tools", "eval"):
            self.assertEqual(TYPE[k], fix[k], k)
        self.assertNotIn("auto_merge", TYPE)     # a new feature is always a draft that a person looks at
        self.assertGreater(TYPE["limits"]["max_lines"], fix["limits"]["max_lines"])
        self.assertLess(TYPE["limits"]["max_lines"], run.GUARD_MAX_LINES)
        self.assertLess(TYPE["limits"]["max_files"], run.GUARD_MAX_FILES)
        self.assertIn("CM5 shipping payload changes", TYPE["pr_notes"][0])

    def test_readiness_knows_every_type_and_its_real_fixture(self):
        good, bad = run.check_types()
        self.assertEqual((bad, set(good) | {"heal"}), ([], set(readiness.TASK_TYPES)))
        ev = type("Ev", (), {"types_dir": run.TYPES_DIR, "eval_dir": os.path.join(FACTORY, "eval")})
        for name, t in good.items():
            self.assertEqual(readiness.type_files(ev, name)[1], os.path.join(ROOT, t["eval"]["fixture"]), name)


class Backlog(unittest.TestCase):
    def test_the_real_backlog(self):
        doc, bad = plan.load()
        self.assertEqual(bad, [])
        self.assertTrue(any(i["state"] == "ready" for i in doc["items"]))

    def test_a_good_backlog(self):
        self.assertEqual(problems(item(), item("two", after=["one"]), hold()), [])

    def test_what_is_refused(self):
        api = item()["api"][0]
        for bad, why in (
                (item(source={"file": "docs/design/heqk-parity-gaps.md", "ref": "G99"}), "no heading or table row"),
                (item(source={"file": "docs/adr/0001-gone.md", "ref": "x"}), "does not exist"),
                (item(source={"file": "README.md", "ref": "x"}), "is not a gap register"),
                (item(type="docs-fix"), "not a feature type"),
                (item(paths=["os/kernel/kernel/src/http.rs"]), "outside the scope"),
                (item(paths=[UI + "env.d.ts"]), "outside the scope"),
                (item(paths=[UI + "../x.ts"]), "not a repository path"),
                (item(paths=[UI + "nowhere/x.ts"]), "directory that does not exist"),
                (item(paths=[UI + f"n{i}.ts" for i in range(9)]), "at most 8"),
                (item(accept=["one"]), "2 to 8"),
                (item(build="ping @someone"), "may not hold"),
                (item(build="x --> <!-- factory-backlog two -->"), "may not hold"),
                (item(api=[]), "must name the device API"),
                (item(api=[dict(api, path="/api/none")]), "serves no /api/none"),
                (item(api=[dict(api, path="/api/graph")]), "only in builds with the feature 'bench'"),
                (item(api=[dict(api, keys=["made_up"])]), "writes no key 'made_up'"),
                (item(state="done"), "ready or hold"),
                (dict(item(), note="x"), "exactly the keys"),
                (hold(reason=""), "`reason` must be")):
            got = problems(bad)
            self.assertTrue(any(why in g for g in got), (why, got))
        self.assertEqual(problems(item(api=[dict(api, path="/api/neuro")])), [])      # a shipping feature is served

    def test_ids_and_dependencies(self):
        self.assertIn("used twice", problems(item(), item())[0])
        self.assertIn("not in the backlog", problems(item(after=["gone"]))[0])
        self.assertIn("on hold", problems(item(after=["held"]), hold())[0])
        self.assertIn("circle", problems(item(after=["two"]), item("two", after=["one"]))[0])
        self.assertIn("circle", problems(item(after=["one"]))[0])

    def test_a_protected_path_is_refused_inside_the_scope_too(self):
        wide = dict(TYPE, allow=["os/mission-control/**"], deny=[])
        got = plan.item_problems(item(paths=["os/mission-control/tests/unit/x.test.ts"]), {"mc-ui-feature": wide},
                                 PROTECTED, TREE.get, lambda d: True)
        self.assertTrue(any("protected path" in g for g in got), got)

    def test_the_issue_declares_its_files_and_carries_the_mark(self):
        it = next(i for i in plan.load()[0]["items"] if i["id"] == "device-health-page")
        body = plan.issue_body(it, TYPE["limits"]["max_lines"])
        self.assertEqual(plan.MARKER_RX.match(body).group(1), it["id"])
        got = run.declared_paths(plan.issue_title(it), body, run.tracked_files(), TYPE)["paths"]
        self.assertEqual(set(got), {p for p in it["paths"] if os.path.exists(os.path.join(ROOT, p))})


class Gh:
    """GitHub for the planner: issues with a mark, their merged pull requests, and what a write did."""

    def __init__(self, issues=(), merged=None, heads=(), broken=None, label_fails=False):
        self.issues, self.merged, self.heads = list(issues), merged or {}, list(heads)
        self.broken, self.label_fails, self.writes, self.closed = broken, label_fails, [], []

    def __call__(self, *a):
        q = " ".join(a)
        if self.broken and self.broken in q:
            raise RuntimeError("HTTP 502")
        if a[:2] == ("issue", "create"):
            with open(a[a.index("--body-file") + 1], encoding="utf-8") as f:
                self.writes.append(("create", a[a.index("--title") + 1], f.read()))
            return f"https://github.com/{REPO}/issues/77\n"
        if a[:2] == ("issue", "edit"):
            if self.label_fails:
                raise RuntimeError("HTTP 403")
            self.writes.append(("label", a[2], a[a.index("--add-label") + 1]))
            return ""
        if a[:2] == ("issue", "close"):
            self.closed.append((a[2], a[a.index("--reason") + 1], a[a.index("--comment") + 1]))
            return ""
        assert a[0] == "api" and "-X" not in a and "--method" not in a, a
        if "/issues?state=all" in q:
            return "\n".join(json.dumps(i) for i in self.issues)
        if m := re.search(r"/issues/(\d+)/timeline", q):
            return "\n".join(json.dumps({"number": n, "repo": r}) for n, r, _, _ in self.merged.get(int(m.group(1)), []))
        if m := re.search(r"/pulls/(\d+)$", q):
            return next(json.dumps({"head": {"ref": ref, "repo": {"full_name": own}}})
                        for v in self.merged.values() for n, _, ref, own in v if n == int(m.group(1)))
        if "/pulls?state=open" in q:
            return "\n".join(json.dumps({"number": n, "ref": r, "repo": REPO}) for n, r in self.heads)
        if q.endswith("api user"):
            return '{"login": "owner"}'
        if "/labels/" in q:
            return "{}"
        raise AssertionError(q)


def issue(id_, n, state="open", reason=None, login=run.BOT_LOGIN):
    return {"number": n, "state": state, "reason": reason, "login": login, "head": plan.MARKER.format(id_) + "\nx"}


def merged(pr, n, repo=REPO, ref=None, own=REPO):
    return {n: [(pr, repo, ref or f"factory/mc-ui-feature-{n}-1-1", own)]}


DOC = {"schema": 1, "items": [item(), item("two", after=["one"]), item("three"), hold()]}
ON = {"FACTORY_FEATURES": "on", "FACTORY_LABEL_TOKEN": "t"}


class Planner(unittest.TestCase):
    def setUp(self):
        self.asked, self.refusal, self.real = [], "", plan.would_refuse
        plan.would_refuse = lambda *a, **k: self.asked.append(a) or self.refusal
        self.addCleanup(setattr, plan, "would_refuse", self.real)

    def go(self, gh, env=None, file=True):
        said = []
        rc = plan.plan(REPO, copy.deepcopy(DOC), ON if env is None else env, file, gh, gh, said.append)
        return rc, "\n".join(said)

    def filed(self, gh):
        return [plan.MARKER_RX.match(w[2]).group(1) for w in gh.writes if w[0] == "create"]

    def test_the_first_item_is_filed_and_labelled(self):
        gh = Gh()
        rc, said = self.go(gh)
        self.assertEqual((rc, self.filed(gh), gh.writes[1]), (0, ["one"], ("label", "77", "factory:mc-ui-feature")))

    def test_nothing_is_written_unless_the_switch_is_exactly_on(self):
        for env in ({}, dict(ON, FACTORY_FEATURES=""), dict(ON, FACTORY_FEATURES="true"), dict(ON, FACTORY_FEATURES="ON")):
            gh = Gh()
            rc, said = self.go(gh, env)
            self.assertEqual((rc, gh.writes), (0, []), env)
            self.assertIn("would file (dry run)", said)
        gh = Gh()
        self.go(gh, file=False)
        self.assertEqual(gh.writes, [])

    def test_the_kill_switch_comes_before_any_call(self):
        def never(*a):
            raise AssertionError(a)
        for v in ("off", "maybe"):
            rc = plan.plan(REPO, DOC, dict(ON, FACTORY_AGENTS=v), True, never, never, lambda s: None)
            self.assertEqual(rc, 0)

    def test_no_label_token_files_nothing(self):
        gh = Gh()
        self.assertEqual((self.go(gh, {"FACTORY_FEATURES": "on"})[0], gh.writes), (1, []))

    def test_one_feature_at_a_time(self):
        gh = Gh([issue("three", 5)])
        rc, said = self.go(gh)
        self.assertEqual((rc, gh.writes), (0, []))
        self.assertIn("three is in flight (issue #5)", said)
        gh = Gh(heads=[(9, "factory/mc-ui-feature-4-1-1")])
        self.assertIn("pull request #9", self.go(gh)[1])
        self.assertEqual(gh.writes, [])
        gh = Gh(heads=[(9, "factory/mc-ui-fix-4-1-1"), (8, "autofix/x")])        # a fix is not a feature
        self.go(gh)
        self.assertEqual(self.filed(gh), ["one"])

    def test_a_dependency_is_done_when_its_pull_request_is_merged(self):
        # a draft says `Refs #N`, so the issue may still be open after the merge
        for i in (issue("one", 5), issue("one", 5, "closed", "completed"), issue("one", 5, "closed", "not_planned")):
            gh = Gh([i], merged(6, 5))
            self.go(gh)
            self.assertEqual(self.filed(gh), ["two"], i)
        # built by hand: closed as completed, and a merged pull request of any name mentions it
        gh = Gh([issue("one", 5, "closed", "completed")], merged(6, 5, ref="ui/by-hand"))
        self.go(gh)
        self.assertEqual(self.filed(gh), ["two"])

    def test_the_issue_of_a_merged_feature_is_closed(self):
        gh = Gh([issue("one", 5)], merged(6, 5))
        rc, said = self.go(gh)
        self.assertEqual((rc, gh.closed, self.filed(gh)), (0, [("5", "completed", "Built in #6, merged.")], ["two"]))
        # nothing is closed: a dry run, one that is closed already, one in flight, one that somebody else's branch names
        for gh, file in ((Gh([issue("one", 5)], merged(6, 5)), False), (Gh([issue("one", 5, "closed", "completed")], merged(6, 5)), True),
                         (Gh([issue("one", 5)]), True), (Gh([issue("one", 5)], merged(6, 5, own="fork/r")), True),
                         (Gh([issue("one", 5)], merged(6, 5, ref="docs/x")), True), (Gh([issue("one", 5, login="mallory")], merged(6, 5)), True)):
            self.go(gh, file=file)
            self.assertEqual(gh.closed, [])
        # a failure is said, and the next feature is filed all the same
        gh = Gh([issue("one", 5)], merged(6, 5), broken="issue close")
        rc, said = self.go(gh)
        self.assertEqual((rc, self.filed(gh)), (0, ["two"]))
        self.assertIn("#5 could not be closed", said)

    def test_what_does_not_make_it_done(self):
        for i, m in ((issue("one", 5, "closed", "completed"), {}),                               # closed, nothing merged
                     (issue("one", 5, "closed", "not_planned"), merged(6, 5, ref="docs/x")),      # declined, mentioned
                     (issue("one", 5, "closed", "completed"), merged(6, 5, repo="else/where")),   # another repository
                     (issue("one", 5, "closed", "not_planned"), merged(6, 5, own="fork/r")),      # a fork's branch
                     (issue("one", 5, "closed", "not_planned"), merged(6, 5, ref="factory/mc-ui-feature-55-1-1"))):
            gh = Gh([i], m)
            _, said = self.go(gh)
            self.assertEqual(self.filed(gh), ["three"], (i, m))        # not `one` again, and not `two`
            self.assertIn("declined", said)

    def test_a_mark_written_by_anyone_else_does_not_count(self):
        gh = Gh([issue("one", 5, login="mallory"), dict(issue("one", 6), head="quoted\n" + plan.MARKER.format("one"))])
        self.go(gh)
        self.assertEqual(self.filed(gh), ["one"])

    def test_nothing_left(self):
        gh = Gh([issue("one", 5, "closed", "not_planned"), issue("three", 6, "closed", "not_planned")])
        rc, said = self.go(gh)
        self.assertEqual((rc, gh.writes), (0, []))
        self.assertIn("no ready item is left", said)

    def test_a_run_the_claim_would_refuse_is_not_filed(self):
        gh, self.refusal = Gh(), "monthly cap reached"
        rc, said = self.go(gh)
        self.assertEqual((rc, gh.writes, len(self.asked)), (0, [], 1))
        self.assertIn("monthly cap reached", said)

    def test_an_answer_that_cannot_be_read_files_nothing(self):
        for broken in ("/issues?state=all", "/timeline", "/pulls/", "/pulls?state=open", "api user", "/labels/"):
            gh = Gh([issue("one", 5)], merged(6, 5), broken=broken)
            with self.assertRaises(RuntimeError, msg=broken):
                self.go(gh)
            self.assertEqual(gh.writes, [], broken)

    def test_a_label_that_cannot_be_set_is_said_and_red(self):
        gh = Gh(label_fails=True)
        rc, said = self.go(gh)
        self.assertEqual((rc, len(gh.writes)), (1, 1))
        self.assertIn("by hand", said)


class Claim(unittest.TestCase):
    def test_the_real_claim_is_asked(self):
        """would_refuse hands run.claim the event the label will make, and an unnumbered issue has no comments."""
        seen, real = [], run.claim

        def claim(event, repo, cap_raw, gh_fn, env=None, usd_raw=""):
            seen.append((event, cap_raw, usd_raw, gh_fn("api", f"repos/{repo}/issues/0/comments?per_page=100")))
            return {"proceed": "false", "reason": "why"}
        run.claim = claim
        self.addCleanup(setattr, run, "claim", real)

        def never(*a):
            raise AssertionError(a)
        env = {"FACTORY_MAX_RUNS_PER_MONTH": "35", "FACTORY_MAX_USD_PER_MONTH": "9"}
        self.assertEqual(plan.would_refuse(REPO, item(), "body", TYPE["label"], "owner", env, never), "why")
        event, cap, usd, comments = seen[0]
        self.assertEqual((cap, usd, comments, event["sender"]["login"], event["label"]["name"]),
                         ("35", "9", "", "owner", "factory:mc-ui-feature"))

    def test_the_kill_switch_reaches_it(self):
        def never(*a):
            raise AssertionError(a)
        self.assertIn("kill switch", plan.would_refuse(REPO, item(), "body", TYPE["label"], "owner", {"FACTORY_AGENTS": "off"}, never).lower())


class Workflow(unittest.TestCase):
    def test_the_shape(self):
        with open(os.path.join(ROOT, ".github", "workflows", "factory-plan.yml"), encoding="utf-8") as f:
            w = f.read()
        code = "\n".join(ln.split(" #")[0] for ln in w.splitlines() if not ln.lstrip().startswith("#"))
        self.assertIn("if: github.ref == 'refs/heads/main'", code)
        self.assertRegex(code, r"\npermissions:\n  contents: read\n")
        self.assertIn("persist-credentials: false", code)
        self.assertEqual(re.findall(r"secrets\.(\w+)", code), ["AUTOFIX_TOKEN"])
        self.assertNotIn("contents: write", code)
        self.assertEqual(re.findall(r"^  (\w+):", code.split("\non:")[1].split("\npermissions:")[0], re.M),
                         ["schedule", "push", "workflow_dispatch"])
        push = code.split("\n  push:\n")[1].split("\n  workflow_dispatch")[0]
        self.assertIn("branches: [main]", push)                       # never another branch's backlog
        # a merged feature frees the queue: its type's own scope must start the planner
        for g in TYPE["allow"]:
            self.assertIn(f'"{g}"', push)
        for ln in code.splitlines():
            if ln.strip().startswith("run:"):
                self.assertNotIn("${{", ln)
        # every setting the claim job reads is given to the planner too, or it would ask a different question
        with open(os.path.join(ROOT, ".github", "workflows", "factory.yml"), encoding="utf-8") as f:
            claim = f.read().split("\n  claim:\n")[1].split("run.py claim")[0]
        for var in re.findall(r"vars\.(FACTORY_\w+)", claim):
            self.assertIn(f"vars.{var}", code)



class GitHubIsDown(unittest.TestCase):
    """2026-12-29: one 502 on `gh issue create`, and the feature queue stood still until the next morning."""

    def setUp(self):
        self.waits = []
        p = mock.patch.object(run.time, "sleep", self.waits.append)
        p.start()
        self.addCleanup(p.stop)

    def opened(self, *answers, arrived=False):
        it, hub, left = item(), Gh(), list(answers)

        def gh_fn(*a):
            if a[:2] == ("issue", "create") and left:
                if arrived:
                    hub.issues.append(issue(it["id"], 78))
                raise RuntimeError(left.pop(0))
            return hub(*a)
        with tempfile.NamedTemporaryFile("w", suffix=".md") as f:
            url = plan.open_issue(REPO, it, f.name, gh_fn, lambda *_: None)
        return url.rsplit("/", 1)[1], len(hub.writes)

    def test_it_asks_again(self):
        self.assertEqual(self.opened("HTTP 502: 502 Bad Gateway", "HTTP 504"), ("77", 1))
        self.assertEqual(self.waits, [5, 20])

    def test_a_request_that_arrived_is_not_made_twice(self):
        self.assertEqual(self.opened("HTTP 502", arrived=True), ("78", 0))

    def test_it_gives_up(self):
        for said, waits in (("HTTP 403: rate limit", 0), ("HTTP 422", 0), ("HTTP 502", 3)):
            self.waits.clear()
            with self.assertRaisesRegex(RuntimeError, said[:8]):
                self.opened(*[said] * 4)
            self.assertEqual(len(self.waits), waits)

    def calls(self, args, *answers):
        """How often gh was started, and what came of it."""
        left = [subprocess.CompletedProcess([], *a) for a in answers]
        with mock.patch.object(run.subprocess, "run", side_effect=left) as r:
            try:
                return run.gh(*args, token="t"), r.call_count
            except RuntimeError as e:
                return str(e), r.call_count

    def test_only_reads_are_made_again(self):
        down, ok = (1, "", "HTTP 502: 502 Bad Gateway"), (0, "yes", "")
        for args in (("api", "repos/o/r"), ("issue", "list"), ("issue", "edit", "5", "--add-label", "x")):
            self.assertEqual(self.calls(args, down, ok), ("yes", 2), args)
        for args in (("issue", "create"), ("pr", "merge", "5"), ("api", "-X", "POST", "x"), ("api", "x", "-fbody=1"), ("api", "x", "--input=-")):
            self.assertEqual(self.calls(args, down, ok)[1], 1, args)
        self.assertEqual(self.calls(("api", "x"), (1, "", "HTTP 429"), ok)[1], 1)
        self.assertEqual(self.calls(("api", "x"), *[down] * 4)[1], 4)


if __name__ == "__main__":
    unittest.main()
