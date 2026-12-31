# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/metrics.py: the ADR 0084 D9 metrics from traces (ADR 0085 T5). No network: gh and git are fakes."""
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path[:0] = [FACTORY]
import metrics  # noqa: E402

TRACES = os.path.join(ROOT, "docs", "factory", "traces")
T1 = os.path.join(TRACES, "0001-issue-2361.jsonl")
T2 = os.path.join(TRACES, "0002-issue-2404.jsonl")
REPO = "hookprobe/hookprobe"
MC = "a" * 40


def run(**kw):
    """A run summary as metrics.summarise returns it."""
    s = {"trace_id": "trc_" + kw.pop("tid", "0" * 32), "kind": "factory", "type": "docs-fix", "attempt": 1,
         "correlation": "issue:1", "started": "2026-12-14T10:00:00Z", "state": "success", "reconstructed": False,
         "complete": True, "gates": [("g0", "ok")], "costs": [], "pr": None, "lessons": []}
    s.update(kw)
    return s


def runs(*items):
    return {s["trace_id"]: s for s in items}


RUNS_URL = re.compile(r"^repos/([^/]+/[^/]+)/actions/workflows/([^/]+)/runs\?created=(\S+?)\.\.(\S+?)"
                      r"&status=([a-z_]+)&per_page=(\d+)$")


GITHUB_CAP = 1000   # what GitHub returns at most for a filtered listing, whatever metrics.py assumes


def stamp(t):
    return datetime.datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ")


class FakeGh:
    """gh as metrics.py calls it. run_list: {workflow: [{databaseId, conclusion, status[, createdAt]}]}. The
    workflow-runs endpoint behaves as GitHub's: filtered by created window and status (a status or a conclusion),
    total_count is the true count, and at most LIST_CAP results are ever returned. `drop` loses runs from pages."""

    def __init__(self, prs=None, run_list=None, downloads=None, drop=(), closed=()):
        self.closed = list(closed)
        self.prs, self.run_list, self.downloads, self.calls = prs or {}, run_list or {}, downloads or {}, []
        self.drop = set(drop)

    def matching(self, wf, a, b, status):
        out = []
        for r in self.run_list.get(wf, []):
            created = stamp(r.get("createdAt", "2026-12-14T10:00:00Z"))
            if a <= created <= b and status in (r.get("status"), r.get("conclusion")):
                out.append(r)
        return out

    def __call__(self, args):
        self.calls.append(args)
        if args[:3] == ["gh", "pr", "view"]:
            return json.dumps(self.prs[int(args[3])]).encode()
        if args[:3] == ["gh", "pr", "list"]:
            assert args[args.index("--search") + 1].startswith("is:unmerged closed:2026-") and args[args.index("--repo") + 1] == REPO, args
            return json.dumps(self.closed).encode()
        if args[:2] == ["gh", "api"]:
            paginate = "--paginate" in args
            url = [a for a in args[2:] if not a.startswith("-")][0]
            m = RUNS_URL.match(url)
            assert m and m.group(1) == REPO, url
            jq = args[args.index("-q") + 1]
            rs = self.matching(m.group(2), stamp(m.group(3)), stamp(m.group(4)), m.group(5))
            if not paginate:
                assert jq == ".total_count", jq
                return f"{len(rs)}\n".encode()
            assert jq == metrics.RUNS_JQ, jq
            per = int(m.group(6))
            shown = [r for r in rs[:GITHUB_CAP] if r["databaseId"] not in self.drop]
            pages = [shown[i:i + per] for i in range(0, len(shown), per)] or [[]]
            return "".join(json.dumps({"total": len(rs), "runs": [
                {"id": r["databaseId"], "status": r["status"], "conclusion": r["conclusion"]} for r in pg]}) + "\n"
                for pg in pages).encode()
        if args[:3] == ["gh", "run", "download"]:
            src = self.downloads.get(int(args[3]))
            if not src:
                raise subprocess.CalledProcessError(1, args)
            dest = args[args.index("-D") + 1]
            os.makedirs(dest, exist_ok=True)
            shutil.copy(src, os.path.join(dest, "trace.jsonl"))
            return b""
        raise AssertionError(f"unexpected gh call {args}")


def merged_pr(files=("docs/x.md",)):
    return {"state": "MERGED", "mergedAt": "2026-12-14T11:00:00Z", "mergeCommit": {"oid": MC},
            "files": [{"path": f} for f in files]}


def run_of(pr, review="ok"):
    return {"pr": pr, "review": review}


FIGURES = {"states": {"claims": {"approved": 38, "review": 1}, "assets": {}}, "due": {"claims": ["port-scan"], "assets": []}, "unread": 0, "drift": 3, "colours": [9, 1]}


LINKS = {"claims": 4, "with_code": 3, "changed": ["port-scan"], "redraw": ["macro-dive"], "guides": 2, "reread": ["docs/a.md"], "unused": ["scan"], "strangers": ["brand/voices/"], "ideas": {"scan": ["4", "20"]}, "wanted": {"Tested in QEMU": ["score"]}, "waits": {"claims to approve": 0, "films to look at": 2}, "films": {"approved": 1}, "techniques": {}, "scenes": 5, "loose": ["one/c"],
         "waiting": {"sharing": ["film one"]}, "new": {"tests": 2, "runs": 1}}


def closed(number, *files, more=0):
    return {"number": number, "files": [{"path": f} for f in files], "changedFiles": len(files) + more}


class Brand(unittest.TestCase):
    def lines(self, runs=(), gh=None, **figures):
        return "\n".join(metrics.brand_section("2026-12", list(runs), REPO, gh, lambda: json.dumps({**FIGURES, **figures}), lambda: json.dumps(LINKS)))

    def test_what_hangs_together(self):
        text = self.lines()
        self.assertIn("connected to the code that makes it true: 3 of 4; code changed since somebody last compared: 1 (port-scan)", text)
        self.assertIn("in no film, picture or page yet: 1 (scan)\n- of these, an idea for a film is there for: scan (scenario 4, 20)\n", text)
        self.assertIn("nothing connects yet: brand/voices/. Every part", text)
        self.assertIn("a run there helps the films most: Tested in QEMU: score\n- waiting for the operator: claims to approve 0; films to look at 2.", text)
        self.assertIn("- films: approved 1; ways to move: none; to draw again, because what they show has changed: 1 (macro-dive); scenes that stand on nothing: 1 of 5 (one/c)", text)
        self.assertIn("- guides connected to the code that their steps stand on: 2; to read again, because it changed: 1 (docs/a.md)", text)
        self.assertIn("- planned, and already in a film, a picture or a page: sharing (film one)", text)
        self.assertIn("named by no claim: 2 tests, 1 runs on the device", text)
        self.assertEqual(metrics.link_lines(lambda: "{}"), ["- how the software, the brand and the films hang together: not checked (KeyError)"])

    def test_what_waits_and_what_drifted(self):
        text = self.lines(unread=2)
        self.assertIn("- claims: 39 (approved 38, review 1); waiting for approval: 1; to look at again: 1 (port-scan)", text)
        self.assertIn("- pictures and templates: 0; waiting for approval: 0; to look at again: 0", text)
        self.assertIn("- drift in Mission Control: 3 old spots; colours that come from a token: 9 of 10", text)
        self.assertIn("- records that cannot be read: 2", text)
        self.assertNotIn("cannot be read", self.lines())

    def test_runs_that_the_brand_check_stopped(self):
        text = self.lines([{"brand": "pass"}, {"brand": "fail"}, {"brand": None}, {}])
        self.assertIn("- factory runs that the brand check stopped: 1 of 2 it judged", text)
        self.assertIn("stopped: 0 of 0 it judged", self.lines())

    def test_the_brand_check_is_read_from_a_trace(self):
        def event(checks):
            return {"trace": {"trace_id": "trc_1"}, "run": {"kind": "factory", "type": "docs-fix", "attempt": 1, "correlation_id": "issue:1"},
                    "time": {"occurred_at": "2026-12-14T10:00:00Z"}, "op": {"name": "gate.ran", "status": "failed"}, "attrs": {"gate": "eval:docs-fix", **checks}}
        later = event({})                                                # a gate after it says nothing about the brand
        self.assertEqual(metrics.summarise([json.dumps(event({"checks": {"brand": "fail"}})), json.dumps(later)])["brand"], "fail")
        self.assertIsNone(metrics.summarise([json.dumps(event({"checks": {"links": "pass"}})), json.dumps(event({"checks": None}))])["brand"])

    def test_brand_pull_requests_closed_without_a_merge(self):
        prs = [closed(9, "tokens.json"), closed(4, "docs/x.md", "brand/02-voice.md"), closed(5, "docs/brand/x.md"), closed(6, *["a"] * 100, more=20)]
        text = self.lines(gh=FakeGh(closed=prs))
        self.assertIn("closed without a merge: 2 (#4, #9). Read why in each", text)
        self.assertIn("- too large to judge from the listing: 1", text)
        none = self.lines(gh=FakeGh())
        self.assertTrue(none.endswith("closed without a merge: 0"), none)
        self.assertIn("not checked (--offline)", self.lines())

    def test_a_failure_is_said_not_hidden(self):
        def boom(*_):
            raise OSError("x")
        text = "\n".join(metrics.brand_section("2026-12", [], REPO, boom, boom))
        self.assertIn("- records and drift: not checked (OSError)", text)
        self.assertIn("closed without a merge: not checked (OSError)", text)

    def test_the_real_figures_are_in_the_report(self):
        text = metrics.report("2026-12", {}, [], [], REPO)
        self.assertLess(text.index("## 9. "), text.index("## 10. The brand"))
        self.assertRegex(text, r"- claims: \d+ \(.*\); waiting for approval: \d+; to look at again: \d+")


class Reviewer(unittest.TestCase):
    def lines(self, runs, prs, checked=True):
        gh = FakeGh(prs=prs)
        facts = {n: metrics.pr_facts(n, REPO, gh) for n in prs}
        return "\n".join(metrics.reviewer_section(runs, facts, checked))

    def test_what_people_did_with_what_the_review_let_through(self):
        def pr(state, *headlines):
            return {**merged_pr(), "state": state, "commits": [{"messageHeadline": h} for h in headlines]}
        prs = {1: pr("MERGED", "docs: x"), 2: pr("MERGED", "docs: x", "Merge branch 'main' into factory/x"),
               3: pr("MERGED", "docs: x", "fix the table"), 4: pr("CLOSED", "docs: x"), 5: pr("OPEN", "docs: x")}
        text = self.lines([run_of(n) for n in prs] + [run_of(None, "failed"), run_of(None, None)], prs)
        self.assertIn("reviews that ended: 6; let through to a pull request: 5; stopped (no person saw them): 1", text)
        self.assertIn("merged as they were: 2 of 4 (50%); fewer than", text)
        self.assertIn("merged after another commit: 1 (#3)", text)
        self.assertIn("closed without a merge: 1 (#4)", text)
        self.assertIn("not decided yet or unknown: 1", text)

    def test_a_correction_is_shown_until_a_lesson_names_it(self):
        pr = {**merged_pr(), "state": "MERGED", "commits": [{"messageHeadline": h} for h in ("docs: x", "Merge branch 'main' into x", "fix `the`  table")]}
        facts = {n: metrics.pr_facts(n, REPO, FakeGh(prs={n: pr})) for n in (33, 34)}
        told = [("0001-x.md", {"evidence": "pull request #33"}, "body"), ("0002-x.md", {}, "issue #345")]
        text = metrics.reviewer_section([run_of(33), run_of(34)], facts, True, told)
        self.assertIn("  - #33: `fix the table`", text)
        self.assertIn("  - #34: `fix the table` (no lesson names it)", text)

    def test_what_github_did_not_say_is_not_agreement(self):
        text = self.lines([run_of(7)], {7: merged_pr()})             # no commit list
        self.assertIn("merged as they were: 0 of 1", text)
        self.assertIn("not decided yet or unknown: 1", text)
        self.assertIn("not checked (--offline)", self.lines([run_of(7)], {}, checked=False))


class Summaries(unittest.TestCase):
    def test_the_live_trace(self):
        found, bad = metrics.load([T2])
        self.assertEqual(bad, [])
        (s,) = found.values()
        self.assertEqual((s["kind"], s["type"], s["state"], s["pr"]), ("factory", "docs-fix", "success", 2405))
        self.assertEqual(s["gates"], [("g0", "ok")])
        self.assertEqual(s["review"], "ok")
        self.assertEqual([c["status"] for c in s["costs"]], ["free_unmetered", "free_unmetered"])
        self.assertTrue(s["complete"])
        self.assertFalse(s["reconstructed"])

    def test_a_reconstruction_counts_only_what_was_captured(self):
        (s,) = metrics.load([T1])[0].values()
        self.assertTrue(s["reconstructed"])
        self.assertEqual(s["pr"], 2363, "the reconstruction names its PR by number")
        self.assertEqual(s["costs"], [], "a not_recorded model.result is not counted")
        self.assertEqual(s["gates"], [])

    def test_an_invalid_trace_is_reported_and_left_out(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(T2, encoding="utf-8") as f:
            lines = f.read().splitlines()
        with open(os.path.join(d, "broken.jsonl"), "w", encoding="utf-8") as f:
            f.write("\n".join(lines[:1] + lines[2:]) + "\n")   # a line dropped: the hash chain breaks
        found, bad = metrics.load([d])
        self.assertEqual(found, {})
        self.assertEqual(len(bad), 1)
        self.assertIn("Invalid traces, left out: 1", metrics.report("2026-12", found, bad, [], REPO))

    def test_an_incomplete_trace_is_counted_and_marked(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(T2, encoding="utf-8") as f:
            lines = f.read().splitlines()
        with open(os.path.join(d, "cut.jsonl"), "w", encoding="utf-8") as f:
            f.write("\n".join(lines[:3] + lines[4:]) + "\n")   # the claim job's last event never arrived
        found, bad = metrics.load([d])
        self.assertEqual(bad, [])
        self.assertEqual([s["complete"] for s in found.values()], [False])

    def test_pr_number_forms(self):
        self.assertEqual(metrics.pr_number("https://github.com/o/r/pull/12"), 12)
        self.assertEqual(metrics.pr_number(12), 12)
        for v in (None, "", True, "https://github.com/o/r/issues/12"):
            self.assertIsNone(metrics.pr_number(v))


class Report(unittest.TestCase):
    def test_offline_asks_github_nothing_and_says_so(self):
        found, bad = metrics.load([TRACES])
        # A trace the archive's index declares archived_invalid (ADR 0085 A1.1: archived as published, never repaired)
        # is a known problem of the run that wrote it: metrics reports it and leaves it out, and that is right. Any
        # other invalid trace, or a declared one whose bytes no longer have the head its index line recorded, is not.
        import archive   # noqa: E402  (on sys.path with metrics)
        tr = metrics.tracemod()
        declared = archive.declared_invalid(os.path.join(TRACES, "archive"))
        undeclared = [(p, why) for p, why in bad
                      if declared.get(os.path.abspath(p)) != tr.head_digest(tr.read_lines(p))]
        self.assertEqual(undeclared, [], "every committed trace is valid, or declared archived_invalid by its index")
        text = metrics.report("2026-12", found, bad, [], REPO)
        # Counted here from the files, independently of metrics.py, so a new committed trace does not break it: every
        # valid trace under docs/factory/traces/, the archive included (an archived copy of a trace committed by hand
        # has the same trace id and is counted once), the invalid ones left out as the report leaves them out.
        ok = {}   # successful live factory runs, by task type
        reconstructed, gated, first_pass = 0, 0, 0   # December 2026 runs
        left_out, seen = {os.path.abspath(p) for p, _ in bad}, set()
        for path in metrics.trace_files([TRACES]):
            if os.path.abspath(path) in left_out:
                continue
            with open(path, encoding="utf-8") as f:
                evs = [json.loads(x) for x in f if x.strip()]
            if not evs or evs[0]["trace"]["trace_id"] in seen:
                continue
            seen.add(evs[0]["trace"]["trace_id"])
            for e in evs:
                if (e["run"]["kind"] == "factory" and e["op"]["name"] == "run.ended"
                        and (e.get("attrs") or {}).get("state") == "success" and e["op"]["status"] != "not_recorded"):
                    ok[e["run"]["type"]] = ok.get(e["run"]["type"], 0) + 1
                    break
            if not min(e["time"]["occurred_at"] for e in evs).startswith("2026-12"):
                continue
            reconstructed += any(e["op"]["status"] == "not_recorded" for e in evs)
            gates = [e["op"]["status"] for e in evs if e["op"]["name"] == "gate.ran" and e["op"]["status"] != "not_recorded"]
            if gates:
                gated += 1
                first_pass += max(e["run"]["attempt"] for e in evs) == 1 and all(g == "ok" for g in gates)
        self.assertGreaterEqual(ok.get("docs-fix", 0), 1)
        for t, n in ok.items():
            # the type's line lists every end state, success among them ("blocked 2, manual 1, success 5")
            self.assertRegex(text, rf"(?m)^- factory {re.escape(t)}: (?:[a-z_]+ \d+, )*success {n}(?:,|$)")
        self.assertIn("merged: not checked (--offline)", text)
        self.assertIn("**not measured**", text)
        self.assertGreaterEqual(reconstructed, 1, "the T0 reconstruction (0001) is committed")
        self.assertIn(f"Reconstructed traces: {reconstructed};", text)
        self.assertGreaterEqual(gated, 1)
        self.assertIn(f"- {first_pass} of {gated} (", text)
        self.assertIn(f"- {metrics.rate(first_pass, gated)}: attempt 1 and every gate green.", text)

    def test_only_the_month_is_counted(self):
        text = metrics.report("2026-11", metrics.load([TRACES])[0], [], [], REPO)
        self.assertIn("Runs with a trace: 0", text)
        self.assertIn("- no traced run", text)

    def test_first_pass_needs_attempt_one_and_every_gate_green(self):
        rs = runs(run(tid="1" * 32), run(tid="2" * 32, attempt=2), run(tid="3" * 32, gates=[("g0", "failed")]),
                  run(tid="4" * 32, gates=[]))
        self.assertIn("1 of 3 (33%)", metrics.report("2026-12", rs, [], [], REPO))

    def test_spend_is_not_measured_while_any_run_is_unmetered(self):
        free = {"status": "free_unmetered", "billed": None, "provider_reported": None, "client_estimated": None}
        est = {"status": "estimated", "billed": None, "provider_reported": None, "client_estimated": 0.5}
        gh = FakeGh(prs={7: merged_pr(), 8: merged_pr()})
        git = lambda args: b""   # noqa: E731
        mixed = runs(run(tid="1" * 32, pr=7, costs=[est]), run(tid="2" * 32, pr=8, costs=[free]))
        self.assertIn("**not measured**", metrics.report("2026-12", mixed, [], [], REPO, gh=gh, git=git))
        paid = runs(run(tid="1" * 32, pr=7, costs=[est, est]), run(tid="2" * 32, pr=8, costs=[est]))
        text = metrics.report("2026-12", paid, [], [], REPO, gh=gh, git=git)
        self.assertIn("spend per merged change: $0.7500 (total $1.5000, from CLI estimates)", text)
        self.assertIn("proposals: 2; merged: 2", text)

    def test_repeat_signatures_from_earlier_runs_and_lessons(self):
        heal = dict(kind="heal", type="gate-heal", gates=[], state="proposed")
        rs = runs(run(tid="1" * 32, correlation="signature:s1", started="2026-12-01T00:00:00Z", **heal),
                  run(tid="2" * 32, correlation="signature:s1", started="2026-12-10T00:00:00Z", **heal),
                  run(tid="3" * 32, correlation="signature:s2", started="2026-12-12T00:00:00Z", **heal),
                  run(tid="4" * 32, correlation="signature:unknown", **heal))
        lessons = [("0009-x.md", {"signature": "s2", "date": "2026-12-11"}, "b")]
        text = metrics.report("2026-12", rs, [], [], REPO, lessons_list=lessons)
        self.assertIn("seen in an earlier traced run: 1 of 3 (33%)", text)
        self.assertIn("after a lesson naming the signature existed: 1 of 3 (33%)", text)

    def test_reverts_and_follow_ups(self):
        def git(args):
            if "--until" in " ".join(args):
                return f"{MC}\tthe merge\n{'b' * 40}\tfix the fix\n{'c' * 40}\tRevert it\n".encode()
            return (f"{'c' * 40}\tRevert it\tThis reverts commit {MC}.\x1e"
                    f"{'b' * 40}\tfix the fix\t\x1e{MC}\tthe merge\t\x1e").encode()
        text = metrics.report("2026-12", runs(run(pr=7)), [], [], REPO, gh=FakeGh(prs={7: merged_pr()}), git=git)
        self.assertIn("#7: reverts 1, later commits on its files 1 (candidates a person judges)", text)
        self.assertIn("  - revert ccccccccc Revert it", text)
        self.assertIn("  - later bbbbbbbbb fix the fix", text)

    def test_an_unmerged_proposal_is_not_a_merged_change(self):
        gh = FakeGh(prs={7: {"state": "CLOSED", "mergedAt": None, "mergeCommit": None, "files": []}})
        text = metrics.report("2026-12", runs(run(pr=7)), [], [], REPO, gh=gh, git=lambda a: b"")
        self.assertIn("proposals: 1; merged: 0", text)
        self.assertIn("no merged factory change", text)


def heal_month(n_skipped, n_success, start="2026-12-01T00:00:00Z", step=600, first_id=1000):
    """A month of autoheal runs: n_skipped skipped and n_success successful, every `step` seconds, interleaved."""
    t0, out, every = stamp(start), [], (n_skipped + n_success) // n_success
    for i in range(n_skipped + n_success):
        c = "success" if i % every == 0 and i // every < n_success else "skipped"
        out.append({"databaseId": first_id + i, "conclusion": c, "status": "completed",
                    "createdAt": (t0 + datetime.timedelta(seconds=step * i)).strftime("%Y-%m-%dT%H:%M:%SZ")})
    return out


class Fetch(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)

    def listed(self, gh):
        return [c for c in gh.calls if c[:2] == ["gh", "api"] and "--paginate" in c]

    @staticmethod
    def url(call):
        return [a for a in call[2:] if a.startswith("repos/")][0]

    def test_downloads_only_completed_unloaded_runs_and_counts_runs_without_a_trace(self):
        tr = metrics.tracemod()
        gh = FakeGh(run_list={
            "factory.yml": [{"databaseId": 49223246885, "conclusion": "success", "status": "completed"},
                            {"databaseId": 5, "conclusion": None, "status": "in_progress"}],
            "autoheal.yml": [{"databaseId": 6, "conclusion": "skipped", "status": "completed"},
                             {"databaseId": 7, "conclusion": "success", "status": "completed"},
                             {"databaseId": 8, "conclusion": "success", "status": "completed"}]},
            downloads={8: T2})
        seen, problems = metrics.fetch("2026-12", self.d, REPO, {tr.trace_id(REPO, 49223246885)}, gh=gh)
        self.assertEqual(problems, [])
        self.assertEqual(seen, [("factory.yml", 49223246885, "loaded"), ("autoheal.yml", 7, "no trace"),
                                ("autoheal.yml", 8, "downloaded")])
        for c in self.listed(gh):
            self.assertIn("created=2026-12-01T00:00:00Z..2026-12-31T23:59:59Z&", self.url(c))
        self.assertFalse(any(c[:3] == ["gh", "run", "list"] for c in gh.calls), "no capped `gh run list`")
        text = metrics.report("2026-12", {}, [], seen, REPO)
        self.assertIn("Runs with no trace: 1 (before tracing, or the artifact expired): autoheal 7.", text)
        self.assertNotIn("incomplete listing", text)

    def test_skipped_runs_are_never_listed(self):
        gh = FakeGh(run_list={"autoheal.yml": heal_month(50, 3)})
        seen, problems = metrics.fetch("2026-12", self.d, REPO, set(), gh=gh, download=False)
        self.assertEqual(problems, [])
        self.assertEqual(len(seen), 3)
        statuses = {self.url(c).split("&status=")[1].split("&")[0] for c in gh.calls if c[:2] == ["gh", "api"]}
        self.assertNotIn("skipped", statuses)
        self.assertNotIn("completed", statuses)
        self.assertEqual(statuses, set(metrics.CONCLUSIONS))

    def test_every_conclusion_but_skipped_is_listed_and_unioned(self):
        rl = [{"databaseId": i, "conclusion": c, "status": "completed"}
              for i, c in enumerate(metrics.CONCLUSIONS + ("skipped",), start=1)]
        rl.append({"databaseId": 99, "conclusion": None, "status": "queued"})
        gh = FakeGh(run_list={"autoheal.yml": rl})
        seen, problems = metrics.fetch("2026-12", self.d, REPO, set(), gh=gh, download=False)
        self.assertEqual(problems, [])
        self.assertEqual(seen, [("autoheal.yml", i, "listed") for i in range(1, len(metrics.CONCLUSIONS) + 1)])

    def test_more_than_the_cap_in_a_month_splits_the_window_and_misses_nothing(self):
        # 1,500 successful heal runs (and 3,000 skipped) in one month: one query would return only 1,000 of them.
        month = heal_month(3000, 1500, step=500)
        gh = FakeGh(run_list={"autoheal.yml": month}, downloads={})
        seen, problems = metrics.fetch("2026-12", self.d, REPO, set(), gh=gh, download=False)
        self.assertEqual(problems, [])
        want = sorted(r["databaseId"] for r in month if r["conclusion"] == "success")
        self.assertEqual(len(want), 1500)
        self.assertEqual([rid for _, rid, _ in seen], want)
        success = [self.url(c) for c in self.listed(gh) if "&status=success&" in self.url(c)]
        self.assertGreater(len(success), 1, "the month window was split")
        for u in success:
            a, b = map(stamp, u.split("created=")[1].split("&")[0].split(".."))
            self.assertLess(len(gh.matching("autoheal.yml", a, b, "success")), metrics.LIST_CAP, u)

    def test_a_listing_short_of_total_count_is_reported_incomplete(self):
        gh = FakeGh(run_list={"autoheal.yml": heal_month(10, 5)}, drop={1000})
        seen, problems = metrics.fetch("2026-12", self.d, REPO, set(), gh=gh, download=False)
        self.assertEqual(len(seen), 4)
        self.assertEqual(len(problems), 1)
        self.assertIn("autoheal.yml success 2026-12-01T00:00:00Z..2026-12-31T23:59:59Z: listed 4 of total_count 5",
                      problems[0])
        text = metrics.report("2026-12", {}, [], seen, REPO, incomplete=problems)
        self.assertIn("incomplete listing: autoheal.yml success", text)
        self.assertIn("undercounted", text)

    def test_a_window_that_cannot_be_split_under_the_cap_is_reported(self):
        same = [{"databaseId": i, "conclusion": "success", "status": "completed", "createdAt": "2026-12-05T01:02:03Z"}
                for i in range(metrics.LIST_CAP)]
        gh = FakeGh(run_list={"autoheal.yml": same})
        seen, problems = metrics.fetch("2026-12", self.d, REPO, set(), gh=gh, download=False)
        self.assertEqual(seen, [])
        self.assertEqual(len(problems), 1)
        self.assertIn("reaches the listing cap", problems[0])

    def test_a_failed_listing_is_reported_not_an_empty_month(self):
        def gh(args):
            raise subprocess.CalledProcessError(1, args)
        seen, problems = metrics.fetch("2026-12", self.d, REPO, set(), gh=gh)
        self.assertEqual(seen, [])
        self.assertEqual(len(problems), 2 * len(metrics.CONCLUSIONS))
        self.assertTrue(all("total_count not read" in p for p in problems))

    def test_month_range(self):
        self.assertEqual(metrics.month_range("2026-12"), ("2026-12-01", "2026-12-31"))
        self.assertEqual(metrics.month_range("2027-02"), ("2027-02-01", "2027-02-28"))


class Cli(unittest.TestCase):
    def test_bad_arguments(self):
        self.assertEqual(metrics.main(["report", "--month", "2026-13", "--offline"]), 2)
        self.assertEqual(metrics.main(["report", "--month", "2026-12", "--offline", "--fetch", "/nonexistent"]), 2)


if __name__ == "__main__":
    unittest.main()
