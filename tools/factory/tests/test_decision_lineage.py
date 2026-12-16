# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Phase 5a, cross-trace lineage (ADR 0088 D3.2): `trace.py lineage --decision` over a synthetic decision trace and
synthetic change traces, and the weekly archive's decision traces (`archive.py collect --decisions`). The decision
is test_decisions' throwaway repository (ADR 0042 proposed, revised, accepted by the merge of #13, extended by 0043,
superseded by 0044); gh is a stand-in. No network, no git of the real repository."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from tests import test_archive_ci as tac        # noqa: E402  (the factory tests run with tools/factory on the path)
from tests import test_decisions as td          # noqa: E402
from tests import test_trace_identity as ti     # noqa: E402

import archive  # noqa: E402
import metrics  # noqa: E402

tr = ti.tr
dm = td.decisions
REPO = ti.REPO
DID = "adr:0042"


def clean_git_env(case):
    """decisions.py and archive.py run git with this process's environment: no outer repository may leak in."""
    saved = {k: os.environ.pop(k) for k in list(os.environ) if k in td.GIT_REPO_ENV}
    case.addCleanup(os.environ.update, saved)


class DecisionLineage(ti.Dir):
    """ADR 0042's decision trace beside a full change chain for #13 (the pull request whose merge accepted it): a
    factory run that opened it, its CI (host and QEMU), the person's merge, a nightly, a metal run and a release on
    the merge commit. #999, which the ADR cites, has no trace at all."""
    # the change-chain builders of test_trace_identity.Lineage, borrowed (not inherited: its tests would run twice)
    put = ti.Lineage.put
    ci_run = ti.Lineage.ci_run
    factory_run = ti.Lineage.factory_run
    release_run = ti.Lineage.release_run
    metal_run = ti.Lineage.metal_run

    def setUp(self):
        super().setUp()
        clean_git_env(self)
        self.archive = os.path.join(self.dir, "archive")
        self.hand = os.path.join(self.dir, "hand")
        self.decisions = os.path.join(self.dir, "decisions")
        os.makedirs(self.hand)
        self.repo = td.build(os.path.join(self.dir, "repo"))
        res = dm.reconstruct(self.repo.d, "HEAD", "0042", os.path.join(self.decisions, "adr-0042"),
                             repo="example/repo", gh_fn=td.fake_gh(td.PRS))
        self.assertEqual([p for p in res["problems"] if not p.startswith("incomplete:")], [])

    def chain(self, pr=13):
        self.factory_run(pr=pr)
        self.ci_run(f"2026-12/{tr.trace_id(REPO, 2000)}/trace.jsonl", 2000, "CI", pr=pr, sha=ti.HEAD)
        self.ci_run(f"2026-12/{tr.trace_id(REPO, 3000)}/trace.jsonl", 3000, "nightly", sha=ti.MERGE)
        self.metal_run()
        self.release_run()

    def lineage(self, **kw):
        return tr.decision_lineage(DID, decisions_dir=self.decisions, archive_dir=self.archive, traces_dir=self.hand,
                                   **kw)

    def test_the_decision_then_each_pr_its_chain_then_totals(self):
        self.chain()
        res = self.lineage(git=None)
        self.assertEqual(res["decision_trace"]["source"], os.path.join(self.decisions, "adr-0042", "trace.jsonl"))
        # the decision's own events, in short: opened, revisions, acceptance with by_act, supersession
        kinds = [e["event"] for e in res["events"]]
        self.assertEqual(kinds, ["opened", "revised", "revised", "accepted", "superseded"])
        acc = next(e for e in res["events"] if e["event"] == "accepted")
        self.assertEqual((acc["by"], acc["by_act"]["pr"], acc["by_act"]["by"]), ("person:alice", 13, "alice"))
        sup = next(e for e in res["events"] if e["event"] == "superseded")
        self.assertEqual((sup["superseded_by"], sup["by_act"]["pr"], sup["by"]), ("adr:0044", 15, "person:dave"))
        # every PR it names: the revisions, the evidence, the acceptance's merge, the relationship, the supersession
        roles = {p["pr"]: p["roles"] for p in res["prs"]}
        self.assertEqual(sorted(roles), [11, 12, 13, 14, 15, 999])
        self.assertEqual(roles[11], ["opened"])
        self.assertIn("accepted (by_act)", roles[13])
        self.assertIn("evidence", roles[999])
        self.assertIn("superseded (by_act)", roles[15])
        self.assertIn("adr:0043 extends", roles[14])
        self.assertIn("objection", roles[12])
        links = {p["pr"]: p["links"] for p in res["prs"]}
        # the full chain: every link observed; no PR body was read, so the session is missing
        self.assertEqual(links[13], dict({k: "observed" for k in tr.LINKS}, session="missing"))
        # never inferred: a PR no trace names has every link missing
        self.assertEqual(set(links[999].values()), {"missing"})
        self.assertEqual(set(links[11].values()), {"missing"})
        self.assertEqual(res["totals"], {"prs": 6, "named_by_a_trace": 1, "ci_host_observed": 1, "ci_qemu_observed": 1,
                                         "merge_observed": 1, "merge_reconstructed": 0, "metal_observed": 1,
                                         "release_artifacts_observed": 1, "release_signature_observed": 1})
        self.assertEqual(res["cited_traces"], {"cited": 1, "in_store": 0})
        text = tr.decision_lineage_text(res)
        self.assertIn("superseded by adr:0044", text)
        self.assertIn("by_act merge of #13 by alice", text)
        self.assertIn("#999    [evidence] missing: " + ", ".join(tr.LINKS), text)
        self.assertIn("#13     [revised, accepted (by_act)] observed: " + ", ".join(k for k in tr.LINKS if k != "session")
                      + "; missing: session", text)
        self.assertIn("CI (host) observed 1; QEMU observed 1; merge observed 1, reconstructed 0; metal 1", text)
        # the JSON form has the same content
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = tr.main(["lineage", "--decision", "0042", "--decisions", self.decisions, "--archive", self.archive,
                          "--traces", self.hand, "--no-git", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue()), json.loads(json.dumps(res)))

    def test_git_reconstructs_a_squash_merge_and_nothing_else(self):
        def git(args):     # #999 was squash-merged on main; nothing else is known
            if args[0] == "log" and "--grep=(#999)" in args:
                return f"{ti.OTHER}\tdocs: x (#999)\n"
            return ""
        res = self.lineage(git=git)
        p999 = next(p for p in res["prs"] if p["pr"] == 999)
        self.assertEqual(p999["links"]["merge"], "reconstructed")
        self.assertEqual({v for k, v in p999["links"].items() if k != "merge"}, {"missing"})
        self.assertEqual(res["totals"]["merge_reconstructed"], 1)

    def test_the_cap_and_no_decision_trace(self):
        res = self.lineage(git=None, max_prs=2)
        self.assertEqual([p["pr"] for p in res["prs"]], [11, 12])
        self.assertEqual(res["not_followed"], [13, 14, 15, 999])
        self.assertTrue(any("over the cap of 2" in n for n in res["notes"]))
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = tr.main(["lineage", "--decision", "adr:0077", "--decisions", self.decisions, "--archive",
                          self.archive, "--traces", self.hand, "--no-git"])
        self.assertEqual(rc, 1)
        self.assertIn("no decision trace of adr:0077", out.getvalue())
        with contextlib.redirect_stderr(err):
            rc = tr.main(["lineage", "--decision", "adr:42", "--no-git"])
        self.assertEqual(rc, 2)

    def test_the_latest_revision_wins(self):
        # a later revision, archived per revision (the weekly archive's form) beside the committed reconstruction
        new = self.repo.commit({"docs/adr/0042-test.md": td.adr(td.ACCEPTED, "Amended: a note.\n")},
                               "docs(adr): ADR 0042 amended (#16)", "2026-01-06T09:00:00Z")
        d = os.path.join(self.dir, "rev")
        res = dm.reconstruct(self.repo.d, "HEAD", "0042", d, repo="example/repo", gh_fn=td.fake_gh(td.PRS),
                             per_revision=True)
        self.assertEqual(res["trace_id"], dm.decision_trace_id("example/repo", DID, new))
        self.put(f"2026-01/{res['trace_id']}/trace.jsonl", res["out"])
        got = self.lineage(git=None)
        self.assertEqual(got["decision_trace"]["trace_id"], res["trace_id"])
        self.assertEqual(len(got["candidates"]), 2)
        self.assertIn(16, [p["pr"] for p in got["prs"]])


class GhWithPrView(tac.FakeGh):
    """The archive's stand-in gh, which also answers `gh pr view` (read-only) from test_decisions' pull requests."""

    def __call__(self, args):
        if args[1:3] == ["pr", "view"]:
            self.calls.append(list(args))
            return td.fake_gh(td.PRS)(args[1:])
        return super().__call__(args)


class ArchiveDecisions(unittest.TestCase):
    """ADR 0042 changed on 2026-01-02 and -03; ADR 0043 on -04, ADR 0044 on -05."""

    def setUp(self):
        clean_git_env(self)
        self.t = tempfile.mkdtemp(prefix="archive-decisions-test-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.repo = td.build(os.path.join(self.t, "repo"))
        self.arch = os.path.join(self.t, "docs", "factory", "traces", "archive")
        self.hand = os.path.join(self.t, "docs", "factory", "traces")
        self.cps = os.path.join(self.hand, "checkpoints")
        os.makedirs(self.arch)
        self.n = 0

    def collect(self, since, until, **kw):
        self.n += 1
        out = os.path.join(self.t, f"out{self.n}")
        kw.setdefault("decisions", True)
        res = archive.collect(since, until, out, tac.REPO, GhWithPrView(), archive_dir=self.arch,
                              traces_dir=self.hand, env={}, say=lambda *_: None, checkpoints_dir=self.cps,
                              repo_dir=self.repo.d, ref="HEAD", **kw)
        return out, res, [d for d in res["index"] if d.get("kind") == "decision"]

    def test_a_changed_adr_is_archived_and_an_unchanged_one_is_not(self):
        out, res, lines = self.collect("2026-01-02", "2026-01-03")
        self.assertEqual([d["decision_id"] for d in lines], [DID])
        d = lines[0]
        tid = dm.decision_trace_id(tac.REPO, DID, self.repo.accepted)
        self.assertEqual((d["status"], d["trace_id"], d["month"], d["head_commit"]),
                         ("archived", tid, "2026-01", self.repo.accepted))
        self.assertEqual(d["path"], f"{archive.ARCHIVE_REL}/2026-01/{tid}/")
        path = os.path.join(out, "2026-01", tid, "trace.jsonl")
        lines_ = tr.read_lines(path)
        self.assertEqual([p for p in tr.validate(lines_) if not p.startswith("incomplete:")], [])
        evs = [json.loads(x) for x in lines_]
        self.assertEqual({e["run"]["kind"] for e in evs}, {"decision"})
        self.assertTrue(any(e["op"]["name"] == "decision.accepted" for e in evs))   # gh pr view was read
        self.assertEqual({(e.get("attrs") or {}).get("provenance") for e in evs if e["op"]["name"] != "trace.incomplete"},
                         {"reconstructed"})
        self.assertEqual(archive.check(out), [])
        self.assertIn(f"2026-01/{tid}/trace.jsonl", archive.payload(out))
        self.assertIn("Decision traces (ADR 0088 D3.2", archive.pr_body(out, "2026-01-03"))
        # the next days: 0043 and 0044 changed, 0042 did not
        _out, _res, lines = self.collect("2026-01-04", "2026-01-05")
        self.assertEqual([d["decision_id"] for d in lines], ["adr:0043", "adr:0044"])

    def test_a_revision_is_archived_once_and_a_new_one_beside_it(self):
        out, _res, lines = self.collect("2026-01-02", "2026-01-03")
        first = lines[0]["trace_id"]
        self.assertEqual(archive.install(out, self.arch, "2026-01-03", checkpoints_dir=self.cps)[0], 0)
        # the same window again: the revision is archived already, skipped, nothing new
        out2, res2, lines2 = self.collect("2026-01-02", "2026-01-03")
        self.assertEqual(lines2, [])
        self.assertTrue(any(s["trace_id"] == first and "already archived" in s["why"] for s in res2["skipped"]))
        self.assertEqual(archive.payload(out2), [])
        # a new revision: a new trace beside the older one, which stays
        new = self.repo.commit({"docs/adr/0042-test.md": td.adr(td.ACCEPTED, "Amended.\n")},
                               "docs(adr): ADR 0042 amended (#16)", "2026-01-10T09:00:00Z")
        out3, _res3, lines3 = self.collect("2026-01-10", "2026-01-10")
        self.assertEqual(len(lines3), 1)
        self.assertEqual(lines3[0]["trace_id"], dm.decision_trace_id(tac.REPO, DID, new))
        self.assertNotEqual(lines3[0]["trace_id"], first)
        self.assertEqual(archive.install(out3, self.arch, "2026-01-10", checkpoints_dir=self.cps)[0], 0)
        kept = sorted(os.listdir(os.path.join(self.arch, "2026-01")))
        self.assertIn(first, kept)
        self.assertIn(lines3[0]["trace_id"], kept)
        # lineage reads both and follows the newer one
        res = tr.decision_lineage(DID, decisions_dir=None, archive_dir=self.arch, traces_dir=self.hand, git=None)
        self.assertEqual(res["decision_trace"]["trace_id"], lines3[0]["trace_id"])
        self.assertEqual(len(res["candidates"]), 2)
        # and the monthly metrics do not count a decision trace as a run
        runs, bad = metrics.load([self.arch])
        self.assertEqual((runs, bad), ({}, []))

    def test_a_checkpointed_month_and_the_defaults(self):
        os.makedirs(self.cps)
        with open(os.path.join(self.cps, "2026-01.json"), "w") as f:
            f.write("{}")
        _out, _res, lines = self.collect("2026-01-02", "2026-01-03")
        self.assertEqual(lines[0]["status"], "not_archived")
        self.assertIn("checkpoint", lines[0]["problems"][0])
        # the Python default is off, like --ci
        _out, _res, lines = self.collect("2026-01-02", "2026-01-03", decisions=False)
        self.assertEqual(lines, [])
        # the CLI default is on; --no-decisions turns it off
        seen = []

        def fake_collect(*a, **kw):
            seen.append(kw)
            return {"index": [], "skipped": [], "listing": []}
        real = archive.collect
        archive.collect = fake_collect
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                archive.main(["collect", "--since", "2026-01-02", "--until", "2026-01-03", "--out", "x"])
                archive.main(["collect", "--since", "2026-01-02", "--until", "2026-01-03", "--out", "x",
                              "--no-decisions"])
        finally:
            archive.collect = real
        self.assertEqual([k["decisions"] for k in seen], [True, False])

    def test_a_reconstruction_failure_is_named(self):
        def broken(args):
            if args[:1] == ["log"] and "-1" in args:
                raise subprocess.CalledProcessError(128, ["git"])
            return archive._git_in(self.repo.d)(args)
        _out, _res, lines = self.collect("2026-01-02", "2026-01-03", git=broken)
        self.assertEqual((lines[0]["status"], lines[0]["decision_id"]), ("no_run_facts", DID))


if __name__ == "__main__":
    unittest.main()
