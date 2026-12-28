# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The CI traces in the trace archive (ADR 0085 Amendment A2.2's retention rule, on A1.1's archive):
tools/factory/archive.py collect --ci. gh is a stand-in and the artifacts are built here with `trace.py ci-emit`;
nothing reaches GitHub."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import archive  # noqa: E402
import metrics  # noqa: E402

tr = metrics.tracemod()
REPO = "hookprobe/hookprobe"
HEAD = "1" * 40       # the head commit of PR #12
MERGE = "2" * 40      # its squash merge on main
OPEN_HEAD = "5" * 40  # the head commit of PR #13, never merged


def gate(name, status="pass"):
    return {"gate": name, "desc": name, "status": status, "seconds": 3, "failed_steps": 0, "log": "/x"}


def run(rid, event="push", sha=MERGE, created="2026-12-14T10:00:00Z", branch="main", prs=()):
    return {"id": rid, "status": "completed", "conclusion": "success", "event": event, "head_sha": sha,
            "head_branch": branch, "created_at": created, "pull_requests": list(prs)}


class FakeGh:
    """gh: run listings per workflow (filtered by event, branch, head_sha), `pr list` of merged pull requests, and
    `run download -n NAME` from prepared directories keyed by (run id, artifact name)."""

    def __init__(self, runs=None, merged=None, artifacts=None):
        self.runs = runs or {}          # workflow -> [run dict]
        self.merged = merged or []      # [{"number", "headRefOid", "mergedAt"}]
        self.artifacts = artifacts or {}
        self.no_artifact_listing = False
        self.remaining = None           # `gh api rate_limit`: None = the endpoint is not answered (unknown)
        self.calls = []

    def __call__(self, args):
        self.calls.append(list(args))
        assert args[0] == "gh"
        a = args[1:]
        assert a[0] in ("api", "pr", "run"), args
        if a[0] == "api":
            assert "-X" not in a and "--method" not in a, "gh must stay read-only"
            if a[1] == "rate_limit":
                if self.remaining is None:
                    raise subprocess.CalledProcessError(1, args)
                return str(self.remaining).encode()
            q = next(x for x in a if x.startswith("repos/"))
            m = re.match(r"^repos/[^/]+/[^/]+/actions/runs/(\d+)/artifacts", q)
            if m:
                if self.no_artifact_listing:
                    raise subprocess.CalledProcessError(1, args)
                return json.dumps([{"name": n, "expired": False} for r, n in self.artifacts
                                   if r == int(m.group(1))]).encode()
            wf = re.search(r"/workflows/([^/]+)/runs", q).group(1)
            p = {k: v[0] for k, v in parse_qs(urlparse(q).query).items()}
            rs = [r for r in self.runs.get(wf, [])
                  if (not p.get("event") or r["event"] == p["event"])
                  and (not p.get("branch") or r["head_branch"] == p["branch"])
                  and (not p.get("head_sha") or r["head_sha"] == p["head_sha"])]
            if p.get("status") in archive.UNFINISHED:
                return json.dumps([r["id"] for r in rs if r["status"] == p["status"]]).encode()
            rs = [r for r in rs if r["status"] == "completed"]
            if "created" in p:
                a_, b_ = p["created"].split("..")
                rs = [r for r in rs if a_ <= r["created_at"] <= b_]
            if "status=success" in q:           # the factory listing (metrics.list_runs): none here
                rs = []
            if "--paginate" in a:
                return json.dumps({"total": len(rs), "runs": rs}).encode()
            return str(len(rs)).encode()
        if a[:2] == ["pr", "list"]:
            assert "merged" in a and "--search" in a
            return json.dumps(self.merged).encode()
        if a[:2] == ["run", "download"]:
            key = (int(a[2]), a[a.index("-n") + 1])
            if key not in self.artifacts:
                raise subprocess.CalledProcessError(1, args)
            shutil.copytree(self.artifacts[key], a[a.index("-D") + 1], symlinks=True)
            return b""
        raise AssertionError(f"unexpected gh call {args}")


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="archive-ci-test-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.arch = os.path.join(self.t, "repo", "docs", "factory", "traces", "archive")
        self.hand = os.path.join(self.t, "repo", "docs", "factory", "traces")
        self.cps = os.path.join(self.hand, "checkpoints")
        os.makedirs(self.arch)
        self.out = os.path.join(self.t, "out")
        self.n = 0

    def part(self, rid, gates, workflow="ci", sha=MERGE, pr=None, run_id=None):
        """One job's artifact: out/ci/trace/trace.jsonl as ci.yml uploads it (path out/ci), from ci-emit."""
        self.n += 1
        d = os.path.join(self.t, "art", str(self.n))
        os.makedirs(d)
        res_path = os.path.join(self.t, f"results-{self.n}.json")
        with open(res_path, "w") as f:
            json.dump({"schema": 1, "overall": "pass", "gates": [gate(g) for g in gates]}, f)
        kw = {"pr": pr} if pr else {}
        res = tr.ci_emit(res_path, os.path.join(d, "trace"), env={}, say=lambda *_: None, sha=sha, repo=REPO,
                         run_id=str(run_id or rid), workflow=workflow, **kw)
        self.assertEqual(res["problems"], [])
        return d

    def collect(self, gh, **kw):
        kw.setdefault("checkpoints_dir", self.cps)
        return archive.collect("2026-12-14", "2026-12-15", self.out, REPO, gh, archive_dir=self.arch,
                               traces_dir=self.hand, env={}, say=lambda *_: None, ci=True, **kw)

    def line(self, res, rid):
        return next(d for d in res["index"] if d.get("run") == rid)

    def archived(self, rid):
        return os.path.join(self.out, "2026-12", tr.trace_id(REPO, rid), "trace.jsonl")


class Retention(Base):
    def test_a_push_run_whose_parts_merge_into_one_valid_trace(self):
        gh = FakeGh({"ci.yml": [run(700)]},
                    artifacts={(700, "gates-g0"): self.part(700, ["g0"]), (700, "gates-g1"): self.part(700, ["g1"])})
        res = self.collect(gh)
        ln = self.line(res, 700)
        self.assertEqual((ln["status"], ln["kind"], ln["workflow"], ln["event"]), ("archived", "ci", "ci.yml", "push"))
        self.assertEqual(ln["subject"], {"commits": [MERGE], "pr": None})
        self.assertEqual((ln["parts"], ln["problems"], ln["files"]), (2, [], 0))
        self.assertEqual(sorted(ln["artifacts_missing"]), ["gates-g3", "gates-g4-sbom"])
        lines = tr.read_lines(self.archived(700))
        self.assertEqual(tr.validate(lines), [])
        self.assertEqual({json.loads(x)["producer"] for x in lines}, {"ci-g0", "ci-g1"})
        self.assertEqual(ln["head"], tr.head_digest(lines))
        # no files/ for a CI trace, and the collection installs as any other
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.archived(700)), "files")))
        self.assertEqual(archive.check(self.out), [])
        code, _ = archive.install(self.out, self.arch, "2026-12-15", checkpoints_dir=self.cps)
        self.assertEqual(code, 0)
        # a second week skips it (by trace id), downloading nothing
        shutil.rmtree(self.out)
        gh2 = FakeGh(gh.runs, artifacts=gh.artifacts)
        res2 = self.collect(gh2)
        self.assertEqual([s["run"] for s in res2["skipped"]], [700])
        self.assertFalse([c for c in gh2.calls if c[1:3] == ["run", "download"]])

    def test_an_exhausted_api_allowance_stops_the_collection_and_says_so(self):
        gh = FakeGh({"ci.yml": [run(700)]},
                    artifacts={(700, "gates-g0"): self.part(700, ["g0"]), (700, "gates-g1"): self.part(700, ["g1"])})
        gh.remaining = archive.API_RESERVE - 1
        ln = self.line(self.collect(gh), 700)
        self.assertEqual(ln["status"], "not_archived")
        self.assertIn("the API allowance ran out (49 requests left", ln["problems"][0])
        self.assertEqual(ln["not_archived"], [{"name": "trace.jsonl", "reason": "rate_limit"}])
        self.assertNotIn("artifacts_missing", ln)                      # nothing is called missing that was not tried
        self.assertFalse([c for c in gh.calls if c[1:3] == ["run", "download"]])
        self.assertFalse(os.path.exists(self.archived(700)))
        shutil.rmtree(self.out)
        gh.remaining = archive.API_RESERVE                             # enough left: collected as before
        self.assertEqual(self.line(self.collect(gh), 700)["status"], "archived")

    def test_only_the_last_ci_run_of_a_merged_pr_is_kept_and_unmerged_prs_never(self):
        runs = [run(801, "pull_request", HEAD, "2026-12-13T08:00:00Z", "feat/x", [12]),
                run(802, "pull_request", HEAD, "2026-12-14T09:00:00Z", "feat/x", [12]),
                run(803, "pull_request", OPEN_HEAD, "2026-12-14T11:00:00Z", "feat/y", [13])]
        arts = {(rid, "gates-g0"): self.part(rid, ["g0"], sha=sha, pr=pr)
                for rid, sha, pr in ((801, HEAD, 12), (802, HEAD, 12), (803, OPEN_HEAD, 13))}
        gh = FakeGh({"ci.yml": runs}, merged=[{"number": 12, "headRefOid": HEAD, "mergedAt": "2026-12-15T09:00:00Z"}],
                    artifacts=arts)
        res = self.collect(gh)
        ci = [d for d in res["index"] if d.get("entry") == "run"]
        self.assertEqual([d["run"] for d in ci], [802])
        self.assertEqual(ci[0]["subject"], {"commits": [HEAD], "pr": 12})
        self.assertEqual(ci[0]["status"], "archived")
        self.assertFalse(os.path.exists(self.archived(801)))
        self.assertFalse(os.path.exists(self.archived(803)))
        downloaded = {int(c[3]) for c in gh.calls if c[1:3] == ["run", "download"]}
        self.assertEqual(downloaded, {802})
        # the merged-PR search is read-only and bounded to the window
        pr_list = next(c for c in gh.calls if c[1:3] == ["pr", "list"])
        self.assertIn("merged:2026-12-14..2026-12-15", pr_list)

    def test_only_published_artifacts_are_downloaded_and_a_listing_failure_tries_them_all(self):
        arts = {(760, "gates-g0"): self.part(760, ["g0"])}
        gh = FakeGh({"ci.yml": [run(760)]}, artifacts=arts)
        ln = self.line(self.collect(gh), 760)
        self.assertEqual(ln["status"], "archived")
        self.assertEqual([c[c.index("-n") + 1] for c in gh.calls if c[1:3] == ["run", "download"]], ["gates-g0"])
        shutil.rmtree(self.out)
        gh2 = FakeGh({"ci.yml": [run(760)]}, artifacts=arts)
        gh2.no_artifact_listing = True
        ln = self.line(self.collect(gh2), 760)
        self.assertEqual(ln["status"], "archived")
        self.assertEqual(len([c for c in gh2.calls if c[1:3] == ["run", "download"]]), 4)
        self.assertEqual(sorted(ln["artifacts_missing"]), ["gates-g1", "gates-g3", "gates-g4-sbom"])

    def test_a_run_that_has_not_finished_is_named_and_a_bench_run_is_taken_later(self):
        waiting = dict(run(70, created="2026-12-15T04:41:00Z"), status="waiting", conclusion=None)
        late = dict(run(71, created="2026-12-15T05:00:00Z"), status="in_progress", conclusion=None)
        res = self.collect(FakeGh({"metal.yml": [waiting], "nightly.yml": [late]}))
        said = [x["problem"] for x in res["index"] if x["entry"] == "listing"]
        self.assertTrue(any("metal.yml run 70 had not finished (waiting)" in s and "looks back" in s for s in said), said)
        self.assertTrue(any("nightly.yml run 71" in s and "Collect again from 2026-12-14" in s for s in said), said)
        # the reviewer approved it after the window: the next week's collection takes it
        done = run(72, created="2026-12-10T04:41:00Z")
        self.out = os.path.join(self.t, "out2")
        res = self.collect(FakeGh({"metal.yml": [done], "nightly.yml": [dict(done, id=73)]}))
        self.assertEqual([x["run"] for x in res["index"] if x["entry"] == "run"], [72])

    def test_a_merged_pr_with_no_ci_run_is_named(self):
        gh = FakeGh({}, merged=[{"number": 14, "headRefOid": "6" * 40, "mergedAt": "2026-12-15T09:00:00Z"}])
        res = self.collect(gh)
        self.assertEqual([d["pr"] for d in res["index"] if d.get("entry") == "ci_missing"], [14])
        self.assertIn("PR #14", archive.pr_body(self.out, "2026-12-15"))

    def release_part(self, rid, sha=MERGE):
        """release.yml's candidate job: out/release-trace/trace.jsonl from release-emit (artifact release-trace)."""
        self.n += 1
        d = os.path.join(self.t, "art", str(self.n))
        dist = os.path.join(self.t, f"dist-{self.n}")
        os.makedirs(dist)
        with open(os.path.join(dist, "heqk.elf"), "wb") as f:
            f.write(b"elf")
        with open(os.path.join(dist, "SHA256SUMS"), "w") as f:
            f.write(tr.digest(b"elf")[7:] + "  heqk.elf\n")
        res = tr.release_emit(os.path.join(dist, "SHA256SUMS"), dist, d, env={}, say=lambda *_: None, sha=sha,
                              repo=REPO, run_id=str(rid), workflow="release", tag="v0.0.26")
        self.assertEqual(res["problems"], [])
        return d

    def test_nightly_release_metal_and_arm_gates_every_run(self):
        arts = {(901, "nightly-traces"): self.part(901, ["g2"], workflow="nightly"),
                (902, "release-gates"): self.part(902, ["g0", "g1"], workflow="release"),
                (902, "release-trace"): self.release_part(902),
                (903, "arm-gates"): self.part(903, ["g1"], workflow="arm-gates")}
        mdir = os.path.join(self.t, "art", "metal")
        bench = os.path.join(self.t, "bench.json")
        with open(bench, "w") as f:
            json.dump({"device": "cm5-bench-1", "board_revision": "1.0", "firmware": "2025-01",
                       "image_digest": "4" * 64, "result": "pass"}, f)
        res = tr.metal_emit(bench, os.path.join(mdir, "trace"), env={}, say=lambda *_: None, repo=REPO,
                            run_id="904", sha=MERGE, workflow="metal")
        self.assertEqual(res["problems"], [])
        arts[(904, "metal-g6")] = mdir
        gh = FakeGh({"nightly.yml": [run(901, "schedule")], "release.yml": [run(902, "push", branch="v0.0.26")],
                     "arm-gates.yml": [run(903, "schedule")], "metal.yml": [run(904, "workflow_dispatch")]},
                    artifacts=arts)
        res = self.collect(gh)
        got = {d["run"]: (d["kind"], d["status"]) for d in res["index"] if d.get("entry") == "run"}
        self.assertEqual(got, {901: ("ci", "archived"), 902: ("release", "archived"), 903: ("ci", "archived"),
                               904: ("metal", "archived")})
        # the release run: the gates' ci part and the candidate's release part, one valid trace
        lines = tr.read_lines(self.archived(902))
        self.assertEqual(tr.validate(lines), [])
        self.assertEqual({json.loads(x)["producer"] for x in lines}, {"ci-g0-g1", "release"})
        self.assertEqual(self.line(res, 902)["parts"], 2)

    def test_build_heqk_the_qemu_gate_as_ci_yml(self):
        """build-heqk.yml (path-filtered): pushes to main, and the last pull_request run of each merged pull
        request; an unmerged one never; a merged pull request it never ran on is not `ci_missing` for it."""
        heqk = [run(951), run(952, "pull_request", HEAD, "2026-12-13T08:00:00Z", "feat/x", [12]),
                run(953, "pull_request", HEAD, "2026-12-14T09:00:00Z", "feat/x", [12]),
                run(954, "pull_request", OPEN_HEAD, "2026-12-14T11:00:00Z", "feat/y", [13])]
        arts = {(rid, "heqk-qemu-trace"): self.part(rid, ["g2v"], workflow="build-heqk", sha=sha, pr=pr)
                for rid, sha, pr in ((951, MERGE, None), (952, HEAD, 12), (953, HEAD, 12), (954, OPEN_HEAD, 13))}
        arts[(960, "gates-g0")] = self.part(960, ["g0"], sha=HEAD, pr=12)
        gh = FakeGh({"build-heqk.yml": heqk,
                     "ci.yml": [run(960, "pull_request", HEAD, "2026-12-14T09:00:00Z", "feat/x", [12])]},
                    merged=[{"number": 12, "headRefOid": HEAD, "mergedAt": "2026-12-15T09:00:00Z"},
                            {"number": 15, "headRefOid": "7" * 40, "mergedAt": "2026-12-15T10:00:00Z"}],
                    artifacts=arts)
        res = self.collect(gh)
        runs = [(d["run"], d["workflow"], d["status"]) for d in res["index"] if d.get("entry") == "run"]
        # the cap order: the merged pull request's ci.yml run, then its QEMU run, then the pushes
        self.assertEqual(runs, [(960, "ci.yml", "archived"), (953, "build-heqk.yml", "archived"),
                                (951, "build-heqk.yml", "archived")])
        self.assertEqual([d["pr"] for d in res["index"] if d.get("entry") == "ci_missing"], [15])
        ev = [json.loads(x) for x in tr.read_lines(self.archived(953))]
        g = [e for e in ev if e["op"]["name"] == "gate.ran"][0]
        self.assertNotIn("substrate", g["attrs"])          # g2v: no substrate is claimed (D9)
        self.assertIn(tr.SUBSTRATE_UNCLAIMED, g["attrs"])
        self.assertEqual(archive.CI_WORKFLOWS["build-heqk.yml"], ("heqk-qemu-trace",))
        self.assertEqual(archive.CI_WORKFLOWS["release.yml"], ("release-gates", "release-trace"))


class Refusals(Base):
    def test_a_run_whose_parts_clash_is_archived_with_its_problems(self):
        # two jobs that wrote under the same producer: seq 1, 2, 3 twice; the merged trace is invalid
        gh = FakeGh({"ci.yml": [run(710)]},
                    artifacts={(710, "gates-g0"): self.part(710, ["g0"]), (710, "gates-g1"): self.part(710, ["g0"])})
        res = self.collect(gh)
        ln = self.line(res, 710)
        self.assertEqual(ln["status"], "archived_invalid")
        self.assertTrue(any("seq" in p for p in ln["problems"]), ln["problems"])
        self.assertTrue(os.path.isfile(self.archived(710)))
        self.assertEqual(archive.check(self.out), [])

    def test_a_part_of_another_run_is_named(self):
        gh = FakeGh({"ci.yml": [run(711)]},
                    artifacts={(711, "gates-g0"): self.part(711, ["g0"]),
                               (711, "gates-g1"): self.part(711, ["g1"], run_id=999)})
        ln = self.line(self.collect(gh), 711)
        self.assertEqual(ln["status"], "archived_invalid")
        self.assertTrue(any("not " + tr.trace_id(REPO, 711) in p or "trace ids" in p for p in ln["problems"]))

    def test_the_cap(self):
        runs = [run(720 + i) for i in range(3)]
        arts = {(720 + i, "gates-g0"): self.part(720 + i, ["g0"]) for i in range(3)}
        res = self.collect(FakeGh({"ci.yml": runs}, artifacts=arts), ci_cap=2)
        st = {d["run"]: d["status"] for d in res["index"] if d.get("entry") == "run"}
        self.assertEqual(sorted(st.values()), ["archived", "archived", "not_archived"])
        capped = next(d for d in res["index"] if d.get("status") == "not_archived")
        self.assertEqual(capped["not_archived"], [{"name": "trace.jsonl", "reason": "cap"}])
        self.assertFalse(os.path.exists(self.archived(capped["run"])))

    def test_the_cap_keeps_a_merged_pr_run_before_the_pushes(self):
        prun = run(726, "pull_request", HEAD, "2026-12-14T09:00:00Z", "feat/x", [12])
        gh = FakeGh({"ci.yml": [run(725), prun]},
                    merged=[{"number": 12, "headRefOid": HEAD, "mergedAt": "2026-12-15T09:00:00Z"}],
                    artifacts={(725, "gates-g0"): self.part(725, ["g0"]),
                               (726, "gates-g0"): self.part(726, ["g0"], sha=HEAD, pr=12)})
        res = self.collect(gh, ci_cap=1)
        st = {d["run"]: d["status"] for d in res["index"] if d.get("entry") == "run"}
        self.assertEqual(st, {726: "archived", 725: "not_archived"})

    def test_a_symlink_or_an_oversize_part_is_refused(self):
        d = self.part(730, ["g0"])
        secret = os.path.join(self.t, "elsewhere.jsonl")
        shutil.copy(os.path.join(self.part(730, ["g1"]), "trace", "trace.jsonl"), secret)
        os.makedirs(os.path.join(d, "linked"))
        os.symlink(secret, os.path.join(d, "linked", "trace.jsonl"))
        os.symlink(os.path.dirname(secret), os.path.join(d, "linkdir"))
        big = os.path.join(self.t, "art", "big")
        os.makedirs(os.path.join(big, "trace"))
        with open(os.path.join(big, "trace", "trace.jsonl"), "wb") as f:
            f.write(b"x" * (archive.TRACE_CAP + 1))
        gh = FakeGh({"ci.yml": [run(730)]}, artifacts={(730, "gates-g0"): d, (730, "gates-g1"): big})
        ln = self.line(self.collect(gh), 730)
        self.assertEqual(ln["parts"], 1)
        reasons = {x["name"]: x["reason"] for x in ln["not_archived"]}
        self.assertIn("link", reasons["0/linked/trace.jsonl"])
        self.assertIn("link", reasons["0/linkdir"])
        self.assertIn("cap", reasons["1/trace/trace.jsonl"])
        self.assertEqual(ln["status"], "archived_invalid")
        self.assertTrue(all(p.startswith("incomplete:") for p in ln["problems"]))
        # only the regular part was archived
        self.assertEqual({json.loads(x)["producer"] for x in tr.read_lines(self.archived(730))}, {"ci-g0"})

    def test_a_checkpointed_month_is_refused(self):
        os.makedirs(self.cps)
        with open(os.path.join(self.cps, "2026-12.json"), "w") as f:
            f.write("{}")
        gh = FakeGh({"ci.yml": [run(740)]}, artifacts={(740, "gates-g0"): self.part(740, ["g0"])})
        ln = self.line(self.collect(gh), 740)
        self.assertEqual(ln["status"], "not_archived")
        self.assertIn("checkpoint", ln["problems"][0])
        self.assertFalse(os.path.exists(self.archived(740)))
        self.assertFalse([c for c in gh.calls if c[1:3] == ["run", "download"]])

    def test_no_ci_leaves_the_ci_workflows_alone(self):
        gh = FakeGh({"ci.yml": [run(750)]}, artifacts={(750, "gates-g0"): self.part(750, ["g0"])})
        archive.collect("2026-12-14", "2026-12-15", self.out, REPO, gh, archive_dir=self.arch, traces_dir=self.hand,
                        env={}, say=lambda *_: None, checkpoints_dir=self.cps)
        self.assertFalse([c for c in gh.calls if "ci.yml" in " ".join(c) or c[1:3] == ["pr", "list"]])


class LineageFromTheArchive(Base):
    def test_lineage_observes_ci_gates_and_the_merge_commit_run(self):
        prun = run(802, "pull_request", HEAD, "2026-12-14T09:00:00Z", "feat/x", [12])
        gh = FakeGh({"ci.yml": [prun, run(803)]},
                    merged=[{"number": 12, "headRefOid": HEAD, "mergedAt": "2026-12-15T09:00:00Z"}],
                    artifacts={(802, "gates-g0"): self.part(802, ["g0"], sha=HEAD, pr=12),
                               (802, "gates-g3"): self.part(802, ["g3"], sha=HEAD, pr=12),
                               (803, "gates-g0"): self.part(803, ["g0"], sha=MERGE)})
        self.collect(gh)
        self.assertEqual(archive.install(self.out, self.arch, "2026-12-15", checkpoints_dir=self.cps)[0], 0)

        def git(args):      # the squash merge of PR #12 on main
            if args[0] == "log" and args[1] != "-1":
                return f"{MERGE}\tdocs: a change (#12)\n"
            raise RuntimeError("unexpected")
        res = tr.lineage(pr=12, archive_dir=self.arch, traces_dir=self.hand, git=git)
        got = {ln["link"]: ln["label"] for ln in res["links"]}
        self.assertEqual((got["ci-host"], got["ci-qemu"], got["post-merge"]), ("observed", "observed", "observed"))
        self.assertEqual(res["merge_commits"], [MERGE])
        tids = {ln["link"]: ln["traces"] for ln in res["links"]}
        self.assertEqual(tids["ci-host"], [tr.trace_id(REPO, 802)])
        self.assertEqual(tids["post-merge"], [tr.trace_id(REPO, 803)])


if __name__ == "__main__":
    unittest.main()
