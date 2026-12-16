# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0085 Amendment A2 (tools side): the subject on run.claimed (A2.1), `trace.py ci-emit` (A2.2), the release
events and `trace.py metal-emit` (A2.3), and `trace.py lineage` (A2.5) over a small synthetic archive. No network,
no git of the real repository: lineage gets a fake git function."""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("factory_trace", os.path.join(FACTORY, "trace.py"))
tr = sys.modules.get("factory_trace")
if tr is None:
    tr = importlib.util.module_from_spec(_spec)
    sys.modules["factory_trace"] = tr
    _spec.loader.exec_module(tr)

REPO = "hookprobe/hookprobe"
HEAD = "1" * 40          # a pull request's head commit
MERGE = "2" * 40         # its squash merge on main
OTHER = "3" * 40
IMAGE = "4" * 64
ENV = {}                 # no GitHub environment: every fact comes from the options

RESULTS = {
    "schema": 1, "ts": "2026-12-14T18:29:16+00:00", "run_id": "local", "sha": "", "ref": "", "workflow": "local",
    "overall": "fail",
    "gates": [
        {"gate": "g0", "desc": "hygiene", "status": "pass", "seconds": 46, "failed_steps": 0, "log": "/home/x/g0.log"},
        {"gate": "g2", "desc": "QEMU boot gate", "status": "fail", "seconds": 300, "failed_steps": 1, "log": "/x"},
        {"gate": "g3", "desc": "Mission Control e2e", "status": "skip", "seconds": 1, "failed_steps": 0, "log": "/x"},
        {"gate": "g6", "desc": "metal gate", "status": "pass", "seconds": 9, "failed_steps": 0, "log": "/x"},
    ],
}


def quiet():
    return contextlib.redirect_stdout(io.StringIO())


def events(path):
    return [json.loads(l) for l in tr.read_lines(path)]


class Dir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.said = []

    def tearDown(self):
        self.tmp.cleanup()

    def say(self, text):
        self.said.append(text)

    def write(self, name, doc):
        p = os.path.join(self.dir, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(doc if isinstance(doc, str) else json.dumps(doc))
        return p


def claimed(kind="ci", corr=None, subject=None, status="ok", producer="ci"):
    """One run.claimed line, valid on its own (seq 1, prev null)."""
    tid = tr.trace_id(REPO, 9)
    ev = {"schema": tr.SCHEMA_ID, "event_id": tr.new_event_id(), "producer": producer, "seq": 1,
          "trace": {"trace_id": tid, "span_id": tr.new_span_id(), "parent_span_id": tr.attempt_span_id(tid, 1)},
          "run": {"kind": kind, "type": "ci", "attempt": 1, "correlation_id": corr or f"commit:{HEAD}"},
          "actor": {"kind": "job", "id": "ci"}, "time": {"occurred_at": tr.utc_now(), "recorded_at": tr.utc_now()},
          "op": {"name": "run.claimed", "status": status}, "inputs": [], "outputs": [], "causation_id": None,
          "prev": None, "attrs": {}}
    if subject is not None:
        ev["attrs"]["subject"] = subject
    return ev


def one(ev):
    return tr.validate([tr.encode(ev)])


class Subject(unittest.TestCase):
    def assertProblem(self, ev, part):
        probs = one(ev)
        self.assertTrue(any(part in p for p in probs), probs)

    def test_valid_subjects(self):
        self.assertEqual(one(claimed(subject={"commits": [HEAD], "pr": None})), [])
        self.assertEqual(one(claimed(corr="change:12", subject={"commits": [HEAD], "pr": 12})), [])
        self.assertEqual(one(claimed(corr="change:12", subject={"commits": [], "pr": 12})), [])
        # a factory run may carry one (optional), with its own correlation
        self.assertEqual(one(claimed(kind="factory", corr="issue:5", subject={"commits": [HEAD], "pr": None})), [])

    def test_shape(self):
        self.assertProblem(claimed(subject={"commits": [HEAD[:12]], "pr": None}), "full sha")
        self.assertProblem(claimed(subject={"commits": ["A" * 40], "pr": None}), "full sha")
        self.assertProblem(claimed(subject={"commits": [HEAD, HEAD], "pr": None}), "named twice")
        many = [f"{i:040x}" for i in range(tr.SUBJECT_MAX + 1)]
        self.assertProblem(claimed(subject={"commits": many, "pr": None}), "at most 50")
        self.assertProblem(claimed(subject={"commits": [HEAD], "pr": 0}), "positive integer")
        self.assertProblem(claimed(subject={"commits": [HEAD], "pr": True}), "positive integer")
        self.assertProblem(claimed(subject={"commits": [HEAD], "pr": "12"}), "positive integer")
        self.assertProblem(claimed(subject={"commits": [], "pr": None}), "names no commit")
        self.assertProblem(claimed(subject={"commits": [HEAD]}), "missing `pr`")
        self.assertProblem(claimed(subject={"commits": [HEAD], "pr": None, "branch": "x"}), "unknown field")
        self.assertProblem(claimed(subject="x"), "must be an object")

    def test_correlation_forms(self):
        self.assertProblem(claimed(corr="change:0", subject={"commits": [], "pr": 1}), "change:<pr> or commit:<sha>")
        self.assertProblem(claimed(corr="commit:abc", subject={"commits": [HEAD], "pr": None}), "commit:<sha>")
        self.assertProblem(claimed(kind="ci", corr="issue:3", subject={"commits": [HEAD], "pr": None}), "change:<pr>")
        self.assertProblem(claimed(kind="factory", corr="change:3"), "issue:<n>")
        # the correlation names what the subject says
        self.assertProblem(claimed(corr="change:12", subject={"commits": [HEAD], "pr": 13}), "subject.pr is 13")
        self.assertProblem(claimed(corr=f"commit:{OTHER}", subject={"commits": [HEAD], "pr": None}), "does not hold")

    def test_required_on_the_new_kinds_and_only_on_run_claimed(self):
        self.assertProblem(claimed(kind="ci"), "without attrs.subject")
        self.assertProblem(claimed(kind="metal"), "without attrs.subject")
        self.assertEqual(one(claimed(kind="factory", corr="issue:5")), [])
        ev = claimed(subject={"commits": [HEAD], "pr": None})
        ev["op"]["name"] = "run.ended"
        self.assertProblem(ev, "run.claimed only")


class CiEmit(Dir):
    def emit(self, doc=RESULTS, **kw):
        kw.setdefault("sha", HEAD)
        return tr.ci_emit(self.write("gate-results.json", doc), os.path.join(self.dir, "out"), env=ENV,
                          say=self.say, **kw)

    def test_a_pull_request_run(self):
        res = self.emit(pr=12, repo=REPO, run_id="777", workflow="CI")
        self.assertEqual(res["problems"], [])
        evs = events(res["path"])
        self.assertEqual(tr.validate(tr.read_lines(res["path"])), [])
        self.assertEqual([(e["op"]["name"], e["op"]["status"]) for e in evs],
                         [("run.claimed", "ok"), ("gate.ran", "ok"), ("gate.ran", "failed"), ("gate.ran", "skipped"),
                          ("gate.ran", "ok"), ("run.ended", "failed")])
        self.assertEqual({e["trace"]["trace_id"] for e in evs}, {tr.trace_id(REPO, "777")})
        self.assertEqual(evs[0]["run"], {"kind": "ci", "type": "CI", "attempt": 1, "correlation_id": "change:12"})
        self.assertEqual(evs[0]["attrs"]["subject"], {"commits": [HEAD], "pr": 12})
        gates = {e["attrs"]["gate"]: e["attrs"] for e in evs if e["op"]["name"] == "gate.ran"}
        self.assertEqual((gates["g0"]["substrate"], gates["g2"]["substrate"], gates["g3"]["substrate"]),
                         ("host", "qemu", "qemu"))
        # g6 is in no substrate map: no claim (D9), and the event says so
        self.assertNotIn("substrate", gates["g6"])
        self.assertIn("no substrate is known", gates["g6"][tr.SUBSTRATE_UNCLAIMED])
        self.assertNotIn("/home/", json.dumps(evs))     # the log paths are not copied
        self.assertEqual(evs[-1]["causation_id"], evs[0]["event_id"])

    def test_the_jobs_of_one_run_merge_into_one_valid_trace(self):
        # Every job of a run shares its trace id (D1): each part must be its own producer, or the merge repeats seq.
        parts = []
        for name, gates in (("a", ["g0"]), ("b", ["g1"]), ("c", ["g0", "g1", "g4", "g4r"][2:])):
            doc = {"gates": [dict(RESULTS["gates"][0], gate=g) for g in gates]}
            res = tr.ci_emit(self.write(f"{name}.json", doc), os.path.join(self.dir, name), env=ENV, say=self.say,
                             sha=HEAD, repo=REPO, run_id="900", workflow="ci")
            parts.append(res["path"])
        self.assertEqual([events(p)[0]["producer"] for p in parts], ["ci-g0", "ci-g1", "ci-g4-g4r"])
        merged = os.path.join(self.dir, "merged.jsonl")
        with quiet():
            tr.main(["merge", "--out", merged] + parts)
        self.assertEqual(tr.validate(tr.read_lines(merged)), [])

    def test_a_producer_from_odd_gate_names_is_still_valid(self):
        p = tr.ci_producer({"gates": [{"gate": "Not A Gate!"}]})
        self.assertRegex(p, r"^ci-[0-9a-f]{12}$")
        self.assertTrue(tr.PRODUCER_RX.match(tr.ci_producer({"gates": [{"gate": f"g{i}"} for i in range(20)]})))

    def test_a_push_run_reads_the_github_environment(self):
        ev_file = self.write("event.json", {"ref": "refs/heads/main"})
        env = {"GITHUB_REPOSITORY": REPO, "GITHUB_RUN_ID": "55", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_SHA": MERGE,
               "GITHUB_REF": "refs/heads/main", "GITHUB_WORKFLOW": "nightly", "GITHUB_EVENT_PATH": ev_file}
        res = tr.ci_emit(self.write("r.json", RESULTS), os.path.join(self.dir, "o"), env=env, say=self.say)
        evs = events(res["path"])
        self.assertEqual(evs[0]["run"], {"kind": "ci", "type": "nightly", "attempt": 2,
                                         "correlation_id": f"commit:{MERGE}"})
        self.assertEqual(evs[0]["attrs"]["subject"], {"commits": [MERGE], "pr": None})

    def test_a_pull_request_event_names_the_head_not_the_merge_ref(self):
        ev_file = self.write("event.json", {"pull_request": {"number": 31, "head": {"sha": HEAD}}})
        env = {"GITHUB_REPOSITORY": REPO, "GITHUB_RUN_ID": "56", "GITHUB_SHA": OTHER,
               "GITHUB_REF": "refs/pull/31/merge", "GITHUB_EVENT_PATH": ev_file}
        res = tr.ci_emit(self.write("r.json", RESULTS), os.path.join(self.dir, "o"), env=env, say=self.say)
        self.assertEqual(events(res["path"])[0]["attrs"]["subject"], {"commits": [HEAD], "pr": 31})

    def test_bad_input_writes_nothing_and_never_fails(self):
        out = os.path.join(self.dir, "out")
        for doc in ("not json", {"gates": "x"}, [1, 2]):
            res = tr.ci_emit(self.write("bad.json", doc), out, env=ENV, say=self.say, sha=HEAD)
            self.assertIsNone(res["path"])
        res = tr.ci_emit(os.path.join(self.dir, "missing.json"), out, env=ENV, say=self.say, sha=HEAD)
        self.assertIsNone(res["path"])
        # no subject at all: nothing is invented
        res = tr.ci_emit(self.write("r.json", RESULTS), out, env=ENV, say=self.say)
        self.assertIsNone(res["path"])
        self.assertIn("no commit and no pull request", self.said[-1])
        # a short sha is not a commit id
        res = tr.ci_emit(self.write("r.json", RESULTS), out, env=ENV, say=self.say, sha="abc1234")
        self.assertIsNone(res["path"])
        self.assertFalse(os.path.exists(os.path.join(out, "trace.jsonl")))
        # malformed gate entries are skipped and counted
        doc = dict(RESULTS, gates=[{"gate": "rm -rf"}, "x", RESULTS["gates"][0]])
        res = self.emit(doc)
        evs = events(res["path"])
        self.assertEqual(sum(e["op"]["name"] == "gate.ran" for e in evs), 1)
        self.assertEqual(evs[-1]["attrs"]["entries_not_read"], 2)
        # the CLI exits 0 on bad input
        with quiet():
            self.assertEqual(tr.main(["ci-emit", "--results", os.path.join(self.dir, "nope"), "--out", out]), 0)


class MetalAndRelease(Dir):
    BENCH = {"device": "cm5-bench-1", "board_revision": "1.0", "firmware": "2025-05-08",
             "image_digest": "sha256:" + IMAGE, "result": "pass"}

    def test_metal_emit(self):
        res = tr.metal_emit(self.write("bench.json", self.BENCH), os.path.join(self.dir, "o"), env=ENV,
                            say=self.say, sha=MERGE, run_id="88", repo=REPO, workflow="metal")
        evs = events(res["path"])
        self.assertEqual(tr.validate(tr.read_lines(res["path"])), [])
        g = [e for e in evs if e["op"]["name"] == "gate.ran"][0]
        self.assertEqual((g["op"]["status"], g["actor"]["id"], g["attrs"]["substrate"]), ("ok", "g6", "metal"))
        self.assertEqual(g["attrs"]["image_digest"], "sha256:" + IMAGE)
        self.assertEqual(g["attrs"]["not_recorded"], [])
        self.assertEqual(evs[0]["run"]["kind"], "metal")

    def test_a_missing_field_is_not_recorded_never_invented(self):
        bench = dict(self.BENCH, image_digest="not-a-digest", result="fail")
        del bench["firmware"]
        res = tr.metal_emit(self.write("bench.json", bench), os.path.join(self.dir, "o"), env=ENV, say=self.say,
                            sha=MERGE)
        g = [e for e in events(res["path"]) if e["op"]["name"] == "gate.ran"][0]
        self.assertEqual(g["op"]["status"], "failed")
        self.assertEqual((g["attrs"]["firmware"], g["attrs"]["image_digest"]), ("not_recorded", "not_recorded"))
        self.assertEqual(g["attrs"]["not_recorded"], ["firmware", "image_digest"])
        self.assertEqual(g["attrs"]["device"], "cm5-bench-1")
        # a bare 64-hex digest is the same digest
        res = tr.metal_emit(self.write("b2.json", dict(self.BENCH, image_digest=IMAGE)), os.path.join(self.dir, "p"),
                            env=ENV, say=self.say, sha=MERGE)
        g = [e for e in events(res["path"]) if e["op"]["name"] == "gate.ran"][0]
        self.assertEqual(g["attrs"]["image_digest"], "sha256:" + IMAGE)

    def test_the_validator_on_metal_fields(self):
        ev = claimed(kind="metal", subject={"commits": [MERGE], "pr": None}, corr=f"commit:{MERGE}")
        ev["op"]["name"], ev["actor"] = "gate.ran", {"kind": "gate", "id": "g6"}
        ev["attrs"] = {"substrate": "metal", "device": "d", "board_revision": "not_recorded", "firmware": "f",
                       "image_digest": "not_recorded"}
        self.assertEqual(one(ev), [])
        ev["attrs"]["image_digest"] = "sha256:xyz"
        self.assertTrue(any("image_digest" in p for p in one(ev)))
        ev["attrs"]["image_digest"] = "not_recorded"
        ev["attrs"]["device"] = ""
        self.assertTrue(any("without device" in p for p in one(ev)))
        # a ci gate.ran with neither a substrate nor the unclaimed statement is still refused (D9)
        ev["attrs"] = {"gate": "g9"}
        self.assertTrue(any("without attrs.substrate" in p for p in one(ev)))
        ev["attrs"] = {"substrate": "host", tr.SUBSTRATE_UNCLAIMED: "x"}
        self.assertTrue(any("together" in p for p in one(ev)))

    def artifact(self, name, attrs, actor=None):
        ev = claimed(kind="release", subject={"commits": [MERGE], "pr": None}, corr=f"commit:{MERGE}")
        ev["op"]["name"] = name
        ev["attrs"] = attrs
        if actor:
            ev["actor"] = actor
        return ev

    def test_artifact_events(self):
        self.assertIn("artifact.built", tr.EVENT_NAMES)
        self.assertIn("artifact.signed", tr.EVENT_NAMES)
        built = {"name": "heqk8.img", "sha256": IMAGE, "size": 1024}
        self.assertEqual(one(self.artifact("artifact.built", built)), [])
        for k in ("name", "sha256", "size"):
            self.assertTrue(any(f"attrs.{k}" in p for p in one(self.artifact("artifact.built",
                                                                               {x: v for x, v in built.items() if x != k}))))
        self.assertTrue(one(self.artifact("artifact.built", dict(built, sha256="sha256:" + IMAGE))))
        self.assertTrue(one(self.artifact("artifact.built", dict(built, size=-1))))
        signed = {"name": "heqk8.img", "sha256": IMAGE, "key_ids": ["ed25519:ab12", "slh-dsa:cd34"],
                  "signatures": ["sha256:" + "5" * 64, "sha256:" + "6" * 64]}
        person = {"kind": "person", "id": "homepods"}
        self.assertEqual(one(self.artifact("artifact.signed", signed, person)), [])
        self.assertTrue(any("person" in p for p in one(self.artifact("artifact.signed", signed,
                                                                      {"kind": "job", "id": "release"}))))
        self.assertTrue(one(self.artifact("artifact.signed", dict(signed, key_ids=[]), person)))
        self.assertTrue(one(self.artifact("artifact.signed", dict(signed, signatures=["abc"]), person)))
        # not_recorded: a reconstruction need not state what nobody captured
        ev = self.artifact("artifact.built", {})
        ev["op"]["status"] = "not_recorded"
        self.assertEqual(one(ev), [])

    def test_schema_cross_check_when_a_schema_library_is_present(self):
        try:
            import jsonschema  # noqa: PLC0415 — optional; the tools themselves are stdlib only
        except ImportError:
            self.skipTest("jsonschema not installed")
        with open(tr.SCHEMA_FILE, encoding="utf-8") as f:
            v = jsonschema.Draft202012Validator(json.load(f))
        good = [self.artifact("artifact.built", {"name": "a", "sha256": IMAGE, "size": 1}),
                self.artifact("artifact.signed", {"name": "a", "sha256": IMAGE, "key_ids": ["k"],
                                                  "signatures": ["sha256:" + IMAGE]}, {"kind": "person", "id": "p"}),
                claimed(corr="change:4", subject={"commits": [], "pr": 4})]
        for ev in good:
            self.assertEqual(one(ev), [])
            self.assertEqual([e.message for e in v.iter_errors(ev)], [])
        bad = [self.artifact("artifact.built", {"name": "a"}), claimed(kind="ci"),
               claimed(subject={"commits": [], "pr": None}),
               self.artifact("artifact.signed", {"name": "a", "sha256": IMAGE, "key_ids": ["k"],
                                                 "signatures": ["sha256:" + IMAGE]})]
        for ev in bad:
            self.assertTrue(one(ev))
            self.assertTrue(list(v.iter_errors(ev)), ev["op"]["name"])
        res = tr.ci_emit(self.write("r.json", RESULTS), os.path.join(self.dir, "o"), env=ENV, say=self.say, sha=HEAD)
        for ev in events(res["path"]):
            self.assertEqual([e.message for e in v.iter_errors(ev)], [])


class Lineage(Dir):
    """A synthetic archive: a factory run that opened PR #12, its CI (host + QEMU), the person's merge (an archive
    append), a nightly and a metal run on the merge commit, and a release built and signed from it."""

    def setUp(self):
        super().setUp()
        self.archive = os.path.join(self.dir, "archive")
        self.hand = os.path.join(self.dir, "hand")
        os.makedirs(self.hand)

    def put(self, rel, path):
        dest = os.path.join(self.archive, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        os.replace(path, dest)
        return dest

    def ci_run(self, rel, run_id, workflow, doc=RESULTS, **kw):
        res = tr.ci_emit(self.write(f"r{run_id}.json", doc), os.path.join(self.dir, f"w{run_id}"), env=ENV,
                         say=self.say, repo=REPO, run_id=str(run_id), workflow=workflow, **kw)
        return self.put(rel, res["path"])

    def factory_run(self, pr=12, merged=True):
        tid = tr.trace_id(REPO, 1000)
        root = tr.attempt_span_id(tid, 1)
        run = {"kind": "factory", "type": "docs-fix", "attempt": 1, "correlation_id": "issue:5"}
        p = os.path.join(self.archive, "2026-12", tid, "trace.jsonl")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        em = tr.Emitter(p, "propose", tid, run, {"kind": "job", "id": "propose"})
        c = em.emit("run.claimed", "ok", parent_span_id=root, attrs={"issue": 5})
        o = em.emit("pr.opened", "ok", parent_span_id=root, causation_id=c["event_id"],
                    attrs={"url": f"https://github.com/{REPO}/pull/{pr}"})
        if merged:
            a = tr.Emitter(os.path.join(os.path.dirname(p), "append.jsonl"), "archive", tid, run,
                           {"kind": "job", "id": "archive"})
            a.emit("human.merged", "ok", parent_span_id=root, actor={"kind": "person", "id": "homepods"},
                   causation_id=o["event_id"], attrs={"pr": pr, "merge_commit": MERGE, "source": "github-pull-request"})
        return tid

    def release_run(self):
        tid = tr.trace_id(REPO, 5000)
        root = tr.attempt_span_id(tid, 1)
        p = os.path.join(self.dir, "rel.jsonl")
        em = tr.Emitter(p, "release", tid, {"kind": "release", "type": "release", "attempt": 1,
                                            "correlation_id": f"commit:{MERGE}"}, {"kind": "job", "id": "release"})
        c = em.emit("run.claimed", "ok", parent_span_id=root, attrs={"subject": {"commits": [MERGE], "pr": None}})
        em.emit("artifact.built", "ok", parent_span_id=root, causation_id=c["event_id"],
                attrs={"name": "heqk8.img", "sha256": IMAGE, "size": 4096})
        em.emit("artifact.signed", "ok", parent_span_id=root, causation_id=c["event_id"],
                actor={"kind": "person", "id": "homepods"},
                attrs={"name": "heqk8.img", "sha256": IMAGE, "key_ids": ["ed25519:ab12"],
                       "signatures": ["sha256:" + "7" * 64]})
        self.assertEqual(tr.validate(tr.read_lines(p)), [])
        return self.put(f"2026-12/{tid}/trace.jsonl", p)

    def metal_run(self):
        res = tr.metal_emit(self.write("bench.json", MetalAndRelease.BENCH), os.path.join(self.dir, "m"), env=ENV,
                            say=self.say, repo=REPO, run_id="6000", sha=MERGE, workflow="metal")
        return self.put(f"2026-12/{tr.trace_id(REPO, 6000)}/trace.jsonl", res["path"])

    def git(self, log):
        """A fake git: `log -1 --format=%s SHA` and `log REF --grep`, from {sha: subject}."""
        def g(args):
            if args[:3] == ["log", "-1", "--format=%s"]:
                if args[3] not in log:
                    raise RuntimeError("unknown revision")
                return log[args[3]] + "\n"
            if args[0] == "log":
                return "".join(f"{s}\t{subj}\n" for s, subj in log.items())
            raise RuntimeError("unexpected git call")
        return g

    def links(self, res):
        return {ln["link"]: ln["label"] for ln in res["links"]}

    def test_a_full_chain(self):
        self.factory_run()
        self.ci_run(f"2026-12/{tr.trace_id(REPO, 2000)}/trace.jsonl", 2000, "CI", pr=12, sha=HEAD)
        self.ci_run(f"2026-12/{tr.trace_id(REPO, 3000)}/trace.jsonl", 3000, "nightly", sha=MERGE)
        self.metal_run()
        self.release_run()
        body = "Fixes the docs.\n\nSession trace: session:a1b2c3d4e5 sha256:" + "8" * 64 + "\n"
        res = tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, pr_body=body, git=None)
        self.assertEqual(self.links(res), {k: "observed" for k in tr.LINKS})
        self.assertEqual(res["merge_commits"], [MERGE])
        text = tr.lineage_text(res)
        self.assertIn("session:a1b2c3d4e5", text)
        self.assertIn("homepods", text)
        self.assertIn("g6 ok on cm5-bench-1", text)
        # the same chain from the head commit: the CI trace's subject names the commit and the PR
        res2 = tr.lineage(commit=HEAD, archive_dir=self.archive, traces_dir=self.hand, pr_body=body, git=None)
        self.assertEqual(res2["pr"], 12)
        self.assertEqual(self.links(res2), self.links(res))
        # and from the merge commit: the person's merge names it
        self.assertEqual(tr.lineage(commit=MERGE, archive_dir=self.archive, traces_dir=self.hand, git=None)["pr"], 12)
        # --json via the CLI
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = tr.main(["lineage", "--pr", "12", "--archive", self.archive, "--traces", self.hand, "--no-git",
                          "--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(out.getvalue())
        self.assertEqual([ln["link"] for ln in doc["links"]], list(tr.LINKS))

    def test_a_missing_link_is_missing_not_inferred(self):
        self.factory_run(merged=False)
        # CI ran only on the host (no QEMU gate in its results), and nothing after it
        doc = dict(RESULTS, gates=[RESULTS["gates"][0]], overall="pass")
        self.ci_run(f"2026-12/{tr.trace_id(REPO, 2000)}/trace.jsonl", 2000, "CI", doc=doc, pr=12, sha=HEAD)
        # a nightly on another commit must not be taken for this change
        self.ci_run(f"2026-12/{tr.trace_id(REPO, 3000)}/trace.jsonl", 3000, "nightly", sha=OTHER)
        res = tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, git=None)
        got = self.links(res)
        self.assertEqual((got["run"], got["pr"], got["ci-host"]), ("observed", "observed", "observed"))
        for k in ("session", "ci-qemu", "merge", "post-merge", "metal", "release-artifacts", "release-signature"):
            self.assertEqual(got[k], "missing", k)
        detail = {ln["link"]: ln["detail"] for ln in res["links"]}
        self.assertEqual(detail["session"], "not referenced (no --pr-body given)")
        self.assertEqual(res["merge_commits"], [])

    def test_a_squash_merge_joined_by_its_subject(self):
        # no human.merged event at all: the merge is found by the (#12) suffix on main, and is reconstructed
        self.ci_run(f"2026-12/{tr.trace_id(REPO, 2000)}/trace.jsonl", 2000, "CI", pr=12, sha=HEAD)
        self.ci_run(f"2026-12/{tr.trace_id(REPO, 3000)}/trace.jsonl", 3000, "ci", sha=MERGE)
        self.metal_run()
        git = self.git({MERGE: "docs: fix the guide (#12)", OTHER: 'Revert "docs: fix the guide (#12)"',
                        "5" * 40: "feat: something else (#120)"})
        res = tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, git=git)
        got = self.links(res)
        self.assertEqual(res["merge_commits"], [MERGE])       # the revert and #120 are not this merge
        self.assertEqual(got["merge"], "reconstructed")
        self.assertEqual((got["post-merge"], got["metal"]), ("observed", "observed"))
        self.assertTrue(any("(#12)" in j for j in res["joins"]))
        # from the merge commit alone: the commit subject gives the PR
        res2 = tr.lineage(commit=MERGE, archive_dir=self.archive, traces_dir=self.hand, git=git)
        self.assertEqual(res2["pr"], 12)
        self.assertEqual(self.links(res2)["ci-host"], "observed")
        self.assertEqual(self.links(res2)["merge"], "reconstructed")
        # git that cannot answer: noted, and the links stay missing
        def broken(args):
            raise RuntimeError("not a git repository")
        res3 = tr.lineage(commit=OTHER, archive_dir=self.archive, traces_dir=self.hand, git=broken)
        self.assertIsNone(res3["pr"])
        self.assertTrue(any("git could not answer" in n for n in res3["notes"]))

    def test_squash_pr(self):
        self.assertEqual(tr.squash_pr("fix: x (#2505)"), 2505)
        self.assertEqual(tr.squash_pr("fix: x (#2505)  "), 2505)
        self.assertIsNone(tr.squash_pr('Revert "fix: x (#2505)"'))
        self.assertIsNone(tr.squash_pr("fix: (#2505) in the middle"))
        self.assertIsNone(tr.squash_pr(None))

    def test_the_hand_committed_traces_are_read(self):
        # the T0 reconstruction of issue #2361 -> PR #2363, as committed under docs/factory/traces/
        traces = os.path.join(os.path.dirname(os.path.dirname(FACTORY)), "docs", "factory", "traces")
        res = tr.lineage(pr=2363, archive_dir=self.archive, traces_dir=traces, git=None)
        got = self.links(res)
        self.assertEqual((got["run"], got["merge"]), ("reconstructed", "reconstructed"))
        self.assertEqual(got["ci-host"], "missing")



class Wiring(unittest.TestCase):
    """ADR 0085 A2.2/A2.3 as wired (2026-12-16): every emit step is a record that can never fail its job, and runs
    before the upload that carries out/ci."""

    def steps(self, wf, job):
        import yaml
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
        with open(os.path.join(root, ".github", "workflows", wf), encoding="utf-8") as f:
            return yaml.safe_load(f)["jobs"][job]["steps"]

    def check(self, wf, job, command):
        steps = self.steps(wf, job)
        at = [i for i, st in enumerate(steps) if command in str(st.get("run", ""))]
        self.assertEqual(len(at), 1, f"{wf} {job}")
        st = steps[at[0]]
        self.assertIs(st.get("continue-on-error"), True, f"{wf} {job}")
        self.assertNotIn("${{", st["run"])
        ups = [i for i, x in enumerate(steps) if "upload-artifact" in str(x.get("uses", ""))]
        self.assertTrue(ups and max(ups) > at[0], f"{wf} {job}: no upload after the emit step")

    def test_ci_gates(self):
        for job in ("g0", "g1", "g3", "g4"):
            self.check("ci.yml", job, "trace.py ci-emit")

    def test_release_arm_nightly_metal(self):
        self.check("release.yml", "gates", "trace.py ci-emit")
        self.check("arm-gates.yml", "gates", "trace.py ci-emit")
        self.check("nightly.yml", "cortex", "trace.py ci-emit")
        self.check("metal.yml", "g6", "trace.py metal-emit")


if __name__ == "__main__":
    unittest.main()
