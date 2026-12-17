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


class RewriteMap(unittest.TestCase):
    def test_the_published_mapping_is_read_and_its_first_rows_are_the_2026_12_14_rewrite(self):
        m = tr.rewritten_ids()
        self.assertEqual(m.get("3a85ad02e73770014fada7a38afd28a596f242b1"), "324526404c5ad4d5df7539b34f3070a181ef9412")
        self.assertTrue(all(len(k) == len(v) == 40 for k, v in m.items()))
        self.assertEqual(tr.rewritten_ids(os.path.join(FACTORY, "no-such-file")), {})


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
        # phase 9: the subject commit is the runner's kernel_commit; what nobody reported is listed, never invented
        self.assertEqual((g["attrs"]["kernel_commit"], g["attrs"]["recorded_by"]["kernel_commit"]), (MERGE, "runner"))
        self.assertEqual(g["attrs"]["not_recorded"], ["fixture", "operator", "started_at", "ended_at", "raw_evidence",
                                                      "metal_substrate", "hardware_id"])
        self.assertEqual(evs[0]["run"]["kind"], "metal")

    def test_a_missing_field_is_not_recorded_never_invented(self):
        bench = dict(self.BENCH, image_digest="not-a-digest", result="fail")
        del bench["firmware"]
        res = tr.metal_emit(self.write("bench.json", bench), os.path.join(self.dir, "o"), env=ENV, say=self.say,
                            sha=MERGE)
        g = [e for e in events(res["path"]) if e["op"]["name"] == "gate.ran"][0]
        self.assertEqual(g["op"]["status"], "failed")
        self.assertEqual((g["attrs"]["firmware"], g["attrs"]["image_digest"]), ("not_recorded", "not_recorded"))
        self.assertEqual(g["attrs"]["not_recorded"][:2], ["firmware", "image_digest"])
        self.assertEqual(g["attrs"]["device"], "cm5-bench-1")
        # a bare 64-hex digest is the same digest
        res = tr.metal_emit(self.write("b2.json", dict(self.BENCH, image_digest=IMAGE)), os.path.join(self.dir, "p"),
                            env=ENV, say=self.say, sha=MERGE)
        g = [e for e in events(res["path"]) if e["op"]["name"] == "gate.ran"][0]
        self.assertEqual(g["attrs"]["image_digest"], "sha256:" + IMAGE)

    def test_the_validator_on_metal_fields(self):
        ev = claimed(kind="metal", subject={"commits": [MERGE], "pr": None}, corr=f"commit:{MERGE}")
        ev["op"]["name"], ev["actor"] = "gate.ran", {"kind": "gate", "id": "g6"}
        ev["attrs"] = dict({k: "not_recorded" for k in tr.METAL_FIELDS}, substrate="metal", device="d", firmware="f")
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


class Release(Dir):
    """A2.3: `trace.py release-emit` (CI, the candidate job) and `trace.py release-signed` (the operator, offline)."""
    TAG_ENV = {"GITHUB_REF": "refs/tags/v0.0.26", "GITHUB_REF_NAME": "v0.0.26"}

    def dist(self, files=None, sums=None):
        """A dist-release/ with files {name: bytes} and a SHA256SUMS (default: sha256sum of every file)."""
        d = os.path.join(self.dir, "dist-release")
        os.makedirs(d, exist_ok=True)
        files = {"heqk-v0.0.26-prod-mc.elf": b"\x7fELF" + b"a" * 3000, "sbom-v0.0.26.cdx.json": b"{}"} \
            if files is None else files
        for n, data in files.items():
            with open(os.path.join(d, n), "wb") as f:
                f.write(data)
        if sums is None:
            import hashlib
            sums = "".join(f"{hashlib.sha256(data).hexdigest()}  {n}\n" for n, data in sorted(files.items()))
        with open(os.path.join(d, "SHA256SUMS"), "w", encoding="utf-8") as f:
            f.write(sums)
        return d

    def emit(self, d, env=None, **kw):
        kw.setdefault("sha", MERGE)
        return tr.release_emit(os.path.join(d, "SHA256SUMS"), d, os.path.join(self.dir, "out"),
                               env=dict(self.TAG_ENV) if env is None else env, say=self.say, repo=REPO,
                               run_id="5000", workflow="release", **kw)

    def ended(self, res):
        return [e for e in events(res["path"]) if e["op"]["name"] == "run.ended"][0]

    def test_good(self):
        d = self.dist()
        res = self.emit(d)
        self.assertEqual(res["problems"], [])
        evs = events(res["path"])
        self.assertEqual([e["op"]["name"] for e in evs], ["run.claimed", "artifact.built", "artifact.built",
                                                          "run.ended"])
        self.assertEqual({e["producer"] for e in evs}, {"release"})
        self.assertEqual({e["actor"]["kind"] for e in evs}, {"job"})
        self.assertEqual(evs[0]["run"], {"kind": "release", "type": "release", "attempt": 1,
                                         "correlation_id": f"commit:{MERGE}"})
        self.assertEqual(evs[0]["attrs"]["subject"], {"commits": [MERGE], "pr": None})
        self.assertEqual(evs[0]["attrs"]["tag"], "v0.0.26")
        self.assertEqual(evs[0]["trace"]["trace_id"], tr.trace_id(REPO, 5000))
        built = {e["attrs"]["name"]: e["attrs"] for e in evs if e["op"]["name"] == "artifact.built"}
        self.assertEqual(built["heqk-v0.0.26-prod-mc.elf"]["size"], 3004)
        with open(os.path.join(d, "sbom-v0.0.26.cdx.json"), "rb") as f:
            self.assertEqual("sha256:" + built["sbom-v0.0.26.cdx.json"]["sha256"], tr.digest(f.read()))
        end = self.ended(res)
        self.assertEqual((end["op"]["status"], end["attrs"]["mismatched"], end["attrs"]["missing"]), ("ok", [], []))
        self.assertEqual(tr.validate(tr.read_lines(res["path"])), [])
        # nothing was written into dist-release (it is attached to the release)
        self.assertEqual(sorted(os.listdir(d)), ["SHA256SUMS", "heqk-v0.0.26-prod-mc.elf", "sbom-v0.0.26.cdx.json"])
        # GITHUB_SHA is the subject; a branch ref gives no tag
        res = tr.release_emit(os.path.join(d, "SHA256SUMS"), d, os.path.join(self.dir, "o2"),
                              env={"GITHUB_SHA": OTHER, "GITHUB_REF": "refs/heads/main", "GITHUB_REF_NAME": "main",
                                   "GITHUB_REPOSITORY": REPO, "GITHUB_RUN_ID": "77"}, say=self.say)
        ev = events(res["path"])[0]
        self.assertEqual(ev["attrs"]["subject"]["commits"], [OTHER])
        self.assertNotIn("tag", ev["attrs"])

    def test_mismatch(self):
        good = "a" * 64
        d = self.dist({"a.elf": b"one", "b.elf": b"two"}, sums=f"{good}  a.elf\n" + tr.digest(b"two")[7:] + " *b.elf\n")
        res = self.emit(d)
        built = [e["attrs"]["name"] for e in events(res["path"]) if e["op"]["name"] == "artifact.built"]
        self.assertEqual(built, ["b.elf"])          # the binary-mode (`*`) line is read too
        end = self.ended(res)
        self.assertEqual((end["op"]["status"], end["attrs"]["mismatched"]), ("failed", ["a.elf"]))
        with open(res["path"], encoding="utf-8") as f:
            self.assertNotIn(good, f.read())     # a hash that was not checked is never claimed

    def test_missing(self):
        d = self.dist({"a.elf": b"one"}, sums=tr.digest(b"one")[7:] + "  a.elf\n" + "b" * 64 + "  gone.elf\n")
        res = self.emit(d)
        end = self.ended(res)
        self.assertEqual((end["op"]["status"], end["attrs"]["missing"], end["attrs"]["built"]),
                         ("failed", ["gone.elf"], ["a.elf"]))
        self.assertEqual(tr.validate(tr.read_lines(res["path"])), [])

    def test_bad_names(self):
        h = "c" * 64
        long = "x" * (tr.RELEASE_NAME_CAP + 1)
        os.makedirs(os.path.join(self.dir, "secret"), exist_ok=True)
        d = self.dist({"ok.elf": b"ok"}, sums=tr.digest(b"ok")[7:] + "  ok.elf\n" + "".join(
            f"{h}  {n}\n" for n in ("../secret/x", "sub/x.elf", "..", ".hidden", long, "a\\b")) + "not a line\n")
        os.symlink(os.path.join(d, "ok.elf"), os.path.join(d, "link.elf"))
        with open(os.path.join(d, "SHA256SUMS"), "a") as f:
            f.write(tr.digest(b"ok")[7:] + "  link.elf\n")
        res = self.emit(d)
        built = [e["attrs"]["name"] for e in events(res["path"]) if e["op"]["name"] == "artifact.built"]
        self.assertEqual(built, ["ok.elf"])
        end = self.ended(res)
        self.assertEqual(len(end["attrs"]["refused"]), 8)
        self.assertEqual(end["op"]["status"], "failed")
        for n in ("ok", "ok.elf", ".hidden"):
            self.assertEqual(tr.release_name(n), n != ".hidden")
        for n in ("../x", "a/b", "..", "", None, long, "a b"):
            self.assertFalse(tr.release_name(n), n)

    def test_never_raises_never_fails(self):
        res = tr.release_emit(os.path.join(self.dir, "none"), self.dir, os.path.join(self.dir, "o"), env={},
                              say=self.say, sha=MERGE)
        self.assertIsNone(res["path"])
        d = self.dist()
        res = tr.release_emit(os.path.join(d, "SHA256SUMS"), d, os.path.join(self.dir, "o"), env={}, say=self.say)
        self.assertEqual((res["path"], res["problems"]), (None, ["no subject"]))
        with quiet():
            rc = tr.main(["release-emit", "--sums", os.path.join(d, "SHA256SUMS"), "--dir", d,
                          "--out", os.path.join(d, "trace")])
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(os.path.join(d, "trace")))     # never inside the attached directory

    def signed(self, out=None, **kw):
        a = dict(name="heqk-v0.0.26-prod-mc.elf", sha256=IMAGE, key_ids=["ed25519:ab12", "slh-dsa:cd34"],
                 signatures=["sha256:" + "5" * 64, "sha256:" + "6" * 64], login="homepods", run_id="5000", repo=REPO,
                 sha=MERGE, tag="v0.0.26")
        a.update(kw)
        return tr.release_signed(out or os.path.join(self.dir, "releases", "v0.0.26", "signed.jsonl"), **a)

    def test_release_signed(self):
        res = self.signed()
        evs = events(res["path"])
        self.assertEqual(len(evs), 1)
        ev = evs[0]
        self.assertEqual((ev["op"]["name"], ev["producer"], ev["seq"], ev["prev"]),
                         ("artifact.signed", "operator", 1, None))
        self.assertEqual(ev["actor"], {"kind": "person", "id": "homepods"})
        self.assertEqual(ev["trace"]["trace_id"], tr.trace_id(REPO, 5000))
        self.assertEqual(tr.validate(tr.read_lines(res["path"])), [])
        # a second signed artifact continues the operator's chain
        res2 = self.signed(name="sbom-v0.0.26.cdx.json")
        self.assertEqual([e["seq"] for e in events(res2["path"])], [1, 2])
        self.assertEqual(tr.validate(tr.read_lines(res2["path"])), [])

    def test_merged_with_the_release_trace_it_validates(self):
        d = self.dist({"heqk-v0.0.26-prod-mc.elf": b"elf"})
        rel = self.emit(d)
        built = [e for e in events(rel["path"]) if e["op"]["name"] == "artifact.built"][0]["attrs"]
        res = self.signed(name=built["name"], sha256=built["sha256"])
        merged = tr.merge([rel["path"], res["path"]])
        self.assertEqual(len(merged), 4)
        self.assertEqual(tr.validate(merged), [])
        # and with the gates' ci part of the same run
        ci = tr.ci_emit(self.write("r.json", RESULTS), os.path.join(self.dir, "ci"), env=ENV, say=self.say,
                        repo=REPO, run_id="5000", sha=MERGE, workflow="release")
        self.assertEqual(tr.validate(tr.merge([ci["path"], rel["path"], res["path"]])), [])

    def test_refuses_bots_agents_and_bad_digests(self):
        for login in ("github-actions[bot]", "dependabot[bot]", "github-actions", "Claude", "agent:claude",
                      "-lead", "trail-", "a" * 40, "", "with space"):
            with self.assertRaises(ValueError, msg=login):
                self.signed(login=login)
        for kw in ({"sha256": "sha256:" + IMAGE}, {"sha256": "abc"}, {"signatures": ["abc"]},
                   {"signatures": ["sha256:" + "Z" * 64]}, {"signatures": []}, {"signatures": [IMAGE]},
                   {"key_ids": []}, {"key_ids": ["has space"]}, {"name": "../x"}, {"sha": "abc"},
                   {"run_id": "x"}, {"repo": "nope"}, {"tag": "v 1"}):
            with self.assertRaises(ValueError, msg=str(kw)):
                self.signed(**kw)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "releases")))   # nothing written when refused
        # another producer's file is not continued
        ci = tr.ci_emit(self.write("r.json", RESULTS), os.path.join(self.dir, "ci"), env=ENV, say=self.say,
                        repo=REPO, run_id="5000", sha=MERGE)
        with self.assertRaises(ValueError):
            self.signed(out=ci["path"])
        # the CLI: exit 2 and a reason
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = tr.main(["release-signed", "--name", "a.elf", "--sha256", IMAGE, "--key-id", "k",
                          "--signature-digest", "nope", "--login", "homepods", "--run-id", "1", "--repo", REPO,
                          "--sha", MERGE, "--out", os.path.join(self.dir, "x.jsonl")])
        self.assertEqual(rc, 2)
        self.assertIn("signature-digest", err.getvalue())
        with quiet():
            rc = tr.main(["release-signed", "--name", "a.elf", "--sha256", IMAGE, "--key-id", "k",
                          "--signature-digest", "sha256:" + IMAGE, "--login", "homepods", "--run-id", "1",
                          "--repo", REPO, "--sha", MERGE, "--out", os.path.join(self.dir, "x.jsonl")])
        self.assertEqual(rc, 0)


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

    def factory_run(self, pr=12, merged=True, approved="head", head="head", checks=None):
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
            # VAE v1 M7: the approval, bound to the commit it was given on, before the merge
            approved = HEAD if approved == "head" else approved
            head = HEAD if head == "head" else head
            if approved:
                a.emit("human.approved", "ok", parent_span_id=root, actor={"kind": "person", "id": "alice"},
                       causation_id=o["event_id"], attrs={"pr": pr, "review_id": 900, "commit": approved,
                                                          "source": "github-pull-request"})
            a.emit("human.merged", "ok", parent_span_id=root, actor={"kind": "person", "id": "homepods"},
                   causation_id=o["event_id"], attrs={"pr": pr, "merge_commit": MERGE, "source": "github-pull-request",
                                                      "head_commit": head, "approved_commit": approved or None,
                                                      "approved_matches_head": None if not approved else approved == head,
                                                      # ADR 0085 A4: the required checks on the merged head
                                                      **({} if checks is None else {
                                                          "head_checks": checks, "merged_head_verified":
                                                          all(v == "success" for v in checks.values())})})
            self.assertEqual(tr.validate(tr.read_lines(p) + tr.read_lines(os.path.join(os.path.dirname(p),
                                                                                        "append.jsonl"))), [])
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
        # A2.4: a session named in the body, with no session trace read, is referenced, not observed
        self.assertEqual(self.links(res), dict({k: "observed" for k in tr.LINKS}, session="referenced"))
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
        # ADR 0085 A3.2: a merge commit a history rewrite replaced is shown as recorded, with a note naming its new id
        self.assertFalse([n for n in res["notes"] if "history rewrite" in n])
        rw = tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, git=None, rewrites={MERGE: "9" * 40})
        self.assertEqual(rw["merge_commits"], [MERGE])
        self.assertEqual(self.links(rw), self.links(tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand,
                                                               git=None, rewrites={})))
        self.assertTrue([n for n in rw["notes"] if "history rewrite" in n and "999999999" in n and MERGE[:9] in n])
        # --json via the CLI
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = tr.main(["lineage", "--pr", "12", "--archive", self.archive, "--traces", self.hand, "--no-git",
                          "--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(out.getvalue())
        self.assertEqual([ln["link"] for ln in doc["links"]], list(tr.LINKS))

    def test_approved_x_merged_y_is_flagged_never_shown_as_covering_y(self):
        # VAE v1 M7: the PR changed after its approval: approved OTHER, merged HEAD
        self.factory_run(approved=OTHER)
        res = tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, git=None)
        link = next(ln for ln in res["links"] if ln["link"] == "approval")
        self.assertEqual(link["label"], "observed")              # the approval itself was observed ...
        flag = f"approved {OTHER[:9]}, merged {HEAD[:9]}"
        self.assertIn(flag, link["detail"])                       # ... and it is not shown as covering HEAD
        self.assertIn("does not cover", link["detail"])
        self.assertNotIn("is the head that was merged", link["detail"])
        self.assertTrue(any(flag in n for n in res["notes"]))
        self.assertIn(flag, tr.lineage_text(res))

    def test_approved_head_and_no_approval(self):
        self.factory_run()
        link = next(ln for ln in tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, git=None)["links"]
                    if ln["link"] == "approval")
        self.assertEqual(link["label"], "observed")
        self.assertIn(f"person:alice approved {HEAD[:9]}", link["detail"])
        self.assertIn("is the head that was merged", link["detail"])

    def test_merged_with_no_approval_is_missing(self):
        self.factory_run(approved=None)
        res = tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, git=None)
        link = next(ln for ln in res["links"] if ln["link"] == "approval")
        self.assertEqual(link["label"], "missing")
        self.assertIn("merged with no APPROVED review", link["detail"])

    # ADR 0085 A4: a single operator's binding, the person's merge of a head whose required checks passed on it
    def test_a_merge_of_a_verified_head_binds_without_an_approval(self):
        self.factory_run(approved=None, checks={"ci-ok": "success"})
        res = tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, git=None)
        link = next(ln for ln in res["links"] if ln["link"] == "approval")
        self.assertEqual(link["label"], "observed")
        self.assertIn(f"bound by the merge: person:homepods merged head {HEAD[:9]}, ci-ok success", link["detail"])
        self.assertIn("ADR 0085 A4", link["detail"])
        self.assertIn("the person's merge of a verified head", tr.lineage_text(res))

    def test_a_merge_of_an_unverified_head_is_flagged_and_missing(self):
        self.factory_run(approved=None, checks={"ci-ok": "failure"})
        res = tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, git=None)
        link = next(ln for ln in res["links"] if ln["link"] == "approval")
        self.assertEqual(link["label"], "missing")
        self.assertIn("ci-ok failure: the required checks did not pass", link["detail"])
        self.assertTrue(any("did not pass on the merged head" in n for n in res["notes"]))

    def test_an_approval_and_a_verified_head_both_show(self):
        self.factory_run(checks={"ci-ok": "success"})
        link = next(ln for ln in tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, git=None)["links"]
                    if ln["link"] == "approval")
        self.assertIn("is the head that was merged", link["detail"])
        self.assertIn("ci-ok success on it before the merge", link["detail"])

    def test_the_validator_holds_the_merge_binding_to_its_checks(self):
        def probs(**attrs):
            p = os.path.join(self.dir, f"v{len(os.listdir(self.dir))}.jsonl")
            tid = tr.trace_id(REPO, 77)
            em = tr.Emitter(p, "archive", tid, {"kind": "factory", "type": "docs-fix", "attempt": 1,
                                                "correlation_id": "issue:5"}, {"kind": "job", "id": "archive"})
            em.emit("human.merged", "ok", parent_span_id=tr.attempt_span_id(tid, 1),
                    actor={"kind": "person", "id": "homepods"},
                    attrs=dict({"pr": 12, "source": "github-pull-request", "head_commit": HEAD}, **attrs))
            return [x for x in tr.validate(tr.read_lines(p)) if "head_checks" in x or "merged_head_verified" in x]
        self.assertEqual(probs(head_checks={"ci-ok": "success"}, merged_head_verified=True), [])
        self.assertEqual(probs(head_checks={"ci-ok": "missing"}, merged_head_verified=False), [])
        self.assertEqual(probs(head_checks=None, merged_head_verified=None), [])
        self.assertEqual(probs(), [])                                                   # a merge before A4
        self.assertTrue(probs(head_checks={"ci-ok": "failure"}, merged_head_verified=True))   # a claim the checks deny
        self.assertTrue(probs(head_checks={"ci-ok": "success"}, merged_head_verified=False))
        self.assertTrue(probs(head_checks={"ci-ok": "success"}))                        # both or neither
        self.assertTrue(probs(head_checks=None, merged_head_verified=False))
        self.assertTrue(probs(head_checks={}, merged_head_verified=True))
        self.assertTrue(probs(head_checks={"ci-ok": "Success!"}, merged_head_verified=False))
        self.assertTrue(probs(head_checks={f"c{i}": "success" for i in range(9)}, merged_head_verified=True))
        self.assertTrue(probs(head_checks={"ci-ok": "success"}, merged_head_verified=True, head_commit=None))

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
        for k in ("session", "ci-qemu", "approval", "merge", "post-merge", "metal", "release-artifacts",
                  "release-signature"):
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

    def test_release_artifacts_and_signature_from_release_emit_and_signed_jsonl(self):
        """The release run's archived trace (the gates' ci part + release-emit's part) and the operator's
        docs/factory/traces/releases/<tag>/signed.jsonl, joined by trace id."""
        self.factory_run()
        rel = Release("test_good")
        rel.dir, rel.said = self.dir, []
        d = rel.dist({"heqk-v0.0.26-prod-mc.elf": b"elf"})
        part = rel.emit(d)["path"]
        ci = tr.ci_emit(self.write("rg.json", dict(RESULTS, gates=RESULTS["gates"][:1], overall="pass")),
                        os.path.join(self.dir, "rg"), env=ENV, say=self.say, repo=REPO, run_id="5000", sha=MERGE,
                        workflow="release")["path"]
        tid = tr.trace_id(REPO, 5000)
        merged = tr.merge([ci, part])
        p = os.path.join(self.archive, "2026-12", tid, "trace.jsonl")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write("".join(ln + "\n" for ln in merged))
        res = tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, git=None)
        got = self.links(res)
        self.assertEqual((got["release-artifacts"], got["release-signature"]), ("observed", "missing"))
        sha = [e for e in events(part) if e["op"]["name"] == "artifact.built"][0]["attrs"]["sha256"]
        rel.signed(out=os.path.join(self.hand, "releases", "v0.0.26", "signed.jsonl"),
                   name="heqk-v0.0.26-prod-mc.elf", sha256=sha)
        res = tr.lineage(pr=12, archive_dir=self.archive, traces_dir=self.hand, git=None)
        got = self.links(res)
        self.assertEqual((got["release-artifacts"], got["release-signature"]), ("observed", "observed"))
        detail = {ln["link"]: ln["detail"] for ln in res["links"]}
        self.assertIn("person:homepods", detail["release-signature"])
        self.assertEqual(tr.validate(tr.merge([p, os.path.join(self.hand, "releases", "v0.0.26", "signed.jsonl")])),
                         [])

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



DRILL_LOG = """DRILL PASS  success                      final state: draft-pr-opened
DRILL FAIL  gate-tampers-late            final state: regate-red
    the regate job did not refuse the tampered gate
    jobs and steps: claim ok; agent ok
DRILL PASS  blocked-no-key               final state: blocked
SELF-TEST PASS  broken workflow noticed: judge skipped
SELF-TEST FAIL  broken workflow noticed: regate trusts the patch
    the drill said: (nothing: it passed)
factory drill self-test: 1 of 2 broken workflows noticed
factory drill: 2 passed, 1 failed (the workflow's own run: scripts, stand-ins for gh, npm and the model; ...)
"""
HEAL_LOG = """HEAL TRACE DRILL PASS  heal-proposes
HEAL TRACE DRILL PASS  heal-review-rejects
SELF-TEST PASS  broken workflow noticed: record drops the trace
heal trace drill: 2 passed, 0 failed
"""


class DrillEmit(Dir):
    """`trace.py drill-emit`: a drill run's output as a `ci` run's trace, producer drill (phase 12 readiness)."""

    def emit(self, log=DRILL_LOG, heal=HEAL_LOG, **kw):
        kw.setdefault("sha", HEAD)
        kw.setdefault("root", self.dir)   # not a git checkout: the blobs are not_recorded
        return tr.drill_emit(self.write("drill.log", log), os.path.join(self.dir, "out"),
                             heal_log=self.write("heal.log", heal) if heal is not None else None, env=ENV,
                             say=self.say, repo=REPO, run_id="901", workflow="nightly", **kw)

    def test_shape(self):
        res = self.emit()
        self.assertEqual(res["problems"], [])
        self.assertEqual(tr.validate(tr.read_lines(res["path"])), [])
        evs = events(res["path"])
        self.assertEqual({e["producer"] for e in evs}, {"drill"})
        self.assertEqual({e["trace"]["trace_id"] for e in evs}, {tr.trace_id(REPO, "901")})
        self.assertEqual(evs[0]["run"], {"kind": "ci", "type": "nightly", "attempt": 1, "correlation_id": f"commit:{HEAD}"})
        self.assertEqual(evs[0]["attrs"]["subject"], {"commits": [HEAD], "pr": None})
        self.assertEqual(set(evs[0]["attrs"]["drilled_blobs"]), set(tr.DRILL_WATCHED))
        self.assertEqual({e["attrs"]["provenance"] for e in evs}, {"observed"})
        ran = [(e["actor"]["id"], e["op"]["status"]) for e in evs if e["op"]["name"] == "gate.ran"]
        self.assertEqual(ran, [("drill:success", "ok"), ("drill:gate-tampers-late", "failed"),
                               ("drill:blocked-no-key", "ok"), ("drill:self-test", "failed"),
                               ("drill:heal/heal-proposes", "ok"), ("drill:heal/heal-review-rejects", "ok"),
                               ("drill:heal/self-test", "ok")])
        for e in evs:
            if e["op"]["name"] == "gate.ran":
                self.assertEqual((e["actor"]["kind"], e["attrs"]["substrate"]), ("gate", "host"))
                self.assertEqual(e["causation_id"], evs[0]["event_id"])
        by = {e["actor"]["id"]: e["attrs"] for e in evs if e["op"]["name"] == "gate.ran"}
        self.assertEqual(by["drill:success"]["final_state"], "draft-pr-opened")
        self.assertEqual((by["drill:self-test"]["noticed"], by["drill:self-test"]["tested"],
                          by["drill:self-test"]["missed"]), (1, 2, ["regate trusts the patch"]))
        self.assertEqual((by["drill:heal/self-test"]["noticed"], by["drill:heal/self-test"]["tested"]), (1, 1))
        end = evs[-1]
        self.assertEqual((end["op"]["name"], end["op"]["status"]), ("run.ended", "failed"))
        self.assertEqual(end["attrs"]["drills"], {
            "factory": {"passed": 2, "failed": 1, "summary": [2, 1], "selftest": [1, 2]},
            "heal": {"passed": 2, "failed": 0, "summary": [2, 0], "selftest": [1, 1]}})

    def test_a_clean_run_ends_ok(self):
        log = "\n".join(l.replace("DRILL FAIL", "DRILL PASS").replace("SELF-TEST FAIL", "SELF-TEST PASS")
                        .replace("1 of 2", "2 of 2").replace("2 passed, 1 failed", "3 passed, 0 failed")
                        for l in DRILL_LOG.splitlines())
        res = self.emit(log=log, heal=None)
        evs = events(res["path"])
        self.assertEqual(evs[-1]["op"]["status"], "ok")
        self.assertNotIn("heal", evs[-1]["attrs"]["drills"])

    def test_a_partial_log_never_ends_ok(self):
        res = self.emit(log="DRILL PASS  success   final state: x\n", heal=None)
        evs = events(res["path"])
        self.assertEqual([e["op"]["name"] for e in evs], ["run.claimed", "gate.ran", "run.ended"])
        self.assertEqual(evs[-1]["op"]["status"], "failed")
        self.assertIsNone(evs[-1]["attrs"]["drills"]["factory"]["summary"])

    def test_the_blobs_of_a_checkout(self):
        import subprocess
        repo = os.path.join(self.dir, "repo")
        os.makedirs(os.path.join(repo, ".github", "workflows"))
        subprocess.run(["git", "init", "-q", repo], check=True)
        with open(os.path.join(repo, ".github", "workflows", "factory.yml"), "w") as f:
            f.write("name: factory\n")
        res = self.emit(root=repo)
        blobs = events(res["path"])[0]["attrs"]["drilled_blobs"]
        want = subprocess.run(["git", "-C", repo, "hash-object", ".github/workflows/factory.yml"], check=True,
                              capture_output=True).stdout.decode().strip()
        self.assertEqual(blobs, {".github/workflows/factory.yml": want, ".github/workflows/autoheal.yml": tr.NOT_RECORDED})

    def test_bad_input_writes_nothing_and_never_fails(self):
        out = os.path.join(self.dir, "out")
        for log in ("", "nothing a drill prints\n", "DRILL PASS  ../../etc  final state: x\n"):
            self.assertIsNone(self.emit(log=log, heal=None)["path"])
        self.assertIsNone(tr.drill_emit(os.path.join(self.dir, "missing.log"), out, env=ENV, say=self.say,
                                        sha=HEAD)["path"])
        self.assertIsNone(self.emit(sha="not-a-sha", root=self.dir)["path"])   # no commit known: no subject
        self.assertFalse(os.path.exists(os.path.join(out, "trace.jsonl")))
        with quiet():
            self.assertEqual(tr.main(["drill-emit", "--log", os.path.join(self.dir, "missing.log"), "--out", out]), 0)

    def test_merges_with_the_nightly_gates_of_the_same_run(self):
        drill = self.emit()["path"]
        doc = {"gates": [dict(RESULTS["gates"][0])]}
        ci = tr.ci_emit(self.write("g.json", doc), os.path.join(self.dir, "ci"), env=ENV, say=self.say, sha=HEAD,
                        repo=REPO, run_id="901", workflow="nightly")["path"]
        merged = os.path.join(self.dir, "merged.jsonl")
        with quiet():
            tr.main(["merge", "--out", merged, ci, drill])
        self.assertEqual(tr.validate(tr.read_lines(merged)), [])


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

    def test_nightly_drill(self):
        """The drill job runs both drills (stand-ins: no model, no secret, no write permission) and the traces job
        turns its logs into the drill's trace, inside the nightly-traces artifact the archive collects."""
        import yaml
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
        with open(os.path.join(root, ".github", "workflows", "nightly.yml"), encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        job = doc["jobs"]["drill"]
        self.assertTrue(0 < job["timeout-minutes"] <= 90)
        self.assertNotIn("permissions", job)          # the workflow's: contents read
        self.assertEqual(doc["permissions"], {"contents": "read"})
        text = yaml.safe_dump(job)
        self.assertNotIn("secrets.", text)
        self.assertNotIn("${{", text)
        self.assertNotIn("env", job)
        runs = "\n".join(str(st.get("run", "")) for st in job["steps"])
        self.assertIn("tools/factory/drill.sh", runs)
        self.assertIn("python3 -I tools/ci/heal/trace_drill.py", runs)
        for line in runs.splitlines():                # no model: `claude` is only ever the drill's stand-in
            self.assertNotRegex(line.strip(), r"^(npx\s+)?claude\b")
            self.assertNotIn("ANTHROPIC", line)
        up = [st for st in job["steps"] if "upload-artifact" in str(st.get("uses", ""))]
        self.assertEqual([st["with"]["name"] for st in up], ["nightly-drill"])
        self.assertIn("drill", doc["jobs"]["cortex"]["needs"])
        self.check("nightly.yml", "cortex", "trace.py drill-emit")
        sys.path.insert(0, FACTORY)
        import archive
        self.assertIn("nightly-traces", archive.CI_WORKFLOWS["nightly.yml"])

    def test_release_candidate_and_heqk_qemu(self):
        self.check("release.yml", "candidate", "trace.py release-emit")
        self.check("build-heqk.yml", "heqk-qemu-gate", "trace.py ci-emit")
        steps = self.steps("release.yml", "candidate")
        at = next(i for i, st in enumerate(steps) if "release-emit" in str(st.get("run", "")))
        build = next(i for i, st in enumerate(steps) if "SHA256SUMS" in str(st.get("run", "")) and i != at)
        attest = next(i for i, st in enumerate(steps) if "attest-build-provenance" in str(st.get("uses", "")))
        self.assertTrue(build < at < attest)
        self.assertNotIn("dist-release", steps[at]["run"].split("--out", 1)[1])
        up = [st for st in steps if "upload-artifact" in str(st.get("uses", ""))]
        self.assertEqual([st["with"]["name"] for st in up], ["release-trace"])
        self.assertEqual(up[0]["if"], "always()")
        pins = {st["uses"] for st in self.steps("release.yml", "gates") if "upload-artifact" in str(st.get("uses"))}
        self.assertEqual({up[0]["uses"]}, pins)
        q = self.steps("build-heqk.yml", "heqk-qemu-gate")
        v = next(i for i, st in enumerate(q) if st.get("id") == "validate")
        g = next(i for i, st in enumerate(q) if "results.py" in str(st.get("run", "")))
        e = next(i for i, st in enumerate(q) if "ci-emit" in str(st.get("run", "")))
        u = next(i for i, st in enumerate(q) if "upload-artifact" in str(st.get("uses", "")))
        self.assertTrue(v < g < e < u)
        self.assertEqual((q[g]["if"], q[u]["if"], q[u]["with"]["name"]), ("always()", "always()", "heqk-qemu-trace"))
        self.assertEqual(q[g]["env"]["OUTCOME"], "${{ steps.validate.outcome }}")
        self.assertEqual({q[u]["uses"]}, pins)
        # g2v, not g2: gates.sh gate_g2 also runs the performance ratchet, which this job does not (D9)
        self.assertIn('"gate":"g2v"', q[g]["run"])
        self.assertNotIn("g2v", tr.GATE_SUBSTRATE)
        self.assertIn("validate.sh", tr.GATE_SUBSTRATE["g2"][1])


if __name__ == "__main__":
    unittest.main()
