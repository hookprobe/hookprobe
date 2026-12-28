# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/trace.py — the ADR 0085 envelope, ids, hash chain, validator, merge, schema-1 projection and the
offline reconstruction of run 49135686598 (issue #2361 -> PR #2363). No network: gh answers come from fixtures."""
import hashlib
import importlib.util
import json
import os
import re
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
# Loaded by path under its own name: `trace` is also a standard-library module, and whichever is imported first
# would win under that name.
_spec = importlib.util.spec_from_file_location("factory_trace", os.path.join(FACTORY, "trace.py"))
tr = importlib.util.module_from_spec(_spec)
sys.modules["factory_trace"] = tr
_spec.loader.exec_module(tr)

FIXTURES = os.path.join(FACTORY, "tests", "fixtures", "trace")
TRACE_0001 = os.path.join(ROOT, "docs", "factory", "traces", "0001-issue-2361.jsonl")
REPO = "hookprobe/hookprobe"
RUN = {"kind": "factory", "type": "docs-fix", "attempt": 1, "correlation_id": "issue:7"}
D_PATCH = tr.digest(b"a patch")
D_PROMPT = tr.digest(b"a prompt")
COST_FREE = {"provider_reported": None, "client_estimated": None, "billed": None, "status": "free_unmetered"}

# The hops of the 2361 reconstruction, in order: (op.name, op.status, actor.id).
HOPS_2361 = [
    ("run.claimed", "ok", "claim"),
    ("budget.checked", "not_recorded", "claim"),
    ("context.assembled", "not_recorded", "agent"),
    ("model.request", "not_recorded", "claude"),
    ("model.result", "not_recorded", "claude"),
    ("patch.created", "not_recorded", "agent"),
    ("scope.checked", "not_recorded", "scope"),
    ("guard.checked", "not_recorded", "autofix_guard"),
    ("gate.ran", "not_recorded", "g0"),
    ("model.request", "not_recorded", "claude"),
    ("model.result", "not_recorded", "claude"),
    ("review.ended", "not_recorded", "claude"),
    ("scope.checked", "not_recorded", "scope"),
    ("guard.checked", "not_recorded", "autofix_guard"),
    ("pr.opened", "ok", "app/github-actions"),
    ("run.ended", "ok", "record"),
    ("human.merged", "ok", "homepods"),
]


def lines_of(path):
    return tr.read_lines(path)


def rechain(lines):
    """The same events with every producer's chain rebuilt: a test that edits a line on purpose, to show the
    edit is VALID, must not be failed by the (correct) chain break its edit causes."""
    evs = [json.loads(l) for l in lines]
    last, out = {}, [None] * len(evs)
    for i in sorted(range(len(evs)), key=lambda i: (evs[i]["producer"], evs[i]["seq"])):
        evs[i]["prev"] = last.get(evs[i]["producer"])
        out[i] = tr.encode(evs[i])
        last[evs[i]["producer"]] = tr.digest(out[i])
    return out


class Scratch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.tid = tr.trace_id(REPO, 42)
        self.root = tr.attempt_span_id(self.tid, 1)

    def tearDown(self):
        self.tmp.cleanup()

    def emitter(self, producer="agent", name=None):
        return tr.Emitter(os.path.join(self.dir, name or f"{producer}.jsonl"), producer, self.tid, RUN,
                          {"kind": "job", "id": producer})

    def good_run(self):
        """One complete, captured agent + regate pair: every rule satisfied."""
        a = self.emitter("agent")
        span = tr.new_span_id()
        a.emit("context.assembled", "ok", span_id=span, parent_span_id=self.root,
               outputs=[{"digest": D_PROMPT, "role": "prompt"}], attrs={"lessons_injected": ["0002"]},
               occurred_at="2026-12-13T16:42:02Z")
        req = a.emit("model.request", "ok", parent_span_id=span, inputs=[{"digest": D_PROMPT, "role": "prompt"}],
                     actor={"kind": "agent", "id": "claude", "model": "m:free", "credential_scope": "gateway"},
                     attrs={"provider": "gateway", "endpoint_host": "gateway.example"}, occurred_at="2026-12-13T16:42:03Z")
        a.emit("model.result", "ok", parent_span_id=span, causation_id=req["event_id"],
               attrs={"usage": {"input_tokens": 1}, "cost": dict(COST_FREE)}, occurred_at="2026-12-13T16:42:40Z")
        a.emit("patch.created", "ok", parent_span_id=span, inputs=[{"digest": D_PROMPT, "role": "prompt"}],
               outputs=[{"digest": D_PATCH, "role": "patch"}], occurred_at="2026-12-13T16:42:50Z")
        g = self.emitter("regate")
        gspan = tr.new_span_id()
        g.emit("guard.checked", "ok", span_id=gspan, parent_span_id=self.root,
               inputs=[{"digest": D_PATCH, "role": "patch"}], occurred_at="2026-12-13T16:43:00Z")
        g.emit("gate.ran", "ok", parent_span_id=gspan, inputs=[{"digest": D_PATCH, "role": "patch"}],
               attrs={"gate": "g0", "substrate": "host"}, occurred_at="2026-12-13T16:43:10Z")
        return a, g


class Ids(unittest.TestCase):
    def test_trace_id_is_d1_exactly(self):
        want = "trc_" + hashlib.sha256(b"github:hookprobe/hookprobe:49135686598").hexdigest()[:32]
        self.assertEqual(tr.trace_id(REPO, 49135686598), want)
        self.assertEqual(tr.trace_id(REPO, "49135686598"), want)
        self.assertRegex(want, tr.TRACE_ID_RX)
        self.assertNotEqual(tr.trace_id(REPO, 1), tr.trace_id(REPO, 2))
        self.assertNotEqual(tr.trace_id(REPO, 1), tr.trace_id("other/repo", 1))

    def test_random_ids_and_digest(self):
        self.assertRegex(tr.new_event_id(), tr.EVENT_ID_RX)
        self.assertRegex(tr.new_span_id(), tr.SPAN_ID_RX)
        self.assertNotEqual(tr.new_event_id(), tr.new_event_id())
        self.assertEqual(tr.digest(b"abc"), "sha256:" + hashlib.sha256(b"abc").hexdigest())
        self.assertRegex(tr.digest(b""), tr.DIGEST_RX)
        t = tr.trace_id(REPO, 5)
        self.assertEqual(tr.attempt_span_id(t, 1), tr.attempt_span_id(t, 1))
        self.assertNotEqual(tr.attempt_span_id(t, 1), tr.attempt_span_id(t, 2))


class EmitterTest(Scratch):
    def test_seq_prev_and_chain(self):
        e = self.emitter()
        evs = [e.emit("tool.invoked", "ok", parent_span_id=self.root) for _ in range(3)]
        raw = lines_of(e.path)
        self.assertEqual([x["seq"] for x in evs], [1, 2, 3])
        self.assertIsNone(json.loads(raw[0])["prev"])
        for i in (1, 2):
            self.assertEqual(json.loads(raw[i])["prev"], tr.digest(raw[i - 1].encode()))
        self.assertTrue(e.ok)
        self.assertEqual(tr.validate(raw), [])

    def test_a_second_emitter_continues_the_file(self):
        self.emitter().emit("tool.invoked", "ok", parent_span_id=self.root)
        e2 = self.emitter()
        ev = e2.emit("tool.completed", "ok", parent_span_id=self.root)
        self.assertEqual(ev["seq"], 2)
        self.assertEqual(tr.validate(lines_of(e2.path)), [])

    def test_never_raises_on_an_unwritable_path(self):
        blocker = os.path.join(self.dir, "a-file")
        with open(blocker, "w") as f:
            f.write("x")
        e = tr.Emitter(os.path.join(blocker, "sub", "t.jsonl"), "agent", self.tid, RUN, {"kind": "job", "id": "a"})
        self.assertIsNone(e.emit("tool.invoked", "ok", parent_span_id=self.root))
        self.assertFalse(e.ok)
        self.assertIsNone(e.emit("tool.invoked", "ok"))   # and stays off: no half chain
        bad = self.emitter()
        self.assertIsNone(bad.emit("tool.invoked", "ok", attrs={"x": object()}))   # not serialisable
        self.assertFalse(bad.ok)
        self.assertFalse(os.path.exists(bad.path))


class ValidatorTest(Scratch):
    def merged(self):
        a, g = self.good_run()
        return tr.merge([a.path, g.path])

    def mutate(self, lines, idx, fn):
        out = list(lines)
        ev = json.loads(out[idx])
        fn(ev)
        out[idx] = tr.encode(ev)
        return out

    def assertProblem(self, lines, needle, **kw):
        probs = tr.validate(lines, **kw)
        self.assertTrue(any(needle in p for p in probs), f"no `{needle}` in {probs}")

    def test_good_trace_is_clean(self):
        self.assertEqual(tr.validate(self.merged(), expected_producers=["agent", "regate"]), [])

    def test_closed_lists_and_types(self):
        lines = self.merged()
        self.assertProblem(self.mutate(lines, 0, lambda e: e["op"].update(name="job.begun")), "not a v1 event name")
        self.assertProblem(self.mutate(lines, 0, lambda e: e["op"].update(status="done")), "op.status")
        self.assertProblem(self.mutate(lines, 0, lambda e: e["actor"].update(kind="robot")), "actor.kind")
        self.assertProblem(self.mutate(lines, 0, lambda e: e.pop("prev")), "missing `prev`")
        self.assertProblem(self.mutate(lines, 0, lambda e: e.update(extra=1)), "unknown field")
        self.assertProblem(self.mutate(lines, 0, lambda e: e["time"].update(occurred_at="2026-12-13 16:42")), "RFC 3339")
        self.assertProblem(self.mutate(lines, 0, lambda e: e["run"].update(correlation_id="signature:x")), "issue:<n>")
        self.assertProblem(self.mutate(lines, 0, lambda e: e.update(seq=True)), "seq must be")
        self.assertProblem(self.mutate(lines, 3, lambda e: e["outputs"][0].update(digest="sha256:abc")), "digest must")
        self.assertProblem(["{not json"], "not JSON")

    def test_continuity(self):
        lines = self.merged()
        other = self.mutate(lines, 0, lambda e: e["trace"].update(trace_id=tr.trace_id(REPO, 43)))
        self.assertProblem(other, "trace ids in one file")
        orphan = self.mutate(lines, 1, lambda e: e["trace"].update(parent_span_id=tr.new_span_id()))
        self.assertProblem(orphan, "appears nowhere")
        rootless = self.mutate(lines, 1, lambda e: e["trace"].update(parent_span_id=None))
        self.assertProblem(rootless, "parent_span_id null")

    def test_ordering_by_seq_and_merge_order(self):
        a, g = self.good_run()
        own = lines_of(a.path)
        swapped = [own[1], own[0]] + own[2:]
        self.assertEqual(tr.validate(sorted(swapped, key=lambda l: json.loads(l)["seq"])), [])
        self.assertProblem(swapped, "ordering")
        gap = own[:1] + own[2:]
        self.assertProblem(gap, "seq jumps")

    def test_duplicates_counted_once(self):
        lines = self.merged()
        probs = tr.validate(lines + [lines[2]])
        self.assertEqual(len(probs), 1, probs)
        self.assertIn("duplicate", probs[0])
        changed = self.mutate(lines, 2, lambda e: e["time"].update(recorded_at="2026-12-13T17:00:00Z"))[2]
        self.assertProblem(lines + [changed], "different content")

    def test_lineage(self):
        lines = self.merged()
        names = [json.loads(l)["op"]["name"] for l in lines]
        pc, gc, gate = names.index("patch.created"), names.index("guard.checked"), names.index("gate.ran")
        self.assertProblem(self.mutate(lines, pc, lambda e: e.update(inputs=[])), "patch.created names no inputs")
        self.assertProblem(self.mutate(lines, gc, lambda e: e.update(inputs=[])), "names no patch digest")
        stranger = tr.digest(b"another patch")
        self.assertProblem(self.mutate(lines, gate, lambda e: e["inputs"][0].update(digest=stranger)),
                           "no patch.created in this trace produced")
        # A reconstruction (not_recorded) is not held to lineage: nobody captured the step.
        def unrecorded(e):
            e["op"]["status"] = "not_recorded"
            e["inputs"] = []
        recon = self.mutate(lines, gc, unrecorded)
        self.assertFalse([p for p in tr.validate(recon) if "lineage" in p])

    def test_provider_audit(self):
        lines = self.merged()
        idx = [json.loads(l)["op"]["name"] for l in lines].index("model.request")
        self.assertProblem(self.mutate(lines, idx, lambda e: e["attrs"].pop("endpoint_host")), "provider audit")
        self.assertProblem(self.mutate(lines, idx, lambda e: e["actor"].pop("model")), "actor.model")
        self.assertProblem(self.mutate(lines, idx, lambda e: e.update(inputs=[])), "names no digest")

        def unrecorded(e):
            e["op"]["status"] = "not_recorded"
            e["attrs"] = {}
        self.assertFalse([p for p in tr.validate(self.mutate(lines, idx, unrecorded)) if "audit" in p])

    def test_cost_honesty(self):
        lines = self.merged()
        idx = [json.loads(l)["op"]["name"] for l in lines].index("model.result")
        zero = self.mutate(lines, idx, lambda e: e["attrs"]["cost"].update(status="measured", client_estimated=0))
        self.assertProblem(zero, "cost honesty")
        self.assertProblem(rechain(zero), "cost honesty")   # an honest chain does not make a dishonest cost pass
        ok = self.mutate(lines, idx, lambda e: e["attrs"]["cost"].update(status="measured", provider_reported=0.12))
        self.assertEqual(tr.validate(rechain(ok)), [])
        self.assertProblem(self.mutate(lines, idx, lambda e: e["attrs"]["cost"].update(status="free")), "cost.status")
        self.assertProblem(self.mutate(lines, idx, lambda e: e["attrs"].pop("cost")), "model.result without")

    def test_missing_producer_is_incomplete(self):
        a, _ = self.good_run()
        probs = tr.validate(lines_of(a.path), expected_producers=["agent", "regate"])
        self.assertTrue(any(p.startswith("incomplete:") and "regate" in p for p in probs), probs)
        e = self.emitter("record")
        e.emit("trace.incomplete", "ok", parent_span_id=self.root, attrs={"producer": "review"})
        self.assertTrue(any(p.startswith("incomplete:") for p in tr.validate(lines_of(e.path))))

    def test_tamper_breaks_chain_and_head(self):
        lines = self.merged()
        head = tr.head_digest(lines)
        edited = self.mutate(lines, 1, lambda e: e["time"].update(recorded_at="2026-12-13T18:00:00Z"))
        self.assertNotEqual(tr.head_digest(edited), head)
        self.assertProblem(edited, "chain")
        deleted = lines[:1] + lines[2:]
        self.assertNotEqual(tr.head_digest(deleted), head)
        self.assertProblem(deleted, "chain")

    def test_substrate_metal_needs_device(self):
        lines = self.merged()
        idx = [json.loads(l)["op"]["name"] for l in lines].index("gate.ran")
        self.assertProblem(self.mutate(lines, idx, lambda e: e["attrs"].update(substrate="metal")), "substrate metal")
        full = dict({k: "not_recorded" for k in tr.METAL_FIELDS}, substrate="metal", device="cm5-bench",
                    board_revision="1.0", firmware="2026-11", image_digest=tr.digest(b"img"))
        self.assertEqual(tr.validate(rechain(self.mutate(lines, idx, lambda e: e["attrs"].update(full)))), [])
        self.assertProblem(self.mutate(lines, idx, lambda e: e["attrs"].pop("substrate")), "substrate")
        self.assertProblem(self.mutate(lines, idx, lambda e: e["attrs"].update(substrate="sim")), "attrs.substrate")


class MergeAndProjection(Scratch):
    def test_merge_orders_and_dedups(self):
        a, g = self.good_run()
        dup = os.path.join(self.dir, "dup.jsonl")
        with open(dup, "w") as f:
            f.write("\n".join(lines_of(g.path)) + "\n")
        merged = tr.merge([g.path, a.path, dup])
        evs = [json.loads(l) for l in merged]
        self.assertEqual(len(evs), 6)
        keys = [(e["time"]["occurred_at"], e["producer"], e["seq"]) for e in evs]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(tr.validate(merged), [])
        self.assertEqual(tr.head_digest(merged), tr.digest("\n".join(merged)))

    def test_schema1_projection(self):
        a, _ = self.good_run()
        ev = json.loads(lines_of(a.path)[0])
        s1 = tr.to_schema1(ev)
        self.assertEqual(set(s1), {"schema", "kind", "session", "ts", "summary", "detail"})
        self.assertEqual((s1["schema"], s1["kind"]), (1, "factory"))
        self.assertEqual(s1["session"], self.tid[:16])
        self.assertEqual(s1["ts"], ev["time"]["occurred_at"])
        self.assertEqual(s1["summary"], "context.assembled ok")
        self.assertLessEqual(len(s1["detail"]), tr.DETAIL_CAP)
        self.assertEqual(json.loads(s1["detail"])["event_id"], ev["event_id"])
        big = dict(ev, attrs={"note": "x" * 2000})
        d = tr.to_schema1(big)["detail"]
        self.assertLessEqual(len(d), tr.DETAIL_CAP)
        self.assertIn("attrs", json.loads(d)["cut"])   # still JSON, and says what was cut


class SchemaFile(unittest.TestCase):
    def setUp(self):
        with open(tr.SCHEMA_FILE, encoding="utf-8") as f:
            self.s = json.load(f)

    def test_constants_match_the_schema(self):
        p, d = self.s["properties"], self.s["$defs"]
        self.assertEqual(self.s["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(p["schema"]["const"], tr.SCHEMA_ID)
        self.assertEqual(tuple(self.s["required"]), tr.REQUIRED)
        self.assertEqual(set(p), set(tr.REQUIRED) | set(tr.OPTIONAL))
        self.assertEqual(tuple(p["op"]["properties"]["name"]["enum"]), tr.EVENT_NAMES)
        self.assertEqual(tuple(p["op"]["properties"]["status"]["enum"]), tr.OP_STATUSES)
        self.assertEqual(tuple(p["actor"]["properties"]["kind"]["enum"]), tr.ACTOR_KINDS)
        self.assertEqual(tuple(p["actor"]["properties"]["credential_scope"]["enum"]), tr.CREDENTIAL_SCOPES)
        self.assertEqual(tuple(p["actor"]["required"]), tr.ACTOR_REQUIRED)
        self.assertEqual(tuple(p["run"]["properties"]["kind"]["enum"]), tr.RUN_KINDS)
        self.assertEqual(tuple(p["run"]["required"]), tr.RUN_FIELDS)
        self.assertEqual(tuple(p["trace"]["required"]), tr.TRACE_FIELDS)
        self.assertEqual(tuple(p["time"]["required"]), tr.TIME_FIELDS)
        self.assertEqual(tuple(d["cost"]["properties"]["status"]["enum"]), tr.COST_STATUSES)
        self.assertEqual(tuple(d["cost"]["required"]), tr.COST_FIELDS)
        self.assertEqual(tuple(p["attrs"]["properties"]["substrate"]["enum"]), tr.SUBSTRATES)
        self.assertEqual(tuple(p["attrs"]["then"]["required"]), tr.METAL_FIELDS)
        self.assertEqual(d["digest"]["pattern"], tr.DIGEST_RX.pattern)
        # A2.1 / A2.3
        self.assertEqual(tuple(d["subject"]["required"]), tr.SUBJECT_FIELDS)
        self.assertEqual(d["subject"]["properties"]["commits"]["maxItems"], tr.SUBJECT_MAX)
        self.assertEqual(d["subject"]["properties"]["commits"]["items"]["pattern"], tr.SHA_RX.pattern)
        self.assertEqual(d["hex64"]["pattern"], tr.HEX64_RX.pattern)
        corr = re.compile(p["run"]["properties"]["correlation_id"]["pattern"])
        for ok in ("issue:3", "signature:x-1", "change:12", "commit:" + "a" * 40):
            self.assertTrue(corr.match(ok), ok)
        self.assertTrue(corr.match("session:" + "0a" * 8))
        for bad in ("change:0", "commit:abc", "pr:3", "session:abc"):
            self.assertFalse(corr.match(bad), bad)
        self.assertIn(tr.SUBSTRATE_UNCLAIMED, p["attrs"]["properties"])
        by_event = {c["if"]["properties"]["op"]["properties"]["name"]["const"]: c for c in self.s["allOf"]}
        self.assertEqual(tuple(by_event["artifact.built"]["then"]["properties"]["attrs"]["required"]),
                         tr.ARTIFACT_BUILT_FIELDS)
        self.assertEqual(tuple(by_event["artifact.signed"]["then"]["properties"]["attrs"]["required"]),
                         tr.ARTIFACT_SIGNED_FIELDS)
        self.assertEqual(by_event["run.claimed"]["if"]["properties"]["run"]["properties"]["kind"]["enum"],
                         list(tr.SUBJECT_REQUIRED_KINDS))
        self.assertEqual(d["span_id"]["pattern"], tr.SPAN_ID_RX.pattern)
        self.assertEqual(d["utc"]["pattern"], tr.UTC_RX.pattern)
        self.assertEqual(p["event_id"]["pattern"], tr.EVENT_ID_RX.pattern)
        self.assertEqual(p["producer"]["pattern"], tr.PRODUCER_RX.pattern)
        self.assertEqual(p["trace"]["properties"]["trace_id"]["pattern"], tr.TRACE_ID_RX.pattern)

    def test_the_adr_lists_are_the_ones_implemented(self):
        # ADR 0085 D2, verbatim: the closed list of v1 event names and the op.status values. T1 added
        # job.started and job.ended, T3 rerun.requested (an envelope change: the ADR, the schema and these
        # constants together).
        adr_names = ("run.claimed run.blocked run.ended rerun.requested job.started job.ended context.assembled model.request "
                     "model.result tool.invoked tool.completed patch.created scope.checked guard.checked gate.ran "
                     "review.ended pr.opened human.merged human.closed budget.checked lesson.proposed "
                     "trace.incomplete").split()
        # Amendment A2.3 added the release events, "new names in the closed event list"; ADR 0088 D1 added the nine
        # decision events (its table), in the same closed list.
        a2_names = ["artifact.built", "artifact.signed", "session.started", "session.changed", "session.ended"]
        # Amendment A3.1 added human.approved to the closed list.
        # ADR 0084 Amendment A3 (2026-12-28) added pr.updated: a repair pushed to an existing pull request.
        pending_adr = ["human.approved", "pr.updated"]
        self.assertLessEqual(set(pending_adr), set(tr.EVENT_NAMES))
        execution = [n for n in tr.EVENT_NAMES if n not in tr.DECISION_EVENTS and n not in pending_adr]
        self.assertEqual(sorted(adr_names + a2_names), sorted(execution))
        with open(os.path.join(ROOT, "docs", "adr", "0085-factory-trace-contract.md"), encoding="utf-8") as f:
            adr = " ".join(f.read().split())
        para = adr[adr.index("Event names in v1 are a closed list"):adr.index("A new name is an envelope change")]
        a23 = adr[adr.index("**A2.3 Metal and release"):adr.index("**A2.4 Sessions")]
        self.assertIn("new names in the closed event list", a23)
        # Amendment A2.4 (D12 option a, accepted 2026-12-15) names the session events in its paragraph
        a24 = adr[adr.index("**A2.4 Sessions"):adr.index("**A2.5 The query")]
        session = sorted({n for n in re.findall(r"`([a-z]+\.[a-z]+)`", a24) if n.startswith("session.")})
        self.assertEqual(session, sorted(tr.SESSION_EVENTS))
        self.assertEqual(sorted(re.findall(r"`([a-z]+\.[a-z]+)`", para) + [n for n in re.findall(
            r"`([a-z]+\.[a-z]+)`", a23) if n.startswith("artifact.")] + session), sorted(execution))
        a31 = adr[adr.index("**A3.1 `human.approved`"):adr.index("**A3.2 ")]
        self.assertEqual(sorted(set(re.findall(r"`(human\.[a-z]+)`", a31)) - {"human.merged"}), ["human.approved"])
        self.assertIn("**A5.1 `pr.updated`.**", adr)
        # Amendment A4 (a single operator's binding) names the human.merged attributes trace.py validates
        a4 = adr[adr.index("**A4.1 What is recorded"):adr.index("**A4.2 ")]
        for k in tr.MERGED_CHECK_FIELDS:
            self.assertIn(f"`{k}`", a4)
        with open(os.path.join(ROOT, "docs", "adr", "0088-decision-provenance.md"), encoding="utf-8") as f:
            adr88 = f.read()
        table = adr88[adr88.index("| Event | Meaning |"):adr88.index("`decision_id` is")]
        rows = re.findall(r"^\| `([a-z]+\.[a-z]+)`(?: / `([a-z]+\.[a-z]+)`)?", table, re.M)
        self.assertEqual(sorted(n for row in rows for n in row if n), sorted(tr.DECISION_EVENTS))
        self.assertEqual(len(tr.EVENT_NAMES), len(set(tr.EVENT_NAMES)))
        self.assertEqual(set("started ok failed blocked skipped unknown not_recorded".split()), set(tr.OP_STATUSES))
        self.assertEqual(set("job agent reviewer guard gate person bot".split()), set(tr.ACTOR_KINDS))


class Reconstruct(unittest.TestCase):
    def test_offline_from_fixtures(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "t.jsonl")
            info = tr.reconstruct(2361, REPO, out, gh_fn=tr.replay(FIXTURES))
            lines = lines_of(out)
        self.assertEqual(info["run_id"], 49135686598)
        self.assertEqual(info["pr"], 2363)
        self.assertEqual(tr.validate(lines), [])
        evs = [json.loads(l) for l in lines]
        self.assertEqual([(e["op"]["name"], e["op"]["status"], e["actor"]["id"]) for e in evs], HOPS_2361)
        self.assertEqual({e["trace"]["trace_id"] for e in evs}, {tr.trace_id(REPO, 49135686598)})
        for e in evs:
            if e["op"]["status"] == "not_recorded":
                self.assertEqual(e["attrs"]["time_basis"], "enclosing_job_start")
        by = {e["op"]["name"]: e for e in evs}
        self.assertEqual(by["model.result"]["attrs"]["cost"]["status"], "free_unmetered")
        self.assertEqual(by["human.merged"]["actor"], {"kind": "person", "id": "homepods"})
        self.assertEqual(by["human.merged"]["attrs"]["merge_commit"], "3a85ad02e73770014fada7a38afd28a596f242b1")
        self.assertEqual(by["gate.ran"]["attrs"]["substrate"], "host")
        roles = {o["role"]: o["digest"] for o in by["patch.created"]["outputs"]}
        self.assertEqual(roles["patch_artifact_zip"],
                         "sha256:cca06ed94413613614f44dec5fe86dda11269c20f4db6e1817ce21e49ef78462")
        self.assertIn("pr_diff", roles)

    def test_replay_never_reaches_the_network(self):
        g = tr.replay(FIXTURES)
        with self.assertRaises(RuntimeError):
            g(["api", "repos/hookprobe/hookprobe/issues/1/comments"])

    def test_fixtures_hold_no_email_or_display_name(self):
        for name in os.listdir(FIXTURES):
            with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
                text = f.read()
            self.assertNotIn('"email"', text, name)
        pr = json.loads(tr.replay(FIXTURES)(["pr", "view", "2363", "--repo", REPO, "--json", tr.PR_FIELDS,
                                              "-q", tr.PR_Q]))
        self.assertIsInstance(pr["mergedBy"], str)    # the login alone: no display name is fetched
        self.assertTrue(all(set(c) == {"oid", "committedDate"} for c in pr["commits"]))   # no commit authors

    def test_cost_record(self):
        self.assertEqual(tr.cost_record("- model cost: $0 (free model via gateway).")["status"], "free_unmetered")
        self.assertEqual(tr.cost_record("<!-- factory-cost unreported -->")["status"], "unreported")
        c = tr.cost_record("<!-- factory-cost 0.4200 -->")
        self.assertEqual((c["status"], c["client_estimated"], c["provider_reported"]), ("estimated", 0.42, None))


class Committed0001(unittest.TestCase):
    def test_the_committed_trace_validates(self):
        lines = lines_of(TRACE_0001)
        self.assertEqual(tr.validate(lines), [])
        evs = [json.loads(l) for l in lines]
        self.assertEqual([(e["op"]["name"], e["op"]["status"], e["actor"]["id"]) for e in evs], HOPS_2361)
        self.assertEqual({e["producer"] for e in evs}, {"reconstruct"})


if __name__ == "__main__":
    unittest.main()
