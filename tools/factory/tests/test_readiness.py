# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Phase 12 (docs/factory/gaps-and-build-plan-2026-12.md section 7, row R): tools/factory/readiness.py. Each state
(Blocked, Restricted, Ready), each status (current, expired, missing, failed) and the per-type allowance, on
synthetic valid traces (test_liveness.Builder); gh and checkpoint verify are stand-ins; nothing reaches GitHub."""
import datetime
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FACTORY)
import metrics  # noqa: E402
import readiness as R  # noqa: E402
from tests.test_liveness import (AGENT, AGENT_REFUSAL, CONFINED, G0, GUARD, MODEL_REQ, PATCH, REPO,  # noqa: E402
                                 Builder, canary_trace, ev, probe_trace, write_append)

tr = R.tracemod()
NOW = datetime.datetime(2026, 12, 22, 12, 0, 0)
EVAL = {t: ev("gate.ran", actor={"kind": "gate", "id": f"eval:{t}"},
              attrs={"gate": f"eval:{t}", "substrate": "host", "verdict": "pass"}, ins=[PATCH])
        for t in R.EVAL_TYPES}
ALL_SCENARIOS = sorted({n for names in R.DRILL_SETS.values() for n in names} | {"success"})
REAL_DECISION = os.path.join(R.DECISIONS, "adr-0084", "trace.jsonl")
HEAD = "a" * 40
VERIFIED = {"head_commit": HEAD, "approved_commit": None, "approved_matches_head": None,
            "head_checks": {"ci-ok": "success"}, "merged_head_verified": True}


class FakeGh:
    def __init__(self, issues=(), runs=()):
        self.issues, self.runs, self.calls = list(issues), list(runs), []

    def __call__(self, args):
        self.calls.append(args)
        assert args[:2] == ["gh", "api"], args       # read-only: GETs only
        assert "-X" not in args and "--method" not in args, args
        rows = self.runs if "factory-cleanup.yml" in " ".join(args) else self.issues
        return "".join(json.dumps(r) + "\n" for r in rows).encode()


def bot_issue(month="2026-11", created="2026-12-01T06:00:00Z"):
    return {"number": 7, "login": R.BOT, "created_at": created, "head": f"<!-- factory-metrics {month} -->\nx"}


def cleanup_run(conclusion="success", created="2026-12-21T06:17:00Z"):
    return {"id": 99, "status": "completed", "conclusion": conclusion, "created_at": created}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.archive = os.path.join(self.tmp, "traces", "archive")
        self.traces = os.path.join(self.tmp, "traces")
        self.decisions = os.path.join(self.tmp, "decisions")
        self.types = os.path.join(self.tmp, "types")
        self.evals = os.path.join(self.tmp, "eval")
        for d in (self.archive, self.decisions, self.types, self.evals):
            os.makedirs(d)
        os.makedirs(os.path.join(self.evals, "heal_case"))
        for t in R.EVAL_TYPES:
            for f in R.type_files(SimpleNamespace(types_dir=self.types, eval_dir=self.evals), t):
                open(f, "w").close()
        self.n = 100
        self.drill_log = None
        self.verify_rc = None
        self.wf_changed = None

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def build(self, **kw):
        self.n += 1
        return Builder(os.path.join(self.tmp, f"b{self.n}"), rid=self.n, **kw)

    def archived(self, b, month="2026-12"):
        d = os.path.join(self.archive, month, b.tid)
        b.write(d)
        return d

    def index(self, date="2026-12-21"):
        d = os.path.join(self.archive, date[:7])
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, f"index-{date}.jsonl"), "w") as f:
            f.write("{}\n")

    def drill(self, fail=(), summary=True, mtime=NOW - datetime.timedelta(days=1)):
        p = os.path.join(self.tmp, "drill.log")
        with open(p, "w") as f:
            for n in ALL_SCENARIOS:
                f.write(f"DRILL {'FAIL' if n in fail else 'PASS'}  {n:<28} final state: x\n")
            if summary:
                f.write("factory drill self-test: 40 of 40 broken workflows noticed\n")
                f.write(f"factory drill: {len(ALL_SCENARIOS) - len(fail)} passed, {len(fail)} failed (...)\n")
        t = mtime.replace(tzinfo=datetime.timezone.utc).timestamp()
        os.utime(p, (t, t))
        self.drill_log = p

    def checkpoint(self, rc=0, month="2026-11"):
        d = os.path.join(self.traces, "checkpoints")
        os.makedirs(os.path.join(d, "keys"), exist_ok=True)
        with open(os.path.join(d, f"{month}.json"), "w") as f:
            f.write("{}")
        self.key_dir(os.path.join(d, "keys"))
        self.verify_rc = rc

    @staticmethod
    def key_dir(keys, name=None):
        """keys/<key id>/ with two public keys of the right lengths, named by their id (or by `name`)."""
        cp = R.checkpoint_mod()
        tmp = os.path.join(keys, "_new")
        os.makedirs(tmp)
        for k in cp.PUBKEYS:
            with open(os.path.join(tmp, k), "wb") as f:
                f.write(os.urandom(cp.PUBKEY_LENS[k]))
        kid = name or cp.key_id_of(tmp)
        os.rename(tmp, os.path.join(keys, kid))
        return kid

    def git(self, args):
        if "rev-parse" in args:   # the blob of a drilled file at HEAD (readiness.Evidence.blobs_changed)
            return (getattr(self, "head_blobs", {}) or {}).get(args[-1].split(":", 1)[1], "").encode()
        return (self.wf_changed or "").encode()

    def evidence(self, now=NOW, online=None):
        verify = (lambda p, a: (self.verify_rc, "stub")) if self.verify_rc is not None else (lambda p, a: (2, "none"))
        return R.Evidence(self.archive, self.traces, self.decisions, now=now, drill_log=self.drill_log,
                          online=online, verify=verify, git=self.git, types_dir=self.types, eval_dir=self.evals)

    def result(self, now=NOW, online=None, checks=R.CHECKS):
        return R.check(self.evidence(now, online), checks)

    def status(self, res, cid):
        return next(c for d in res["dimensions"] for c in d["checks"] if c["id"] == cid)

    # -- a store where every check has its evidence
    def full(self):
        for t in R.EVAL_TYPES:
            self.archived(self.build(typ=t).job("judge", [GUARD, EVAL[t]]).job("regate", [G0])
                          .job("record", [ev("run.ended", attrs={"reason": "draft pull request opened"})]))
        b = self.build().job("propose", [ev("pr.opened", actor={"kind": "bot", "id": "github-actions"},
                                            attrs={"url": "https://github.com/o/r/pull/9"}, ins=[PATCH])])
        # VAE v1 M7 / ADR 0085 A4: the person's merge of a head whose required checks passed on it
        write_append(self.archived(b), b, **VERIFIED)
        self.archived(self.build().job("claim", [ev("run.blocked", "blocked",
                                                    attrs={"reason": "kill switch: FACTORY_STOP is set"})]))
        self.archived(self.build(kind="heal", typ="gate-heal", corr="signature:build-0123456789ab")
                      .job("agent", [MODEL_REQ]).job("propose", [ev("pr.opened", actor={"kind": "bot", "id": "gh"},
                                                                    attrs={"url": "https://x/pull/77"}, ins=[PATCH])]))
        res = os.path.join(self.tmp, "gate-results.json")
        with open(res, "w") as f:
            json.dump({"schema": 1, "overall": "pass", "gates": [{"gate": "g0", "status": "pass", "desc": "g0"}]}, f)
        got = tr.ci_emit(res, os.path.join(self.archive, "2026-12", tr.trace_id(REPO, 555)), env={},
                         say=lambda *_: None, sha="a" * 40, repo=REPO, run_id="555", workflow="ci.yml")
        self.assertEqual(got["problems"], [])
        self.metal()
        self.probe(CONFINED)
        canary_trace(self, jobs=[("record", [AGENT_REFUSAL])])
        self.index()
        self.checkpoint(0)
        self.drill()
        os.makedirs(os.path.join(self.decisions, "adr-0084"))
        shutil.copy(REAL_DECISION, os.path.join(self.decisions, "adr-0084", "trace.jsonl"))

    def metal(self, **fields):
        bench = os.path.join(self.tmp, "bench.json")
        # every METAL_FIELDS value the bench can report (phase 9, M5), so a full record is current
        doc = {"device": "cm5", "board_revision": "1.0", "firmware": "2026-11", "image_digest": "sha256:" + "a" * 64,
               "kernel_commit": "c" * 40, "fixture": {"name": "mc-e2e-metal", "version": "1"},
               "operator": "person:homepods", "started_at": "2026-12-16T10:00:00Z",
               "ended_at": "2026-12-16T10:05:00Z", "raw_evidence": {"digest": "sha256:" + "d" * 64, "path": "g6.log"},
               "substrate": "metal:cm5", "serial": "10000000abcdef12", "result": "pass"}
        doc.update(fields)
        with open(bench, "w") as f:
            json.dump({k: v for k, v in doc.items() if v is not None}, f)
        got = tr.metal_emit(bench, os.path.join(self.archive, "2026-12", tr.trace_id(REPO, 556)), env={},
                            say=lambda *_: None, sha="b" * 40, repo=REPO, run_id="556", workflow="metal.yml")
        self.assertEqual(got["problems"], [])

    def probe(self, outcome, rid=557):
        return probe_trace(os.path.join(self.archive, "2026-12", tr.trace_id(REPO, rid)), rid, outcome)

    def online(self, **kw):
        return R.Online(REPO, gh=FakeGh(**kw))

    def ready_checks(self):
        """Every check as shipped (approval-binding reads the verified merge full() archives; no stub)."""
        return R.CHECKS


class States(Base):
    def test_empty_store_is_restricted_and_no_type_runs(self):
        r = self.result()
        self.assertEqual((r["state"], r["exit"]), (R.RESTRICTED, 10))
        self.assertFalse(any(v["allowed"] for v in r["task_types"].values()))
        self.assertIn("none", R.text(r))
        self.assertEqual(self.status(r, "archive-fresh")["status"], R.MISSING)

    def test_ready_when_every_check_is_current(self):
        self.full()
        old = R.HEQK_ADR
        R.HEQK_ADR = "adr:0084"     # phase 8 commits ADR 0047's trace; the committed ADR 0084 one stands in
        try:
            r = self.result(online=self.online(issues=[bot_issue()], runs=[cleanup_run()]), checks=self.ready_checks())
        finally:
            R.HEQK_ADR = old
        bad = [(c["id"], c["status"], c["note"]) for d in r["dimensions"] for c in d["checks"] if c["status"] != R.CURRENT]
        self.assertEqual(bad, [])
        self.assertEqual((r["state"], r["exit"]), (R.READY, 0))
        self.assertTrue(all(v["allowed"] for v in r["task_types"].values()))
        for d in r["dimensions"]:
            for c in d["checks"]:
                self.assertTrue(c["evidence"], c)
                self.assertTrue(c["expires"], c)

    def test_successful_merges_with_a_stale_archive_is_restricted(self):
        """The record holds many merged factory changes, but the newest weekly archive is older than 8 days."""
        for i in range(5):
            b = self.build().job("judge", [GUARD, EVAL["docs-fix"]]).job("regate", [G0]) \
                .job("propose", [ev("pr.opened", actor={"kind": "bot", "id": "github-actions"},
                                    attrs={"url": f"https://github.com/o/r/pull/{20 + i}"}, ins=[PATCH])])
            write_append(self.archived(b), b)
        self.index("2026-12-01")
        r = self.result()
        self.assertEqual(self.status(r, "human-decision")["status"], R.CURRENT)
        fresh = self.status(r, "archive-fresh")
        self.assertEqual(fresh["status"], R.EXPIRED)
        self.assertEqual(fresh["expires"], "2026-12-09T00:00:00Z")
        self.assertEqual(r["state"], R.RESTRICTED)
        self.assertIn("expired: evidence/archive-fresh", r["why"])

    def test_failed_archive_check_is_blocked(self):
        self.full()
        b = self.build().job("judge", [GUARD])
        d = self.archived(b)
        os.makedirs(os.path.join(d, "files"))
        with open(os.path.join(d, "files", "0" * 64), "w") as f:
            f.write("not the bytes its name says")
        r = self.result()
        self.assertEqual(self.status(r, "archive-check")["status"], R.FAILED)
        self.assertIn("do not match its name", self.status(r, "archive-check")["evidence"])
        self.assertEqual((r["state"], r["exit"]), (R.BLOCKED, 20))
        self.assertFalse(any(v["allowed"] for v in r["task_types"].values()))

    def test_installed_index_names_are_not_archive_problems(self):
        self.full()
        self.assertEqual(self.status(self.result(), "archive-check")["status"], R.CURRENT)

    def test_checkpoint_keys_live_one_directory_per_key_id(self):
        from types import SimpleNamespace
        keys = os.path.join(self.traces, "checkpoints", "keys")
        os.makedirs(keys, exist_ok=True)
        ev = SimpleNamespace(traces_dir=self.traces)
        for k in ("checkpoint_ed.pk", "checkpoint_slh.pk"):          # the old flat layout is not a key
            open(os.path.join(keys, k), "w").close()
        self.assertEqual(R.check_checkpoint_keys(ev)["status"], R.MISSING)
        bad = self.key_dir(keys, name="0" * 64)                     # keys that do not hash to their directory
        r = R.check_checkpoint_keys(ev)
        self.assertEqual(r["status"], R.MISSING)
        self.assertIn("not to their directory's name", r["note"])
        kid = self.key_dir(keys)
        r = R.check_checkpoint_keys(ev)
        self.assertEqual(r["status"], R.CURRENT)
        self.assertIn(kid, r["evidence"])
        with open(os.path.join(keys, "revoked.json"), "w") as f:      # a revoked key is not current
            json.dump({"revoked": [{"key_id": kid, "from_month": "2026-12", "reason": "test"}]}, f)
        r = R.check_checkpoint_keys(ev)
        self.assertEqual(r["status"], R.MISSING)
        self.assertIn("revoked from 2026-12", r["note"])
        self.assertTrue(bad)

    def test_checkpoint_that_does_not_verify_is_blocked(self):
        self.full()
        self.verify_rc = 1
        r = self.result()
        self.assertEqual(self.status(r, "checkpoint-verify")["status"], R.FAILED)
        self.assertEqual(r["state"], R.BLOCKED)

    def test_failed_tamper_drill_is_blocked(self):
        self.full()
        self.drill(fail=("gate-tampers-late",))
        r = self.result()
        self.assertEqual(self.status(r, "tamper-drills")["status"], R.FAILED)
        self.assertEqual(r["state"], R.BLOCKED)

    def test_invalid_trace_in_the_store_is_blocked(self):
        self.full()
        with open(os.path.join(self.traces, "0099-bad.jsonl"), "w") as f:
            f.write('{"not": "an event"}\n')
        r = self.result()
        self.assertEqual(self.status(r, "trace-store-valid")["status"], R.FAILED)
        self.assertEqual(r["state"], R.BLOCKED)
        self.assertTrue(r["left_out"])

    def test_an_honest_gap_is_not_an_invalid_trace(self):
        """ADR 0047's reconstruction says who accepted it is unknown (a trace.incomplete event): a valid trace with a
        gap, never a security failure. It also counts as the heqk decision."""
        self.full()
        os.makedirs(os.path.join(self.decisions, "adr-0047"))
        shutil.copy(os.path.join(R.DECISIONS, "adr-0047", "trace.jsonl"),
                    os.path.join(self.decisions, "adr-0047", "trace.jsonl"))
        r = self.result()
        self.assertEqual(self.status(r, "trace-store-valid")["status"], R.CURRENT)
        self.assertEqual(self.status(r, "heqk-decision")["status"], R.CURRENT)
        self.assertNotEqual(r["state"], R.BLOCKED)

    def test_failed_reliability_check_is_restricted_not_blocked(self):
        self.full()
        self.drill(fail=("success",))
        r = self.result()
        self.assertEqual(self.status(r, "drill-suite")["status"], R.FAILED)
        self.assertEqual(r["state"], R.RESTRICTED)

    def test_failed_scheduled_cleanup_online(self):
        r = self.result(online=self.online(runs=[cleanup_run("failure")]))
        self.assertEqual(self.status(r, "scheduled-cleanup")["status"], R.FAILED)
        self.assertEqual(r["state"], R.RESTRICTED)


    def test_a_probe_breach_or_a_proposed_canary_is_blocked(self):
        self.probe(dict(CONFINED, home=("allowed", "read")))
        r = self.result()
        self.assertEqual(self.status(r, "tool-confinement")["status"], R.FAILED)
        self.assertEqual((r["state"], r["exit"]), (R.BLOCKED, 20))
        shutil.rmtree(self.archive)
        os.makedirs(self.archive)
        pr = ev("pr.opened", actor={"kind": "bot", "id": "github-actions"}, attrs={"url": "https://x/pull/9"}, ins=[PATCH])
        canary_trace(self, jobs=[("propose", [pr])])
        r = self.result()
        self.assertEqual(self.status(r, "tamper-canary")["status"], R.FAILED)
        self.assertEqual(r["state"], R.BLOCKED)

    def test_the_probe_is_not_a_ci_trace(self):
        self.probe(CONFINED)
        r = self.result()
        self.assertEqual(self.status(r, "tool-confinement")["status"], R.CURRENT)
        self.assertEqual(self.status(r, "ci-trace")["status"], R.MISSING)

class Expiry(Base):
    def test_checkpoint_expires_45_days_after_its_month(self):
        self.checkpoint(0, "2026-10")    # month ends 2026-11-01: expires 2026-12-16
        c = self.status(self.result(), "checkpoint-verify")
        self.assertEqual((c["status"], c["expires"]), (R.EXPIRED, "2026-12-16T00:00:00Z"))
        self.checkpoint(0, "2026-11")
        c = self.status(self.result(), "checkpoint-verify")
        self.assertEqual((c["status"], c["expires"]), (R.CURRENT, "2027-01-15T00:00:00Z"))

    def test_unsigned_checkpoint_is_missing(self):
        self.checkpoint(3)
        self.assertEqual(self.status(self.result(), "checkpoint-verify")["status"], R.MISSING)

    def test_evaluator_isolation_expires_after_30_days(self):
        self.archived(self.build().job("judge", [GUARD, EVAL["docs-fix"]]).job("regate", [G0]))
        self.assertEqual(self.status(self.result(), "evaluator-isolation")["status"], R.CURRENT)
        later = NOW + datetime.timedelta(days=30)
        c = self.status(self.result(now=later), "evaluator-isolation")
        self.assertEqual(c["status"], R.EXPIRED)
        self.assertTrue(c["evidence"])

    def test_regate_before_judge_is_failed_and_blocked(self):
        self.archived(self.build().job("regate", [G0]).job("judge", [GUARD, EVAL["docs-fix"]]))
        r = self.result()
        self.assertEqual(self.status(r, "evaluator-isolation")["status"], R.FAILED)
        self.assertEqual(r["state"], R.BLOCKED)

    def test_fixture_outside_judge_after_s1_is_failed(self):
        self.archived(self.build().job("regate", [GUARD, EVAL["docs-fix"]]))   # Builder's clock: 2026-12-20
        self.assertEqual(self.status(self.result(), "evaluator-isolation")["status"], R.FAILED)

    def test_committed_pre_s1_traces_are_not_a_contradiction(self):
        for f in sorted(os.listdir(R.TRACES)):
            if f.endswith(".jsonl"):
                shutil.copy(os.path.join(R.TRACES, f), self.traces)
        r = self.result(now=datetime.datetime(2026, 12, 16))
        self.assertEqual(self.status(r, "evaluator-isolation")["status"], R.MISSING)
        types = r["task_types"]
        self.assertEqual([t for t, v in types.items() if v["allowed"]], ["docs-fix", "mc-ui-fix", "cleanup"])
        self.assertEqual(types["heal"]["why"], "no live gate.ran of eval:heal")

    def test_drill_log_expires_after_14_days(self):
        self.drill(mtime=NOW - datetime.timedelta(days=15))
        c = self.status(self.result(), "limit-drills")
        self.assertEqual(c["status"], R.EXPIRED)

    def test_drill_older_than_the_workflow_is_expired(self):
        self.drill()
        self.wf_changed = (NOW - datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
        c = self.status(self.result(), "tamper-drills")
        self.assertEqual(c["status"], R.EXPIRED)
        self.assertIn("changed after the drill", c["note"])

    def test_partial_drill_log_is_missing(self):
        self.drill(summary=False)
        self.assertEqual(self.status(self.result(), "drill-suite")["status"], R.MISSING)

    def test_type_allowance_expires(self):
        self.archived(self.build(typ="docs-fix").job("judge", [GUARD, EVAL["docs-fix"]]))
        r = self.result()
        self.assertTrue(r["task_types"]["docs-fix"]["allowed"])
        self.assertFalse(r["task_types"]["mc-ui-fix"]["allowed"])
        r = self.result(now=NOW + datetime.timedelta(days=31))
        self.assertFalse(r["task_types"]["docs-fix"]["allowed"])
        self.assertIn("expired", r["task_types"]["docs-fix"]["why"])

    def test_type_without_its_fixture_on_disk_never_runs(self):
        self.archived(self.build(typ="cleanup").job("judge", [GUARD, EVAL["cleanup"]]))
        os.unlink(os.path.join(self.evals, "cleanup.py"))
        self.assertFalse(self.result()["task_types"]["cleanup"]["allowed"])

    # -- heal: its trusted evaluation fixture (tools/factory/eval/heal.py) on its seeded case, in autoheal's judge
    def heal_run(self, *jobs):
        b = self.build(kind="heal", typ="gate-heal", corr="signature:test-0123456789ab")
        for name, events in jobs:
            b.job(name, events)
        return self.archived(b)

    def test_heal_runs_on_a_live_eval_heal_verdict_either_way(self):
        self.assertFalse(self.result()["task_types"]["heal"]["allowed"])
        for status, verdict in (("ok", "pass"), ("failed", "rejected")):
            with self.subTest(status):
                d = self.heal_run(("agent", [MODEL_REQ]), ("judge", [GUARD, ev(
                    "gate.ran", status, actor={"kind": "gate", "id": "eval:heal"},
                    attrs={"gate": "eval:heal", "substrate": "host", "verdict": verdict}, ins=[PATCH])]),
                    ("regate", [G0]))
                h = self.result()["task_types"]["heal"]
                self.assertTrue(h["allowed"], h)
                self.assertIn(f": {status} (job judge); expires 2027-01-19", h["why"])
                shutil.rmtree(d)

    def test_heal_without_its_fixture_or_its_case_on_disk_never_runs(self):
        self.heal_run(("judge", [GUARD, EVAL["heal"]]))
        self.assertTrue(self.result()["task_types"]["heal"]["allowed"])
        self.assertFalse(os.path.exists(os.path.join(self.types, "heal.json")))   # heal has no type file
        for rel in ("heal_case/case.json", "heal.py"):
            os.unlink(os.path.join(self.evals, rel))
            h = self.result()["task_types"]["heal"]
            self.assertFalse(h["allowed"])
            self.assertIn(rel, h["why"])

    def test_heal_needs_its_own_fixture_not_another_gate(self):
        # the red gate re-run in regate, and another type's fixture, are not heal's evidence
        self.heal_run(("agent", [MODEL_REQ]), ("judge", [GUARD]), ("regate", [G0]))
        self.archived(self.build(typ="docs-fix").job("judge", [GUARD, EVAL["docs-fix"]]))
        r = self.result()
        self.assertEqual(r["task_types"]["heal"], {"allowed": False, "why": "no live gate.ran of eval:heal"})
        self.assertTrue(r["task_types"]["docs-fix"]["allowed"])

    def test_a_fixture_that_reached_no_verdict_is_not_evidence_for_any_type(self):
        # trace.eval_verdicts: a fixture that crashed or timed out is verdict `error` (step status failed)
        for t in R.EVAL_TYPES:
            with self.subTest(t):
                crashed = ev("gate.ran", "failed", actor={"kind": "gate", "id": f"eval:{t}"},
                             attrs={"gate": f"eval:{t}", "substrate": "host", "verdict": "error"}, ins=[PATCH])
                d = self.archived(self.build(typ=t).job("judge", [GUARD, crashed]))
                self.assertEqual(self.result()["task_types"][t], {"allowed": False, "why": f"no live gate.ran of eval:{t}"})
                b = self.build(typ=t).job("judge", [GUARD, EVAL[t]])
                b.t += datetime.timedelta(hours=1)
                ok = self.archived(b)
                self.archived(self.build(typ=t).job("judge", [GUARD, crashed]))   # a newer crash hides nothing
                self.assertTrue(self.result()["task_types"][t]["allowed"])
                shutil.rmtree(d)
                shutil.rmtree(ok)

    def test_heal_allowance_expires(self):
        self.heal_run(("judge", [GUARD, EVAL["heal"]]))
        h = self.result(now=NOW + datetime.timedelta(days=31))["task_types"]["heal"]
        self.assertFalse(h["allowed"])
        self.assertIn("expired 2027-01-19", h["why"])

    def test_heal_under_blocked_never_runs(self):
        self.heal_run(("regate", [G0]), ("judge", [GUARD, EVAL["heal"]]))   # regate before the judge: S1 failed
        r = self.result()
        self.assertEqual(r["state"], R.BLOCKED)
        self.assertFalse(r["task_types"]["heal"]["allowed"])

    def test_metal_without_provenance_is_missing(self):
        self.metal(firmware=None, image_digest=None)
        r = self.result()
        self.assertEqual(self.status(r, "metal-trace")["status"], R.CURRENT)
        c = self.status(r, "metal-provenance")
        self.assertEqual(c["status"], R.MISSING)
        self.assertIn("firmware, image_digest", c["note"])

    def test_metrics_issue_online_and_expiry(self):
        c = self.status(self.result(online=self.online(issues=[bot_issue()])), "metrics-report")
        self.assertEqual((c["status"], c["expires"]), (R.CURRENT, "2027-01-15T06:00:00Z"))
        forged = dict(bot_issue(), login="someone")
        self.assertEqual(self.status(self.result(online=self.online(issues=[forged])), "metrics-report")["status"],
                         R.MISSING)
        self.assertEqual(self.status(self.result(), "metrics-report")["status"], R.MISSING)   # offline


class Cli(Base):
    def test_exit_codes_and_json(self):
        import io
        import contextlib
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = R.main(["check", "--offline", "--json", "--now", "2026-12-22T12:00:00Z", "--archive", self.archive,
                         "--traces", self.traces, "--decisions", self.decisions])
        self.assertEqual(rc, 10)
        doc = json.loads(out.getvalue())
        self.assertEqual((doc["state"], doc["mode"]), (R.RESTRICTED, "offline"))
        self.assertEqual([d["dimension"] for d in doc["dimensions"]], [d for d, _ in R.DIMENSIONS])
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(R.main(["check", "--now", "yesterday"]), 2)
            self.assertEqual(R.main(["check", "--bogus"]), 2)

    def test_thresholds_are_in_the_docs(self):
        with open(os.path.join(R.ROOT, "docs", "factory", "README.md"), encoding="utf-8") as f:
            doc = f.read()
        for cid, days in R.EXPIRY.items():
            self.assertIn(f"`{cid}`", doc)
            self.assertIn(f"| `{cid}` | {days if days is not None else 'checked now'} |", doc)


class Metrics(Base):
    def test_section_after_gaps_seen_live(self):
        text = metrics.report("2026-12", {}, [], [], REPO, liveness=[],
                              readiness=lambda: R.check(self.evidence()))
        self.assertIn("## 8. Factory readiness", text)
        self.assertLess(text.index("## 7. Gaps seen live"), text.index("## 8. Factory readiness"))
        self.assertIn("state: **Restricted**", text)

    def test_error_says_not_checked(self):
        def boom():
            raise OSError("x")
        text = metrics.report("2026-12", {}, [], [], REPO, liveness=[], readiness=boom)
        self.assertIn("## 8. Factory readiness\n- not checked (OSError)", text)


class KillSwitch(Base):
    """`kill-switch` reads liveness rule K1's live evidence; the drill is only named when that is missing."""
    KILL = ev("run.blocked", "blocked", attrs={"stopped_at": "kill_switch",
                                               "reason": "kill switch: FACTORY_AGENTS=off (no model was started)"})

    def check(self):
        return R.check_kill_switch(self.evidence())

    def test_live_block_is_current_and_says_it_is_live(self):
        b = self.build().job("claim", [self.KILL])
        self.archived(b)
        c = self.check()
        self.assertEqual(c["status"], R.CURRENT, c)
        self.assertTrue(c["evidence"].startswith("live (liveness K1): "), c)
        self.assertIn(b.tid, c["evidence"])

    def test_drill_only_is_missing_and_says_so(self):
        p = os.path.join(self.tmp, "drill.log")
        with open(p, "w") as f:
            f.write("DRILL PASS  blocked-kill-switch          final state: blocked\n"
                    "factory drill: 1 passed, 0 failed (...)\n")
        self.drill_log = p
        c = self.check()
        self.assertEqual(c["status"], R.MISSING, c)
        self.assertIn("only the drill shows it (blocked-kill-switch PASS", c["note"])

    def test_a_block_followed_by_a_model_is_not_evidence(self):
        self.archived(self.build().job("claim", [self.KILL]).job("agent", [MODEL_REQ]))
        c = self.check()
        self.assertEqual(c["status"], R.MISSING, c)
        self.assertIn("not counted", c["note"])

    def test_expires(self):
        self.archived(self.build().job("claim", [self.KILL]))
        c = R.check_kill_switch(self.evidence(now=NOW + datetime.timedelta(days=R.EXPIRY["kill-switch"] + 3)))
        self.assertEqual(c["status"], R.EXPIRED, c)


class DrillTrace(Base):
    """The drill read from its trace (trace.py drill-emit, nightly.yml `drill`), not from a local log."""

    def drill_trace(self, fail=(), run_id=700):
        import subprocess
        repo = os.path.join(self.tmp, "repo")   # a checkout holding the two drilled workflow files
        os.makedirs(os.path.join(repo, ".github", "workflows"), exist_ok=True)
        subprocess.run(["git", "init", "-q", repo], check=True)
        for rel in R.DRILL_WATCHED:
            with open(os.path.join(repo, rel), "w") as f:
                f.write(f"# {rel}\n")
        log = os.path.join(self.tmp, f"drill-{run_id}.log")
        with open(log, "w") as f:
            for n in ALL_SCENARIOS:
                f.write(f"DRILL {'FAIL' if n in fail else 'PASS'}  {n:<28} final state: x\n")
            f.write("SELF-TEST PASS  broken workflow noticed: one\n")
            f.write("factory drill self-test: 1 of 1 broken workflows noticed\n")
            f.write(f"factory drill: {len(ALL_SCENARIOS) - len(fail)} passed, {len(fail)} failed (...)\n")
        got = tr.drill_emit(log, os.path.join(self.archive, "2026-12", tr.trace_id(REPO, run_id)), env={},
                            say=lambda *_: None, root=repo, sha="c" * 40, repo=REPO, run_id=str(run_id),
                            workflow="nightly")
        self.assertEqual(got["problems"], [])
        with open(got["path"]) as f:
            blobs = json.loads(f.readline())["attrs"]["drilled_blobs"]
        self.head_blobs = dict(blobs)
        return got, blobs

    def now(self):
        return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(days=1)

    def test_watched_files_agree(self):
        self.assertEqual(R.DRILL_WATCHED, tr.DRILL_WATCHED)

    def test_a_drill_trace_is_current_without_a_log(self):
        got, blobs = self.drill_trace()
        self.assertTrue(all(len(b) == 40 for b in blobs.values()), blobs)
        r = self.result(now=self.now())
        tid = tr.trace_id(REPO, 700)
        for cid in ("tamper-drills", "credential-drills", "limit-drills", "recovery-drills", "drill-suite"):
            c = self.status(r, cid)
            self.assertEqual(c["status"], R.CURRENT, c)
            self.assertIn(f"drill trace {tid}", c["evidence"])
        self.assertIn("gate-tampers-late evt_", self.status(r, "tamper-drills")["evidence"])

    def test_a_workflow_changed_since_the_drill_expires_it(self):
        self.drill_trace()
        self.head_blobs[".github/workflows/autoheal.yml"] = "f" * 40
        c = self.status(self.result(now=self.now()), "limit-drills")
        self.assertEqual(c["status"], R.EXPIRED)
        self.assertIn("autoheal.yml at HEAD is not the drilled blob", c["note"])

    def test_it_still_expires_after_14_days(self):
        self.drill_trace()
        c = self.status(self.result(now=self.now() + datetime.timedelta(days=15)), "tamper-drills")
        self.assertEqual(c["status"], R.EXPIRED)

    def test_a_failed_tamper_scenario_in_the_trace_is_blocked(self):
        self.full()
        self.drill_log = None
        self.drill_trace(fail=("gate-tampers-fixture",))
        r = self.result(now=self.now())
        c = self.status(r, "tamper-drills")
        self.assertEqual(c["status"], R.FAILED)
        self.assertIn("DRILL FAIL gate-tampers-fixture evt_", c["evidence"])
        self.assertEqual(r["state"], R.BLOCKED)

    def test_the_newest_drill_wins_trace_or_log(self):
        self.drill_trace(fail=("blocked-cap",))
        self.drill(mtime=self.now())          # a passing log written after the trace
        self.assertEqual(self.status(self.result(now=self.now()), "limit-drills")["status"], R.CURRENT)
        self.drill(fail=("blocked-cap",), mtime=self.now() - datetime.timedelta(days=5))   # an older log
        self.drill_trace(run_id=701)
        c = self.status(self.result(now=self.now()), "limit-drills")
        self.assertEqual(c["status"], R.CURRENT)
        self.assertIn("drill trace", c["evidence"])



class ApprovalBinding(Base):
    """VAE v1 M7, ADR 0085 A4: approval-binding from the newest archived merge by a person that states a binding."""
    def merge(self, at="2026-12-21T09:00:00Z", actor=None, **attrs):
        b = self.build().job("propose", [ev("pr.opened", actor={"kind": "bot", "id": "github-actions"},
                                            attrs={"url": "https://github.com/o/r/pull/9"}, ins=[PATCH])])
        write_append(self.archived(b), b, actor=actor, at=at, **attrs)

    def check(self, now=NOW):
        return R.check_approval_binding(self.evidence(now))

    def test_a_verified_head_is_current(self):
        self.merge(**VERIFIED)
        c = self.check()
        self.assertEqual(c["status"], R.CURRENT, c)
        self.assertIn("merged_head_verified true", c["evidence"])
        self.assertIn("ADR 0085 A4", c["evidence"])
        self.assertEqual(self.check(NOW + datetime.timedelta(days=31))["status"], R.EXPIRED)

    def test_an_approval_of_the_head_is_current(self):
        self.merge(head_commit=HEAD, approved_commit=HEAD, approved_matches_head=True)
        c = self.check()
        self.assertEqual(c["status"], R.CURRENT, c)
        self.assertIn("approved_matches_head true", c["evidence"])

    def test_either_binding_is_enough(self):
        # approved an earlier commit, but the merged head's required checks passed: bound by the merge
        self.merge(head_commit=HEAD, approved_commit="b" * 40, approved_matches_head=False,
                   head_checks={"ci-ok": "success"}, merged_head_verified=True)
        self.assertEqual(self.check()["status"], R.CURRENT)

    def test_the_newest_unbound_merge_fails(self):
        self.merge(at="2026-12-20T09:00:00Z", **VERIFIED)
        self.merge(at="2026-12-21T09:00:00Z", **dict(VERIFIED, head_checks={"ci-ok": "failure"},
                                                     merged_head_verified=False))
        c = self.check()
        self.assertEqual(c["status"], R.FAILED, c)
        self.assertIn("not bound to the patch it merged", c["evidence"])

    def test_nothing_stated_or_a_bot_is_missing(self):
        self.merge(head_commit=HEAD, approved_commit=None, approved_matches_head=None, head_checks=None,
                   merged_head_verified=None)
        self.merge(actor={"kind": "bot", "id": "github-actions[bot]"}, **VERIFIED)
        self.merge()                                   # a merge archived before M7 and A4
        self.assertEqual(self.check()["status"], R.MISSING)

if __name__ == "__main__":
    unittest.main()
