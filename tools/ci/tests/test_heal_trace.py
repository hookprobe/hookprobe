# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0085 step T3: the heal loop's trace. Every autoheal job keeps a span and uploads its events; the record job
merges, checks and publishes them as `heal-trace` and states the head digest; no job gained a secret or a
permission for it; the emitter refuses credentials; a kernel patch says so. The end-to-end check runs the
workflow's own `run:` scripts with stand-ins (tools/ci/heal/trace_drill.py)."""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools", "ci", "heal"))
import heal_trace  # noqa: E402

TR = heal_trace.tracemod()
WF = os.path.join(ROOT, ".github", "workflows", "autoheal.yml")
JOBS = ("triage", "rerun", "agent", "judge", "regate", "review", "propose")
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
UPLOAD = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
DOWNLOAD = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
# What each job held before T3 (ADR 0085 T3: no job gains a secret or a permission for the trace). Later changes:
# triage reads pull requests to see whether a heal for the signature is already proposed (ADR 0084 P1), and contents
# to compare a heal canary's branch with the default branch (VAE v1 phase 15, read only).
# nudge restarts the failed jobs of a run with the job's own token: AUTOFIX_TOKEN may not (2026-12-28).
PERMISSIONS = {"triage": {"actions": "read", "contents": "read", "issues": "write", "pull-requests": "read"},
               "rerun": {"actions": "write"},
               "agent": {"contents": "read"}, "judge": {"contents": "read"}, "regate": {"contents": "read"},
               "review": {"contents": "read"},
               "propose": {"contents": "write", "pull-requests": "write", "issues": "write"},
               "refresh": {"contents": "read"}, "nudge": {"contents": "read", "actions": "write"},   # ADR 0084 A3: no model
               "record": {"issues": "write", "pull-requests": "write"}}
SECRETS = {"agent": {"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "FACTORY_GATEWAY_TOKEN"},
           "review": {"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "FACTORY_GATEWAY_TOKEN"},
           "refresh": {"AUTOFIX_TOKEN"}, "nudge": {"AUTOFIX_TOKEN"}, "propose": {"AUTOFIX_TOKEN"}}


def load():
    import yaml
    with open(WF, encoding="utf-8") as f:
        text = f.read()
    return text, yaml.safe_load(text)


def trace_steps(job):
    return [s for s in job["steps"] if str(s.get("name", "")).startswith("Trace:")]


class WorkflowShape(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text, cls.doc = load()
        cls.jobs = cls.doc["jobs"]

    def test_every_job_opens_closes_and_uploads_its_span(self):
        for jid in JOBS:
            steps = self.jobs[jid]["steps"]
            names = [s.get("name", "") for s in steps]
            start = [i for i, s in enumerate(steps) if "job-start" in str(s.get("run", ""))]
            self.assertEqual(len(start), 1, jid)
            st = steps[start[0]]
            self.assertEqual(st["run"], f"python3 -I tools/factory/trace.py job-start --job {jid} --kind heal", jid)
            self.assertTrue(st.get("continue-on-error"), jid)
            self.assertTrue(any(s.get("uses", "").startswith("actions/checkout@") for s in steps[:start[0]]), jid)
            end, up = steps[-2], steps[-1]
            self.assertIn(f"job-end --job {jid} --kind heal", end["run"], jid)
            self.assertIn('"$RUNNER_TEMP/trace-tool/trace.py"', end["run"], jid)
            self.assertEqual(end["env"], {"JOB_STATUS": "${{ job.status }}"}, jid)
            self.assertEqual(up["uses"], UPLOAD, jid)
            self.assertEqual(up["with"]["name"], f"heal-trace-{jid}", jid)
            self.assertEqual(up["with"]["path"], "${{ runner.temp }}/trace", jid)
            for s in (end, up):
                self.assertEqual(s["if"], "always()", jid)
                self.assertTrue(s["continue-on-error"], jid)
            self.assertTrue(all(n.startswith("Trace:") for n in (end["name"], up["name"])), names)

    def test_every_trace_step_is_continue_on_error_and_later_steps_use_the_copy(self):
        for jid, job in self.jobs.items():
            for s in trace_steps(job):
                self.assertTrue(s.get("continue-on-error"), (jid, s["name"]))
                run = str(s.get("run", ""))
                if "trace.py" in run and "job-start" not in run:
                    self.assertNotIn("tools/factory/trace.py", run, (jid, s["name"]))

    def test_no_expression_inside_a_run_script(self):
        for jid, job in self.jobs.items():
            for s in job["steps"]:
                self.assertNotIn("${{", str(s.get("run", "")), (jid, s.get("name") or s.get("id")))

    def test_privileges_are_unchanged(self):
        for jid, perms in PERMISSIONS.items():
            self.assertEqual(self.jobs[jid].get("permissions"), perms, jid)
        for jid, job in self.jobs.items():
            held = set(re.findall(r"secrets\.([A-Z_]+)", json.dumps(job)))
            self.assertEqual(held, SECRETS.get(jid, set()), jid)
            for s in trace_steps(job):
                self.assertNotIn("secrets.", json.dumps(s), (jid, s["name"]))
                self.assertNotIn("GH_TOKEN", json.dumps(s), (jid, s["name"]))
            for s in job["steps"]:
                if s.get("uses", "").startswith("actions/checkout@") and jid != "propose":
                    self.assertFalse(s["with"]["persist-credentials"], jid)

    def test_steps_emit_the_events_the_adr_names(self):
        runs = {jid: "\n".join(str(s.get("run", "")) for s in job["steps"]) for jid, job in self.jobs.items()}
        self.assertIn('--trace "$RUNNER_TEMP/trace/triage.jsonl"', runs["triage"])
        self.assertIn('--trace "$RUNNER_TEMP/trace/agent.jsonl"', runs["agent"])
        self.assertIn("--name rerun.requested", runs["rerun"])
        # gap S1: the judge job records the guard before anything from the patch runs; the regate job its gate alone
        self.assertIn("--name guard.checked", runs["judge"])
        # ... and the only gate.ran it writes is the heal evaluation fixture's (trusted code that runs nothing from the
        # patch), never the red gate's
        judge_gates = re.findall(r"--name gate\.ran[^\n]*", runs["judge"])
        self.assertEqual(len(judge_gates), 1)
        self.assertIn("--actor gate:eval:heal", judge_gates[0])
        self.assertNotIn("gates.sh", runs["judge"])
        self.assertIn("--name gate.ran", runs["regate"])
        self.assertNotIn("--name guard.checked", runs["regate"])
        self.assertIn('--substrate-of "$GATE"', runs["regate"])
        self.assertIn("--name guard.checked", runs["propose"])
        # pr.opened for a heal of main, pr.updated for a repair pushed to an open pull request (ADR 0085 A5), never both
        self.assertEqual(re.findall(r"EVENT=(\S+);", runs["propose"]), ["pr.opened", "pr.updated"])
        self.assertEqual(runs["propose"].count('--name "$EVENT"'), 1)
        for jid in ("judge", "regate", "propose"):   # each check names the patch it judged
            self.assertEqual(runs[jid].count('P="patch=$RUNNER_TEMP/patch/autofix.patch"'), 1, jid)
        # The propose job copies the trace tool before the patch is applied.
        steps = self.jobs["propose"]["steps"]
        start = next(i for i, s in enumerate(steps) if "job-start" in str(s.get("run", "")))
        apply = next(i for i, s in enumerate(steps) if " am " in str(s.get("run", "")))
        self.assertLess(start, apply)

    def test_the_record_job_merges_checks_and_publishes(self):
        rec = self.jobs["record"]
        self.assertEqual(rec["needs"], ["triage", "rerun", "agent", "judge", "regate", "review", "propose"])
        self.assertEqual(rec["if"], "always() && needs.triage.result != 'skipped'")
        steps = rec["steps"]
        down = [s for s in steps if s.get("uses") == DOWNLOAD]
        self.assertEqual(len(down), 1)
        self.assertEqual(down[0]["with"]["pattern"], "heal-trace-*")
        merge = [s for s in steps if "heal_trace.py record" in str(s.get("run", ""))]
        self.assertEqual(len(merge), 1)
        self.assertEqual(merge[0]["if"], "always()")
        for jid in JOBS:
            self.assertEqual(merge[0]["env"][f"R_{jid.upper()}_RESULT"], f"${{{{ needs.{jid}.result }}}}")
        pub = [s for s in steps if s.get("uses") == UPLOAD and s["with"]["name"] == "heal-trace"]
        self.assertEqual(len(pub), 1)
        self.assertEqual(pub[0]["with"]["retention-days"], 90)
        self.assertEqual(pub[0]["if"], "always()")
        comment = steps[-1]
        self.assertIn('cat "$RUNNER_TEMP/heal-trace.md"', comment["run"])
        for s in steps:
            for u in (s.get("uses"),):
                if u:
                    self.assertIn(u, (CHECKOUT, UPLOAD, DOWNLOAD))

    def test_max_attempts_matches_the_workflow(self):
        self.assertIn(f"fromJSON(needs.triage.outputs.attempts) < {heal_trace.MAX_ATTEMPTS}", self.text)


class Pieces(unittest.TestCase):
    def test_gate_substrate_follows_gates_sh(self):
        with open(os.path.join(ROOT, "tools", "ci", "gates.sh"), encoding="utf-8") as f:
            sh = f.read()
        for gate, (sub, _) in TR.GATE_SUBSTRATE.items():
            body = re.search(rf"^gate_{gate}\(\) \{{\n(.*?)^\}}", sh, re.S | re.M)
            self.assertIsNotNone(body, gate)
            boots = bool(re.search(r"\./validate\.sh|run_mce2e|mc-e2e\.sh", body.group(1)))
            self.assertEqual(sub, "qemu" if boots else "host", gate)
        self.assertEqual(TR.gate_substrate("g1")[0], "host")
        self.assertEqual(TR.gate_substrate("g1 g2")[0], "qemu")
        self.assertIsNone(TR.gate_substrate("g6")[0])   # metal: never claimed, never autofixed

    def test_rerun_requested_is_a_d2_name_in_trace_schema_and_adr(self):
        self.assertIn("rerun.requested", TR.EVENT_NAMES)
        with open(os.path.join(ROOT, "tools", "factory", "schema", "factory-event-1.json"), encoding="utf-8") as f:
            self.assertIn("rerun.requested", f.read())
        with open(os.path.join(ROOT, "docs", "adr", "0085-factory-trace-contract.md"), encoding="utf-8") as f:
            adr = f.read()
        self.assertIn("`rerun.requested`", adr)
        row = [ln for ln in adr.splitlines() if ln.startswith("| T3 ")]
        self.assertEqual(len(row), 1)
        self.assertTrue("built, not yet seen live" in row[0] or "seen live" in row[0], row[0])

    def test_kernel_flag(self):
        self.assertTrue(heal_trace.touches_kernel(["src/a.py", "os/kernel/tlsprov/src/lib.rs"]))
        self.assertFalse(heal_trace.touches_kernel(["os/kernelx/a", "docs/os/kernel/x.md"]))
        with tempfile.TemporaryDirectory() as d:
            env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_RUN_ID": "9", "RUNNER_TEMP": d}
            jt = TR.JobTrace(os.path.join(d, "trace", "agent.jsonl"), "agent", "heal", env=env, signature="sig-1")
            heal_trace.patch_created(jt, b"diff\n", "notes", [], None, "abc", ["os/kernel/a.rs", "src/b.py"])
            ev = [json.loads(ln) for ln in TR.read_lines(jt.path) if '"patch.created"' in ln][0]
            self.assertEqual(ev["attrs"]["touches_kernel"], True)
            self.assertEqual(ev["attrs"]["kernel_files"], 1)
            self.assertEqual(ev["run"]["correlation_id"], "signature:sig-1")
            self.assertEqual(ev["run"]["type"], "gate-heal")

    def test_the_emitter_refuses_a_credential_in_its_environment(self):
        value = "drill-" + "x" * 24
        for var in TR.CREDENTIAL_ENV:
            with tempfile.TemporaryDirectory() as d:
                env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_RUN_ID": "9", "RUNNER_TEMP": d, var: value}
                jt = TR.JobTrace(os.path.join(d, "trace", "agent.jsonl"), "agent", "heal", env=env, signature="s")
                jt.emit("context.assembled", "ok", attrs={"note": "has " + value})
                self.assertIsNone(jt.store("prompt " + value, "prompt"))
                for dp, _, fns in os.walk(d):
                    for fn in fns:
                        with open(os.path.join(dp, fn), "rb") as f:
                            self.assertNotIn(value.encode(), f.read(), (var, fn))
                self.assertFalse(TR.validate(TR.read_lines(jt.path), ["agent"], across=False) == [], var)

    def test_triage_records_job_started_when_the_signature_is_known(self):
        with tempfile.TemporaryDirectory() as d:
            env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_RUN_ID": "9", "RUNNER_TEMP": d}
            path = os.path.join(d, "trace", "triage.jsonl")
            jt = TR.JobTrace(path, "triage", "heal", env=env)
            jt.start()
            self.assertFalse(os.path.exists(path) and TR.read_lines(path))   # held until the signature is known
            jt2 = TR.JobTrace(path, "triage", "heal", env=env)
            jt2.set_signature("test_failure-abc", {"failed_run_id": "5"})
            jt2.emit("run.claimed", "ok")
            jt3 = TR.JobTrace(path, "triage", "heal", env=env)
            jt3.end("success")
            evs = [json.loads(ln) for ln in TR.read_lines(path)]
            self.assertEqual([e["op"]["name"] for e in evs], ["job.started", "run.claimed", "job.ended"])
            self.assertEqual({e["run"]["correlation_id"] for e in evs}, {"signature:test_failure-abc"})
            self.assertEqual(evs[0]["attrs"]["failed_run_id"], "5")
            self.assertEqual(TR.validate(TR.read_lines(path), ["triage"], across=False), [])

    def test_routes_and_states(self):
        top = {"action": "autofix", "gate": "g1", "category": "test_failure"}
        ok = {"action": "autofix", "is_default_branch": "true", "attempts": "0", "model_ok": "true", "spend_ok": "true"}
        self.assertEqual(heal_trace.route(ok, top, {})[0], None)
        self.assertEqual(heal_trace.route(dict(ok, attempts="2"), top, {})[0], "exhausted")
        self.assertEqual(heal_trace.route(dict(ok, action="rerun", run_attempt="1"), top, {})[0], "rerun")
        self.assertEqual(heal_trace.route(dict(ok, action="human"), dict(top, action="human"), {})[0], "human")
        self.assertEqual(heal_trace.route(ok, None, {})[0], "nothing")
        r = {f"{j}_result": "skipped" for j in JOBS}
        self.assertEqual(heal_trace.heal_state(dict(r, triage_result="success", action="human"))[0], "escalated")
        self.assertEqual(heal_trace.heal_state(dict(r, triage_result="success", action="rerun",
                                                    rerun_result="success"))[0], "rerun")
        done = dict(r, triage_result="success", action="autofix", agent_result="success", key_ok="true",
                    invoked="true", regate_result="success", propose_result="success")
        self.assertEqual(heal_trace.heal_state(done)[:2], ("proposed", "ok"))
        self.assertEqual(heal_trace.heal_state(dict(done, triage_result="failure"))[0], "failed")

    def test_marker_format_and_record_never_fails(self):
        res = {"head": "sha256:" + "a" * 64, "complete": True, "reasons": []}
        text = heal_trace.record_text(res)
        self.assertEqual(text.splitlines()[0], f"- trace: sha256:{'a' * 64} (complete)")
        self.assertIn(f"<!-- heal-trace sha256:{'a' * 64} -->", text.splitlines())
        self.assertRegex(TR.trace_marker(res, "heal"), r"^<!-- heal-trace sha256:[0-9a-f]{64} -->$")
        with tempfile.TemporaryDirectory() as d:   # nothing downloaded at all: incomplete, still exit 0
            env = dict(os.environ, GITHUB_REPOSITORY="o/r", GITHUB_RUN_ID="9", RUNNER_TEMP=d,
                       R_TRIAGE_RESULT="success", R_ACTION="human",
                       GITHUB_STEP_SUMMARY=os.path.join(d, "summary.md"))
            out = os.path.join(d, "heal-trace.md")
            p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "ci", "heal", "heal_trace.py"),
                                "record", "--trace-in", os.path.join(d, "none"), "--trace-out",
                                os.path.join(d, "heal-trace"), "--out", out], env=env, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(out, encoding="utf-8") as f:
                body = f.read()
            self.assertIn("(incomplete: ", body)
            self.assertIn("<!-- heal-trace sha256:", body)
            with open(os.path.join(d, "summary.md"), encoding="utf-8") as f:
                self.assertIn("<!-- heal-trace sha256:", f.read())


class EndToEnd(unittest.TestCase):
    """autoheal.yml's own run: scripts, stand-ins for gh, the model and the gates (tools/ci/heal/trace_drill.py)."""

    def test_scenarios(self):
        import trace_drill
        for name in ("honest", "human", "trace-upload-lost", "review-rejects", "already-proposed",
                     "pull-request", "pull-request-kernel"):   # ADR 0084 A3: these push to other people's branches
            with self.subTest(name):
                r = trace_drill.run_scenario(name)
                self.assertEqual(r["problems"], [], "\n".join(r["log"]))

    def test_gap_s1_is_drilled(self):
        """Gap S1: a gate that tampers with the guard copy is a scenario, and the self-test breaks the workflow so
        that the gate runs before the guard in the judge job, and so that regate skips the digest check."""
        import trace_drill
        self.assertIn("gate-tampers", trace_drill.SCENARIOS)
        muts = trace_drill.MUTATIONS
        self.assertEqual(muts["the gate runs before the guard (same job)"][0], "gate-tampers")
        for name in ("the gate runs in the judge job", "regate applies a patch it did not check"):
            self.assertIn(name, muts)

    def test_the_heal_evaluation_fixture_is_drilled(self):
        """The heal fixture (tools/factory/eval/heal.py) judges a heal of its seeded case in the judge job: a repair
        that also weakens the test is refused there (gate.ran eval:heal failed, nothing re-gated or proposed), and a
        fixture whose oracle-integrity check is removed is noticed through the run it then lets through."""
        import trace_drill
        for name in ("heal-fixture", "heal-fixture-oracle"):
            self.assertIn(name, trace_drill.SCENARIOS)
        r = trace_drill.run_scenario("heal-fixture-oracle")
        self.assertEqual(r["problems"], [], "\n".join(r["log"]))
        for name in ("the judge ignores the heal fixture's verdict", "the heal fixture is not recorded",
                     "the heal fixture runs from the patched tree"):
            self.assertIn(name, trace_drill.MUTATIONS)
        [(name, caught, said)] = trace_drill.self_test(["the heal fixture drops its oracle-integrity check"])
        self.assertTrue(caught, said)


if __name__ == "__main__":
    unittest.main()
