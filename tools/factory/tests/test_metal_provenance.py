# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Phase 9 (M5, docs/factory/metal-provenance.md): substrate and hardware provenance of a metal result.
`trace.py metal-emit` records every METAL_FIELDS key (a value nobody reported is `not_recorded`), fills what the
runner knows, never records a serial number or MAC in clear, and the validator never lets QEMU stand in for metal.
view.py draws each metal result's fields and its gaps. No network, no browser."""
import contextlib
import hashlib
import importlib.util
import io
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
_spec = importlib.util.spec_from_file_location("factory_trace", os.path.join(FACTORY, "trace.py"))
tr = sys.modules.get("factory_trace")
if tr is None:
    tr = importlib.util.module_from_spec(_spec)
    sys.modules["factory_trace"] = tr
    _spec.loader.exec_module(tr)
sys.path[:0] = [FACTORY]
import view  # noqa: E402

REPO = "hookprobe/hookprobe"
SHA = "2" * 40
KERNEL = "5" * 40
IMAGE = "4" * 64
LOGD = "6" * 64
NR = "not_recorded"
FULL = {"gate": "g6", "result": "pass", "device": "cm5-bench-1", "board_revision": "1.0", "firmware": "2025-05-08",
        "image_digest": "sha256:" + IMAGE, "kernel_commit": KERNEL, "fixture": {"name": "mc-e2e-metal", "version": "3"},
        "operator": "person:homepods", "started_at": "2026-12-16T10:00:00Z", "ended_at": "2026-12-16T10:05:00+00:00",
        "raw_evidence": {"digest": "sha256:" + LOGD, "path": "heqk-metal-logs/run.txt"}, "substrate": "metal:cm5",
        "serial": "10000000abcdef12"}
FIXTURE = os.path.join(ROOT, "tools", "factory", "trace.py")   # any file in the repository


def events(path):
    return [json.loads(l) for l in tr.read_lines(path)]


def gate_of(path):
    return next(e for e in events(path) if e["op"]["name"] == "gate.ran")


def gate_event(kind="metal", attrs=None, actor="g6"):
    """One gate.ran line of a run of `kind`, valid on its own when attrs are."""
    tid = tr.trace_id(REPO, 9)
    return {"schema": tr.SCHEMA_ID, "event_id": tr.new_event_id(), "producer": kind, "seq": 1,
            "trace": {"trace_id": tid, "span_id": tr.new_span_id(), "parent_span_id": tr.attempt_span_id(tid, 1)},
            "run": {"kind": kind, "type": kind, "attempt": 1, "correlation_id": f"commit:{SHA}"},
            "actor": {"kind": "gate", "id": actor}, "time": {"occurred_at": tr.utc_now(), "recorded_at": tr.utc_now()},
            "op": {"name": "gate.ran", "status": "ok"}, "inputs": [], "outputs": [], "causation_id": None,
            "prev": None, "attrs": dict(attrs if attrs is not None else metal_attrs())}


def metal_attrs(**kw):
    return dict({k: NR for k in tr.METAL_FIELDS}, substrate="metal", **kw)


def one(ev):
    return tr.validate([json.dumps(ev)])


class Dir(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="metal-prov-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.said = []

    def say(self, text):
        self.said.append(text)

    def write(self, name, doc):
        p = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(doc if isinstance(doc, str) else json.dumps(doc))
        return p

    def emit(self, bench, out="o", **kw):
        return tr.metal_emit(self.write(f"{out}-bench.json", bench), os.path.join(self.dir, out), env={},
                             say=self.say, repo=REPO, run_id="77", sha=SHA, workflow="metal", **kw)


class Emit(Dir):
    def test_a_full_bench_report_is_recorded_as_given(self):
        res = self.emit(FULL)
        self.assertEqual(tr.validate(tr.read_lines(res["path"])), [])
        a = gate_of(res["path"])["attrs"]
        self.assertEqual(a["not_recorded"], [])
        self.assertEqual(set(a["recorded_by"].values()), {"bench"})
        self.assertEqual((a["kernel_commit"], a["metal_substrate"], a["operator"]), (KERNEL, "metal:cm5",
                                                                                    "person:homepods"))
        self.assertEqual(a["ended_at"], "2026-12-16T10:05:00Z")        # normalised to UTC Z
        self.assertEqual(a["substrate"], "metal")                       # the D9 class is unchanged
        # the serial is recorded only as its salted, truncated hash: never in clear, anywhere in the trace
        self.assertEqual(a["hardware_id"], tr.hardware_id("10000000abcdef12", REPO))
        self.assertRegex(a["hardware_id"], r"^hwid:[0-9a-f]{16}$")
        with open(res["path"], encoding="utf-8") as f:
            self.assertNotIn("abcdef12", f.read())

    def test_every_key_present_and_unreported_ones_not_recorded(self):
        res = self.emit({"gate": "g6", "result": "fail"})
        a = gate_of(res["path"])["attrs"]
        for k in tr.METAL_FIELDS:
            self.assertIn(k, a)
        # without runner facts only the subject commit is known (the runner's checkout)
        self.assertEqual(a["kernel_commit"], SHA)
        self.assertEqual(a["recorded_by"], {"kernel_commit": "runner"})
        self.assertEqual(a["not_recorded"], [k for k in tr.METAL_FIELDS if k != "kernel_commit"])
        self.assertTrue(all(a[k] == NR for k in a["not_recorded"]))
        self.assertTrue(any("recorded as not_recorded" in s for s in self.said))

    def test_the_runner_facts(self):
        results = self.write("ci/gate-results.json", {"schema": 1, "ts": "2026-12-16T04:50:30+00:00", "overall": "pass",
                                                      "gates": [{"gate": "g6", "status": "pass", "seconds": 90}]})
        log = self.write("ci/logs/g6.log", "MC-METAL: PASS\n")
        res = self.emit({"gate": "g6", "result": "pass"}, results=results, log=log, artifact="metal-g6",
                        fixture=FIXTURE)
        a = gate_of(res["path"])["attrs"]
        self.assertEqual(tr.validate(tr.read_lines(res["path"])), [])
        self.assertEqual((a["started_at"], a["ended_at"]), ("2026-12-16T04:49:00Z", "2026-12-16T04:50:30Z"))
        self.assertEqual(a["raw_evidence"], {"artifact": "metal-g6", "path": os.path.join("logs", "g6.log"),
                                             "digest": tr.digest(b"MC-METAL: PASS\n")})
        self.assertEqual(a["fixture"]["name"], "tools/factory/trace.py")
        with open(FIXTURE, "rb") as f:
            data = f.read()
        self.assertEqual(a["fixture"]["version"], hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest())
        if shutil.which("git"):
            got = subprocess.run(["git", "hash-object", FIXTURE], capture_output=True, text=True, timeout=30)
            if got.returncode == 0:
                self.assertEqual(a["fixture"]["version"], got.stdout.strip())
        for k in ("kernel_commit", "started_at", "ended_at", "raw_evidence", "fixture"):
            self.assertEqual(a["recorded_by"][k], "runner", k)
        # the device fields and the operator are never the runner's
        self.assertEqual(a["not_recorded"], ["device", "board_revision", "firmware", "image_digest", "operator",
                                             "metal_substrate", "hardware_id"])
        # the bench's value wins over the runner's
        res = self.emit(FULL, out="p", results=results, log=log, artifact="metal-g6", fixture=FIXTURE)
        a = gate_of(res["path"])["attrs"]
        self.assertEqual((a["kernel_commit"], a["started_at"]), (KERNEL, "2026-12-16T10:00:00Z"))
        self.assertEqual(set(a["recorded_by"].values()), {"bench"})

    def test_bad_values_are_not_recorded_never_repaired(self):
        bench = dict(FULL, kernel_commit="abc", operator="ops team", substrate="cm5", started_at="2026-12-16 10:00",
                     raw_evidence={"digest": "md5:x", "path": "p"}, fixture={"name": "x"}, device="dc:a6:32:01:02:03",
                     firmware="build 2025\nsecond line")
        del bench["serial"]
        a = gate_of(self.emit(bench)["path"])["attrs"]
        for k in ("operator", "metal_substrate", "started_at", "raw_evidence", "fixture", "device", "firmware"):
            self.assertEqual(a[k], NR, k)
        self.assertEqual(a["kernel_commit"], SHA)                       # the runner's, said so
        self.assertEqual(a["recorded_by"]["kernel_commit"], "runner")
        # a MAC given as the device name is recorded only as its hash
        self.assertEqual(a["hardware_id"], tr.hardware_id("DC-A6-32-01-02-03", REPO))
        # end before start: neither time is recorded
        a = gate_of(self.emit(dict(FULL, ended_at="2026-12-16T09:00:00Z"), out="q")["path"])["attrs"]
        self.assertEqual((a["started_at"], a["ended_at"]), (NR, NR))
        self.assertIn("started_at", a["not_recorded"])

    def test_the_cli(self):
        bench = self.write("b.json", {"gate": "g6", "result": "pass"})
        log = self.write("g6.log", "x")
        with contextlib.redirect_stdout(io.StringIO()):
            rc = tr.main(["metal-emit", "--bench", bench, "--out", os.path.join(self.dir, "c"), "--sha", SHA,
                          "--repo", REPO, "--run-id", "5", "--log", log, "--artifact", "metal-g6",
                          "--fixture", FIXTURE])
        self.assertEqual(rc, 0)
        a = gate_of(os.path.join(self.dir, "c", "trace.jsonl"))["attrs"]
        self.assertEqual(a["raw_evidence"]["path"], "g6.log")           # no results dir: the base name, no host path
        self.assertEqual(a["fixture"]["name"], "tools/factory/trace.py")


class QemuIsNeverMetal(Dir):
    def test_a_bench_that_says_qemu_gets_nothing_written(self):
        for bench in (dict(FULL, substrate="qemu"), dict(FULL, substrate="metal:qemu-virt"),
                      dict(FULL, device="qemu-aarch64")):
            res = self.emit(bench, out="z")
            self.assertIsNone(res["path"])
            self.assertEqual(res["problems"], ["qemu is not metal"])
        self.assertFalse(os.path.exists(os.path.join(self.dir, "z", "trace.jsonl")))

    def test_a_metal_run_refuses_a_qemu_gate(self):
        ev = gate_event(attrs={"gate": "g2", "substrate": "qemu", "substrate_basis": "validate.sh"}, actor="g2")
        self.assertTrue(any("substrate qemu inside a metal run" in p for p in one(ev)))
        # the same gate in a ci run is fine: QEMU evidence there is QEMU evidence
        self.assertEqual(one(gate_event(kind="ci", attrs={"gate": "g2", "substrate": "qemu"}, actor="g2")), [])

    def test_a_metal_run_refuses_a_qemu_actor(self):
        ev = gate_event(attrs=metal_attrs(gate="g6"), actor="qemu-g6")
        self.assertTrue(any("QEMU actor" in p for p in one(ev)))
        ev = gate_event(attrs={"gate": "g3", "substrate": "host"}, actor="QEMU")
        self.assertTrue(any("QEMU actor" in p for p in one(ev)))
        # a metal claim by a QEMU actor in any run
        ev = gate_event(kind="ci", attrs=metal_attrs(gate="g6"), actor="qemu")
        self.assertTrue(any("claimed by a QEMU actor" in p for p in one(ev)))

    def test_a_metal_claim_naming_qemu_is_refused(self):
        for k, v in (("metal_substrate", "metal:qemu"), ("device", "qemu-virt"), ("board_revision", "QEMU 9.1")):
            probs = one(gate_event(attrs=metal_attrs(**{k: v})))
            self.assertTrue(any("QEMU" in p or "qemu" in p for p in probs), (k, probs))

    def test_the_schema_agrees_when_a_schema_library_is_present(self):
        try:
            import jsonschema  # noqa: PLC0415 — optional; the tools themselves are stdlib only
        except ImportError:
            self.skipTest("jsonschema not installed")
        with open(tr.SCHEMA_FILE, encoding="utf-8") as f:
            v = jsonschema.Draft202012Validator(json.load(f))
        for ev in (gate_event(attrs={"gate": "g2", "substrate": "qemu"}, actor="g2"),
                   gate_event(attrs=metal_attrs(), actor="qemu-g6"),
                   gate_event(attrs=metal_attrs(metal_substrate="metal:qemu")),
                   gate_event(attrs=metal_attrs(started_at="yesterday")),
                   gate_event(attrs={k: v for k, v in metal_attrs().items() if k != "operator"})):
            self.assertTrue(one(ev))
            self.assertTrue(list(v.iter_errors(ev)), ev["attrs"])
        good = gate_event(attrs=metal_attrs(device="cm5-bench-1", metal_substrate="metal:cm5", operator="person:a",
                                            kernel_commit=KERNEL, raw_evidence={"digest": "sha256:" + LOGD,
                                                                                "artifact": "metal-g6"}))
        self.assertEqual(one(good), [])
        self.assertEqual([e.message for e in v.iter_errors(good)], [])
        res = self.emit(FULL)
        for ev in events(res["path"]):
            self.assertEqual([e.message for e in v.iter_errors(ev)], [])


class Validator(unittest.TestCase):
    def problems(self, **kw):
        return one(gate_event(attrs=metal_attrs(**kw)))

    def test_all_not_recorded_is_valid_and_a_missing_key_is_not(self):
        self.assertEqual(self.problems(), [])
        for k in tr.METAL_FIELDS:
            ev = gate_event(attrs={x: v for x, v in metal_attrs().items() if x != k})
            self.assertTrue(any(f"without {k}" in p for p in one(ev)), k)

    def test_values_are_checked(self):
        bad = {"image_digest": "sha256:xyz", "kernel_commit": "abc123", "operator": "homepods",
               "metal_substrate": "cm5", "hardware_id": "10000000abcdef12", "started_at": "2026-12-16",
               "ended_at": "2026-12-16T10:00:00+01:00", "fixture": {"name": "x"},
               "raw_evidence": {"digest": "sha256:" + LOGD}, "device": "x" * 101}
        for k, v in bad.items():
            self.assertTrue(any(f"attrs.{k}" in p for p in self.problems(**{k: v})), k)
        self.assertEqual(self.problems(started_at="2026-12-16T10:00:00Z", ended_at="2026-12-16T10:00:00Z"), [])
        self.assertTrue(any("before started_at" in p for p in self.problems(started_at="2026-12-16T10:00:01Z",
                                                                           ended_at="2026-12-16T10:00:00Z")))

    def test_no_identifier_in_clear(self):
        self.assertTrue(any("MAC" in p for p in self.problems(device="bench dc:a6:32:01:02:03")))
        self.assertTrue(any("MAC" in p for p in self.problems(firmware="DC-A6-32-01-02-03")))
        self.assertTrue(any("serial" in p for p in self.problems(device="10000000abcdef12")))
        self.assertEqual(self.problems(hardware_id=tr.hardware_id("10000000abcdef12", REPO)), [])

    def test_not_recorded_list_must_match(self):
        self.assertEqual(self.problems(not_recorded=list(tr.METAL_FIELDS)), [])
        self.assertTrue(any("attrs.not_recorded" in p for p in self.problems(not_recorded=["device"])))
        self.assertTrue(any("attrs.not_recorded" in p for p in self.problems(device="d",
                                                                            not_recorded=list(tr.METAL_FIELDS))))

    def test_hardware_id_normalises(self):
        self.assertEqual(tr.hardware_id("DC-A6-32-01-02-03", REPO), tr.hardware_id("dc:a6:32:01:02:03", REPO))
        self.assertEqual(tr.hardware_id("0x10000000ABCDEF12", REPO), tr.hardware_id("10000000abcdef12", REPO))
        self.assertNotEqual(tr.hardware_id("10000000abcdef12", REPO), tr.hardware_id("10000000abcdef12", "a/b"))


class Shown(Dir):
    def test_brief_and_lineage_text(self):
        a = gate_of(self.emit(dict(FULL, firmware=None))["path"])["attrs"]
        b = tr.metal_brief(a)
        self.assertEqual((b["substrate"], b["board"], b["board_revision"], b["image"], b["kernel"]),
                         ("metal:cm5", "cm5-bench-1", "1.0", "sha256:444444444444", KERNEL[:9]))
        self.assertEqual(b["gaps"], ["firmware"])
        text = tr.metal_brief_text(b)
        self.assertIn("cm5-bench-1 (metal:cm5) rev 1.0, firmware not recorded", text)
        self.assertIn("not recorded: firmware", text)
        self.assertEqual(tr.metal_brief({})["gaps"], list(tr.METAL_FIELDS))

    def test_the_run_page_and_the_explorer(self):
        traces = os.path.join(self.dir, "traces")
        res = self.emit(dict(FULL, firmware=None, operator=None))
        os.makedirs(traces)
        shutil.copy(res["path"], os.path.join(traces, "metal-run.jsonl"))
        shutil.copy(os.path.join(ROOT, "docs", "factory", "traces", "0002-issue-2404.jsonl"), traces)
        # a CI run with a QEMU gate beside it
        ci = tr.ci_emit(self.write("r.json", {"schema": 1, "overall": "pass", "gates": [
            {"gate": "g2", "status": "pass", "seconds": 3}, {"gate": "g0", "status": "pass", "seconds": 1}]}),
            os.path.join(self.dir, "ci"), env={}, say=self.say, repo=REPO, run_id="78", sha=SHA, workflow="ci")
        shutil.copy(ci["path"], os.path.join(traces, "ci-run.jsonl"))
        out = os.path.join(self.dir, "out", "index.html")
        view.index([traces], out, render=True, git=None)
        with open(out, encoding="utf-8") as f:
            page = f.read()
        self.assertIn("<th>Substrate and hardware</th>", page)
        row = next(r for r in re.findall(r"<tr data-kind=\"metal\"[^>]*>(.*?)</tr>", page, re.S))
        for want in ("metal:cm5", "cm5-bench-1", "rev <code>1.0</code>", "sha256:444444444444",
                     f"kernel <code>{KERNEL[:9]}</code>", '<span class="gap">firmware not recorded</span>',
                     '<span class="gap">not recorded: operator</span>'):
            self.assertIn(want, row)
        cirow = next(r for r in re.findall(r"<tr data-kind=\"ci\"[^>]*>(.*?)</tr>", page, re.S))
        self.assertIn("qemu: g2", cirow)
        self.assertIn("host: g0", cirow)
        self.assertNotIn("metal", cirow)                     # a QEMU pass is never shown as metal
        run = os.path.join(os.path.dirname(out), view.page_name("metal-run.jsonl"))
        with open(run, encoding="utf-8") as f:
            data = json.loads(re.search(r'id="trace-data">(.*?)</script>', f.read(), re.S).group(1))
        self.assertEqual(len(data["metal"]), 1)
        m = data["metal"][0]
        self.assertEqual((m["gate"], m["substrate"], m["kernel"], m["firmware"]), ("g6", "metal:cm5", KERNEL[:9], None))
        self.assertEqual(m["gaps"], ["firmware", "operator"])
        self.assertIn("function where()", view.TEMPLATE)
        self.assertIn('id="where"', view.TEMPLATE)


if __name__ == "__main__":
    unittest.main()
