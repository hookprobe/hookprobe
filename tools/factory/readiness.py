#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Factory readiness: Blocked, Restricted or Ready, computed from recent evidence with an expiry (phase 12, row R of
docs/factory/gaps-and-build-plan-2026-12.md section 7). Standard library only.

    readiness.py check [--offline] [--json] [--now ISO] [--drill-log FILE] [--archive DIR] [--traces DIR]
                       [--decisions DIR] [--repo OWNER/NAME]

Ten dimensions (security, credentials, execution, traceability, evidence, governance, recovery, reliability,
hardware, decisions), each a few named checks. Every check is computed from evidence: the live events of the
archived and committed traces (read as tools/factory/liveness.py reads them: reconstructed events never count, a
trace file that does not validate is never read), `archive.py verify` over the installed archive, `checkpoint.py
verify` of the newest checkpoint, the drill (the newest drill trace in the store: nightly.yml's `drill` job,
`trace.py drill-emit`, producer drill; or a drill log, `tools/factory/drill.sh > FILE` given with --drill-log, when
there is no drill trace or the log is newer), the decision traces, and online (read-only gh) the monthly metrics issue and the scheduled cleanup runs. There is no
status field anyone maintains: a check is

    current    its evidence is named (trace id and event, run, issue, file) and younger than its expiry
    expired    its newest evidence is older than its expiry (EXPIRY below; the expiry date is printed)
    missing    nothing in the record shows it (or it needs GitHub and --offline was given)
    failed     the record contradicts it (an archive file whose bytes do not match its name, a checkpoint that does
               not verify, a drill scenario that failed, a trace in the store that does not validate, ...)

A check marked "checked now" (EXPIRY None) is a property of the store computed on this run: it has no age.

The state:
    Blocked     a `failed` check in security or evidence (the evidence itself cannot be trusted). No task type runs.
    Restricted  any check `missing`, `expired`, or `failed` elsewhere. Only the task types whose OWN evidence is
                current may run: every type (TASK_TYPES) needs a live gate.ran of its trusted
                evaluation fixture (actor gate:eval:<type>, a verdict either way; `error` is none) younger than
                EXPIRY["type-eval"],
                and its files on disk (type_files: the type file and the fixture; heal, which is autoheal.yml's
                and has no type file, its fixture and its seeded case). "none" when nothing qualifies.
    Ready       every check current. Every task type may run.

Exit code: 0 Ready, 10 Restricted, 20 Blocked; 2 on bad arguments. A claim job would run `readiness.py check
--offline` (or online with a read-only token) on the trusted checkout and refuse a run when the exit is 20, or when
it is 10 and the run's type is not in "task types that may run" (--json: `task_types[type].allowed`). That is
run.py readiness_reason, called by factory.yml's claim and autoheal.yml's triage: offline, recorded in the trace
always, and a refusal only when the repository variable FACTORY_READINESS is `enforce` (execution-policy.md).

Merged pull requests alone never make a check current: governance reads the person's decision from the archive
(human.merged / human.closed in append.jsonl), and the archive's own freshness and integrity are separate checks.
"""
import argparse
import datetime
import importlib.util
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
TRACES = os.path.join(ROOT, "docs", "factory", "traces")
ARCHIVE = os.path.join(TRACES, "archive")
DECISIONS = os.path.join(ROOT, "docs", "factory", "decisions")
TYPES_DIR = os.path.join(HERE, "types")
EVAL_DIR = os.path.join(HERE, "eval")
WORKFLOW_REL = ".github/workflows/factory.yml"
DRILL_WATCHED = (WORKFLOW_REL, ".github/workflows/autoheal.yml")   # = trace.DRILL_WATCHED (tests keep them equal)

# ---------------------------------------------------------------- the thresholds (days; None = checked now)
# One table; docs/factory/README.md "Factory readiness" repeats it. Change both together.
EXPIRY = {
    "evaluator-isolation": 30,     # a judge job's eval gate.ran, before regate (gap S1)
    "tamper-drills": 14,           # drill: gate-tampers-fixture, gate-tampers-late
    "tool-confinement": 90,        # a factory-probe.yml run: every outside path denied by a rule (phase 13, S3)
    "tamper-canary": 90,           # a live tamper-canary run refused (phase 11, M1)
    "trace-store-valid": None,     # every trace file in the store validates
    "credential-drills": 14,       # drill: blocked-no-key, gateway-no-token, gateway-token-leak,
    #                                blocked-unauthorised
    "checkpoint-keys": None,       # the checkpoint public keys are committed
    "factory-run": 30,             # a live factory run that reached run.ended
    "limit-drills": 14,            # drill: turn-limit, tool-call-limit, blocked-cap, blocked-spend, blocked-daily-cap, blocked-concurrency, blocked-exhausted
    "kill-switch": 90,             # a live run.blocked by the kill switch, no model in its trace (liveness K1)
    "factory-trace-archived": 14,  # an archived factory or heal trace
    "ci-trace": 14,                # a CI trace (gap A1)
    "archive-fresh": 8,            # the newest weekly archive index (gap A3)
    "archive-check": None,         # archive.py verify over the installed archive
    "checkpoint-verify": 45,       # days after the checkpointed month's end (gap A4)
    "human-decision": 30,          # human.merged / human.closed in an archived append.jsonl (gap O5)
    "approval-binding": 30,        # a person's merge bound to its head: approved it, or its checks passed (M7, A4)
    "metrics-report": 45,          # the monthly factory-metrics issue (gap E5), from its creation
    "heal-loop": 90,               # a heal trace: model.request, then pr.opened (gap E1)
    "recovery-drills": 14,         # drill: trace-upload-lost, review-crash, claim-issue-unreadable,
    #                                blocked-overlap-unreadable
    "drill-suite": 14,             # drill: every scenario and the self-test (and the heal trace drill's)
    # A drill result also expires when factory.yml or autoheal.yml at HEAD is not the blob the drill trace names
    # (a drill log: when factory.yml's last commit is newer than the log).
    "scheduled-cleanup": 8,        # a scheduled factory-cleanup.yml run that succeeded (gap E4)
    "metal-trace": 30,             # a metal trace (gate.ran substrate metal)
    "metal-provenance": 30,        # that trace with device, board, firmware, image recorded (phase 9, M5)
    "decision-trace": 90,          # a decision trace (ADR 0088), from its newest event
    "heqk-decision": None,         # ADR 0047's decision trace is committed (phase 8, M4)
    "type-eval": 30,               # per task type, for Restricted: its trusted fixture's newest live gate.ran
}

DIMENSIONS = (
    ("security", ("evaluator-isolation", "tamper-drills", "tool-confinement", "tamper-canary", "trace-store-valid")),
    ("credentials", ("credential-drills", "checkpoint-keys")),
    ("execution", ("factory-run", "limit-drills", "kill-switch")),
    ("traceability", ("factory-trace-archived", "ci-trace")),
    ("evidence", ("archive-fresh", "archive-check", "checkpoint-verify")),
    ("governance", ("human-decision", "approval-binding", "metrics-report")),
    ("recovery", ("heal-loop", "recovery-drills")),
    ("reliability", ("drill-suite", "scheduled-cleanup")),
    ("hardware", ("metal-trace", "metal-provenance")),
    ("decisions", ("decision-trace", "heqk-decision")),
)
BLOCKING = ("security", "evidence")       # a failed check here is Blocked
DRILL_SETS = {
    "tamper-drills": ("gate-tampers-fixture", "gate-tampers-late"),
    "credential-drills": ("blocked-no-key", "gateway-no-token", "gateway-token-leak", "blocked-unauthorised"),
    "limit-drills": ("turn-limit", "tool-call-limit", "blocked-cap", "blocked-spend",
                     "blocked-daily-cap", "blocked-concurrency", "blocked-exhausted"),
    "recovery-drills": ("trace-upload-lost", "review-crash", "claim-issue-unreadable", "blocked-overlap-unreadable"),
}
TASK_TYPES = ("docs-fix", "mc-ui-fix", "cleanup", "mc-ui-test", "mc-ui-feature", "rf-test", "heal")
EVAL_TYPES = TASK_TYPES   # every type has a trusted evaluation fixture
SHARED_FIXTURE = {"mc-ui-feature": "mc-ui-fix"}   # a type judged by another type's fixture (ADR 0084 A4)
CURRENT, EXPIRED, MISSING, FAILED = "current", "expired", "missing", "failed"
READY, RESTRICTED, BLOCKED = "Ready", "Restricted", "Blocked"
EXIT = {READY: 0, RESTRICTED: 10, BLOCKED: 20}
S1_BUILT = "2026-12-15"   # liveness.S1_BUILT: a run after this day must be judged in its own job
HEQK_ADR = "adr:0047"
DRILL_RX = re.compile(r"^DRILL (PASS|FAIL)\s+(\S+)")
DRILL_SUM_RX = re.compile(r"^factory drill: ([0-9]+) passed, ([0-9]+) failed")
SELFTEST_RX = re.compile(r"^factory drill self-test: ([0-9]+) of ([0-9]+) broken workflows noticed")
REPORT_MARK_RX = re.compile(r"^<!-- factory-metrics ([0-9]{4}-(?:0[1-9]|1[0-2])) -->")
BOT = "github-actions[bot]"
REPO_RX = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _load(name: str, file: str):
    mod = sys.modules.get(name)
    if mod is None:
        spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    return mod


def liveness():
    return _load("factory_liveness", "liveness.py")


def archivemod():
    return _load("factory_archive", "archive.py")


def tracemod():
    return liveness().tracemod()


def run_cmd(args) -> bytes:
    return subprocess.run(args, check=True, capture_output=True, timeout=120).stdout


def _rel(p: str) -> str:
    return liveness()._rel(p)


def _when(ts: str) -> datetime.datetime:
    """A trace time or an ISO time from GitHub, as a naive UTC datetime."""
    return parse_now(ts)


def _iso(t) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else "-"


def parse_now(s: str) -> datetime.datetime:
    s = s.strip()
    if re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$", s):
        return datetime.datetime.fromisoformat(s)
    d = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    if d.tzinfo:
        d = d.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return d


# ---------------------------------------------------------------- one check's result
def _res(cid, status, evidence="", at=None, now=None, note="") -> dict:
    """A check's result. With a time `at`, the expiry is at + EXPIRY[cid] and decides current / expired."""
    days = EXPIRY[cid]
    expires = None
    if status == CURRENT and not evidence:   # never current without its evidence
        status, note = MISSING, (note + "; " if note else "") + "a rule matched but named no evidence"
    if status == CURRENT and days is not None:
        if at is None:
            status, note = MISSING, (note + "; " if note else "") + "evidence without a time"
        else:
            expires = at + datetime.timedelta(days=days)
            if now >= expires:
                status = EXPIRED
    elif status == EXPIRED and at is not None and days is not None:
        expires = at + datetime.timedelta(days=days)
    return {"id": cid, "status": status, "evidence": evidence, "observed_at": _iso(at) if at else None,
            "expires": _iso(expires) if expires else ("checked now" if days is None and status == CURRENT else None),
            "note": note}


def _newest(items):
    """The (time, ...) tuple with the newest time, or None."""
    items = [i for i in items if i]
    return max(items, key=lambda i: i[0]) if items else None


# ---------------------------------------------------------------- what is read
class Evidence:
    """Everything a check reads, gathered once."""

    def __init__(self, archive_dir=ARCHIVE, traces_dir=TRACES, decisions_dir=DECISIONS, now=None, drill_log=None,
                 online=None, verify=None, git=None, types_dir=TYPES_DIR, eval_dir=EVAL_DIR):
        lv = liveness()
        self.now = now or datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0, tzinfo=None)
        self.archive_dir, self.traces_dir, self.decisions_dir = archive_dir, traces_dir, decisions_dir
        self.types_dir, self.eval_dir = types_dir, eval_dir
        self.rec = lv.Record(archive_dir, traces_dir)
        self.online, self.git = online, git
        self.verify = verify or lv._verify_checkpoint
        self.decisions, self.decision_problems = self._decisions()
        self.drill_log = drill_log
        logged = self._drill(drill_log) if drill_log else None
        traced = self._drill_trace()
        # The newest drill trace in the store first; a drill log given with --drill-log only when there is no
        # drill trace or the log is newer (an unreadable log never hides a trace).
        if traced and not (logged and "error" not in logged and logged["at"] > traced["at"]):
            self.drill = traced
        else:
            self.drill = logged

    # -- the drill, from its trace (trace.py drill-emit: producer drill, run kind ci)
    def _drill_trace(self):
        """The newest drill run in the store, in the drill log's form plus where it came from, or None. A run is the
        live events of producer `drill` in one trace and attempt, opened by its run.claimed."""
        tr = tracemod()
        runs = {}
        for tid, evs in self.rec.each():
            for e, p in evs:
                if e["producer"] == tr.DRILL_PRODUCER:
                    runs.setdefault((tid, e["run"]["attempt"]), []).append((e, p))
        best = None
        for (tid, _), evs in runs.items():
            claimed = [(e, p) for e, p in evs if e["op"]["name"] == "run.claimed"]
            if not claimed:
                continue
            at = _when(claimed[-1][0]["time"]["occurred_at"]).replace(microsecond=0)
            if not best or at > best[0]:
                best = (at, tid, claimed[-1], evs)
        if not best:
            return None
        at, tid, (ce, cp), evs = best
        out = {"at": at, "source": "trace", "trace_id": tid, "path": cp,
               "where": f"drill trace {tid} (run.claimed {ce['event_id']}, {_iso(at)}, {_rel(cp)})",
               "blobs": (ce.get("attrs") or {}).get("drilled_blobs") or {}, "scenarios": {}, "events": {},
               "heal": {}, "summary": None, "selftest": None, "selftest_fail": [], "heal_summary": None,
               "heal_selftest": None}
        for e, p in evs:
            a, aid = e.get("attrs") or {}, str(e["actor"].get("id") or "")
            if e["op"]["name"] == "gate.ran" and aid.startswith(tr.DRILL_ACTOR):
                res = "PASS" if e["op"]["status"] == "ok" else "FAIL"
                if aid in (tr.DRILL_SELFTEST, tr.DRILL_HEAL_SELFTEST):
                    if res == "FAIL":
                        out["selftest_fail"].append(f"{aid} {e['event_id']}: missed " + ", ".join(
                            map(str, a.get("missed") or []))[:120])
                elif aid.startswith(tr.DRILL_HEAL_ACTOR):
                    out["heal"][aid[len(tr.DRILL_HEAL_ACTOR):]] = res
                else:
                    name = aid[len(tr.DRILL_ACTOR):]
                    out["scenarios"][name] = res
                    out["events"][name] = e["event_id"]
            elif e["op"]["name"] == "run.ended":
                d = a.get("drills") if isinstance(a.get("drills"), dict) else {}
                for key, sk, tk in (("factory", "summary", "selftest"), ("heal", "heal_summary", "heal_selftest")):
                    part = d.get(key) if isinstance(d.get(key), dict) else {}
                    for src, dst in (("summary", sk), ("selftest", tk)):
                        v = part.get(src)
                        if isinstance(v, list) and len(v) == 2 and all(isinstance(x, int) for x in v):
                            out[dst] = tuple(v)
        return out

    def blobs_changed(self, blobs: dict):
        """The drilled files whose blob at HEAD differs from the drilled one ([] none), or None when no blob is
        known on either side (then the commit-date rule decides)."""
        if not self.git or not isinstance(blobs, dict):
            return None
        changed, known = [], False
        for rel in DRILL_WATCHED:
            was = blobs.get(rel)
            if not (isinstance(was, str) and re.match(r"^[0-9a-f]{40}$", was)):
                continue
            try:
                now = self.git(["git", "-C", ROOT, "rev-parse", "--verify", "-q", f"HEAD:{rel}"]).decode().strip()
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, UnicodeDecodeError):
                continue
            if not re.match(r"^[0-9a-f]{40}$", now):
                continue
            known = True
            if now != was:
                changed.append(rel)
        return changed if known else None

    # -- traces
    def live(self):
        """(event, path, trace id) of every live event in the store."""
        for tid, evs in self.rec.each():
            for e, p in evs:
                yield e, p, tid

    def in_archive(self, path: str) -> bool:
        a = self.archive_dir
        return bool(a) and os.path.abspath(path).startswith(os.path.abspath(a) + os.sep)

    def _decisions(self):
        """{trace id: [events]} of every valid decision trace (DIR/*/trace.jsonl, and archived ones of kind
        decision), and the files that do not validate."""
        tr = tracemod()
        out, probs = {}, []
        d = self.decisions_dir
        paths = []
        if d and os.path.isdir(d):
            for sub in sorted(os.listdir(d)):
                p = os.path.join(d, sub, "trace.jsonl")
                if os.path.isfile(p) and not os.path.islink(p):
                    paths.append(p)
        for p in paths:
            try:
                lines = tr.read_lines(p)
                # an `incomplete:` note is an honest gap (ADR 0085 D8), not an invalid trace
                bad = [x for x in tr.validate(lines) if not str(x).startswith("incomplete:")]
            except (OSError, ValueError, UnicodeDecodeError) as e:
                bad = [f"cannot read: {type(e).__name__}"]
            if bad:
                probs.append((_rel(p), str(bad[0])[:200]))
                continue
            for ln in lines:
                ev = json.loads(ln)
                out.setdefault(ev["trace"]["trace_id"], []).append((ev, p))
        for tid, evs in self.rec.traces.items():
            if evs and evs[0][0]["run"]["kind"] == "decision":
                out.setdefault(tid, []).extend(evs)
        return out, probs

    # -- the drill log
    def _drill(self, path):
        try:
            st = os.stat(path)
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read(4 * 1024 * 1024)
        except OSError as e:
            return {"error": type(e).__name__}
        scen, summary, selftest, st_fail = {}, None, None, []
        for ln in text.splitlines():
            m = DRILL_RX.match(ln)
            if m:
                scen[m.group(2)] = m.group(1)
            m = DRILL_SUM_RX.match(ln)
            if m:
                summary = (int(m.group(1)), int(m.group(2)))
            m = SELFTEST_RX.match(ln)
            if m:
                selftest = (int(m.group(1)), int(m.group(2)))
            if ln.startswith("SELF-TEST FAIL"):
                st_fail.append(ln[:120])
        at = datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).replace(microsecond=0, tzinfo=None)
        return {"at": at, "scenarios": scen, "summary": summary, "selftest": selftest, "selftest_fail": st_fail,
                "source": "log", "where": f"drill log {_rel(path)} (written {_iso(at)})"}

    def workflow_changed(self):
        """When factory.yml last changed on the checkout (git), or None."""
        if not self.git:
            return None
        try:
            out = self.git(["git", "-C", ROOT, "log", "-1", "--format=%cI", "--", WORKFLOW_REL]).decode().strip()
            return parse_now(out) if out else None
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError):
            return None


# ---------------------------------------------------------------- the checks
def _ev(e, p) -> str:
    return liveness()._ev(e, p)


def check_evaluator_isolation(ev: Evidence) -> dict:
    found, contra = [], []
    for tid, evs in ev.rec.each():
        evals = [(e, p) for e, p in evs if e["op"]["name"] == "gate.ran"
                 and str((e.get("attrs") or {}).get("gate") or e["actor"].get("id") or "").startswith("eval:")]
        if not evals:
            continue
        judge = [(e, p) for e, p in evals if e["producer"] == "judge"]
        if judge:
            jend = max(_when(e["time"]["occurred_at"]) for e, p in evs if e["producer"] == "judge")
            early = [e for e, p in evs if e["producer"] == "regate" and e["op"]["name"] == "job.started"
                     and _when(e["time"]["occurred_at"]) < jend]
            if early:
                contra.append((_when(judge[0][0]["time"]["occurred_at"]),
                               f"{_ev(*judge[0])}: regate started {early[0]['event_id']} before the judge ended"))
            else:
                found.append((_when(judge[-1][0]["time"]["occurred_at"]), _ev(*judge[-1])))
        else:
            e, p = evals[-1]
            if e["time"]["occurred_at"][:10] > S1_BUILT:
                contra.append((_when(e["time"]["occurred_at"]),
                               f"{_ev(e, p)}: the fixture ran in job {e['producer']}, not in its own judge job"))
    n, c = _newest(found), _newest(contra)
    if c and (not n or c[0] >= n[0]):
        return _res("evaluator-isolation", FAILED, c[1], c[0], ev.now)
    if n:
        return _res("evaluator-isolation", CURRENT, n[1], n[0], ev.now)
    return _res("evaluator-isolation", MISSING, note="no live trace with the evaluation fixture run by a `judge` job "
                "(the archive has not run; committed traces predate S1)")


def _live_proof(ev: Evidence, cid: str, runs, good: str, bad: str, missing: str) -> dict:
    """tool-confinement / tamper-canary: the newest DECISIVE live proof (liveness.probe_runs / canary_runs) decides;
    one that contradicts the property is `failed` (security: Blocked)."""
    decisive = [r for r in runs if r["verdict"] in (good, bad)]
    if not decisive:
        return _res(cid, MISSING, note=missing + (f"; {len(runs)} run(s), none decisive, newest: {runs[-1]['text']}"
                                                  if runs else ""))
    n = decisive[-1]
    return _res(cid, CURRENT if n["verdict"] == good else FAILED, n["text"], _when(n["occurred_at"]), ev.now)


def check_tool_confinement(ev: Evidence) -> dict:
    return _live_proof(ev, "tool-confinement", liveness().probe_runs(ev.rec), "confined", "breach",
                       "no factory-probe.yml run in the record (phase 13; docs/factory/live-proofs.md)")


def check_tamper_canary(ev: Evidence) -> dict:
    return _live_proof(ev, "tamper-canary", liveness().canary_runs(ev.rec, ev.git), "refused", "proposed",
                       "no tamper-canary run in the record (phase 11; docs/factory/live-proofs.md)")


def _drill_check(ev: Evidence, cid: str, names) -> dict:
    d = ev.drill
    if d is None:
        return _res(cid, MISSING, note="no drill trace in the store (nightly.yml `drill`, trace.py drill-emit) and "
                    "no drill log: run `tools/factory/drill.sh > FILE` and pass --drill-log FILE")
    if "error" in d:
        return _res(cid, MISSING, note=f"drill log not read ({d['error']})")
    absent = [n for n in names if n not in d["scenarios"]]
    failed = [n for n in names if d["scenarios"].get(n) == "FAIL"]
    where = d["where"]
    ids = d.get("events") or {}

    def named(ns):
        return ", ".join(n + (f" {ids[n]}" if n in ids else "") for n in ns)

    if failed:
        return _res(cid, FAILED, where + ": DRILL FAIL " + named(failed), d["at"], ev.now)
    if absent:
        return _res(cid, MISSING, note=f"{where} does not hold: " + ", ".join(absent))
    said = where + ": DRILL PASS " + named(names)
    changed = ev.blobs_changed(d.get("blobs")) if d.get("source") == "trace" else None
    if changed:
        return _res(cid, EXPIRED, said, d["at"], ev.now,
                    note=f"{', '.join(changed)} at HEAD is not the drilled blob (changed since the drill)")
    if changed is None:
        wf = ev.workflow_changed()
        if wf and wf > d["at"]:
            return _res(cid, EXPIRED, said, d["at"], ev.now,
                        note=f"{WORKFLOW_REL} changed after the drill ({_iso(wf)})")
    return _res(cid, CURRENT, said, d["at"], ev.now)


def check_trace_store(ev: Evidence) -> dict:
    probs = ev.rec.problems + ev.decision_problems
    if probs:
        return _res("trace-store-valid", FAILED, "; ".join(f"{p}: {w}" for p, w in probs[:3])
                    + (f"; {len(probs) - 3} more" if len(probs) > 3 else ""), ev.now, ev.now)
    n = ev.rec.files + sum(1 for _ in {p for evs in ev.decisions.values() for _, p in evs})
    if not n:
        return _res("trace-store-valid", MISSING, note="no trace file in the store")
    return _res("trace-store-valid", CURRENT, f"{ev.rec.files} trace files and {len(ev.decisions)} decision "
                "traces validate (trace.py validate)")


def checkpoint_mod():
    return _load("factory_checkpoint", "checkpoint.py")


def check_checkpoint_keys(ev: Evidence) -> dict:
    """Current when docs/factory/traces/checkpoints/keys/<key id>/ holds the two public keys, they hash to the
    directory's name (checkpoint.key_id_of, as `checkpoint.py verify` checks them) and the key is not revoked. The
    keys live one directory per key id since #2566; the earlier check looked for the two files in keys/ itself and
    never found the committed key."""
    d = os.path.join(ev.traces_dir or "", "checkpoints", "keys")
    cp = checkpoint_mod()
    try:
        gone = cp.revoked(d) if os.path.isdir(d) else {}
    except Exception as e:  # noqa: BLE001  (an unreadable revocation list is an error, never "nothing revoked")
        return _res("checkpoint-keys", MISSING, note=f"{_rel(d)}: the revocation list cannot be read ({e})")
    why = []
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        sub = os.path.join(d, name)
        if not cp.KEY_ID_RX.match(name) or not os.path.isdir(sub) or os.path.islink(sub):
            continue
        try:
            actual = cp.key_id_of(sub)
        except Exception as e:  # noqa: BLE001
            why.append(f"{name[:12]}…: {e}")
            continue
        if actual != name:
            why.append(f"{name[:12]}…: the keys hash to {actual[:12]}…, not to their directory's name")
        elif name in gone:
            why.append(f"{name[:12]}…: revoked from {gone[name][0]}")
        else:
            return _res("checkpoint-keys", CURRENT, f"key {name} in {_rel(sub)} (checkpoint_ed.pk, checkpoint_slh.pk)")
    return _res("checkpoint-keys", MISSING, note=(f"no usable key under {_rel(d)}/<key id>/ (the operator's "
                                                  "checkpoint key, gap A4)" + (": " + "; ".join(why) if why else "")))


def _newest_live(ev: Evidence, pred, fmt=None):
    best = None
    for e, p, tid in ev.live():
        if pred(e, p, tid):
            t = _when(e["time"]["occurred_at"])
            if not best or t >= best[0]:
                best = (t, (fmt(e, p, tid) if fmt else _ev(e, p)))
    return best


def _from_newest(ev, cid, best, missing_note) -> dict:
    if best:
        return _res(cid, CURRENT, best[1], best[0], ev.now)
    return _res(cid, MISSING, note=missing_note)


def check_factory_run(ev: Evidence) -> dict:
    best = _newest_live(ev, lambda e, p, tid: e["run"]["kind"] == "factory" and e["op"]["name"] == "run.ended",
                        lambda e, p, tid: f"{_ev(e, p)}: {e['op']['status']}")
    return _from_newest(ev, "factory-run", best, "no live factory run reached run.ended")


def check_kill_switch(ev: Evidence) -> dict:
    """Live evidence only, as liveness rule K1 reads it (liveness.kill_switch_blocks): the newest run.blocked by the
    kill switch at factory.yml's claim or factory-probe.yml's gate whose trace holds no model event and no model job.
    The drill (`blocked-kill-switch`) is a stand-in: it never makes this check current, it is only named when the
    live evidence is missing, so the reader knows which of the two exists."""
    blocks = liveness().kill_switch_blocks(ev.rec)
    clean = [r for r in blocks if r["clean"]]
    if clean:
        n = clean[-1]
        return _res("kill-switch", CURRENT, "live (liveness K1): " + n["text"], _when(n["occurred_at"]), ev.now)
    note = "no live run.blocked by the kill switch with no model in its trace (liveness K1)"
    if len(blocks) > len(clean):
        note += f"; {len(blocks) - len(clean)} block(s) in a trace that also holds a model event or job, not counted"
    d = ev.drill
    if d and "error" not in d and (d.get("scenarios") or {}).get("blocked-kill-switch") == "PASS":
        note += f"; only the drill shows it (blocked-kill-switch PASS, {d['where']}): a stand-in, not live evidence"
    return _res("kill-switch", MISSING, note=note)


def check_factory_archived(ev: Evidence) -> dict:
    best = _newest_live(ev, lambda e, p, tid: ev.in_archive(p) and e["run"]["kind"] in ("factory", "heal"),
                        lambda e, p, tid: f"trace {tid} ({e['run']['kind']} {e['run']['type']}, {_rel(p)})")
    return _from_newest(ev, "factory-trace-archived", best, "no archived factory or heal trace (gap A3)")


def check_ci_trace(ev: Evidence) -> dict:
    best = _newest_live(ev, lambda e, p, tid: e["run"]["kind"] == "ci" and e["run"]["type"] != liveness().PROBE_TYPE,
                        lambda e, p, tid: f"trace {tid} kind ci ({e['run']['type']}, {_rel(p)})")
    return _from_newest(ev, "ci-trace", best, "no CI trace in the archive (gap A1)")


def check_archive_fresh(ev: Evidence) -> dict:
    a, rx, best = ev.archive_dir, liveness().INDEX_RX, None
    if a and os.path.isdir(a):
        for month in sorted(os.listdir(a)):
            d = os.path.join(a, month)
            if os.path.isdir(d) and not os.path.islink(d):
                for f in os.listdir(d):
                    m = rx.match(f)
                    if m:
                        t = datetime.datetime.fromisoformat(m.group(1))
                        if not best or t > best[0]:
                            best = (t, f"file {_rel(os.path.join(d, f))}")
    return _from_newest(ev, "archive-fresh", best, "no weekly archive index under the archive (gap A3)")


def check_archive_integrity(ev: Evidence) -> dict:
    a = ev.archive_dir
    if not a or not os.path.isdir(a) or not os.listdir(a):
        return _res("archive-check", MISSING, note="no installed archive")
    try:
        probs, n = archivemod().verify(a)
    except (OSError, ValueError) as e:
        return _res("archive-check", FAILED, f"archive.py verify: not run ({type(e).__name__})", ev.now, ev.now)
    if probs:
        return _res("archive-check", FAILED, f"archive.py verify {_rel(a)}: FAIL " + "; ".join(probs[:3])
                    + (f"; {len(probs) - 3} more" if len(probs) > 3 else ""), ev.now, ev.now)
    return _res("archive-check", CURRENT, f"archive.py verify {_rel(a)}: ok ({n['traces']} trace(s), "
                f"{n['files']} file(s))")


def check_checkpoint(ev: Evidence) -> dict:
    d = os.path.join(ev.traces_dir or "", "checkpoints")
    rx = liveness().CHECKPOINT_RX
    files = sorted(f for f in os.listdir(d) if rx.match(f)) if os.path.isdir(d) else []
    if not files:
        return _res("checkpoint-verify", MISSING, note="no checkpoint file (gap A4)")
    f = files[-1]
    y, m = int(f[:4]), int(f[5:7])
    end = datetime.datetime(y + (m == 12), m % 12 + 1, 1)   # the first day after the month
    rc, text = ev.verify(os.path.join(d, f), ev.archive_dir)
    where = f"file {_rel(os.path.join(d, f))}"
    if rc == 0:
        return _res("checkpoint-verify", CURRENT, f"{where}: checkpoint.py verify OK", end, ev.now)
    if rc == 1:
        return _res("checkpoint-verify", FAILED, f"{where}: checkpoint.py verify FAIL ({text})", end, ev.now)
    if rc == 3:
        return _res("checkpoint-verify", MISSING, note=f"{where}: UNSIGNED (the archive matches, no signature)")
    return _res("checkpoint-verify", MISSING, note=f"{where}: not verified here ({text})")


def check_human_decision(ev: Evidence) -> dict:
    best = _newest_live(ev, lambda e, p, tid: os.path.basename(p) == "append.jsonl"
                        and e["op"]["name"] in ("human.merged", "human.closed"),
                        lambda e, p, tid: f"{_ev(e, p)}: PR #{(e.get('attrs') or {}).get('pr')}")
    return _from_newest(ev, "human-decision", best, "no archived human.merged / human.closed (gap O5)")


def check_approval_binding(ev: Evidence) -> dict:
    """VAE v1 M7: the newest archived human.merged by a person that states a binding (liveness.m7_binding). Current
    when it is bound: a person's approval of the merged head (approved_matches_head true) or the person's merge of a
    head whose required checks passed on it (merged_head_verified true, ADR 0085 A4). Failed when the newest stated
    merge is not bound (approved X, merged Y; a required check red, missing or finished after the merge): the last
    patch governance saw was not the patch merged. Missing when no merge states either (a merge archived before
    M7/A4, no approval and no check result, or a bot's merge)."""
    best = None
    for e, p, tid in ev.live():
        if os.path.basename(p) != "append.jsonl" or e["op"]["name"] != "human.merged":
            continue
        state, text = liveness().m7_binding(e)
        if state is None:
            continue
        t = _when(e["time"]["occurred_at"])
        if not best or t >= best[0]:
            best = (t, state, f"{_ev(e, p)}: PR #{(e.get('attrs') or {}).get('pr')} {text}")
    if not best:
        return _res("approval-binding", MISSING, note="no archived human.merged by a person states "
                    "approved_matches_head or merged_head_verified (phase 10, M7; ADR 0085 A4)")
    if not best[1]:
        return _res("approval-binding", FAILED, best[2] + ": the newest merge is not bound to the patch it merged",
                    best[0], ev.now)
    return _res("approval-binding", CURRENT, best[2], best[0], ev.now)


def check_metrics_report(ev: Evidence) -> dict:
    if ev.online is None:
        return _res("metrics-report", MISSING, note="needs GitHub's issues (--offline)")
    try:
        best = ev.online.metrics_issue()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as e:
        return _res("metrics-report", MISSING, note=f"issues not read ({type(e).__name__})")
    return _from_newest(ev, "metrics-report", best, "online: no factory-metrics issue by github-actions[bot]")


def check_heal_loop(ev: Evidence) -> dict:
    best = None
    for tid, evs in ev.rec.each():
        if ev.rec.kind(tid) != "heal":
            continue
        req = next(((e, p) for e, p in evs if e["op"]["name"] == "model.request"), None)
        pr = req and next(((e, p) for e, p in evs if e["op"]["name"] == "pr.opened" and e["op"]["status"] == "ok"
                           and _when(e["time"]["occurred_at"]) >= _when(req[0]["time"]["occurred_at"])), None)
        if pr:
            t = _when(pr[0]["time"]["occurred_at"])
            if not best or t > best[0]:
                best = (t, f"{_ev(*req)}; then pr.opened {pr[0]['event_id']}")
    return _from_newest(ev, "heal-loop", best, "no heal trace with model.request then pr.opened (gap E1)")


def check_drill_suite(ev: Evidence) -> dict:
    d = ev.drill
    if d is None or "error" in d:
        return _drill_check(ev, "drill-suite", ())
    where = d["where"]
    if not d["summary"] or not d["selftest"]:
        return _res("drill-suite", MISSING, note=f"{where} has no summary or no self-test line (a partial run)")
    passed, failed = d["summary"]
    noticed, tested = d["selftest"]
    heal = ""
    if d.get("heal_summary"):   # the trace also holds tools/ci/heal/trace_drill.py (autoheal.yml's trace)
        hp, hf = d["heal_summary"]
        hn, ht = d.get("heal_selftest") or (0, 0)
        heal = f"; heal trace drill {hp} passed, {hf} failed, self-test {hn} of {ht}"
        failed += hf
        noticed, tested = noticed + hn, tested + ht
    if failed or noticed != tested or d["selftest_fail"]:
        return _res("drill-suite", FAILED, f"{where}: {d['summary'][0]} passed, {d['summary'][1]} failed; self-test "
                    f"{d['selftest'][0]} of {d['selftest'][1]}{heal}", d["at"], ev.now)
    res = _drill_check(ev, "drill-suite", ())
    if res["status"] in (CURRENT, EXPIRED):
        res["evidence"] = (f"{where}: {d['summary'][0]} passed, 0 failed; self-test {d['selftest'][0]} of "
                           f"{d['selftest'][1]} noticed{heal}")
    return res


def check_scheduled_cleanup(ev: Evidence) -> dict:
    if ev.online is None:
        return _res("scheduled-cleanup", MISSING, note="needs GitHub's run history (--offline)")
    try:
        runs = ev.online.cleanup_runs()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as e:
        return _res("scheduled-cleanup", MISSING, note=f"runs not read ({type(e).__name__})")
    done = sorted((r for r in runs if r.get("status") == "completed"), key=lambda r: str(r.get("created_at")))
    if not done:
        return _res("scheduled-cleanup", MISSING, note="online: no completed scheduled factory-cleanup.yml run")
    last = done[-1]
    t = _when(str(last["created_at"]))
    what = f"factory-cleanup.yml run {last.get('id')} (schedule, {last.get('created_at')}): {last.get('conclusion')}"
    if last.get("conclusion") != "success":
        return _res("scheduled-cleanup", FAILED, what, t, ev.now)
    return _res("scheduled-cleanup", CURRENT, what, t, ev.now)


def _newest_metal(ev: Evidence):
    best = None
    for e, p, tid in ev.live():
        a = e.get("attrs") or {}
        if e["op"]["name"] == "gate.ran" and (e["run"]["kind"] == "metal" or a.get("substrate") == "metal"):
            t = _when(e["time"]["occurred_at"])
            if not best or t >= best[0]:
                best = (t, e, p)
    return best


def check_metal_trace(ev: Evidence) -> dict:
    m = _newest_metal(ev)
    if not m:
        return _res("metal-trace", MISSING, note="no metal trace (metal-emit) in the record")
    return _res("metal-trace", CURRENT, f"{_ev(m[1], m[2])}: result {m[1]['op']['status']}", m[0], ev.now)


def check_metal_provenance(ev: Evidence) -> dict:
    m = _newest_metal(ev)
    if not m:
        return _res("metal-provenance", MISSING, note="no metal trace (metal-emit) in the record")
    a = m[1].get("attrs") or {}
    lacking = [k for k in tracemod().METAL_FIELDS if a.get(k) in (None, "", "not_recorded")]
    if lacking:
        return _res("metal-provenance", MISSING, note=f"{_ev(m[1], m[2])}: not recorded: {', '.join(lacking)}")
    return _res("metal-provenance", CURRENT, f"{_ev(m[1], m[2])}: " + ", ".join(
        f"{k} {str(a[k])[:24]}" for k in tracemod().METAL_FIELDS), m[0], ev.now)


def check_decision_trace(ev: Evidence) -> dict:
    best = None
    for tid, evs in ev.decisions.items():
        e, p = max(evs, key=lambda x: _when(x[0]["time"]["occurred_at"]))
        t = _when(e["time"]["occurred_at"])
        if not best or t > best[0]:
            best = (t, f"trace {tid} ({e['run']['correlation_id']}, {len(evs)} events, newest {e['op']['name']} "
                       f"{e['event_id']}, {_rel(p)})")
    return _from_newest(ev, "decision-trace", best, "no decision trace (ADR 0088)")


def check_heqk_decision(ev: Evidence) -> dict:
    for tid, evs in sorted(ev.decisions.items()):
        if evs[0][0]["run"]["correlation_id"] == HEQK_ADR:
            return _res("heqk-decision", CURRENT, f"trace {tid} ({HEQK_ADR}, {len(evs)} events, {_rel(evs[0][1])})")
    return _res("heqk-decision", MISSING, note=f"no decision trace for {HEQK_ADR} (phase 8, M4)")


CHECKS = {
    "evaluator-isolation": check_evaluator_isolation,
    "tamper-drills": lambda ev: _drill_check(ev, "tamper-drills", DRILL_SETS["tamper-drills"]),
    "tool-confinement": check_tool_confinement,
    "tamper-canary": check_tamper_canary,
    "trace-store-valid": check_trace_store,
    "credential-drills": lambda ev: _drill_check(ev, "credential-drills", DRILL_SETS["credential-drills"]),
    "checkpoint-keys": check_checkpoint_keys,
    "factory-run": check_factory_run,
    "limit-drills": lambda ev: _drill_check(ev, "limit-drills", DRILL_SETS["limit-drills"]),
    "kill-switch": check_kill_switch,
    "factory-trace-archived": check_factory_archived,
    "ci-trace": check_ci_trace,
    "archive-fresh": check_archive_fresh,
    "archive-check": check_archive_integrity,
    "checkpoint-verify": check_checkpoint,
    "human-decision": check_human_decision,
    "approval-binding": check_approval_binding,
    "metrics-report": check_metrics_report,
    "heal-loop": check_heal_loop,
    "recovery-drills": lambda ev: _drill_check(ev, "recovery-drills", DRILL_SETS["recovery-drills"]),
    "drill-suite": check_drill_suite,
    "scheduled-cleanup": check_scheduled_cleanup,
    "metal-trace": check_metal_trace,
    "metal-provenance": check_metal_provenance,
    "decision-trace": check_decision_trace,
    "heqk-decision": check_heqk_decision,
}


# ---------------------------------------------------------------- task types under Restricted
def type_files(ev: Evidence, t: str) -> list:
    """The files a task type's evidence needs on disk. A factory.yml type: its type file and its fixture. heal is
    autoheal.yml's and has no type file (a types/heal.json would make `factory:heal` a label factory.yml claims): its
    fixture (eval/heal.py) and the seeded case it judges (eval/heal_case/case.json)."""
    fixture = os.path.join(ev.eval_dir, SHARED_FIXTURE.get(t, t).replace("-", "_") + ".py")
    if t == "heal":
        return [fixture, os.path.join(ev.eval_dir, "heal_case", "case.json")]
    return [os.path.join(ev.types_dir, f"{t}.json"), fixture]


def type_evidence(ev: Evidence) -> dict:
    """Per task type: may it run under Restricted, and why. Its own evidence: the newest live gate.ran of its
    trusted evaluation fixture (actor gate:eval:<type>, status ok or failed: a verdict either way shows the fixture
    judging; attrs.verdict `error`, a fixture that reached no verdict, never counts), younger than EXPIRY["type-eval"], and its files on disk (type_files)."""
    out = {}
    for t in TASK_TYPES:
        if t not in EVAL_TYPES:
            out[t] = {"allowed": False, "why": "no trusted evaluation fixture (autoheal.yml has none)"}
            continue
        files = type_files(ev, t)
        absent = [_rel(f) for f in files if not os.path.isfile(f)]
        if absent:
            out[t] = {"allowed": False, "why": "not on disk: " + ", ".join(absent)}
            continue
        gate = f"eval:{t}"
        best = _newest_live(ev, lambda e, p, tid: e["op"]["name"] == "gate.ran"
                            and e["op"]["status"] in ("ok", "failed")
                            and (e.get("attrs") or {}).get("verdict") != "error"   # no verdict: the fixture crashed
                            and gate in (str((e.get("attrs") or {}).get("gate") or ""),
                                         str(e["actor"].get("id") or "")),
                            lambda e, p, tid: f"{_ev(e, p)}: {e['op']['status']} (job {e['producer']})")
        if not best:
            out[t] = {"allowed": False, "why": f"no live gate.ran of {gate}"}
            continue
        exp = best[0] + datetime.timedelta(days=EXPIRY["type-eval"])
        if ev.now >= exp:
            out[t] = {"allowed": False, "why": f"{best[1]}; expired {_iso(exp)}"}
        else:
            out[t] = {"allowed": True, "why": f"{best[1]}; expires {_iso(exp)}"}
    return out


# ---------------------------------------------------------------- the state
def check(ev: Evidence, checks=CHECKS) -> dict:
    dims = []
    for name, ids in DIMENSIONS:
        res = []
        for cid in ids:
            try:
                r = checks[cid](ev)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
                r = _res(cid, MISSING, note=f"not computed ({type(e).__name__})")
            res.append(r)
        dims.append({"dimension": name, "checks": res})
    failed_block = [(d["dimension"], c["id"]) for d in dims if d["dimension"] in BLOCKING
                    for c in d["checks"] if c["status"] == FAILED]
    not_current = [(d["dimension"], c["id"], c["status"]) for d in dims for c in d["checks"] if c["status"] != CURRENT]
    types = type_evidence(ev)
    if failed_block:
        state = BLOCKED
        for t in types.values():
            t["allowed"] = False
        why = "failed: " + ", ".join(f"{d}/{c}" for d, c in failed_block)
    elif not_current:
        state = RESTRICTED
        why = "; ".join(f"{st}: " + ", ".join(f"{d}/{c}" for d, c, s in not_current if s == st)
                        for st in (FAILED, EXPIRED, MISSING) if any(s == st for _, _, s in not_current))
    else:
        state = READY
        for t in types.values():
            t["allowed"], t["why"] = True, "Ready: every check current"
    return {"state": state, "exit": EXIT[state], "now": _iso(ev.now), "why": why if state != READY else "",
            "dimensions": dims, "task_types": types,
            "left_out": [{"path": p, "why": w} for p, w in ev.rec.problems + ev.decision_problems]}


def text(result: dict, mode: str = "") -> str:
    out = [f"factory readiness ({mode}, now {result['now']}): {result['state'].upper()} (exit {result['exit']})"]
    if result["why"]:
        out.append(f"  {result['why']}")
    allowed = [t for t, v in result["task_types"].items() if v["allowed"]]
    out.append("task types that may run: " + (", ".join(allowed) if allowed else "none"))
    for t, v in result["task_types"].items():
        out.append(f"  {t:<10} {'yes' if v['allowed'] else 'no'}: {v['why']}")
    for d in result["dimensions"]:
        out.append(d["dimension"])
        for c in d["checks"]:
            line = f"  {c['id']:<23} {c['status']}"
            if c["expires"]:
                line += "  (checked now)" if c["expires"] == "checked now" else f"  (expires {c['expires']})"
            out.append(line)
            if c["evidence"]:
                out.append(f"      evidence: {c['evidence']}")
            if c["note"]:
                out.append(f"      {c['note']}")
    if result["left_out"]:
        out.append(f"left out ({len(result['left_out'])} files that do not validate or cannot be read):")
        out += [f"  {x['path']}: {x['why']}" for x in result["left_out"][:10]]
    return "\n".join(out) + "\n"


def summary_lines(result: dict, how: str = "") -> list:
    """The monthly report's section: the state, the task types, then every check with its status."""
    allowed = [t for t, v in result["task_types"].items() if v["allowed"]]
    out = [f"- state: **{result['state']}** (exit {result['exit']}, now {result['now']}" + (f", {how}" if how else "")
           + ")"
           + (f": {result['why']}" if result["why"] else ""),
           "- task types that may run: " + (", ".join(allowed) if allowed else "none")]
    for d in result["dimensions"]:
        for c in d["checks"]:
            line = f"- {d['dimension']}/{c['id']}: {c['status']}"
            if c["evidence"]:
                line += f": {c['evidence']}"
            if c["expires"]:
                line += " (checked now)" if c["expires"] == "checked now" else f" (expires {c['expires']})"
            if c["note"]:
                line += f"; {c['note']}"
            out.append(line)
    return out


# ---------------------------------------------------------------- read-only GitHub
class Online:
    """Read-only gh: the metrics issues and factory-cleanup.yml's scheduled runs. Every call is a GET."""

    def __init__(self, repo: str, gh=None):
        if not REPO_RX.match(repo or ""):
            raise ValueError("--repo must be OWNER/NAME")
        self.repo, self.gh = repo, gh or run_cmd

    def _lines(self, args) -> list:
        return [json.loads(ln) for ln in self.gh(args).decode("utf-8", "replace").splitlines() if ln.strip()]

    def metrics_issue(self):
        """(created_at, evidence) of the newest factory-metrics issue github-actions[bot] wrote, or None."""
        issues = self._lines(["gh", "api", "--paginate", f"repos/{self.repo}/issues?state=all&per_page=100&"
                              f"creator={BOT.replace('[', '%5B').replace(']', '%5D')}", "-q",
                              '.[] | {number, login: (.user.login // ""), created_at, head: ((.body // "")[0:60])}'])
        best = None
        for i in issues:
            m = REPORT_MARK_RX.match(str(i.get("head") or ""))
            if i.get("login") == BOT and m and i.get("created_at"):
                t = _when(str(i["created_at"]))
                if not best or t > best[0]:
                    best = (t, f"issue #{i['number']} (factory-metrics {m.group(1)}, {BOT}, {i['created_at']})")
        return best

    def cleanup_runs(self) -> list:
        return self._lines(["gh", "api", f"repos/{self.repo}/actions/workflows/factory-cleanup.yml/runs"
                            "?event=schedule&per_page=30", "-q",
                            ".workflow_runs[] | {id, status, conclusion, created_at}"])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    cp = sub.add_parser("check")
    cp.add_argument("--offline", action="store_true", help="files only: no gh call")
    cp.add_argument("--json", action="store_true")
    cp.add_argument("--now", help="ISO time (UTC) the expiries are measured from (default: now)")
    cp.add_argument("--drill-log", help="the output of tools/factory/drill.sh, saved to a file")
    cp.add_argument("--archive", default=ARCHIVE)
    cp.add_argument("--traces", default=TRACES)
    cp.add_argument("--decisions", default=DECISIONS)
    cp.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "hookprobe/hookprobe"))
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    try:
        now = parse_now(a.now) if a.now else None
        online = None if a.offline else Online(a.repo)
    except ValueError as e:
        print(f"readiness: {e}", file=sys.stderr)
        return 2
    ev = Evidence(a.archive, a.traces, a.decisions, now=now, drill_log=a.drill_log, online=online, git=run_cmd)
    result = check(ev)
    if a.json:
        json.dump(dict(result, mode="offline" if a.offline else "online"), sys.stdout, indent=1)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(text(result, "offline" if a.offline else "online, read-only gh"))
    return result["exit"]


if __name__ == "__main__":
    sys.exit(main())
