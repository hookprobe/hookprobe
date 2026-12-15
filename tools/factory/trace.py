#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Factory trace contract (ADR 0085, step T0): the event envelope, ids, the hash chain, the validator, the merge,
the schema-1 projection, and a read-only reconstruction of a past run from GitHub's records.

    trace.py validate [--expect-producers a,b] FILE...   every rule of ADR 0085 D2/D5/D7/D8/D9 and the acceptance table
    trace.py merge --out F FILE...                       one trace from per-producer files, ordered, duplicates dropped
    trace.py head FILE                                   the head digest of a (merged) trace
    trace.py schema1 FILE                                the schema-1 projection of every event, one per line
    trace.py reconstruct --issue N --repo OWNER/NAME [--run ID] [--out F]
                                                         rebuild a run's trace from GitHub (gh, read-only); every hop
                                                         GitHub cannot show is marked `not_recorded`

What a job of a live run uses (T1: .github/workflows/factory.yml). Each writes `<dir>/<job>.jsonl`, the job's
span id in `<dir>/<job>.span`, any problem in `<dir>/<job>.problems`, and stored artifacts in `<dir>/files/`
(named by their sha256). `<dir>` defaults to $RUNNER_TEMP/trace. The trace id comes from GITHUB_REPOSITORY and
GITHUB_RUN_ID, the attempt from GITHUB_RUN_ATTEMPT, the task type from $TYPE (else the event's label) and the
issue from $ISSUE (else the event file). With `--kind heal` (T3: .github/workflows/autoheal.yml) the type is
`gate-heal` and the run is correlated by the failure signature, from $SIG or the signature file a step of the job
wrote (JobTrace). These commands always exit 0: a trace problem never fails a step (D8).

    trace.py job-start --job J [--copy-to DIR]          job.started; the job's span; a copy of this file in DIR
                                                         (default $RUNNER_TEMP/trace-tool) for the later steps
    trace.py job-end --job J --outcome O                 job.ended (O: the job's status, success|failure|...)
    trace.py emit --job J --name N (--status S | --outcome O) [--actor KIND:ID] [--input ROLE=FILE]...
                  [--output ROLE=FILE]... [--attr K=V]... [--attr-file K=FILE]... [--guard-out F] [--scope-out F]
                  [--eval-out F] [--overlap-out F]
                  [--substrate-of GATES]
                                                         one event in the job's span; outputs are stored (D3)

The contract is tools/factory/schema/factory-event-1.json. This file implements the same checks with the standard
library only (no schema library), and tools/factory/tests/test_trace.py keeps the constants and the schema in step.

Emission never fails a run (D8): Emitter.emit never raises; on any error it records nothing, returns None and sets
`ok` to False, so the caller can emit `trace.incomplete` elsewhere. An emitter given a problems file also writes
why there. No event and no stored artifact may hold the value of a model credential present in the writer's own
environment (CREDENTIAL_ENV): such an event is refused, and the refusal is a problem, never the value.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_FILE = os.path.join(HERE, "schema", "factory-event-1.json")

SCHEMA_ID = "hookprobe.factory.event/1"
EVENT_NAMES = (
    "run.claimed", "run.blocked", "run.ended", "rerun.requested",
    "job.started", "job.ended",
    "context.assembled", "model.request", "model.result",
    "tool.invoked", "tool.completed",
    "patch.created", "scope.checked", "guard.checked", "gate.ran", "review.ended",
    "pr.opened", "human.merged", "human.closed",
    "budget.checked", "lesson.proposed", "trace.incomplete",
)
OP_STATUSES = ("started", "ok", "failed", "blocked", "skipped", "unknown", "not_recorded")
ACTOR_KINDS = ("job", "agent", "reviewer", "guard", "gate", "person", "bot")
RUN_KINDS = ("factory", "heal")
CREDENTIAL_SCOPES = ("api_key", "gateway")
COST_STATUSES = ("measured", "estimated", "free_unmetered", "unreported")
COST_FIELDS = ("provider_reported", "client_estimated", "billed", "status")
SUBSTRATES = ("host", "qemu", "metal")
METAL_FIELDS = ("device", "board_revision", "firmware", "image_digest")
REQUIRED = ("schema", "event_id", "producer", "seq", "trace", "run", "actor", "time", "op", "inputs", "outputs",
            "causation_id", "prev")
OPTIONAL = ("evidence", "attrs")
TRACE_FIELDS = ("trace_id", "span_id", "parent_span_id")
RUN_FIELDS = ("kind", "type", "attempt", "correlation_id")
ACTOR_REQUIRED = ("kind", "id")
ACTOR_OPTIONAL = ("model", "credential_scope")
TIME_FIELDS = ("occurred_at", "recorded_at")
OP_FIELDS = ("name", "status")
NOT_RECORDED = "not_recorded"
# Lineage (acceptance table): these name the patch they judged; patch.created names its inputs.
JUDGES_PATCH = ("guard.checked", "gate.ran", "review.ended")
PATCH_ROLE = "patch"
# A job's span (T1): opened by job.started, closed by job.ended, both directly under the attempt span.
JOB_STARTED, JOB_ENDED = "job.started", "job.ended"
JOB_ENDED_STATUSES = ("ok", "failed", "skipped", "unknown")
# The model credentials a factory or heal job may hold (tools/ci/heal/agent_safety.py CREDENTIAL_ENV, gateway.py TOKEN_ENV,
# and the variable the model process gets in gateway mode). No event or stored artifact may hold their values.
CREDENTIAL_ENV = ("ANTHROPIC_API_KEY", "FACTORY_GATEWAY_TOKEN", "ANTHROPIC_AUTH_TOKEN")
SECRET_MIN = 8                 # a shorter value is not treated as a credential (the same rule as agent_safety.leaked)
FILES_DIR = "files"            # a job's stored artifacts, each named by the hex of its sha256
FILE_RX = re.compile(r"^[0-9a-f]{64}$")
FILE_CAP = 8 * 1024 * 1024     # a larger artifact is not stored (its digest is still recorded)

DIGEST_RX = re.compile(r"^sha256:[0-9a-f]{64}$")
EVENT_ID_RX = re.compile(r"^evt_[0-9a-f]{26}$")
TRACE_ID_RX = re.compile(r"^trc_[0-9a-f]{32}$")
SPAN_ID_RX = re.compile(r"^spn_[0-9a-f]{16}$")
PRODUCER_RX = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")
UTC_RX = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$")
CORRELATION_RX = {"factory": re.compile(r"^issue:[0-9]+$"), "heal": re.compile(r"^signature:\S+$")}
# A heal run (T3, .github/workflows/autoheal.yml): its type, and the failure signature it is correlated by
# (tools/ci/heal/classify.py: `<category>-<12 hex>`, or `unknown-<gate>`).
HEAL_TYPE = "gate-heal"
SIGNATURE_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$")
SIGNATURE_FILE = "heal-signature.txt"   # beside the job files: the signature, once a step of the job has learnt it
# D9: where each gate of tools/ci/gates.sh produces its verdict. A gate whose verdict depends on a QEMU boot is
# `qemu`, never `host`; g6 is metal and needs the device fields, so it is not here (no factory or heal run reaches
# it). tools/ci/tests/test_heal_trace.py checks each line against the gate's body in gates.sh.
GATE_SUBSTRATE = {
    "g0": ("host", "gates.sh gate_g0 (hygiene, wiring, the CI and factory self-tests) runs on the runner; no QEMU"),
    "g1": ("host", "gates.sh gate_g1 (clippy ratchet, host unit tests) runs on the runner; no QEMU"),
    "g2": ("qemu", "gates.sh gate_g2 boots heqk in QEMU (os/kernel/validate.sh)"),
    "g3": ("qemu", "gates.sh gate_g3 runs mc-e2e.sh against heqk booted in QEMU (after a host typecheck and UI suite)"),
    "g4": ("host", "gates.sh gate_g4 (cargo-deny, npm audit, SBOM) runs on the runner; no QEMU"),
    "g4r": ("host", "gates.sh gate_g4r builds the shipping kernel twice on the runner; nothing is booted"),
}
_SUBSTRATE_ORDER = ("host", "qemu")


LESSON_ID_RX = re.compile(r"^\d{4}$")   # docs/factory/lessons/NNNN-*.md (ADR 0084 D6)


def gate_substrate(gates) -> tuple:
    """(substrate, basis) of one gate or a space-separated set (the strongest wins: a set with a QEMU gate is qemu
    evidence), or (None, why) when a gate is not in GATE_SUBSTRATE: then nothing is claimed for it (D9)."""
    names = str(gates or "").split()
    if not names or any(g not in GATE_SUBSTRATE for g in names):
        return None, f"no substrate is known for gate(s) {_cut(gates, 60)!r}"
    sub = max((GATE_SUBSTRATE[g][0] for g in names), key=_SUBSTRATE_ORDER.index)
    return sub, "; ".join(GATE_SUBSTRATE[g][1] for g in names)

SUMMARY_CAP = 200      # the schema-1 caps every other producer keeps to (tools/ci/cortex/ci_to_cortex.py)
DETAIL_CAP = 500


# ---------------------------------------------------------------- ids and digests (D1, D3)
def trace_id(repository: str, workflow_run_id) -> str:
    """D1: derived by every job from facts GitHub gives it, so no job depends on another to learn it."""
    return "trc_" + hashlib.sha256(f"github:{repository}:{workflow_run_id}".encode()).hexdigest()[:32]


def attempt_span_id(tid: str, attempt) -> str:
    """The span of one run attempt (D1: an attempt is a span under the trace). Derived, not random, for the same
    reason as the trace id: every job must be able to name it as its parent without being told."""
    return "spn_" + hashlib.sha256(f"{tid}:attempt:{attempt}".encode()).hexdigest()[:16]


def new_span_id() -> str:
    return "spn_" + secrets.token_hex(8)


def new_event_id() -> str:
    return "evt_" + secrets.token_hex(13)


def digest(data) -> str:
    """D3: an artifact's identity is sha256 of its bytes."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return "sha256:" + hashlib.sha256(data).hexdigest()


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _when(ts: str) -> datetime.datetime:
    return datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")) if ts.endswith("Z") else \
        datetime.datetime.fromisoformat(ts)


def encode(event: dict) -> str:
    """The exact line written for an event (no trailing newline). The chain is over these bytes."""
    return json.dumps(event, ensure_ascii=False, separators=(",", ":"))


# ---------------------------------------------------------------- emitter (D2, D7, D8)
def secret_values(env=None) -> list:
    """The values of the model credentials in `env` (default: this process's environment)."""
    env = os.environ if env is None else env
    return [v for v in ((env.get(k) or "").strip() for k in CREDENTIAL_ENV) if len(v) >= SECRET_MIN]


def holds_secret(data, env=None) -> bool:
    """Does `data` (text or bytes) hold the value of a model credential present in `env`?"""
    vals = secret_values(env)
    if not vals:
        return False
    if isinstance(data, (bytes, bytearray)):
        return any(v.encode("utf-8") in data for v in vals)
    return any(v in str(data) for v in vals)


def _last_line(path: str):
    """The last non-blank line of a file, as bytes (no newline), or None. Reads from the end."""
    with open(path, "rb") as f:
        f.seek(0, 2)
        pos = f.tell()
        buf = b""
        while pos > 0:
            step = min(65536, pos)
            pos -= step
            f.seek(pos)
            buf = f.read(step) + buf
            body = buf.rstrip(b"\n\r\t ")
            if b"\n" in body:
                break
    body = buf.rstrip(b"\n\r\t ")
    return body.rsplit(b"\n", 1)[-1] if body else None


class Emitter:
    """Appends events of one producer to one file. `seq` is monotonic and `prev` chains the lines of this file.
    An existing file is continued, and it is read again before every event: several steps of one job, and
    several emitters in one process (the harness and the stream reader), may append to the same file in turn.

    `problems_path`: where a reason is written when an event cannot be (D8). `env`: whose credentials are
    refused (default: this process's environment)."""

    def __init__(self, path: str, producer: str, trace_id: str, run: dict, actor: dict, problems_path: str = None,
                 env=None):
        self.path, self.producer, self.trace_id = path, producer, trace_id
        self.run, self.actor = dict(run), dict(actor)
        self.problems_path, self.env = problems_path, env
        self.seq, self.prev, self.ok, self.refused = 0, None, True, 0
        try:
            self._sync()
        except Exception:  # noqa: BLE001 — D8: a trace problem never becomes a run problem
            self.ok = False
            self.problem(f"could not read {os.path.basename(path)} to continue it")

    def _sync(self):
        if os.path.exists(self.path):
            last = _last_line(self.path)
            if last is not None:
                self.seq = int(json.loads(last.decode("utf-8"))["seq"])
                self.prev = digest(last)

    def problem(self, text: str) -> None:
        """Note why something was not recorded. Best effort; never raises."""
        if not self.problems_path:
            return
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.problems_path)), exist_ok=True)
            with open(self.problems_path, "a", encoding="utf-8") as f:
                f.write(" ".join(f"{self.producer}: {text}".split())[:300] + "\n")
        except Exception:  # noqa: BLE001
            pass

    def emit(self, name, status, span_id=None, parent_span_id=None, inputs=(), outputs=(), causation_id=None,
             attrs=None, evidence=(), occurred_at=None, actor=None):
        """Append one event; return it, or None when nothing was recorded. A write problem sets `ok` False from
        here on (no half chain); an event refused because it held a credential leaves `ok` as it was."""
        if not self.ok:
            self.problem(f"{name} {status}: not recorded (an earlier event of this producer could not be written)")
            return None
        try:
            self._sync()
            ev = {
                "schema": SCHEMA_ID,
                "event_id": new_event_id(),
                "producer": self.producer,
                "seq": self.seq + 1,
                "trace": {"trace_id": self.trace_id, "span_id": span_id or new_span_id(),
                          "parent_span_id": parent_span_id},
                "run": dict(self.run),
                "actor": dict(actor or self.actor),
                "time": {"occurred_at": occurred_at or utc_now(), "recorded_at": utc_now()},
                "op": {"name": name, "status": status},
                "inputs": [dict(i) for i in inputs],
                "outputs": [dict(o) for o in outputs],
                "causation_id": causation_id,
                "prev": self.prev,
            }
            if evidence:
                ev["evidence"] = list(evidence)
            if attrs:
                ev["attrs"] = dict(attrs)
            line = encode(ev)
            if holds_secret(line, self.env):
                self.refused += 1
                self.problem(f"{name} {status}: refused, the event held the value of a model credential")
                return None
            d = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(d, exist_ok=True)
            with open(self.path, "ab") as f:
                f.write(line.encode("utf-8") + b"\n")
            self.seq, self.prev = ev["seq"], digest(line)
            return ev
        except Exception as e:  # noqa: BLE001 — D8
            self.ok = False
            self.problem(f"{name} {status}: could not be written ({type(e).__name__})")
            return None


# ---------------------------------------------------------------- validation (D2, D5, D7, D9, acceptance table)
def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_num(v) -> bool:
    return (isinstance(v, (int, float)) and not isinstance(v, bool)) and v >= 0


def _keys(where: str, obj, required, optional=()) -> list:
    if not isinstance(obj, dict):
        return [f"{where}: must be an object"]
    out = [f"{where}: missing `{k}`" for k in required if k not in obj]
    out += [f"{where}: unknown field `{k}`" for k in obj if k not in tuple(required) + tuple(optional)]
    return out


def _artifacts(where: str, items) -> list:
    if not isinstance(items, list):
        return [f"{where}: must be a list"]
    out = []
    for i, a in enumerate(items):
        p = _keys(f"{where}[{i}]", a, ("digest", "role"))
        if not p:
            if not isinstance(a["digest"], str) or not DIGEST_RX.match(a["digest"]):
                p.append(f"{where}[{i}]: digest must be sha256:<64 hex>")
            if not isinstance(a["role"], str) or not a["role"]:
                p.append(f"{where}[{i}]: role must be a non-empty string")
        out += p
    return out


def _cost(where: str, c) -> list:
    out = _keys(f"{where}.cost", c, COST_FIELDS)
    if out:
        return out
    for k in ("provider_reported", "client_estimated", "billed"):
        if c[k] is not None and not _is_num(c[k]):
            out.append(f"{where}.cost.{k}: must be a non-negative number or null")
    if c["status"] not in COST_STATUSES:
        out.append(f"{where}.cost.status: must be one of {', '.join(COST_STATUSES)}")
    elif c["status"] == "measured" and c["provider_reported"] is None and c["billed"] is None:
        out.append(f"{where}: cost honesty: status measured with no provider_reported or billed figure (D5)")
    return out


def event_problems(ev, where: str = "event") -> list:
    """Every reason one event (already parsed) is not a valid v1 envelope. Rules within one event only."""
    out = _keys(where, ev, REQUIRED, OPTIONAL)
    if not isinstance(ev, dict) or any(k not in ev for k in REQUIRED):
        return out
    if ev["schema"] != SCHEMA_ID:
        out.append(f"{where}: schema must be {SCHEMA_ID}")
    if not isinstance(ev["event_id"], str) or not EVENT_ID_RX.match(ev["event_id"]):
        out.append(f"{where}: event_id must be evt_ + 26 hex")
    if not isinstance(ev["producer"], str) or not PRODUCER_RX.match(ev["producer"]):
        out.append(f"{where}: producer must match {PRODUCER_RX.pattern}")
    if not _is_int(ev["seq"]) or ev["seq"] < 1:
        out.append(f"{where}: seq must be an integer >= 1")
    t = ev["trace"]
    p = _keys(f"{where}.trace", t, TRACE_FIELDS)
    if not p:
        if not isinstance(t["trace_id"], str) or not TRACE_ID_RX.match(t["trace_id"]):
            p.append(f"{where}.trace.trace_id: must be trc_ + 32 hex")
        if not isinstance(t["span_id"], str) or not SPAN_ID_RX.match(t["span_id"]):
            p.append(f"{where}.trace.span_id: must be spn_ + 16 hex")
        if t["parent_span_id"] is not None and (not isinstance(t["parent_span_id"], str)
                                                or not SPAN_ID_RX.match(t["parent_span_id"])):
            p.append(f"{where}.trace.parent_span_id: must be spn_ + 16 hex or null")
    out += p
    r = ev["run"]
    p = _keys(f"{where}.run", r, RUN_FIELDS)
    if not p:
        if r["kind"] not in RUN_KINDS:
            p.append(f"{where}.run.kind: must be one of {', '.join(RUN_KINDS)}")
        elif not isinstance(r["correlation_id"], str) or not CORRELATION_RX[r["kind"]].match(r["correlation_id"]):
            p.append(f"{where}.run.correlation_id: must be "
                     + ("issue:<n>" if r["kind"] == "factory" else "signature:<s>"))
        if not isinstance(r["type"], str) or not r["type"]:
            p.append(f"{where}.run.type: must be a non-empty string")
        if not _is_int(r["attempt"]) or r["attempt"] < 1:
            p.append(f"{where}.run.attempt: must be an integer >= 1")
    out += p
    a = ev["actor"]
    p = _keys(f"{where}.actor", a, ACTOR_REQUIRED, ACTOR_OPTIONAL)
    if not p:
        if a["kind"] not in ACTOR_KINDS:
            p.append(f"{where}.actor.kind: must be one of {', '.join(ACTOR_KINDS)}")
        if not isinstance(a["id"], str) or not a["id"]:
            p.append(f"{where}.actor.id: must be a non-empty string")
        if "model" in a and (not isinstance(a["model"], str) or not a["model"]):
            p.append(f"{where}.actor.model: must be a non-empty string")
        if "credential_scope" in a and a["credential_scope"] not in CREDENTIAL_SCOPES:
            p.append(f"{where}.actor.credential_scope: must be one of {', '.join(CREDENTIAL_SCOPES)}")
    out += p
    tm = ev["time"]
    p = _keys(f"{where}.time", tm, TIME_FIELDS)
    if not p:
        for k in TIME_FIELDS:
            if not isinstance(tm[k], str) or not UTC_RX.match(tm[k]):
                p.append(f"{where}.time.{k}: must be RFC 3339 UTC (…Z)")
            else:
                try:
                    _when(tm[k])
                except ValueError:
                    p.append(f"{where}.time.{k}: not a valid date-time")
    out += p
    op = ev["op"]
    p = _keys(f"{where}.op", op, OP_FIELDS)
    if not p:
        if op["name"] not in EVENT_NAMES:
            p.append(f"{where}.op.name: `{op['name']}` is not a v1 event name")
        if op["status"] not in OP_STATUSES:
            p.append(f"{where}.op.status: must be one of {', '.join(OP_STATUSES)}")
    out += p
    out += _artifacts(f"{where}.inputs", ev["inputs"])
    out += _artifacts(f"{where}.outputs", ev["outputs"])
    if ev["causation_id"] is not None and (not isinstance(ev["causation_id"], str)
                                           or not EVENT_ID_RX.match(ev["causation_id"])):
        out.append(f"{where}: causation_id must be an event id or null")
    if ev["prev"] is not None and (not isinstance(ev["prev"], str) or not DIGEST_RX.match(ev["prev"])):
        out.append(f"{where}: prev must be sha256:<64 hex> or null")
    if "evidence" in ev and (not isinstance(ev["evidence"], list)
                             or not all(isinstance(x, str) and x for x in ev["evidence"])):
        out.append(f"{where}: evidence must be a list of non-empty strings")
    attrs = ev.get("attrs", {})
    if not isinstance(attrs, dict):
        out.append(f"{where}: attrs must be an object")
        attrs = {}
    if out:
        return out
    # ---- rules that depend on the event name (op.status not_recorded = a reconstruction: lineage and audit
    # fields are not required of a step nobody captured, but anything that IS stated must still be honest)
    name, status = op["name"], op["status"]
    captured = status != NOT_RECORDED
    if "cost" in attrs:
        out += _cost(f"{where}.attrs", attrs["cost"])
    if "substrate" in attrs:
        if attrs["substrate"] not in SUBSTRATES:
            out.append(f"{where}.attrs.substrate: must be one of {', '.join(SUBSTRATES)}")
        elif attrs["substrate"] == "metal":
            miss = [k for k in METAL_FIELDS if not attrs.get(k)]
            if miss:
                out.append(f"{where}: substrate metal without {', '.join(miss)} (D9)")
            elif not (isinstance(attrs["image_digest"], str) and DIGEST_RX.match(attrs["image_digest"])):
                out.append(f"{where}.attrs.image_digest: must be sha256:<64 hex>")
    if not captured:
        return out
    if name in (JOB_STARTED, JOB_ENDED):
        root = attempt_span_id(ev["trace"]["trace_id"], r["attempt"])
        if ev["trace"]["parent_span_id"] != root:
            out.append(f"{where}: {name} must sit directly under the attempt span {root}")
        if a["kind"] != "job":
            out.append(f"{where}: {name} must have a job as its actor")
        if name == JOB_STARTED and status != "started":
            out.append(f"{where}: job.started must have status started")
        if name == JOB_ENDED and status not in JOB_ENDED_STATUSES:
            out.append(f"{where}: job.ended must have status {', '.join(JOB_ENDED_STATUSES)}")
    if name == "context.assembled":   # T4: a run's trace shows which lessons it was given, even none
        li = attrs.get("lessons_injected")
        if not isinstance(li, list) or not all(isinstance(x, str) and LESSON_ID_RX.match(x) for x in li):
            out.append(f"{where}: context.assembled without attrs.lessons_injected, a list of lesson ids (T4)")
        elif len(set(li)) != len(li):
            out.append(f"{where}: attrs.lessons_injected names a lesson twice")
    if name == "gate.ran" and "substrate" not in attrs:
        out.append(f"{where}: gate.ran without attrs.substrate (D9)")
    if name == "model.request":
        miss = [f"attrs.{k}" for k in ("provider", "endpoint_host") if not attrs.get(k)]
        miss += [f"actor.{k}" for k in ACTOR_OPTIONAL if not a.get(k)]
        if miss:
            out.append(f"{where}: provider audit: model.request without {', '.join(miss)} (D4)")
        if not ev["inputs"]:
            out.append(f"{where}: provider audit: model.request names no digest of what was sent (D4)")
    if name == "model.result" and ("cost" not in attrs or "usage" not in attrs):
        out.append(f"{where}: model.result without attrs.usage and attrs.cost (D5)")
    if name == "patch.created" and not ev["inputs"]:
        out.append(f"{where}: lineage: patch.created names no inputs")
    if name in JUDGES_PATCH and not any(i["role"] == PATCH_ROLE for i in ev["inputs"]):
        out.append(f"{where}: lineage: {name} names no patch digest (an input with role `{PATCH_ROLE}`)")
    return out


def parse_lines(lines) -> tuple:
    """([(index, raw line, event or None)], problems). Blank lines are ignored."""
    parsed, out = [], []
    for i, raw in enumerate(lines, 1):
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")
        raw = raw.rstrip("\n")
        if not raw.strip():
            continue
        try:
            ev = json.loads(raw)
        except ValueError as e:
            out.append(f"line {i}: not JSON ({e.msg})")
            parsed.append((i, raw, None))
            continue
        parsed.append((i, raw, ev))
    return parsed, out


def _merge_key(ev: dict):
    return (_when(ev["time"]["occurred_at"]), ev["producer"], ev["seq"])


def validate(lines, expected_producers=None, across=True) -> list:
    """Every problem with a trace file (one producer's, or a merged one). Empty list = valid. Problems that say a
    trace is incomplete start with `incomplete:` (D8: a missing producer is flagged, never silently accepted).
    `across` False skips the one rule that needs other producers' events (a judged patch was produced by some
    patch.created): for checking one job's file before the merge."""
    parsed, out = parse_lines(lines)
    good, seen = [], {}
    for i, raw, ev in parsed:
        if ev is None:
            continue
        p = event_problems(ev, f"line {i}")
        if p:
            out += p
            continue
        eid = ev["event_id"]
        if eid in seen:
            first_i, first_raw = seen[eid]
            if raw == first_raw:
                out.append(f"line {i}: duplicate of line {first_i} (event {eid}); counted once")
            else:
                out.append(f"line {i}: event_id {eid} also used by line {first_i} with different content")
            continue
        seen[eid] = (i, raw)
        good.append((i, raw, ev))
    if not good:
        return out + ([] if out else ["empty trace: no events"])
    # Continuity: one trace per file; every parent span exists.
    tids = sorted({ev["trace"]["trace_id"] for _, _, ev in good})
    if len(tids) > 1:
        out.append(f"continuity: {len(tids)} trace ids in one file: {', '.join(tids)}")
    spans = {ev["trace"]["span_id"] for _, _, ev in good}
    for i, _, ev in good:
        tr = ev["trace"]
        root = attempt_span_id(tr["trace_id"], ev["run"]["attempt"])
        if tr["parent_span_id"] is None:
            if tr["span_id"] != root:
                out.append(f"line {i}: continuity: parent_span_id null, but span {tr['span_id']} is not the "
                           f"attempt span {root}")
        elif tr["parent_span_id"] not in spans and tr["parent_span_id"] != root:
            out.append(f"line {i}: continuity: parent span {tr['parent_span_id']} appears nowhere in the trace")
    # Per producer: seq unique and contiguous from 1, the hash chain intact.
    by_producer = {}
    for i, raw, ev in good:
        by_producer.setdefault(ev["producer"], []).append((i, raw, ev))
    for prod, items in sorted(by_producer.items()):
        order = sorted(items, key=lambda x: x[2]["seq"])
        prev_line, prev_seq = None, 0
        for i, raw, ev in order:
            if ev["seq"] == prev_seq:
                out.append(f"line {i}: ordering: producer {prod} uses seq {ev['seq']} twice")
                continue
            if ev["seq"] != prev_seq + 1:
                out.append(f"line {i}: ordering: producer {prod} seq jumps {prev_seq} -> {ev['seq']} "
                           f"(a line is missing)")
            want = None if prev_line is None else digest(prev_line)
            if ev["seq"] == 1 and ev["prev"] is not None:
                out.append(f"line {i}: chain: producer {prod} seq 1 must have prev null")
            elif ev["seq"] > 1 and ev["prev"] != want:
                out.append(f"line {i}: chain: producer {prod} seq {ev['seq']} prev does not match the line before it")
            prev_line, prev_seq = raw, ev["seq"]
    # Ordering of the file: each producer's own order (seq increasing), or the merge order.
    per_file_order = all([x[2]["seq"] for x in items] == sorted(x[2]["seq"] for x in items)
                         for items in by_producer.values())
    merged_order = [x[2] for x in good] == sorted((x[2] for x in good), key=_merge_key)
    if not (per_file_order or merged_order):
        out.append("ordering: lines are neither in seq order per producer nor in (occurred_at, producer, seq) order")
    # Job spans (T1): every job.ended closes a job.started of its producer, and a job span that was opened is
    # closed (a job whose last step never ran left its trace incomplete).
    opened = {(ev["producer"], ev["trace"]["span_id"]): i for i, _, ev in good if ev["op"]["name"] == JOB_STARTED}
    closed = {(ev["producer"], ev["trace"]["span_id"]): i for i, _, ev in good if ev["op"]["name"] == JOB_ENDED}
    for key, i in sorted(closed.items(), key=lambda kv: kv[1]):
        if key not in opened:
            out.append(f"line {i}: continuity: job.ended of producer {key[0]} closes a span no job.started opened")
    for key, i in sorted(opened.items(), key=lambda kv: kv[1]):
        if key not in closed:
            out.append(f"incomplete: producer {key[0]} opened its job span (line {i}) and never closed it (no job.ended)")
    # Lineage across events: a judged patch digest is one some patch.created produced.
    produced = {o["digest"] for _, _, ev in good if ev["op"]["name"] == "patch.created" for o in ev["outputs"]}
    for i, _, ev in good:
        if across and ev["op"]["name"] in JUDGES_PATCH and ev["op"]["status"] != NOT_RECORDED:
            for inp in ev["inputs"]:
                if inp["role"] == PATCH_ROLE and inp["digest"] not in produced:
                    out.append(f"line {i}: lineage: {ev['op']['name']} judged patch {inp['digest'][:19]}… "
                               f"that no patch.created in this trace produced")
    # Completeness (D8).
    for i, _, ev in good:
        if ev["op"]["name"] == "trace.incomplete":
            out.append(f"incomplete: line {i}: producer {ev['producer']} reported trace.incomplete")
    for prod in expected_producers or ():
        if prod not in by_producer:
            out.append(f"incomplete: no events from producer {prod}")
    return out


# ---------------------------------------------------------------- merge, head digest, schema-1 projection (D2, D7)
def read_lines(path: str) -> list:
    with open(path, encoding="utf-8") as f:
        return [ln.rstrip("\n") for ln in f if ln.strip()]


def merge(files) -> list:
    """The lines of several producer files as one trace, ordered by (occurred_at, producer, seq), duplicate
    event ids dropped (the first copy is kept). Lines are kept byte for byte so every chain still verifies. A line
    that is not a readable event is kept, at the end, for the validator to report: nothing is dropped silently."""
    good, bad, seen = [], [], set()
    for path in files:
        for raw in read_lines(path):
            try:
                ev = json.loads(raw)
                key = _merge_key(ev)
                eid = ev["event_id"]
            except Exception:  # noqa: BLE001 — kept for validate to report
                bad.append(raw)
                continue
            if eid in seen:
                continue
            seen.add(eid)
            good.append((key, raw))
    good.sort(key=lambda kr: kr[0])
    return [raw for _, raw in good] + bad


def lessons_given(lines) -> list:
    """[(producer, lesson ids or None when the step was not captured, op.status)] per context.assembled event."""
    out = []
    for raw in lines:
        ev = json.loads(raw)
        if ev.get("op", {}).get("name") == "context.assembled":
            li = (ev.get("attrs") or {}).get("lessons_injected")
            out.append((ev["producer"], li if isinstance(li, list) else None, ev["op"]["status"]))
    return out


def head_digest(lines) -> str:
    """D7: the digest the record comment states. Any changed, added or removed line changes it."""
    return digest("\n".join(lines))


def _fit(doc: dict) -> str:
    """`detail` as JSON that still parses within DETAIL_CAP: the bulky parts are dropped (and counted) until it
    fits. A cut JSON string is not JSON (the same rule as tools/factory/lessons.py)."""
    doc = dict(doc)
    for key in ("attrs", "evidence", "inputs", "outputs", "run", "actor", "time"):
        text = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
        if len(text) <= DETAIL_CAP:
            return text
        if key in doc:
            doc.pop(key)
            doc.setdefault("cut", []).append(key)
    text = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
    if len(text) <= DETAIL_CAP:
        return text
    return json.dumps({"event_id": doc.get("event_id"), "trace_id": (doc.get("trace") or {}).get("trace_id"),
                       "op": doc.get("op"), "cut": "all"}, separators=(",", ":"))


def to_schema1(ev: dict) -> dict:
    """D2 Compatibility: the schema-1 shape every existing consumer reads."""
    return {"schema": 1, "kind": "factory", "session": ev["trace"]["trace_id"][:16], "ts": ev["time"]["occurred_at"],
            "summary": f"{ev['op']['name']} {ev['op']['status']}"[:SUMMARY_CAP], "detail": _fit(ev)}


# ---------------------------------------------------------------- the jobs of a live run (T1)
TYPE_ENV_RX = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
GUARD_RULES = ("A1", "A2", "A3", "A4", "A5", "A6", "A7")     # tools/ci/heal/autofix_guard.py (kept in step by a test)
SCOPE_RULES = ("S0", "S1", "S2", "S3", "S4")                 # tools/factory/run.py scope_violations
OUTCOME_STATUS = {"success": "ok", "failure": "failed", "cancelled": "unknown", "skipped": "skipped", "": "skipped"}
LINE_CAP = 200


def default_dir(env=None) -> str:
    env = os.environ if env is None else env
    return os.path.join(env.get("RUNNER_TEMP") or tempfile.gettempdir(), "trace")


def issue_snapshot(issue: dict) -> bytes:
    """The issue as a run was given it (number, title, body), as canonical JSON. The claim job and the agent job
    build it from the same event payload, so both name the same digest."""
    issue = issue if isinstance(issue, dict) else {}
    try:
        number = int(issue.get("number"))
    except (TypeError, ValueError):
        number = 0
    doc = {"number": number, "title": str(issue.get("title") or ""), "body": str(issue.get("body") or "")}
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _event_file(env) -> dict:
    try:
        with open(env.get("GITHUB_EVENT_PATH") or "", encoding="utf-8") as f:
            doc = json.load(f)
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _cut(text, cap: int = LINE_CAP) -> str:
    return " ".join(str(text).split())[:cap]


class JobTrace:
    """One job's part of a run's trace: its producer file, its span (kept in `<job>.span`, so every step of the
    job, each a new process, names the same span), its problems file and its stored artifacts. Never raises from
    its public methods; a problem is written to the problems file, which the record job turns into
    `trace.incomplete` (D8).

    `kind` "heal" (T3, autoheal.yml): the type is `gate-heal` and the run is correlated by the failure signature
    (`signature`, else $SIG, else the signature file a step of the same job wrote beside the trace). The triage job
    learns the signature only from the failed run itself: until then its span is opened without an event, and
    set_signature() records job.started then, at the time the span was opened. A span that is closed with the
    signature still unknown names `signature:unknown`, and that is a problem (the trace is incomplete)."""

    def __init__(self, path: str, job: str, kind: str = "factory", type_name: str = None, issue=None, env=None,
                 signature: str = None):
        self.env = os.environ if env is None else env
        self.path, self.job = path, job
        base = path[:-len(".jsonl")] if path.endswith(".jsonl") else path
        self.span_path, self.problems_path = base + ".span", base + ".problems"
        self.files = os.path.join(os.path.dirname(os.path.abspath(path)), FILES_DIR)
        self.signature_path = os.path.join(os.path.dirname(os.path.abspath(path)), SIGNATURE_FILE)
        env, ev = self.env, None
        self.trace_id = trace_id(env.get("GITHUB_REPOSITORY") or "local", env.get("GITHUB_RUN_ID") or "local")
        try:
            self.attempt = max(1, int(env.get("GITHUB_RUN_ATTEMPT") or 1))
        except ValueError:
            self.attempt = 1
        self.root = attempt_span_id(self.trace_id, self.attempt)
        late = []
        self.signature = None
        if kind == "heal":
            self.signature = self._known_signature(signature)
            ttype = type_name if TYPE_ENV_RX.match(type_name or "") else HEAL_TYPE
            self.run = {"kind": kind, "type": ttype, "attempt": self.attempt,
                        "correlation_id": f"signature:{self.signature or 'unknown'}"}
        else:
            ttype = type_name or env.get("TYPE") or ""
            if not TYPE_ENV_RX.match(ttype):
                ev = _event_file(env)
                label = str((ev.get("label") or {}).get("name") or "")
                ttype = label.split(":", 1)[1] if label.startswith("factory:") else ""
                ttype = ttype if TYPE_ENV_RX.match(ttype) else "unknown"
            if issue is None:
                issue = env.get("ISSUE") or ""
            if not re.fullmatch(r"[0-9]{1,9}", str(issue)):
                ev = ev if ev is not None else _event_file(env)
                issue = (ev.get("issue") or {}).get("number")
            if type(issue) is not int and not re.fullmatch(r"[0-9]{1,9}", str(issue or "")):
                issue = 0
                late.append("the issue number is not known: correlation_id issue:0")
            self.run = {"kind": kind, "type": ttype, "attempt": self.attempt, "correlation_id": f"issue:{int(issue)}"}
        self.em = Emitter(path, job, self.trace_id, self.run, {"kind": "job", "id": job}, self.problems_path, env)
        for p in late:
            self.problem(p)
        self.span, self.started_id, self.pending = self._read_span()

    def _known_signature(self, given):
        """The failure signature of a heal run: given, else $SIG, else the job's signature file. None if unknown."""
        cands = [given, self.env.get("SIG")]
        try:
            with open(self.signature_path, encoding="utf-8") as f:
                cands.append(f.readline().strip())
        except OSError:
            pass
        for c in cands:
            if isinstance(c, str) and SIGNATURE_RX.match(c.strip()):
                return c.strip()
        return None

    # ---- the job's span
    def _read_span(self):
        try:
            with open(self.span_path, encoding="utf-8") as f:
                doc = json.load(f)
            if SPAN_ID_RX.match(str(doc.get("span_id"))):
                pending = doc.get("pending") if isinstance(doc.get("pending"), dict) else None
                return doc["span_id"], doc.get("event_id"), pending
        except (OSError, ValueError, AttributeError):
            pass
        return None, None, None

    def _keep_span(self) -> None:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.span_path)), exist_ok=True)
            doc = {"span_id": self.span, "event_id": self.started_id}
            if self.pending:
                doc["pending"] = self.pending
            with open(self.span_path, "w", encoding="utf-8") as f:
                json.dump(doc, f)
        except Exception:  # noqa: BLE001
            self.problem("could not keep the job's span id; later steps open a new one")

    def problem(self, text: str) -> None:
        self.em.problem(text)

    def _started(self, attrs: dict, occurred_at=None):
        if self.run["kind"] == "heal" and not self.signature:
            self.problem("the failure signature is not known: job.started names correlation_id signature:unknown")
        ev = self.em.emit(JOB_STARTED, "started", span_id=self.span, parent_span_id=self.root, attrs=attrs,
                          occurred_at=occurred_at)
        self.started_id = ev["event_id"] if ev else None
        self.pending = None
        self._keep_span()
        return ev

    def start(self, late: bool = False, attrs=None):
        """job.started (once per job). Returns the event or None. A heal job whose signature is not known yet
        keeps the span and the time, and set_signature() records the event."""
        if self.span:
            return None
        self.span = new_span_id()
        a = {"job": self.job, "workflow_run_id": str(self.env.get("GITHUB_RUN_ID") or "local")}
        if late:
            a["late"] = True
        a.update(attrs or {})
        if self.run["kind"] == "heal" and not self.signature and not late:
            self.pending = {"at": utc_now(), "attrs": a}
            self._keep_span()
            return None
        return self._started(a)

    def set_signature(self, sig: str, attrs=None):
        """A heal job learnt the failure signature: every later event (and every later step of the job, through
        the signature file) names it, and a pending job.started is recorded now, with the time it was opened and
        `attrs` added to it (the triage job: the failed run's id and head commit)."""
        try:
            sig = str(sig or "").strip()
            if not SIGNATURE_RX.match(sig):
                self.problem(f"not a failure signature: {_cut(sig, 60)!r}")
                return None
            self.signature = sig
            self.run["correlation_id"] = f"signature:{sig}"
            self.em.run = dict(self.run)
            with open(self.signature_path, "w", encoding="utf-8") as f:
                f.write(sig + "\n")
        except Exception as e:  # noqa: BLE001
            self.problem(f"the failure signature could not be kept ({type(e).__name__})")
        if self.span and self.pending and not self.started_id:
            return self._started(dict(self.pending.get("attrs") or {}, **(attrs or {})),
                                 occurred_at=self.pending.get("at"))
        return None

    def _ensure(self, what: str):
        if not self.span:
            self.problem(f"job.started was not recorded before {what}; it is recorded late")
            self.start(late=True)
        elif self.pending and not self.started_id:
            self._started(dict(self.pending.get("attrs") or {}), occurred_at=self.pending.get("at"))

    def end(self, outcome: str, attrs=None):
        """job.ended, closing the job's span with the job's status (GitHub's job.status)."""
        self._ensure(JOB_ENDED)
        outcome = str(outcome or "").strip().lower()
        a = {"job": self.job, "outcome": outcome or "(not given)"}
        a.update(attrs or {})
        return self.em.emit(JOB_ENDED, OUTCOME_STATUS.get(outcome, "unknown"), span_id=self.span,
                            parent_span_id=self.root, causation_id=self.started_id, attrs=a)

    def emit(self, name, status, actor=None, inputs=(), outputs=(), attrs=None, causation_id=None, span_id=None,
             parent=None, evidence=(), occurred_at=None):
        """One event inside the job: a child span of the job's span unless `parent` says otherwise."""
        self._ensure(name)
        return self.em.emit(name, status, span_id=span_id, parent_span_id=parent or self.span, inputs=inputs,
                            outputs=outputs, causation_id=causation_id, attrs=attrs, evidence=evidence,
                            occurred_at=occurred_at, actor=actor)

    # ---- artifacts (D3)
    def store(self, data, role: str):
        """Keep `data` as a run artifact, named by its digest; return {digest, role}, or None when it is refused
        (it holds a model credential: then not even its digest is recorded)."""
        try:
            if isinstance(data, str):
                data = data.encode("utf-8")
            if holds_secret(data, self.env):
                self.problem(f"artifact `{role}` refused: it held the value of a model credential")
                return None
            d = digest(data)
            if len(data) > FILE_CAP:
                self.problem(f"artifact `{role}` ({len(data)} bytes) is larger than {FILE_CAP}: digest only")
                return {"digest": d, "role": role}
            os.makedirs(self.files, exist_ok=True)
            dest = os.path.join(self.files, d.split(":", 1)[1])
            if not os.path.exists(dest):
                tmp = dest + ".part"
                with open(tmp, "wb") as f:
                    f.write(data)
                os.replace(tmp, dest)
            return {"digest": d, "role": role}
        except Exception as e:  # noqa: BLE001 — D8
            self.problem(f"artifact `{role}` not stored ({type(e).__name__})")
            return None

    def store_file(self, path: str, role: str):
        try:
            if os.path.islink(path) or not os.path.isfile(path):
                self.problem(f"artifact `{role}`: {os.path.basename(path)} is missing")
                return None
            with open(path, "rb") as f:
                data = f.read(FILE_CAP + 1)
        except OSError as e:
            self.problem(f"artifact `{role}`: {os.path.basename(path)} could not be read ({type(e).__name__})")
            return None
        return self.store(data, role)

    def file_digest(self, path: str, role: str):
        """{digest, role} of a file that is named, not stored (an input another job stored)."""
        try:
            with open(path, "rb") as f:
                return {"digest": digest(f.read()), "role": role}
        except OSError as e:
            self.problem(f"input `{role}`: {os.path.basename(path)} could not be read ({type(e).__name__})")
            return None

    def stream_config(self, parent: str, actor=None) -> dict:
        """The settings tools/factory/agentstream.py writes tool.invoked / tool.completed with: this job's file
        and problems file, under `parent` (the model call's span)."""
        return {"path": self.path, "producer": self.job, "trace_id": self.trace_id, "parent_span_id": parent,
                "run": dict(self.run), "actor": actor or {"kind": "agent", "id": "claude"},
                "problems_path": self.problems_path}


def guard_verdicts(text: str) -> dict:
    """attrs of guard.checked from tools/ci/heal/autofix_guard.py's output: each rule's verdict."""
    lines = (text or "").splitlines()
    blocks = [ln.strip()[len("BLOCK "):] for ln in lines if ln.startswith("  BLOCK ")]
    flags = [ln for ln in lines if ln.startswith("  FLAG ")]
    if any(ln.startswith("  PASS") for ln in lines):
        verdict = "pass"
    elif any(ln.strip() == "REJECTED" for ln in lines):
        verdict = "rejected"
    elif any(ln.startswith("FAIL:") for ln in lines):
        verdict = "error"
    else:
        verdict = "not_run" if not lines else "unknown"
    hit = {b.split(" ", 1)[0] for b in blocks}
    rules = {r: ("block" if r in hit else "pass") for r in GUARD_RULES} if verdict in ("pass", "rejected") else {}
    return {"verdict": verdict, "rules": rules, "blocks": [_cut(b) for b in blocks[:10]], "flags": len(flags)}


def scope_verdicts(text: str) -> dict:
    """attrs of scope.checked from `run.py scope` output."""
    lines = (text or "").splitlines()
    blocks = [ln.strip()[len("BLOCK "):] for ln in lines if ln.startswith("  BLOCK ")]
    if any(ln.startswith("  PASS") for ln in lines):
        verdict = "pass"
    elif any(ln.strip() == "REJECTED" for ln in lines):
        verdict = "rejected"
    else:
        verdict = "not_run" if not lines else "unknown"
    hit = {b.split(" ", 1)[0] for b in blocks}
    out = {"verdict": verdict, "rules": {r: ("block" if r in hit else "pass") for r in SCOPE_RULES}
           if verdict in ("pass", "rejected") else {}, "blocks": [_cut(b) for b in blocks[:10]]}
    m = re.search(r"(\d+) file\(s\), (\d+) changed line\(s\)", text or "")
    if m:
        out.update(files=int(m.group(1)), lines=int(m.group(2)))
    return out


def eval_verdicts(text: str) -> dict:
    """attrs of gate.ran for a type's evaluation fixture (ADR 0084 D7), from its --json output: the verdict and
    each check's verdict. Only names and verdicts of the expected shape are kept."""
    try:
        doc = json.loads(text or "")
    except ValueError:
        return {"verdict": "not_run" if not (text or "").strip() else "unknown", "checks": {}}
    if not isinstance(doc, dict):
        return {"verdict": "unknown", "checks": {}}
    v = doc.get("verdict")
    verdict = {"pass": "pass", "fail": "rejected", "error": "error"}.get(v, "unknown")
    checks = {}
    raw = doc.get("checks") if isinstance(doc.get("checks"), dict) else {}
    for k, c in list(raw.items())[:10]:
        if isinstance(k, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", k) and isinstance(c, dict) \
                and c.get("verdict") in ("pass", "fail"):
            checks[k] = c["verdict"]
    return {"verdict": verdict, "checks": checks}


def overlap_verdicts(text: str) -> dict:
    """attrs of the late overlap check's guard.checked (actor guard:overlap, gap O3), from `run.py overlap` output:
    `result` pass or block; when it blocks, the pull request numbers and the shared files (plain paths only), or
    `unreadable` when the open pull requests could not be read (fail closed: a block)."""
    lines = (text or "").splitlines()
    blocks = [ln.strip()[len("BLOCK "):] for ln in lines if ln.startswith("  BLOCK ")]
    if any(ln.startswith("  PASS") for ln in lines) and not blocks:
        verdict = "pass"
    elif blocks or any(ln.strip() == "REJECTED" for ln in lines):
        verdict = "block"
    else:
        verdict = "not_run" if not lines else "unknown"
    out = {"verdict": verdict, "result": verdict}
    if verdict == "block":
        prs, files = [], []
        for b in blocks[:10]:
            words = b.split()
            if words[:1] == ["unreadable"]:
                out["unreadable"] = True
                continue
            if words and re.fullmatch(r"#[1-9][0-9]{0,8}", words[0]):
                prs.append(int(words[0][1:]))
                files += [w for w in words[1:6] if len(w) <= 200 and re.fullmatch(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*", w)]
        out.update(prs=prs, files=list(dict.fromkeys(files))[:25])
    return out


VERDICT_STATUS = {"pass": "ok", "rejected": "failed", "error": "failed", "not_run": "skipped", "unknown": "unknown",
                  "block": "blocked"}


# ---------------------------------------------------------------- record: merge, check, publish (T1, D7, D8)
def _producer_files(in_dir: str) -> tuple:
    """({producer: [paths]}, [problems files], [files dirs]) under `in_dir` (any depth: the artifact service puts
    each job's artifact in a directory of its own)."""
    found, problems, stores = {}, [], []
    if not in_dir or not os.path.isdir(in_dir):
        return found, problems, stores
    for dp, dns, fns in os.walk(in_dir):
        dns.sort()
        if os.path.basename(dp) == FILES_DIR:
            stores.append(dp)
            dns[:] = []
            continue
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            if os.path.islink(p):
                continue
            if fn.endswith(".jsonl") and PRODUCER_RX.match(fn[:-len(".jsonl")]):
                found.setdefault(fn[:-len(".jsonl")], []).append(p)
            elif fn.endswith(".problems"):
                problems.append(p)
    return found, problems, stores


def finish(in_dir: str, out_dir: str, jt: JobTrace, results: dict, run_status: str, run_attrs: dict,
           causation_id=None) -> dict:
    """The record job's part (D7, D8): read every job's trace that arrived in `in_dir`, check each, emit
    `run.ended` (and `trace.incomplete` with every reason the trace is not whole) and `job.ended` into the record
    job's own file, merge everything into `out_dir/trace.jsonl`, copy the stored artifacts (each checked against
    its name) to `out_dir/files/`, and validate the result with the producers of the jobs that ran.

    `results`: job -> GitHub's needs.<job>.result. A job that succeeded, failed or was cancelled ran (at least
    partly), so its producer is expected; a skipped job is not. Returns {head, complete, reasons, path, events}.
    Never raises; the downloaded files are data (an agent job's trace is written where the model also ran)."""
    reasons = []
    out_path = os.path.join(out_dir, "trace.jsonl")
    try:
        found, problem_files, stores = _producer_files(in_dir)
        ran = [j for j, r in results.items() if str(r) in ("success", "failure", "cancelled") and j != jt.job]
        expected = sorted(set(ran) | {jt.job})
        files = []
        for prod in sorted(found):
            if prod == jt.job:
                reasons.append(f"a downloaded trace claims to be the {jt.job} job's own; it was not used")
                continue
            if len(found[prod]) > 1:
                reasons.append(f"{len(found[prod])} trace files for producer {prod}; only the first was used")
            files.append(found[prod][0])
            for p in validate(read_lines(found[prod][0]), across=False):
                reasons.append(f"{prod}: {p[len('incomplete: '):] if p.startswith('incomplete: ') else p}")
        for prod in ran:
            if prod not in found:
                reasons.append(f"no trace from the {prod} job, which ran (its artifact is missing)")
        for p in problem_files + [jt.problems_path]:
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    reasons += [_cut(ln, 300) for ln in f.read().splitlines()[:20] if ln.strip()]
            except OSError:
                pass
        os.makedirs(os.path.join(out_dir, FILES_DIR), exist_ok=True)
        for d in stores:
            for fn in sorted(os.listdir(d)):
                p = os.path.join(d, fn)
                if fn.endswith(".part"):
                    continue
                try:
                    if os.path.islink(p) or not os.path.isfile(p) or not FILE_RX.match(fn) \
                            or os.path.getsize(p) > FILE_CAP:
                        raise ValueError
                    with open(p, "rb") as f:
                        data = f.read()
                    if hashlib.sha256(data).hexdigest() != fn:
                        raise ValueError
                    if holds_secret(data, jt.env):
                        raise ValueError
                except (OSError, ValueError):
                    reasons.append(f"stored artifact {fn[:24]} does not match its name; not published")
                    continue
                dest = os.path.join(out_dir, FILES_DIR, fn)
                if not os.path.exists(dest):
                    shutil.copyfile(p, dest)
        ended = jt.emit("run.ended", run_status, attrs=run_attrs, causation_id=causation_id)
        if not ended:
            reasons.append("run.ended could not be recorded")
        # What the merge would hold now: anything the checks above did not already say.
        cand = validate(merge(files + [jt.path]), expected)
        reasons += [p for p in cand if not p.startswith("incomplete:")]
        if reasons:
            seen, uniq = set(), []
            for r in reasons:
                if r not in seen:
                    seen.add(r)
                    uniq.append(r)
            reasons = uniq
            jt.emit("trace.incomplete", "ok", attrs={"reasons": [_cut(r, 300) for r in reasons[:20]],
                                                      "reasons_total": len(reasons), "expected": expected})
        jt.end("success")
        lines = merge(files + [jt.path])
        os.makedirs(out_dir, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("".join(ln + "\n" for ln in lines))
        final = validate(read_lines(out_path), expected)
        if final and not reasons:
            reasons = final[:5]
        return {"head": head_digest(read_lines(out_path)), "complete": not final, "reasons": reasons,
                "path": out_path, "events": len(lines), "expected": expected}
    except Exception as e:  # noqa: BLE001 — D8: the record comment is posted whatever happens here
        return {"head": None, "complete": False, "reasons": reasons + [f"the trace could not be merged ({type(e).__name__})"],
                "path": None, "events": 0, "expected": []}


def trace_line(res: dict) -> str:
    """The record comment's trace line (D7): the head digest and whether the trace is complete."""
    if not res or not res.get("head"):
        why = "; ".join((res or {}).get("reasons") or []) or "no trace"
        return f"trace: not published (incomplete: {why})"
    if res["complete"]:
        return f"trace: {res['head']} (complete)"
    return f"trace: {res['head']} (incomplete: {'; '.join(res['reasons']) or 'see the trace'})"


def trace_marker(res: dict, kind: str = "factory") -> str:
    """The hidden marker the head digest is stated in, for a reader that compares it with `trace.py head`:
    `<!-- factory-trace sha256:… -->`, or `<!-- heal-trace sha256:… -->` for a heal run (T3)."""
    head = (res or {}).get("head") or ""
    if kind not in RUN_KINDS or not DIGEST_RX.match(head):
        return ""
    return f"<!-- {kind}-trace {head} -->"


# ---------------------------------------------------------------- reconstruct (T0): read-only, from GitHub
RUN_MARK = "<!-- factory-run -->"
BOT_LOGIN = "github-actions[bot]"
JOBS = ("claim", "agent", "judge", "regate", "review", "propose", "record")   # factory.yml order
TYPE_RX = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
REPO_RX = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
# What gh is asked. Projections keep only what the trace uses: no e-mail address or display name is fetched.
COMMENTS_Q = ".[] | {id, html_url, created_at, login: .user.login, type: .user.type, body}"
LABEL_Q = '.[] | select(.event == "labeled") | {created_at, label: .label.name, actor: .actor.login}'
RUN_Q = "{id, name, path, event, status, conclusion, run_attempt, created_at, run_started_at, updated_at, head_sha, html_url}"
JOBS_Q = ".jobs[] | {id, name, status, conclusion, started_at, completed_at, run_attempt, html_url, " \
         "steps: [.steps[] | {number, name, conclusion}]}"
ARTIFACTS_Q = ".artifacts[] | {name, size_in_bytes, digest, created_at, expires_at, expired}"
PR_FIELDS = "number,url,state,headRefName,baseRefName,createdAt,mergedAt,closedAt,mergedBy,mergeCommit,author,commits,body"
PR_Q = ("{number, url, state, headRefName, baseRefName, createdAt, mergedAt, closedAt, "
        "mergedBy: (.mergedBy.login // null), mergeCommit: (.mergeCommit.oid // null), author: .author.login, "
        "commits: [.commits[] | {oid, committedDate}], body}")
CLOSED_Q = '.[] | select(.event == "closed") | {created_at, actor: .actor.login}'
CONCLUSION = {"success": "ok", "failure": "failed", "timed_out": "failed", "skipped": "skipped",
              "cancelled": "unknown", "neutral": "unknown", "action_required": "unknown", None: "started"}
STATE_STATUS = {"success": "ok", "flawed": "failed", "blocked": "blocked", "manual": "unknown"}
# The judge / regate / propose steps whose outcome GitHub shows (by step name prefix in factory.yml). Runs before
# the S1 split (2026-12-15) had the guard and the scope check in regate; later runs have them in judge.
STEP_GUARD = "Autofix guard"
STEP_SCOPE = "Path scope"
STEP_GATES = "The type's gates"
STEP_PROPOSE = "Apply, re-guard"


def gh_run(args) -> bytes:
    """`gh` with these arguments; stdout as bytes. Read-only calls only; gh holds the credential, not us."""
    p = subprocess.run(["gh", *args], capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:2])}: {p.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return p.stdout


def _stream(out: bytes) -> list:
    """The JSON values `gh api -q` prints, one after another."""
    text, found, dec, pos = out.decode("utf-8"), [], json.JSONDecoder(), 0
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return found
        obj, pos = dec.raw_decode(text, pos)
        found.append(obj)


def _line(body: str, prefix: str) -> str:
    for ln in body.splitlines():
        s = ln.strip().lstrip("-").strip()
        if s.startswith(prefix):
            return s
    return ""


def record_runs(comments: list) -> list:
    """The bot's record comments that carry the run marker: [{run_id, pr, comment}]."""
    out = []
    for c in comments:
        body = str(c.get("body") or "")
        if c.get("login") != BOT_LOGIN or str(c.get("type")) != "Bot":
            continue
        if not any(ln.strip() == RUN_MARK for ln in body.splitlines()):
            continue
        m = re.search(r"https://github\.com/[\w.-]+/[\w.-]+/actions/runs/(\d+)", body)
        if not m:
            continue
        pr = re.search(r"https://github\.com/[\w.-]+/[\w.-]+/pull/(\d+)", body)
        out.append({"run_id": int(m.group(1)), "pr": int(pr.group(1)) if pr else None, "comment": c})
    return out


def cost_record(body: str) -> dict:
    """D5 from what the record comment states. Never `measured`: no figure in a comment is a provider's report."""
    m = re.search(r"<!-- factory-cost ([0-9.]+|unreported) -->", body)
    line = _line(body, "model cost:")
    if "free model via gateway" in line:
        return {"provider_reported": None, "client_estimated": None, "billed": None, "status": "free_unmetered"}
    if m and m.group(1) != "unreported":
        return {"provider_reported": None, "client_estimated": float(m.group(1)), "billed": None,
                "status": "estimated"}
    return {"provider_reported": None, "client_estimated": None, "billed": None, "status": "unreported"}


def _step(job: dict, prefix: str):
    for s in job.get("steps") or []:
        if str(s.get("name", "")).startswith(prefix):
            return s
    return None


def reconstruct(issue: int, repo: str, out_path: str, run_id: int = None, gh_fn=None) -> dict:
    """Write the trace of one past factory run to `out_path` (replaced). Returns a summary. Read-only."""
    if not REPO_RX.match(repo):
        raise ValueError(f"not OWNER/NAME: {repo!r}")
    g = gh_fn or gh_run
    comments = _stream(g(["api", "--paginate", f"repos/{repo}/issues/{issue}/comments", "-q", COMMENTS_Q]))
    runs = record_runs(comments)
    if run_id is not None:
        runs = [r for r in runs if r["run_id"] == run_id]
    if not runs:
        raise ValueError(f"issue #{issue}: no factory record comment" + (f" for run {run_id}" if run_id else ""))
    if len(runs) > 1:
        raise ValueError(f"issue #{issue}: {len(runs)} factory runs ({', '.join(str(r['run_id']) for r in runs)}); "
                         "pick one with --run")
    rec = runs[0]
    rid, pr_no, rc = rec["run_id"], rec["pr"], rec["comment"]
    run = _stream(g(["api", f"repos/{repo}/actions/runs/{rid}", "-q", RUN_Q]))[0]
    jobs = {j["name"]: j for j in _stream(g(["api", "--paginate",
                                             f"repos/{repo}/actions/runs/{rid}/jobs?filter=latest&per_page=100",
                                             "-q", JOBS_Q]))}
    artifacts = _stream(g(["api", f"repos/{repo}/actions/runs/{rid}/artifacts", "-q", ARTIFACTS_Q]))
    labels = _stream(g(["api", "--paginate", f"repos/{repo}/issues/{issue}/events", "-q", LABEL_Q]))
    label = None
    for ev in labels:
        if str(ev.get("label") or "").startswith("factory:") and ev["created_at"] <= run["created_at"]:
            label = ev                                    # the last factory label applied before the run started
    ttype = (label or {}).get("label", "factory:unknown").split(":", 1)[1]
    if not TYPE_RX.match(ttype):
        raise ValueError(f"not a task type: {ttype!r}")
    head = run["head_sha"]
    type_raw = g(["api", f"repos/{repo}/contents/tools/factory/types/{ttype}.json?ref={head}",
                  "-H", "Accept: application/vnd.github.raw"])
    tdoc = json.loads(type_raw.decode("utf-8"))
    prompt_path = tdoc.get("prompt", "")
    prompt_raw = g(["api", f"repos/{repo}/contents/{prompt_path}?ref={head}",
                    "-H", "Accept: application/vnd.github.raw"]) if prompt_path else None
    pr = diff = None
    if pr_no:
        pr = json.loads(g(["pr", "view", str(pr_no), "--repo", repo, "--json", PR_FIELDS, "-q", PR_Q]).decode("utf-8"))
        diff = g(["pr", "diff", str(pr_no), "--repo", repo])
    closed = None
    if pr and not pr.get("mergedAt") and pr.get("closedAt"):
        closed = (_stream(g(["api", f"repos/{repo}/issues/{pr_no}/events", "-q", CLOSED_Q])) or [None])[-1]

    tid = trace_id(repo, rid)
    attempt = int(run.get("run_attempt") or 1)
    root = attempt_span_id(tid, attempt)
    run_url = run["html_url"]
    body = str(rc.get("body") or "")
    state_m = re.search(r"\*\*Factory run `[^`]*`: (success|flawed|blocked|manual)\*\*", body)
    state = state_m.group(1) if state_m else "unknown"
    cost = cost_record(body)
    pr_body = str((pr or {}).get("body") or "")
    patch_zip = next((a for a in artifacts if a.get("name") == "factory-patch" and a.get("digest")), None)
    zip_in = [{"digest": patch_zip["digest"], "role": "patch_artifact_zip"}] if patch_zip else []

    if os.path.exists(out_path):
        os.unlink(out_path)
    em = Emitter(out_path, "reconstruct", tid, {"kind": "factory", "type": ttype, "attempt": attempt,
                                               "correlation_id": f"issue:{issue}"}, {"kind": "job", "id": "reconstruct"})
    spans = {name: new_span_id() for name in JOBS}

    def job_attrs(name):
        j = jobs.get(name)
        if not j:
            return {"job": {"name": name, "seen": False}}
        return {"job": {"name": name, "job_id": j["id"], "conclusion": j.get("conclusion"),
                        "started_at": j.get("started_at"), "completed_at": j.get("completed_at")}}

    def job_ev(name):
        j = jobs.get(name)
        return [j["html_url"]] if j and j.get("html_url") else [run_url]

    def inner(job, op, actor, attrs=None, inputs=(), outputs=()):
        """A step GitHub does not show: not_recorded, at the enclosing job's start, never an invented time."""
        j = jobs.get(job)
        if not j or j.get("conclusion") == "skipped" or not j.get("started_at"):
            return None
        a = {"time_basis": "enclosing_job_start", "capture": "not_recorded: this step emitted no event; "
                                                              "attrs say what is publicly known"}
        a.update(attrs or {})
        return em.emit(op, NOT_RECORDED, span_id=spans[job], parent_span_id=root, actor=actor, attrs=a,
                       inputs=inputs, outputs=outputs, evidence=job_ev(job), occurred_at=j["started_at"])

    def step_attr(job, prefix):
        s = _step(jobs.get(job) or {}, prefix)
        return {"name": s["name"], "conclusion": s.get("conclusion")} if s else None

    # claim
    cj = jobs.get("claim") or {}
    claimed = em.emit("run.claimed", CONCLUSION.get(cj.get("conclusion"), "unknown"), span_id=spans["claim"],
                      parent_span_id=root, actor={"kind": "job", "id": "claim"},
                      occurred_at=cj.get("started_at") or run["created_at"],
                      evidence=[run_url] + job_ev("claim"),
                      attrs={**job_attrs("claim"), "time_basis": "job_start", "issue": issue,
                             "workflow_run_id": rid, "workflow": run.get("path"), "head_sha": head,
                             "label": (label or {}).get("label"), "labelled_by": (label or {}).get("actor"),
                             "labelled_at": (label or {}).get("created_at"),
                             "run_created_at": run.get("created_at")})
    inner("claim", "budget.checked", {"kind": "job", "id": "claim"},
          {"reported_by": ["record_comment"], "reported": {"record_comment": _line(body, "counted toward")}})
    # agent
    ctx_in = [{"digest": digest(type_raw), "role": "type_file"}]
    if prompt_raw is not None:
        ctx_in.append({"digest": digest(prompt_raw), "role": "prompt_template"})
    inner("agent", "context.assembled", {"kind": "job", "id": "agent"},
          {**job_attrs("agent"), "inputs_basis": f"the type file and prompt template at the run's head commit {head}; "
                                                 "the issue snapshot and the lessons injected were not recorded"},
          inputs=ctx_in)
    inner("agent", "model.request", {"kind": "agent", "id": "claude"},
          {"reported_by": ["record_comment"], "reported": {"record_comment": _line(body, "model cost:")}})
    inner("agent", "model.result", {"kind": "agent", "id": "claude"},
          {"cost": cost, "reported_by": ["record_comment"], "reported": {"record_comment": _line(body, "model cost:")}})
    outs = ([{"digest": digest(diff), "role": "pr_diff"}] if diff is not None else []) + zip_in
    inner("agent", "patch.created", {"kind": "job", "id": "agent"},
          {"digest_basis": "real digests computed at reconstruction: pr_diff = the bytes `gh pr diff` returns for "
                           "the pull request; patch_artifact_zip = the factory-patch artifact as GitHub's artifacts API "
                           "reports it. The step that made the patch was not captured.",
           **({"artifact": {k: patch_zip.get(k) for k in ("name", "size_in_bytes", "created_at", "expires_at")}}
              if patch_zip else {})},
          outputs=outs)
    # judge (guard, scope; in regate before the S1 split) and regate (the gates)
    checker = "judge" if jobs.get("judge") else "regate"
    for job, op, prefix, actor, pr_prefix in (
            (checker, "scope.checked", STEP_SCOPE, {"kind": "guard", "id": "scope"}, "scope:"),
            (checker, "guard.checked", STEP_GUARD, {"kind": "guard", "id": "autofix_guard"}, "autofix guard"),
            ("regate", "gate.ran", STEP_GATES, {"kind": "gate", "id": " ".join(tdoc.get("gates") or []) or "unknown"},
             "gate(s)")):
        a = {"reported_by": [], "reported": {}}
        if op == "scope.checked" or (op == "gate.ran" and job != checker):
            a.update(job_attrs(job))
        st = step_attr(job, prefix)
        if st:
            a["reported_by"].append("job_step")
            a["reported"]["job_step"] = f"{st['name']}: {st['conclusion']}"
        if _line(pr_body, pr_prefix):
            a["reported_by"].append("pr_body")
            a["reported"]["pr_body"] = _line(pr_body, pr_prefix)
        if op == "gate.ran":
            # D9: the type's gates as one set (regate runs them in one gates.sh call); a set no substrate is known
            # for falls back to what the runner itself is, a GitHub-hosted host
            sub, basis = gate_substrate(" ".join(tdoc.get("gates") or []))
            a.update(gates=tdoc.get("gates") or [], substrate=sub or "host",
                     substrate_basis=basis if sub else "factory.yml regate runs on a GitHub-hosted ubuntu-24.04 runner")
        inner(job, op, actor, a, inputs=zip_in)
    # review
    rv = {"reported_by": ["record_comment"], "reported": {"record_comment": _line(body, "model cost:")}}
    inner("review", "model.request", {"kind": "reviewer", "id": "claude"}, {**job_attrs("review"), **rv})
    inner("review", "model.result", {"kind": "reviewer", "id": "claude"}, {"cost": cost, **rv})
    ra = {"reported_by": [], "reported": {}}
    if _line(pr_body, "independent review"):
        ra["reported_by"].append("pr_body")
        ra["reported"]["pr_body"] = _line(pr_body, "independent review")[:300]
        notes = _line(pr_body, "Notes from the reviewer:")
        if notes:
            ra["reported"]["reviewer_notes"] = notes[:300]
    inner("review", "review.ended", {"kind": "reviewer", "id": "claude"}, ra, inputs=zip_in)
    # propose
    pst = step_attr("propose", STEP_PROPOSE)
    pa = {**job_attrs("propose"), "reported_by": ["job_step"] if pst else [],
          "reported": {"job_step": f"{pst['name']}: {pst['conclusion']}"} if pst else {}}
    inner("propose", "scope.checked", {"kind": "guard", "id": "scope"}, pa, inputs=zip_in)
    inner("propose", "guard.checked", {"kind": "guard", "id": "autofix_guard"}, pa, inputs=zip_in)
    opened = None
    if pr:
        opened = em.emit("pr.opened", "ok", span_id=spans["propose"], parent_span_id=root,
                         actor={"kind": "bot", "id": pr.get("author") or "unknown"}, occurred_at=pr["createdAt"],
                         outputs=[{"digest": digest(pr_body), "role": "pr_body"}],
                         evidence=[pr["url"]] + job_ev("propose"),
                         attrs={"time_basis": "pr_created_at", "pr": pr["number"], "head_ref": pr["headRefName"],
                                "base_ref": pr["baseRefName"], "commits": [c["oid"] for c in pr.get("commits") or []],
                                "body_basis": "the pull request body as it reads at reconstruction"})
    # record
    rj = jobs.get("record") or {}
    ended = em.emit("run.ended", STATE_STATUS.get(state, "unknown"), span_id=spans["record"], parent_span_id=root,
                    actor={"kind": "job", "id": "record"}, occurred_at=rc["created_at"],
                    causation_id=claimed["event_id"] if claimed else None,
                    outputs=[{"digest": digest(body), "role": "record_comment"}],
                    evidence=[rc.get("html_url") or run_url] + job_ev("record"),
                    attrs={**job_attrs("record"), "time_basis": "record_comment_created_at", "state": state,
                           "cost": cost, "run_conclusion": run.get("conclusion")})
    # the human decision, after the run
    if pr and pr.get("mergedAt"):
        em.emit("human.merged", "ok", parent_span_id=root, actor={"kind": "person", "id": pr.get("mergedBy") or "unknown"},
                occurred_at=pr["mergedAt"], causation_id=opened["event_id"] if opened else None,
                inputs=[{"digest": digest(diff), "role": "pr_diff"}] if diff is not None else [],
                evidence=[pr["url"]],
                attrs={"time_basis": "pr_merged_at", "pr": pr["number"], "merge_commit": pr.get("mergeCommit")})
    elif closed:
        em.emit("human.closed", "ok", parent_span_id=root, actor={"kind": "person", "id": closed.get("actor") or "unknown"},
                occurred_at=closed["created_at"], causation_id=opened["event_id"] if opened else None,
                evidence=[pr["url"]], attrs={"time_basis": "pr_closed_event", "pr": pr["number"]})
    if not em.ok:
        raise OSError(f"could not write {out_path}")
    _ = ended
    return {"trace_id": tid, "run_id": rid, "pr": pr_no, "events": em.seq}


class Recorder:
    """Wraps a gh function and saves every response, so a test can replay the same calls offline."""

    def __init__(self, directory: str, gh_fn=None):
        self.dir, self.g, self.index = directory, gh_fn or gh_run, []
        os.makedirs(directory, exist_ok=True)

    def __call__(self, args):
        out = self.g(args)
        name = f"{len(self.index) + 1:02d}.out"
        with open(os.path.join(self.dir, name), "wb") as f:
            f.write(out)
        self.index.append({"args": list(args), "file": name})
        with open(os.path.join(self.dir, "index.json"), "w", encoding="utf-8") as f:
            json.dump(self.index, f, indent=1)
            f.write("\n")
        return out


def replay(directory: str):
    """A gh function that answers only the calls recorded in `directory` (tests: never the network)."""
    with open(os.path.join(directory, "index.json"), encoding="utf-8") as f:
        index = {json.dumps(e["args"]): e["file"] for e in json.load(f)}

    def g(args):
        key = json.dumps(list(args))
        if key not in index:
            raise RuntimeError(f"no recorded response for gh {' '.join(args[:2])}")
        with open(os.path.join(directory, index[key]), "rb") as f:
            return f.read()
    return g


# ---------------------------------------------------------------- CLI
def _pairs(items, what: str) -> list:
    out = []
    for it in items or []:
        k, sep, v = it.partition("=")
        if not sep or not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", k):
            raise ValueError(f"{what} must be NAME=VALUE: {it[:40]!r}")
        out.append((k, v))
    return out


def _actor(text: str, job: str) -> dict:
    kind, _, ident = (text or "").partition(":")
    if kind not in ACTOR_KINDS or not ident.strip():
        return {"kind": "job", "id": job}
    return {"kind": kind, "id": _cut(ident, 100)}


def _job_name(v: str) -> str:
    if not PRODUCER_RX.match(v or ""):
        raise argparse.ArgumentTypeError("not a job name")
    return v


def _job_cmd(a) -> int:
    """job-start / job-end / emit. Exit 0 whatever happens (D8); what went wrong is in the problems file."""
    path = os.path.join(a.dir or default_dir(), f"{a.job}.jsonl")
    try:
        jt = JobTrace(path, a.job, kind=a.kind)
    except Exception as e:  # noqa: BLE001
        print(f"trace: {a.job}: not recorded ({type(e).__name__})")
        return 0
    try:
        if a.cmd == "job-start":
            dest = a.copy_to or os.path.join(os.path.dirname(default_dir()), "trace-tool")
            try:
                os.makedirs(dest, exist_ok=True)
                shutil.copyfile(os.path.abspath(__file__), os.path.join(dest, "trace.py"))
            except OSError as e:
                jt.problem(f"could not keep a copy of trace.py for the later steps ({type(e).__name__})")
            ev = jt.start()
        elif a.cmd == "job-end":
            ev = jt.end(a.outcome)
        else:
            attrs = {k: _cut(v) for k, v in _pairs(a.attr, "--attr")}
            for k, f in _pairs(a.attr_file, "--attr-file"):
                try:
                    with open(f, encoding="utf-8", errors="replace") as fh:
                        attrs[k] = _cut(fh.readline())
                except OSError:
                    attrs[k] = ""
            status = a.status
            verdict = None
            for flag, fn in ((a.guard_out, guard_verdicts), (a.scope_out, scope_verdicts), (a.eval_out, eval_verdicts),
                             (a.overlap_out, overlap_verdicts)):
                if flag:
                    try:
                        with open(flag, encoding="utf-8", errors="replace") as fh:
                            text = fh.read()
                    except OSError:
                        text = ""
                    verdict = fn(text)
                    attrs.update(verdict)
            if a.outcome is not None:
                status = OUTCOME_STATUS.get(a.outcome.strip().lower(), "unknown")
                attrs["step_outcome"] = a.outcome.strip().lower() or "(none)"
            elif status is None:
                status = VERDICT_STATUS.get((verdict or {}).get("verdict"), "unknown")
            occurred = None
            if a.at_file and os.path.isfile(a.at_file):
                occurred = datetime.datetime.fromtimestamp(os.path.getmtime(a.at_file), datetime.timezone.utc) \
                    .strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                attrs["time_basis"] = "when the step's output file was last written"
            inputs = [x for x in (jt.file_digest(f, r) for r, f in _pairs(a.input, "--input")) if x]
            outputs = [x for x in (jt.store_file(f, r) for r, f in _pairs(a.output, "--output")) if x]
            if a.substrate_of is not None:
                sub, basis = gate_substrate(a.substrate_of)
                if sub is None:
                    jt.problem(basis + ": the event claims no substrate for it (D9)")
                    attrs["substrate_basis"] = basis
                else:
                    attrs.update(substrate=sub, substrate_basis=basis)
            if a.name == "gate.ran" and a.substrate_of is None:
                attrs.setdefault("substrate", "host")
            ev = jt.emit(a.name, status, actor=_actor(a.actor, a.job), inputs=inputs, outputs=outputs, attrs=attrs,
                         occurred_at=occurred)
        print(f"trace: {a.job}: " + (f"{ev['op']['name']} {ev['op']['status']}" if ev else "nothing recorded"))
    except Exception as e:  # noqa: BLE001
        jt.problem(f"{a.cmd}: {type(e).__name__}: {_cut(e, 120)}")
        print(f"trace: {a.job}: not recorded ({type(e).__name__})")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("job-start", "job-end", "emit"):
        jp = sub.add_parser(name)
        jp.add_argument("--job", required=True, type=_job_name)
        jp.add_argument("--dir", help="default: $RUNNER_TEMP/trace")
        jp.add_argument("--kind", choices=RUN_KINDS, default="factory",
                        help="heal: a run of autoheal.yml (type gate-heal, correlated by $SIG, the failure signature)")
        if name == "job-start":
            jp.add_argument("--copy-to", help="where the later steps find trace.py (default: $RUNNER_TEMP/trace-tool)")
        elif name == "job-end":
            jp.add_argument("--outcome", default="", help="the job's status (GitHub `job.status`)")
        else:
            jp.add_argument("--name", required=True, choices=EVENT_NAMES)
            jp.add_argument("--status", choices=OP_STATUSES)
            jp.add_argument("--outcome", help="a step's outcome (success|failure|cancelled|skipped), mapped to a status")
            jp.add_argument("--actor", help="KIND:ID, e.g. guard:autofix_guard (default: the job)")
            jp.add_argument("--input", action="append", help="ROLE=FILE: named by digest, not stored")
            jp.add_argument("--output", action="append", help="ROLE=FILE: stored under files/ and named by digest")
            jp.add_argument("--attr", action="append", help="NAME=VALUE (one line, cut)")
            jp.add_argument("--attr-file", action="append", help="NAME=FILE: the file's first line")
            jp.add_argument("--guard-out", help="autofix_guard.py output: each rule's verdict")
            jp.add_argument("--scope-out", help="run.py scope output: each rule's verdict")
            jp.add_argument("--eval-out", help="an evaluation fixture's --json output: each check's verdict")
            jp.add_argument("--overlap-out", help="run.py overlap output: pass or block, the pull requests and files "
                                                  "(the late overlap check, gap O3)")
            jp.add_argument("--at-file", help="the event's time is when this file was last written")
            jp.add_argument("--substrate-of", metavar="GATES",
                            help="attrs.substrate (D9) of these gates.sh gates, from GATE_SUBSTRATE, with its basis")
    vp = sub.add_parser("validate")
    vp.add_argument("--expect-producers", default="", help="comma-separated producers that must appear")
    vp.add_argument("--one-job", action="store_true",
                    help="one job's file before the merge: a judged patch may come from another job's patch.created")
    vp.add_argument("files", nargs="+")
    mp = sub.add_parser("merge")
    mp.add_argument("--out", required=True)
    mp.add_argument("files", nargs="+")
    sub.add_parser("head").add_argument("file")
    sub.add_parser("schema1").add_argument("file")
    sub.add_parser("lessons", help="which lessons each context.assembled event says the run was given (T4)"
                   ).add_argument("file")
    rp = sub.add_parser("reconstruct", help="read-only: gh api / gh pr view / gh pr diff")
    rp.add_argument("--issue", type=int, required=True)
    rp.add_argument("--repo", required=True)
    rp.add_argument("--run", type=int, help="the workflow run, when the issue had more than one")
    rp.add_argument("--out", help="write the trace here (default: print it)")
    rp.add_argument("--save-responses", help=argparse.SUPPRESS)   # capture test fixtures
    a = ap.parse_args(argv)
    if a.cmd in ("job-start", "job-end", "emit"):
        return _job_cmd(a)
    if a.cmd == "validate":
        expect = [p for p in a.expect_producers.split(",") if p]
        bad = 0
        for path in a.files:
            try:
                probs = validate(read_lines(path), expect, across=not a.one_job)
            except OSError as e:
                probs = [f"cannot read: {e}"]
            for p in probs:
                print(f"FAIL: {path}: {p}")
            bad += len(probs)
            if not probs:
                lines = read_lines(path)
                print(f"trace: {path}: {len(lines)} event(s), valid, head {head_digest(lines)}")
        return 1 if bad else 0
    if a.cmd == "merge":
        lines = merge(a.files)
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as f:
            f.write("".join(ln + "\n" for ln in lines))
        print(f"trace: {len(lines)} line(s) -> {a.out}, head {head_digest(lines)}")
        return 0
    if a.cmd == "head":
        print(head_digest(read_lines(a.file)))
        return 0
    if a.cmd == "lessons":
        for producer, ids, status in lessons_given(read_lines(a.file)):
            shown = ", ".join(ids) if ids else ("not recorded" if ids is None else "none")
            print(f"{producer}: {shown}" + ("" if status == "ok" else f" ({status})"))
        return 0
    if a.cmd == "schema1":
        for raw in read_lines(a.file):
            print(json.dumps(to_schema1(json.loads(raw)), ensure_ascii=False))
        return 0
    g = Recorder(a.save_responses) if a.save_responses else None
    out = a.out
    tmp = None
    if not out:
        fd, tmp = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        out = tmp
    try:
        info = reconstruct(a.issue, a.repo, out, run_id=a.run, gh_fn=g)
        if tmp:
            sys.stdout.write("".join(ln + "\n" for ln in read_lines(tmp)))
        else:
            print(f"trace: reconstructed run {info['run_id']} of issue #{a.issue}: {info['events']} event(s) "
                  f"-> {out}, trace {info['trace_id']}")
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: reconstruct issue #{a.issue}: {e}", file=sys.stderr)
        return 1
    finally:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
