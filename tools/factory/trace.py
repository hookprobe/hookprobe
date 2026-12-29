#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Factory trace contract (ADR 0085, step T0): the event envelope, ids, the hash chain, the validator, the merge,
the schema-1 projection, and a read-only reconstruction of a past run from GitHub's records.

    trace.py validate [--expect-producers a,b] [--deny F] FILE...
                                                         every rule of ADR 0085 D2/D5/D7/D8/D9 and the acceptance
                                                         table, and the ADR 0088 D2 decision rules (--deny: the
                                                         operator's keyword file, checked against evidence.admitted)
    trace.py merge --out F FILE...                       one trace from per-producer files, ordered, duplicates dropped
    trace.py head FILE                                   the head digest of a (merged) trace
    trace.py schema1 FILE                                the schema-1 projection of every event, one per line
    trace.py reconstruct --issue N --repo OWNER/NAME [--run ID] [--out F]
                                                         rebuild a run's trace from GitHub (gh, read-only); every hop
                                                         GitHub cannot show is marked `not_recorded`
    trace.py ci-emit --results out/ci/gate-results.json --out DIR [--workflow W --run-id N --repo R --sha S --pr N]
                                                         a `ci` run's trace (A2.2): run.claimed with the subject, one
                                                         gate.ran per gate (GATE_SUBSTRATE), run.ended; exits 0
    trace.py metal-emit --bench FILE --out DIR [same options] [--results F --log F --artifact NAME --fixture F]
                                                         a `metal` run's gate.ran from the bench's report and what
                                                         the runner knows (A2.3, phase 9: METAL_FIELDS); a field
                                                         nobody reported is `not_recorded`; exits 0
    trace.py drill-emit --log drill.log [--heal-log trace-drill.log] --out DIR [--workflow --run-id --repo --sha]
                                                         a drill run (drill.sh, trace_drill.py) as a `ci` run's trace,
                                                         producer drill: one gate.ran per scenario (drill:<name>) and
                                                         per self-test, the blobs of factory.yml / autoheal.yml; exits 0
    trace.py release-emit --sums dist-release/SHA256SUMS --dir dist-release --out DIR [--workflow --run-id --repo
                  --sha --tag]                           a `release` run's trace (A2.3): run.claimed (the commit,
                                                         attrs.tag), one artifact.built per SHA256SUMS line whose file
                                                         hashes to it, run.ended (mismatched / missing); exits 0
    trace.py release-signed --name N --sha256 H --key-id K... --signature-digest sha256:H... --login L --run-id N
                  --repo R --sha S [--tag T] --out FILE  the operator, offline, after signing: one artifact.signed
                                                         (person:<login>) in the release run's trace; signs nothing
    trace.py lineage (--commit SHA | --pr N) [--archive DIR] [--traces DIR] [--pr-body FILE] [--sessions DIR]
                  [--json]                               read-only: the chain of one change (A2.5), each link
                                                         observed, reconstructed or missing (the session link:
                                                         referenced unless --sessions holds a matching trace)
    trace.py lineage --decision adr:NNNN [--decisions DIR] [--archive DIR] [--traces DIR] [--no-git] [--json]
                                                         read-only: a decision (ADR 0088) in short, then the change
                                                         lineage of every pull request it names, one line each (at
                                                         most 200), then totals; exits 1 when no decision trace
    trace.py session-ref --session-dir .claude/cortex/sessions (--latest | --trace-id T)
                                                         the `Session trace: session:<id> sha256:<head>` line of a
                                                         local session trace (A2.4), for a pull request body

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
    "pr.updated",   # ADR 0084 A3: a repair pushed to an existing pull request
    # VAE v1 M7: a person's approval of a pull request, bound to the commit the review was given on
    "human.approved",
    "budget.checked", "lesson.proposed", "trace.incomplete",
    "artifact.built", "artifact.signed",
    # A2.4 (D12 option a): an operator's Claude Code session, recorded on the operator's machine only
    "session.started", "session.changed", "session.ended",
    # ADR 0088 D1: decision provenance (how a decision was made), all with attrs.decision_id and attrs.provenance
    "decision.opened", "alternative.proposed", "evidence.admitted", "experiment.completed", "objection.raised",
    "decision.revised", "decision.accepted", "decision.rejected", "decision.superseded",
)
OP_STATUSES = ("started", "ok", "failed", "blocked", "skipped", "unknown", "not_recorded")
ACTOR_KINDS = ("job", "agent", "reviewer", "guard", "gate", "person", "bot")
RUN_KINDS = ("factory", "heal", "ci", "metal", "release", "decision", "session")
JOB_KINDS = ("factory", "heal")   # the kinds a factory.yml / autoheal.yml job (JobTrace) is
JOB_RUN_KINDS = JOB_KINDS         # the same: the kinds a workflow job emits (job-start / emit / job-end)
CREDENTIAL_SCOPES = ("api_key", "gateway", "subscription_token")
COST_STATUSES = ("measured", "estimated", "free_unmetered", "unreported")
COST_FIELDS = ("provider_reported", "client_estimated", "billed", "status")
SUBSTRATES = ("host", "qemu", "metal")
# A2.3 with phase 9 (M5, docs/factory/metal-provenance.md): what a metal result must state about where it ran. Every
# key is present on a metal gate.ran; a value nobody reported is `not_recorded`, never a guess. `metal_substrate` is
# the bench's own name for it ("metal:cm5"); attrs.substrate stays the D9 class (`metal`). `hardware_id` is never a
# serial number or MAC in clear: the bench's identifier, hashed with a repository salt and cut (hardware_id()).
METAL_FIELDS = ("device", "board_revision", "firmware", "image_digest", "kernel_commit", "fixture", "operator",
                "started_at", "ended_at", "raw_evidence", "metal_substrate", "hardware_id")
METAL_TEXT_FIELDS = ("device", "board_revision", "firmware")
METAL_TEXT_CAP = 100
# What the runner of metal.yml knows without a kernel change (metal-emit --results/--log/--fixture); the rest only
# the bench can say. `operator` is never the runner's: who dispatched or approved a job is not who ran the bench.
METAL_RUNNER_FIELDS = ("kernel_commit", "started_at", "ended_at", "raw_evidence", "fixture")
METAL_SUBSTRATE_RX = re.compile(r"^metal:(?!.*qemu)[a-z0-9][a-z0-9._-]{0,31}$")
HARDWARE_ID_RX = re.compile(r"^hwid:[0-9a-f]{16}$")
HARDWARE_ID_KEYS = ("serial", "board_serial", "device_serial", "mac", "mac_address")   # bench keys, hashed only
MAC_RX = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}(?![0-9a-f])")
SERIAL_LIKE_RX = re.compile(r"(?i)^(0x)?([0-9a-f]{8}|[0-9a-f]{16})$")   # a Raspberry Pi serial's shape
FIXTURE_FIELDS = ("name", "version")
RAW_EVIDENCE_FIELDS = ("digest", "path", "artifact")
QEMU_RX = re.compile(r"(?i)qemu")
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
CREDENTIAL_ENV = ("ANTHROPIC_API_KEY", "FACTORY_GATEWAY_TOKEN", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")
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
# A2.1: a pull request run is `change:<pr>`, a push run `commit:<full sha>` (ci, metal and release runs).
CHANGE_RX = re.compile(r"^(change:[1-9][0-9]{0,8}|commit:[0-9a-f]{40})$")
# A2.4: a session is `session:<16 hex>`, the first 16 hex of sha256("hookprobe-session:" + Claude Code's session id)
# (.claude/hooks/session_trace.py): the raw session id never leaves the hook.
SESSION_CORR_RX = re.compile(r"^session:[0-9a-f]{16}$")
DECISION_ID_RX = re.compile(r"^(adr:[0-9]{4}(/[A-Za-z0-9][A-Za-z0-9.-]{0,15})?|decision:[0-9]+)$")
CORRELATION_RX = {"factory": re.compile(r"^issue:[0-9]+$"), "heal": re.compile(r"^signature:\S+$"),
                  "ci": CHANGE_RX, "metal": CHANGE_RX, "release": CHANGE_RX, "decision": DECISION_ID_RX,
                  "session": SESSION_CORR_RX}
CORRELATION_FORM = {"factory": "issue:<n>", "heal": "signature:<s>", "ci": "change:<pr> or commit:<sha>",
                    "metal": "change:<pr> or commit:<sha>", "release": "change:<pr> or commit:<sha>",
                    "decision": "adr:<NNNN>, adr:<NNNN>/<amendment> or decision:<issue>", "session": "session:<16 hex>"}
# A2.1 the join key: attrs.subject of run.claimed, {commits: [full sha, at most SUBJECT_MAX], pr: int >= 1 | null}.
# Optional on a factory or heal run, required on the kinds A2 added (their run.claimed says what they are about).
SUBJECT_FIELDS = ("commits", "pr")
SUBJECT_MAX = 50
SHA_RX = re.compile(r"^[0-9a-f]{40}$")
SUBJECT_REQUIRED_KINDS = ("ci", "metal", "release")
# A2.2/A2.3, D9: a gate.ran whose gate is in no substrate map states that instead of a substrate claim.
SUBSTRATE_UNCLAIMED = "substrate_unclaimed"
# A2.3: the release events. artifact.built: what was built; artifact.signed: the operator's signing (Red), recorded,
# never performed, by this tool. Both name the artifact by its sha256.
ARTIFACT_BUILT_FIELDS = ("name", "sha256", "size")
ARTIFACT_SIGNED_FIELDS = ("name", "sha256", "key_ids", "signatures")
HEX64_RX = re.compile(r"^[0-9a-f]{64}$")
# VAE v1 M7: human.approved names the pull request, the review and the commit it approved (the review's commit_id);
# a human.merged that states an approval states both: the newest approval's commit (or null: none) and whether it is
# the head commit that was merged (null when there was no approval).
APPROVED_FIELDS = ("pr", "review_id", "commit")
MERGED_APPROVAL_FIELDS = ("approved_commit", "approved_matches_head")
# ADR 0085 A4 (a single operator's binding): a human.merged may also state the required checks on the merged head
# ({job: conclusion}, or null when the head is not known) and merged_head_verified (true only when every one
# concluded success on exactly that head before the merge; false otherwise; null exactly when head_checks is).
MERGED_CHECK_FIELDS = ("head_checks", "merged_head_verified")
HEAD_CHECKS_MAX = 8
CHECK_NAME_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
CHECK_CONCLUSION_RX = re.compile(r"^[a-z_]{1,32}$")
# A2.4: the session events. What they may hold is closed: ids, shas, paths, pull request numbers, counts (times are
# the envelope's). Never a prompt, the conversation, tool output, a command line, a diff or file contents.
SESSION_EVENTS = ("session.started", "session.changed", "session.ended")
SESSION_ATTRS = {"session.started": ("session", "repository"),
                 "session.changed": ("commit", "paths", "paths_count", "pr"),
                 "session.ended": ("commits", "prs")}
SESSION_PATHS_MAX = 200
SESSION_PATH_CAP = 400
REPO_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")
LOGIN_RX = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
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

# ADR 0088 D1/D2: decision provenance. A recommendation is never a decision: only a person's own act (the merge of
# the pull request that changed the status line, or an APPROVED review) accepts, rejects or supersedes.
DECISION_EVENTS = ("decision.opened", "alternative.proposed", "evidence.admitted", "experiment.completed",
                   "objection.raised", "decision.revised", "decision.accepted", "decision.rejected",
                   "decision.superseded")
GOVERNANCE_EVENTS = ("decision.accepted", "decision.rejected", "decision.superseded")
PROVENANCES = ("observed", "reconstructed", "inferred")
INFERABLE = ("alternative.proposed", "objection.raised")   # read from prose; always shown as such
BY_ACT_KINDS = ("merge", "review")
BY_ACT_REQUIRED = ("kind", "pr", "by")
BY_ACT_OPTIONAL = ("commit", "github_merge_commit", "review", "state", "merged_at")
# A person's login: no `[bot]` suffix, no leading or trailing hyphen (GitHub's rules, at most 39 characters).
PERSON_LOGIN_RX = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
# Where a reconstructed event came from: a commit, a pull request, a review, or a trace.
SOURCE_RX = re.compile(r"^(commit:[0-9a-f]{40}|pr:[0-9]+|review:[A-Za-z0-9_=-]{1,100}|trace:trc_[0-9a-f]{32})$")


def gate_substrate(gates) -> tuple:
    """(substrate, basis) of one gate or a space-separated set (the strongest wins: a set with a QEMU gate is qemu
    evidence), or (None, why) when a gate is not in GATE_SUBSTRATE: then nothing is claimed for it (D9)."""
    names = str(gates or "").split()
    if not names or any(g not in GATE_SUBSTRATE for g in names):
        return None, f"no substrate is known for gate(s) {_cut(gates, 60)!r}"
    sub = max((GATE_SUBSTRATE[g][0] for g in names), key=_SUBSTRATE_ORDER.index)
    return sub, "; ".join(GATE_SUBSTRATE[g][1] for g in names)

SUMMARY_CAP = 200      # the schema-1 caps (the lifecycle line; lessons.py events and heal.py keep to them)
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


def subject_problems(where: str, subj) -> list:
    """A2.1: the shape of a run's subject. Every commit a full 40-hex sha, at most SUBJECT_MAX of them, no repeats;
    pr a positive integer or null; and it names at least one commit or a pull request."""
    out = _keys(where, subj, SUBJECT_FIELDS)
    if out:
        return out
    c, pr = subj["commits"], subj["pr"]
    if not isinstance(c, list):
        out.append(f"{where}.commits: must be a list")
    else:
        if len(c) > SUBJECT_MAX:
            out.append(f"{where}.commits: {len(c)} commits, at most {SUBJECT_MAX}")
        if not all(isinstance(x, str) and SHA_RX.match(x) for x in c):
            out.append(f"{where}.commits: every commit must be a full sha (40 lower-case hex)")
        elif len(set(c)) != len(c):
            out.append(f"{where}.commits: a commit is named twice")
    if pr is not None and (not _is_int(pr) or pr < 1):
        out.append(f"{where}.pr: must be a positive integer or null")
    if not out and not c and pr is None:
        out.append(f"{where}: names no commit and no pull request")
    return out


def _subject_matches(where: str, corr, subj) -> list:
    """A change:<pr> / commit:<sha> correlation names what the subject says."""
    if not isinstance(corr, str):
        return []
    if corr.startswith("change:") and subj["pr"] != int(corr.split(":", 1)[1]):
        return [f"{where}: correlation_id {corr} but attrs.subject.pr is {subj['pr']}"]
    if corr.startswith("commit:") and corr.split(":", 1)[1] not in subj["commits"]:
        return [f"{where}: correlation_id {corr[:19]}… names a commit attrs.subject.commits does not hold"]
    return []


def _artifact_built(where: str, attrs: dict) -> list:
    miss = [k for k in ARTIFACT_BUILT_FIELDS if k not in attrs]
    if miss:
        return [f"{where}: artifact.built without attrs.{', attrs.'.join(miss)} (A2.3)"]
    out = []
    if not isinstance(attrs["name"], str) or not attrs["name"].strip():
        out.append(f"{where}.attrs.name: must be a non-empty string")
    if not isinstance(attrs["sha256"], str) or not HEX64_RX.match(attrs["sha256"]):
        out.append(f"{where}.attrs.sha256: must be 64 lower-case hex")
    if not _is_int(attrs["size"]) or attrs["size"] < 0:
        out.append(f"{where}.attrs.size: must be an integer >= 0 (bytes)")
    return out


def _artifact_signed(where: str, attrs: dict, actor: dict) -> list:
    out = []
    if actor.get("kind") != "person" or not LOGIN_RX.match(str(actor.get("id") or "")):
        out.append(f"{where}: artifact.signed must have a person as its actor (person:<login>): signing is the "
                   "operator's act (A2.3)")
    miss = [k for k in ARTIFACT_SIGNED_FIELDS if k not in attrs]
    if miss:
        return out + [f"{where}: artifact.signed without attrs.{', attrs.'.join(miss)} (A2.3)"]
    if not isinstance(attrs["name"], str) or not attrs["name"].strip():
        out.append(f"{where}.attrs.name: must be a non-empty string")
    if not isinstance(attrs["sha256"], str) or not HEX64_RX.match(attrs["sha256"]):
        out.append(f"{where}.attrs.sha256: must be 64 lower-case hex (the signed artifact)")
    k = attrs["key_ids"]
    if not isinstance(k, list) or not k or not all(isinstance(x, str) and x.strip() for x in k):
        out.append(f"{where}.attrs.key_ids: must be a non-empty list of key ids")
    sg = attrs["signatures"]
    if not isinstance(sg, list) or not sg or not all(isinstance(x, str) and DIGEST_RX.match(x) for x in sg):
        out.append(f"{where}.attrs.signatures: must be a non-empty list of sha256:<64 hex> signature digests")
    return out


def _human_approved(where: str, attrs: dict, actor: dict) -> list:
    out = []
    if actor.get("kind") not in ("person", "bot"):
        out.append(f"{where}: human.approved must have the reviewer as its actor (person:<login>, or bot:<login>)")
    miss = [k for k in APPROVED_FIELDS if k not in attrs]
    if miss:
        return out + [f"{where}: human.approved without attrs.{', attrs.'.join(miss)} (VAE v1 M7)"]
    for k in ("pr", "review_id"):
        if not _is_int(attrs[k]) or attrs[k] <= 0:
            out.append(f"{where}.attrs.{k}: must be a positive integer")
    if not isinstance(attrs["commit"], str) or not SHA_RX.match(attrs["commit"]):
        out.append(f"{where}.attrs.commit: must be the 40-hex commit the review was given on")
    return out


def _merged_checks(where: str, attrs: dict) -> list:
    """ADR 0085 A4: optional on human.merged (a merge archived before A4 has neither), both or none."""
    have = [k for k in MERGED_CHECK_FIELDS if k in attrs]
    if not have:
        return []
    if len(have) != len(MERGED_CHECK_FIELDS):
        return [f"{where}: human.merged states attrs.head_checks and attrs.merged_head_verified together"]
    c, v = attrs["head_checks"], attrs["merged_head_verified"]
    if c is None:
        return [] if v is None else [f"{where}: attrs.merged_head_verified is null exactly when attrs.head_checks is"]
    if not isinstance(c, dict) or not c or len(c) > HEAD_CHECKS_MAX or not all(
            isinstance(k, str) and CHECK_NAME_RX.match(k) and isinstance(x, str) and CHECK_CONCLUSION_RX.match(x)
            for k, x in c.items()):
        return [f"{where}.attrs.head_checks: must be null or 1..{HEAD_CHECKS_MAX} check names, each with its "
                "conclusion"]
    if not isinstance(v, bool):
        return [f"{where}.attrs.merged_head_verified: must be true or false when attrs.head_checks is stated"]
    if v != all(x == "success" for x in c.values()):
        return [f"{where}: attrs.merged_head_verified is {str(v).lower()}, but the head checks say otherwise"]
    if v and attrs.get("head_commit") is None:
        return [f"{where}: attrs.merged_head_verified is true without attrs.head_commit"]
    return []


def _human_merged(where: str, attrs: dict) -> list:
    """VAE v1 M7: optional on human.merged (a merge archived before M7 has neither), both or none."""
    have = [k for k in MERGED_APPROVAL_FIELDS if k in attrs]
    if not have:
        return _merged_checks(where, attrs)
    if len(have) != len(MERGED_APPROVAL_FIELDS):
        return [f"{where}: human.merged states attrs.approved_commit and attrs.approved_matches_head together"]
    out = []
    c, m = attrs["approved_commit"], attrs["approved_matches_head"]
    if c is not None and not (isinstance(c, str) and SHA_RX.match(c)):
        out.append(f"{where}.attrs.approved_commit: must be a 40-hex commit or null")
    if m is not None and not isinstance(m, bool):
        out.append(f"{where}.attrs.approved_matches_head: must be true, false or null")
    if (c is None) != (m is None):
        out.append(f"{where}: attrs.approved_matches_head is null exactly when attrs.approved_commit is (no approval)")
    h = attrs.get("head_commit")
    if h is not None and not (isinstance(h, str) and SHA_RX.match(h)):
        out.append(f"{where}.attrs.head_commit: must be a 40-hex commit or null")
    elif m is True and h is not None and c != h:
        out.append(f"{where}: attrs.approved_matches_head is true, but the approved commit is not attrs.head_commit")
    elif m is False and h is not None and c == h:
        out.append(f"{where}: attrs.approved_matches_head is false, but the approved commit is attrs.head_commit")
    return out + _merged_checks(where, attrs)


def _session_event(where: str, name: str, run: dict, attrs: dict) -> list:
    """A2.4: a session run holds only session events, each with its closed set of attrs."""
    if run["kind"] != "session":
        return [f"{where}: {name} belongs to a run of kind session (A2.4)"] if name in SESSION_EVENTS else []
    if name not in SESSION_EVENTS:
        return [f"{where}: a session run holds only {', '.join(SESSION_EVENTS)} (A2.4)"]
    extra = sorted(set(attrs) - set(SESSION_ATTRS[name]))
    if extra:
        return [f"{where}: {name} may hold only attrs.{', attrs.'.join(SESSION_ATTRS[name])}; not "
                f"{', '.join(extra)} (A2.4: never the conversation, prompts, tool output or file contents)"]
    out = []
    if name == "session.started":
        if attrs.get("session") != run["correlation_id"].split(":", 1)[1]:
            out.append(f"{where}: session.started attrs.session must be the id of correlation_id")
        rp = attrs.get("repository")
        if not (isinstance(rp, str) and (rp == NOT_RECORDED or REPO_RX.match(rp))):
            out.append(f"{where}: session.started attrs.repository must be OWNER/NAME or {NOT_RECORDED}")
    elif name == "session.changed":
        has_c, has_p = "commit" in attrs, "pr" in attrs
        if has_c == has_p:
            out.append(f"{where}: session.changed names one commit (attrs.commit) or one pull request (attrs.pr)")
        elif has_c:
            if not isinstance(attrs["commit"], str) or not SHA_RX.match(attrs["commit"]):
                out.append(f"{where}.attrs.commit: must be a full sha (40 lower-case hex)")
            ps, n = attrs.get("paths"), attrs.get("paths_count")
            if not isinstance(ps, list) or len(ps) > SESSION_PATHS_MAX or not all(
                    isinstance(x, str) and 0 < len(x) <= SESSION_PATH_CAP for x in ps):
                out.append(f"{where}.attrs.paths: must be a list of at most {SESSION_PATHS_MAX} paths")
            elif not _is_int(n) or n < len(ps):
                out.append(f"{where}.attrs.paths_count: must be an integer >= the number of paths listed")
        else:
            if "paths" in attrs or "paths_count" in attrs:
                out.append(f"{where}: session.changed of a pull request names no paths")
            if not _is_int(attrs["pr"]) or attrs["pr"] < 1:
                out.append(f"{where}.attrs.pr: must be a positive integer")
    else:
        for k in SESSION_ATTRS[name]:
            if not _is_int(attrs.get(k)) or attrs[k] < 0:
                out.append(f"{where}.attrs.{k}: must be an integer >= 0")
    return out


def load_deny(path: str) -> list:
    """ADR 0088 D2: the operator's deny-list of confidential topics, keywords only, one per line (`#` comments).
    Where it lives is an open operator item: it is passed in, never committed with the tools."""
    with open(path, encoding="utf-8") as f:
        words = [ln.split("#", 1)[0].strip() for ln in f]
    return [w for w in words if w]


def denied(text, deny) -> list:
    """The deny-list keywords `text` matches (case-insensitive, whole words)."""
    t = str(text or "")
    return [w for w in deny or () if re.search(r"(?<![A-Za-z0-9])" + re.escape(w) + r"(?![A-Za-z0-9])", t, re.I)]


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


def _by_act(where: str, act, actor_id) -> list:
    """D2: a governance event names the person's own act, and the act is that person's."""
    if not isinstance(act, dict):
        return [f"{where}: without attrs.by_act, the person's own act (a merge or an APPROVED review) (ADR 0088 D2)"]
    out = _keys(f"{where}.attrs.by_act", act, BY_ACT_REQUIRED, BY_ACT_OPTIONAL)
    kind = act.get("kind")
    if "merged_at" in act and not (isinstance(act["merged_at"], str) and UTC_RX.match(act["merged_at"])):
        out.append(f"{where}.attrs.by_act.merged_at: must be RFC 3339 UTC (…Z)")
    if kind not in BY_ACT_KINDS:
        out.append(f"{where}.attrs.by_act.kind: must be one of {', '.join(BY_ACT_KINDS)}")
    if not _is_int(act.get("pr")) or act["pr"] < 1:
        out.append(f"{where}.attrs.by_act.pr: must be the pull request number")
    if kind == "merge" and not (isinstance(act.get("commit"), str) and SHA_RX.match(act["commit"])):
        out.append(f"{where}.attrs.by_act.commit: a merge act names its commit (40 hex)")
    if "github_merge_commit" in act and not (isinstance(act["github_merge_commit"], str)
                                             and SHA_RX.match(act["github_merge_commit"])):
        out.append(f"{where}.attrs.by_act.github_merge_commit: must be 40 hex")
    if kind == "review" and not (isinstance(act.get("review"), str) and act["review"]):
        out.append(f"{where}.attrs.by_act.review: a review act names the review id")
    if kind == "review" and act.get("state") != "APPROVED":
        out.append(f"{where}.attrs.by_act.state: a review act must be an APPROVED review")
    if act.get("by") != actor_id:
        out.append(f"{where}: attrs.by_act.by ({act.get('by')!r}) is not the actor ({actor_id!r}): "
                   "the act does not resolve to that person (ADR 0088 D2)")
    return out


def decision_problems(ev, where: str, deny=None) -> list:
    """ADR 0088 D1/D2, for an event already valid as an envelope."""
    name, r, a = ev["op"]["name"], ev["run"], ev["actor"]
    attrs = ev.get("attrs") or {}
    out = []
    prov = attrs.get("provenance")
    if "provenance" in attrs and prov not in PROVENANCES:
        out.append(f"{where}.attrs.provenance: must be one of {', '.join(PROVENANCES)}")
    if prov == "reconstructed" and not (isinstance(attrs.get("source"), str) and SOURCE_RX.match(attrs["source"])):
        out.append(f"{where}: provenance reconstructed without attrs.source (commit:<sha>, pr:<n>, review:<id> "
                   "or trace:<id>) (ADR 0088 D2)")
    if prov == "observed" and ev["producer"] == "reconstruct":
        out.append(f"{where}: a reconstruction marks an event observed (ADR 0088 D4)")
    if "revision" in attrs and not (isinstance(attrs["revision"], str) and SHA_RX.match(attrs["revision"])):
        out.append(f"{where}.attrs.revision: must be the ADR file's git blob id (40 hex)")
    if name not in DECISION_EVENTS:
        return out
    if r["kind"] != "decision":
        out.append(f"{where}: {name} outside a decision run (run.kind decision)")
    did = attrs.get("decision_id")
    if not (isinstance(did, str) and DECISION_ID_RX.match(did)):
        out.append(f"{where}: {name} without attrs.decision_id ({CORRELATION_FORM['decision']}) (ADR 0088 D1)")
    elif r["kind"] == "decision" and did != r["correlation_id"] and not did.startswith(r["correlation_id"] + "/"):
        out.append(f"{where}: attrs.decision_id {did} is not this run's decision {r['correlation_id']}")
    if prov is None:
        out.append(f"{where}: {name} without attrs.provenance (observed, reconstructed or inferred) (ADR 0088 D2)")
    elif prov == "inferred" and name not in INFERABLE:
        out.append(f"{where}: provenance inferred is allowed only for {' and '.join(INFERABLE)} (ADR 0088 D2)")
    if name in GOVERNANCE_EVENTS:
        if a["kind"] != "person" or not (isinstance(a["id"], str) and PERSON_LOGIN_RX.match(a["id"])):
            out.append(f"{where}: {name} needs a person's login as its actor; no agent, bot, job or workflow can "
                       "accept, reject or supersede (ADR 0088 D2)")
        else:
            out += _by_act(where, attrs.get("by_act"), a["id"])
    if name == "evidence.admitted" and deny:
        hits = sorted({w for t in list(_strings(attrs)) + list(ev.get("evidence") or ()) for w in denied(t, deny)})
        if hits:
            out.append(f"{where}: evidence.admitted matches the deny-list ({len(hits)} keyword(s)); such evidence "
                       "enters only by digest and a neutral label (ADR 0088 D2)")
    return out


def event_problems(ev, where: str = "event", deny=None) -> list:
    """Every reason one event (already parsed) is not a valid v1 envelope. Rules within one event only. `deny`:
    the ADR 0088 deny-list keywords (load_deny), checked against evidence.admitted."""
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
            p.append(f"{where}.run.correlation_id: must be {CORRELATION_FORM[r['kind']]}")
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
    out += decision_problems(ev, where, deny)
    if "cost" in attrs:
        out += _cost(f"{where}.attrs", attrs["cost"])
    if "substrate" in attrs:
        if attrs["substrate"] not in SUBSTRATES:
            out.append(f"{where}.attrs.substrate: must be one of {', '.join(SUBSTRATES)}")
        elif attrs["substrate"] == "metal":
            out += metal_field_problems(where, attrs)
    out += qemu_not_metal(where, name, r, a, attrs)
    if "subject" in attrs:
        out += subject_problems(f"{where}.attrs.subject", attrs["subject"])
        if name != "run.claimed":
            out.append(f"{where}: attrs.subject belongs on run.claimed only (A2.1)")
        elif not out:
            out += _subject_matches(where, r["correlation_id"], attrs["subject"])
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
        if not (isinstance(attrs.get(SUBSTRATE_UNCLAIMED), str) and attrs[SUBSTRATE_UNCLAIMED].strip()):
            out.append(f"{where}: gate.ran without attrs.substrate (D9)")
    if "substrate" in attrs and SUBSTRATE_UNCLAIMED in attrs:
        out.append(f"{where}: attrs.substrate and attrs.{SUBSTRATE_UNCLAIMED} together: a claim or none")
    if name == "run.claimed" and r["kind"] in SUBJECT_REQUIRED_KINDS and "subject" not in attrs:
        out.append(f"{where}: run.claimed of a {r['kind']} run without attrs.subject (A2.1)")
    out += _session_event(where, name, r, attrs)
    if name == "artifact.built":
        out += _artifact_built(where, attrs)
    if name == "artifact.signed":
        out += _artifact_signed(where, attrs, a)
    if name == "human.approved":
        out += _human_approved(where, attrs, a)
    if name == "human.merged":
        out += _human_merged(where, attrs)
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
    if name in JUDGES_PATCH and not any(i["role"] == PATCH_ROLE for i in ev["inputs"]) \
            and not (name == "gate.ran" and r["kind"] not in JOB_KINDS):   # A2: a ci/metal gate judges a commit
        out.append(f"{where}: lineage: {name} names no patch digest (an input with role `{PATCH_ROLE}`)")
    return out


def metal_field_problems(where: str, attrs: dict) -> list:
    """A2.3 with phase 9 (M5): every METAL_FIELDS key present; each value of its form or `not_recorded`; times in
    order; no serial number or MAC in clear; attrs.not_recorded, when given, names exactly the unrecorded keys."""
    out = []
    miss = [k for k in METAL_FIELDS if k not in attrs or attrs[k] in (None, "")]
    if miss:
        return [f"{where}: substrate metal without {', '.join(miss)} (D9; `{NOT_RECORDED}` when nobody reported it)"]

    def bad(k, form):
        out.append(f"{where}.attrs.{k}: must be {form} or `{NOT_RECORDED}`")

    for k in METAL_TEXT_FIELDS:
        v = attrs[k]
        if not isinstance(v, str) or len(v) > METAL_TEXT_CAP or "\n" in v:
            bad(k, f"a one-line string of at most {METAL_TEXT_CAP} characters")
        elif v != NOT_RECORDED and MAC_RX.search(v):
            out.append(f"{where}.attrs.{k}: holds a MAC address in clear (record hardware_id instead)")
    if isinstance(attrs["device"], str) and SERIAL_LIKE_RX.match(attrs["device"]):
        out.append(f"{where}.attrs.device: looks like a serial number in clear (record hardware_id instead)")
    nr = lambda k: attrs[k] == NOT_RECORDED   # noqa: E731
    if not nr("image_digest") and not (isinstance(attrs["image_digest"], str)
                                  and DIGEST_RX.match(attrs["image_digest"])):
        bad("image_digest", "sha256:<64 hex>")
    if not nr("kernel_commit") and not (isinstance(attrs["kernel_commit"], str)
                                  and SHA_RX.match(attrs["kernel_commit"])):
        bad("kernel_commit", "a full commit id (40 hex)")
    if not nr("operator"):
        op = attrs["operator"]
        if not (isinstance(op, str) and op.startswith("person:") and PERSON_LOGIN_RX.match(op[len("person:"):])):
            bad("operator", "person:<login> (a person, never inferred)")
    if not nr("metal_substrate") and not (isinstance(attrs["metal_substrate"], str)
                                          and METAL_SUBSTRATE_RX.match(attrs["metal_substrate"])):
        bad("metal_substrate", "metal:<board> (never qemu)")
    if not nr("hardware_id") and not (isinstance(attrs["hardware_id"], str)
                                      and HARDWARE_ID_RX.match(attrs["hardware_id"])):
        bad("hardware_id", "hwid:<16 hex> (a salted hash, never the identifier)")
    if not nr("fixture"):
        f = attrs["fixture"]
        if not (isinstance(f, dict) and set(f) == set(FIXTURE_FIELDS)
                and all(isinstance(f[x], str) and f[x].strip() and len(f[x]) <= 200 and "\n" not in f[x]
                        for x in FIXTURE_FIELDS)):
            bad("fixture", "{name, version}, two one-line strings")
    if not nr("raw_evidence"):
        e = attrs["raw_evidence"]
        if not (isinstance(e, dict) and set(e) <= set(RAW_EVIDENCE_FIELDS) and isinstance(e.get("digest"), str)
                and DIGEST_RX.match(e["digest"]) and ({"path", "artifact"} & set(e))
                and all(isinstance(e[x], str) and e[x].strip() and len(e[x]) <= 200 and "\n" not in e[x]
                        for x in ("path", "artifact") if x in e)):
            bad("raw_evidence", "{digest: sha256:<64 hex>, path and/or artifact}")
    times = {}
    for k in ("started_at", "ended_at"):
        v = attrs[k]
        if nr(k):
            continue
        try:
            if not (isinstance(v, str) and UTC_RX.match(v)):
                raise ValueError
            times[k] = _when(v)
        except ValueError:
            bad(k, "an ISO 8601 UTC time (…Z)")
    if len(times) == 2 and times["ended_at"] < times["started_at"]:
        out.append(f"{where}.attrs.ended_at: before started_at")
    if "not_recorded" in attrs:
        listed = attrs["not_recorded"]
        want = sorted(k for k in METAL_FIELDS if attrs[k] == NOT_RECORDED)
        if not isinstance(listed, list) or sorted(map(str, listed)) != want:
            out.append(f"{where}.attrs.not_recorded: must list exactly the fields recorded as `{NOT_RECORDED}` "
                       f"({', '.join(want) or 'none'})")
    return out


def qemu_not_metal(where: str, name, r: dict, a: dict, attrs: dict) -> list:
    """Phase 9 (M5): a QEMU result is never shown as metal. A metal run holds no gate.ran on substrate qemu, and no
    gate.ran whose actor names QEMU; a metal claim anywhere never names QEMU as its device or bench substrate."""
    out = []
    if name != "gate.ran":
        return out
    qemu_actor = bool(QEMU_RX.search(str(a.get("id") or "")))
    if r.get("kind") == "metal":
        if attrs.get("substrate") == "qemu":
            out.append(f"{where}: a gate.ran on substrate qemu inside a metal run (a QEMU result is never metal)")
        if qemu_actor:
            out.append(f"{where}: a metal run's gate.ran by a QEMU actor ({_cut(a.get('id'), 40)!r}): QEMU is never "
                       "metal")
    if attrs.get("substrate") == "metal" and r.get("kind") != "metal" and qemu_actor:
        out.append(f"{where}: substrate metal claimed by a QEMU actor ({_cut(a.get('id'), 40)!r})")
    if attrs.get("substrate") == "metal" and any(QEMU_RX.search(str(attrs.get(k) or ""))
                                                 for k in ("metal_substrate", "device", "board_revision")):
        out.append(f"{where}: substrate metal whose device or bench substrate names QEMU: a QEMU result is never metal")
    return out


def hardware_id(value, repository: str) -> str:
    """The only form a hardware identifier (a serial number, a MAC) is recorded in: `hwid:` and the first 16 hex of
    sha256("hookprobe-hardware-id:" + repository + ":" + the normalised value). It tells two boards apart and lets
    whoever already holds the identifier check it; it does not hide a low-entropy identifier from someone who can
    enumerate candidates (the salt is public). See docs/factory/metal-provenance.md."""
    v = str(value).strip().lower()
    if MAC_RX.fullmatch(v):
        v = v.replace("-", ":")
    v = v[2:] if v.startswith("0x") else v
    return "hwid:" + hashlib.sha256(f"hookprobe-hardware-id:{repository}:{v}".encode()).hexdigest()[:16]


def metal_brief(attrs: dict) -> dict:
    """The short form of a metal result's provenance, for lineage and view.py: substrate, board/revision, firmware,
    image digest (short), kernel commit (short), fixture, operator, times, raw evidence; `gaps` lists the fields
    recorded as not_recorded (or absent), drawn as gaps, never filled in."""
    attrs = attrs if isinstance(attrs, dict) else {}

    def val(k):
        v = attrs.get(k)
        return None if v in (None, "", NOT_RECORDED) else v

    img, kc, fx, ev = val("image_digest"), val("kernel_commit"), val("fixture"), val("raw_evidence")
    board = val("device")
    rev = val("board_revision")
    return {
        "substrate": val("metal_substrate"),
        "board": board, "board_revision": rev, "firmware": val("firmware"),
        "image": (img[:7 + 12] if isinstance(img, str) else None), "image_digest": img,
        "kernel": (kc[:9] if isinstance(kc, str) else None), "kernel_commit": kc,
        "fixture": (f"{fx.get('name')}@{str(fx.get('version'))[:12]}" if isinstance(fx, dict) else None),
        "operator": val("operator"), "started_at": val("started_at"), "ended_at": val("ended_at"),
        "raw_evidence": (f"{ev.get('artifact') or ''}{':' if ev.get('artifact') and ev.get('path') else ''}"
                         f"{ev.get('path') or ''} {str(ev.get('digest'))[:19]}" if isinstance(ev, dict) else None),
        "hardware_id": val("hardware_id"),
        "gaps": [k for k in METAL_FIELDS if val(k) is None],
    }


def metal_brief_text(b: dict) -> str:
    """One line: `cm5-bench-1 (metal:cm5) rev 1.0, firmware F, image sha256:…, kernel abc123def; not recorded: …`."""
    nr = "not recorded"
    parts = [f"{b.get('board') or 'board ' + nr} ({b.get('substrate') or 'substrate ' + nr}) "
             f"rev {b.get('board_revision') or nr}",
             f"firmware {b.get('firmware') or nr}", f"image {b['image'] + '…' if b.get('image') else nr}",
             f"kernel {b.get('kernel') or nr}"]
    gaps = b.get("gaps") or []
    return ", ".join(parts) + (f"; not recorded: {', '.join(gaps)}" if gaps else "; every field recorded")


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


def validate(lines, expected_producers=None, across=True, deny=None) -> list:
    """Every problem with a trace file (one producer's, or a merged one). Empty list = valid. Problems that say a
    trace is incomplete start with `incomplete:` (D8: a missing producer is flagged, never silently accepted).
    `across` False skips the one rule that needs other producers' events (a judged patch was produced by some
    patch.created): for checking one job's file before the merge.
    The answer depends on the arguments alone, and a report asks for the same archived files several times over: the
    same content is checked once per process."""
    lines = [ln.decode("utf-8", errors="replace") if isinstance(ln, bytes) else ln for ln in lines]
    h = hashlib.sha256()
    for part in [repr((tuple(expected_producers or ()), bool(across), tuple(deny or ()))), *lines]:
        b = part.encode("utf-8", "surrogatepass")
        h.update(len(b).to_bytes(8, "big") + b)
    key = h.digest()
    if key not in _CHECKED:
        _CHECKED[key] = tuple(_validate(lines, expected_producers, across, deny))
    return list(_CHECKED[key])


_CHECKED = {}      # validate(): digest of the arguments -> the problems


def _validate(lines, expected_producers, across, deny) -> list:
    parsed, out = parse_lines(lines)
    good, seen = [], {}
    for i, raw, ev in parsed:
        if ev is None:
            continue
        p = event_problems(ev, f"line {i}", deny)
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
    return merge_lines(read_lines(path) for path in files)


def merge_lines(parts) -> list:
    """merge(), over lines already read: one list of lines per producer file (tools/factory/archive.py reads the
    parts itself, refusing links and oversize files)."""
    good, bad, seen = [], [], set()
    for lines in parts:
        for raw in lines:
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
GUARD_RULES = ("A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8")     # tools/ci/heal/autofix_guard.py (kept in step by a test)
SCOPE_RULES = ("S0", "S1", "S2", "S3", "S4", "S5")                # tools/factory/run.py scope_violations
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
            try:   # one unreadable file must not cost the other jobs' records
                lines = read_lines(found[prod][0])
            except (OSError, ValueError) as e:
                reasons.append(f"the trace from the {prod} job could not be read ({type(e).__name__}); left out")
                continue
            files.append(found[prod][0])
            for p in validate(lines, across=False):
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
    if kind not in JOB_KINDS or not DIGEST_RX.match(head):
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


# ---------------------------------------------------------------- one trace identity (ADR 0085 A2.1, A2.2, A2.3)
CI_PRODUCER, METAL_PRODUCER = "ci", "metal"
GATE_NAME_RX = re.compile(r"^g[0-9][0-9a-z]{0,7}$")
GATE_STATUS = {"pass": "ok", "fail": "failed", "skip": "skipped"}
BENCH_RESULT = {"pass": "ok", "ok": "ok", "success": "ok", "fail": "failed", "failed": "failed", "failure": "failed",
                "skip": "skipped", "skipped": "skipped"}
WORKFLOW_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/()-]{0,99}$")
RUN_ID_RX = re.compile(r"^[0-9]{1,20}$")
PR_REF_RX = re.compile(r"^refs/pull/([1-9][0-9]{0,8})/(?:merge|head)$")


def change_context(env=None, repo=None, run_id=None, sha=None, pr=None, workflow=None, doc=None) -> dict:
    """Who a ci / metal / release run is and what it is about (A2.1), from the options given, else GitHub's
    environment (GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT, GITHUB_WORKFLOW, GITHUB_SHA, GITHUB_REF and
    the event file), else what gate-results.json says. A pull request run is about the head commit GitHub's event
    names (GITHUB_SHA is then a merge commit GitHub made for the run, on no branch). Nothing is guessed: a value that
    is not of its form is dropped and noted. Returns {repo, run_id, attempt, workflow, pr, commits, notes}."""
    env = os.environ if env is None else env
    doc = doc if isinstance(doc, dict) else {}
    notes = []
    ev = _event_file(env)
    repo = repo or env.get("GITHUB_REPOSITORY") or "local"
    if repo != "local" and not REPO_RX.match(repo):
        notes.append("the repository is not OWNER/NAME; `local` is used")
        repo = "local"
    rid = str(run_id or env.get("GITHUB_RUN_ID") or doc.get("run_id") or "local")
    if rid != "local" and not RUN_ID_RX.match(rid):
        notes.append("the run id is not a number; `local` is used")
        rid = "local"
    try:
        attempt = max(1, int(env.get("GITHUB_RUN_ATTEMPT") or 1))
    except ValueError:
        attempt = 1
    wf = _cut(workflow or env.get("GITHUB_WORKFLOW") or doc.get("workflow") or "local", 100)
    if not WORKFLOW_RX.match(wf):
        notes.append("the workflow name has characters a run type may not; `unknown` is used")
        wf = "unknown"
    pull = ev.get("pull_request") if isinstance(ev.get("pull_request"), dict) else {}
    number = pr
    if number is None:
        number = pull.get("number")
    if number is None:
        m = PR_REF_RX.match(str(env.get("GITHUB_REF") or doc.get("ref") or ""))
        number = int(m.group(1)) if m else None
    if number is not None:
        try:
            number = int(number)
            if number < 1 or isinstance(number, bool):
                raise ValueError
        except (TypeError, ValueError):
            notes.append("the pull request number is not a positive integer; none is recorded")
            number = None
    if sha:
        cands = [sha]
    elif number is not None and isinstance(pull.get("head"), dict):
        cands = [pull["head"].get("sha")]
    else:
        cands = [env.get("GITHUB_SHA") or doc.get("sha")]
    commits = []
    for c in cands:
        c = str(c or "").strip().lower()
        if SHA_RX.match(c):
            commits.append(c)
        elif c:
            notes.append(f"{_cut(c, 20)!r} is not a full commit id; it is not recorded")
    return {"repo": repo, "run_id": rid, "attempt": attempt, "workflow": wf, "pr": number, "commits": commits,
            "notes": notes}


def _correlation(ctx: dict):
    if ctx["pr"] is not None:
        return f"change:{ctx['pr']}"
    if ctx["commits"]:
        return f"commit:{ctx['commits'][0]}"
    return None


def _subject(ctx: dict) -> dict:
    return {"commits": list(ctx["commits"]), "pr": ctx["pr"]}


def _publish(tmp: str, out_dir: str, say) -> dict:
    """Validate the written trace; move it to out_dir/trace.jsonl only when it is valid. Never raises."""
    lines = read_lines(tmp)
    probs = validate(lines)
    os.makedirs(out_dir, exist_ok=True)
    if probs:
        for p in probs[:20]:
            say(f"trace: not written: {p}")
        os.unlink(tmp)
        return {"path": None, "events": len(lines), "problems": probs, "head": None}
    dest = os.path.join(out_dir, "trace.jsonl")
    os.replace(tmp, dest)
    head = head_digest(lines)
    say(f"trace: {len(lines)} event(s) -> {dest}, valid, head {head}")
    return {"path": dest, "events": len(lines), "problems": [], "head": head}


def _new_trace_file(out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".trace-", suffix=".jsonl", dir=out_dir)
    os.close(fd)
    os.unlink(tmp)     # the Emitter creates it; an empty existing file would be read as a chain to continue
    return tmp


def ci_producer(doc) -> str:
    """The producer of one ci-emit part. Every job of a run shares the run's trace id (D1), so each part needs its
    own producer, or two jobs both write seq 1, 2, 3 and the merged trace is invalid. A gate runs in one job per run,
    so the gates a results file holds name its part: `ci-g0`, `ci-g0-g1-g4-g4r`. Too long, or no usable gate name:
    `ci-` and a digest of the names."""
    names = [str(g.get("gate", "")) for g in doc.get("gates", []) if isinstance(g, dict)]
    ok = [n for n in names if GATE_NAME_RX.match(n)]
    p = "-".join([CI_PRODUCER] + [n.lower() for n in ok])
    if ok and len(ok) == len(names) and PRODUCER_RX.match(p):
        return p
    return f"{CI_PRODUCER}-" + hashlib.sha256("\0".join(names).encode()).hexdigest()[:12]


def ci_emit(results_path: str, out_dir: str, env=None, say=print, **given) -> dict:
    """A2.2: gate-results.json (tools/ci/gates.sh via tools/ci/results.py) as an envelope trace of a `ci` run:
    run.claimed (the subject), one gate.ran per gate (substrate from GATE_SUBSTRATE; a gate in no map claims none,
    D9), run.ended (the overall verdict). Writes out_dir/trace.jsonl only if the trace validates. Never raises;
    returns {path, events, problems, head}. The log paths of gate-results.json are not copied (host paths)."""
    try:
        try:
            with open(results_path, encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError) as e:
            say(f"trace: ci-emit: {results_path} could not be read as JSON ({type(e).__name__}); nothing written")
            return {"path": None, "events": 0, "problems": ["unreadable results"], "head": None}
        if not isinstance(doc, dict) or not isinstance(doc.get("gates"), list):
            say("trace: ci-emit: the results have no `gates` list; nothing written")
            return {"path": None, "events": 0, "problems": ["no gates list"], "head": None}
        ctx = change_context(env, doc=doc, **given)
        corr = _correlation(ctx)
        if corr is None:
            say("trace: ci-emit: no commit and no pull request is known (give --sha or --pr); nothing written")
            return {"path": None, "events": 0, "problems": ["no subject"], "head": None}
        tid = trace_id(ctx["repo"], ctx["run_id"])
        root = attempt_span_id(tid, ctx["attempt"])
        tmp = _new_trace_file(out_dir)
        producer = ci_producer(doc)
        em = Emitter(tmp, producer, tid, {"kind": "ci", "type": ctx["workflow"], "attempt": ctx["attempt"],
                                          "correlation_id": corr}, {"kind": "job", "id": producer}, env=env)
        span = new_span_id()
        base = {"workflow": ctx["workflow"], "workflow_run_id": ctx["run_id"], "repository": ctx["repo"]}
        claimed = em.emit("run.claimed", "ok", span_id=span, parent_span_id=root,
                          attrs=dict(base, subject=_subject(ctx), source="gate-results.json",
                                     results_schema=doc.get("schema"), notes=ctx["notes"][:10]))
        cause = (claimed or {}).get("event_id")
        skipped, ran = 0, []
        for g in doc["gates"]:
            if not isinstance(g, dict) or not GATE_NAME_RX.match(str(g.get("gate") or "")):
                skipped += 1
                continue
            name = g["gate"]
            attrs = {"gate": name, "desc": _cut(g.get("desc") or "", 120), "result": _cut(g.get("status"), 20)}
            for k in ("seconds", "failed_steps"):
                if _is_int(g.get(k)) and g[k] >= 0:
                    attrs[k] = g[k]
            sub, basis = gate_substrate(name)
            if sub:
                attrs.update(substrate=sub, substrate_basis=basis)
            else:
                attrs[SUBSTRATE_UNCLAIMED] = basis + " (D9: nothing is claimed for it)"
            em.emit("gate.ran", GATE_STATUS.get(str(g.get("status")), "unknown"), parent_span_id=span,
                    actor={"kind": "gate", "id": name}, causation_id=cause, attrs=attrs)
            ran.append(name)
        overall = {"pass": "ok", "fail": "failed"}.get(str(doc.get("overall")), "unknown")
        em.emit("run.ended", overall, parent_span_id=span, causation_id=cause,
                attrs=dict(base, overall=_cut(doc.get("overall"), 20), gates=ran, entries_not_read=skipped,
                           results_ts=_cut(doc.get("ts") or "", 40)))
        if not em.ok:
            say("trace: ci-emit: the trace could not be written; nothing published")
            if os.path.exists(tmp):
                os.unlink(tmp)
            return {"path": None, "events": 0, "problems": ["write failed"], "head": None}
        return _publish(tmp, out_dir, say)
    except Exception as e:  # noqa: BLE001 — never fails the job
        say(f"trace: ci-emit: nothing written ({type(e).__name__})")
        return {"path": None, "events": 0, "problems": [type(e).__name__], "head": None}


# ---------------------------------------------------------------- drill results (phase 12: readiness reads them)
# `tools/factory/drill.sh` (factory.yml) and `tools/ci/heal/trace_drill.py` (autoheal.yml's trace) as the gate.ran
# events of a `ci` run: a drill is a CI result on one commit (the nightly job that runs it), so it joins that run's
# trace and the archive's CI collection unchanged. Producer `drill`; every scenario's actor is `drill:<scenario>`
# (`drill:heal/<scenario>` for the heal trace drill), the self-tests `drill:self-test` / `drill:heal/self-test`.
DRILL_PRODUCER = "drill"
DRILL_ACTOR, DRILL_HEAL_ACTOR = "drill:", "drill:heal/"
DRILL_SELFTEST, DRILL_HEAL_SELFTEST = "drill:self-test", "drill:heal/self-test"
# The files whose blob at the drilled commit decides whether a drill result still describes HEAD (readiness.py).
DRILL_WATCHED = (".github/workflows/factory.yml", ".github/workflows/autoheal.yml")
DRILL_SUBSTRATE = ("host", "drill.py / trace_drill.py run the workflow's own run: scripts on the runner, in scratch "
                   "clones, with stand-ins for gh, npm and the model; no QEMU, no model, no GitHub")
DRILL_LINE_RX = re.compile(r"^DRILL (PASS|FAIL)\s+(\S+)(?:\s+final state: (\S+))?")
HEAL_DRILL_LINE_RX = re.compile(r"^HEAL TRACE DRILL (PASS|FAIL)\s+(\S+)")
DRILL_SUMMARY_RX = re.compile(r"^factory drill: ([0-9]+) passed, ([0-9]+) failed")
HEAL_DRILL_SUMMARY_RX = re.compile(r"^heal trace drill: ([0-9]+) passed, ([0-9]+) failed")
DRILL_SELFTEST_RX = re.compile(r"^factory drill self-test: ([0-9]+) of ([0-9]+) broken workflows noticed")
SELFTEST_LINE_RX = re.compile(r"^SELF-TEST (PASS|FAIL)\s+broken workflow noticed: (.+)$")
DRILL_NAME_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
DRILL_LOG_CAP = 8 * 1024 * 1024


def parse_drill_log(text: str, heal: bool = False) -> dict:
    """One drill's printed output: {scenarios: [(name, PASS|FAIL, final state or None)], summary: (passed, failed)
    or None, selftest: (noticed, tested) or None, selftest_missed: [names]}. The factory drill prints its
    self-test count; the heal trace drill's is counted from its SELF-TEST lines (only when it printed a summary)."""
    line_rx, sum_rx = (HEAL_DRILL_LINE_RX, HEAL_DRILL_SUMMARY_RX) if heal else (DRILL_LINE_RX, DRILL_SUMMARY_RX)
    scen, summary, stated, st = [], None, None, []
    for ln in text.splitlines():
        m = line_rx.match(ln)
        if m and DRILL_NAME_RX.match(m.group(2)):
            scen.append((m.group(2), m.group(1), (m.group(3) if not heal else None)))
            continue
        m = SELFTEST_LINE_RX.match(ln)
        if m:
            st.append((m.group(1), _cut(m.group(2), 80)))
            continue
        m = sum_rx.match(ln)
        if m:
            summary = (int(m.group(1)), int(m.group(2)))
        m = None if heal else DRILL_SELFTEST_RX.match(ln)
        if m:
            stated = (int(m.group(1)), int(m.group(2)))
    selftest = stated
    if heal and st:
        selftest = (sum(1 for r, _ in st if r == "PASS"), len(st))
    return {"scenarios": scen, "summary": summary, "selftest": selftest,
            "selftest_missed": [n for r, n in st if r == "FAIL"]}


def _git_out(args, cwd):
    try:
        return subprocess.run(["git", "-C", cwd] + args, check=True, capture_output=True, timeout=60).stdout.decode().strip()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, UnicodeDecodeError):
        return None


def drill_blobs(root: str, sha) -> tuple:
    """({path: git blob id of the file the drill read}, notes) for DRILL_WATCHED: the working copy's blob
    (`git hash-object`, what the drill really ran against), checked against the blob at the drilled commit. A file
    that cannot be hashed is `not_recorded`; readiness then falls back to the commit date."""
    blobs, notes = {}, []
    for rel in DRILL_WATCHED:
        disk = _git_out(["hash-object", "--", rel], root)
        at = _git_out(["rev-parse", "--verify", "-q", f"{sha}:{rel}"], root) if sha else None
        if disk and SHA_RX.match(disk):
            blobs[rel] = disk
            if at and at != disk:
                notes.append(f"{rel}: the working copy differs from the drilled commit; its own blob is recorded")
        else:
            blobs[rel] = NOT_RECORDED
    return blobs, notes


def drill_emit(log_path: str, out_dir: str, heal_log=None, env=None, say=print, root=None, **given) -> dict:
    """A drill run (tools/factory/drill.sh, optionally tools/ci/heal/trace_drill.py) as an envelope trace of a `ci`
    run, producer `drill`: run.claimed (the subject: the drilled commit; attrs.drilled_blobs: the git blob ids of
    DRILL_WATCHED), one gate.ran per scenario (actor drill:<scenario>, ok / failed, substrate host), one gate.ran per
    self-test (caught N of M), run.ended (ok only when every scenario passed, every summary line is there and every
    broken workflow was noticed). Every event is attrs.provenance observed: it is read from the drill's own output.
    Writes out_dir/trace.jsonl only if the trace validates. Never raises; returns {path, events, problems, head}."""
    root = root or os.path.dirname(os.path.dirname(HERE))
    try:
        logs = []
        for path, heal in ((log_path, False), (heal_log, True)):
            if not path:
                continue
            try:
                with open(path, "rb") as f:
                    raw = f.read(DRILL_LOG_CAP + 1)
            except OSError as e:
                say(f"trace: drill-emit: {path} could not be read ({type(e).__name__}); nothing written")
                return {"path": None, "events": 0, "problems": ["unreadable log"], "head": None}
            if len(raw) > DRILL_LOG_CAP:
                say(f"trace: drill-emit: {path} is over {DRILL_LOG_CAP} bytes; nothing written")
                return {"path": None, "events": 0, "problems": ["log too large"], "head": None}
            logs.append((heal, parse_drill_log(raw.decode("utf-8", errors="replace"), heal), digest(raw)))
        if not logs or not any(p["scenarios"] for _, p, _ in logs):
            say("trace: drill-emit: no `DRILL PASS|FAIL` line in the log; nothing written")
            return {"path": None, "events": 0, "problems": ["no scenario"], "head": None}
        env = os.environ if env is None else env
        if not given.get("sha") and not env.get("GITHUB_SHA"):
            given["sha"] = _git_out(["rev-parse", "HEAD"], root)
        ctx = change_context(env, **given)
        corr = _correlation(ctx)
        if corr is None:
            say("trace: drill-emit: no commit is known (give --sha); nothing written")
            return {"path": None, "events": 0, "problems": ["no subject"], "head": None}
        blobs, bnotes = drill_blobs(root, ctx["commits"][0] if ctx["commits"] else None)
        tid = trace_id(ctx["repo"], ctx["run_id"])
        tmp = _new_trace_file(out_dir)
        em = Emitter(tmp, DRILL_PRODUCER, tid, {"kind": "ci", "type": ctx["workflow"], "attempt": ctx["attempt"],
                                                "correlation_id": corr}, {"kind": "job", "id": DRILL_PRODUCER}, env=env)
        span = new_span_id()
        obs = {"provenance": "observed"}
        base = {"workflow": ctx["workflow"], "workflow_run_id": ctx["run_id"], "repository": ctx["repo"]}
        claimed = em.emit("run.claimed", "ok", span_id=span, parent_span_id=attempt_span_id(tid, ctx["attempt"]),
                          attrs=dict(base, subject=_subject(ctx), source="drill", drilled_blobs=blobs,
                                     logs={("heal" if h else "factory"): d for h, _, d in logs},
                                     notes=(ctx["notes"] + bnotes)[:10], **obs))
        cause = (claimed or {}).get("event_id")
        sub = {"substrate": DRILL_SUBSTRATE[0], "substrate_basis": DRILL_SUBSTRATE[1]}
        ok, totals = True, {}
        for heal, p, _ in logs:
            prefix, st_actor = (DRILL_HEAL_ACTOR, DRILL_HEAL_SELFTEST) if heal else (DRILL_ACTOR, DRILL_SELFTEST)
            drilled = "autoheal.yml" if heal else "factory.yml"
            for name, res, final in p["scenarios"]:
                a = dict(gate=prefix + name, scenario=name, drilled=drilled, result=res.lower(), **sub, **obs)
                if final:
                    a["final_state"] = _cut(final, 60)
                em.emit("gate.ran", "ok" if res == "PASS" else "failed", parent_span_id=span, causation_id=cause,
                        actor={"kind": "gate", "id": prefix + name}, attrs=a)
            if p["selftest"]:
                noticed, tested = p["selftest"]
                good = noticed == tested and not p["selftest_missed"]
                em.emit("gate.ran", "ok" if good else "failed", parent_span_id=span, causation_id=cause,
                        actor={"kind": "gate", "id": st_actor},
                        attrs=dict(gate=st_actor, drilled=drilled, noticed=noticed, tested=tested,
                                   missed=p["selftest_missed"][:20], result="pass" if good else "fail", **sub, **obs))
            else:
                good = False
            passed = sum(1 for _, r, _ in p["scenarios"] if r == "PASS")
            failed = len(p["scenarios"]) - passed
            totals["heal" if heal else "factory"] = {
                "passed": passed, "failed": failed,
                "summary": list(p["summary"]) if p["summary"] else None,
                "selftest": list(p["selftest"]) if p["selftest"] else None}
            ok = ok and good and not failed and p["summary"] is not None and p["summary"][1] == 0
        em.emit("run.ended", "ok" if ok else "failed", parent_span_id=span, causation_id=cause,
                attrs=dict(base, drills=totals, **obs))
        if not em.ok:
            say("trace: drill-emit: the trace could not be written; nothing published")
            if os.path.exists(tmp):
                os.unlink(tmp)
            return {"path": None, "events": 0, "problems": ["write failed"], "head": None}
        return _publish(tmp, out_dir, say)
    except Exception as e:  # noqa: BLE001 — never fails the job
        say(f"trace: drill-emit: nothing written ({type(e).__name__})")
        return {"path": None, "events": 0, "problems": [type(e).__name__], "head": None}


def _bench_field(doc: dict, k: str):
    """One field of the bench's report in its recorded form, or None (not reported, or in no usable form)."""
    v = doc.get(k)
    if k == "fixture":
        if isinstance(v, dict):
            f = {x: _bench_text(v.get(x), 200) for x in FIXTURE_FIELDS}
            return f if all(f.values()) else None
        return None
    if k == "raw_evidence":
        if not isinstance(v, dict):
            return None
        d = str(v.get("digest") or "").strip().lower()
        d = "sha256:" + d if HEX64_RX.match(d) else d
        e = {x: _bench_text(v.get(x), 200) for x in ("path", "artifact") if _bench_text(v.get(x), 200)}
        return dict(e, digest=d) if DIGEST_RX.match(d) and e else None
    v = _bench_text(v, METAL_TEXT_CAP)
    if v is None:
        return None
    if k == "image_digest":
        v = v.lower()
        if HEX64_RX.match(v):
            v = "sha256:" + v
        return v if DIGEST_RX.match(v) else None
    if k == "kernel_commit":
        v = v.lower()
        return v if SHA_RX.match(v) else None
    if k in ("started_at", "ended_at"):
        return _utc_z(v)
    if k == "operator":
        login = v[len("person:"):] if v.startswith("person:") else v
        return f"person:{login}" if PERSON_LOGIN_RX.match(login) else None
    if k == "metal_substrate":
        v = v.lower()
        return v if METAL_SUBSTRATE_RX.match(v) else None
    if k in METAL_TEXT_FIELDS and (MAC_RX.search(v) or (k == "device" and SERIAL_LIKE_RX.match(v))):
        return None   # an identifier in clear is never recorded; hardware_id() is its only form
    return v


def _bench_text(v, cap: int):
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        v = str(v)
    if not isinstance(v, str) or not v.strip() or "\n" in v or "\r" in v:
        return None
    return v.strip()[:cap]


def _utc_z(v):
    """An ISO 8601 time with a zone as `YYYY-MM-DDTHH:MM:SSZ` (UTC), else None. A time without a zone is refused."""
    try:
        t = datetime.datetime.fromisoformat(str(v).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        return None
    return t.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def git_blob_sha(path: str):
    """The git blob id of a file's bytes (what `git rev-parse HEAD:<path>` names for an unmodified file), or None."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()   # noqa: S324 — git's object id, not security


def metal_runner_facts(ctx: dict, results=None, log=None, artifact=None, fixture=None, gate="g6") -> tuple:
    """Phase 9 (M5): what metal.yml's runner knows without a kernel change, as ({field: value}, notes).
    kernel_commit: the commit the run checked out (its subject); started_at/ended_at: the gate's window from
    gate-results.json (`ts`, written when the gate ended, less its `seconds`); raw_evidence: the sha256 of the gate's
    log and where it is kept (the artifact, the path inside it); fixture: the test script's path and git blob id.
    The device fields and the operator are never the runner's."""
    facts, notes = {}, []
    if ctx.get("pr") is None and ctx.get("commits"):
        facts["kernel_commit"] = ctx["commits"][0]
    if results:
        try:
            with open(results, encoding="utf-8") as f:
                doc = json.load(f)
            g = [x for x in doc.get("gates") or [] if isinstance(x, dict) and x.get("gate") == gate]
            end = _utc_z(doc.get("ts"))
            if g and end and _is_int(g[0].get("seconds")) and g[0]["seconds"] >= 0:
                t1 = _when(end)
                facts["ended_at"] = end
                facts["started_at"] = (t1 - datetime.timedelta(seconds=g[0]["seconds"])).strftime("%Y-%m-%dT%H:%M:%SZ")
            else:
                notes.append(f"{gate}'s window is not in the results (ts and seconds)")
        except (OSError, ValueError, AttributeError):
            notes.append("the gate results could not be read")
    if log:
        try:
            with open(log, "rb") as f:
                d = digest(f.read())
            where = {}
            if artifact and WORKFLOW_RX.match(artifact):
                where["artifact"] = artifact
            base = os.path.dirname(os.path.abspath(results)) if results else None
            rel = os.path.relpath(os.path.abspath(log), base) if base else None
            where["path"] = rel if rel and not rel.startswith("..") else os.path.basename(log)
            facts["raw_evidence"] = dict(where, digest=d)
        except OSError:
            notes.append("the gate log could not be read")
    if fixture:
        blob = git_blob_sha(fixture)
        name = os.path.relpath(os.path.abspath(fixture), ROOT_DIR)
        if blob and not name.startswith(".."):
            facts["fixture"] = {"name": name, "version": blob}
        else:
            notes.append("the fixture could not be read inside the repository")
    return facts, notes


def metal_emit(bench_path: str, out_dir: str, env=None, say=print, results=None, log=None, artifact=None,
               fixture=None, **given) -> dict:
    """A2.3 with phase 9 (M5): what the bench reported (METAL_FIELDS, result, optional gate) and what the runner knows
    (metal_runner_facts: kernel commit, the gate's window, the log's digest, the fixture) as a `metal` run:
    run.claimed (the subject), gate.ran substrate metal, run.ended. A field neither reported, or reported in no
    usable form, is `not_recorded` and listed in attrs.not_recorded: never a guess. attrs.recorded_by says who gave
    each value (the bench's wins). A serial number or MAC is recorded only as hardware_id(). A bench that says it ran
    on QEMU gets nothing written. Writes out_dir/trace.jsonl only if the trace validates. Never raises."""
    try:
        try:
            with open(bench_path, encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError) as e:
            say(f"trace: metal-emit: {bench_path} could not be read as JSON ({type(e).__name__}); nothing written")
            return {"path": None, "events": 0, "problems": ["unreadable bench report"], "head": None}
        if not isinstance(doc, dict):
            say("trace: metal-emit: the bench report is not a JSON object; nothing written")
            return {"path": None, "events": 0, "problems": ["not an object"], "head": None}
        claim = doc.get("substrate", doc.get("metal_substrate"))
        if QEMU_RX.search(str(claim or "")) or QEMU_RX.search(str(doc.get("device") or "")):
            say("trace: metal-emit: the bench says it ran on QEMU; a QEMU result is never recorded as metal; "
                "nothing written")
            return {"path": None, "events": 0, "problems": ["qemu is not metal"], "head": None}
        ctx = change_context(env, **given)
        corr = _correlation(ctx)
        if corr is None:
            say("trace: metal-emit: no commit and no pull request is known (give --sha or --pr); nothing written")
            return {"path": None, "events": 0, "problems": ["no subject"], "head": None}
        gate = str(doc.get("gate") or "g6")
        if not GATE_NAME_RX.match(gate):
            gate = "g6"
        bench = dict(doc)
        if "metal_substrate" not in bench and isinstance(doc.get("substrate"), str):
            bench["metal_substrate"] = doc["substrate"]
        runner, rnotes = metal_runner_facts(ctx, results, log, artifact, fixture, gate)
        fields, missing, by = {}, [], {}
        for k in METAL_FIELDS:
            if k == "hardware_id":
                raw = next((doc[x] for x in HARDWARE_ID_KEYS if _bench_text(doc.get(x), 200)), None)
                v = hardware_id(raw, ctx["repo"]) if raw is not None else None
                if v is None and isinstance(doc.get("device"), str) and (
                        MAC_RX.search(doc["device"]) or SERIAL_LIKE_RX.match(doc["device"].strip())):
                    v = hardware_id(doc["device"], ctx["repo"])
            else:
                v = _bench_field(bench, k)
            if v is not None:
                by[k] = "bench"
            elif k in METAL_RUNNER_FIELDS and runner.get(k) is not None:
                v, by[k] = runner[k], "runner"
            if v is None:
                missing.append(k)
                v = NOT_RECORDED
            fields[k] = v
        if fields["started_at"] != NOT_RECORDED and fields["ended_at"] != NOT_RECORDED \
                and _when(fields["ended_at"]) < _when(fields["started_at"]):
            rnotes.append("the reported end is before the start; neither time is recorded")
            for k in ("started_at", "ended_at"):
                fields[k] = NOT_RECORDED
                by.pop(k, None)
                missing.append(k)
            missing = [k for k in METAL_FIELDS if k in missing]
        result = str(doc.get("result") or "").strip().lower()
        tid = trace_id(ctx["repo"], ctx["run_id"])
        root = attempt_span_id(tid, ctx["attempt"])
        tmp = _new_trace_file(out_dir)
        em = Emitter(tmp, METAL_PRODUCER, tid, {"kind": "metal", "type": ctx["workflow"], "attempt": ctx["attempt"],
                                                "correlation_id": corr}, {"kind": "job", "id": METAL_PRODUCER}, env=env)
        span = new_span_id()
        base = {"workflow": ctx["workflow"], "workflow_run_id": ctx["run_id"], "repository": ctx["repo"]}
        claimed = em.emit("run.claimed", "ok", span_id=span, parent_span_id=root,
                          attrs=dict(base, subject=_subject(ctx), source="bench report",
                                     notes=(ctx["notes"] + rnotes)[:10]))
        cause = (claimed or {}).get("event_id")
        status = BENCH_RESULT.get(result, "unknown")
        em.emit("gate.ran", status, parent_span_id=span, actor={"kind": "gate", "id": gate}, causation_id=cause,
                attrs=dict(fields, gate=gate, substrate="metal", result=_cut(result or "(not reported)", 20),
                           not_recorded=missing, recorded_by=by,
                           substrate_basis="the self-hosted bench's own report of the device it ran on"))
        em.emit("run.ended", status, parent_span_id=span, causation_id=cause, attrs=dict(base, gates=[gate]))
        if not em.ok:
            say("trace: metal-emit: the trace could not be written; nothing published")
            if os.path.exists(tmp):
                os.unlink(tmp)
            return {"path": None, "events": 0, "problems": ["write failed"], "head": None}
        if missing:
            say(f"trace: metal-emit: reported by neither the bench nor the runner, recorded as {NOT_RECORDED}: "
                f"{', '.join(missing)}")
        return _publish(tmp, out_dir, say)
    except Exception as e:  # noqa: BLE001
        say(f"trace: metal-emit: nothing written ({type(e).__name__})")
        return {"path": None, "events": 0, "problems": [type(e).__name__], "head": None}


# ---------------------------------------------------------------- release (ADR 0085 A2.3)
RELEASE_PRODUCER, OPERATOR_PRODUCER = "release", "operator"
RELEASE_NAME_CAP = 128                 # a release file name longer than this is refused
RELEASE_LINES_MAX = 200                # SHA256SUMS lines read
RELEASE_LIST_CAP = 50                  # names kept in run.ended's mismatched / missing / refused lists
RELEASE_NAME_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
SUMS_LINE_RX = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+)$")
TAG_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")
KEY_ID_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._/+=-]{0,99}$")
# Logins of automation that can never be the person who signed (a `[bot]` login is refused by its form).
NOT_A_SIGNER = ("github-actions", "dependabot", "copilot", "claude", "renovate", "web-flow")


def release_name(name) -> bool:
    """A release file name: a basename only (no `/`, `\\`, no `..`, no leading dot), at most RELEASE_NAME_CAP."""
    return (isinstance(name, str) and 0 < len(name) <= RELEASE_NAME_CAP and ".." not in name
            and RELEASE_NAME_RX.match(name) is not None)


def _sha256_file(path: str) -> tuple:
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def release_check(sums_path: str, dist_dir: str) -> dict:
    """Each line of SHA256SUMS (`<64 hex>  <name>` or `<64 hex> *<name>`) checked against the file in dist_dir:
    {built: [{name, sha256, size}], mismatched, missing, refused}. A name that is not a plain basename, a link, or
    anything but a regular file is refused; a file whose bytes do not hash to the line is mismatched. Only `built`
    was checked; nothing else is claimed."""
    out = {"built": [], "mismatched": [], "missing": [], "refused": []}
    with open(sums_path, encoding="utf-8", errors="replace") as f:
        lines = f.read(1024 * 1024).splitlines()
    seen = set()
    for raw in lines[:RELEASE_LINES_MAX]:
        if not raw.strip():
            continue
        m = SUMS_LINE_RX.match(raw.rstrip("\r"))
        if not m:
            out["refused"].append(_cut(raw, 60) + " (not a sha256sum line)")
            continue
        want, name = m.group(1).lower(), m.group(2)
        if not release_name(name) or name in seen:
            out["refused"].append(_cut(name, 60) + (" (named twice)" if name in seen else " (not a plain file name)"))
            continue
        seen.add(name)
        p = os.path.join(dist_dir, name)
        try:
            st = os.lstat(p)
        except OSError:
            out["missing"].append(name)
            continue
        if not os.path.isfile(p) or os.path.islink(p):
            out["refused"].append(name + " (not a regular file)")
            continue
        got, size = _sha256_file(p)
        if got != want or size != st.st_size:
            out["mismatched"].append(name)
            continue
        out["built"].append({"name": name, "sha256": got, "size": size})
    if len(lines) > RELEASE_LINES_MAX:
        out["refused"].append(f"{len(lines) - RELEASE_LINES_MAX} line(s) past the first {RELEASE_LINES_MAX}")
    return out


def _release_tag(env, tag):
    if tag is None and str(env.get("GITHUB_REF") or "").startswith("refs/tags/"):
        tag = env.get("GITHUB_REF_NAME")
    tag = str(tag or "").strip()
    return tag if TAG_RX.match(tag) else None


def release_emit(sums_path: str, dist_dir: str, out_dir: str, env=None, say=print, tag=None, **given) -> dict:
    """A2.3: the release candidate as a `release` run: run.claimed (the subject: the tagged commit; attrs.tag),
    one artifact.built per SHA256SUMS line whose file in dist_dir hashes to it (name, sha256, size), run.ended
    (built, and the names that were mismatched, missing or refused: never a hash that was not checked). Writes
    out_dir/trace.jsonl only if the trace validates; never raises. Never write it into dist_dir: that directory
    is attached to the release."""
    env = os.environ if env is None else env
    try:
        try:
            chk = release_check(sums_path, dist_dir)
        except OSError as e:
            say(f"trace: release-emit: {sums_path} could not be read ({type(e).__name__}); nothing written")
            return {"path": None, "events": 0, "problems": ["unreadable SHA256SUMS"], "head": None}
        ctx = change_context(env, **given)
        corr = _correlation(ctx)
        if corr is None:
            say("trace: release-emit: no commit is known (give --sha); nothing written")
            return {"path": None, "events": 0, "problems": ["no subject"], "head": None}
        tid = trace_id(ctx["repo"], ctx["run_id"])
        root = attempt_span_id(tid, ctx["attempt"])
        tmp = _new_trace_file(out_dir)
        em = Emitter(tmp, RELEASE_PRODUCER, tid, {"kind": "release", "type": ctx["workflow"],
                                                  "attempt": ctx["attempt"], "correlation_id": corr},
                     {"kind": "job", "id": RELEASE_PRODUCER}, env=env)
        span = new_span_id()
        base = {"workflow": ctx["workflow"], "workflow_run_id": ctx["run_id"], "repository": ctx["repo"]}
        t = _release_tag(env, tag)
        if t:
            base["tag"] = t
        claimed = em.emit("run.claimed", "ok", span_id=span, parent_span_id=root,
                          attrs=dict(base, subject=_subject(ctx), source="SHA256SUMS", notes=ctx["notes"][:10]))
        cause = (claimed or {}).get("event_id")
        for b in chk["built"]:
            em.emit("artifact.built", "ok", parent_span_id=span, causation_id=cause,
                    outputs=[{"role": "artifact", "digest": "sha256:" + b["sha256"]}], attrs=dict(b))
        bad = chk["mismatched"] or chk["missing"] or chk["refused"]
        status = "failed" if bad or not chk["built"] else "ok"
        em.emit("run.ended", status, parent_span_id=span, causation_id=cause,
                attrs=dict(base, built=[b["name"] for b in chk["built"]][:RELEASE_LIST_CAP],
                           **{k: chk[k][:RELEASE_LIST_CAP] for k in ("mismatched", "missing", "refused")}))
        if not em.ok:
            say("trace: release-emit: the trace could not be written; nothing published")
            if os.path.exists(tmp):
                os.unlink(tmp)
            return {"path": None, "events": 0, "problems": ["write failed"], "head": None}
        for k in ("mismatched", "missing", "refused"):
            if chk[k]:
                say(f"trace: release-emit: {k}, not recorded as built: {', '.join(chk[k][:10])}")
        return _publish(tmp, out_dir, say)
    except Exception as e:  # noqa: BLE001 — never fails the job
        say(f"trace: release-emit: nothing written ({type(e).__name__})")
        return {"path": None, "events": 0, "problems": [type(e).__name__], "head": None}


def signer_problems(login, sha256, key_ids, signatures, name, repo, run_id, sha) -> list:
    """Why release-signed refuses its input (empty: it may write)."""
    out = []
    if not isinstance(login, str) or not PERSON_LOGIN_RX.match(login) or login.lower() in NOT_A_SIGNER:
        out.append("--login must be a person's GitHub login (not a bot, an agent or automation)")
    if not release_name(name):
        out.append("--name must be a plain file name (no `/`, no `..`)")
    if not isinstance(sha256, str) or not HEX64_RX.match(sha256):
        out.append("--sha256 must be 64 lower-case hex (the signed artifact)")
    if not key_ids or not all(isinstance(k, str) and KEY_ID_RX.match(k) for k in key_ids) \
            or len(set(key_ids)) != len(key_ids):
        out.append("--key-id: one or more distinct public key ids (letters, digits, :._/+=-)")
    if not signatures or not all(isinstance(s, str) and DIGEST_RX.match(s) for s in signatures):
        out.append("--signature-digest: one or more sha256:<64 lower-case hex>")
    if not isinstance(repo, str) or not REPO_RX.match(repo):
        out.append("--repo must be OWNER/NAME")
    if not isinstance(run_id, str) or not RUN_ID_RX.match(run_id):
        out.append("--run-id must be the release run's number")
    if not isinstance(sha, str) or not SHA_RX.match(sha):
        out.append("--sha must be the full commit id the release was built from")
    return out


def release_signed(out_path: str, name: str, sha256: str, key_ids, signatures, login: str, run_id, repo: str,
                   sha: str, tag=None, workflow: str = "release", attempt: int = 1) -> dict:
    """A2.3: the operator's signing as ONE artifact.signed event (actor person:<login>, producer `operator`) in the
    release run's trace (trace_id(repo, run_id)), so that merged with the CI release trace it is one valid trace.
    Records the act; signs nothing. Writes out_path (a new file; an existing operator chain of the same trace is
    continued, one event per signed artifact) only when the result validates. Raises ValueError on bad input."""
    sha256 = str(sha256 or "").strip().lower()
    sha = str(sha or "").strip().lower()
    run_id = str(run_id or "").strip()
    key_ids, signatures = list(key_ids or []), [str(s).strip() for s in signatures or []]
    probs = signer_problems(login, sha256, key_ids, signatures, name, repo, run_id, sha)
    if tag is not None and not TAG_RX.match(str(tag)):
        probs.append("--tag must be a release tag name")
    if not WORKFLOW_RX.match(str(workflow or "")):
        probs.append("--workflow must be the release workflow's name")
    if probs:
        raise ValueError("; ".join(probs))
    tid = trace_id(repo, run_id)
    out_path = os.path.abspath(out_path)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".signed-", suffix=".jsonl", dir=os.path.dirname(out_path))
    os.close(fd)
    try:
        if os.path.exists(out_path):
            shutil.copyfile(out_path, tmp)
        else:
            os.unlink(tmp)
        run = {"kind": "release", "type": workflow, "attempt": attempt, "correlation_id": f"commit:{sha}"}
        em = Emitter(tmp, OPERATOR_PRODUCER, tid, run, {"kind": "person", "id": login})
        attrs = {"name": name, "sha256": sha256, "key_ids": key_ids, "signatures": signatures,
                 "repository": repo, "workflow_run_id": run_id, "commit": sha,
                 "basis": "the operator's own statement of the offline signing (Red); this tool signed nothing"}
        if tag:
            attrs["tag"] = tag
        ev = em.emit("artifact.signed", "ok", parent_span_id=attempt_span_id(tid, attempt),
                     inputs=[{"role": "artifact", "digest": "sha256:" + sha256}], attrs=attrs)
        if ev is None:
            raise ValueError("the event could not be written")
        lines = read_lines(tmp)
        bad = validate(lines, across=False)
        if bad or any(json.loads(ln)["producer"] != OPERATOR_PRODUCER for ln in lines):
            raise ValueError("the result would not be one valid operator chain: " + "; ".join(bad[:5] or
                                                                                              ["another producer"]))
        os.replace(tmp, out_path)
        return {"path": out_path, "events": len(lines), "trace_id": tid, "head": head_digest(lines)}
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# ---------------------------------------------------------------- lineage (ADR 0085 A2.5): read-only
ROOT_DIR = os.path.dirname(os.path.dirname(HERE))
TRACES_DIR = os.path.join(ROOT_DIR, "docs", "factory", "traces")
ARCHIVE_DIR = os.path.join(TRACES_DIR, "archive")
SESSION_LINE_RX = re.compile(r"^\s*(?:[-*]\s*)?Session trace:\s*(session:[A-Za-z0-9_-]{4,64})\s+(sha256:[0-9a-f]{64})\s*$",
                             re.M)
SQUASH_RX = re.compile(r"\(#([1-9][0-9]{0,8})\)\s*$")
OBSERVED, RECONSTRUCTED, MISSING = "observed", "reconstructed", "missing"
REFERENCED = "referenced"    # A2.4: the pull request body names a session, and no session trace was read to check it
LINKS = ("session", "run", "pr", "ci-host", "ci-qemu", "approval", "merge", "post-merge", "metal", "release-artifacts",
         "release-signature")
LINK_TITLE = {"session": "session", "run": "factory or heal run", "pr": "pull request", "ci-host": "CI gates (host)",
              "ci-qemu": "CI gates (QEMU)", "approval": "approval (human.approved, or the person's merge of a verified head)", "merge": "merge (human.merged)", "post-merge": "runs on the merge commit",
              "metal": "metal runs", "release-artifacts": "release artifacts", "release-signature": "release signature"}


# ---------------------------------------------------------------- sessions (ADR 0085 A2.4, D12 option a)
SESSION_PRODUCER = "session"
SESSION_TYPE = "claude-code"
SESSION_ACTOR = {"kind": "agent", "id": "claude-code"}
SESSION_FILE = "trace.jsonl"


def session_id(raw: str) -> str:
    """The session's id in every record: 16 hex of sha256("hookprobe-session:" + Claude Code's session id). The raw
    id is never written."""
    return hashlib.sha256(f"hookprobe-session:{raw}".encode()).hexdigest()[:16]


def session_trace_id(sid: str) -> str:
    return "trc_" + hashlib.sha256(f"session:{sid}".encode()).hexdigest()[:32]


def session_run(sid: str) -> dict:
    return {"kind": "session", "type": SESSION_TYPE, "attempt": 1, "correlation_id": f"session:{sid}"}


def _session_files(sessions_dir: str) -> list:
    """[(trace id, path)] of every <sessions_dir>/trc_*/trace.jsonl (links refused)."""
    out = []
    if not sessions_dir or not os.path.isdir(sessions_dir):
        return out
    for d in sorted(os.listdir(sessions_dir)):
        p = os.path.join(sessions_dir, d, SESSION_FILE)
        if TRACE_ID_RX.match(d) and not os.path.islink(os.path.join(sessions_dir, d)) and os.path.isfile(p) \
                and not os.path.islink(p):
            out.append((d, p))
    return out


def session_ref(sessions_dir: str, tid: str = None) -> str:
    """The line for a pull request body, `Session trace: session:<id> sha256:<head>`, of the latest session trace
    (by modification time) or of trace `tid`. Raises ValueError when there is none or it does not validate."""
    files = _session_files(sessions_dir)
    if tid is not None:
        files = [(t, p) for t, p in files if t == tid]
    if not files:
        raise ValueError("no session trace" + (f" {tid}" if tid else "") + f" under {sessions_dir}")
    t, path = max(files, key=lambda tp: os.path.getmtime(tp[1]))
    lines = read_lines(path)
    probs = validate(lines)
    if probs:
        raise ValueError(f"session trace {t} does not validate: {probs[0]}")
    corr = json.loads(lines[0])["run"]["correlation_id"]
    if not SESSION_CORR_RX.match(corr):
        raise ValueError(f"trace {t} is not a session trace")
    return f"Session trace: {corr} {head_digest(lines)}"


def find_session(sessions_dir: str, corr: str, head: str):
    """The local session trace a `Session trace:` line names: the trace whose correlation is `corr` and one of whose
    prefixes (its first N lines) has head digest `head` (the trace grows after the line is written). None when no
    trace has that id; else {trace_id, line (N or None), valid (the prefix validates), commits, prs}."""
    for t, path in _session_files(sessions_dir):
        try:
            lines = read_lines(path)
            first = json.loads(lines[0]) if lines else {}
        except (OSError, ValueError):
            continue
        if (first.get("run") or {}).get("correlation_id") != corr:
            continue
        h, n = hashlib.sha256(), None
        for i, ln in enumerate(lines, 1):
            h.update((("\n" if i > 1 else "") + ln).encode("utf-8"))
            if "sha256:" + h.hexdigest() == head:
                n = i
                break
        evs = [json.loads(x) for x in lines[:n]] if n else []
        ch = [e.get("attrs") or {} for e in evs if (e.get("op") or {}).get("name") == "session.changed"]
        return {"trace_id": t, "line": n, "valid": bool(n) and not validate(lines[:n]),
                "commits": [a["commit"] for a in ch if "commit" in a], "prs": [a["pr"] for a in ch if "pr" in a]}
    return None


def squash_pr(subject: str):
    """The pull request a squash-merge commit subject names by its `(#N)` suffix (the rule of metrics.after_merge:
    a revert is not the merge), or None."""
    s = str(subject or "")
    if s.startswith("Revert "):
        return None
    m = SQUASH_RX.search(s.rstrip())
    return int(m.group(1)) if m else None


def _jsonl_events(path: str) -> list:
    out = []
    try:
        if os.path.islink(path) or os.path.getsize(path) > 8 * 1024 * 1024:
            return out
        with open(path, encoding="utf-8", errors="replace") as f:
            for raw in f:
                try:
                    ev = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(ev, dict) and isinstance((ev.get("trace") or {}).get("trace_id"), str):
                    out.append(ev)
    except OSError:
        pass
    return out


RELEASES_SUBDIR = "releases"   # docs/factory/traces/releases/<tag>/signed.jsonl: the operator's signing (A2.3)


def load_traces(archive_dir=None, traces_dir=None) -> dict:
    """{trace id: [events]} from every *.jsonl under archive_dir (any depth; the weekly index files are not
    traces), the top level of traces_dir (the hand-committed traces) and traces_dir/releases/<tag>/*.jsonl (the
    operator's signed.jsonl, in the release run's trace id, so it joins the archived release trace). A file's events
    are grouped by the trace id they name; an event id seen twice is counted once."""
    paths = []
    if archive_dir and os.path.isdir(archive_dir):
        for dp, dns, fns in os.walk(archive_dir):
            dns[:] = sorted(d for d in dns if not os.path.islink(os.path.join(dp, d)) and d != FILES_DIR)
            paths += [os.path.join(dp, fn) for fn in sorted(fns) if fn.endswith(".jsonl") and not fn.startswith("index")]
    if traces_dir and os.path.isdir(traces_dir):
        paths += [os.path.join(traces_dir, fn) for fn in sorted(os.listdir(traces_dir))
                  if fn.endswith(".jsonl") and os.path.isfile(os.path.join(traces_dir, fn))]
        rel = os.path.join(traces_dir, RELEASES_SUBDIR)
        if os.path.isdir(rel) and not os.path.islink(rel):
            for tag in sorted(os.listdir(rel)):
                d = os.path.join(rel, tag)
                if TAG_RX.match(tag) and os.path.isdir(d) and not os.path.islink(d):
                    paths += [os.path.join(d, fn) for fn in sorted(os.listdir(d))
                              if fn.endswith(".jsonl") and os.path.isfile(os.path.join(d, fn))]
    out, seen = {}, set()
    for p in paths:
        for ev in _jsonl_events(p):
            eid = ev.get("event_id")
            if eid in seen:
                continue
            seen.add(eid)
            out.setdefault(ev["trace"]["trace_id"], []).append(ev)
    return out


def _pr_of(attrs: dict):
    v = attrs.get("pr")
    if _is_int(v) and v > 0:
        return v
    m = re.search(r"/pull/([1-9][0-9]{0,8})$", str(attrs.get("url") or ""))
    return int(m.group(1)) if m else None


def summarize(tid: str, events: list) -> dict:
    """What lineage needs of one trace: kind, type, subject, the pull requests and commits it names, its merges,
    gates and artifacts, and whether it was captured live (observed) or rebuilt from records (reconstructed)."""
    evs = sorted(events, key=lambda e: (str((e.get("time") or {}).get("occurred_at")), str(e.get("producer")),
                                        e.get("seq") if _is_int(e.get("seq")) else 0))
    run = next((e.get("run") for e in evs if isinstance(e.get("run"), dict)), {}) or {}
    s = {"trace_id": tid, "kind": run.get("kind"), "type": run.get("type"), "correlation_id": run.get("correlation_id"),
         "kinds": {(e.get("run") or {}).get("kind") for e in evs if isinstance(e.get("run"), dict)},
         "subject": None, "prs": set(), "commits": set(), "opened_prs": set(), "merges": [], "approvals": [], "gates": [],
         "built": [], "signed": [], "workflow": None, "when": None, "reconstructed": False}
    for e in evs:
        op = e.get("op") or {}
        name, status = op.get("name"), op.get("status")
        attrs = e.get("attrs") if isinstance(e.get("attrs"), dict) else {}
        if e.get("producer") == "reconstruct" or status == NOT_RECORDED:
            s["reconstructed"] = True
        if name == "run.claimed":
            s["when"] = s["when"] or (e.get("time") or {}).get("occurred_at")
            s["workflow"] = s["workflow"] or (attrs.get("workflow") if isinstance(attrs.get("workflow"), str) else None)
            subj = attrs.get("subject")
            if subj is not None and not subject_problems("subject", subj):
                # one run, several parts (release.yml: the gates' ci part and the candidate's release part): the
                # first subject is the run's; the commits of every part are kept
                s["subject"] = s["subject"] or subj
                s["commits"].update(subj["commits"])
                if subj["pr"]:
                    s["prs"].add(subj["pr"])
        elif name == "pr.opened" and status in ("ok", NOT_RECORDED):
            n = _pr_of(attrs)
            if n:
                s["prs"].add(n)
                s["opened_prs"].add(n)
            s["commits"].update(c for c in attrs.get("commits") or [] if isinstance(c, str) and SHA_RX.match(c))
        elif name in ("human.merged", "human.closed"):
            n = _pr_of(attrs)
            if n:
                s["prs"].add(n)
            a = e.get("actor") or {}
            s["merges"].append({"event": name, "pr": n, "actor": f"{a.get('kind')}:{a.get('id')}",
                                "at": (e.get("time") or {}).get("occurred_at"), "merge_commit": attrs.get("merge_commit"),
                                "producer": e.get("producer"),
                                # VAE v1 M7 (absent on a merge archived before it: then "stated" is False)
                                "approval_stated": all(k in attrs for k in MERGED_APPROVAL_FIELDS),
                                "approved_commit": attrs.get("approved_commit"),
                                "approved_matches_head": attrs.get("approved_matches_head"),
                                "head_commit": attrs.get("head_commit"),
                                # ADR 0085 A4 (absent on a merge archived before it)
                                "head_checks": attrs.get("head_checks"),
                                "merged_head_verified": attrs.get("merged_head_verified"),
                                "label": RECONSTRUCTED if e.get("producer") == "reconstruct" or status == NOT_RECORDED
                                else OBSERVED})
        elif name == "human.approved" and status == "ok":
            a = e.get("actor") or {}
            s["approvals"].append({"pr": _pr_of(attrs), "actor": f"{a.get('kind')}:{a.get('id')}",
                                   "at": (e.get("time") or {}).get("occurred_at"), "commit": attrs.get("commit"),
                                   "review_id": attrs.get("review_id")})
        elif name == "gate.ran":
            s["gates"].append({"gate": attrs.get("gate") or (e.get("actor") or {}).get("id"), "status": status,
                               "substrate": attrs.get("substrate"),
                               "device": attrs.get("device") if attrs.get("substrate") == "metal" else None,
                               "metal": metal_brief(attrs) if attrs.get("substrate") == "metal" else None})
        elif name == "artifact.built":
            s["built"].append({"name": attrs.get("name"), "sha256": attrs.get("sha256"), "status": status})
        elif name == "artifact.signed":
            a = e.get("actor") or {}
            s["signed"].append({"name": attrs.get("name"), "sha256": attrs.get("sha256"), "status": status,
                                "by": f"{a.get('kind')}:{a.get('id')}", "key_ids": attrs.get("key_ids")})
    return s


def _git_default(args) -> str:
    p = subprocess.run(["git", "-C", ROOT_DIR, *args], capture_output=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.decode("utf-8", "replace").strip()[:200])
    return p.stdout.decode("utf-8", "replace")


def _short(tid: str) -> str:
    return tid[:16]


REWRITE_MAP = os.path.join(ROOT_DIR, "docs", "factory", "traces", "README.md")
REWRITE_ROW = re.compile(r"^\| `([0-9a-f]{40})` \| `([0-9a-f]{40})` \|")


def rewritten_ids(path: str = REWRITE_MAP) -> dict:
    """{commit id recorded in a trace: its id on main now}, from the mapping table a history rewrite publishes
    (ADR 0085 A3.2: the traces keep the ids they recorded; the mapping is published beside them). {} when there is
    none or it cannot be read."""
    try:
        with open(path, encoding="utf-8") as f:
            return {m.group(1): m.group(2) for m in map(REWRITE_ROW.match, f) if m}
    except OSError:
        return {}


def lineage(commit=None, pr=None, archive_dir=None, traces_dir=None, pr_body=None, git=None, ref="origin/main",
            sessions_dir=None, traces=None, rewrites=None) -> dict:
    """The chain of one change (A2.5), each link observed, reconstructed or missing, from the traces alone plus
    git for the squash-merge join (`git` None: no git). Nothing is inferred to fill a gap: a link no record shows
    is `missing`, with what was looked for. The session link (A2.4) is `referenced` when the pull request body
    names a session and no session trace confirms it; `observed` only when `sessions_dir` holds that session's
    trace and a valid prefix of it has the head the line states."""
    if traces is None:     # `traces`: {trace id: summarize(...)} already read (decision_lineage reads them once)
        traces = {tid: summarize(tid, evs) for tid, evs in load_traces(archive_dir, traces_dir).items()}
    notes, joins = [], []
    commit = commit.lower() if commit else None
    merge_commits = set()

    def git_or_note(args):
        if git is None:
            return None
        try:
            return git(args)
        except Exception as e:  # noqa: BLE001
            notes.append(f"git could not answer ({_cut(e, 100)})")
            return None

    # the pull request of a commit: a subject that names both, a merge event, or the squash subject
    if commit and pr is None:
        for t in traces.values():
            if t["subject"] and commit in t["subject"]["commits"] and t["subject"]["pr"]:
                pr = t["subject"]["pr"]
                joins.append(f"PR #{pr}: the subject of trace {_short(t['trace_id'])} names the commit and the PR")
                break
    if commit and pr is None:
        for t in traces.values():
            for m in t["merges"]:
                if m["merge_commit"] == commit and m["pr"]:
                    pr = m["pr"]
                    joins.append(f"PR #{pr}: {m['event']} in trace {_short(t['trace_id'])} names {commit[:9]} as "
                                 "its merge commit")
    pr_from_git = False
    if commit and pr is None:
        subj = git_or_note(["log", "-1", "--format=%s", commit])
        n = squash_pr((subj or "").strip()) if subj is not None else None
        if n:
            pr, pr_from_git = n, True
            merge_commits.add(commit)
            joins.append(f"PR #{n}: the subject of commit {commit[:9]} ends in (#{n}) (squash merge)")
    # the merge commit of the pull request
    if pr is not None:
        for t in traces.values():
            for m in t["merges"]:
                if m["event"] == "human.merged" and m["pr"] == pr and isinstance(m["merge_commit"], str) \
                        and SHA_RX.match(m["merge_commit"]):
                    merge_commits.add(m["merge_commit"])
        log = git_or_note(["log", ref, "-F", f"--grep=(#{pr})", "--format=%H%x09%s"])
        for ln in (log or "").splitlines():
            sha, _, subj = ln.partition("\t")
            if SHA_RX.match(sha) and squash_pr(subj) == pr:
                if sha not in merge_commits:
                    joins.append(f"merge commit {sha[:9]}: its subject on {ref} ends in (#{pr}) (squash merge)")
                merge_commits.add(sha)
    elif commit:
        merge_commits.add(commit)
    links = {}

    def put(key, label, detail, tids=()):
        links[key] = {"link": key, "title": LINK_TITLE[key], "label": label, "detail": detail, "traces": list(tids)}

    def label_of(ts):
        return RECONSTRUCTED if all(t["reconstructed"] for t in ts) else OBSERVED

    # session (A2.4: only the reference in the pull request body crosses into the public record)
    m = SESSION_LINE_RX.search(pr_body or "")
    if m:
        ref_txt = f"{m.group(1)} {m.group(2)[:19]}… (referenced in the pull request body"
        found = find_session(sessions_dir, m.group(1), m.group(2)) if sessions_dir else None
        if not sessions_dir:
            put("session", REFERENCED, ref_txt + "; no session trace read (--sessions): the session trace stays on "
                                                 "the operator's machine)")
        elif found is None:
            put("session", REFERENCED, ref_txt + f"; no session trace with that id under {sessions_dir})")
        elif not found["line"]:
            put("session", REFERENCED, ref_txt + f"; session trace {_short(found['trace_id'])} has that id, but no "
                                                 "prefix of it has that head)")
        elif not found["valid"]:
            put("session", REFERENCED, ref_txt + f"; session trace {_short(found['trace_id'])}, its first "
                                                 f"{found['line']} line(s) do not validate)")
        else:
            named = (f"; it records PR #{pr}" if pr is not None and pr in found["prs"] else
                     f"; it does not record PR #{pr}" if pr is not None else "")
            put("session", OBSERVED, f"{m.group(1)}: session trace {_short(found['trace_id'])}, the head of its "
                                     f"first {found['line']} line(s), {len(found['commits'])} commit(s) and "
                                     f"{len(found['prs'])} pull request(s) recorded{named}",
                [found["trace_id"]])
    else:
        put("session", MISSING, "not referenced" + ("" if pr_body is not None else " (no --pr-body given)"))
    # the factory or heal run that opened the pull request
    runs = sorted((t for t in traces.values() if t["kind"] in JOB_KINDS and pr is not None and pr in t["opened_prs"]),
                  key=lambda t: str(t["when"]))
    if runs:
        put("run", label_of(runs), "; ".join(f"{t['kind']} {t['correlation_id']} trace {_short(t['trace_id'])}"
                                              + (" (reconstructed)" if t["reconstructed"] else "") for t in runs),
            [t["trace_id"] for t in runs])
    else:
        put("run", MISSING, "no factory or heal trace opened " + (f"PR #{pr}" if pr else "a pull request for this"))
    # the pull request
    naming = [t for t in traces.values() if pr is not None and pr in t["prs"]]
    if naming:
        put("pr", label_of(naming), f"PR #{pr}, named by {len(naming)} trace(s)", [t["trace_id"] for t in naming])
    elif pr is not None and pr_from_git:
        put("pr", RECONSTRUCTED, f"PR #{pr}, from the commit subject only; no trace names it")
    elif pr is not None:
        put("pr", MISSING, f"PR #{pr}: no trace names it")
    else:
        put("pr", MISSING, "no pull request is known for this commit")
    # CI on the change: the pull request's runs, or (no PR) the runs on the commit
    ci = sorted((t for t in traces.values() if t["kind"] == "ci" and t["subject"]
                 and ((pr is not None and t["subject"]["pr"] == pr)
                      or (pr is None and commit in t["subject"]["commits"]))), key=lambda t: str(t["when"]))
    for key, sub in (("ci-host", "host"), ("ci-qemu", "qemu")):
        parts, tids = [], []
        for t in ci:
            g = [f"{x['gate']} {x['status']}" for x in t["gates"] if x["substrate"] == sub]
            if g:
                parts.append(f"{t['workflow'] or t['type']} trace {_short(t['trace_id'])}: {', '.join(g)}")
                tids.append(t["trace_id"])
        if parts:
            put(key, OBSERVED, "; ".join(parts), tids)
        else:
            put(key, MISSING, f"no {sub} gate.ran in a ci trace of " + (f"PR #{pr}" if pr is not None else
                                                                        f"commit {commit[:9] if commit else '?'}")
                + (f" ({len(ci)} ci trace(s) found)" if ci else ""))
    unclaimed = sorted({x["gate"] for t in ci for x in t["gates"] if not x["substrate"]})
    if unclaimed:
        notes.append(f"gates with no substrate claim (D9): {', '.join(map(str, unclaimed))}")
    # the approval (VAE v1 M7): each APPROVED review, with the commit it was given on, against the head merged
    merged = [(t, mm) for t in traces.values() for mm in t["merges"] if mm["event"] == "human.merged"
              and pr is not None and mm["pr"] == pr]
    approvals = sorted(((t, ap) for t in traces.values() for ap in t.get("approvals", []) if pr is not None
                        and ap["pr"] == pr), key=lambda x: (str(x[1]["at"]), str(x[1]["review_id"])))
    stated = [mm for _, mm in merged if mm.get("approval_stated")]
    flags = []
    for mm in stated:
        if mm["approved_matches_head"] is False:
            flags.append(f"approved {str(mm['approved_commit'])[:9]}, merged {str(mm['head_commit'] or '?')[:9]}: "
                         "the approval does not cover the commit that was merged")
    # ADR 0085 A4: the person's merge of a head whose required checks passed on that same commit before the merge
    def checks(mm):
        return ", ".join(f"{k} {v}" for k, v in sorted((mm.get("head_checks") or {}).items()))
    verified = [(t, mm) for t, mm in merged if mm.get("merged_head_verified") is True
                and str(mm["actor"]).startswith("person:") and mm["label"] == OBSERVED]
    for _, mm in merged:
        if mm.get("merged_head_verified") is False:
            flags.append(f"merged {str(mm['head_commit'] or '?')[:9]} with {checks(mm)}: the required checks did not "
                         "pass on the merged head before the merge")
    bound = "; ".join(f"{mm['actor']} merged head {str(mm['head_commit'])[:9]}, {checks(mm)} on it before the merge "
                      "(the person's merge of a verified head, ADR 0085 A4)" for _, mm in verified)
    if flags:
        notes.extend(f"PR #{pr}: {f}" for f in flags)
    if approvals:
        detail = "; ".join(f"{ap['actor']} approved {str(ap['commit'])[:9]} at {ap['at']} (review {ap['review_id']})"
                           for _, ap in approvals)
        if flags:
            detail += "; " + "; ".join(flags)
        elif any(mm["approved_matches_head"] is True for mm in stated):
            detail += "; the approved commit is the head that was merged"
        elif not stated:
            detail += "; the merge does not state which commit was merged, so the approval is not shown as covering it"
        if bound:
            detail += "; " + bound
        put("approval", OBSERVED, detail, sorted({t["trace_id"] for t, _ in approvals} | {t["trace_id"] for t, _ in verified}))
    elif verified:
        put("approval", OBSERVED, f"PR #{pr}: no APPROVED review; bound by the merge: {bound}",
            sorted({t["trace_id"] for t, _ in verified}))
    elif stated and all(mm["approved_commit"] is None for mm in stated):
        put("approval", MISSING, f"PR #{pr} was merged with no APPROVED review (the archived merge states none)"
            + ("; " + "; ".join(flags) if flags else ""),
            sorted({t["trace_id"] for t, mm in merged if mm.get("approval_stated")}))
    else:
        put("approval", MISSING, "no human.approved event" + (f" for PR #{pr}" if pr is not None else ""))
    # the merge
    if merged:
        lab = OBSERVED if any(mm["label"] == OBSERVED for _, mm in merged) else RECONSTRUCTED
        put("merge", lab, "; ".join(f"{mm['actor']} at {mm['at']}" + (f", merge commit {mm['merge_commit'][:9]}"
                                                                         if mm["merge_commit"] else "")
                                    + f" (trace {_short(t['trace_id'])}, {mm['producer']})" for t, mm in merged),
            sorted({t["trace_id"] for t, _ in merged}))
    elif pr is not None and merge_commits:
        put("merge", RECONSTRUCTED, f"commit {sorted(merge_commits)[0][:9]} on {ref} is the squash merge of PR #{pr}; "
                                    "no human.merged event: who merged it is not recorded")
    else:
        put("merge", MISSING, "no human.merged event and no merge commit found")
    # after the merge: ci (push, nightly) and metal runs on the merge commit, and releases built from it
    on_merge = [t for t in traces.values() if t["subject"] and merge_commits & set(t["subject"]["commits"])]
    post = sorted((t for t in on_merge if t["kind"] == "ci" and t["subject"]["pr"] is None and t not in ci),
                  key=lambda t: str(t["when"]))
    if post:
        put("post-merge", OBSERVED, "; ".join(f"{t['workflow'] or t['type']} trace {_short(t['trace_id'])}: "
                                              + ", ".join(f"{x['gate']} {x['status']}" for x in t["gates"]) for t in post),
            [t["trace_id"] for t in post])
    else:
        put("post-merge", MISSING, "no ci trace (push or nightly) on " + (", ".join(c[:9] for c in sorted(merge_commits))
                                                                          or "a known merge commit"))
    metal = sorted((t for t in traces.values() if t["kind"] == "metal" and t["subject"]
                    and ((merge_commits & set(t["subject"]["commits"]))
                         or (pr is not None and t["subject"]["pr"] == pr))), key=lambda t: str(t["when"]))
    if metal:
        put("metal", OBSERVED, "; ".join(
            f"trace {_short(t['trace_id'])}: " + ", ".join(f"{x['gate']} {x['status']} on "
                                                           + metal_brief_text(x["metal"] or metal_brief({}))
                                                           for x in t["gates"] if x["substrate"] == "metal")
            for t in metal), [t["trace_id"] for t in metal])
    else:
        put("metal", MISSING, "no metal trace on the merge commit" + ("" if merge_commits else " (none is known)"))
    # a release run's trace holds a ci part (its gates) and a release part (artifact.built, and the operator's
    # artifact.signed once signed.jsonl is committed): any trace with a release part counts
    rel = sorted((t for t in on_merge if "release" in t["kinds"]), key=lambda t: str(t["when"]))
    built = [(t, b) for t in rel for b in t["built"] if b["status"] == "ok"]
    signed = [(t, s) for t in rel for s in t["signed"] if s["status"] == "ok"]
    if built:
        put("release-artifacts", OBSERVED, "; ".join(f"{b['name']} sha256:{str(b['sha256'])[:12]}…" for _, b in built),
            sorted({t["trace_id"] for t, _ in built}))
    else:
        put("release-artifacts", MISSING, "no artifact.built in a release trace on the merge commit")
    if signed:
        put("release-signature", OBSERVED, "; ".join(f"{s['name']} signed by {s['by']} (keys {', '.join(s['key_ids'] or [])})"
                                                     for _, s in signed), sorted({t["trace_id"] for t, _ in signed}))
    else:
        put("release-signature", MISSING, "no artifact.signed in a release trace on the merge commit")
    # ADR 0085 A3.2: a recorded id that a history rewrite replaced is shown as recorded, never swapped silently; the
    # mapping says where it is now
    rw = rewritten_ids() if rewrites is None else rewrites
    for c in sorted({commit} | merge_commits if commit else merge_commits):
        if c in rw:
            notes.append(f"{c[:9]} is a commit id recorded before a history rewrite; it is {rw[c][:9]} on main now "
                         "(the mapping in docs/factory/traces/README.md); shown here as recorded (ADR 0085 A3.2)")
    return {"query": {"commit": commit, "pr": pr}, "pr": pr, "merge_commits": sorted(merge_commits),
            "joins": joins, "notes": notes, "traces_read": len(traces), "links": [links[k] for k in LINKS]}


def lineage_text(res: dict) -> str:
    q = res["query"]
    head = "lineage of " + (f"PR #{res['pr']}" if res["pr"] is not None else "") \
        + (" / " if res["pr"] is not None and q.get("commit") else "") + (f"commit {q['commit']}" if q.get("commit") else "")
    out = [head, f"  traces read: {res['traces_read']}; merge commit(s): "
                 f"{', '.join(c[:12] for c in res['merge_commits']) or 'none known'}"]
    for j in res["joins"]:
        out.append(f"  join: {j}")
    for ln in res["links"]:
        out.append(f"  {ln['title']:<26} {ln['label']:<14} {ln['detail']}")
    for n in res["notes"]:
        out.append(f"  note: {n}")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- decision lineage (ADR 0088 D3.2, phase 5a): read-only
DECISIONS_DIR = os.path.join(ROOT_DIR, "docs", "factory", "decisions")
DECISION_PRS_MAX = 200       # pull requests followed per decision; the rest are named as not followed
DECISION_SHORT = {"decision.opened": "opened", "decision.revised": "revised", "decision.accepted": "accepted",
                  "decision.rejected": "rejected", "decision.superseded": "superseded"}


def decision_arg(text: str) -> str:
    """`adr:NNNN` (or NNNN, adr-NNNN), `adr:NNNN/<amendment>` or `decision:<issue>`; ValueError otherwise."""
    t = str(text or "").strip()
    m = re.fullmatch(r"(?:adr[:-])?([0-9]{4})", t)
    did = f"adr:{m.group(1)}" if m else t
    if not DECISION_ID_RX.match(did):
        raise ValueError(f"not a decision id (adr:NNNN, adr:NNNN/A1 or decision:N): {t[:40]!r}")
    return did


def _decision_candidates(did: str, decisions_dir, archive_dir, loaded: dict) -> list:
    """[(source, trace id, events)] of every decision trace of `did`: decisions_dir/<adr-NNNN>/trace.jsonl (the
    committed reconstruction) and each archived decision trace (run kind `decision`, correlation `did`)."""
    out = []
    m = re.match(r"^adr:([0-9]{4})", did)
    if m and decisions_dir:
        p = os.path.join(decisions_dir, f"adr-{m.group(1)}", "trace.jsonl")
        if os.path.isfile(p) and not os.path.islink(p):
            evs = [e for e in _jsonl_events(p) if (e.get("run") or {}).get("correlation_id") == did]
            if evs:
                out.append((os.path.relpath(p, ROOT_DIR) if p.startswith(ROOT_DIR + os.sep) else p,
                            evs[0]["trace"]["trace_id"], evs))
    for tid, evs in sorted(loaded.items()):
        run = next((e.get("run") for e in evs if isinstance(e.get("run"), dict)), {}) or {}
        if run.get("kind") == "decision" and run.get("correlation_id") == did \
                and tid not in {c[1] for c in out}:
            out.append((f"archive {tid}", tid, evs))
    return out


def _revision_time(evs: list) -> str:
    return max((str((e.get("time") or {}).get("occurred_at")) for e in evs
                if (e.get("op") or {}).get("name") in ("decision.opened", "decision.revised")), default="")


def decision_lineage(did, decisions_dir=None, archive_dir=None, traces_dir=None, git=None, ref="origin/main",
                     max_prs=DECISION_PRS_MAX, loaded=None) -> dict:
    """From a decision trace (ADR 0088): the decision's own events in short, then every pull request it names (the
    ones that changed the ADR, the ones it admits as evidence, the one whose merge is the acceptance), each followed
    by the change lineage of `lineage` (one line per pull request), then totals. Nothing is inferred: a pull request
    no trace names has every link missing (with git, the squash-merge join may still reconstruct its merge).
    `loaded`: {trace id: [events]} already read (view.py's explorer reads its directories once)."""
    did = decision_arg(did)
    if loaded is None:
        loaded = load_traces(archive_dir, traces_dir)
    cands = _decision_candidates(did, decisions_dir, archive_dir, loaded)
    res = {"decision_id": did, "decision_trace": None, "candidates": [], "events": [], "evidence": {},
           "gaps": [], "prs": [], "not_followed": [], "totals": {}, "notes": [], "traces_read": len(loaded)}
    for src, tid, evs in cands:
        res["candidates"].append({"source": src, "trace_id": tid, "events": len(evs), "last_revision": _revision_time(evs)})
    if not cands:
        res["notes"].append(f"no decision trace of {did} (looked in {decisions_dir or 'no --decisions'} and the "
                            "archive's decision traces)")
        return res
    # the latest revision wins; on a tie, the first found (the committed reconstruction)
    best = max(range(len(cands)), key=lambda i: (_revision_time(cands[i][2]), -i))
    src, tid, evs = cands[best]
    res["decision_trace"] = {"source": src, "trace_id": tid, "events": len(evs)}
    evs = sorted(evs, key=lambda e: (str((e.get("time") or {}).get("occurred_at")), e.get("seq") if _is_int(e.get("seq")) else 0))
    prov, roles = {}, {}

    def role(n, r):
        if _is_int(n) and n > 0:
            roles.setdefault(n, [])
            if r not in roles[n]:
                roles[n].append(r)
    ev_counts = {}
    cited_traces = []
    for e in evs:
        name = (e.get("op") or {}).get("name")
        a = e.get("attrs") if isinstance(e.get("attrs"), dict) else {}
        actor = e.get("actor") or {}
        when = (e.get("time") or {}).get("occurred_at")
        prov[a.get("provenance", "none")] = prov.get(a.get("provenance", "none"), 0) + 1
        if name in ("decision.opened", "decision.revised"):
            res["events"].append({"event": DECISION_SHORT[name], "at": when, "commit": a.get("commit"),
                                  "pr": a.get("pr") if _is_int(a.get("pr")) else None,
                                  "status_line": a.get("status_line"), "provenance": a.get("provenance")})
            role(a.get("pr"), DECISION_SHORT[name])
        elif name in GOVERNANCE_EVENTS:
            act = a.get("by_act") if isinstance(a.get("by_act"), dict) else {}
            res["events"].append({"event": DECISION_SHORT[name], "at": when,
                                  "by": f"{actor.get('kind')}:{actor.get('id')}", "by_act": act,
                                  "superseded_by": a.get("superseded_by"), "provenance": a.get("provenance")})
            role(act.get("pr"), DECISION_SHORT[name] + " (by_act)")
        elif name == "evidence.admitted":
            kind = a.get("kind")
            ev_counts[kind] = ev_counts.get(kind, 0) + 1
            if kind == "pull_request":
                ref_txt = str(a.get("ref") or "")
                role(int(ref_txt[1:]) if re.fullmatch(r"#[1-9][0-9]{0,8}", ref_txt) else None, "evidence")
            elif kind == "relationship":
                role(a.get("pr"), f"{a.get('related_decision')} {a.get('relation')}")
            elif kind == "trace":
                cited_traces.append(a.get("trace_id"))
        elif name == "objection.raised":
            ev_counts["objection"] = ev_counts.get("objection", 0) + 1
            role(a.get("pr"), "objection")
        elif name == "trace.incomplete":
            res["gaps"] += [str(r)[:300] for r in a.get("reasons") or []]
    res["provenance"] = prov
    res["evidence"] = dict(sorted(ev_counts.items(), key=lambda kv: str(kv[0])))
    res["cited_traces"] = {"cited": len(cited_traces),
                           "in_store": sum(1 for t in cited_traces if isinstance(t, str) and t in loaded)}
    summaries = {t: summarize(t, e) for t, e in loaded.items()}
    numbers = sorted(roles)
    res["not_followed"] = numbers[max_prs:]
    totals = {"prs": 0, "named_by_a_trace": 0, "ci_host_observed": 0, "ci_qemu_observed": 0, "merge_observed": 0,
              "merge_reconstructed": 0, "metal_observed": 0, "release_artifacts_observed": 0,
              "release_signature_observed": 0}
    notes = set()
    for n in numbers[:max_prs]:
        one = lineage(pr=n, git=git, ref=ref, traces=summaries)
        labels = {ln["link"]: ln["label"] for ln in one["links"]}
        res["prs"].append({"pr": n, "roles": roles[n], "links": labels, "merge_commits": one["merge_commits"],
                           "traces": sorted({t for ln in one["links"] for t in ln["traces"]}),
                           "details": {ln["link"]: ln["detail"] for ln in one["links"]}})
        notes.update(one["notes"])
        totals["prs"] += 1
        totals["named_by_a_trace"] += labels["pr"] != MISSING
        totals["ci_host_observed"] += labels["ci-host"] == OBSERVED
        totals["ci_qemu_observed"] += labels["ci-qemu"] == OBSERVED
        totals["merge_observed"] += labels["merge"] == OBSERVED
        totals["merge_reconstructed"] += labels["merge"] == RECONSTRUCTED
        totals["metal_observed"] += labels["metal"] == OBSERVED
        totals["release_artifacts_observed"] += labels["release-artifacts"] == OBSERVED
        totals["release_signature_observed"] += labels["release-signature"] == OBSERVED
    res["totals"] = totals
    res["notes"] += sorted(notes)
    if res["not_followed"]:
        res["notes"].append(f"{len(res['not_followed'])} pull request(s) over the cap of {max_prs} not followed: "
                            + ", ".join(f"#{n}" for n in res["not_followed"][:20]))
    if git is None:
        res["notes"].append("no git (--no-git): no squash-merge join; a merge only a commit subject shows is missing")
    return res


def decision_lineage_text(res: dict) -> str:
    out = [f"decision lineage of {res['decision_id']}"]
    dt = res["decision_trace"]
    if dt is None:
        return "\n".join(out + [f"  note: {n}" for n in res["notes"]]) + "\n"
    others = len(res["candidates"]) - 1
    out.append(f"  decision trace {_short(dt['trace_id'])} ({dt['source']}), {dt['events']} event(s); provenance: "
               + ", ".join(f"{k} {v}" for k, v in sorted(res["provenance"].items()))
               + (f"; {others} other decision trace(s) of it not used" if others else ""))
    for e in res["events"]:
        mark = "" if e.get("provenance") == RECONSTRUCTED else f" [{e.get('provenance')}]"
        if e["event"] in ("opened", "revised"):
            out.append(f"  {e['at']} {e['event']:<10} {str(e.get('commit') or '')[:9]} "
                       f"{'#' + str(e['pr']) if e['pr'] else 'PR not recorded'} status={e.get('status_line')}{mark}")
        else:
            act = e.get("by_act") or {}
            s = f"  {e['at']} {e['event']:<10} by {e['by']}, by_act {act.get('kind')} of #{act.get('pr')} " \
                f"by {act.get('by')} commit {str(act.get('commit') or '')[:9]}"
            if e.get("superseded_by"):
                s += f"; superseded by {e['superseded_by']}"
            out.append(s + mark)
    ev = res["evidence"]
    out.append("  evidence admitted: " + (", ".join(f"{k} {v}" for k, v in ev.items()) or "none")
               + f"; cited traces in the store: {res['cited_traces']['in_store']} of {res['cited_traces']['cited']}")
    if res["gaps"]:
        out.append(f"  gaps the reconstruction recorded: {len(res['gaps'])} (decisions.py show lists them)")
    out.append(f"  pull requests it names: {len(res['prs']) + len(res['not_followed'])} "
               f"(followed {len(res['prs'])}; traces read: {res['traces_read']})")
    for p in res["prs"]:
        by = {}
        for k in LINKS:
            by.setdefault(p["links"][k], []).append(k)
        parts = [f"{lab}: {', '.join(by[lab])}" for lab in (OBSERVED, RECONSTRUCTED, REFERENCED, MISSING) if lab in by]
        out.append(f"  #{p['pr']:<6} [{', '.join(p['roles'])}] " + "; ".join(parts))
    t = res["totals"]
    out.append(f"  totals over {t['prs']} PR(s): named by a trace {t['named_by_a_trace']}; CI (host) observed "
               f"{t['ci_host_observed']}; QEMU observed {t['ci_qemu_observed']}; merge observed {t['merge_observed']}, "
               f"reconstructed {t['merge_reconstructed']}; metal {t['metal_observed']}; release artifacts "
               f"{t['release_artifacts_observed']}, signed {t['release_signature_observed']}")
    for n in res["notes"]:
        out.append(f"  note: {n}")
    return "\n".join(out) + "\n"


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
        jp.add_argument("--kind", choices=JOB_KINDS, default="factory",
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
    vp.add_argument("--deny", metavar="FILE",
                    help="ADR 0088 D2: keywords of confidential topics, one per line; evidence.admitted must not match")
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
    for name, src, hlp in (("ci-emit", "--results", "gate-results.json (tools/ci/gates.sh) as a `ci` run's trace (A2.2)"),
                           ("metal-emit", "--bench", "the bench's report as a `metal` run's gate.ran (A2.3)")):
        ep = sub.add_parser(name, help=hlp + "; always exits 0")
        ep.add_argument(src, dest="src", required=True)
        ep.add_argument("--out", required=True, help="the directory trace.jsonl is written to (only if it validates)")
        ep.add_argument("--workflow", help="default: $GITHUB_WORKFLOW")
        ep.add_argument("--run-id", help="default: $GITHUB_RUN_ID")
        ep.add_argument("--repo", help="default: $GITHUB_REPOSITORY")
        ep.add_argument("--sha", help="the commit the run is about (default: the pull request head, else $GITHUB_SHA)")
        ep.add_argument("--pr", type=int, help="the pull request (default: from the event or $GITHUB_REF)")
        if name == "metal-emit":   # phase 9 (M5): what the runner knows without a kernel change
            ep.add_argument("--results", help="gate-results.json: the gate's window (ts less its seconds)")
            ep.add_argument("--log", help="the gate's log: raw_evidence is its sha256 and its path in the artifact")
            ep.add_argument("--artifact", help="the name of the artifact the log is uploaded in")
            ep.add_argument("--fixture", help="the test script: fixture is its repository path and git blob id")
    dp = sub.add_parser("drill-emit", help="a drill run's output (tools/factory/drill.sh, and tools/ci/heal/"
                                           "trace_drill.py) as a `ci` run's trace, producer drill; always exits 0")
    dp.add_argument("--log", required=True, help="the output of tools/factory/drill.sh, saved to a file")
    dp.add_argument("--heal-log", help="the output of python3 -I tools/ci/heal/trace_drill.py, saved to a file")
    dp.add_argument("--out", required=True, help="the directory trace.jsonl is written to (only if it validates)")
    dp.add_argument("--workflow", help="default: $GITHUB_WORKFLOW")
    dp.add_argument("--run-id", help="default: $GITHUB_RUN_ID")
    dp.add_argument("--repo", help="default: $GITHUB_REPOSITORY")
    dp.add_argument("--sha", help="the drilled commit (default: $GITHUB_SHA, else git HEAD)")
    rp2 = sub.add_parser("release-emit", help="the release candidate's SHA256SUMS, checked against the files, as a "
                                              "`release` run's artifact.built events (A2.3); always exits 0")
    rp2.add_argument("--sums", required=True, help="dist-release/SHA256SUMS")
    rp2.add_argument("--dir", required=True, help="the directory the SHA256SUMS names are read from")
    rp2.add_argument("--out", required=True, help="the directory trace.jsonl is written to (never --dir: it is "
                                                  "attached to the release)")
    rp2.add_argument("--workflow", help="default: $GITHUB_WORKFLOW")
    rp2.add_argument("--run-id", help="default: $GITHUB_RUN_ID")
    rp2.add_argument("--repo", help="default: $GITHUB_REPOSITORY")
    rp2.add_argument("--sha", help="the commit the release was built from (default: $GITHUB_SHA)")
    rp2.add_argument("--tag", help="default: $GITHUB_REF_NAME when $GITHUB_REF is a tag")
    sp = sub.add_parser("release-signed", help="the operator, offline, after signing: one artifact.signed event "
                                               "(person:<login>) in the release run's trace (A2.3); signs nothing")
    sp.add_argument("--name", required=True, help="the signed artifact's file name")
    sp.add_argument("--sha256", required=True, help="its sha256 (64 hex)")
    sp.add_argument("--key-id", action="append", required=True, help="a public key id (repeat for each key)")
    sp.add_argument("--signature-digest", action="append", required=True,
                    help="sha256:<64 hex> of a signature (repeat for each)")
    sp.add_argument("--login", required=True, help="the GitHub login of the person who signed")
    sp.add_argument("--run-id", required=True, help="the release.yml run that built the candidate")
    sp.add_argument("--repo", required=True, help="OWNER/NAME")
    sp.add_argument("--sha", required=True, help="the full commit id the release was built from")
    sp.add_argument("--tag", help="the release tag")
    sp.add_argument("--workflow", default="release", help="the release run's workflow name (default: %(default)s)")
    sp.add_argument("--out", required=True, help="docs/factory/traces/releases/<tag>/signed.jsonl")
    lp = sub.add_parser("lineage", help="read-only: the chain of one change (A2.5)")
    lq = lp.add_mutually_exclusive_group(required=True)
    lq.add_argument("--commit")
    lq.add_argument("--pr", type=int)
    lq.add_argument("--decision", help="adr:NNNN: the decision's events, then the lineage of every pull request it "
                                       "names (ADR 0088, phase 5a)")
    lp.add_argument("--decisions", default=DECISIONS_DIR, help="the committed decision traces, <adr-NNNN>/trace.jsonl "
                                                               "(default: %(default)s)")
    lp.add_argument("--archive", default=ARCHIVE_DIR, help="archived traces, any depth (default: %(default)s)")
    lp.add_argument("--traces", default=TRACES_DIR, help="hand-committed traces, top level (default: %(default)s)")
    lp.add_argument("--pr-body", help="the pull request body, for its `Session trace:` line")
    lp.add_argument("--sessions", help="the local session traces (.claude/cortex/sessions): a referenced session is "
                                       "observed only when its trace is here and its head matches")
    lp.add_argument("--ref", default="origin/main", help="where squash merges are looked for (default: %(default)s)")
    lp.add_argument("--no-git", action="store_true", help="no squash-merge join through git")
    lp.add_argument("--json", action="store_true")
    srp = sub.add_parser("session-ref", help="the `Session trace:` line of a local session trace (A2.4), for a pull "
                                             "request body")
    srp.add_argument("--session-dir", required=True, help="the session traces (.claude/cortex/sessions)")
    sq = srp.add_mutually_exclusive_group(required=True)
    sq.add_argument("--latest", action="store_true", help="the session trace written last")
    sq.add_argument("--trace-id")
    a = ap.parse_args(argv)
    if a.cmd == "session-ref":
        try:
            print(session_ref(a.session_dir, None if a.latest else a.trace_id))
        except (ValueError, OSError) as e:
            print(f"FAIL: session-ref: {e}", file=sys.stderr)
            return 2
        return 0
    if a.cmd in ("ci-emit", "metal-emit"):
        extra = {k: getattr(a, k) for k in ("results", "log", "artifact", "fixture")} if a.cmd == "metal-emit" else {}
        fn = ci_emit if a.cmd == "ci-emit" else metal_emit
        fn(a.src, a.out, repo=a.repo, run_id=a.run_id, sha=a.sha, pr=a.pr, workflow=a.workflow, **extra)
        return 0
    if a.cmd == "drill-emit":
        drill_emit(a.log, a.out, heal_log=a.heal_log, repo=a.repo, run_id=a.run_id, sha=a.sha, workflow=a.workflow)
        return 0
    if a.cmd == "release-emit":
        if os.path.realpath(a.out) == os.path.realpath(a.dir) or \
                os.path.realpath(a.out).startswith(os.path.realpath(a.dir) + os.sep):
            print("trace: release-emit: --out is inside --dir (it would be attached to the release); nothing written")
            return 0
        release_emit(a.sums, a.dir, a.out, tag=a.tag, repo=a.repo, run_id=a.run_id, sha=a.sha, workflow=a.workflow)
        return 0
    if a.cmd == "release-signed":
        try:
            res = release_signed(a.out, a.name, a.sha256, a.key_id, a.signature_digest, a.login, a.run_id, a.repo,
                                 a.sha, tag=a.tag, workflow=a.workflow)
        except (ValueError, OSError) as e:
            print(f"FAIL: release-signed: {e}", file=sys.stderr)
            return 2
        print(f"trace: artifact.signed by person:{a.login} -> {res['path']} ({res['events']} event(s), trace "
              f"{res['trace_id']}, head {res['head']}); commit it by pull request")
        return 0
    if a.cmd == "lineage" and a.decision:
        try:
            res = decision_lineage(a.decision, decisions_dir=a.decisions, archive_dir=a.archive, traces_dir=a.traces,
                                   git=None if a.no_git else _git_default, ref=a.ref)
        except ValueError as e:
            print(f"FAIL: lineage: {e}", file=sys.stderr)
            return 2
        sys.stdout.write(json.dumps(res, indent=1, sort_keys=True) + "\n" if a.json else decision_lineage_text(res))
        return 0 if res["decision_trace"] else 1
    if a.cmd == "lineage":
        commit = (a.commit or "").strip().lower() or None
        if commit and not SHA_RX.match(commit):
            if a.no_git or not re.fullmatch(r"[0-9a-f]{7,39}", commit):
                print(f"FAIL: lineage: --commit must be a full sha{'' if a.no_git else ' or an abbreviation git knows'}",
                      file=sys.stderr)
                return 2
            try:
                commit = _git_default(["rev-parse", "--verify", "--quiet", commit + "^{commit}"]).strip()
            except Exception:  # noqa: BLE001
                print("FAIL: lineage: git does not know that commit", file=sys.stderr)
                return 2
        if a.pr is not None and a.pr < 1:
            print("FAIL: lineage: --pr must be a positive integer", file=sys.stderr)
            return 2
        body = None
        if a.pr_body:
            try:
                with open(a.pr_body, encoding="utf-8", errors="replace") as f:
                    body = f.read(1024 * 1024)
            except OSError as e:
                print(f"FAIL: lineage: cannot read {a.pr_body}: {e}", file=sys.stderr)
                return 2
        res = lineage(commit=commit, pr=a.pr, archive_dir=a.archive, traces_dir=a.traces, pr_body=body,
                      git=None if a.no_git else _git_default, ref=a.ref, sessions_dir=a.sessions)
        sys.stdout.write(json.dumps(res, indent=1, sort_keys=True) + "\n" if a.json else lineage_text(res))
        return 0
    if a.cmd in ("job-start", "job-end", "emit"):
        return _job_cmd(a)
    if a.cmd == "validate":
        expect = [p for p in a.expect_producers.split(",") if p]
        deny = load_deny(a.deny) if a.deny else None
        bad = 0
        for path in a.files:
            try:
                probs = validate(read_lines(path), expect, across=not a.one_job, deny=deny)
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
