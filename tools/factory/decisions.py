#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Decision provenance (ADR 0088), proof of concept (D4): how a decision was made, as events a person can replay.

    decisions.py reconstruct --adr NNNN --out DIR [--ref origin/main] [--repo OWNER/NAME] [--offline] [--deny F]
        Rebuild the history of one ADR from git (and, unless --offline, `gh pr view`, read-only) as one ADR 0085
        envelope trace, DIR/trace.jsonl. Every event is `reconstructed` and names its source:
          - the first commit of the ADR file is decision.opened, each later one decision.revised (the git blob id of
            the file at that commit, the previous one, the commit subject as the why, the PR from the `(#N)` suffix,
            the author's login from a GitHub noreply email, else not_recorded);
          - a commit whose status line turns to Accepted or Rejected is decision.accepted / decision.rejected, by the
            person who merged its pull request, with that merge as by_act. Offline, or when gh cannot say, no
            acceptance is written: a trace.incomplete event says who accepted is unknown. The person is never guessed;
          - a review with state CHANGES_REQUESTED is objection.raised (source: the review); APPROVED reviews are kept
            on the acceptance as by_act candidates;
          - the traces, research sources and pull requests the ADR text cites are evidence.admitted (source: the
            commit that first added the citation);
          - another ADR whose status paragraph says it supersedes this one is decision.superseded (by the person who
            merged that change); one that extends or amends it is evidence.admitted with the relationship.
    decisions.py emit --adr NNNN --record FILE --deny FILE --out DIR [--pr N] [--commit SHA] [--ref REF]
        The observed producer (ADR 0088 D3.2): the decision record the ADR's pull request carries
        (docs/factory/decisions/adr-NNNN/record.json, schema RECORD_SCHEMA) as observed events, appended to the
        revision's decision trace in an archive-shaped DIR (<YYYY-MM>/<trace id>/trace.jsonl, the trace id of
        decision_trace_id with the ADR's head commit, so the reconstruction of the same revision is the same trace):
        decision.revised (who changed it and why), alternative.proposed, objection.raised, experiment.completed,
        evidence.admitted. It never writes decision.accepted, .rejected or .superseded: those are a person's merge
        or APPROVED review, read only by reconstruction (D2); a record that asks for one is refused. Without a
        deny-list it writes nothing (exit 2, Amendment A1.1); a record that matches it is refused with a count, never
        the keyword (exit 1).
    decisions.py show --trace FILE
        A plain-text timeline, one line per event, its provenance marked on each line.

Standard library only. Reads git and gh; writes only DIR/trace.jsonl (reconstruct) or the one trace file (emit).
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile

FACTORY = os.path.dirname(os.path.abspath(__file__))


def tracemod():
    """tools/factory/trace.py under the name the other factory tools give it (`trace` is a standard module)."""
    mod = sys.modules.get("factory_trace")
    if mod is None:
        spec = importlib.util.spec_from_file_location("factory_trace", os.path.join(FACTORY, "trace.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["factory_trace"] = mod
        spec.loader.exec_module(mod)
    return mod


tr = tracemod()

PRODUCER = "reconstruct"
RUN_TYPE = "adr"
ADR_RX = re.compile(r"^[0-9]{4}$")
PR_SUFFIX_RX = re.compile(r"\(#([0-9]+)\)\s*$")
NOREPLY_RX = re.compile(r"^[0-9]+\+([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)@users\.noreply\.github\.com$")
STATUS_RX = re.compile(r"^\*\*Status:\*\*")
TRACE_REF_RX = re.compile(r"docs/factory/traces/[A-Za-z0-9_.-]+\.jsonl")
SOURCE_REF_RX = re.compile(r"docs/research/[A-Za-z0-9_.-]+\.md")
PR_REF_RX = re.compile(r"(?<![\w#&/])#([0-9]{3,6})(?![0-9])")
NOT_RECORDED = "not_recorded"
PR_JSON = "mergedBy,reviews,mergeCommit,mergedAt"
# The order of events that share a time: what the commit did first, then what it cited, then the governance act.
RANK = {"decision.opened": 0, "decision.revised": 0, "objection.raised": 1, "evidence.admitted": 2,
        "decision.accepted": 3, "decision.rejected": 3, "decision.superseded": 3, "trace.incomplete": 9}


# ---------------------------------------------------------------- git and gh (read-only)
def git(cwd: str, *args) -> str:
    return subprocess.run(["git", "-C", cwd, *args], check=True, capture_output=True, text=True).stdout


def gh_run(args) -> bytes:
    """`gh` with these arguments, read-only, its stdout. Raises on failure."""
    return subprocess.run(["gh", *args], check=True, capture_output=True, timeout=120).stdout


def utc(ts: str) -> str:
    """An ISO 8601 time with any offset, as RFC 3339 UTC (…Z)."""
    d = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return d.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def repo_from_origin(cwd: str) -> str:
    try:
        url = git(cwd, "remote", "get-url", "origin").strip()
    except (subprocess.CalledProcessError, OSError):
        return ""
    m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$", url)
    return m.group(1) if m else ""


def find_adr(cwd: str, ref: str, number: str) -> str:
    names = [n for n in git(cwd, "ls-tree", "--name-only", ref, "docs/adr/").splitlines()
             if re.match(rf"^docs/adr/{number}-[^/]+\.md$", n)]
    if len(names) != 1:
        raise ValueError(f"ADR {number}: {len(names)} files docs/adr/{number}-*.md at {ref}")
    return names[0]


def history(cwd: str, ref: str, path: str) -> list:
    """Every commit that touched the file (following renames), oldest first: sha, times, author, subject, the path
    the file had at that commit."""
    out = git(cwd, "log", "--follow", "--name-only", "--format=%x01%H%x00%aI%x00%cI%x00%ae%x00%s", ref, "--", path)
    commits = []
    for chunk in out.split("\x01")[1:]:
        head, _, rest = chunk.partition("\n")
        sha, authored, committed, email, subject = head.split("\x00", 4)
        files = [ln for ln in rest.splitlines() if ln.strip()]
        commits.append({"sha": sha, "authored": utc(authored), "committed": utc(committed), "email": email,
                        "subject": subject, "path": files[0] if files else path})
    return list(reversed(commits))


def pr_number(subject: str):
    m = PR_SUFFIX_RX.search(subject or "")
    return int(m.group(1)) if m else None


def login_of(email: str) -> str:
    """The GitHub login a `<id>+<login>@users.noreply.github.com` email names; else not_recorded."""
    m = NOREPLY_RX.match(email or "")
    return m.group(1) if m else NOT_RECORDED


def status_paragraph(text: str) -> str:
    lines, on = [], False
    for ln in text.splitlines():
        if not on and STATUS_RX.match(ln):
            on = True
        if on:
            if not ln.strip():
                break
            lines.append(ln.strip())
    return " ".join(lines)


def status_class(text: str) -> str:
    """accepted | rejected | superseded | proposed | other, from the first bold phrase of the status line. Older ADRs
    say "Ratified" for accepted (ADR 0047 and its era); it is the same claim, and it still needs a person's act
    (ADR 0088 D2) before a decision.accepted is written."""
    para = status_paragraph(text)
    m = re.match(r"^\*\*Status:\*\*\s*[^*]*\*\*(.+?)\*\*", para)
    head = (m.group(1) if m else para).lower()
    for word, cls in (("rejected", "rejected"), ("superseded", "superseded"), ("accepted", "accepted"),
                      ("ratified", "accepted"), ("proposed", "proposed")):
        if word in head:
            return cls
    return "other" if para else "none"


def relations(text: str, number: str) -> list:
    """What another ADR's status paragraph says it does to ADR `number`: supersedes, amends or extends."""
    para = status_paragraph(text)
    out = []
    for sentence in re.split(r"(?<=[.;])\s+", para):
        if not re.search(rf"(ADR {number}\b|\]\({number}-)", sentence):
            continue
        low = sentence.lower()
        if re.search(r"\bsupersedes\b(?!\s+(none|no\b|nothing))", low):
            out.append("supersedes")
        elif re.search(r"\bamends\b", low):
            out.append("amends")
        elif re.search(r"\bextends\b", low):
            out.append("extends")
    return sorted(set(out))


# ---------------------------------------------------------------- reconstruction
class Reconstruction:
    def __init__(self, cwd, ref, number, repo, offline, gh_fn, deny):
        self.cwd, self.ref, self.number, self.repo = cwd, ref, number, repo
        self.offline, self.gh = offline, gh_fn or gh_run
        self.deny = deny or []
        self.did = f"adr:{number}"
        self.items = []          # (occurred_at, rank, order, key, spec)
        self.gaps = []           # reasons the trace is incomplete
        self.withheld = 0
        self._pr = {}

    def add(self, when, spec, key=None):
        self.items.append((when, RANK.get(spec["name"], 5), len(self.items), key, spec))

    def gap(self, text):
        self.gaps.append(" ".join(text.split())[:300])

    def pr_info(self, n):
        """The pull request as gh reports it, or (None, why)."""
        if self.offline:
            return None, "offline"
        if n not in self._pr:
            try:
                doc = json.loads(self.gh(["pr", "view", str(n), "--repo", self.repo, "--json", PR_JSON]).decode("utf-8"))
                self._pr[n] = (doc, None) if isinstance(doc, dict) else (None, "gh gave no object")
            except Exception as e:  # noqa: BLE001 — recorded as a gap, never guessed around
                self._pr[n] = (None, f"gh pr view failed ({type(e).__name__})")
        return self._pr[n]

    def person_act(self, pr, main_commit):
        """(actor, by_act, approvals) for the merge of `pr`, or (None, why, []). Only a person's own merge counts."""
        if pr is None:
            return None, "the commit names no pull request", []
        doc, why = self.pr_info(pr)
        if doc is None:
            return None, why, []
        approvals = [{"review": r.get("id"), "by": (r.get("author") or {}).get("login"), "pr": pr}
                     for r in doc.get("reviews") or [] if r.get("state") == "APPROVED" and r.get("id")]
        mb = doc.get("mergedBy") or {}
        login = mb.get("login")
        if not login:
            return None, f"#{pr} has no mergedBy", approvals
        if mb.get("is_bot") or not tr.PERSON_LOGIN_RX.match(login):
            return None, f"#{pr} was merged by an account that is not a person", approvals
        act = {"kind": "merge", "pr": pr, "by": login, "commit": main_commit}
        mc = (doc.get("mergeCommit") or {}).get("oid")
        if isinstance(mc, str) and tr.SHA_RX.match(mc):
            act["github_merge_commit"] = mc
        if isinstance(doc.get("mergedAt"), str) and doc["mergedAt"]:
            act["merged_at"] = utc(doc["mergedAt"])
        return {"kind": "person", "id": login}, act, approvals

    def author_actor(self, c):
        login = login_of(c["email"])
        return ({"kind": "person", "id": login} if login != NOT_RECORDED else {"kind": "job", "id": PRODUCER}), login

    def url_commit(self, sha):
        return f"https://github.com/{self.repo}/commit/{sha}"

    def url_pr(self, n):
        return f"https://github.com/{self.repo}/pull/{n}"

    def run(self):
        path = find_adr(self.cwd, self.ref, self.number)
        commits = history(self.cwd, self.ref, path)
        if not commits:
            raise ValueError(f"{path}: no commits at {self.ref}")
        texts, prev_blob, prev_class = {}, None, None
        for i, c in enumerate(commits):
            blob = git(self.cwd, "rev-parse", f"{c['sha']}:{c['path']}").strip()
            text = git(self.cwd, "cat-file", "blob", blob)
            texts[c["sha"]] = text
            c["blob"] = blob
            cls = status_class(text)
            pr = pr_number(c["subject"])
            actor, login = self.author_actor(c)
            attrs = {"decision_id": self.did, "provenance": "reconstructed", "source": f"commit:{c['sha']}",
                     "revision": blob, "commit": c["sha"], "pr": pr if pr is not None else NOT_RECORDED,
                     "author": login, "status_line": cls, "path": c["path"], "why": c["subject"][:200]}
            if prev_blob:
                attrs["previous_revision"] = prev_blob
            evidence = [self.url_commit(c["sha"])] + ([self.url_pr(pr)] if pr else [])
            name = "decision.opened" if i == 0 else "decision.revised"
            self.add(c["committed"], {"name": name, "actor": actor, "attrs": attrs, "evidence": evidence},
                     key=c["sha"])
            if cls in ("accepted", "rejected") and cls != prev_class:
                self.governance(f"decision.{cls}", c, pr, cause=c["sha"])
            prev_blob, prev_class = blob, cls
            if pr is not None:
                self.reviews(pr, c["sha"])
        if self.offline:
            self.gap("reviews of the pull requests were not read (offline)")
        self.evidence(commits, texts)
        self.related(path)
        return path, commits

    def governance(self, name, c, pr, cause, extra=None):
        actor, act, approvals = self.person_act(pr, c["sha"])
        if actor is None:
            self.gap(f"{name} at commit {c['sha'][:12]}" + (f" (#{pr})" if pr else "")
                     + f": who {name.split('.')[1]} it is unknown ({act}); no {name} event was written")
            return
        attrs = {"decision_id": self.did, "provenance": "reconstructed", "source": f"pr:{pr}", "by_act": act,
                 "revision": c["blob"], "commit": c["sha"]}
        if approvals:
            attrs["by_act_candidates"] = approvals
        attrs.update(extra or {})
        self.add(act.get("merged_at") or c["committed"],
                 {"name": name, "actor": actor, "attrs": attrs,
                  "evidence": [self.url_pr(pr), self.url_commit(c["sha"])], "cause": cause})

    def reviews(self, pr, sha):
        doc, _why = self.pr_info(pr)
        if doc is None:
            if not self.offline:
                self.gap(f"reviews of #{pr} not read ({_why})")
            return
        for r in doc.get("reviews") or []:
            if r.get("state") != "CHANGES_REQUESTED" or not r.get("id"):
                continue
            login = (r.get("author") or {}).get("login") or ""
            kind = "person" if tr.PERSON_LOGIN_RX.match(login) else "bot"
            attrs = {"decision_id": self.did, "provenance": "reconstructed", "source": f"review:{r['id']}",
                     "pr": pr, "state": "CHANGES_REQUESTED", "objects_to": f"commit:{sha}"}
            body = r.get("body") or ""
            if body:
                attrs["body_digest"] = tr.digest(body)   # the text stays on GitHub; the event names it by digest
            when = r.get("submittedAt")
            self.add(utc(when) if when else self._time_of(sha),
                     {"name": "objection.raised", "actor": {"kind": kind, "id": login or NOT_RECORDED},
                      "attrs": attrs, "evidence": [self.url_pr(pr)]})

    def _time_of(self, sha):
        return next(w for w, _, _, k, _ in self.items if k == sha)

    def evidence(self, commits, texts):
        """Every trace, research source and pull request the ADR text cites at `ref`, admitted at the commit that
        first added the citation."""
        final = texts[commits[-1]["sha"]]
        refs = []
        for rx, kind in ((TRACE_REF_RX, "trace"), (SOURCE_REF_RX, "source")):
            refs += [(kind, m, re.compile(re.escape(m))) for m in sorted(set(rx.findall(final)))]
        refs += [("pull_request", f"#{n}", re.compile(rf"(?<![\w#&/])#{n}(?![0-9])"))
                 for n in sorted(set(PR_REF_RX.findall(final)), key=int)]
        for kind, ref, rx in refs:
            first = next(c for c in commits if rx.search(texts[c["sha"]]))
            actor, login = self.author_actor(first)
            attrs = {"decision_id": self.did, "provenance": "reconstructed", "source": f"commit:{first['sha']}",
                     "kind": kind, "ref": ref, "revision": first["blob"], "added_by": login}
            ev = []
            if kind == "pull_request":
                ev.append(self.url_pr(ref[1:]))
                attrs["label"] = f"pull request {ref}"
            else:
                attrs["label"] = f"{kind} {os.path.basename(ref)}"
                try:
                    data = subprocess.run(["git", "-C", self.cwd, "show", f"{self.ref}:{ref}"], check=True,
                                          capture_output=True).stdout
                    attrs["digest"] = tr.digest(data)
                    if kind == "trace":
                        first_line = data.decode("utf-8").splitlines()[0]
                        attrs["trace_id"] = json.loads(first_line)["trace"]["trace_id"]
                except (subprocess.CalledProcessError, ValueError, KeyError, IndexError):
                    attrs["digest"] = NOT_RECORDED
                    self.gap(f"cited {kind} {ref} is not in the tree at {self.ref}")
                ev.append(f"https://github.com/{self.repo}/blob/{first['sha']}/{ref}")
            if self.deny and any(tr.denied(s, self.deny) for s in list(tr._strings(attrs)) + ev):
                self.withheld += 1
                continue
            self.add(first["committed"], {"name": "evidence.admitted", "actor": actor, "attrs": attrs,
                                          "evidence": ev, "cause": first["sha"]})
        if self.withheld:
            self.gap(f"{self.withheld} cited item(s) matched the deny-list and were not admitted; such evidence "
                     "enters only by digest and a neutral label (ADR 0088 D2)")

    def related(self, path):
        """Other ADRs whose status paragraph names this one: supersedes -> decision.superseded; extends or amends ->
        evidence.admitted with the relationship."""
        for other in git(self.cwd, "ls-tree", "--name-only", self.ref, "docs/adr/").splitlines():
            m = re.match(r"^docs/adr/([0-9]{4})-[^/]+\.md$", other)
            if not m or other == path:
                continue
            text = git(self.cwd, "show", f"{self.ref}:{other}")
            rels = relations(text, self.number)
            if not rels:
                continue
            hist = history(self.cwd, self.ref, other)
            for rel in rels:
                first = None
                for c in hist:
                    t = git(self.cwd, "show", f"{c['sha']}:{c['path']}")
                    if rel in relations(t, self.number):
                        c["blob"] = git(self.cwd, "rev-parse", f"{c['sha']}:{c['path']}").strip()
                        first = c
                        break
                if first is None:
                    continue
                pr = pr_number(first["subject"])
                other_id = f"adr:{m.group(1)}"
                if rel == "supersedes":
                    self.governance("decision.superseded", first, pr, cause=None,
                                    extra={"superseded_by": other_id, "path": other})
                    continue
                actor, login = self.author_actor(first)
                attrs = {"decision_id": self.did, "provenance": "reconstructed", "source": f"commit:{first['sha']}",
                         "kind": "relationship", "relation": rel, "related_decision": other_id, "ref": other,
                         "label": f"{other_id} {rel} {self.did}", "added_by": login,
                         "pr": pr if pr is not None else NOT_RECORDED}
                self.add(first["committed"], {"name": "evidence.admitted", "actor": actor, "attrs": attrs,
                                              "evidence": [self.url_commit(first["sha"])]})

    def write(self, out_path, tid=None):
        tid = tid or decision_trace_id(self.repo, self.did)
        root = tr.attempt_span_id(tid, 1)
        if os.path.exists(out_path):
            os.unlink(out_path)
        em = tr.Emitter(out_path, PRODUCER, tid,
                        {"kind": "decision", "type": RUN_TYPE, "attempt": 1, "correlation_id": self.did},
                        {"kind": "job", "id": PRODUCER}, env={})
        ids = {}
        last = max(w for w, *_ in self.items)
        if self.gaps:
            self.add(last, {"name": "trace.incomplete", "actor": None,
                            "attrs": {"reasons": self.gaps[:40]}, "evidence": []})
        for when, _rank, _order, key, spec in sorted(self.items, key=lambda x: (x[0], x[1], x[2])):
            cause = ids.get(spec.get("cause")) if spec.get("cause") else None
            ev = em.emit(spec["name"], "ok", span_id=tr.new_span_id(), parent_span_id=root,
                         causation_id=cause, attrs=spec["attrs"], evidence=spec.get("evidence") or (),
                         occurred_at=when, actor=spec.get("actor"))
            if ev is None:
                raise RuntimeError(f"could not write {spec['name']}")
            if key and spec["name"] in ("decision.opened", "decision.revised"):
                ids[key] = ev["event_id"]
        return tid


def decision_trace_id(repo: str, did: str, head_commit: str = None) -> str:
    """The trace id of a decision trace: from the repository and the decision id; with `head_commit` (the last
    commit that changed the ADR), one id per revision, the form the weekly archive keeps (ADR 0088 D3.2), so a new
    revision is a new trace beside the older one."""
    key = f"decision:{repo}:{did}" + (f"@{head_commit}" if head_commit else "")
    return "trc_" + hashlib.sha256(key.encode()).hexdigest()[:32]


def reconstruct(cwd, ref, number, out_dir, repo=None, offline=False, gh_fn=None, deny=None,
                per_revision=False) -> dict:
    """per_revision: the trace id names the ADR's head commit too (decision_trace_id), as the archive keeps it."""
    if not ADR_RX.match(str(number)):
        raise ValueError(f"not an ADR number: {number!r}")
    repo = repo or repo_from_origin(cwd) or "hookprobe/hookprobe"
    if not tr.REPO_RX.match(repo):
        raise ValueError(f"not OWNER/NAME: {repo!r}")
    rec = Reconstruction(cwd, ref, str(number), repo, offline, gh_fn, deny)
    path, commits = rec.run()
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, "trace.jsonl")
    tid = rec.write(out, decision_trace_id(repo, rec.did, commits[-1]["sha"]) if per_revision else None)
    lines = tr.read_lines(out)
    return {"path": path, "commits": len(commits), "events": len(lines), "trace_id": tid, "out": out,
            "head": tr.head_digest(lines), "gaps": list(rec.gaps), "withheld": rec.withheld,
            "head_commit": commits[-1]["sha"], "head_revision": commits[-1]["blob"],
            "problems": tr.validate(lines, deny=deny), "ref_commit": git(cwd, "rev-parse", ref).strip()}


# ---------------------------------------------------------------- emit: the observed producer (ADR 0088 D3.2)
# The record a pull request that changes an ADR carries, beside the ADR's committed reconstruction (a file rather
# than a fenced block in the ADR: the ADR stays prose a person reads; the record is data a tool parses, checked as
# a whole against a closed schema, and its own git history says when it changed).
EMIT_PRODUCER = "emit"
RECORD_SCHEMA = "hookprobe.factory.decision-record/1"
RECORD_REL = "docs/factory/decisions/adr-{number}/record.json"
RECORD_CAP = 256 * 1024
RECORD_KEYS = ("schema", "decision_id", "revision", "alternatives", "objections", "experiments", "evidence")
ENTRY_KEYS = {
    "revision": (("by", "why"), ()),
    "alternatives": (("id", "summary", "by"), ("recommended", "at")),
    "objections": (("by", "against"), ("text", "digest", "label", "at")),
    "experiments": (("what", "result", "by"), ("ref", "at")),
    "evidence": (("by",), ("link", "digest", "label", "at")),
}
# Who may be named, per part (ADR 0088 D1's table): gates run experiments and admit evidence; they never propose.
ACTOR_KINDS_FOR = {"revision": ("person", "agent"), "alternatives": ("person", "agent"),
                   "objections": ("person", "agent"), "experiments": ("person", "agent", "gate"),
                   "evidence": ("person", "agent", "gate")}
ENTRIES_MAX = 50
TEXT_CAP = {"why": 500, "summary": 500, "text": 500, "what": 500, "result": 200, "label": 120}
# A governance act is a person's merge or APPROVED review, never a line in a record (ADR 0088 D2).
GOVERNANCE_WORDS = ("accepted", "acceptance", "accept", "accepted_by", "rejected", "rejection", "reject",
                    "superseded", "supersession", "superseded_by", "by_act", "approved", "approval", "decided",
                    "decision", "verdict", "status")
GOVERNANCE_REASON = ("acceptance, rejection and supersession are a person's own act (the merge of the pull request "
                     "or an APPROVED review, ADR 0088 D2); a record cannot carry one")
ALT_ID_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
AGENT_ID_RX = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
LINK_RX = re.compile(r"^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~%!$&'()*+,;=:@/?#-]*)?$")
EXPERIMENT_REF_RX = re.compile(r"^(trace:trc_[0-9a-f]{32}|run:[0-9]{1,20}|https://github\.com/[\w./#?=&-]+)$")
AGAINST_RX = re.compile(r"^(alternative:[A-Za-z0-9][A-Za-z0-9._-]{0,31}|commit:[0-9a-f]{40}|revision)$")


class Refused(ValueError):
    """emit writes nothing: the record or its inputs are refused. `code` is the exit code (1, or 2 for no
    deny-list). The message never holds a deny-list keyword."""

    def __init__(self, msg, code=1):
        super().__init__(msg)
        self.code = code


def parse_actor(text, allowed) -> dict:
    """`person:<login>`, `agent:<id>` or `gate:<id>` as an envelope actor, or ValueError."""
    kind, _, ident = str(text or "").partition(":")
    if kind not in allowed:
        raise ValueError(f"must be {' or '.join(k + ':<id>' for k in allowed)}")
    if kind == "person" and not tr.PERSON_LOGIN_RX.match(ident):
        raise ValueError("person:<login> needs a GitHub login (no [bot])")
    if kind in ("agent", "gate") and not AGENT_ID_RX.match(ident):
        raise ValueError(f"{kind}:<id> needs a lower-case id")
    return {"kind": kind, "id": ident}


def _governance_asked(obj, where="record"):
    """Where the record names a governance act: a key from GOVERNANCE_WORDS, or a governance event name."""
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in GOVERNANCE_WORDS:
                out.append(f"{where}.{k}")
            out += _governance_asked(v, f"{where}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += _governance_asked(v, f"{where}[{i}]")
    elif isinstance(obj, str) and obj.strip().lower() in tr.GOVERNANCE_EVENTS:
        out.append(where)
    return out


def check_record(rec, number: str) -> list:
    """Every reason the record is not a valid RECORD_SCHEMA record for ADR `number`. Field paths only, never a
    value (a value may hold what the deny-list exists to keep out)."""
    if not isinstance(rec, dict):
        return ["the record must be a JSON object"]
    gov = _governance_asked(rec)
    if gov:
        return [f"{GOVERNANCE_REASON} (asked at {', '.join(gov[:5])})"]
    out = [f"unknown field `{k}`" for k in rec if k not in RECORD_KEYS]
    if rec.get("schema") != RECORD_SCHEMA:
        out.append(f"schema must be {RECORD_SCHEMA}")
    did = rec.get("decision_id")
    if not (isinstance(did, str) and re.match(rf"^adr:{number}(/[A-Za-z0-9][A-Za-z0-9.-]{{0,15}})?$", did)):
        out.append(f"decision_id must be adr:{number} or adr:{number}/<amendment> (ADR 0088 A1.2: ADRs only)")
    if not isinstance(rec.get("revision"), dict):
        out.append("revision must be an object: who changed the ADR in this pull request, and why")
    alt_ids = set()
    for part, (req, opt) in ENTRY_KEYS.items():
        items = [rec.get(part)] if part == "revision" else rec.get(part, [])
        if part == "revision" and not isinstance(items[0], dict):
            continue
        if not isinstance(items, list) or len(items) > ENTRIES_MAX:
            out.append(f"{part} must be a list of at most {ENTRIES_MAX}")
            continue
        for i, e in enumerate(items):
            where = part if part == "revision" else f"{part}[{i}]"
            if not isinstance(e, dict):
                out.append(f"{where} must be an object")
                continue
            out += [f"{where}: missing `{k}`" for k in req if k not in e]
            out += [f"{where}: unknown field `{k}`" for k in e if k not in req + opt]
            try:
                parse_actor(e.get("by"), ACTOR_KINDS_FOR[part])
            except ValueError as x:
                out.append(f"{where}.by: {x}")
            for k, cap in TEXT_CAP.items():
                if k in e and not (isinstance(e[k], str) and e[k].strip() and len(e[k]) <= cap):
                    out.append(f"{where}.{k}: a non-empty string of at most {cap} characters")
            if "at" in e and not (isinstance(e["at"], str) and tr.UTC_RX.match(e["at"])):
                out.append(f"{where}.at: RFC 3339 UTC (…Z)")
            if "digest" in e and not (isinstance(e["digest"], str) and tr.DIGEST_RX.match(e["digest"])):
                out.append(f"{where}.digest: sha256:<64 hex>")
            if part == "alternatives":
                if not (isinstance(e.get("id"), str) and ALT_ID_RX.match(e["id"])):
                    out.append(f"{where}.id: letters, digits, . _ - (at most 32)")
                elif e["id"] in alt_ids:
                    out.append(f"{where}.id: used twice")
                else:
                    alt_ids.add(e["id"])
                if "recommended" in e and not isinstance(e["recommended"], bool):
                    out.append(f"{where}.recommended: true or false")
            if part == "objections":
                if ("text" in e) == ("digest" in e):
                    out.append(f"{where}: exactly one of `text` or `digest` (+ `label`)")
                if "digest" in e and "label" not in e:
                    out.append(f"{where}: an objection cited by digest needs a neutral `label`")
                ag = e.get("against")
                if not (isinstance(ag, str) and AGAINST_RX.match(ag)):
                    out.append(f"{where}.against: alternative:<id>, commit:<40 hex> or revision")
                elif ag.startswith("alternative:") and ag.split(":", 1)[1] not in alt_ids:
                    out.append(f"{where}.against: names no alternative of this record")
            if part == "experiments" and "ref" in e and not (isinstance(e["ref"], str)
                                                            and EXPERIMENT_REF_RX.match(e["ref"])):
                out.append(f"{where}.ref: trace:trc_<32 hex>, run:<id> or a https://github.com/ link")
            if part == "evidence":
                if ("link" in e) == ("digest" in e):
                    out.append(f"{where}: exactly one of `link` or `digest` (+ `label`)")
                if "link" in e and not (isinstance(e["link"], str) and LINK_RX.match(e["link"])):
                    out.append(f"{where}.link: a https:// URL")
                if "digest" in e and "label" not in e:
                    out.append(f"{where}: evidence cited by digest needs a neutral `label` (ADR 0088 D2)")
    return out


def _keys_and_strings(obj):
    """Every string of a parsed record, its field names too (a refusal may name a field)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from _keys_and_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _keys_and_strings(v)
    elif isinstance(obj, str):
        yield obj


def deny_hits(rec, deny) -> int:
    """How many deny-list keywords the record's text (values and field names) matches. A count, never which."""
    return len({w for t in _keys_and_strings(rec) for w in tr.denied(t, deny)})


def load_deny_checked(path) -> list:
    """The deny-list, or Refused(code 2): none given, unreadable or empty means no new text is written (A1.1)."""
    if not path:
        raise Refused("no deny-list: new text is not written (ADR 0088 A1.1); pass --deny FILE", code=2)
    try:
        deny = tr.load_deny(path)
    except (OSError, UnicodeDecodeError) as e:
        raise Refused(f"no deny-list: it could not be read ({type(e).__name__}); new text is not written", code=2)
    if not deny:
        raise Refused("no deny-list: the file holds no keyword; new text is not written (ADR 0088 A1.1)", code=2)
    return deny


def revision_facts(cwd: str, ref: str, number: str, commit=None, run=None) -> dict:
    """The ADR's path at `ref`, its head commit (`commit` when given: it must have touched the file), the file's
    blob there and at the commit before, the commit's time and its `(#N)`. `run(args) -> stdout`: how git is run
    (default: git -C cwd; the archive passes its own)."""
    run = run or (lambda args: git(cwd, *args))
    names = [n for n in run(["ls-tree", "--name-only", ref, "docs/adr/"]).splitlines()
             if re.match(rf"^docs/adr/{number}-[^/]+\.md$", n)]
    if len(names) != 1:
        raise Refused(f"ADR {number}: {len(names)} files docs/adr/{number}-*.md at {ref}")
    path = names[0]
    head = commit or run(["log", "-1", "--format=%H", ref, "--", path]).strip()
    if not tr.SHA_RX.match(head or ""):
        raise Refused(f"ADR {number}: no commit of {path} at {ref}" if not commit else "--commit must be 40 hex")
    touched = run(["log", "-2", "--format=%H%x00%cI%x00%s", head, "--", path]).splitlines()
    if not touched or touched[0].split("\x00")[0] != head:
        raise Refused(f"commit {head[:12]} did not change {path}")
    _sha, committed, subject = touched[0].split("\x00", 2)
    facts = {"path": path, "commit": head, "committed": utc(committed), "subject": subject,
             "blob": run(["rev-parse", f"{head}:{path}"]).strip()}
    if len(touched) > 1:
        try:
            facts["previous"] = run(["rev-parse", f"{touched[1].split(chr(0))[0]}:{path}"]).strip()
        except subprocess.CalledProcessError:
            pass
    return facts


def record_events(rec, facts, repo, pr, record_rel, record_digest) -> list:
    """The observed events of one record, in order: (name, actor, attrs, evidence, occurred_at). No governance."""
    did = rec["decision_id"]
    base = {"decision_id": did, "provenance": "observed", "record": record_rel, "record_digest": record_digest,
            "revision": facts["blob"], "commit": facts["commit"]}
    pr_url = [f"https://github.com/{repo}/pull/{pr}"] if pr else []
    when = lambda e: e.get("at") or facts["committed"]   # noqa: E731
    rv = rec["revision"]
    attrs = dict(base, pr=pr if pr else NOT_RECORDED, why=rv["why"], path=facts["path"])
    if facts.get("previous"):
        attrs["previous_revision"] = facts["previous"]
    out = [("decision.revised", parse_actor(rv["by"], ACTOR_KINDS_FOR["revision"]), attrs,
            [f"https://github.com/{repo}/commit/{facts['commit']}"] + pr_url, facts["committed"])]
    for e in rec.get("alternatives") or []:
        a = dict(base, alternative=e["id"], summary=e["summary"])
        if "recommended" in e:
            a["recommended"] = e["recommended"]     # a recommendation, never an acceptance (ADR 0088 rule 1)
        out.append(("alternative.proposed", parse_actor(e["by"], ACTOR_KINDS_FOR["alternatives"]), a, pr_url,
                    when(e)))
    for e in rec.get("objections") or []:
        a = dict(base, objects_to=e["against"] if e["against"] != "revision" else f"revision:{facts['blob']}")
        a.update({k: e[k] for k in ("text", "digest", "label") if k in e})
        out.append(("objection.raised", parse_actor(e["by"], ACTOR_KINDS_FOR["objections"]), a, pr_url, when(e)))
    for e in rec.get("experiments") or []:
        a = dict(base, what=e["what"], result=e["result"])
        ev = list(pr_url)
        if "ref" in e:
            a["ref"] = e["ref"]
            ev = ([e["ref"]] if e["ref"].startswith("https://") else []) + ev
        out.append(("experiment.completed", parse_actor(e["by"], ACTOR_KINDS_FOR["experiments"]), a, ev, when(e)))
    for e in rec.get("evidence") or []:
        if "link" in e:
            a = dict(base, kind="link", ref=e["link"], label=e.get("label") or e["link"])
            ev = [e["link"]]
        else:
            a = dict(base, kind="digest", ref=e["digest"], digest=e["digest"], label=e["label"])
            ev = []
        out.append(("evidence.admitted", parse_actor(e["by"], ACTOR_KINDS_FOR["evidence"]), a, ev, when(e)))
    return out


def emit_into(trace_path: str, record_bytes: bytes, deny, number: str, facts: dict, repo: str, pr=None,
              record_rel=None) -> dict:
    """Append the record's observed events to the revision's decision trace at `trace_path` (created when absent;
    a reconstruction already there is kept byte for byte, the two merged in (occurred_at, producer, seq) order).
    Refused (nothing written) without a deny-list, on a deny-list hit, on a governance ask, on an invalid record,
    when this revision already holds emitted events, or when the result would not validate."""
    if not deny:
        raise Refused("no deny-list: new text is not written (ADR 0088 A1.1)", code=2)
    if len(record_bytes) > RECORD_CAP:
        raise Refused(f"the record is larger than {RECORD_CAP} bytes")
    try:
        rec = json.loads(record_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("the record is not JSON (UTF-8)")
    n = deny_hits(rec, deny)
    if n:
        raise Refused(f"the record matches the deny-list ({n} keyword(s)); nothing was written. Confidential "
                      "material enters only by digest and a neutral label (ADR 0088 D2)")
    problems = check_record(rec, number)
    if problems:
        raise Refused("the record is refused: " + "; ".join(problems[:10])
                      + (f"; … {len(problems) - 10} more" if len(problems) > 10 else ""))
    did_run = f"adr:{number}"
    tid = decision_trace_id(repo, did_run, facts["commit"])
    existing = tr.read_lines(trace_path) if os.path.exists(trace_path) else []
    for raw in existing:
        try:
            ev = json.loads(raw)
        except ValueError:
            raise Refused(f"{os.path.basename(trace_path)} holds a line that is not JSON; not appended to")
        if ev.get("trace", {}).get("trace_id") != tid:
            raise Refused("the existing trace is not this revision's decision trace")
        if ev.get("producer") == EMIT_PRODUCER:
            raise Refused(f"this revision ({facts['commit'][:12]}) already holds emitted events; a new revision of "
                          "the ADR is a new trace")
    record_rel = record_rel or RECORD_REL.format(number=number)
    specs = record_events(rec, facts, repo, pr, record_rel, tr.digest(record_bytes))
    root = tr.attempt_span_id(tid, 1)
    with tempfile.TemporaryDirectory(prefix="decisions-emit-") as tmp:
        scratch = os.path.join(tmp, "emit.jsonl")
        em = tr.Emitter(scratch, EMIT_PRODUCER, tid,
                        {"kind": "decision", "type": RUN_TYPE, "attempt": 1, "correlation_id": did_run},
                        {"kind": "job", "id": EMIT_PRODUCER}, env=None)
        cause = None
        for name, actor, attrs, ev_urls, when in specs:
            if name in tr.GOVERNANCE_EVENTS:      # unreachable by construction; kept as the last line of defence
                raise Refused(GOVERNANCE_REASON)
            ev = em.emit(name, "ok", span_id=tr.new_span_id(), parent_span_id=root, causation_id=cause,
                         attrs=attrs, evidence=ev_urls, occurred_at=when, actor=actor)
            if ev is None:
                raise Refused(f"{name} could not be written (a credential value in the record, or a write error)")
            if name == "decision.revised":
                cause = ev["event_id"]
        new = tr.read_lines(scratch)
    lines = tr.merge_lines([existing, new])
    hard = [p for p in tr.validate(lines, deny=deny) if not p.startswith("incomplete:")]
    if hard:
        raise Refused("the trace would not validate: " + "; ".join(hard[:5]))
    os.makedirs(os.path.dirname(os.path.abspath(trace_path)), exist_ok=True)
    tmp_path = trace_path + ".emit-tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp_path, trace_path)
    return {"trace_id": tid, "events": len(new), "total": len(lines), "path": trace_path,
            "head": tr.head_digest(lines), "names": [s[0] for s in specs]}


def emit(cwd, number, record_path, deny_path, out_dir, ref="HEAD", repo=None, pr=None, commit=None) -> dict:
    """The CLI's emit: the deny-list first (no list, nothing is read further), then the record, the revision
    facts from git, and the trace at out_dir/<YYYY-MM>/<trace id>/trace.jsonl."""
    deny = load_deny_checked(deny_path)
    if not ADR_RX.match(str(number)):
        raise Refused(f"not an ADR number: {str(number)[:12]!r}")
    repo = repo or repo_from_origin(cwd) or "hookprobe/hookprobe"
    if not tr.REPO_RX.match(repo):
        raise Refused("--repo must be OWNER/NAME")
    try:
        with open(record_path, "rb") as f:
            data = f.read(RECORD_CAP + 1)
    except OSError as e:
        raise Refused(f"the record could not be read ({type(e).__name__})")
    try:
        facts = revision_facts(cwd, ref, str(number), commit)
    except (subprocess.CalledProcessError, ValueError) as e:
        if isinstance(e, Refused):
            raise
        raise Refused(f"the ADR's revision could not be read from git ({type(e).__name__})")
    if pr is None:
        pr = pr_number(facts["subject"])
    tid = decision_trace_id(repo, f"adr:{number}", facts["commit"])
    path = os.path.join(out_dir, facts["committed"][:7], tid, "trace.jsonl")
    return emit_into(path, data, deny, str(number), facts, repo, pr)


# ---------------------------------------------------------------- show
MARK = {"observed": "[observed]", "reconstructed": "[reconstructed]", "inferred": "[INFERRED]"}


def _describe(ev) -> str:
    a = ev.get("attrs") or {}
    name = ev["op"]["name"]
    pr = a.get("pr")
    prs = f"#{pr}" if isinstance(pr, int) else "PR not_recorded"
    if name in ("decision.opened", "decision.revised"):
        return f"{a.get('commit', '')[:9]} {prs} status={a.get('status_line')} rev={a.get('revision', '')[:9]}: " \
               f"{a.get('why', '')}"
    if name in tr.GOVERNANCE_EVENTS:
        act = a.get("by_act") or {}
        gm = act.get("github_merge_commit")
        s = f"by_act {act.get('kind')} of #{act.get('pr')} by {act.get('by')}, commit {str(act.get('commit'))[:9]}"
        s += f" (GitHub merge commit {gm[:9]})" if gm and gm != act.get("commit") else ""
        if a.get("superseded_by"):
            s += f"; superseded by {a['superseded_by']}"
        if a.get("by_act_candidates"):
            s += f"; {len(a['by_act_candidates'])} approving review(s)"
        return s
    if name == "evidence.admitted":
        if a.get("kind") in ("link", "digest"):
            return f"{a.get('kind')} {a.get('ref')} ({a.get('label')})"
        if a.get("kind") == "relationship":
            return f"{a.get('label')} ({a.get('ref')}, {('#' + str(pr)) if isinstance(pr, int) else 'PR not_recorded'})"
        return f"{a.get('kind')} {a.get('ref')} (added in {str(a.get('source', ''))[7:16]})"
    if name == "objection.raised":
        if a.get("provenance") == "observed":
            what = a.get("text") or f"{a.get('label')} ({str(a.get('digest'))[:19]}…)"
            return f"against {a.get('objects_to')}: {what}"
        return f"changes requested on #{pr} ({a.get('source')})"
    if name == "alternative.proposed":
        return f"{a.get('alternative')}: {a.get('summary')}" + (" (recommended)" if a.get("recommended") else "")
    if name == "experiment.completed":
        return f"{a.get('what')}: {a.get('result')}" + (f" ({a['ref']})" if a.get("ref") else "")
    if name == "trace.incomplete":
        return "GAPS: " + " | ".join(a.get("reasons") or [])
    return json.dumps(a, ensure_ascii=False)[:120]


def show(path: str) -> str:
    lines = tr.read_lines(path)
    evs = [json.loads(x) for x in lines]
    order = sorted(range(len(evs)), key=lambda i: (evs[i]["time"]["occurred_at"], i))
    first = evs[0] if evs else {}
    did = (first.get("run") or {}).get("correlation_id", "?")
    provs = {}
    for ev in evs:
        p = (ev.get("attrs") or {}).get("provenance", "none")
        provs[p] = provs.get(p, 0) + 1
    out = [f"decision {did}: {len(evs)} event(s), trace {(first.get('trace') or {}).get('trace_id')}, "
           f"head {tr.head_digest(lines)}",
           "provenance: " + ", ".join(f"{k} {v}" for k, v in sorted(provs.items()))]
    for i in order:
        ev = evs[i]
        a = ev.get("attrs") or {}
        mark = MARK.get(a.get("provenance"), "[no provenance]")
        actor = f"{ev['actor']['kind']}:{ev['actor']['id']}"
        out.append(f"{ev['time']['occurred_at']} {mark} {ev['op']['name']:<20} {actor:<18} {_describe(ev)}")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    rp = sub.add_parser("reconstruct", help="read-only: git, and gh pr view unless --offline")
    rp.add_argument("--adr", required=True, help="the ADR number, NNNN")
    rp.add_argument("--ref", default="origin/main")
    rp.add_argument("--repo", help="OWNER/NAME (default: from the origin remote)")
    rp.add_argument("--offline", action="store_true", help="no gh: no acceptance is written, the gap is recorded")
    rp.add_argument("--deny", metavar="FILE", help="the operator's keyword file (ADR 0088 D2)")
    rp.add_argument("--out", required=True, help="a directory; the trace is written to DIR/trace.jsonl")
    rp.add_argument("--repo-dir", default=".", help=argparse.SUPPRESS)
    sp = sub.add_parser("show")
    sp.add_argument("--trace", required=True)
    ep = sub.add_parser("emit", help="the decision record as observed events (ADR 0088 D3.2); never an acceptance")
    ep.add_argument("--adr", required=True, help="the ADR number, NNNN")
    ep.add_argument("--record", required=True, help="the decision record (docs/factory/decisions/adr-NNNN/record.json)")
    ep.add_argument("--deny", metavar="FILE", help="the operator's keyword file, kept outside the repository; "
                                                   "without it nothing is written (ADR 0088 A1.1)")
    ep.add_argument("--out", required=True, help="an archive-shaped directory: <YYYY-MM>/<trace id>/trace.jsonl")
    ep.add_argument("--pr", type=int, help="the pull request (default: the (#N) of the ADR's head commit)")
    ep.add_argument("--commit", help="the ADR's head commit (default: the last commit of the file at --ref)")
    ep.add_argument("--ref", default="HEAD")
    ep.add_argument("--repo", help="OWNER/NAME (default: from the origin remote)")
    ep.add_argument("--repo-dir", default=".", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if a.cmd == "show":
        sys.stdout.write(show(a.trace))
        return 0
    if a.cmd == "emit":
        try:
            res = emit(a.repo_dir, a.adr, a.record, a.deny, a.out, ref=a.ref, repo=a.repo, pr=a.pr, commit=a.commit)
        except Refused as e:
            print(f"REFUSED: emit ADR {str(a.adr)[:12]}: {e}", file=sys.stderr)
            return e.code
        print(f"decisions: emit ADR {a.adr}: {res['events']} observed event(s) ({', '.join(res['names'])}) -> "
              f"{res['path']}, trace {res['trace_id']}, {res['total']} event(s), head {res['head']}")
        return 0
    try:
        deny = tr.load_deny(a.deny) if a.deny else None
        res = reconstruct(a.repo_dir, a.ref, a.adr, a.out, repo=a.repo, offline=a.offline, deny=deny)
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: reconstruct ADR {a.adr}: {e}", file=sys.stderr)
        return 1
    print(f"decisions: ADR {a.adr} ({res['path']}) at {res['ref_commit'][:12]}: {res['commits']} commit(s), "
          f"{res['events']} event(s) -> {res['out']}, trace {res['trace_id']}, head {res['head']}")
    for g in res["gaps"]:
        print(f"gap: {g}")
    hard = [p for p in res["problems"] if not p.startswith("incomplete:")]
    for p in res["problems"]:
        print(("FAIL: " if p in hard else "") + p)
    return 1 if hard else 0


if __name__ == "__main__":
    sys.exit(main())
