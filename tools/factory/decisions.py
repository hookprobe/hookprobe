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
    decisions.py show --trace FILE
        A plain-text timeline, one line per event, its provenance marked on each line.

Standard library only. Reads git and gh; writes only DIR/trace.jsonl.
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
        if a.get("kind") == "relationship":
            return f"{a.get('label')} ({a.get('ref')}, {('#' + str(pr)) if isinstance(pr, int) else 'PR not_recorded'})"
        return f"{a.get('kind')} {a.get('ref')} (added in {str(a.get('source', ''))[7:16]})"
    if name == "objection.raised":
        return f"changes requested on #{pr} ({a.get('source')})"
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
    a = ap.parse_args(argv)
    if a.cmd == "show":
        sys.stdout.write(show(a.trace))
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
