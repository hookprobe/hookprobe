# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/decisions.py and the ADR 0088 D2 rules in trace.py: a synthetic git repository (an ADR proposed,
revised, accepted; one ADR that extends it, one that supersedes it) and a stand-in for gh. No network."""
import contextlib
import copy
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [FACTORY]
import decisions  # noqa: E402

tr = decisions.tr

ALICE = "1001+alice@users.noreply.github.com"
PROPOSED = "**Status:** 🟡 **Proposed (2026-01-01)** — operator review. It extends nothing.\n"
ACCEPTED = "**Status:** ✅ **Accepted by the operator 2026-01-03** (proposed 2026-01-01).\n"
GIT_REPO_ENV = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR")
SHA_A = "a" * 40
SHA_B = "b" * 40


def adr(status, extra=""):
    return f"# ADR 0042 — A test decision\n\n{status}\n## Decision\n\nDo the thing.\n{extra}"


class Repo:
    """A throwaway repository with the history of ADR 0042."""

    def __init__(self, d):
        self.d = d
        os.makedirs(d, exist_ok=True)
        self.git("init", "-q", "-b", "main")
        self.shas = {}

    def git(self, *args, env=None):
        e = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        e.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        e.update(env or {})
        return subprocess.run(["git", "-C", self.d, *args], check=True, capture_output=True, text=True,
                              env=e).stdout

    def commit(self, files, subject, when, email=ALICE, name="Alice"):
        for path, text in files.items():
            full = os.path.join(self.d, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as f:
                f.write(text)
            self.git("add", path)
        env = {"GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_AUTHOR_DATE": when,
               "GIT_COMMITTER_NAME": name, "GIT_COMMITTER_EMAIL": email, "GIT_COMMITTER_DATE": when}
        self.git("-c", "commit.gpgsign=false", "commit", "-q", "-m", subject, env=env)
        sha = self.git("rev-parse", "HEAD").strip()
        self.shas[subject] = sha
        return sha


def build(d):
    r = Repo(d)
    trace_line = json.dumps({"trace": {"trace_id": "trc_" + "1" * 32}})
    r.opened = r.commit({"docs/adr/0042-test.md": adr(PROPOSED)}, "docs(adr): ADR 0042 proposed (#11)",
                        "2026-01-01T10:00:00+02:00")
    r.revised = r.commit({"docs/adr/0042-test.md": adr(PROPOSED, "Evidence: `docs/factory/traces/0001-x.jsonl`, "
                                                                 "PR #999 and `docs/research/r.md`.\n"),
                          "docs/factory/traces/0001-x.jsonl": trace_line + "\n",
                          "docs/research/r.md": "notes\n"},
                         "docs(adr): ADR 0042 revised after review (#12)", "2026-01-02T10:00:00Z",
                         email="bob@example.org", name="Bob")
    r.accepted = r.commit({"docs/adr/0042-test.md": adr(ACCEPTED, "Evidence: `docs/factory/traces/0001-x.jsonl`, "
                                                                  "PR #999 and `docs/research/r.md`.\n")},
                          "docs(adr): ADR 0042 accepted (#13)", "2026-01-03T09:00:00Z")
    r.extends = r.commit({"docs/adr/0043-ext.md": "# ADR 0043\n\n**Status:** **Proposed**. It extends "
                                                   "[ADR 0042](0042-test.md); it replaces none.\n"},
                         "docs(adr): ADR 0043 (#14)", "2026-01-04T09:00:00Z")
    r.supersedes = r.commit({"docs/adr/0044-new.md": "# ADR 0044\n\n**Status:** **Accepted**. It supersedes "
                                                     "ADR 0042.\n"},
                            "docs(adr): ADR 0044 supersedes ADR 0042 (#15)", "2026-01-05T09:00:00Z")
    return r


def fake_gh(prs, calls=None):
    def gh(args):
        if calls is not None:
            calls.append(list(args))
        assert args[:2] == ["pr", "view"], args
        n = int(args[2])
        if n not in prs:
            raise subprocess.CalledProcessError(1, ["gh"] + list(args))
        return json.dumps(prs[n]).encode()
    return gh


def merged(login, oid, at, reviews=()):
    return {"mergedBy": {"login": login, "is_bot": False}, "mergeCommit": {"oid": oid}, "mergedAt": at,
            "reviews": list(reviews)}


PRS = {
    11: merged("alice", SHA_A, "2026-01-01T08:00:00Z"),
    12: merged("alice", SHA_A, "2026-01-02T10:00:00Z", [
        {"id": "PRR_obj1", "author": {"login": "carol"}, "state": "CHANGES_REQUESTED", "body": "not yet",
         "submittedAt": "2026-01-02T09:00:00Z"}]),
    13: merged("alice", SHA_B, "2026-01-03T09:00:00Z", [
        {"id": "PRR_ok1", "author": {"login": "carol"}, "state": "APPROVED", "body": "",
         "submittedAt": "2026-01-03T08:00:00Z"}]),
    14: merged("alice", SHA_A, "2026-01-04T09:00:00Z"),
    15: merged("dave", SHA_B, "2026-01-05T09:00:00Z"),
}


def events(path):
    return [json.loads(x) for x in tr.read_lines(path)]


def named(evs, name):
    return [e for e in evs if e["op"]["name"] == name]


class Reconstruct(unittest.TestCase):
    def setUp(self):
        # decisions.py runs git with this process's environment: no outer repository may leak in (a hook's GIT_DIR)
        saved = {k: os.environ.pop(k) for k in list(os.environ) if k in GIT_REPO_ENV}
        self.addCleanup(os.environ.update, saved)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = build(os.path.join(self.tmp.name, "repo"))
        self.out = os.path.join(self.tmp.name, "out")

    def run_it(self, **kw):
        kw.setdefault("gh_fn", fake_gh(PRS))
        return decisions.reconstruct(self.repo.d, "HEAD", "0042", self.out, repo="example/repo", **kw)

    def test_acceptance_names_the_person_and_their_merge(self):
        res = self.run_it()
        self.assertEqual(res["problems"], [])
        evs = events(res["out"])
        acc = named(evs, "decision.accepted")
        self.assertEqual(len(acc), 1)
        a = acc[0]
        self.assertEqual(a["actor"], {"kind": "person", "id": "alice"})
        act = a["attrs"]["by_act"]
        self.assertEqual(act["kind"], "merge")
        self.assertEqual(act["pr"], 13)
        self.assertEqual(act["by"], "alice")
        self.assertEqual(act["commit"], self.repo.accepted)           # the commit on the branch today
        self.assertEqual(act["github_merge_commit"], SHA_B)          # GitHub's id, kept beside it
        self.assertEqual(a["attrs"]["by_act_candidates"], [{"review": "PRR_ok1", "by": "carol", "pr": 13}])
        self.assertEqual(a["attrs"]["provenance"], "reconstructed")
        # caused by the revision that changed the status line
        rev = [e for e in named(evs, "decision.revised") if e["attrs"]["commit"] == self.repo.accepted][0]
        self.assertEqual(a["causation_id"], rev["event_id"])
        # every event is reconstructed and names its source; nothing is observed
        for e in evs:
            self.assertEqual(e["attrs"].get("provenance"), "reconstructed", e["op"]["name"])
            self.assertRegex(e["attrs"]["source"], tr.SOURCE_RX)

    def test_revisions_blob_pr_and_author(self):
        evs = events(self.run_it()["out"])
        opened = named(evs, "decision.opened")
        revised = named(evs, "decision.revised")
        self.assertEqual(len(opened), 1)
        self.assertEqual(len(revised), 2)
        self.assertEqual(opened[0]["attrs"]["pr"], 11)
        self.assertEqual(opened[0]["attrs"]["author"], "alice")
        blob = self.repo.git("rev-parse", f"{self.repo.opened}:docs/adr/0042-test.md").strip()
        self.assertEqual(opened[0]["attrs"]["revision"], blob)
        bob = revised[0]
        self.assertEqual(bob["attrs"]["author"], "not_recorded")    # not a GitHub noreply email
        self.assertEqual(bob["actor"]["kind"], "job")                 # nobody is named who was not recorded
        self.assertEqual(bob["attrs"]["previous_revision"], blob)
        self.assertEqual(bob["attrs"]["pr"], 12)
        self.assertEqual(opened[0]["time"]["occurred_at"], "2026-01-01T08:00:00Z")   # +02:00 to UTC

    def test_objection_from_changes_requested(self):
        evs = events(self.run_it()["out"])
        obj = named(evs, "objection.raised")
        self.assertEqual(len(obj), 1)
        self.assertEqual(obj[0]["attrs"]["source"], "review:PRR_obj1")
        self.assertEqual(obj[0]["actor"], {"kind": "person", "id": "carol"})
        self.assertNotIn("not yet", json.dumps(obj[0]))               # the text is named by digest only

    def test_evidence_cited_at_the_commit_that_added_it(self):
        evs = events(self.run_it()["out"])
        ev = {e["attrs"]["ref"]: e for e in named(evs, "evidence.admitted") if e["attrs"]["kind"] != "relationship"}
        self.assertEqual(set(ev), {"docs/factory/traces/0001-x.jsonl", "docs/research/r.md", "#999"})
        for e in ev.values():
            self.assertEqual(e["attrs"]["source"], f"commit:{self.repo.revised}")
        self.assertEqual(ev["docs/factory/traces/0001-x.jsonl"]["attrs"]["trace_id"], "trc_" + "1" * 32)

    def test_extends_is_evidence_and_supersedes_is_supersession(self):
        evs = events(self.run_it()["out"])
        rel = [e for e in named(evs, "evidence.admitted") if e["attrs"]["kind"] == "relationship"]
        self.assertEqual([(e["attrs"]["related_decision"], e["attrs"]["relation"]) for e in rel],
                         [("adr:0043", "extends")])
        sup = named(evs, "decision.superseded")
        self.assertEqual(len(sup), 1)
        self.assertEqual(sup[0]["actor"], {"kind": "person", "id": "dave"})
        self.assertEqual(sup[0]["attrs"]["superseded_by"], "adr:0044")
        self.assertEqual(sup[0]["attrs"]["by_act"]["commit"], self.repo.supersedes)

    def test_offline_writes_no_acceptance(self):
        calls = []
        res = self.run_it(offline=True, gh_fn=fake_gh(PRS, calls))
        self.assertEqual(calls, [])
        evs = events(res["out"])
        self.assertEqual(named(evs, "decision.accepted"), [])
        self.assertEqual(named(evs, "decision.superseded"), [])
        inc = named(evs, "trace.incomplete")
        self.assertEqual(len(inc), 1)
        self.assertTrue(any("who accepted it is unknown" in r for r in inc[0]["attrs"]["reasons"]))
        self.assertTrue(res["problems"])
        self.assertTrue(all(p.startswith("incomplete:") for p in res["problems"]), res["problems"])

    def test_gh_failure_writes_no_acceptance(self):
        broken = {k: v for k, v in PRS.items() if k != 13}
        evs = events(self.run_it(gh_fn=fake_gh(broken))["out"])
        self.assertEqual(named(evs, "decision.accepted"), [])
        self.assertTrue(any("#13" in r and "unknown" in r for r in named(evs, "trace.incomplete")[0]["attrs"]["reasons"]))

    def test_a_bot_merge_is_not_an_acceptance(self):
        bot = dict(PRS)
        bot[13] = {**PRS[13], "mergedBy": {"login": "github-actions", "is_bot": True}}
        evs = events(self.run_it(gh_fn=fake_gh(bot))["out"])
        self.assertEqual(named(evs, "decision.accepted"), [])

    def test_deny_list_withholds_matching_evidence(self):
        res = self.run_it(deny=["research"])
        evs = events(res["out"])
        refs = {e["attrs"]["ref"] for e in named(evs, "evidence.admitted")}
        self.assertNotIn("docs/research/r.md", refs)
        self.assertEqual(res["withheld"], 1)
        self.assertNotIn("research", json.dumps(named(evs, "trace.incomplete")[0]["attrs"]))

    def test_cli_with_a_stand_in_gh_and_show(self):
        bindir = os.path.join(self.tmp.name, "bin")
        os.makedirs(bindir)
        data = os.path.join(self.tmp.name, "prs.json")
        with open(data, "w", encoding="utf-8") as f:
            json.dump({str(k): v for k, v in PRS.items()}, f)
        gh = os.path.join(bindir, "gh")
        with open(gh, "w", encoding="utf-8") as f:
            f.write(f"#!{sys.executable}\nimport json, sys\nd = json.load(open({data!r}))\n"
                    "a = sys.argv[1:]\nassert a[:2] == ['pr', 'view'] and '--json' in a, a\n"
                    "sys.stdout.write(json.dumps(d[a[2]]))\n")
        os.chmod(gh, os.stat(gh).st_mode | stat.S_IEXEC)
        old = os.environ["PATH"]
        os.environ["PATH"] = bindir + os.pathsep + old
        try:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = decisions.main(["reconstruct", "--adr", "0042", "--ref", "HEAD", "--repo", "example/repo",
                                     "--out", self.out, "--repo-dir", self.repo.d])
        finally:
            os.environ["PATH"] = old
        self.assertEqual(rc, 0, buf.getvalue())
        path = os.path.join(self.out, "trace.jsonl")
        self.assertEqual(tr.validate(tr.read_lines(path)), [])
        text = decisions.show(path)
        line = [ln for ln in text.splitlines() if "decision.accepted" in ln][0]
        self.assertIn("[reconstructed]", line)
        self.assertIn("by alice", line)
        self.assertTrue(all("[" in ln for ln in text.splitlines()[2:]))


class Parsing(unittest.TestCase):
    def test_pr_suffix(self):
        self.assertEqual(decisions.pr_number("docs(adr): x (#2337)"), 2337)
        self.assertEqual(decisions.pr_number("docs(adr): x (#2337)  "), 2337)
        self.assertIsNone(decisions.pr_number("fix: (#12) in the middle"))
        self.assertIsNone(decisions.pr_number("docs(adr): no number"))
        self.assertIsNone(decisions.pr_number("restore #2464's fix"))

    def test_login_from_noreply_email(self):
        self.assertEqual(decisions.login_of("3350272+homepods@users.noreply.github.com"), "homepods")
        self.assertEqual(decisions.login_of("someone@example.org"), "not_recorded")
        self.assertEqual(decisions.login_of("homepods@users.noreply.github.com"), "not_recorded")

    def test_status_class(self):
        self.assertEqual(decisions.status_class(adr(PROPOSED)), "proposed")
        self.assertEqual(decisions.status_class(adr(ACCEPTED)), "accepted")
        # the older ADRs' word for the same claim (ADR 0047); it still needs a person's act to become an event
        self.assertEqual(decisions.status_class("**Status:** 🟢 **Ratified by operator (2026-10-09)**. More.\n"),
                         "accepted")
        self.assertEqual(decisions.status_class("**Status:** ❌ **Rejected 2026-01-01** (proposed before)\n"),
                         "rejected")

    def test_relations(self):
        self.assertEqual(decisions.relations("**Status:** x. It extends [ADR 0042](0042-a.md). It replaces none "
                                             "of them.\n", "0042"), ["extends"])
        self.assertEqual(decisions.relations("**Status:** x. It supersedes ADR 0042.\n", "0042"), ["supersedes"])
        self.assertEqual(decisions.relations("**Status:** x. It supersedes ADR 0041.\n", "0042"), [])


def good_accept():
    """A valid decision.accepted, built with the emitter, to break one rule at a time."""
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "t.jsonl")
        tid = "trc_" + "2" * 32
        em = tr.Emitter(p, "reconstruct", tid, {"kind": "decision", "type": "adr", "attempt": 1,
                                                "correlation_id": "adr:0042"}, {"kind": "job", "id": "reconstruct"},
                        env={})
        em.emit("decision.accepted", "ok", parent_span_id=tr.attempt_span_id(tid, 1),
                actor={"kind": "person", "id": "alice"},
                attrs={"decision_id": "adr:0042", "provenance": "reconstructed", "source": "pr:13",
                       "by_act": {"kind": "merge", "pr": 13, "by": "alice", "commit": SHA_A}})
        return events(p)[0]


class Rules(unittest.TestCase):
    def test_the_good_acceptance_is_valid(self):
        self.assertEqual(tr.event_problems(good_accept()), [])

    def test_an_agent_cannot_accept(self):
        for kind, login in (("agent", "alice"), ("bot", "alice"), ("job", "reconstruct"),
                            ("person", "github-actions[bot]")):
            ev = good_accept()
            ev["actor"] = {"kind": kind, "id": login}
            self.assertTrue(any("needs a person" in p for p in tr.event_problems(ev)), (kind, login))
        for name in ("decision.rejected", "decision.superseded"):
            ev = good_accept()
            ev["op"]["name"] = name
            ev["actor"] = {"kind": "agent", "id": "author"}
            self.assertTrue(tr.event_problems(ev), name)

    def test_by_act_must_be_the_persons_own_act(self):
        ev = good_accept()
        del ev["attrs"]["by_act"]
        self.assertTrue(any("by_act" in p for p in tr.event_problems(ev)))
        ev = good_accept()
        ev["attrs"]["by_act"]["by"] = "mallory"
        self.assertTrue(any("does not resolve" in p for p in tr.event_problems(ev)))
        ev = good_accept()
        del ev["attrs"]["by_act"]["commit"]
        self.assertTrue(tr.event_problems(ev))
        ev = good_accept()
        ev["attrs"]["by_act"] = {"kind": "review", "pr": 13, "by": "alice", "review": "PRR_x", "state": "COMMENTED"}
        self.assertTrue(any("APPROVED" in p for p in tr.event_problems(ev)))
        ev["attrs"]["by_act"]["state"] = "APPROVED"
        self.assertEqual(tr.event_problems(ev), [])

    def test_inferred_only_for_alternatives_and_objections(self):
        ev = good_accept()
        ev["attrs"]["provenance"] = "inferred"
        self.assertTrue(any("inferred is allowed only" in p for p in tr.event_problems(ev)))
        for name in ("alternative.proposed", "objection.raised"):
            ev = good_accept()
            ev["op"]["name"] = name
            ev["actor"] = {"kind": "agent", "id": "reviewer"}
            ev["attrs"] = {"decision_id": "adr:0042", "provenance": "inferred"}
            self.assertEqual(tr.event_problems(ev), [], name)

    def test_reconstructed_needs_a_source_and_is_never_observed(self):
        ev = good_accept()
        del ev["attrs"]["source"]
        self.assertTrue(any("without attrs.source" in p for p in tr.event_problems(ev)))
        ev = good_accept()
        ev["attrs"]["provenance"] = "observed"
        self.assertTrue(any("marks an event observed" in p for p in tr.event_problems(ev)))
        ev = good_accept()
        del ev["attrs"]["provenance"]
        self.assertTrue(any("without attrs.provenance" in p for p in tr.event_problems(ev)))

    def test_decision_events_need_a_decision_run_and_id(self):
        ev = good_accept()
        del ev["attrs"]["decision_id"]
        self.assertTrue(any("decision_id" in p for p in tr.event_problems(ev)))
        ev = good_accept()
        ev["attrs"]["decision_id"] = "adr:0099"
        self.assertTrue(any("is not this run's decision" in p for p in tr.event_problems(ev)))
        ev = good_accept()
        ev["attrs"]["decision_id"] = "adr:0042/A1"
        self.assertEqual(tr.event_problems(ev), [])
        ev = good_accept()
        ev["run"]["correlation_id"] = "issue:3"
        self.assertTrue(tr.event_problems(ev))
        ev = good_accept()
        ev["run"] = {"kind": "factory", "type": "docs-fix", "attempt": 1, "correlation_id": "issue:3"}
        self.assertTrue(any("outside a decision run" in p for p in tr.event_problems(ev)))

    def test_deny_file_refuses_matching_evidence(self):
        ev = good_accept()
        ev["op"]["name"] = "evidence.admitted"
        ev["actor"] = {"kind": "person", "id": "alice"}
        ev["attrs"] = {"decision_id": "adr:0042", "provenance": "reconstructed", "source": "pr:13",
                       "kind": "source", "label": "notes on the Quuxfrob matter"}
        with tempfile.TemporaryDirectory() as d:
            deny = os.path.join(d, "deny.txt")
            with open(deny, "w", encoding="utf-8") as f:
                f.write("# made-up words for the test\nquuxfrob\nzindleplank\n")
            words = tr.load_deny(deny)
            self.assertEqual(words, ["quuxfrob", "zindleplank"])
            probs = tr.event_problems(ev, deny=words)
            self.assertTrue(any("deny-list" in p for p in probs))
            self.assertFalse(any("quuxfrob" in p.lower() for p in probs))   # the keyword is not echoed
            self.assertEqual(tr.event_problems(ev), [])                      # no list, no check
            ok = copy.deepcopy(ev)
            ok["attrs"]["label"] = "a quuxfrobber is a different word"
            self.assertEqual(tr.event_problems(ok, deny=words), [])         # whole words only
            # a digest and a neutral label pass
            ok["attrs"] = {**ev["attrs"], "label": "external note 1", "digest": tr.digest(b"x")}
            self.assertEqual(tr.event_problems(ok, deny=words), [])
            # the CLI
            path = os.path.join(d, "t.jsonl")
            with open(path, "w", encoding="utf-8") as f:
                f.write(tr.encode(ev) + "\n")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(tr.main(["validate", "--deny", deny, path]), 1)
                self.assertEqual(tr.main(["validate", path]), 0)
            self.assertIn("deny-list", buf.getvalue())

    def test_schema_matches(self):
        with open(tr.SCHEMA_FILE, encoding="utf-8") as f:
            s = json.load(f)
        a = s["properties"]["attrs"]["properties"]
        self.assertEqual(tuple(a["provenance"]["enum"]), tr.PROVENANCES)
        # the reference pattern binds only a reconstructed event (ci-emit's source is its input file)
        rec = s["properties"]["attrs"]["dependentSchemas"]["provenance"]
        self.assertEqual(rec["if"]["properties"]["provenance"]["const"], "reconstructed")
        self.assertEqual(rec["then"]["properties"]["source"]["pattern"], tr.SOURCE_RX.pattern)
        self.assertEqual(a["revision"]["pattern"], tr.SHA_RX.pattern)
        self.assertEqual(s["$defs"]["decision_id"]["pattern"], tr.DECISION_ID_RX.pattern)
        ba = s["$defs"]["by_act"]
        self.assertEqual(tuple(ba["properties"]["kind"]["enum"]), tr.BY_ACT_KINDS)
        self.assertEqual(tuple(ba["required"]), tr.BY_ACT_REQUIRED)
        self.assertEqual(set(ba["properties"]), set(tr.BY_ACT_REQUIRED) | set(tr.BY_ACT_OPTIONAL))
        self.assertEqual(ba["properties"]["by"]["pattern"], tr.PERSON_LOGIN_RX.pattern)
        self.assertEqual(set(tr.DECISION_EVENTS) <= set(tr.EVENT_NAMES), True)
        self.assertTrue(re.match(s["properties"]["run"]["properties"]["correlation_id"]["pattern"], "adr:0084/A2"))


if __name__ == "__main__":
    unittest.main()
