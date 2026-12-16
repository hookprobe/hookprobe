# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/decisions.py emit (ADR 0088 D3.2, Amendment A1.1): the decision record of an ADR's pull request as
observed events; refusals without a deny-list, on a deny-list hit (a count, never the keyword) and on any ask for an
acceptance; the weekly archive's emit with and without FACTORY_DENYLIST_FILE; and the decision page drawing an
emitted + reconstructed trace. test_decisions' throwaway repository; no network."""
import contextlib
import copy
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path[:0] = [FACTORY, os.path.dirname(FACTORY)]
from tests import test_decisions as td            # noqa: E402
from tests import test_archive_ci as tac          # noqa: E402
from tests import test_decision_lineage as tdl    # noqa: E402
import archive  # noqa: E402
import view  # noqa: E402

dm = td.decisions
tr = dm.tr
REPO = "example/repo"
SECRET_WORD = "zanzibarproject"      # the deny-list keyword; it must never appear in any output
EXAMPLE = os.path.join(ROOT, "docs", "factory", "decisions", "record.example.json")


def record(**over):
    rec = {
        "schema": dm.RECORD_SCHEMA,
        "decision_id": "adr:0042",
        "revision": {"by": "person:alice", "why": "Accept option A after the drill."},
        "alternatives": [
            {"id": "A", "summary": "Do the thing.", "by": "person:alice"},
            {"id": "B", "summary": "Do the other thing.", "by": "agent:claude-code", "recommended": True},
        ],
        "objections": [
            {"by": "person:carol", "against": "alternative:A", "text": "Slower on the bench."},
            {"by": "person:carol", "against": "revision", "digest": "sha256:" + "c" * 64,
             "label": "an external review"},
        ],
        "experiments": [{"what": "drill A vs B", "result": "A passed", "ref": "trace:trc_" + "1" * 32,
                         "by": "gate:drill"}],
        "evidence": [
            {"link": "https://github.com/example/repo/pull/12", "label": "the benchmark PR", "by": "person:alice"},
            {"digest": "sha256:" + "d" * 64, "label": "a private source", "by": "person:alice",
             "at": "2026-01-03T08:30:00Z"},
        ],
    }
    rec.update(over)
    return rec


class Base(unittest.TestCase):
    def setUp(self):
        tdl.clean_git_env(self)
        self.t = tempfile.mkdtemp(prefix="decisions-emit-test-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.repo = td.build(os.path.join(self.t, "repo"))
        self.out = os.path.join(self.t, "out")
        self.deny = os.path.join(self.t, "deny.txt")
        with open(self.deny, "w") as f:
            f.write("# confidential topics\n" + SECRET_WORD + "\n")

    def write_record(self, rec, name="record.json"):
        p = os.path.join(self.t, name)
        with open(p, "w") as f:
            f.write(json.dumps(rec) if not isinstance(rec, str) else rec)
        return p

    def cli(self, *extra, rec=None, deny=True):
        args = ["emit", "--adr", "0042", "--record", self.write_record(rec or record()), "--out", self.out,
                "--repo", REPO, "--repo-dir", self.repo.d] + (["--deny", self.deny] if deny else []) + list(extra)
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
            rc = dm.main(args)
        return rc, o.getvalue(), e.getvalue()

    def trace_path(self):
        tid = dm.decision_trace_id(REPO, "adr:0042", self.repo.accepted)
        return os.path.join(self.out, "2026-01", tid, "trace.jsonl")

    def files_text(self, root):
        out = ""
        for d, _dirs, files in os.walk(root):
            for f in files:
                with open(os.path.join(d, f), encoding="utf-8", errors="replace") as fh:
                    out += fh.read()
        return out


class Emit(Base):
    def test_writes_the_observed_events(self):
        rc, out, err = self.cli()
        self.assertEqual(rc, 0, err)
        lines = tr.read_lines(self.trace_path())
        self.assertEqual(tr.validate(lines, deny=[SECRET_WORD]), [])
        evs = sorted((json.loads(x) for x in lines), key=lambda e: e["seq"])   # the file is in time order
        self.assertEqual([e["op"]["name"] for e in evs],
                         ["decision.revised", "alternative.proposed", "alternative.proposed", "objection.raised",
                          "objection.raised", "experiment.completed", "evidence.admitted", "evidence.admitted"])
        self.assertEqual({e["attrs"]["provenance"] for e in evs}, {"observed"})
        self.assertEqual({e["producer"] for e in evs}, {"emit"})
        self.assertFalse(any(e["op"]["name"] in tr.GOVERNANCE_EVENTS for e in evs))
        rev = evs[0]
        self.assertEqual(rev["actor"], {"kind": "person", "id": "alice"})
        self.assertEqual(rev["attrs"]["commit"], self.repo.accepted)
        self.assertEqual(rev["attrs"]["pr"], 13)                        # from the head commit's (#13)
        self.assertEqual(rev["attrs"]["revision"], self.repo.git("rev-parse", f"{self.repo.accepted}:docs/adr/0042-test.md").strip())
        self.assertEqual(rev["attrs"]["previous_revision"],
                         self.repo.git("rev-parse", f"{self.repo.revised}:docs/adr/0042-test.md").strip())
        self.assertEqual(rev["time"]["occurred_at"], "2026-01-03T09:00:00Z")
        # an agent's recommendation is an alternative it proposed, nothing more
        b = evs[2]
        self.assertEqual((b["actor"], b["attrs"]["alternative"], b["attrs"]["recommended"]),
                         ({"kind": "agent", "id": "claude-code"}, "B", True))
        self.assertEqual(evs[3]["attrs"]["objects_to"], "alternative:A")
        self.assertTrue(evs[4]["attrs"]["objects_to"].startswith("revision:"))
        self.assertNotIn("text", evs[4]["attrs"])
        self.assertEqual(evs[5]["actor"], {"kind": "gate", "id": "drill"})
        self.assertEqual(evs[7]["attrs"]["kind"], "digest")
        self.assertEqual(evs[7]["time"]["occurred_at"], "2026-01-03T08:30:00Z")
        self.assertTrue(all(e["causation_id"] == rev["event_id"] for e in evs[1:]))
        self.assertIn("8 observed event(s)", out)
        shown = dm.show(self.trace_path())
        self.assertIn("[observed] alternative.proposed", shown)
        self.assertIn("B: Do the other thing. (recommended)", shown)

    def test_refuses_without_a_deny_list(self):
        rc, out, err = self.cli(deny=False)
        self.assertEqual(rc, 2)
        self.assertIn("no deny-list: new text is not written", err)
        self.assertFalse(os.path.exists(self.out))
        empty = os.path.join(self.t, "empty.txt")
        with open(empty, "w") as f:
            f.write("# nothing yet\n\n")
        self.deny = empty
        rc, _out, err = self.cli()
        self.assertEqual(rc, 2)
        self.assertIn("no deny-list", err)
        self.deny = os.path.join(self.t, "missing.txt")
        self.assertEqual(self.cli()[0], 2)
        self.assertFalse(os.path.exists(self.out))
        with self.assertRaises(dm.Refused) as cm:     # the library refuses too
            dm.emit_into(os.path.join(self.t, "x.jsonl"), b"{}", [], "0042", {}, REPO)
        self.assertEqual(cm.exception.code, 2)

    def test_a_deny_list_hit_is_refused_with_a_count_only(self):
        rec = record()
        rec["evidence"][0]["label"] = f"notes from the {SECRET_WORD.upper()} meeting"
        rec["objections"][0]["text"] = f"see {SECRET_WORD}"
        rc, out, err = self.cli(rec=rec)
        self.assertEqual(rc, 1)
        self.assertIn("matches the deny-list (1 keyword(s))", err)
        for text in (out, err, self.files_text(self.out) if os.path.exists(self.out) else ""):
            self.assertNotIn(SECRET_WORD, text.lower())
        self.assertFalse(os.path.exists(self.trace_path()))
        rc, out, err = self.cli(rec=record(**{SECRET_WORD: 1}))       # a field name is checked too
        self.assertEqual(rc, 1)
        self.assertNotIn(SECRET_WORD, (out + err).lower())

    def test_never_an_acceptance(self):
        for rec in (record(accepted_by="person:alice"),
                    record(revision={"by": "person:alice", "why": "x", "status": "accepted"}),
                    record(alternatives=[{"id": "A", "summary": "decision.accepted", "by": "person:alice"}]),
                    record(experiments=[{"what": "x", "result": "y", "by": "gate:g", "verdict": "accept"}])):
            rc, _out, err = self.cli(rec=rec)
            self.assertEqual(rc, 1, rec)
            self.assertIn("a person's own act", err)
            self.assertFalse(os.path.exists(self.trace_path()))

    def test_invalid_records(self):
        cases = {
            "names no alternative": record(objections=[{"by": "person:carol", "against": "alternative:Z",
                                                        "text": "?"}]),
            "needs a neutral `label`": record(evidence=[{"digest": "sha256:" + "e" * 64, "by": "person:alice"}]),
            "person:<login>": record(revision={"by": "person:bot[bot]", "why": "x"}),
            "must be person:<id> or agent:<id>": record(alternatives=[{"id": "A", "summary": "s", "by": "gate:x"}]),
            "decision_id must be adr:0042": record(decision_id="decision:7"),
            "unknown field": record(extra=1),
        }
        for want, rec in cases.items():
            rc, _out, err = self.cli(rec=rec)
            self.assertEqual(rc, 1, want)
            self.assertIn(want, err)
        rc, _out, err = self.cli(rec="not json")
        self.assertEqual(rc, 1)
        self.assertIn("not JSON", err)

    def test_the_template_is_a_valid_record(self):
        with open(EXAMPLE, encoding="utf-8") as f:
            rec = json.load(f)
        self.assertEqual(dm.check_record(rec, "0000"), [])

    def test_merged_into_the_reconstruction_and_drawn_on_the_page(self):
        tid = dm.decision_trace_id(REPO, "adr:0042", self.repo.accepted)
        d = os.path.join(self.out, "2026-01", tid)
        res = dm.reconstruct(self.repo.d, "HEAD", "0042", d, repo=REPO, gh_fn=td.fake_gh(td.PRS), per_revision=True)
        self.assertEqual(res["trace_id"], tid)
        before = tr.read_lines(self.trace_path())
        rc, _out, err = self.cli()
        self.assertEqual(rc, 0, err)
        lines = tr.read_lines(self.trace_path())
        self.assertEqual([p for p in tr.validate(lines) if not p.startswith("incomplete:")], [])
        self.assertTrue(set(before) <= set(lines))                     # the reconstruction is kept byte for byte
        evs = [json.loads(x) for x in lines]
        by = {}
        for e in evs:
            by.setdefault(e["producer"], set()).add(e["attrs"].get("provenance"))
        self.assertEqual(by, {"reconstruct": {"reconstructed"}, "emit": {"observed"}})
        acc = [e for e in evs if e["op"]["name"] == "decision.accepted"]
        self.assertEqual([(e["producer"], e["actor"]["id"]) for e in acc], [("reconstruct", "alice")])
        # once per revision
        rc, _out, err = self.cli()
        self.assertEqual(rc, 1)
        self.assertIn("already holds emitted events", err)
        # the page: observed and reconstructed drawn differently, the acceptance only the reconstructed one
        dec = os.path.join(self.t, "decisions", "adr-0042")
        os.makedirs(dec)
        shutil.copy(self.trace_path(), os.path.join(dec, "trace.jsonl"))
        page_path = os.path.join(self.t, "adr-0042.html")
        view.decision("adr:0042", page_path, decisions_dir=os.path.dirname(dec))
        with open(page_path, encoding="utf-8") as f:
            page = f.read()
        items = re.findall(r'<li class="dev (prov-[a-z-]+)" data-step="\d+"><div class="dhead"><span class="plabel">'
                           r"([^<]*)</span> <b>([^<]*)</b>", page)
        observed = sorted(n for c, lab, n in items if c == "prov-observed")
        self.assertEqual(observed, sorted(["decision.revised", "alternative.proposed", "alternative.proposed",
                                           "objection.raised", "objection.raised", "experiment.completed",
                                           "evidence.admitted", "evidence.admitted"]))
        self.assertTrue(all(lab == "observed" for c, lab, _n in items if c == "prov-observed"))
        self.assertEqual([c for c, _lab, n in items if n == "decision.accepted"], ["prov-reconstructed"])
        self.assertNotIn("Reconstructed: every event below", page)
        self.assertIn("recommended by its author: a recommendation, not an acceptance", page)
        self.assertIn("record: <code>docs/factory/decisions/adr-0042/record.json</code>", page)
        self.assertIn("(as the decision record declares)", page)
        self.assertIn("<td>alternatives</td><td>2</td>", page)
        self.assertIn("<td>acceptance</td><td>1</td>", page)


class Archive(Base):
    """The weekly archive: the record changed with the ADR in the window; emit runs only with the deny-list."""

    def setUp(self):
        super().setUp()
        self.repo.commit({"docs/factory/decisions/adr-0042/record.json": json.dumps(record(), indent=1) + "\n"},
                         "docs(factory): the decision record of ADR 0042 (#13)", "2026-01-03T09:30:00Z")
        self.arch = os.path.join(self.t, "docs", "factory", "traces", "archive")
        self.hand = os.path.join(self.t, "docs", "factory", "traces")
        os.makedirs(self.arch)
        self.n = 0

    def collect(self, env):
        self.n += 1
        out = os.path.join(self.t, f"aout{self.n}")
        res = archive.collect("2026-01-02", "2026-01-03", out, tac.REPO, tdl.GhWithPrView(), archive_dir=self.arch,
                              traces_dir=self.hand, env=env, say=lambda *_: None,
                              checkpoints_dir=os.path.join(self.hand, "checkpoints"), repo_dir=self.repo.d,
                              ref="HEAD", decisions=True)
        line = [d for d in res["index"] if d.get("kind") == "decision"][0]
        path = os.path.join(out, "2026-01", line["trace_id"], "trace.jsonl")
        return out, line, [json.loads(x) for x in tr.read_lines(path)]

    def test_without_the_env_var_emit_is_skipped_and_said(self):
        out, line, evs = self.collect({})
        self.assertEqual(line["emit"], {"status": "skipped", "reason": "no deny-list: emit skipped"})
        self.assertEqual(line["status"], "archived")
        self.assertEqual({e["producer"] for e in evs}, {"reconstruct"})
        with open(os.path.join(out, "index.jsonl")) as f:
            self.assertIn("no deny-list: emit skipped", f.read())

    def test_with_the_env_var_the_observed_events_are_archived(self):
        out, line, evs = self.collect({archive.DENYLIST_ENV: self.deny})
        self.assertEqual(line["emit"], {"status": "emitted", "events": 8})
        self.assertEqual(line["status"], "archived", line["problems"])
        self.assertEqual({e["producer"] for e in evs}, {"reconstruct", "emit"})
        self.assertEqual({e["attrs"]["provenance"] for e in evs if e["producer"] == "emit"}, {"observed"})
        self.assertEqual(archive.check(out), [])

    def test_a_deny_list_hit_in_the_archive_names_a_count_only(self):
        rec = record()
        rec["revision"]["why"] = f"after the {SECRET_WORD} call"
        self.repo.commit({"docs/factory/decisions/adr-0042/record.json": json.dumps(rec) + "\n"},
                         "docs(factory): record revised", "2026-01-03T09:40:00Z")
        out, line, evs = self.collect({archive.DENYLIST_ENV: self.deny})
        self.assertEqual(line["emit"]["status"], "refused")
        self.assertIn("1 keyword(s)", line["emit"]["reason"])
        self.assertEqual({e["producer"] for e in evs}, {"reconstruct"})
        self.assertNotIn(SECRET_WORD, self.files_text(out).lower())

    def test_an_unchanged_record_is_not_emitted(self):
        out = os.path.join(self.t, "late")
        res = archive.collect("2026-01-02", "2026-01-02", out, tac.REPO, tdl.GhWithPrView(), archive_dir=self.arch,
                              traces_dir=self.hand, env={archive.DENYLIST_ENV: self.deny}, say=lambda *_: None,
                              checkpoints_dir=os.path.join(self.hand, "checkpoints"), repo_dir=self.repo.d,
                              ref="HEAD", decisions=True)
        line = [d for d in res["index"] if d.get("kind") == "decision"][0]
        self.assertEqual(line["emit"]["status"], "none")


if __name__ == "__main__":
    unittest.main()
