# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/view.py: a trace as one self-contained page. No network and no browser: gh is a fake, and the page
is checked as text (the embedded JSON, the CSP, no external resource). The JS is syntax-checked when node exists."""
import contextlib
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
sys.path[:0] = [FACTORY]
import view  # noqa: E402

TRACES = os.path.join(ROOT, "docs", "factory", "traces")
ALL = sorted(os.path.join(TRACES, f) for f in os.listdir(TRACES) if f.endswith(".jsonl"))
T2 = os.path.join(TRACES, "0002-issue-2404.jsonl")
T3 = os.path.join(TRACES, "0003-heal-run-49268757878.jsonl")
DATA_RX = re.compile(r'<script type="application/json" id="trace-data">(.*?)</script>', re.S)
HOSTILE = "</script><script>alert(1)</script><!-- &    -->"


def data_of(page: str) -> dict:
    return json.loads(DATA_RX.search(page).group(1))


def lines_of(path):
    return view.tracemod().read_lines(path)


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="view-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, lines):
        p = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write("".join(ln + "\n" for ln in lines))
        return p

    def render(self, path, **kw):
        out = view.render(path, os.path.join(self.tmp, os.path.basename(path) + ".html"), **kw)
        with open(out, encoding="utf-8") as f:
            return f.read()


class NotATrace(Tmp):
    def test_an_event_without_a_producer_gets_a_lane_and_the_page_is_drawn(self):
        page = self.render(self.write("x.jsonl", ['{"a": 1}', '{"b": 2}']))
        self.assertEqual(data_of(page)["lanes"], ["None"])


class RenderCommitted(Tmp):
    def test_each_committed_trace_is_one_self_contained_page(self):
        self.assertGreaterEqual(len(ALL), 3, "the 0001-0003 traces are committed")   # later live runs add more
        for path in ALL:
            with self.subTest(path=os.path.basename(path)):
                page = self.render(path)
                self.assertEqual(os.listdir(self.tmp), [os.path.basename(path) + ".html"])
                os.remove(os.path.join(self.tmp, os.path.basename(path) + ".html"))
                lines = lines_of(path)
                self.assertIn(view.tracemod().head_digest(lines), page)
                self.assertIn(f'<meta http-equiv="Content-Security-Policy" content="{view.CSP}">', page)
                self.assertIn("default-src 'none'", view.CSP)
                self.assertNotRegex(page, r"""(?i)\b(?:src|href)\s*=\s*["']?\s*(?:https?:)?//""")
                self.assertNotIn("<script src", page.lower())
                self.assertNotRegex(page, r"(?i)<link\b")
                self.assertNotIn("@import", page)
                self.assertNotIn("http-equiv=\"refresh\"", page)
                self.assertIn("this page makes no network request", page)
                self.assertEqual(page.count("<script"), 2)   # the data block and the inline script
                d = data_of(page)
                self.assertEqual(d["events"], [json.loads(ln) for ln in lines])
                self.assertTrue(d["valid"], d["problems"])

    def test_header_facts(self):
        d = data_of(self.render(T2))
        self.assertEqual((d["kind"], d["type"], d["correlation"], d["state"], d["count"]),
                         ("factory", "docs-fix", "issue:2404", "success", 38))
        self.assertTrue(d["complete"])
        self.assertEqual(d["lanes"], ["claim", "agent", "regate", "review", "propose", "record"])
        self.assertEqual(len(d["spans"]), 6)
        self.assertTrue(all(s["end"] is not None and 0 <= s["start"] <= s["end"] <= d["span_ms"] for s in d["spans"]))
        self.assertEqual([c["cost"]["status"] for c in d["costs"]], ["free_unmetered", "free_unmetered"])
        self.assertEqual(d["lessons"], [["agent", [], "ok"]])
        self.assertEqual(len(d["patches"]), 1)   # the patch, not its notes
        self.assertEqual(d["t"][0], 0.0)

    def test_the_judge_job_has_its_own_lane_before_regate(self):
        # gap S1: the judge job is a producer of its own, drawn between the agent and the regate job
        self.assertEqual(view.LANES["factory"], ("claim", "agent", "judge", "regate", "review", "propose", "record"))
        self.assertEqual(view.LANES["heal"][2:5], ("agent", "judge", "regate"))

    def test_heal_lanes_and_state(self):
        d = data_of(self.render(T3))
        self.assertEqual((d["kind"], d["state"], d["lanes"]), ("heal", "nothing", ["triage", "record"]))

    def test_reconstruction_has_a_banner_and_its_hops_say_not_recorded(self):
        d = data_of(self.render(ALL[0]))
        self.assertTrue(d["reconstructed"])
        self.assertEqual(d["not_recorded"], 13)
        self.assertTrue(any(b["text"].startswith("Reconstructed trace") for b in d["banners"]))
        self.assertEqual(d["lessons"], [["reconstruct", None, "not_recorded"]])


class Honesty(Tmp):
    def test_hostile_attr_cannot_leave_the_data_block(self):
        lines = lines_of(T3)
        last = json.loads(lines[-1])          # the record producer's last line: its chain stays intact
        last["attrs"]["outcome"] = HOSTILE
        lines[-1] = view.tracemod().encode(last)
        page = self.render(self.write("hostile.jsonl", lines), title=HOSTILE)
        block = DATA_RX.search(page).group(1)
        for bad in ("</script", "<script", "<!--", " ", " ", "&"):
            self.assertNotIn(bad, block)
        self.assertEqual(page.count("<script"), 2)
        self.assertEqual(page.lower().count("</script"), 2)
        self.assertEqual(data_of(page)["events"][-1]["attrs"]["outcome"], HOSTILE)
        self.assertIn("<title>&lt;/script&gt;&lt;script&gt;alert(1)", page)
        self.assertNotIn("innerHTML", page)
        self.assertNotIn("insertAdjacentHTML", page)

    def test_invalid_trace_renders_with_the_problem_in_a_red_banner(self):
        lines = lines_of(T3)
        bad = json.loads(lines[1])
        bad["op"]["status"] = "fine"
        p = self.write("bad.jsonl", [lines[0], view.tracemod().encode(bad)] + lines[2:] + ["{not json"])
        d = data_of(self.render(p))
        self.assertFalse(d["valid"])
        err = [b for b in d["banners"] if b["level"] == "error"]
        self.assertEqual(len(err), 1)
        self.assertTrue(any("not JSON" in x for x in err[0]["items"]))
        self.assertTrue(any("status" in x for x in err[0]["items"]))

    def test_incomplete_trace_lists_its_reasons(self):
        d = data_of(self.render(self.write("cut.jsonl", lines_of(T3)[:-1])))   # record never closed its span
        self.assertFalse(d["complete"])
        self.assertTrue(any("record" in r and "never closed" in r for r in d["incomplete"]))
        warn = [b for b in d["banners"] if b["text"].startswith("Incomplete trace")]
        self.assertEqual(warn[0]["items"], d["incomplete"])
        self.assertTrue(any(s["end"] is None for s in d["spans"]))

    def test_trace_incomplete_event_reasons_are_shown(self):
        tm = view.tracemod()
        lines = lines_of(T3)
        last = json.loads(lines[-1])
        ev = dict(last, event_id="evt_" + "1" * 26, seq=last["seq"] + 1, prev=tm.digest(lines[-1]),
                  op={"name": "trace.incomplete", "status": "ok"}, attrs={"reasons": ["no trace from the rerun job"]},
                  causation_id=None)
        d = data_of(self.render(self.write("inc.jsonl", lines + [tm.encode(ev)])))
        self.assertIn("no trace from the rerun job", d["incomplete"])


class Index(Tmp):
    def test_index_lists_every_trace_with_its_state(self):
        for p in ALL:
            shutil.copy(p, self.tmp)
        with open(os.path.join(self.tmp, "junk.jsonl"), "w", encoding="utf-8") as f:
            f.write("{\"not\": \"a trace\"}\n")
        out = view.index(self.tmp, render_all=True)
        with open(out, encoding="utf-8") as f:
            page = f.read()
        rows = re.findall(r"<tr data-[^>]*>(.*?)</tr>", page.split("<tbody>")[1], re.S)
        self.assertEqual(len(rows), len(ALL), "one row per committed trace; the junk file is not one")
        # column 5 is the substrate and hardware (phase 9), 6 the outcome
        states = {re.search(r">([^<>]+\.jsonl)</a>", r).group(1): re.findall(r"<td>(.*?)</td>", r)[6] for r in rows}
        known = {"0001-issue-2361.jsonl": "success (ok)", "0002-issue-2404.jsonl": "success (ok)",
                 "0003-heal-run-49268757878.jsonl": "nothing (blocked)"}
        self.assertEqual({k: states.get(k) for k in known}, known)
        for name, st in states.items():   # each later trace states its run.ended as "<state> (<op.status>)"
            self.assertRegex(st, r"^[a-z_]+ \((ok|failed|blocked|unknown|skipped)\)$", name)
        for p in ALL:
            self.assertTrue(os.path.exists(os.path.join(self.tmp, os.path.basename(p) + ".html")))
            self.assertIn(f'href="{os.path.basename(p)}.html"', page)
        self.assertIn("junk.jsonl", page)   # not valid: said, not dropped silently
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "junk.jsonl.html")))
        self.assertIn(f'content="{view.CSP}"', page)

    def test_without_render_all_rows_are_not_links(self):
        shutil.copy(T3, self.tmp)
        with open(view.index(self.tmp), encoding="utf-8") as f:
            page = f.read()
        self.assertNotIn("<a ", page)
        self.assertNotIn("traces__", page)
        self.assertIn("0003-heal-run-49268757878.jsonl", page)


DECISIONS = os.path.join(ROOT, "docs", "factory", "decisions")
T4 = os.path.join(TRACES, "0004-issue-2426.jsonl")   # opened PR #2428, which ADR 0084 cites as evidence
EXTERNAL_RX = r"""(?i)\b(?:src|href)\s*=\s*["']?\s*(?:https?:)?//"""


def self_contained(test, page: str, scripts: int):
    test.assertIn(f'<meta http-equiv="Content-Security-Policy" content="{view.CSP}">', page)
    test.assertNotRegex(page, EXTERNAL_RX.replace("(?:src|href)", "src"))   # nothing is loaded
    test.assertNotIn("<script src", page.lower())
    test.assertNotRegex(page, r"(?i)<link\b")
    test.assertNotIn("@import", page)
    test.assertNotRegex(page, r"(?i)url\(")
    test.assertNotIn("innerHTML", page)
    test.assertIn("this page makes no network request", page)
    test.assertEqual(page.count("<script"), scripts)
    for href in re.findall(r'href="([^"]*)"', page):   # links: a page beside this one, or a plain github.com anchor
        test.assertRegex(href, r"^(?:[A-Za-z0-9._-]+\.html|https://github\.com/[\w./#-]+)$")


class Explorer(Tmp):
    """The cross-run explorer (gap A6): two directories, a decision among them, every page rendered."""
    def build(self, extra=None):
        tr, dec = os.path.join(self.tmp, "traces"), os.path.join(self.tmp, "decisions", "adr-0084")
        os.makedirs(tr)
        os.makedirs(dec)
        for p in (T2, T3, T4):
            shutil.copy(p, tr)
        shutil.copy(os.path.join(DECISIONS, "adr-0084", "trace.jsonl"), dec)
        for name, lines in (extra or {}).items():
            self.write(os.path.join("traces", name), lines)
        out = os.path.join(self.tmp, "out", "index.html")
        view.index([tr, os.path.join(self.tmp, "decisions")], out, render=True, git=None)
        return os.path.dirname(out)

    def read(self, *p):
        with open(os.path.join(*p), encoding="utf-8") as f:
            return f.read()

    def test_rows_columns_and_filters(self):
        out = self.build()
        page = self.read(out, "index.html")
        rows = re.findall(r"<tr (data-[^>]*)>(.*?)</tr>", page, re.S)
        self.assertEqual(len(rows), 4)
        head = re.findall(r"<th>(.*?)</th>", page)
        for col in ("Kind", "Workflow or type", "Correlation", "Subject (PRs, commits)", "Outcome", "Start", "Events",
                    "Provenance"):
            self.assertIn(col, head)
        for f, values in (("kind", ["decision", "factory", "heal"]), ("outcome", ["accepted", "nothing (blocked)",
                                                                                  "success (ok)"]),
                          ("month", ["2026-12"])):
            sel = re.search(rf'<select id="f-{f}" data-filter="{f}">(.*?)</select>', page).group(1)
            self.assertEqual(re.findall(r'<option value="([^"]*)"', sel), [""] + values)
        self.assertIn('<input id="f-text" type="search" data-filter="text"', page)
        by = {re.search(r'data-kind="([^"]*)"', a).group(1) + ":" + re.search(r'data-search="([^"]*)"', a).group(1)
              .split()[0]: (a, b) for a, b in rows}
        dec = next(v for k, v in by.items() if k.startswith("decision:"))
        self.assertIn('data-outcome="accepted"', dec[0])
        self.assertIn("#2337", dec[0])                     # the acceptance's PR is searchable from the decision row
        self.assertIn("reconstructed 59", dec[1])          # its provenance mix
        self.assertIn('href="adr-0084.html"', dec[1])
        f4 = next(v for k, v in by.items() if "0004" in k)
        self.assertIn("#2428", f4[1])
        self.assertIn("observed 40", f4[1])
        self.assertIn('href="traces__0004-issue-2426.jsonl.html"', f4[1])
        self.assertIn("data-filter", view.INDEX_JS)
        self_contained(self, page, 1)

    def test_links_both_ways(self):
        out = self.build()
        run = self.read(out, "traces__0004-issue-2426.jsonl.html")
        d = data_of(run)
        self.assertEqual(d["prs"], [2428])
        self.assertEqual(d["decisions"], [{"decision_id": "adr:0084", "roles": ["#2428: evidence"],
                                           "href": "adr-0084.html"}])
        self.assertIn('<meta name="factory-trace-id" content="%s" data-kind="factory">' % d["trace_id"], run)
        self.assertEqual(data_of(self.read(out, "traces__0003-heal-run-49268757878.jsonl.html"))["decisions"], [])
        dec = self.read(out, "adr-0084.html")
        self.assertIn('<a href="traces__0004-issue-2426.jsonl.html">factory page</a>', dec)
        self.assertIn('<a href="index.html">Back to the explorer</a>', dec)
        self.assertEqual(view.pages_in(out)[d["trace_id"]][0]["href"], "traces__0004-issue-2426.jsonl.html")

    def test_without_decisions_a_run_page_says_it_did_not_look(self):
        d = data_of(self.render(T4))
        self.assertIsNone(d["decisions"])
        self.assertIn("not looked up", view.TEMPLATE)

    def test_render_with_decisions_names_them(self):
        out = os.path.join(self.tmp, "run.html")
        view.render(T4, out, decisions_dir=DECISIONS)
        d = data_of(self.read(out))
        self.assertEqual([(x["decision_id"], x["href"]) for x in d["decisions"]], [("adr:0084", None)])   # no page beside

    def test_invalid_traces_and_fragments_are_listed_apart(self):
        lines = lines_of(T3)
        bad = json.loads(lines[1])
        bad["op"]["status"] = "fine"
        out = self.build({"bad.jsonl": [lines[0], view.tracemod().encode(bad)] + lines[2:],
                          "junk.jsonl": ['{"not": "a trace"}'], "append.jsonl": lines[:1]})
        page = self.read(out, "index.html")
        self.assertEqual(len(re.findall(r"<tr data-", page)), 4)
        banner = re.search(r'<div class="banner error" role="alert">(.*?)</div>', page, re.S).group(1)
        self.assertIn("2 file(s) that are not valid traces", banner)
        self.assertIn("traces/bad.jsonl", banner)
        self.assertIn("traces/junk.jsonl", banner)
        self.assertRegex(banner, r"<li>[^<]*status[^<]*</li>")   # the problem itself, not only the file
        self.assertIn("traces/append.jsonl", page.split("Fragments")[1])
        self.assertFalse(os.path.exists(os.path.join(out, "traces__bad.jsonl.html")))

    def test_the_archived_copy_of_a_committed_trace_is_listed_once(self):
        tid = json.loads(lines_of(T4)[0])["trace"]["trace_id"]
        lines = lines_of(T4)
        out = self.build({f"archive/2026-12/{tid}/trace.jsonl": lines,
                          f"archive/2026-12/{tid}/append.jsonl": lines[:1]})
        page = self.read(out, "index.html")
        self.assertEqual(len(re.findall(r"<tr data-", page)), 4)            # without the dedupe: 5; the copy is the same run, listed once
        self.assertIn("0004-issue-2426.jsonl", page)
        self.assertIn(f"archive/2026-12/{tid}/append.jsonl", page.split("Fragments")[1])


class Decision(Tmp):
    """The decision page (ADR 0088 D5): provenance drawn and labelled, gaps as gaps, everything escaped."""
    def synthetic(self, hostile=HOSTILE):
        tm = view.tracemod()
        d = os.path.join(self.tmp, "decisions", "adr-0099")
        tid = "trc_" + "9" * 32
        em = tm.Emitter(os.path.join(d, "trace.jsonl"), "decide", tid,
                        {"kind": "decision", "type": "adr", "attempt": 1, "correlation_id": "adr:0099"},
                        {"kind": "person", "id": "someone"}, env={})
        base = {"decision_id": "adr:0099"}
        sha = "a" * 40
        root, emit = tm.attempt_span_id(tid, 1), em.emit
        em.emit = lambda *a, **k: emit(*a, parent_span_id=root, **k)
        em.emit("decision.opened", "ok", attrs=dict(base, provenance="observed", pr=7, status_line="proposed",
                                                    commit=sha, why="first"), occurred_at="2026-12-01T00:00:00Z")
        em.emit("objection.raised", "ok", attrs=dict(base, provenance="inferred", pr=7, label="too slow"),
                occurred_at="2026-12-02T00:00:00Z")
        em.emit("decision.revised", "ok", attrs=dict(base, provenance="reconstructed", source=f"commit:{sha}",
                                                     commit=sha, pr="not_recorded", status_line="proposed",
                                                     why=hostile), occurred_at="2026-12-03T00:00:00Z")
        em.emit("trace.incomplete", "ok", actor={"kind": "job", "id": "decide"},
                attrs={"reasons": ["who accepted is unknown: gh could not say (offline)"]},
                occurred_at="2026-12-04T00:00:00Z")
        lines = tm.read_lines(os.path.join(d, "trace.jsonl"))
        self.assertEqual([p for p in tm.validate(lines) if not p.startswith("incomplete:")], [])
        out = os.path.join(self.tmp, "adr-0099.html")
        view.decision("adr:0099", out, decisions_dir=os.path.dirname(d))
        with open(out, encoding="utf-8") as f:
            return f.read()

    def test_provenance_is_drawn_and_labelled(self):
        page = self.synthetic()
        items = re.findall(r'<li class="dev (prov-[a-z-]+)" data-step="\d+"><div class="dhead"><span class="plabel">'
                           r"([^<]*)</span> <b>([^<]*)</b>", page)
        self.assertEqual([(c, lab, n) for c, lab, n in items[:3]],
                         [("prov-observed", "observed", "decision.opened"), ("prov-inferred", "inferred", "objection.raised"),
                          ("prov-reconstructed", "reconstructed", "decision.revised")])
        for cls in ("prov-observed", "prov-reconstructed", "prov-inferred"):   # drawn differently, not by colour alone
            self.assertRegex(view.DECISION_CSS, r"\." + cls + r"\{border-left-style:(solid|dashed|dotted)")
        self.assertIn("1 event(s) are inferred from prose", page)

    def test_a_gap_is_shown_as_a_gap(self):
        page = self.synthetic()
        self.assertIn('<span class="gap">who accepted: not recorded</span>', page)
        self.assertIn("who accepted is unknown: gh could not say (offline)", page)
        self.assertIn('<span class="gap">pull request: not recorded</span>', page)
        self.assertIn('<td>alternatives</td><td><span class="gap">none recorded</span>', page)
        self.assertNotIn("decision.accepted", page)   # nothing filled in

    def test_a_hostile_commit_subject_is_escaped(self):
        page = self.synthetic()
        self.assertIn("why: &lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;&lt;!-- &amp;", page)
        self.assertEqual(page.count("<script"), 2)
        self.assertEqual(page.lower().count("</script"), 2)
        block = re.search(r'<script type="application/json" id="decision-data">(.*?)</script>', page, re.S).group(1)
        for bad in ("</script", "<script", "<!--", "\u2028", "\u2029"):
            self.assertNotIn(bad, block)
        self.assertEqual(json.loads(block)["events"][2]["attrs"]["why"], HOSTILE)
        self_contained(self, page, 2)

    def test_the_committed_adr_0084(self):
        # the one trace committed under docs/factory/decisions/, not the archive: these counts are exact
        out = os.path.join(self.tmp, "adr-0084.html")
        view.decision("adr:0084", out, archive_dir=None, traces_dir=None, decisions_dir=DECISIONS)
        with open(out, encoding="utf-8") as f:
            page = f.read()
        self.assertEqual(len(re.findall(r'<li class="dev prov-reconstructed"', page)), 59)
        self.assertIn("Reconstructed: every event below", page)
        self.assertIn("<td>acceptance</td><td>1</td>", page)
        self.assertIn("by act: merge of", page)
        self.assertEqual(len(re.findall(r"<tr><td>(?:<a [^>]*>)?#\d+", page)), 49)
        self_contained(self, page, 2)

    def test_adr_0084_with_the_live_archive_shows_every_event_of_the_trace_it_chose(self):
        # Each archive after a change to the ADR adds a longer trace of it, so nothing here is a fixed number
        # (#3106 turned g0 red on main through a pinned count, 2026-12-28).
        out = os.path.join(self.tmp, "adr-0084-live.html")
        view.decision("adr:0084", out, archive_dir=None, traces_dir=TRACES, decisions_dir=DECISIONS)
        with open(out, encoding="utf-8") as f:
            page = f.read()
        block = re.search(r'<script type="application/json" id="decision-data">(.*?)</script>', page, re.S).group(1)
        events = json.loads(block)["events"]
        self.assertGreaterEqual(len(events), 59)       # never less than the committed trace
        self.assertEqual(len(re.findall(r'<li class="dev prov-', page)), len(events))
        self.assertGreaterEqual(len(re.findall(r"<tr><td>(?:<a [^>]*>)?#\d+", page)), 49)
        self_contained(self, page, 2)

    def test_cli(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(view.main(["decision", "--decision", "nope", "-o", os.path.join(self.tmp, "x.html")]), 2)


class FakeGh:
    """`gh run view` answers from a script of polls; `gh run download` copies prepared artifact directories."""
    def __init__(self, polls, artifacts):
        self.polls, self.artifacts, self.calls, self.views = polls, artifacts, [], 0

    def __call__(self, args):
        self.calls.append(list(args))
        if args[:3] == ["gh", "run", "view"]:
            self.views += 1
            return json.dumps(self.polls[min(self.views, len(self.polls)) - 1]).encode()
        if args[:3] == ["gh", "run", "download"]:
            src = self.artifacts.get(args[args.index("-n") + 1])
            if not src:
                raise subprocess.CalledProcessError(1, args)
            shutil.copytree(src, args[args.index("-D") + 1])
            return b""
        raise AssertionError(f"unexpected gh call {args}")


def job(name, status, conclusion=None, started="2026-12-14T05:57:30Z"):
    return {"name": name, "status": status, "conclusion": conclusion, "startedAt": started, "completedAt": None}


class Watch(Tmp):
    def artifacts(self):
        by = {}
        for ln in lines_of(T2):
            by.setdefault(json.loads(ln)["producer"], []).append(ln)
        arts = {}
        for prod, lns in by.items():
            d = os.path.join(self.tmp, "art", prod)
            os.makedirs(d)
            with open(os.path.join(d, prod + ".jsonl"), "w", encoding="utf-8") as f:
                f.write("".join(ln + "\n" for ln in lns))
            if prod != "record":
                arts[f"factory-trace-{prod}"] = d
        final = os.path.join(self.tmp, "art", "final")
        os.makedirs(final)
        shutil.copy(T2, os.path.join(final, "trace.jsonl"))
        arts["factory-trace"] = final
        return arts

    def test_watch_shows_finished_jobs_then_the_published_trace(self):
        names = ("claim", "agent", "regate", "review", "propose", "record")
        polls = [{"status": "in_progress", "jobs": [job("claim", "completed", "success"), job("agent", "in_progress")]},
                 {"status": "completed", "jobs": [job(n, "completed", "success") for n in names]}]
        gh, out, snaps = FakeGh(polls, self.artifacts()), os.path.join(self.tmp, "run.html"), []

        def sleep(_):
            with open(out, encoding="utf-8") as f:
                snaps.append(f.read())
        view.watch(49223246885, "hookprobe/hookprobe", "factory", out, 20, gh=gh, sleep=sleep,
                   workdir=os.path.join(self.tmp, "work"))
        self.assertEqual(len(snaps), 1)
        live = data_of(snaps[0])
        self.assertIn('<meta http-equiv="refresh" content="20">', snaps[0])
        self.assertEqual({ev["producer"] for ev in live["events"]}, {"claim"})
        self.assertEqual(live["count"], 4)
        self.assertEqual([(r["job"], r["status"], r["started_at"]) for r in live["running"]],
                         [("agent", "in_progress", "2026-12-14T05:57:30Z")])
        self.assertFalse(any(ev["producer"] == "agent" for ev in live["events"]))   # nothing invented
        self.assertFalse(live["complete"])
        self.assertTrue(live["watching"])
        with open(out, encoding="utf-8") as f:
            final = f.read()
        d = data_of(final)
        self.assertNotIn("http-equiv=\"refresh\"", final)
        self.assertEqual(d["events"], [json.loads(ln) for ln in lines_of(T2)])
        self.assertEqual(d["head"], view.tracemod().head_digest(lines_of(T2)))
        self.assertTrue(d["complete"] and d["valid"])
        self.assertEqual(d["running"], [])
        for c in gh.calls:
            self.assertIn(c[:3], (["gh", "run", "view"], ["gh", "run", "download"]))
        downloads = [c[c.index("-n") + 1] for c in gh.calls if c[2] == "download"]
        self.assertEqual(downloads, ["factory-trace-claim", "factory-trace-agent", "factory-trace-regate",
                                     "factory-trace-review", "factory-trace-propose", "factory-trace"])

    def test_watch_without_a_published_trace_says_so(self):
        arts = self.artifacts()
        arts.pop("factory-trace")
        polls = [{"status": "completed", "jobs": [job("claim", "completed", "success"),
                                                  job("agent", "completed", "skipped")]}]
        gh, out = FakeGh(polls, arts), os.path.join(self.tmp, "run.html")
        view.watch(1, "o/r", "factory", out, 20, gh=gh, sleep=lambda _: None, workdir=os.path.join(self.tmp, "w"))
        with open(out, encoding="utf-8") as f:
            d = data_of(f.read())
        self.assertEqual(d["count"], 4)
        self.assertTrue(any("published no factory-trace" in b["text"] for b in d["banners"]))
        self.assertNotIn(["factory-trace-agent"], [c[c.index("-n") + 1:c.index("-n") + 2] for c in gh.calls
                                                   if c[2] == "download"])   # a skipped job has no artifact

    def test_heal_artifact_names(self):
        polls = [{"status": "completed", "jobs": [job("triage", "completed", "success")]}]
        gh = FakeGh(polls, {})
        view.watch(2, "o/r", "heal", os.path.join(self.tmp, "h.html"), 20, gh=gh, sleep=lambda _: None,
                   workdir=os.path.join(self.tmp, "w"))
        self.assertEqual([c[c.index("-n") + 1] for c in gh.calls if c[2] == "download"],
                         ["heal-trace-triage", "heal-trace"])


class Cli(Tmp):
    def test_bad_arguments(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(view.main(["render", os.path.join(self.tmp, "missing.jsonl")]), 2)
            self.assertEqual(view.main(["index", os.path.join(self.tmp, "missing")]), 2)
            self.assertEqual(view.main(["watch", "1", "--interval", "1"]), 2)

    def test_render_default_output_is_beside_the_trace(self):
        p = shutil.copy(T3, self.tmp)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(view.main(["render", p]), 0)
        self.assertTrue(os.path.exists(p + ".html"))


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class Script(Tmp):
    def test_the_page_script_parses(self):
        page = self.render(T2)
        js = re.search(r"<script>\n(.*?)</script>", page, re.S).group(1)
        p = os.path.join(self.tmp, "page.js")
        with open(p, "w", encoding="utf-8") as f:
            f.write(js)
        subprocess.run(["node", "--check", p], check=True, capture_output=True, timeout=60)

    def test_the_explorer_and_decision_scripts_parse(self):
        for i, js in enumerate((view.INDEX_JS, view.DECISION_JS)):
            p = os.path.join(self.tmp, f"s{i}.js")
            with open(p, "w", encoding="utf-8") as f:
                f.write(js)
            subprocess.run(["node", "--check", p], check=True, capture_output=True, timeout=60)


if __name__ == "__main__":
    unittest.main()
