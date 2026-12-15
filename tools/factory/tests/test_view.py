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
        with open(p, "w", encoding="utf-8") as f:
            f.write("".join(ln + "\n" for ln in lines))
        return p

    def render(self, path, **kw):
        out = view.render(path, os.path.join(self.tmp, os.path.basename(path) + ".html"), **kw)
        with open(out, encoding="utf-8") as f:
            return f.read()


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
        rows = re.findall(r"<tr>(.*?)</tr>", page.split("<tbody>")[1], re.S)
        self.assertEqual(len(rows), len(ALL), "one row per committed trace; the junk file is not one")
        states = {re.search(r">([^<>]+\.jsonl)</a>", r).group(1): re.findall(r"<td>(.*?)</td>", r)[5] for r in rows}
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
        self.assertIn("0003-heal-run-49268757878.jsonl", page)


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


if __name__ == "__main__":
    unittest.main()
