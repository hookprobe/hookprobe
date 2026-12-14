# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0085 T4, lesson provenance: a trace records which lessons a run was given, and a lesson can cite a trace."""
import contextlib
import importlib.util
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
sys.path[:0] = [FACTORY]
import lessons  # noqa: E402

_spec = importlib.util.spec_from_file_location("factory_trace", os.path.join(FACTORY, "trace.py"))
tr = sys.modules.get("factory_trace")
if tr is None:
    tr = importlib.util.module_from_spec(_spec)
    sys.modules["factory_trace"] = tr
    _spec.loader.exec_module(tr)

TRACES = os.path.join(ROOT, "docs", "factory", "traces")
LIVE = os.path.join(TRACES, "0002-issue-2404.jsonl")
LIVE_ID = "trc_1964b2dc47b9756ee0f0db4fc2f9c798"
LESSON = """---
id: 0009
title: A rule
status: candidate
date: 2026-12-14
paths:
  - tools/factory/**
evidence:
  - PR #1
---
**Rule.** Body.
"""
NAME = "0009-a-rule.md"


def lesson(*evidence):
    """A valid lesson whose evidence is `PR #1` plus these items."""
    return LESSON.replace("  - PR #1\n", "  - PR #1\n" + "".join(f"  - {e}\n" for e in evidence))


def context_event(attrs, status="ok"):
    """The live trace's context.assembled event, with its attrs replaced."""
    for raw in tr.read_lines(LIVE):
        ev = json.loads(raw)
        if ev["op"]["name"] == "context.assembled":
            ev["attrs"] = attrs
            ev["op"]["status"] = status
            return ev
    raise AssertionError("the live trace has no context.assembled event")


class TraceRecordsLessons(unittest.TestCase):
    def test_injected_lessons_are_required_on_a_captured_context_event(self):
        self.assertEqual(tr.event_problems(context_event({"lessons_injected": ["0002", "0003"]})), [])
        self.assertEqual(tr.event_problems(context_event({"lessons_injected": []})), [], "none given is a fact too")
        for bad in ({}, {"lessons_injected": "0002"}, {"lessons_injected": [2]}, {"lessons_injected": ["2"]},
                    {"lessons_injected": ["0002", "0002"]}):
            with self.subTest(attrs=bad):
                self.assertTrue(any("lessons_injected" in p for p in tr.event_problems(context_event(bad))))

    def test_a_reconstructed_step_is_not_asked_for_lessons(self):
        self.assertFalse(any("lessons_injected" in p
                             for p in tr.event_problems(context_event({}, status="not_recorded"))))

    def test_both_committed_traces_still_validate(self):
        for name in sorted(os.listdir(TRACES)):
            if name.endswith(".jsonl"):
                with self.subTest(trace=name):
                    self.assertEqual(tr.validate(tr.read_lines(os.path.join(TRACES, name))), [])

    def test_lessons_query_reads_what_each_run_was_given(self):
        self.assertEqual(tr.lessons_given(tr.read_lines(LIVE)), [("agent", [], "ok")])
        old = tr.lessons_given(tr.read_lines(os.path.join(TRACES, "0001-issue-2361.jsonl")))
        self.assertEqual([(p, ids) for p, ids, _ in old], [("reconstruct", None)])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(tr.main(["lessons", LIVE]), 0)
        self.assertEqual(out.getvalue(), "agent: none\n")

    def test_the_emitters_send_the_ids_the_rendered_block_holds(self):
        """run.py and heal_trace.py read the ids from the rendered lessons block; render() writes that header."""
        found = [("0002-x.md", {"id": "0002", "title": "T"}, "B"), ("0003-y.md", {"id": "0003", "title": "U"}, "C")]
        block = lessons.render(found)
        self.assertEqual(re.findall(r"^### Lesson (\d{4}):", block, re.M), ["0002", "0003"])
        for path in ("tools/factory/run.py", "tools/ci/heal/heal_trace.py"):
            with open(os.path.join(ROOT, path), encoding="utf-8") as f:
                self.assertIn('re.findall(r"^### Lesson (\\d{4}):"', f.read(), path)


class LessonsCiteTraces(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        os.makedirs(os.path.join(self.root, "docs", "factory", "traces"))
        shutil.copy(LIVE, os.path.join(self.root, "docs", "factory", "traces", "0002-issue-2404.jsonl"))
        self.dir = os.path.join(self.root, "docs", "factory", "lessons")
        os.makedirs(self.dir)

    def run_check(self, text):
        with open(os.path.join(self.dir, NAME), "w", encoding="utf-8") as f:
            f.write(text)
        return lessons.check(self.dir, self.root)

    def test_a_trace_id_alone_or_with_its_committed_file_is_valid(self):
        self.assertEqual(self.run_check(lesson(f"trace {LIVE_ID}")), [])
        cited = f"trace {LIVE_ID} (docs/factory/traces/0002-issue-2404.jsonl) the run that proved it"
        self.assertEqual(self.run_check(lesson(cited)), [])
        fm = lessons.parse(lesson(cited))[0]
        self.assertEqual(lessons.trace_citations(fm), [(LIVE_ID, "docs/factory/traces/0002-issue-2404.jsonl")])

    def test_a_malformed_trace_citation_is_refused(self):
        for bad in ("trace trc_123", f"trace {LIVE_ID.upper()}", "trc_" + "a" * 32,
                    f"trace {LIVE_ID} (../../etc/passwd.jsonl)", f"trace {LIVE_ID} (docs/other/x.jsonl)"):
            with self.subTest(item=bad):
                self.assertTrue(any("trace evidence" in p for p in self.run_check(lesson(bad))))

    def test_a_cited_file_must_exist_and_be_that_trace(self):
        missing = f"trace {LIVE_ID} (docs/factory/traces/0099-gone.jsonl)"
        self.assertTrue(any("cannot be read" in p for p in self.run_check(lesson(missing))))
        other = "trc_" + "0" * 32
        wrong = f"trace {other} (docs/factory/traces/0002-issue-2404.jsonl)"
        self.assertTrue(any(f"is not trace {other}" in p for p in self.run_check(lesson(wrong))))

    def test_other_evidence_is_untouched(self):
        self.assertEqual(self.run_check(lesson("issue #2361", "run 49135686598", "tracer bullet note")), [])

    def test_the_repository_lessons_check_their_citations(self):
        self.assertEqual(lessons.check(), [])
        with open(os.path.join(ROOT, "docs", "factory", "lessons",
                               "0004-a-proposal-opened-with-the-workflow-token-gets-no-ci.md"), encoding="utf-8") as f:
            fm = lessons.parse(f.read())[0]
        self.assertIn((LIVE_ID, "docs/factory/traces/0002-issue-2404.jsonl"), lessons.trace_citations(fm))


if __name__ == "__main__":
    unittest.main()
