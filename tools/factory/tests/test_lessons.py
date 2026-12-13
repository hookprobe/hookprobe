# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/lessons.py — format validation and deterministic matching (ADR 0084 D6)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

import yaml

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(FACTORY))
sys.path[:0] = [FACTORY, os.path.join(ROOT, "tools", "ci", "cortex")]
import ci_to_cortex  # noqa: E402
import lessons  # noqa: E402

GOOD = """---
id: 0007
title: A rule
status: active
date: 2026-12-13
paths:
  - tools/ci/heal/**
  - os/mission-control/package.json
evidence:
  - PR #1
gate: g0
---
**Rule.** Body.
"""
NAME = "0007-a-rule.md"


def entry(text=GOOD, name=NAME):
    fm, body = lessons.parse(text)
    return (name, fm, body)


class Format(unittest.TestCase):
    def test_good_lesson_is_valid(self):
        self.assertEqual(lessons.problems(NAME, GOOD), [])

    def test_lists_and_scalars_parse(self):
        fm, body = lessons.parse(GOOD)
        self.assertEqual(fm["paths"], ["tools/ci/heal/**", "os/mission-control/package.json"])
        self.assertEqual(fm["gate"], "g0")
        self.assertIn("Body.", body)

    def test_evidence_is_required(self):
        bad = GOOD.replace("evidence:\n  - PR #1\n", "")
        self.assertTrue(any("evidence" in p for p in lessons.problems(NAME, bad)))
        empty = GOOD.replace("  - PR #1\n", "")
        self.assertTrue(any("evidence" in p for p in lessons.problems(NAME, empty)))

    def test_bad_status_id_date_key_and_name(self):
        self.assertTrue(lessons.problems(NAME, GOOD.replace("status: active", "status: approved")))
        self.assertTrue(lessons.problems("0008-a-rule.md", GOOD))
        self.assertTrue(lessons.problems(NAME, GOOD.replace("2026-12-13", "13 Dec")))
        self.assertTrue(lessons.problems(NAME, GOOD.replace("gate: g0", "owner: me")))
        self.assertTrue(lessons.problems("lesson.md", GOOD))

    def test_missing_front_matter_and_empty_body(self):
        self.assertTrue(lessons.problems(NAME, "just text"))
        self.assertTrue(lessons.problems(NAME, GOOD.replace("**Rule.** Body.\n", "")))


class Match(unittest.TestCase):
    def test_active_lesson_matches_by_glob_and_exact_path(self):
        ls = [entry()]
        self.assertEqual(len(lessons.match(ls, ["tools/ci/heal/heal.py"])), 1)
        self.assertEqual(len(lessons.match(ls, ["./os/mission-control/package.json"])), 1)
        self.assertEqual(lessons.match(ls, ["tools/ci/gates.sh"]), [])
        self.assertEqual(lessons.match(ls, ["tools/ci/healthy.py"]), [])

    def test_candidate_is_not_given_to_runs_unless_asked(self):
        ls = [entry(GOOD.replace("status: active", "status: candidate"))]
        self.assertEqual(lessons.match(ls, ["tools/ci/heal/heal.py"]), [])
        self.assertEqual(len(lessons.match(ls, ["tools/ci/heal/heal.py"], all_states=True)), 1)

    def test_superseded_and_rejected_are_never_given(self):
        for s in ("superseded", "rejected"):
            ls = [entry(GOOD.replace("status: active", f"status: {s}"))]
            self.assertEqual(lessons.match(ls, ["tools/ci/heal/heal.py"], all_states=True), [])


class MatchFailure(unittest.TestCase):
    def test_active_lesson_matches_its_gate_or_signature(self):
        ls = [entry(GOOD + "")]
        self.assertEqual(len(lessons.match_failure(ls, gate="g0")), 1)
        self.assertEqual(lessons.match_failure(ls, gate="g1"), [])
        sig = [entry(GOOD.replace("gate: g0", "signature: test-failure-abc"))]
        self.assertEqual(len(lessons.match_failure(sig, gate="g1", signature="test-failure-abc")), 1)
        self.assertEqual(lessons.match_failure(sig, gate="g1", signature="test-failure"), [])

    def test_nothing_to_match_on_matches_nothing(self):
        self.assertEqual(lessons.match_failure([entry()]), [])
        no_gate = [entry(GOOD.replace("gate: g0\n", ""))]
        self.assertEqual(lessons.match_failure(no_gate, gate="", signature=""), [])

    def test_only_active_lessons_reach_a_heal_run(self):
        for s in ("candidate", "superseded", "rejected"):
            ls = [entry(GOOD.replace("status: active", f"status: {s}"))]
            self.assertEqual(lessons.match_failure(ls, gate="g0"), [])

    def test_render_never_cuts_a_lesson(self):
        a, b = entry(), entry(GOOD.replace("0007", "0008"), "0008-a-rule.md")
        one = lessons.render([a])
        self.assertIn("### Lesson 0007: A rule", one)
        self.assertEqual(lessons.render([a, b], limit=len(one) + 5), one)
        self.assertEqual(lessons.render([a, b], limit=10), "")
        self.assertEqual(lessons.render([]), "")


class Repository(unittest.TestCase):
    def test_every_committed_lesson_is_valid(self):
        self.assertEqual(lessons.check(), [])
        self.assertGreaterEqual(len(lessons.load()), 3)


# ---------------------------------------------------------------- `lesson` lifecycle events (ADR 0084 D6)
def git(cwd, *args):
    when = "2026-12-13T10:00:00+02:00"
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=t",
                           "-c", "user.email=t@users.noreply.github.com", "-c", "commit.gpgsign=false", *args],
                          cwd=cwd, capture_output=True, text=True, check=True,
                          env=dict(os.environ, GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when)).stdout.strip()


def lesson_text(num, status="candidate", title="A rule", paths=("tools/ci/heal/**",), extra=""):
    return ("---\n" f"id: {num}\ntitle: {title}\nstatus: {status}\ndate: 2026-12-13\npaths:\n"
            + "".join(f"  - {p}\n" for p in paths) + "evidence:\n  - PR #1\n" + extra + "---\n**Rule.** Body.\n")


class Events(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = self.tmp.name
        git(self.d, "init", "-q", "-b", "main")
        self.write("README.md", "x\n")
        self.write("docs/factory/lessons/0001-kept.md", lesson_text("0001"))
        self.write("docs/factory/lessons/0002-promoted.md", lesson_text("0002", title="Promote me"))
        self.write("docs/factory/lessons/0003-dropped.md", lesson_text("0003", "rejected", "Drop me"))
        self.base = self.commit("base")

    def write(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)

    def commit(self, msg):
        git(self.d, "add", "-A")
        git(self.d, "commit", "-q", "-m", msg)
        return git(self.d, "rev-parse", "HEAD")

    def events(self, base=None, head="HEAD", **kv):
        evs = lessons.lesson_events(base or self.base, head, cwd=self.d, **kv)
        return evs, [json.loads(e["detail"]) for e in evs]

    def change_all(self):
        self.write("docs/factory/lessons/0002-promoted.md",
                   lesson_text("0002", "active", "Promote me", extra="gate: g0\nsignature: sig-1\nenforced_by: tools/ci/g0_wiring.py W7\n"))
        os.remove(os.path.join(self.d, "docs/factory/lessons/0003-dropped.md"))
        self.write("docs/factory/lessons/0004-new.md", lesson_text("0004", title="Brand new", paths=("docs/**", "os/**")))
        self.write("docs/factory/README.md", "not a lesson\n")
        self.write("docs/factory/lessons/notes.txt", "not a lesson\n")
        self.write("docs/other.md", "elsewhere\n")
        return self.commit("change")

    def test_one_event_per_lesson_added_changed_or_removed(self):
        head = self.change_all()
        evs, det = self.events()
        self.assertEqual([(d["id"], d["change"], d["status"], d.get("previous")) for d in det],
                         [("0002", "changed", "active", "candidate"), ("0003", "removed", "removed", "rejected"),
                          ("0004", "added", "candidate", None)])
        self.assertNotIn("previous", det[2])                         # only a change has a previous status
        self.assertEqual(evs[0]["summary"], "lesson 0002 changed: candidate -> active — Promote me")
        self.assertEqual(evs[1]["summary"], "lesson 0003 removed: removed — Drop me")
        self.assertEqual(evs[2]["summary"], "lesson 0004 added: candidate — Brand new")
        self.assertEqual((det[0]["gate"], det[0]["signature"], det[0]["enforced_by"]), ("g0", "sig-1", "tools/ci/g0_wiring.py W7"))
        self.assertEqual(det[2]["paths"], ["docs/**", "os/**"])
        self.assertEqual({d["sha"] for d in det}, {head})
        self.assertEqual(det[2]["file"], "docs/factory/lessons/0004-new.md")
        self.assertEqual(self.events(base=head)[0], [])              # nothing changed: no events

    def test_the_envelope_is_the_schema_1_one_ci_to_cortex_writes(self):
        self.change_all()
        evs, _ = self.events(session="ci-ci-12345")
        gate = ci_to_cortex.events_from_results({"workflow": "ci", "run_id": 1, "ts": "t", "gates": [
            {"gate": "g0", "status": "pass", "seconds": 1, "desc": "d"}]})[0]
        for e in evs:
            self.assertEqual(list(e), list(gate))                    # same keys, same order
            self.assertEqual((e["schema"], e["kind"], e["session"]), (1, "lesson", "ci-ci-12345"))
            self.assertEqual(e["ts"], "2026-12-13T08:00:00+00:00")   # the commit time of head, in UTC
            self.assertIsInstance(e["detail"], str)
            self.assertLessEqual(len(e["detail"]), 500)
            self.assertLessEqual(len(e["summary"]), 200)
        self.assertEqual(self.events()[0], self.events()[0])         # the same range gives the same events
        with unittest.mock.patch.dict(os.environ, {"GITHUB_WORKFLOW": "ci", "GITHUB_RUN_ID": "99"}):
            self.assertEqual(self.events()[0][0]["session"], "ci-ci-99")

    def test_detail_is_still_json_when_a_lesson_is_long(self):
        many = tuple(f"some/long/directory/name/number-{i:03d}/**" for i in range(60))
        self.write("docs/factory/lessons/0005-long.md", lesson_text("0005", title="T" * 400, paths=many,
                                                                    extra="enforced_by: " + "e" * 300 + "\n"))
        self.commit("long")
        evs, det = self.events()
        self.assertLessEqual(len(evs[0]["detail"]), 500)
        self.assertLessEqual(len(evs[0]["summary"]), 200)
        self.assertEqual((det[0]["id"], det[0]["status"]), ("0005", "candidate"))
        self.assertEqual(len(det[0].get("paths", [])) + det[0].get("paths_cut", 0), 60)

    def test_a_file_that_is_not_valid_is_recorded_as_invalid_not_believed(self):
        self.write("docs/factory/lessons/0001-kept.md", "no front matter, status: active\n")
        self.write("docs/factory/lessons/0006-bad.md", lesson_text("0006", "approved"))
        self.commit("bad")
        evs, det = self.events()
        self.assertEqual([(d["id"], d["change"], d["status"], d.get("previous")) for d in det],
                         [("0001", "changed", "invalid", "candidate"), ("0006", "added", "invalid", None)])
        self.assertIn("(no readable title)", evs[1]["summary"])

    def test_command_line_appends_and_a_bad_range_fails_without_writing(self):
        head = self.change_all()
        out = os.path.join(self.d, "out", "ci", "cortex-events.jsonl")
        os.makedirs(os.path.dirname(out))
        with open(out, "w") as f:
            f.write('{"schema": 1, "kind": "gate"}\n')
        # the tool reads the repository it lives in: run a copy that lives in the scratch repository
        tool = os.path.join(self.d, "tools", "factory", "lessons.py")
        os.makedirs(os.path.dirname(tool))
        with open(os.path.join(FACTORY, "lessons.py")) as f, open(tool, "w") as g:
            g.write(f.read())

        def go(*args):
            return subprocess.run([sys.executable, "-I", tool, "events", *args], cwd=self.d, capture_output=True, text=True)
        p = go("--base", self.base, "--head", head, "--out", out)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("3 lesson event(s)", p.stdout)
        with open(out) as f:
            lines = [json.loads(ln) for ln in f]
        self.assertEqual([e["kind"] for e in lines], ["gate", "lesson", "lesson", "lesson"])   # appended, not replaced
        printed = [json.loads(ln) for ln in go("--base", self.base, "--head", head).stdout.splitlines()]
        self.assertEqual(printed, lines[1:])                         # without --out the same events are printed
        p = go("--base", "0" * 40, "--head", head, "--out", out)
        self.assertEqual(p.returncode, 0)
        self.assertIn("no base revision", p.stdout)                  # a new branch: nothing to compare with
        p = go("--base", "f" * 40, "--head", "HEAD")
        self.assertEqual(p.returncode, 1)
        self.assertIn("could not be built", p.stderr)
        self.assertEqual(go("--head", "HEAD").returncode, 2)         # both revisions are required
        with open(out) as f:
            self.assertEqual(len(f.read().splitlines()), 4)

    def test_ci_yml_appends_them_to_the_same_file_on_a_push_and_cannot_fail_the_job(self):
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml")) as f:
            steps = yaml.safe_load(f)["jobs"]["g1"]["steps"]
        at = next(i for i, st in enumerate(steps) if "ci_to_cortex.py" in str(st.get("run", "")))
        st = steps[at + 1]
        self.assertEqual(st["run"], 'python3 -I tools/factory/lessons.py events --base "$LESSON_BASE" '
                                    '--head "$LESSON_HEAD" --out out/ci/cortex-events.jsonl')
        self.assertIn("--out out/ci/cortex-events.jsonl", steps[at]["run"])           # the same file
        self.assertEqual(st["if"], "always() && github.event_name == 'push'")         # main pushes only (see `on:`)
        self.assertIs(st["continue-on-error"], True)                                  # a record, never a gate
        self.assertEqual(st["env"], {"LESSON_BASE": "${{ github.event.before }}", "LESSON_HEAD": "${{ github.sha }}"})
        self.assertNotIn("${{", st["run"])
        self.assertEqual(str(steps[0]["with"]["fetch-depth"]), "0")                   # both revisions are in the clone
        self.assertIn("upload-artifact", steps[at + 2]["uses"])                       # and the file is uploaded after

    def test_events_are_records_and_nothing_reads_them_to_act(self):
        import inspect
        src = inspect.getsource(lessons.lesson_events) + inspect.getsource(lessons._detail)
        for word in ("open(", ".write(", "requests", "urllib"):
            self.assertNotIn(word, src)
        with open(os.path.join(ROOT, "docs", "factory", "README.md")) as f:
            readme = f.read()
        self.assertIn("lessons.py events", readme)
        self.assertIn("Nothing reads these events to act", readme)


if __name__ == "__main__":
    unittest.main()
