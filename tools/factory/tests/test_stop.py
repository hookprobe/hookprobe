# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/stop.py: the operator's stop. `gh` is a stand-in: nothing here touches GitHub."""
import json
import os
import sys
import unittest

FACTORY = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, FACTORY)
import stop  # noqa: E402


class Gh:
    def __init__(self, runs=None, fail=()):
        self.runs, self.fail, self.calls = runs or {}, fail, []

    def __call__(self, *args):
        self.calls.append(args)
        if any(f in args for f in self.fail):
            raise RuntimeError("gh: HTTP 502")
        if args[:2] == ("run", "list"):
            rows = self.runs.get(args[args.index("--workflow") + 1], [])     # newest first, as GitHub returns them
            if "--status" in args:
                rows = [r for r in rows if r["status"] == args[args.index("--status") + 1]]
            return json.dumps(rows[:int(args[args.index("--limit") + 1])])
        return ""


RUNS = {"factory.yml": [{"databaseId": 12, "status": "in_progress"}, {"databaseId": 9, "status": "completed"}],
        "autoheal.yml": [{"databaseId": 11, "status": "queued"}],
        "ci.yml": [{"databaseId": 99, "status": "in_progress"}]}


class Stop(unittest.TestCase):
    def test_the_plan_changes_nothing(self):
        gh, said = Gh(RUNS), []
        self.assertEqual(stop.stop("o/r", False, gh, said.append), 0)
        self.assertTrue(all(c[:2] == ("run", "list") for c in gh.calls), gh.calls)
        self.assertIn("nothing was changed: add --yes to do it", said)

    def test_the_switch_first_then_only_factory_and_heal_runs(self):
        gh = Gh(RUNS)
        self.assertEqual(stop.stop("o/r", True, gh, lambda s: None), 0)
        self.assertEqual(gh.calls[0], ("variable", "set", "FACTORY_AGENTS", "--repo", "o/r", "--body", "off"))
        cancelled = [c[2] for c in gh.calls if c[:2] == ("run", "cancel")]
        self.assertEqual(cancelled, ["11", "12"])                       # not the completed one, not ci.yml's
        self.assertNotIn("ci.yml", [c[c.index("--workflow") + 1] for c in gh.calls if "--workflow" in c])
        self.assertEqual(set(stop.WORKFLOWS), {"factory.yml", "autoheal.yml", "factory-probe.yml"})

    def test_a_live_run_behind_many_newer_ones_is_still_cancelled(self):
        busy = [{"databaseId": n, "status": "completed"} for n in range(2000, 1000, -1)]
        gh = Gh({"autoheal.yml": busy + [{"databaseId": 7, "status": "in_progress"}]})
        self.assertEqual(stop.stop("o/r", True, gh, lambda s: None), 0)
        self.assertIn(("run", "cancel", "7", "--repo", "o/r"), gh.calls)

    def test_a_switch_that_cannot_be_set_cancels_nothing_and_says_so(self):
        gh, said = Gh(RUNS, fail=("variable",)), []
        self.assertEqual(stop.stop("o/r", True, gh, said.append), 1)
        self.assertEqual(len(gh.calls), 1)
        self.assertTrue(any("NOT off" in s for s in said))

    def test_a_failed_cancel_goes_on_and_exits_1(self):
        gh = Gh(RUNS, fail=("11",))
        self.assertEqual(stop.stop("o/r", True, gh, lambda s: None), 1)
        self.assertIn(("run", "cancel", "12", "--repo", "o/r"), gh.calls)

    def test_unreadable_runs_exit_1_with_the_switch_already_off(self):
        gh = Gh(RUNS, fail=("list",))
        self.assertEqual(stop.stop("o/r", True, gh, lambda s: None), 1)
        self.assertEqual(gh.calls[0][:3], ("variable", "set", "FACTORY_AGENTS"))

    def test_resume(self):
        gh = Gh()
        self.assertEqual(stop.resume("o/r", False, gh, lambda s: None), 0)
        self.assertEqual(gh.calls, [])
        self.assertEqual(stop.resume("o/r", True, gh, lambda s: None), 0)
        self.assertEqual(gh.calls, [("variable", "set", "FACTORY_AGENTS", "--repo", "o/r", "--body", "on")])

    def test_the_stopped_workflows_exist_and_ci_is_not_one(self):
        root = os.path.dirname(os.path.dirname(FACTORY))
        for wf in stop.WORKFLOWS:
            self.assertTrue(os.path.isfile(os.path.join(root, ".github", "workflows", wf)), wf)


if __name__ == "__main__":
    unittest.main()
