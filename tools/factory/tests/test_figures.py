# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0100: the checker of docs/factory/machine-figures.json (tools/factory/figures.py)."""
import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import figures  # noqa: E402
import plan  # noqa: E402

RS = "os/kernel/kernel/src/a.rs"
TREE = {
    plan.HTTP_RS: 'match p { "/api/all" => a, #[cfg(feature = "home")] "/api/home" => b, #[cfg(feature = "cloud")] "/api/cloud" => c }',
    plan.SHIPPING: "hboot,home\n", figures.CLOUD: "# x\ncloud\n", RS: 'write!(w, "{{\\"used\\":{}}}", n)',
}


def served(path="/api/all", **kw):
    return dict({"name": "machine.used", "unit": "bytes", "kind": "level", "state": "served", "not_known": "null",
                 "api": [{"path": path, "file": RS, "keys": ["used"]}]}, **kw)


MISSING = {"name": "tunnel.up", "unit": "yes or no", "kind": "level", "state": "missing", "owner": "kernel", "why": "Nothing shows it."}


def bad(*figs, tree=None):
    return figures.problems({"schema": 1, "status": "x", "about": "x", "figures": list(figs)}, (TREE if tree is None else tree).get)


class Figures(unittest.TestCase):
    def test_the_real_list(self):
        doc = json.loads(plan.read_tree(figures.LIST))
        self.assertEqual(figures.problems(doc, plan.read_tree), [])
        self.assertEqual(figures.main(["check"]), 0)
        # a key that is renamed in the kernel turns the gate red
        for f in (x for x in doc["figures"] if x["state"] == "served"):
            one = copy.deepcopy(f)
            one["api"][0]["keys"].append("no_such_key")
            self.assertTrue(figures.figure_problems(one, plan.read_tree), f["name"])

    def test_good_ones(self):
        self.assertEqual(bad(served(), MISSING), [])
        self.assertEqual(bad(served("/api/home", not_on=["cloud"], note="Not built there.")), [])

    def test_both_images_count(self):
        self.assertIn(figures.CLOUD, bad(served("/api/home"))[0])
        self.assertIn(plan.SHIPPING, bad(served("/api/cloud"))[0])
        self.assertEqual(len(bad(served("/api/none"))), 1, "said once, not for each image")
        self.assertTrue(bad(served(), tree={k: v for k, v in TREE.items() if k != figures.CLOUD}))

    def test_what_is_refused(self):
        for f in (served(name="used"), served(name="host.used"), served(kind="gauge"), served(unit=""), served(state="ready"),
                  served(not_on=["cloud"]), served(not_on=["home"], note="x"), served(owner="kernel"), served(api=[]), "x",
                  {k: v for k, v in served().items() if k != "not_known"}, dict(MISSING, why=" "), dict(MISSING, note="x"),
                  {k: v for k, v in MISSING.items() if k != "owner"}):
            self.assertTrue(bad(f), f)
        self.assertEqual(bad(served(), served()), ["machine.used: is there twice"])
        self.assertTrue(bad())


if __name__ == "__main__":
    unittest.main()
