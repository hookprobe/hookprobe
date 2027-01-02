# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""ADR 0100: the checker of docs/factory/machine-figures.json (tools/factory/figures.py)."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import figures  # noqa: E402
import plan  # noqa: E402

RS = "os/kernel/kernel/src/a.rs"
HAL = "os/kernel/hal/src/kinds.rs"
TREE = {
    plan.HTTP_RS: 'match p { "/api/all" => a, #[cfg(feature = "home")] "/api/home" => b, #[cfg(feature = "cloud")] "/api/cloud" => c }',
    plan.SHIPPING: "hboot,home\n", figures.CLOUD: "# x\ncloud\n", RS: 'write!(w, "{{\\"used\\":{},\\"free\\":{}}}", n, m)',
    HAL: 'pub const KINDS: usize = 2;\npub const KIND_NAMES: [&str; KINDS] = ["el0-in", "out"];\npub const OTHER: [&str; 1] = ["x"];\n'
         'pub const small: [&str; 2] = ["el0-in", "out"];',
}
ELSEWHERE = "docs/kinds.rs"  # the same lists in a file that is not the kernel's
TREE[ELSEWHERE] = TREE[HAL]


def served(path="/api/all", **kw):
    return dict({"name": "machine.used", "unit": "bytes", "kind": "level", "state": "served", "not_known": "null",
                 "api": [{"path": path, "file": RS, "keys": ["used", "free"]}], "store": {"number": 1, "unit": "KiB"}}, **kw)


MISSING = {"name": "tunnel.up", "unit": "yes or no", "kind": "level", "state": "missing", "owner": "kernel", "why": "Nothing shows it.",
           "store": {"number": 2, "unit": "yes_no"}}


def stored(**kw):
    """A served figure whose `store` has these keys beside number 1."""
    return served(store=dict({"number": 1, "unit": "KiB"}, **kw))


def parts(*names):
    return [{"number": i + 1, "name": n} for i, n in enumerate(names)]


def doc(*figs):
    return {"schema": 1, "status": "x", "about": "x", "figures": list(figs)}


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
        self.assertEqual(bad(served(), served()), ["machine.used: is there twice", "machine.used: the number 1 is there twice"])
        self.assertTrue(bad())

    def test_the_real_list_has_every_number_once_and_its_parts_from_the_kernel(self):
        real = json.loads(plan.read_tree(figures.LIST))["figures"]
        self.assertEqual(sorted(f["store"]["number"] for f in real), list(range(1, len(real) + 1)))
        by = {f["name"]: f["store"] for f in real}
        self.assertEqual([p["name"] for p in by["signin.events"]["parts"]][:2], ["signed_in", "signed_out"])
        self.assertEqual(by["machine.cpu.part_us"]["parts"][0], {"number": 1, "name": "el0-wifi"})
        self.assertEqual({n for n, s in by.items() if "not" in s}, {"machine.restarts", "answer.read_at"})
        self.assertTrue(all(s["unit"] == "KiB" for n, s in by.items() if n.endswith("_bytes")))
        # a list that grows in the kernel turns the gate red until the figure gains the part
        grown = lambda path: plan.read_tree(path).replace('"denied", "changed"]', '"denied", "changed", "new_kind"]')  # noqa: E731
        f = next(x for x in real if x["name"] == "signin.events")
        self.assertEqual(figures.store_problems(f, plan.read_tree), [])
        self.assertIn("new_kind", figures.store_problems(f, grown)[0])

    def test_how_a_figure_is_stored(self):
        for good in (stored(), stored(note="Only the first."), stored(parts=parts("used", "free")), served(store={"number": 9, "not": "It is a text."}),
                     stored(each={"what": "core", "most": 256}), stored(parts=parts("el0-in", "out"), parts_of={"file": HAL, "list": "KIND_NAMES"}),
                     served(unit="bytes, for each store", store={"number": 1, "unit": "KiB", "parts": parts("used")}),
                     dict(MISSING, store={"number": 2, "unit": "count", "parts": parts("no_place", "too-many")})):
            self.assertEqual(bad(good), [], good["store"])
        for store in (None, "KiB", {}, {"unit": "KiB"}, {"number": 0, "unit": "KiB"}, {"number": 65536, "unit": "KiB"}, {"number": True, "unit": "KiB"},
                      {"number": "1", "unit": "KiB"}, {"number": 1.0, "unit": "KiB"}, {"number": 1}, {"number": 1, "unit": "bytes"},
                      {"number": 1, "unit": "KiB", "more": 1}, {"number": 1, "unit": "KiB", "note": " "}, {"number": 1, "not": ""},
                      {"number": 1, "not": "A text.", "unit": "KiB"}, {"number": 1, "not": 7}, [1]):
            self.assertEqual(len(bad(served(store=store))), 1, store)
        self.assertEqual(bad(served(name="machine.used_bytes", store={"number": 1, "unit": "count"})),
                         ["machine.used_bytes: bytes are stored in KiB: a value has 32 bits"])
        self.assertEqual(bad(served(unit="bytes, for each store")), ["machine.used: the unit says `for each`, so `store` names the parts"])
        self.assertEqual(bad(served(unit="bytes, for each store", store={"number": 1, "not": "Too many."})), [])

    def test_the_parts_of_a_figure(self):
        for kw in ({"parts": []}, {"parts": "used"}, {"parts": [{"number": 1}]}, {"parts": [{"number": 0, "name": "used"}]},
                   {"parts": [{"number": 1, "name": "Used"}]}, {"parts": [{"number": 1, "name": "used", "key": "x"}]},
                   {"parts": [{"number": 2, "name": "used"}, {"number": 1, "name": "free"}]}, {"parts": parts("used", "used")},
                   {"parts": [{"number": 1, "name": "used"}, {"number": 1, "name": "free"}]}, {"parts": parts("used", "gone")},
                   {"parts": parts("used"), "each": {"what": "core", "most": 4}}, {"parts_of": {"file": HAL, "list": "KIND_NAMES"}},
                   {"each": {"what": "core"}}, {"each": {"what": "core", "most": 0}}, {"each": {"what": "a core", "most": 4}}, {"each": "core"},
                   {"parts": parts("el0-in", "out"), "parts_of": {"file": HAL, "list": "NO_SUCH"}},
                   {"parts": parts("el0-in", "out"), "parts_of": {"file": "os/kernel/hal/src/none.rs", "list": "KIND_NAMES"}},
                   {"parts": parts("el0-in", "out"), "parts_of": {"file": ELSEWHERE, "list": "KIND_NAMES"}},
                   {"parts": parts("el0-in", "out"), "parts_of": {"file": HAL, "list": "small"}},
                   {"parts": parts("el0-in", "out"), "parts_of": HAL}, {"parts": parts("el0-in"), "parts_of": {"file": HAL, "list": "KIND_NAMES"}},
                   {"parts": parts("out", "el0-in"), "parts_of": {"file": HAL, "list": "KIND_NAMES"}},
                   {"parts": parts("el0-in", "out", "more"), "parts_of": {"file": HAL, "list": "KIND_NAMES"}},
                   {"parts": [{"number": 1, "name": "el0-in"}, {"number": 3, "name": "out"}], "parts_of": {"file": HAL, "list": "KIND_NAMES"}}):
            self.assertEqual(len(bad(stored(**kw))), 1, kw)
        # a missing figure has no answer yet, so its parts are its own words, in the form of a name
        self.assertEqual(bad(dict(MISSING, store={"number": 2, "unit": "count", "parts": parts("gone")})), [])
        for name in ("No place", "no place", "9th", ""):
            self.assertEqual(len(bad(dict(MISSING, store={"number": 2, "unit": "count", "parts": parts(name)}))), 1, name)
        self.assertEqual(figures.kernel_list(TREE[ELSEWHERE], "small"), ["el0-in", "out"], "the two cases above are refused for their form alone")
        self.assertEqual(figures.kernel_list(TREE[HAL], "KIND_NAMES"), ["el0-in", "out"])
        self.assertEqual(figures.kernel_list(TREE[HAL], "KINDS"), None)

    def test_a_number_belongs_to_one_figure(self):
        two = dict(MISSING, store={"number": 1, "unit": "yes_no"})
        self.assertEqual(bad(served(), two), ["tunnel.up: the number 1 is there twice"])
        self.assertEqual(bad(served(), MISSING), [])

    def test_what_was_on_main_stays(self):
        a = stored(parts=parts("used", "free"))
        b = dict(MISSING, store={"number": 2, "unit": "count", "each": {"what": "core", "most": 4}})
        old = doc(a, b)
        same = lambda *figs: figures.since_main(old, doc(*figs))  # noqa: E731
        self.assertEqual(same(a, b), [])
        self.assertEqual(same(b, a, dict(MISSING, name="tunnel.more", store={"number": 3, "unit": "count"})), [], "order and new figures are free")
        self.assertEqual(same(dict(a, name="machine.taken"), b), [], "a name may be corrected")
        self.assertEqual(same(dict(a, unit="bytes of the heap", note="x"), b), [], "what a person reads may change")
        self.assertEqual(same(stored(parts=parts("used", "free", "more")), b), [], "a part may be added")
        self.assertEqual(same(stored(parts=parts("taken", "free")), b), [], "a part's name may be corrected")
        self.assertEqual(same(a, dict(b, store={"number": 2, "unit": "count", "each": {"what": "core", "most": 64}})), [], "more of them")
        self.assertEqual(same(a, dict(b, store={"number": 2, "not": "No longer."})), ["number 2 (tunnel.up): its stored unit was count on main and is None",
                                                                                     "number 2 (tunnel.up): its `each` was core on main and is None"])
        for figs, word in (((a,), "number 2 (tunnel.up) was on main and is gone"), ((b,), "number 1 (machine.used) was on main and is gone"),
                           ((dict(a, store=dict(a["store"], number=5)), b), "number 1 (machine.used) was on main and is gone"),
                           ((dict(a, kind="counter"), b), "its kind was level on main and is counter"),
                           ((stored(unit="count", parts=parts("used", "free")), b), "its stored unit was KiB on main and is count"),
                           ((stored(parts=parts("used")), b), "part 2 (free) was on main and is gone"),
                           ((stored(), b), "part 1 (used) was on main and is gone"),
                           ((stored(parts=parts("free", "used")), b), "the part used had number 1 on main and has 2 now"),
                           ((a, dict(b, store={"number": 2, "unit": "count", "each": {"what": "door", "most": 4}})), "its `each` was core on main and is door"),
                           ((dict(a, name="tunnel.up"), dict(b, name="machine.used")), "the name machine.used had number 1 on main and has 2 now")):
            got = same(*figs)
            self.assertTrue(got and word in got[0], (word, got))
        # a list from before numbers holds nothing, and neither does one that is no list
        plain = {k: v for k, v in a.items() if k != "store"}
        for before in (doc(plain), {}, [], None, {"figures": "x"}, {"figures": [1, {"store": 1}, {"store": {"number": "1"}}]}):
            self.assertEqual(figures.since_main(before, doc(a, b)), [], before)

    def test_the_check_itself_compares_with_main(self):
        real = json.loads(plan.read_tree(figures.LIST))
        keep = figures.on_main
        try:
            # main had number 8 as a level: the list of today, where it is a counter, is refused
            before = copy.deepcopy(real)
            next(f for f in before["figures"] if f["store"]["number"] == 8)["kind"] = "level"
            figures.on_main = lambda: (json.dumps(before), "abc")
            self.assertEqual(figures.main(["check"]), 1)
            figures.on_main = lambda: (json.dumps(real), "abc")
            self.assertEqual(figures.main(["check"]), 0)
            for nothing in ((None, "no commit of main to compare with"), ("{ no json", "abc")):
                figures.on_main = lambda nothing=nothing: nothing
                self.assertEqual(figures.main(["check"]), 0, "said, and not red")
        finally:
            figures.on_main = keep

    def test_the_list_of_main_comes_from_git(self):
        def git(root, *a):
            subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *a],
                           check=True, capture_output=True)

        def write(root, text):
            path = os.path.join(root, figures.LIST)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(figures.on_main(d, {}), (None, "no git history here, so nothing was compared"))
            git(d, "init", "-q", "-b", "main")
            git(d, "commit", "-q", "--allow-empty", "-m", "one")
            self.assertEqual(figures.on_main(d, {}), (None, "no commit of main to compare with"))
            git(d, "commit", "-q", "--allow-empty", "-m", "two")
            self.assertIn("the list is new", figures.on_main(d, {})[1])
            write(d, "first")
            git(d, "add", figures.LIST)
            git(d, "commit", "-q", "-m", "three")
            self.assertIn("the list is new", figures.on_main(d, {})[1], "the commit before has none")
            write(d, "second")
            git(d, "commit", "-q", "-am", "four")
            self.assertEqual(figures.on_main(d, {})[0], "first", "on main itself: the commit before")
            # on a branch: the common commit with main, however many commits the branch has
            git(d, "update-ref", "refs/remotes/origin/main", "HEAD")
            self.assertEqual(figures.on_main(d, {})[0], "first", "the tip of main is not compared with itself")
            git(d, "checkout", "-q", "-b", "work")
            for text in ("third", "fourth"):
                write(d, text)
                git(d, "commit", "-q", "-am", text)
            self.assertEqual(figures.on_main(d, {})[0], "second")
            git(d, "update-ref", "refs/remotes/origin/other", "HEAD~1")
            self.assertEqual(figures.on_main(d, {"CI_SCOPE_BASE": "origin/other"})[0], "third", "the base the gate names comes first")
            self.assertEqual(figures.on_main(d, {"CI_SCOPE_BASE": "origin/none"})[0], "second")


if __name__ == "__main__":
    unittest.main()
