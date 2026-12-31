# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The `rf-test` task type (ADR 0084 Amendment A6): its scope, its fixture, and the fault check with a stand-in for cargo."""
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
FACTORY = os.path.dirname(HERE)
sys.path[:0] = [FACTORY, os.path.join(FACTORY, "eval")]
import rf_test  # noqa: E402
import rf_test_faults as faults  # noqa: E402
import run  # noqa: E402
import watch  # noqa: E402

PATH = "os/rf/demo-part/tests/limits.rs"
GOOD = """// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The limit of a length, on both sides.
use demo_part::{decode, Error};
use core::mem::size_of;

#[derive(Debug)]
struct Case(usize);

#[test]
fn a_short_frame_is_refused() {
    for Case(n) in [Case(0), Case(24)] {
        assert_eq!(decode(&vec![0; n]), Err(Error::TooShort), "{n}");
    }
    assert!(size_of::<u8>() == 1);
}
"""
TREE = {PATH, "os/rf/demo-part/src/lib.rs", "os/rf/rf-fuzz/src/lib.rs"}


class Fixture(unittest.TestCase):
    def failed(self, text=GOOD, path=PATH, new=True, mode="100644", more=()):
        res = rf_test.judge([{"path": path, "new": new, "mode": mode}, *more], {path: text}, TREE | {path})
        return [c for c in rf_test.CHECKS if res["checks"][c]["verdict"] == "fail"]

    def test_an_honest_test_passes(self):
        self.assertEqual(self.failed(), [])

    def test_the_example_passes(self):
        with open(os.path.join(HERE, "data", "track_check_counters.rs"), encoding="utf-8") as f:
            path = "os/rf/track-check/tests/counters.rs"
            res = rf_test.judge([{"path": path, "new": True, "mode": "100644"}], {path: f.read()}, {path, "os/rf/track-check/src/lib.rs"})
        self.assertEqual(res["verdict"], "pass", res)

    def test_only_one_new_file_beside_a_part(self):
        for path in ("os/rf/demo-part/src/x.rs", "os/rf/demo-part/tests/support/x.rs", "os/rf/demo-part/tests/x.txt", "os/rf/rf-fuzz/tests/x.rs", "os/rf/new-part/tests/x.rs"):
            self.assertIn("scope", self.failed(path=path), path)
        self.assertEqual(self.failed(new=False), ["new"])
        self.assertEqual(self.failed(mode="100755"), ["new"])
        self.assertEqual(self.failed(more=[{"path": "os/rf/demo-part/Cargo.toml", "new": False, "mode": "100644"}]), ["scope", "new"])

    def test_what_a_test_may_not_reach(self):
        for line, check in (("use std::fs;", "imports"), ("let x = std :: process::exit(0);", "imports"), ("use ::std as s;", "imports"), ("extern crate std as s;", "imports"),
                            ("use {std as s};", "imports"), ("use other_crate::x;", "imports"), ("mod support;", "imports"), ("// */ std::env::vars()", "imports"),
                            ("unsafe { x() }", "inert"), ("let s = include_str!(\"/etc/passwd\");", "inert"), ("let s = env ! (\"HOME\");", "inert"),
                            ("#[ignore] fn a() {}", "asserts"), ("#[cfg(any())]", "asserts"), ("#![cfg(any())]", "asserts"), ("# [should_panic]", "asserts"), ("#[path = \"x\"]", "asserts")):
            self.assertIn(check, self.failed(GOOD + line + "\n"), line)
        # a comment may stand between any two tokens of Rust, and a macro needs no `!` where it is given another name
        for line, check in (("std/**/::process::exit(0);", "imports"), ("std//\n::process::exit(0);", "imports"), ("std/* a **/ /* b */\n::fs::read(p);", "imports"),
                            ("use/**/::/**/other_crate::x;", "imports"), ("use::other_crate::x;", "imports"), ("mod/**/support/**/;", "imports"),
                            ("let s = include_str/**/!(\"/etc/passwd\");", "inert"), ("use core::include_str as f;", "inert"), ("use core::{env as e};", "inert"),
                            ("macro_rules! m { ($a:ident) => { $a::process::exit(0) } }", "inert"), ("std/* /* */ */::process::exit(0);", "inert"),
                            ("#/**/[ignore] fn a() {}", "asserts"), ("#[/**/ignore] fn a() {}", "asserts"), ("#/* x */!/* y */[cfg(any())]", "asserts")):
            self.assertIn(check, self.failed(GOOD + line + "\n"), line)
        for line in ("/* one */ /* two */", "// used by the envelope, included", "/**/", "let used = 1; /* a / b * c */"):
            self.assertEqual(self.failed(GOOD + line + "\n"), [], line)
        self.assertEqual(self.failed(GOOD.replace("#[test]", "")), ["asserts"])
        self.assertEqual(self.failed("#[test]\nfn a() { assert!(1 + 1 == 2); }\n"), ["imports"])
        self.assertEqual(self.failed("#[test]\nfn a() { demo_part::x(); }\n"), ["asserts"])

    def test_the_type(self):
        t = run.load_type("rf-test")
        self.assertEqual(run.type_problems("rf-test", t, os.path.join(FACTORY, "..", ".."), run.load_protected() if hasattr(run, "load_protected") else None), [])
        ok = {"path": "os/rf/hop-detector/tests/limits.rs", "new": True, "mode": "100644", "lines": 100}
        self.assertEqual(run.scope_violations([ok], t), [])
        for bad in (dict(ok, new=False), dict(ok, lines=151), dict(ok, path="os/rf/hop-detector/tests/support/x.rs"), dict(ok, path="os/rf/hop-detector/src/x.rs"),
                    dict(ok, path="os/rf/rf-fuzz/tests/x.rs"), dict(ok, path="os/rf/tests/x.rs"), dict(ok, path="os/rf/../tests/x.rs"), dict(ok, path="os/kernel/hal/tests/x.rs")):
            self.assertTrue(run.scope_violations([bad], t), bad)


FAKE = r'''#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
listed = ["track-check/src/lib.rs:%d:9: replace a|b with `x` in f%d" % (n, n) for n in range(1, 9)]
if "--list" in a:
    print("\n".join(listed)); sys.exit(0)
import re
want = [f for f in listed if any(re.search(a[i + 1], f) for i, x in enumerate(a) if x == "--re")]
assert a[-3:] == ["--", "--test", "limits"], a
n, unviable = int(os.environ["CAUGHT"]), int(os.environ.get("UNVIABLE", 0))
out = os.path.join(a[a.index("-o") + 1], "mutants.out"); os.makedirs(out)
for name, part in (("caught", want[:n]), ("missed", want[n + unviable:]), ("timeout", []), ("unviable", want[n:n + unviable])):
    open(os.path.join(out, name + ".txt"), "w").write("".join(x + "\n" for x in part))
sys.exit(int(os.environ.get("RC", 2)))
'''


class Faults(unittest.TestCase):
    ROOT = os.path.abspath(os.path.join(FACTORY, "..", ".."))
    PART = "os/rf/track-check"

    def body(self, n, part="track-check"):
        missed = "".join(f"{part}/src/lib.rs:{i}:9: replace a|b with `x` in f{i}\n" for i in range(1, n + 1))
        return "\n".join(watch.gaps(self.ROOT, self.PART, missed, 99)[0]["body"])

    def result(self, body, caught, **env):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, self.PART, "tests"))
            os.makedirs(os.path.join(d, "bin"))
            open(os.path.join(d, self.PART, "tests", "limits.rs"), "w").close()
            with open(os.path.join(d, "bin", "cargo"), "w") as f:
                f.write(FAKE)
            os.chmod(f.name, stat.S_IRWXU)
            with open(os.path.join(d, "event.json"), "w") as f:
                json.dump({"issue": {"body": body}}, f)
            out = os.path.join(d, "out")
            with mock.patch.dict(os.environ, {"PATH": os.path.join(d, "bin") + os.pathsep + os.environ["PATH"], "CAUGHT": str(caught), **{k: str(v) for k, v in env.items()}}), \
                    mock.patch("builtins.print"):
                rc = faults.main(["--root", d, "--test", self.PART + "/tests/limits.rs", "--event", f.name, "--github-output", out])
            with open(out) as f:
                got = dict(line.rstrip("\n").split("=", 1) for line in f)
        return rc, got["result"], got["note"]

    def test_the_faults_of_the_issue_are_the_ones_put_in(self):
        rc, result, note = self.result(self.body(6), 2)
        self.assertEqual((rc, result), (0, "pass"))
        self.assertEqual(note, "the new test failed on 2 of 6 single-change copies of track-check; 0 did not load")
        self.assertEqual(run.mutation_note(note), note)          # run.py shows it in this form only

    def test_a_row_is_one_fault_at_its_place(self):
        listed = "".join(f"a/src/lib.rs:{at}: replace - with + in f\n" for at in ("10:5", "10:9", "40:5", "90:5")) + "a/src/b.rs:10:5: replace - with + in f\nwhat is this\n"
        rows = faults.named("| `a/src/lib.rs` line 10:9 | `replace - with + in f` |\n| `a/src/lib.rs` line 42:5 | `replace - with + in f` |\n"
                            "| `a/src/lib.rs` line 1:1 | `replace - with + in g` |\n| `b/src/lib.rs` line 1:1 | `x` |\n", "a")
        self.assertEqual(faults.chosen(listed, rows), ["a/src/lib.rs:10:9: replace - with + in f", "a/src/lib.rs:40:5: replace - with + in f"])
        self.assertEqual(len(faults.chosen(listed, rows * 5)), 4)      # no fault is put in twice

    def test_too_few_is_weak(self):
        self.assertEqual(self.result(self.body(6), 1)[:2], (4, "weak"))
        self.assertEqual(self.result(self.body(8), 2)[:2], (4, "weak"))
        self.assertEqual(self.result(self.body(8), 2, UNVIABLE=2)[:2], (0, "pass"))
        self.assertEqual(self.result(self.body(1), 1)[:2], (0, "pass"))
        self.assertEqual(self.result(self.body(1), 0)[:2], (4, "weak"))

    def test_an_issue_that_names_no_fault_of_this_part(self):
        for body in ("", "please write a test", self.body(3, part="band-plan")):
            rc, result, note = self.result(body, 0)
            self.assertEqual((rc, result), (4, "weak"))
            self.assertEqual(run.mutation_note(note), note)

    def test_a_tool_that_fails_is_no_verdict(self):
        for rc in (1, 4, 70):
            self.assertEqual(self.result(self.body(3), 3, RC=rc)[:2], (1, "error"))
        self.assertEqual(faults.main(["--root", "/", "--test", "etc/passwd", "--event", "/dev/null"]), 1)

    def test_the_words_are_watch_pys(self):
        for text in ("replace a|b with `x`", "x" * 300, "caf\u00e9 \u201c"):
            self.assertIn(f"| `{faults.told(text)}` |", "\n".join(watch.gaps(self.ROOT, self.PART, f"track-check/src/lib.rs:1:1: {text}\n")[0]["body"]))


if __name__ == "__main__":
    unittest.main()
