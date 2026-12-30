"""graph_observe_check.py: a graph that begins to act, and a detector that begins to read it, are found. On the real sources, changed."""
import os
import sys
import unittest

CI = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ROOT = os.path.abspath(os.path.join(CI, "..", ".."))
sys.path.insert(0, CI)
import graph_observe_check as g  # noqa: E402


class Observe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = g.read(ROOT)

    def with_line(self, name, line):
        """The problems after `line` is added to a file as a function of its own."""
        return g.check({**self.files, name: self.files.get(name, "") + f"\nfn added() {{\n    {line}\n}}\n"})

    def test_the_kernel_as_it_is(self):
        self.assertEqual(g.check(self.files), [])

    def test_a_graph_that_acts_is_found(self):
        for name, line in (("graphhost", "crate::shield::block(1);"), ("graphfeed", "let x = crate::mcserve::state();"),
                           ("graphaccess", "crate::actions::revoke(3);"), ("graphlabel", "use crate::notify as n;\n    n::send();"),
                           ("graphfeed", "use crate::{clock, shield};"), ("graphfeed", "use crate::*;"), ("graphhost", "super::shield::block(1);"),
                           ("graphhost", "use crate as k;"), ("graphhost", "crate::\n        shield::block(1);"), ("graphhost", "use crate::shield::{block, allow};"),
                           ("graphlabel", "fn f(st: &mut crate::mcstate::McState) {}"), ("graphaccess", "let f = |st: &mut McState| 1;"),
                           ("graphhost", "st.push_event(&e);"),
                           # the four that the Software factory got past the first version (2026-12-30)
                           ("graphfeed", "use crate::mcstate;\n    fn f(st: &mut mcstate::McState) {}"), ("graphhost", "type S = crate::mcstate::McState;"),
                           ("graphaccess", "type S = McState;"), ("graphaccess", "use crate::mcstate::McState as S;"), ("graphaccess", "let p = st as *mut McState;"),
                           ("graphaccess", "fn f(st: &mut\n        McState) {}"), ("graphlabel", "fn f(st: &'static mut McState) {}"),
                           ("graphhost", "hal::gpio::set(1);"), ("graphfeed", "arch_aarch64::reset();"), ("graphfeed", "::hal::x();"), ("graphlabel", "use hal as h;"),
                           ("graphlabel", "use hal::{gpio, access};"), ("graphfeed", "extern crate hal;"), ("graphhost", "let _ = selftest();"),
                           ("graphfeed", "crate::graphhost::selftest();"), ("graphlabel", "let f = keep_selftest;"), ("graphlabel", "found_rows(&ev, 0, 1);")):
            self.assertTrue(self.with_line(name, line), (name, line))

    def test_a_detector_that_reads_the_graph_is_found(self):
        for name, line in (("beacon", "if crate::graphhost::stats().is_some() {}"), ("packet", "use crate::graphhost as g;"),
                           ("policy/new", "use crate::graphfeed::*;"), ("shield", "use crate::{graphhost, clock};"),
                           ("mcstate", "let w = crate::graphhost::walk(1, |_| ());"), ("main", "crate::graphhost::explain(1, 2, |_| ());"),
                           ("qsecbit", "use super::graphlabel::{labels_each};")):
            self.assertTrue(self.with_line(name, line), (name, line))

    def test_words_are_not_calls(self):
        for name, line in (("beacon", "// as crate::graphhost::stats does"), ("beacon", 'let s = "graphhost::walk";'),
                           ("graphhost", "/* crate::shield::block */ let c = \'\\\'\'; // st.push_event(x)")):
            self.assertEqual(self.with_line(name, line), [], (name, line))
        self.assertEqual(g.code("a // b\n\"c\\\"//d\" e /* f\ng */ h").count("\n"), 2)

    def test_a_self_test_may(self):
        text = self.files["graphhost"] + "\npub fn new_selftest() -> bool {\n    st.push_event(&crate::events::Event {});\n}\n"
        self.assertEqual(g.check({**self.files, "graphhost": text}), [])
        self.assertTrue(g.check({**self.files, "graphhost": text + "fn after() {\n    crate::shield::block(1);\n}\n"}))

    def test_a_list_that_is_too_long_and_a_file_that_is_gone(self):
        self.assertTrue(any("take it off" in b for b in g.check(self.files, into={**g.IN, "beacon": ("graphhost::walk",)})))
        self.assertTrue(any("is not there" in b for b in g.check({k: v for k, v in self.files.items() if k != "graphfeed"})))
        self.assertTrue(g.check({}))


if __name__ == "__main__":
    unittest.main()
