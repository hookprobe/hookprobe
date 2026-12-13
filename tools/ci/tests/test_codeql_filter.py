#!/usr/bin/env python3
"""tools/ci/codeql_test_filter.py — which CodeQL results count as Rust test code."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import codeql_test_filter as f  # noqa: E402

SRC = r'''pub fn production() -> [u8; 4] {
    let s = "}{ not a brace";         // a } in a comment
    let c = '{';
    let r = r#"raw } string"#;
    let b = b"}";
    [1, 2, 3, 4]
}

pub fn wpa_selftest<'a>(x: &'a [u8]) -> bool {
    let pw = b"correct horse battery";
    x.len() == pw.len()
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    fn helper() -> u8 { 7 }
    #[test]
    fn t() {
        let key = [0x42u8; 32];
        assert_eq!(helper(), 7);
    }
}

pub fn after() -> u8 {
    let k = [9u8; 16];
    k[0]
}
'''


def line_of(text):
    return SRC.split("\n").index(next(l for l in SRC.split("\n") if text in l)) + 1


class Ranges(unittest.TestCase):
    def setUp(self):
        self.r = f.test_ranges(SRC)

    def kind_at(self, text):
        n = line_of(text)
        return {k for a, b, k in self.r if a <= n <= b}

    def test_cfg_all_test_module_is_test(self):
        self.assertIn("test", self.kind_at("let key = [0x42u8; 32];"))
        self.assertIn("test", self.kind_at("fn helper()"))

    def test_selftest_fn_is_selftest_not_test(self):
        self.assertEqual(self.kind_at("correct horse battery"), {"selftest"})

    def test_production_code_is_not_test(self):
        # braces inside strings, comments, raw / byte strings and char literals must not end a block early
        self.assertEqual(self.kind_at("[1, 2, 3, 4]"), set())
        self.assertEqual(self.kind_at("let k = [9u8; 16];"), set())


def sarif(results):
    return {"runs": [{"results": [
        {"ruleId": rule, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/x.rs"}, "region": {"startLine": n}}}]}
        for rule, n in results]}]}


class Filter(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "src"))
        with open(os.path.join(self.root, "src/x.rs"), "w") as fh:
            fh.write(SRC)

    def run_filter(self, results):
        doc = sarif(results)
        n = f.filter_sarif(doc, self.root, log=lambda *_: None)
        return n, [(r["ruleId"], r["locations"][0]["physicalLocation"]["region"]["startLine"]) for r in doc["runs"][0]["results"]]

    def test_test_module_dropped_for_every_rule(self):
        n, kept = self.run_filter([(f.CRYPTO_RULE, line_of("0x42u8")), ("rust/uncontrolled-allocation", line_of("0x42u8"))])
        self.assertEqual((n, kept), (2, []))

    def test_selftest_dropped_only_for_the_crypto_rule(self):
        ln = line_of("correct horse battery")
        n, kept = self.run_filter([(f.CRYPTO_RULE, ln), ("rust/access-invalid-pointer", ln)])
        self.assertEqual(n, 1)
        self.assertEqual(kept, [("rust/access-invalid-pointer", ln)])

    def test_production_results_kept(self):
        res = [(f.CRYPTO_RULE, line_of("let k = [9u8; 16];")), (f.CRYPTO_RULE, line_of("[1, 2, 3, 4]"))]
        n, kept = self.run_filter(res)
        self.assertEqual((n, kept), (0, res))

    def test_non_rust_and_missing_files_kept(self):
        doc = {"runs": [{"results": [
            {"ruleId": "py/x", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}]},
            {"ruleId": f.CRYPTO_RULE, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "gone.rs"}, "region": {"startLine": 1}}}]}]}]}
        self.assertEqual(f.filter_sarif(doc, self.root, log=lambda *_: None), 0)
        self.assertEqual(len(doc["runs"][0]["results"]), 2)


class SelftestScope(unittest.TestCase):
    """#1372: a fixed key inside `#[cfg(feature = "securechannel-selftest")] mod selftest { fn channel_checks() }` —
    a self-test module whose fn name does not say "selftest"."""
    SRC = (
        'pub fn real() -> [u8; 4] { [1, 2, 3, 4] }\n'
        '#[cfg(feature = "securechannel-selftest")]\n'
        'mod selftest {\n'
        '    fn channel_checks() -> bool {\n'
        '        let k = [0x42u8; 32];\n'
        '        k[0] == 0x42\n'
        '    }\n'
        '}\n'
        '#[cfg(feature = "netsvc")]\n'
        'pub fn served() -> [u8; 2] { [5, 6] }\n'
    )

    def kinds(self, needle):
        n = self.SRC.split("\n").index(next(l for l in self.SRC.split("\n") if needle in l)) + 1
        return {k for a, b, k in f.test_ranges(self.SRC) if a <= n <= b}

    def test_selftest_feature_module_is_selftest(self):
        self.assertEqual(self.kinds("[0x42u8; 32]"), {"selftest"})

    def test_feature_attribute_alone_counts_but_not_in_a_comment(self):
        src = ('// #[cfg(feature = "x-selftest")] is how the vectors are gated\n'
               'pub fn prod() -> [u8; 1] { [1] }\n'
               '#[cfg(feature = "wifi-selftest")]\n'
               'fn checks() -> [u8; 1] { [7] }\n')
        r = f.test_ranges(src)
        self.assertEqual({k for a, b, k in r if a <= 2 <= b}, set())        # prod fn after the comment
        self.assertEqual({k for a, b, k in r if a <= 4 <= b}, {"selftest"})

    def test_other_features_and_production_are_not(self):
        self.assertEqual(self.kinds("[5, 6]"), set())
        self.assertEqual(self.kinds("[1, 2, 3, 4]"), set())


class CommaEndedItems(unittest.TestCase):
    """#[cfg(test)] / #[test] on an item with no body that ends in a comma (struct field, enum variant, match
    arm): the range ends there. It used to run past the enclosing `}` to the first `;` of the next function, so
    production code counted as test code and its alerts were dropped."""

    def covered(self, src, text, kind="test"):
        n = next(i for i, l in enumerate(src.split("\n"), 1) if text in l)
        return any(a <= n <= b and k == kind for a, b, k in f.test_ranges(src))

    PROD = "pub fn production() {\n    let key = [1u8, 2, 3, 4];\n    use_it(key);\n}\n"

    def assert_only(self, src, test_lines, prod_lines=("let key = [1u8, 2, 3, 4];", "use_it(key);")):
        for t in test_lines:
            self.assertTrue(self.covered(src, t), t)
        for t in prod_lines:
            self.assertFalse(self.covered(src, t), t)

    def test_struct_field(self):
        self.assert_only("struct Keys {\n    #[cfg(test)]\n    seed: u32,\n    pub real: u32,\n}\n" + self.PROD,
                         ["seed: u32"], ["pub real: u32", "let key = [1u8, 2, 3, 4];", "use_it(key);"])

    def test_struct_field_on_one_line(self):
        src = "struct Keys { #[cfg(test)] seed: u32, pub real: u32 }\n" + self.PROD
        self.assert_only(src, ["seed: u32"])

    def test_last_field_without_a_trailing_comma(self):
        src = "struct Keys {\n    pub real: u32,\n    #[cfg(test)]\n    seed: u32\n}\n" + self.PROD
        self.assert_only(src, ["seed: u32"], ["pub real: u32", "let key = [1u8, 2, 3, 4];"])

    def test_field_with_generic_tuple_and_array_types(self):
        src = ("struct Keys {\n    #[cfg(all(test, feature = \"std\"))]\n    seed: HashMap<u8, (u16, [u8; 4])>,\n"
               "    pub real: u32,\n}\n" + self.PROD)
        self.assert_only(src, ["seed: HashMap"], ["pub real: u32", "let key = [1u8, 2, 3, 4];"])

    def test_enum_variants(self):
        src = ("enum Mode {\n    #[cfg(test)]\n    Fake,\n    Real,\n    #[cfg(test)]\n    Tuple(u8, u8),\n"
               "    Other,\n    #[cfg(test)]\n    Rec { a: u8, b: u8 },\n    Last\n}\n" + self.PROD)
        self.assert_only(src, ["Fake,", "Tuple(u8, u8)", "Rec { a: u8, b: u8 }"],
                         ["Real,", "Other,", "Last", "let key = [1u8, 2, 3, 4];", "use_it(key);"])

    def test_match_arm(self):
        src = ("pub fn pick(m: Mode) -> u8 {\n    match m {\n        #[cfg(test)]\n        Mode::Fake if 1 < 2 => f(1, 2),\n"
               "        Mode::Real => 9,\n    }\n}\n" + self.PROD)
        self.assert_only(src, ["Mode::Fake"], ["Mode::Real => 9", "let key = [1u8, 2, 3, 4];"])

    def test_tuple_struct_field_and_fn_parameter(self):
        src = ("struct T(#[cfg(test)] u8, u32);\nfn g(\n    #[cfg(test)]\n    probe: u8\n) -> u8 {\n    let real = 1;\n"
               "    real\n}\n" + self.PROD)
        self.assert_only(src, ["probe: u8"], ["let real = 1;", "let key = [1u8, 2, 3, 4];"])

    def test_commas_in_a_test_fn_signature_and_attributes_do_not_end_it(self):
        src = ("#[cfg(test)]\n#[allow(dead_code, unused)]\n#[derive(Debug, Clone)]\n"
               "pub(crate) fn helper<A, B: Fn(u8, u8) -> u8>(a: A, b: [u8; 4]) -> (u8, u8)\nwhere\n    A: Into<u8>,\n"
               "    B: Copy,\n{\n    let key = [7u8; 32];\n    (1, 2)\n}\n"
               "#[test]\nfn t<'a>(x: &'a [u8], y: u8) {\n    let other = [8u8; 16];\n}\n"
               "pub fn production() {\n    let real = 1;\n}\n")
        self.assert_only(src, ["B: Copy,", "let key = [7u8; 32];", "(1, 2)", "let other = [8u8; 16];"], ["let real = 1;"])

    def test_bodyless_and_brace_items_still_end_where_they_did(self):
        src = ("#[cfg(test)]\nmod testutil;\n#[cfg(test)]\nuse a::{b, c};\n#[cfg(test)]\nconst V: [u8; 4] = [1, 2, 3, 4];\n"
               "#[cfg(test)]\nimpl<A, B> X<A, B> for Y {\n    fn m(&self) { let inner = 1; }\n}\n" + self.PROD)
        self.assert_only(src, ["mod testutil;", "use a::{b, c};", "const V", "let inner = 1;"])

    def test_selftest_fn_with_generics(self):
        src = "pub fn kat_selftest<A, B>(a: A, b: B) -> bool\nwhere\n    A: Copy,\n    B: Copy,\n{\n    let v = [1u8; 4];\n    true\n}\n" + self.PROD
        self.assertTrue(self.covered(src, "let v = [1u8; 4];", "selftest"))
        self.assertFalse(self.covered(src, "let key = [1u8, 2, 3, 4];", "selftest"))

    def test_selftest_fn_with_an_array_parameter_covers_its_body(self):
        # the `;` of `[u8; 32]` in the signature is not the end of the item (it used to be: the body was not covered)
        src = "fn sealed_selftest(key: &[u8; 32]) -> (bool, [bool; 5]) {\n    let v = [1u8; 4];\n    (true, [true; 5])\n}\n" + self.PROD
        self.assertTrue(self.covered(src, "let v = [1u8; 4];", "selftest"))
        self.assertFalse(self.covered(src, "let key = [1u8, 2, 3, 4];", "selftest"))

    def test_filter_keeps_the_production_alert(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "k.rs"), "w") as fh:
            fh.write("struct Keys { #[cfg(test)] seed: u32, pub real: u32 }\n" + self.PROD)
        doc = {"runs": [{"results": [{"ruleId": "rust/hard-coded-cryptographic-value", "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "k.rs"}, "region": {"startLine": 3}}}]}]}]}
        self.assertEqual(f.filter_sarif(doc, d, log=lambda *_: None), 0)
        self.assertEqual(len(doc["runs"][0]["results"]), 1)


class TestOnlyFiles(unittest.TestCase):
    """A file whose `mod` declaration is under #[cfg(test)] is test code as a whole (#1370 / #1371: evidence-export's
    `#[cfg(test)] mod testutil;`), while a sibling declared without it is production code (#1369: anon.rs)."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        src = os.path.join(self.root, "src")
        os.makedirs(os.path.join(src, "helpers"))
        os.makedirs(os.path.join(src, "net", "wire"))
        files = {
            "lib.rs": "pub mod anon;\n\n#[cfg(test)]\nmod testutil;\n#[cfg(test)]\nmod helpers;\npub mod net;\n",
            "anon.rs": "pub fn k() -> [u8; 4] { [1, 2, 3, 4] }\n",
            "testutil.rs": "pub const KEY: [u8; 4] = [9, 9, 9, 9];\n",
            "helpers/mod.rs": "pub mod vectors;\n",
            "helpers/vectors.rs": "pub const V: [u8; 2] = [7, 7];\n",
            "net.rs": "pub mod wire;\n#[cfg(all(test, feature = \"x\"))]\nmod fixtures;\n",
            "net/wire/mod.rs": "pub fn parse() {}\n",
            "net/fixtures.rs": "pub const F: [u8; 1] = [5];\n",
        }
        for name, body in files.items():
            with open(os.path.join(src, name), "w") as fh:
                fh.write(body)

    def p(self, rel):
        return os.path.join(self.root, "src", rel)

    def test_cfg_test_mod_file_is_test_only(self):
        self.assertTrue(f.test_only_file(self.p("testutil.rs")))

    def test_sibling_production_file_is_not(self):
        self.assertFalse(f.test_only_file(self.p("anon.rs")))
        self.assertFalse(f.test_only_file(self.p("lib.rs")))

    def test_nested_under_test_only_parent(self):
        self.assertTrue(f.test_only_file(self.p("helpers/mod.rs")))
        self.assertTrue(f.test_only_file(self.p("helpers/vectors.rs")))

    def test_parent_module_file_layout(self):
        self.assertTrue(f.test_only_file(self.p("net/fixtures.rs")))      # declared in net.rs under cfg(all(test, ..))
        self.assertFalse(f.test_only_file(self.p("net/wire/mod.rs")))     # `pub mod wire;` in net.rs: production

    def test_filter_drops_whole_test_only_file_for_every_rule(self):
        doc = {"runs": [{"results": [
            {"ruleId": rule, "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}}}]}
            for rule, uri in ((f.CRYPTO_RULE, "src/testutil.rs"), ("rust/other", "src/testutil.rs"), (f.CRYPTO_RULE, "src/anon.rs"))]}]}
        self.assertEqual(f.filter_sarif(doc, self.root, log=lambda *_: None), 2)
        self.assertEqual([r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in doc["runs"][0]["results"]], ["src/anon.rs"])


if __name__ == "__main__":
    unittest.main()
