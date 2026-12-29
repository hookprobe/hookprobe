# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The page check must fail when it should: each fault is planted once in a small site that is right."""
import contextlib
import datetime
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import pages  # noqa: E402
import records  # noqa: E402
from tests.test_records import GOOD, PULL  # noqa: E402

TODAY = datetime.date(2026, 12, 29)
SITE = "https://example.com"
HOW = {"id": "how", "state": "review", "path": "/how/", "purpose": "Explain how it works", "audience": "security engineers", "intent": "learn", "topic": "detection",
       "claims": ["brute-force"], "review": "2027-03-31"}


def page(at="/", title="Home", more="", body="<h1>Home</h1>", description="What it is"):
    return (f'<!DOCTYPE html><html><head><title>{title}</title><meta name="description" content="{description}"><link rel="canonical" href="{SITE}{at}">{more}</head>'
            f'<body><svg><title>Logo</title></svg>{body}</body></html>')


RIGHT = {"index.html": page(body='<h1>Home</h1><a href="/how/#top">How</a> <a href="blog/a/">Post</a> <a href="/file.pdf">File</a> <a href="https://other.org/x">Other</a> <a href="mailto:a@b.c">Mail</a>'),
         "how/index.html": page("/how/", "How it works", '<script type="application/ld+json">{"@type": "Article"}</script>', '<h1>How</h1><a href="../">Home</a><img src="x.png" alt="">', "How it sees"),
         "404.html": '<html><head><title>Not found</title><meta name="description" content="Gone"><meta name="robots" content="noindex"></head><body><h1>Gone</h1></body></html>',
         "file.pdf": "x"}
MAP = {"site": SITE, "known": "known.csv", "server": ["/blog/"], "moved": {"/old/": "/how/"}}


class Pages(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.write("known.csv", "path,kind\n/,main\n/how/,main\n/old/,main\n/blog/a/,article\n")
        self.write("map.json", json.dumps(MAP))
        for rel, text in RIGHT.items():
            self.write("site/" + rel, text)

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def run_it(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = pages.main([os.path.join(self.root, "site"), "--map", os.path.join(self.root, "map.json"), *args])
        return code, out.getvalue()

    def says(self, rule, words, rel, text):
        old = RIGHT.get(rel)
        self.write("site/" + rel, text)
        code, out = self.run_it()
        errs = [ln for ln in out.split("\n\n")[0].splitlines() if ln]
        self.assertEqual((code, len(errs)), (1, 1), (words, out))
        self.assertTrue(errs[0].startswith(rule + " ") and words in errs[0], (words, errs))
        self.write("site/" + rel, old) if old else os.remove(os.path.join(self.root, "site", rel))

    def test_a_right_site_passes(self):
        code, out = self.run_it()
        self.assertEqual(code, 0, out)
        self.assertIn("pages: ok (3 pages, 0 finding(s))", out)

    def test_addresses_and_links(self):
        home = RIGHT["index.html"]
        self.says("M1", "canonical address is missing", "index.html", home.replace('rel="canonical"', 'rel="x"'))
        self.says("M1", "canonical address is https://example.com/old/", "index.html", home.replace(f'href="{SITE}/"', f'href="{SITE}/old/"'))
        self.says("M1", "links to /gone/, which does not exist", "index.html", home.replace("</h1>", '</h1><a href="https://example.com/gone/?a=1">x</a><a href="/gone/">y</a>'))
        self.says("M1", "needs a slash at the end", "index.html", home.replace("</h1>", '</h1><a href="/how">x</a>'))
        os.remove(os.path.join(self.root, "site/how/index.html"))
        self.write("site/index.html", page())
        out = self.run_it()[1]
        self.assertIn("M1 /how/: the address is gone", out)
        self.assertIn("M1 /old/: leads to /how/, which does not exist", out)

    def test_the_head_of_a_page(self):
        how = RIGHT["how/index.html"]
        self.says("M2", "has no title", "how/index.html", how.replace("How it works", " "))
        self.says("M2", "has the title of /", "how/index.html", how.replace("How it works", "Home"))
        self.says("M2", "has no description", "how/index.html", how.replace('name="description"', 'name="x"'))
        self.says("M2", "has the description of /", "how/index.html", how.replace("How it sees", "What it is"))
        self.says("M2", "has 0 main headings", "how/index.html", how.replace("h1>", "h2>"))
        self.says("M2", "has 2 main headings", "how/index.html", how.replace("</h1>", "</h1><h1>x</h1>"))
        self.says("M2", "1 picture(s) without", "how/index.html", how.replace(' alt=""', ""))
        self.says("M2", "structured data cannot be read", "how/index.html", how.replace('"Article"', "Article"))

    def test_the_words_a_reader_sees(self):
        how = RIGHT["how/index.html"]
        self.says("V1", "'Hookprobe'", "how/index.html", how.replace("<h1>How", "<h1>Hookprobe"))
        self.says("V2", "'unhackable'", "how/index.html", how.replace("<h1>How", "<h1>An unhackable device"))
        self.says("V1", "'Hookprobe'", "how/index.html", how.replace("How it sees", "How Hookprobe sees"))
        self.write("site/how/index.html", how.replace("</h1>", "</h1><p>Hook<b>Probe</b></p><code>Hookprobe</code><script>var Hookprobe</script>"))
        self.assertEqual(self.run_it()[0], 0)

    def test_a_list_of_articles_repeats_their_words(self):
        how, items = RIGHT["how/index.html"], '<ul data-repeats><li>An unhackable list<ul><li>x</li></ul> <a href="%s">Hookprobe</a></li></ul>'
        self.write("site/how/index.html", how.replace("</h1>", "</h1>" + items % "/"))
        self.assertEqual(self.run_it()[0], 0)
        self.says("M1", "links to /gone/", "how/index.html", how.replace("</h1>", "</h1>" + items % "/gone/"))
        self.says("V2", "'unhackable'", "how/index.html", how.replace("</h1>", "</h1>" + items % "/" + "<p>An unhackable device</p>"))
        self.says("V2", "'unhackable'", "how/index.html", how.replace("</h1>", "</h1><ul><li>An unhackable device</li></ul>"))

    def test_what_is_left_may_only_fall(self):
        left = os.path.join(self.root, "left.json")
        self.write("site/how/index.html", RIGHT["how/index.html"].replace("</h1>", "</h1><h1>x</h1>"))
        self.assertEqual(self.run_it("--allow", left)[0], 1)
        self.run_it("--allow", left, "--update")
        self.assertEqual(self.run_it("--allow", left)[0], 0)
        self.write("site/index.html", RIGHT["index.html"].replace("h1>", "h2>"))
        self.assertEqual(self.run_it("--allow", left)[0], 1)
        self.run_it("--allow", left, "--update")                        # it never records more than before
        self.assertEqual(self.run_it("--allow", left)[0], 1)

    def test_a_page_that_leads_on_is_no_page(self):
        self.write("site/old/index.html", '<meta http-equiv="refresh" content="0; url=/how/">')
        self.assertEqual(self.run_it()[0], 0)

    def test_the_map(self):
        for wrong in ({**MAP, "site": "example.com"}, {**MAP, "serve": []}):
            self.write("map.json", json.dumps(wrong))
            with self.assertRaises(ValueError):
                self.run_it()

    def test_every_page_has_a_record_and_goes_out_approved(self):
        site = pages.read_site(os.path.join(self.root, "site"))[0]
        home = {**HOW, "id": "home", "path": "/", "claims": []}
        claim = {**GOOD, "state": "approved", **PULL}

        def found(publish=True, **change):
            return pages.record_findings(site, {"claims": {"brute-force": claim}, "pages": {"home": home, "how": {**HOW, **change}}}, TODAY, publish)
        self.assertEqual(found(False), [])
        self.assertEqual([e.split(":")[0] for e in pages.record_findings(site, {}, TODAY, False)], ["K4 /", "K4 /how/"])        # and not the page of an error
        self.assertEqual([e.split(":")[0] for e in pages.record_findings(site, {}, TODAY, True, ("/",))], ["K4 /"])        # what lies below is an article; the start of them is a page
        home["state"] = "approved"
        self.assertEqual(found(state="approved"), [])
        self.assertIn("in the state review", found()[0])
        for change, day in (({}, "2026-09-01"), ({"link": SITE}, "2026-11-20")):
            claim = {**GOOD, "checked": day, **change}
            self.assertIn("states brute-force, last compared with its proof on " + day, found(state="approved")[0])
            self.assertEqual(found(False, state="approved"), [])

    def test_pages_that_compete(self):
        kinds = {"pages": {"how": HOW, "same": {**HOW, "id": "same", "path": "/same/", "topic": "Detection"}, "buy": {**HOW, "id": "buy", "path": "/buy/", "intent": "act"},
                           "old": {**HOW, "id": "old", "path": "/x/", "state": "archived"}}}
        self.assertEqual(pages.competing(kinds), ["detection (learn): /how/, /same/"])
        self.assertEqual(self.run_it("--competing")[0], 0)

    def test_the_records_of_another_repository(self):
        for name, rec in (("home", {**HOW, "id": "home", "path": "/", "claims": ["no-account-no-cloud"]}), ("how", {**HOW, "claims": []})):
            self.write(f"repo/{records.FOLDER}/pages/{name}.json", json.dumps(rec))
        self.assertEqual(self.run_it("--records", os.path.join(self.root, "repo"))[0], 0)
        code, out = self.run_it("--records", os.path.join(self.root, "repo"), "--publish")
        self.assertEqual((code, out.count("A person approves it first")), (1, 2))


if __name__ == "__main__":
    unittest.main()
