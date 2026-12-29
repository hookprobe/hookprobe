#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Reads a site as it was built and says what is wrong with its pages. DIR is the folder that the build wrote, or a folder of saved pages.

    tools/brand/pages.py DIR --map FILE                  addresses and links (M1), title, description, headings and pictures (M2), names and words
    tools/brand/pages.py DIR --map FILE --records ROOT   and the page records of that repository: every page has one (K4)
      --publish      before a deploy: every page is approved, and states no fact that is past its date (K4)
      --competing    list pages with the same topic and intent; never fails
      --allow FILE   the findings that are left, per rule and page; a count may only fall. --update writes the lower counts

The map is one JSON file of the site's own repository:
    site     the address it is served at
    known    a file beside the map with one address on each line, or a table whose first column is "path": none of them may vanish
    server   the beginnings of addresses that a server answers and no build writes, such as /blog/
    moved    {old address: new address}, for every address that leads on
    articles the beginnings of addresses that are written from a folder of articles, such as /blog/: what lies below needs no page record

Standard library only, no network.
"""
import argparse
import datetime
import html.parser
import json
import os
import re
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import lint  # noqa: E402
import records  # noqa: E402

RULES = ("K4", "M1", "M2", "V1", "V2", "V3")
TITLE, DESCRIPTION = 60, 160        # letters that a search result shows
INLINE = ("a", "abbr", "b", "em", "i", "mark", "s", "small", "span", "strong", "sub", "sup", "time", "u", "wbr")      # every other tag ends a word
SILENT = ("script", "style", "template", "svg", "code", "pre", "noscript")
LISTS = ("ul", "ol", "li")          # with data-repeats: the titles and summaries of the pages that it leads to. Their words are read there, once


class Page(html.parser.HTMLParser):
    """What one page says about itself, where it leads, and the words a reader sees."""

    def __init__(self, text: str):
        super().__init__(convert_charrefs=True)
        self.title, self.description, self.canonical, self.words = None, None, None, []
        self.headings, self.links, self.data, self.unnamed = 0, [], [], 0
        self.hidden = self.leads_on = False
        self.inside, self.held = [], None
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        self.words += [] if tag in INLINE else [" "]
        if tag in SILENT or tag in LISTS and ("data-repeats" in a or tag in self.inside):
            self.inside.append(tag)
        if tag == "title" and "svg" not in self.inside:
            self.held, self.title = "title", self.title or ""
        elif tag == "script" and a.get("type") == "application/ld+json":
            self.held = "data"
            self.data.append("")
        elif tag == "h1":
            self.headings += 1
        elif tag == "meta":
            name = a.get("name", "").lower()
            if name == "description":
                self.description = a.get("content", "").strip()
            self.hidden |= name == "robots" and "noindex" in a.get("content", "").lower()
            self.leads_on |= a.get("http-equiv", "").lower() == "refresh"
        elif tag == "link" and "canonical" in a.get("rel", "").lower().split():
            self.canonical = a.get("href", "")
        elif tag == "a" and "href" in a:
            self.links.append(a["href"].strip())
        elif tag == "img" and "alt" not in a and a.get("aria-hidden") != "true":
            self.unnamed += 1

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in SILENT:
            self.inside.pop()

    def handle_endtag(self, tag):
        self.words += [] if tag in INLINE else [" "]
        if tag in ("title", "script"):
            self.held = None
        if tag in self.inside:
            del self.inside[len(self.inside) - 1 - self.inside[::-1].index(tag):]

    def read(self) -> str:
        """Everything a person reads: here, and in a search result."""
        return " ".join(" ".join([self.title or "", ".", self.description or "", ".", "".join(self.words)]).split())

    def handle_data(self, text):
        if self.held == "title":
            self.title += text
        elif self.held == "data":
            self.data[-1] += text
        elif not self.inside:
            self.words.append(text)


def read_site(folder: str) -> tuple:
    """-> ({address: Page}, {address of every other file})"""
    pages, files = {}, set()
    for d, dirs, names in os.walk(folder):
        dirs[:] = sorted(x for x in dirs if not x.startswith("."))
        for name in sorted(names):
            at = "/" + os.path.relpath(os.path.join(d, name), folder).replace(os.sep, "/")
            if name.endswith(".html"):
                with open(os.path.join(d, name), encoding="utf-8", errors="replace") as fh:
                    pages[at[:-10] if name == "index.html" else at] = Page(fh.read())
            else:
                files.add(at)
    return pages, files


def read_map(path: str) -> dict:
    """The map, with `known` as a list of addresses."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    wrong = [k for k in data if k not in ("site", "known", "server", "moved", "articles")] + [k for k in ("site",) if not str(data.get(k, "")).startswith("https://")]
    if wrong:
        raise ValueError(f"{path}: look at {', '.join(wrong)}")
    known = []
    if data.get("known"):
        with open(os.path.join(os.path.dirname(os.path.abspath(path)), data["known"]), encoding="utf-8") as fh:
            known = [ln.split(",")[0].strip() for ln in fh if ln.startswith("/")]
    return {"site": data["site"].rstrip("/"), "known": known, "server": tuple(data.get("server", [])), "moved": data.get("moved", {}),
            "articles": tuple(data.get("articles", []))}


def target(link: str, page: str, site: str):
    """The address on our own site that a link leads to, or None."""
    try:
        to = urllib.parse.urlsplit(urllib.parse.urljoin(site + page, link))
    except ValueError:
        return link
    return urllib.parse.unquote(to.path) or "/" if f"{to.scheme}://{to.netloc}" == site else None


def address_findings(pages: dict, files: set, m: dict) -> list:
    """M1: no address vanishes, a page names itself, and no link of ours is dead."""
    def there(at):
        return at in pages or at in files or at.startswith(m["server"]) or at in m["moved"]
    out = [f"M1 {at}: the address is gone. Bring the page back, or add where it leads now to \"moved\"" for at in m["known"] if not there(at)]
    out += [f"M1 {old}: leads to {new}, which does not exist" for old, new in m["moved"].items() if new.startswith("/") and not there(new) or new == old]
    for at, p in pages.items():
        if p.leads_on:
            continue
        if not p.hidden and p.canonical != m["site"] + at:
            out.append(f"M1 {at}: its canonical address is {p.canonical or 'missing'}, not {m['site'] + at}")
        for to in dict.fromkeys(target(x, at, m["site"]) for x in p.links):
            if to and not there(to):
                out.append(f"M1 {at}: links to {to}, which " + ("needs a slash at the end" if there(to + "/") else "does not exist"))
    return out


def head_findings(pages: dict) -> list:
    """M2: what a search result, a screen reader and a machine read."""
    out, seen = [], {}
    for at, p in pages.items():
        if p.leads_on:
            continue
        for name, text in (("title", p.title), ("description", p.description)):
            text = " ".join((text or "").split())
            if not text:
                out.append(f"M2 {at}: has no {name}")
            elif not p.hidden and seen.setdefault((name, text), at) != at:
                out.append(f"M2 {at}: has the {name} of {seen[name, text]}")
        if p.headings != 1:
            out.append(f"M2 {at}: has {p.headings} main headings, not one")
        if p.unnamed:
            out.append(f"M2 {at}: {p.unnamed} picture(s) without a text alternative. A picture that only decorates has an empty one")
        for text in p.data:
            try:
                json.loads(text)
            except ValueError as e:
                out.append(f"M2 {at}: its structured data cannot be read: {e}")
    return out


def notes(pages: dict) -> list:
    """What a person may want to improve. It never fails."""
    shown, out = {at: p for at, p in pages.items() if not p.hidden and not p.leads_on}, []
    for at, p in shown.items():
        out += [f"{at}: the {name} has {len(text)} letters; a search result shows about {most}" for name, text, most in (("title", (p.title or "").strip(), TITLE), ("description", p.description or "", DESCRIPTION)) if len(text) > most]
    linked = {target(x, at, "https://site") for at, p in pages.items() for x in p.links}
    return out + [f"{at}: no other page links to it" for at in shown if at != "/" and at not in linked]


def record_findings(pages: dict, kinds: dict, today: datetime.date, publish: bool, articles: tuple = ()) -> list:
    """K4: every page that search engines may show has a record. Before a deploy the record is approved, and every fact it states is fresh.
    An article has none, and neither has a list of articles: their number grows by itself. M1 to V3 read them like every page."""
    held, out = {r["path"]: r for r in kinds.get("pages", {}).values() if not records.form(r, "pages") and r["state"] in records.LIVE}, []
    for at, p in pages.items():
        if p.hidden or p.leads_on or any(at.startswith(x) and at != x for x in articles):
            continue
        if at not in held:
            out.append(f"K4 {at}: has no page record. Write why the page exists: {records.FOLDER}/pages/ID.json")
        elif publish:
            r = held[at]
            if r["state"] not in records.USABLE:
                out.append(f"K4 {at}: is in the state {r['state']}. A person approves it first")
            out += [f"K4 {at}: states {c}, last compared with its proof on {claim['checked']}" for c in r["claims"]
                    for claim in [kinds.get("claims", {}).get(c, {})] if records.stale(claim, today)]
    return out


def competing(kinds: dict) -> list:
    """Pages that answer the same question for the same reason. A person decides which one stays."""
    same = {}
    for r in kinds.get("pages", {}).values():
        if not records.form(r, "pages") and r["state"] in records.LIVE:
            same.setdefault((r["topic"].lower().strip(), r["intent"]), []).append(r["path"])
    return [f"{topic} ({intent}): {', '.join(sorted(paths))}" for (topic, intent), paths in sorted(same.items()) if len(paths) > 1]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("folder", metavar="DIR")
    ap.add_argument("--map", required=True, metavar="FILE")
    ap.add_argument("--records", metavar="ROOT")
    ap.add_argument("--publish", action="store_true")
    ap.add_argument("--competing", action="store_true")
    ap.add_argument("--allow", metavar="FILE")
    ap.add_argument("--update", action="store_true")
    a = ap.parse_args(argv)
    ours = lint.tk.repo_root()
    rules, kinds = json.loads(lint.read(ours, "brand/rules.json")), {}
    if a.records:
        own = records.load(a.records)[0]
        kinds = {k: {**records.load(ours)[0].get(k, {}), **own.get(k, {})} for k in ("claims", "pages")}
    if a.competing:
        print("\n".join(competing(kinds) or ["No two pages compete."]))
        return 0
    m = read_map(a.map)
    pages, files = read_site(a.folder)
    if not pages:
        print(f"no page in {a.folder}: build the site first")
        return 1
    errs = address_findings(pages, files, m) + head_findings(pages)
    for at, p in pages.items():
        errs += [re.sub(r"^(V\d \S+?):\d+:", r"\1:", e) for e in lint.check_text(p.read(), rules, at)]
    if a.records:
        errs += record_findings(pages, kinds, datetime.date.today(), a.publish, m["articles"])
    allowed = json.loads(lint.read(".", a.allow)) if a.allow and os.path.isfile(a.allow) else {}
    errs, counts = lint.over(errs, {} if a.publish and not a.allow else allowed, RULES)
    if a.update and a.allow and (not allowed or not errs):
        with open(a.allow, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({r: dict(sorted(f.items())) for r, f in counts.items()}, fh, indent=2)
            fh.write("\n")
        errs = []
    print("\n".join([*dict.fromkeys(errs), "", *(f"note: {n}" for n in notes(pages)), "left: " + ", ".join(f"{r} {sum(f.values())}" for r, f in counts.items())]))
    for rule in sorted({e.split()[0] for e in errs}):
        print(lint.explain(rules, rule).split("  Exception")[0].rstrip())
    print(f"pages: {'FAIL' if errs else 'ok'} ({len(pages)} pages, {len(errs)} finding(s))")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
