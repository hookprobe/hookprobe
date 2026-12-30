#!/usr/bin/env python3
"""The evidence graph only observes (ADR 0089 D2 rule 3, D10; ADR 0023): nothing in it alerts, notifies, blocks or changes a policy.

The graph ships since #3343 and holds `Inferred` edges: conclusions, not sightings. This check reads the kernel's sources and compares two
lists with the code:

  OUT  what the graph's own files may call. An alert, a notification or a verdict would be a new name here.
  IN   who may ask the graph, and what. A detector that begins to read the graph would be a new file here.

A new name fails until somebody writes it down here, and says so in review. That is the purpose: it is a decision, not a detail.

What it cannot see: a value that an allowed reader passes on by itself, and calls through a function pointer. The self-tests of the graph's
files make alerts and end sessions on purpose, so a function with `selftest` in its name is not looked at, and neither is TEST_ONLY.
"""
import argparse
import os
import re
import sys

SRC = "os/kernel/kernel/src"
GRAPH = ("graphhost", "graphfeed", "graphaccess", "graphlabel")
OUT = {
    # who signed in and did what: a request that was already served, read again
    "graphaccess": ("actionapi::ipv4", "actionapi::mac", "http::Req", "httpreq::form_get", "mcstate::JsonBuf", "mcstate::McState"),
    # frames in, events out
    "graphfeed": ("clock::freq", "clock::ticks", "mcstate::JsonBuf", "srckey::fnv", "tlshello::client_hello"),
    # the server in its own address space, and the answers as JSON
    "graphhost": ("clock::freq", "clock::ticks", "el0as::El0As", "el0as::Map", "el0as::excursion", "el0as::register", "elf::parse",
                  "mcstate::JsonBuf", "packed::packed_elf"),
    # "Was this right?": the owner's request is checked, and the answer is kept in the owner journal. `actions::rate_ok` only counts requests
    "graphlabel": ("actionapi::Ctx", "actionapi::origin_ok", "actions::rate_ok", "clock::freq", "clock::ticks", "httpreq::form_get",
                   "mcauth::csrf_ok", "mcauth::session_tag", "mcstate::McState", "mcstate::NTP_FLOOR_UNIX",
                   "ownerapi::append_graph_label", "ownerapi::persistent", "ownerjournal::JErr", "ownerjournal::Kind", "ownerjournal::OP_SET",
                   "ownerjournal::REASON_MAX", "ownerjournal::Record", "ownerjournal::rec"),
}
IN = {
    "access": ("graphaccess::saw",),                                     # a copy of the access record; nothing comes back
    "http": ("graphaccess::render", "graphfeed::slot_of", "graphhost::render", "graphhost::render_explain", "graphhost::render_fullcost",
             "graphhost::render_walk", "graphlabel::EPOCH_NOT_KEPT", "graphlabel::epoch", "graphlabel::kept_text", "graphlabel::show_begin",
             "graphlabel::show_end", "graphlabel::submit"),              # the owner's pages
    "main": ("graphfeed::beat", "graphfeed::tap", "graphlabel::set_boots"),   # frames go in; the functions return nothing
    "mcserve": ("graphaccess::selftest", "graphfeed::explain_selftest", "graphfeed::selftest", "graphhost::selftest",
                "graphlabel::keep_selftest", "graphlabel::selftest"),
    # the owner's answer is shown beside its detection
    "mcstate": ("graphlabel::Key", "graphlabel::NEAR_MS", "graphlabel::NO_KEY", "graphlabel::showing", "graphlabel::shown_id", "graphlabel::target_of"),
    "ownerjournal": ("graphlabel::journal_apply", "graphlabel::journal_count", "graphlabel::journal_records", "graphlabel::journal_reset"),
    "quictap": ("graphfeed::said_quic",),                                # a name goes in
}
# Parts of self-tests with another name. Called from anywhere else they fail.
TEST_ONLY = {"graphlabel": ("found_answers", "found_rows")}
# Writing to Mission Control's state is how a detection gets into the alert ring.
FORBIDDEN = (re.compile(r"&\s*(?:'\w+\s+)?mut\s+(?:crate::mcstate::)?McState"), re.compile(r"\bpush_(?:event|restored)\b"))
FN = re.compile(r"^(?:pub(?:\([a-z]+\))?\s+)?(?:(?:const|unsafe|extern)\s+)*fn\s+(\w+)")
# `crate::{a, b}`, `crate::*`, `use crate as x`, `$crate`: paths that this check could not follow.
UNCLEAR = re.compile(r"\b(?:crate|super)\s*::\s*[{*]|\b(?:crate|super)\s+as\b|\b(?:crate|super)\s*(?:::)?\s*$|::\s*(?:self|super)::")
USE = re.compile(r"\b(?:crate|super)::([a-z0-9_]+)(?:::(\w+|\{[^}]*\}|\*))?(?:\s+as\s+(\w+))?")


def code(text: str) -> str:
    """The text without comments, strings and character literals; line numbers stay."""
    keep = lambda m: "\n" * m.group(0).count("\n")
    return re.sub(r'/\*.*?\*/|//[^\n]*|b?r(#+)".*?"\1|b?"(?:\\.|[^"\\])*"|b?\'(?:\\.[^\']*|[^\'\\])\'', keep, text, flags=re.S)


def outside_selftests(text: str, helpers=()) -> list:
    """[(line number, line)] of everything that is not in a top-level function with `selftest` in its name, or one of `helpers`."""
    out, inside = [], False
    for n, line in enumerate(text.split("\n"), 1):
        m = FN.match(line)
        if m:
            inside = "selftest" in m.group(1) or m.group(1) in helpers
        if not inside:
            out.append((n, line))
        if line.rstrip() == "}":
            inside = False
    return out


def called(lines) -> dict:
    """{module::name: line} of every `crate::` path, also through `use crate::x as y`."""
    got, alias = {}, {}
    for n, line in lines:
        for mod, name, other in USE.findall(line):
            if name.startswith("{"):
                for x in re.findall(r"\w+", name):
                    got.setdefault(f"{mod}::{x}", n)
            elif name:
                got.setdefault(f"{mod}::{name}", n)
            elif re.match(r"\s*use\b", line):
                alias[other or mod] = mod
            else:
                got.setdefault(mod, n)
    for n, line in lines:
        for a, name in re.findall(r"(?<![\w:])(\w+)::(\w+)", line):
            if a in alias:
                got.setdefault(f"{alias[a]}::{name}", n)
    return got


def check(files: dict, out=None, into=None) -> list:
    """`files`: {name without .rs: text}. The problems, as sentences."""
    out, into, bad = OUT if out is None else out, IN if into is None else into, []
    seen_out, seen_in = {}, {}
    names = "|".join(GRAPH)
    for f in sorted(files):
        text = code(files[f])
        if f in GRAPH:
            lines = outside_selftests(text, TEST_ONLY.get(f, ()))
            for h in TEST_ONLY.get(f, ()):
                bad += [f"{f}.rs:{n}: `{h}` is for self-tests" for n, line in lines if re.search(rf"\b{h}\b", line)]
            seen_out[f] = {k: n for k, n in called(lines).items() if k.split("::")[0] not in GRAPH}
            for n, line in lines:
                bad += [f"{f}.rs:{n}: the graph writes to the alert state: {line.strip()[:100]}" for p in FORBIDDEN if p.search(line)]
                if UNCLEAR.search(line):
                    bad.append(f"{f}.rs:{n}: write the path in full, `crate::<module>::<name>`: {line.strip()[:100]}")
            continue
        for n, line in outside_selftests(text):
            line = re.sub(rf"\bmod\s+(?:{names})\s*;", "", line)
            for g, name in re.findall(rf"\b({names})\b(?:::([A-Za-z_]\w*))?", line):
                # `use graphhost as g`, `graphhost::{..}`, `graphhost::*`: a name that this check could not follow
                seen_in.setdefault(f, {}).setdefault(f"{g}::{name}" if name else f"{g} (name it in full: {g}::<name>)", n)
    for g in GRAPH:
        if g not in files:
            bad.append(f"{g}.rs is not there: this check looks at nothing (was the file renamed?)")
    for what, seen, want in (("calls", seen_out, out), ("asks the graph for", seen_in, into)):
        for f in sorted(set(seen) | set(want)):
            have, may = seen.get(f, {}), set(want.get(f, ()))
            bad += [f"{f}.rs:{have[k]}: {what} `{k}`, which is not on the list" for k in sorted(set(have) - may)]
            bad += [f"{f}.rs: `{k}` is on the list and not in the code: take it off" for k in sorted(may - set(have))]
    return bad


def read(root: str) -> dict:
    d, got = os.path.join(root, SRC), {}
    for at, _, names in os.walk(d):
        for n in names:
            if n.endswith(".rs"):
                with open(os.path.join(at, n), encoding="utf-8") as f:
                    got[os.path.relpath(os.path.join(at, n), d)[:-3]] = f.read()
    return got


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    bad = check(read(ap.parse_args().root))
    for b in bad:
        print(f"  graph: {b}")
    if bad:
        print("The evidence graph only observes (ADR 0089 D2). If the new connection is right, add it to tools/ci/graph_observe_check.py and say why.")
    print(f"the evidence graph only observes: {len(bad)} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
