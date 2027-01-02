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
import functools
import os
import re
import sys

SRC = "os/kernel/kernel/src"
GRAPH = ("graphbox", "graphhost", "graphfeed", "graphaccess", "graphlabel", "srvgraph")
OUT = {
    # who signed in and did what: a request that was already served, read again
    "graphaccess": ("actionapi::ipv4", "actionapi::mac", "http::Req", "httpreq::form_get", "mcstate::JsonBuf", "mcstate::McState"),
    # frames in, events out. The owner may erase one device from the graph: `graphfeed::forget` reads that request and its address, no more
    "graphfeed": ("actionapi::Ctx", "actionapi::mac", "clock::freq", "clock::ticks", "httpreq::form_get", "mcstate::JsonBuf", "srckey::fnv",
                  "tlshello::client_hello"),
    # the server in its own address space: loaded, called, reset
    "graphbox": ("clock::ticks", "el0as::El0As", "el0as::Map", "el0as::excursion", "el0as::register", "elf::parse", "packed::packed_elf"),
    # the home's questions to it, and the answers as JSON
    "graphhost": ("clock::freq", "clock::ticks", "mcstate::JsonBuf"),
    # a server on the internet (A8, a test build): frames that left and what is allowed go in, the owner's page comes out. It reads where the
    # owner's alert hook points, and never whether an alert goes there
    "srvgraph": ("alerthook::get", "clock::freq", "clock::ticks", "mcstate::JsonBuf", "mcstate::McState", "mcstate::NTP_FLOOR_UNIX",
                 "srckey::fnv"),   # a hash under the key of this start: an address becomes a number. It reads and writes nothing
    # "Was this right?": the owner's request is checked, and the answer is kept in the owner journal. `actions::rate_ok` only counts requests
    "graphlabel": ("actionapi::Ctx", "actionapi::origin_ok", "actions::rate_ok", "clock::freq", "clock::ticks", "httpreq::form_get", "mcstate::JsonBuf",
                   "mcauth::csrf_ok", "mcauth::session_tag", "mcstate::McState", "mcstate::NTP_FLOOR_UNIX",
                   "ownerapi::append_graph_label", "ownerapi::persistent", "ownerjournal::JErr", "ownerjournal::Kind", "ownerjournal::OP_SET",
                   "ownerjournal::REASON_MAX", "ownerjournal::Record", "ownerjournal::rec",
                   "rulecat::lookup_or_generic"),   # the name of a rule, for the page
}
IN = {
    "access": ("graphaccess::saw",),                                     # a copy of the access record; nothing comes back
    "http": ("graphaccess::render", "graphfeed::forget", "graphhost::render", "graphhost::render_explain",
             "graphhost::render_fullcost", "graphhost::render_users", "graphhost::render_walk", "graphlabel::EPOCH_NOT_KEPT", "graphlabel::epoch",
             "graphlabel::kept_text", "graphlabel::render_answers", "graphlabel::show_begin", "graphlabel::show_end", "graphlabel::submit",
             "srvgraph::BEGIN", "srvgraph::render"),   # the owner's pages; BEGIN: the connection that a gate build makes on purpose
    "main": ("graphfeed::beat", "graphfeed::tap", "graphlabel::set_boots"),   # frames go in; the functions return nothing
    "mcserve": ("graphaccess::selftest", "graphfeed::explain_selftest", "graphfeed::forget_selftest", "graphfeed::selftest",
                "graphfeed::users_selftest", "graphhost::selftest", "graphlabel::keep_selftest", "graphlabel::selftest",
                "srvgraph::BEGIN", "srvgraph::address", "srvgraph::alert", "srvgraph::allow", "srvgraph::beat", "srvgraph::left", "srvgraph::segment", "srvgraph::selftest",
                "srvgraph::time"),   # A8: what may leave, and what did; the functions return nothing that the loop acts on
    # the owner's answer is shown beside its detection
    "mcstate": ("graphlabel::Key", "graphlabel::NEAR_MS", "graphlabel::NO_KEY", "graphlabel::showing", "graphlabel::shown_id", "graphlabel::target_of"),
    "ownerjournal": ("graphlabel::journal_apply", "graphlabel::journal_count", "graphlabel::journal_records", "graphlabel::journal_reset"),
    "quictap": ("graphfeed::said_quic",),                                # a name goes in
}
# Parts of self-tests with another name. Called from anywhere else they fail.
TEST_ONLY = {"graphlabel": ("found_answers", "found_rows")}
# Writing to Mission Control's state is how a detection gets into the alert ring.
# Any `mut` before a path that ends in McState, on one line or more, and any other name for it.
FORBIDDEN = (re.compile(r"\bmut\s[^,;(){}]*\bMcState\b"), re.compile(r"\btype\s[^;]*\bMcState\b"), re.compile(r"\bMcState\s+as\b"),
             re.compile(r"\bpush_(?:event|restored)\b"))
# A self-test may do what the graph may not, so nothing but a self-test calls one.
SELFTEST = re.compile(r"\b\w*selftest\w*\s*(?:\(|::<|[,;)])")
# Other crates, each path named to its second part: what the graph's files may use of them.
CRATES = {
    "graphaccess": ("arch_aarch64::dhcpd", "hal::access", "hal::coldsort"),   # the address a sign-in came from, the access record; a sort
    "graphbox": ("arch_aarch64::Mmu", "arch_aarch64::_print", "arch_aarch64::mmu", "arch_aarch64::mmu_cm5", "hal::Mmu"),   # the server's own memory
}
# Libraries that calculate and touch no hardware and no kernel state.
PLAIN = {"neuro_core", "neuro_dp", "core", "crate", "super", "self", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "bool", "char", "str"}
FN = re.compile(r"^(?:pub(?:\([a-z]+\))?\s+)?(?:(?:const|unsafe|extern)\s+)*fn\s+(\w+)")
# `crate::{a, b}`, `crate::*`, `use crate as x`, `$crate`: paths that this check could not follow.
UNCLEAR = re.compile(r"\b(?:crate|super)\s*::\s*[{*]|\b(?:crate|super)\s+as\b|\b(?:crate|super)\s*(?:::)?\s*$|::\s*(?:self|super)::")
USE = re.compile(r"\b(?:crate|super)::([a-z0-9_]+)(?:::(\w+|\{[^}]*\}|\*))?(?:\s+as\s+(\w+))?")


@functools.lru_cache(maxsize=None)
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


def crates(lines) -> dict:
    """{crate::module: line} of every path that begins with neither a type nor a name that the file has taken in with `use`."""
    text = "\n".join(line for _, line in lines)
    uses = re.findall(r"\buse\s+([^;]*);", text)
    # `use a::b::c`, `a::b as c`, `a::{b, c as d}` give c; c; b and d. The first name of the path is not one of them.
    taken = {w for u in uses for w in re.findall(r"\w+(?=\s*(?:,|\}|$))", u)} | set(re.findall(r"\bmod\s+(\w+)", text))
    got = {}
    for n, line in lines:
        for first, second in re.findall(r"(?<![\w:>])(?:::)?([a-z_]\w*)\s*::\s*(\w+|[{*])", line):
            if first not in PLAIN and first not in taken:
                got.setdefault(f"{first}::{second}", n)
        m = re.search(r"\b(?:use\s+(?:::)?|extern\s+crate\s+)(\w+)\s*(?:;|as\b)", line)
        if m:
            got.setdefault(f"{m.group(1)} (the whole crate)", n)
    return got


def check(files: dict, out=None, into=None) -> list:
    """`files`: {name without .rs: text}. The problems, as sentences."""
    out, into, bad = OUT if out is None else out, IN if into is None else into, []
    seen_out, seen_in = {}, {}
    seen_crates = {}
    names = "|".join(GRAPH)
    for f in sorted(files):
        if f not in GRAPH and not any(g in files[f] for g in GRAPH):
            continue
        text = code(files[f])
        if f in GRAPH:
            lines = outside_selftests(text, TEST_ONLY.get(f, ()))
            for h in TEST_ONLY.get(f, ()):
                bad += [f"{f}.rs:{n}: `{h}` is for self-tests" for n, line in lines if re.search(rf"\b{h}\b", line)]
            seen_out[f] = {k: n for k, n in called(lines).items() if k.split("::")[0] not in GRAPH}
            seen_crates[f] = crates(lines)
            whole = "\n".join(line for _, line in lines)
            for p in FORBIDDEN:
                for m in p.finditer(whole):
                    n, line = lines[whole.count("\n", 0, m.start())]
                    bad.append(f"{f}.rs:{n}: the graph writes to the alert state: {line.strip()[:100]}")
            for n, line in lines:
                if SELFTEST.search(line):
                    bad.append(f"{f}.rs:{n}: only a self-test calls a self-test: {line.strip()[:100]}")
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
    for what, seen, want in (("calls", seen_out, out), ("uses another crate,", seen_crates, CRATES), ("asks the graph for", seen_in, into)):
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
