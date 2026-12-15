#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""What a model run cost (ADR 0084 D9): read it from the agent's output, and write it as one checked line.

Shared by tools/factory/run.py and tools/ci/heal/heal.py. Standard library only; imports nothing of ours.

The reviewer is started with `claude -p ... --output-format json`; the author (tools/factory/run.py) and the heal
agent (tools/ci/heal/heal.py) with `--output-format stream-json --verbose` (tools/factory/agentstream.py), whose
last line is the same result object. The documented shape of that object:

    https://code.claude.com/docs/en/headless              ("Get structured output", "Pipe data through Claude")
    https://code.claude.com/docs/en/agent-sdk/cost-tracking

  - stdout is ONE JSON object (json), or the last line of the stream (stream-json): the text answer in
    `result`, `session_id`, and metadata;
  - `total_cost_usd` (number): the cost of the whole run, subagents included. Success AND error results
    carry it. It is a CLIENT-SIDE ESTIMATE from a bundled price table, not the bill;
  - `usage` (object): `input_tokens`, `output_tokens`, `cache_creation_input_tokens`,
    `cache_read_input_tokens`, for the top-level loop only;
  - `subtype`: `success` or an error subtype (`error_max_budget_usd`, `error_max_turns`, `error_during_execution`,
    ...). After a crash the `error_during_execution` result "may carry it zeroed". A run stopped by SIGTERM
    writes no result at all.

Usage parsing is live since 2026-12-14 (every factory run on the free model; it reports no price, so the cost
status is free_unmetered). A priced `total_cost_usd` is NOT VERIFIED AGAINST A LIVE RUN. So the parser trusts nothing. If stdout is not that JSON, or the cost is absent or not
a finite non-negative number, the cost is None, "not reported", and the raw text is the log, as before.

None is never 0. A run that reported no cost is written `unreported` and is counted at its per-run cap by the
monthly dollar check (tools/factory/spend.py); a real 0 is written `0.0000`.
"""
import json
import math
import re

DOC_URL = "https://code.claude.com/docs/en/headless"
OUTPUT_FLAGS = ["--output-format", "json"]
MAX_PARSE_BYTES = 32 * 1024 * 1024    # a larger stdout is not parsed at all: the cost is "not reported"
MAX_COST_USD = 100000.0               # a larger figure is a parsing accident, not a cost
USAGE_KEYS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")

UNREPORTED = "unreported"
# The value as it may cross a job boundary or enter a comment: digits, optionally a fraction. Nothing else.
VALUE_RX = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6})?")     # ASCII digits: `\d` would take any Unicode digit
LINE_RX = re.compile(r"<!-- factory-cost ([0-9]{1,6}(?:\.[0-9]{1,6})?|unreported) -->")
WORD = "factory-cost"


def valid_cost(v):
    """A finite, non-negative number (not a bool, not a string) as a float; anything else is None."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        f = float(v)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(f) or f < 0 or f > MAX_COST_USD:
        return None
    return f


def _result_object(stdout):
    """The result object in `stdout`, or None. One JSON object is the documented form; a JSON array of
    messages (what `--verbose` prints) is read for its last `"type": "result"` entry."""
    if not isinstance(stdout, str) or len(stdout) > MAX_PARSE_BYTES:
        return None
    text = stdout.strip()
    if not text or text[0] not in "{[":
        return None
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if isinstance(doc, list):
        doc = next((m for m in reversed(doc) if isinstance(m, dict) and m.get("type") == "result"), None)
    return doc if isinstance(doc, dict) else None


def parse_result(stdout) -> dict:
    """{"parsed", "text", "cost", "usage", "subtype"} from the agent's stdout. Never raises.

    `text` is the answer (`result`) when stdout was the expected JSON and it holds one, else the raw stdout.
    `cost` is None unless `total_cost_usd` is a finite non-negative number. A zero on a crash result
    (`error_during_execution`) is the documented "zeroed" case, so it is None as well, not 0."""
    raw = stdout if isinstance(stdout, str) else ""
    doc = _result_object(raw)
    if doc is None:
        return {"parsed": False, "text": raw, "cost": None, "usage": None, "subtype": ""}
    out = read_result(doc)
    if not isinstance(doc.get("result"), str):
        out["text"] = raw
    return out


def read_result(doc) -> dict:
    """The same reading of ONE result object, wherever it came from: the single object of
    `--output-format json`, or the last line of `--output-format stream-json` (tools/factory/agentstream.py).
    {"parsed", "text", "cost", "usage", "subtype"}; `text` is "" when the object holds no `result` string (an
    `error_max_turns` result has none). Never raises."""
    out = {"parsed": False, "text": "", "cost": None, "usage": None, "subtype": ""}
    if not isinstance(doc, dict):
        return out
    out["parsed"] = True
    if isinstance(doc.get("result"), str):
        out["text"] = doc["result"]
    if isinstance(doc.get("subtype"), str):
        out["subtype"] = doc["subtype"][:60]
    cost = valid_cost(doc.get("total_cost_usd"))
    if cost == 0 and out["subtype"] == "error_during_execution":
        cost = None
    out["cost"] = cost
    usage = doc.get("usage")
    if isinstance(usage, dict):
        kept = {k: usage[k] for k in USAGE_KEYS
                if type(usage.get(k)) is int and 0 <= usage[k] < 10 ** 12}
        out["usage"] = kept or None
    return out


def stream_log(outcome) -> tuple:
    """(log tail, cost, usage, subtype) of one streamed agent run (agentstream.run_stream's outcome).

    The cost and usage come from the stream's `result` line, read exactly as the single JSON object used to be.
    A run with no result line (the harness stopped it, or it crashed) reported nothing: cost None, never 0.
    The log is the answer text, else the stdout lines that were not JSON, then the tail of stderr. No tool
    input or tool output is in it (ADR 0085 D2: no file contents)."""
    outcome = outcome if isinstance(outcome, dict) else {}
    r = read_result(outcome.get("result"))
    text = r["text"] or outcome.get("text_tail") or ""
    return str(text)[-4000:] + str(outcome.get("stderr_tail") or "")[-2000:], r["cost"], r["usage"], r["subtype"]


def agent_log(stdout, stderr, json_output: bool) -> tuple:
    """(log tail, cost, usage) of one finished agent process. With `json_output` false (a `cmd:` agent) the
    output is text and no cost is ever reported."""
    if json_output:
        r = parse_result(stdout)
    else:
        r = {"text": stdout or "", "cost": None, "usage": None}
    return (r["text"] or "")[-4000:] + (stderr or "")[-2000:], r["cost"], r["usage"]


def fmt(cost) -> str:
    """A cost as the fixed text that is recorded: four decimals. "" for None (there is no text for it)."""
    c = valid_cost(cost)
    return "" if c is None else f"{c:.4f}"


def checked(raw) -> str:
    """A value that arrived from another job (a job output, an environment variable): itself when it is a
    plain number, else "". Free text never passes."""
    raw = raw.strip() if isinstance(raw, str) else ""
    return raw if VALUE_RX.fullmatch(raw) else ""


def cost_line(cost) -> str:
    """The machine-readable line of a record comment. Always one of the two forms, on a line of its own."""
    return f"<!-- {WORD} {fmt(cost) or UNREPORTED} -->"


def human_line(cost) -> str:
    c = valid_cost(cost)
    return "model cost: not reported" if c is None else f"model cost: ${c:.2f}"


def read_line(body):
    """The cost a comment records: (found, cost). The line must be the whole line, exactly. `found` False =
    the comment has no cost line (written before cost recording existed); cost None = `unreported`.
    Only the first such line is read: a record comment has exactly one."""
    for ln in str(body or "").splitlines():
        m = LINE_RX.fullmatch(ln.strip())
        if m:
            return True, (None if m.group(1) == UNREPORTED else valid_cost(float(m.group(1))))
    return False, None
