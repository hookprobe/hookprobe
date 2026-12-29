#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The weekly renewal of Shield's free list: what .github/workflows/shield-lists.yml does around tools/shield-lists/renew.py.

renew.py fetches, builds and checks. This file decides only two things, both without a model and without a secret:

  changed OLD NEW      prints `true` when the record NEW describes another list than OLD, else `false`. A source's newest commit
                       moves every week, often without a change to its list: a new date or commit alone is not a change.
                       NEW comes out of a job that read other people's files: anything but dates, counts and sums is refused (exit 1).
  report --log FILE [--report FILE] --run-url URL --repo OWNER/NAME [--drill]
                       files ONE issue for a renewal that failed. While that issue is open, a later failure is a comment on it.
                       A drill (a failure made on purpose) has an issue of its own.
  quote FILE           the report as a block of plain text, for the pull request
"""
import argparse
import json
import re
import subprocess
import sys

MARK = "<!-- shield-list-renewal{} -->"
SUM, COMMIT, DAY = r"[0-9a-f]{64}", r"[0-9a-f]{40}", r"\d{4}-\d\d-\d\d"
NAME = r"[a-z0-9_.-]{1,40}"
MOST = 6000      # characters of a report or a log in an issue


def is_a(pattern: str, value) -> bool:
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def number(value) -> bool:
    return type(value) is int and 0 <= value < 10_000_000


def wrong(rec) -> str:
    """Pure. "" = a renewal record as renew.py writes it; else what is not one."""
    fields = {"date", "names", "sha256", "allow_sha256", "ours", "sources"}
    if not isinstance(rec, dict) or set(rec) - {"built_at_commit"} != fields:
        return "its fields"
    if not is_a(DAY, rec["date"]) or not number(rec["names"]) or not is_a(SUM, rec["sha256"]) or not is_a(SUM, rec["allow_sha256"]):
        return "date, names or sums"
    if not is_a(COMMIT + "|", rec.get("built_at_commit", "")):
        return "built_at_commit"
    if not isinstance(rec["ours"], dict) or not all(is_a(NAME, k) and is_a(SUM, v) for k, v in rec["ours"].items()):
        return "ours"
    if not isinstance(rec["sources"], dict) or not rec["sources"]:
        return "sources"
    for name, s in rec["sources"].items():
        if not is_a(NAME, name) or not isinstance(s, dict) or not {"names", "sha256"} <= set(s) <= {"names", "sha256", "commit"} \
                or not number(s["names"]) or not is_a(SUM, s["sha256"]) or not is_a(COMMIT, s.get("commit", "0" * 40)):
            return "a source"
    return ""


def what_counts(rec: dict) -> tuple:
    return rec["sha256"], rec["allow_sha256"], rec["ours"], {n: s["sha256"] for n, s in rec["sources"].items()}


def changed(old: dict, new: dict) -> bool:
    return what_counts(old) != what_counts(new)


def quote(text: str) -> str:
    """Pure. Other people's words as plain text: they cannot end the block, name a person or make a link."""
    text = "".join(c for c in text if c == "\n" or c.isprintable()).replace("`", "'").strip()
    if len(text) > MOST:
        text = "...\n" + text[-MOST:]      # the end says what went wrong
    return "````text\n" + (text or "(empty)") + "\n````"


def issue_text(report: str, log: str, run_url: str, drill: bool) -> tuple:
    """Pure. -> (title, body)"""
    title = "Shield list: the weekly renewal failed" + (" (drill, made on purpose)" if drill else "")
    body = [MARK.format("-drill" if drill else ""),
            "**A drill:** a source was cut short on purpose, to see that this issue opens and no pull request does. Close it." if drill else
            "The weekly renewal of Shield's free list did not pass. Nothing was proposed, signed or sent; devices keep the list they have.",
            "", f"Run, with its files: {run_url}", "",
            "**What the renewal said**" if report else "**It ended before there was a report. The end of its output**", "",
            quote(report or log), "",
            "What to do: `tools/shield-lists/README.md`, \"Renewing\". Do not lower a limit to make a run pass."]
    return title, "\n".join(body) + "\n"


def gh(*args) -> str:
    r = subprocess.run(["gh", *args], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    if r.returncode:
        raise RuntimeError((r.stderr or r.stdout).strip()[:300])
    return r.stdout


def open_issue(repo: str, mark: str, run=gh) -> int:
    """The number of the open issue that the workflow token wrote with this mark, or 0."""
    out = run("api", "--paginate", f"repos/{repo}/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100",
              "--jq", ".[] | select(.pull_request == null) | {number, body} | tojson")
    found = [json.loads(line) for line in out.splitlines() if line.strip()]
    return min((i["number"] for i in found if (i["body"] or "").startswith(mark)), default=0)


def file_report(repo: str, title: str, body: str, run=gh) -> str:
    known = open_issue(repo, body.split("\n", 1)[0], run)
    if known:
        run("issue", "comment", str(known), "--repo", repo, "--body", body)
        return f"added to the open issue #{known}"
    return "filed " + run("issue", "create", "--repo", repo, "--title", title, "--body", body).strip()


def read(path) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except (OSError, TypeError):
        return ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("changed")
    c.add_argument("old")
    c.add_argument("new")
    q = sub.add_parser("quote")
    q.add_argument("file")
    r = sub.add_parser("report")
    r.add_argument("--report")
    r.add_argument("--log", required=True)
    r.add_argument("--run-url", required=True)
    r.add_argument("--repo", required=True)
    r.add_argument("--drill", action="store_true")
    a = ap.parse_args()
    if a.cmd == "quote":
        print(quote(read(a.file)))
        return 0
    if a.cmd == "report":
        print(file_report(a.repo, *issue_text(read(a.report), read(a.log), a.run_url, a.drill)))
        return 0
    records = []
    for path in (a.old, a.new):
        try:
            rec = json.loads(read(path))
        except ValueError:
            rec = None
        if why := wrong(rec):
            print(f"{path} is not a renewal record: {why}", file=sys.stderr)
            return 1
        records.append(rec)
    print(str(changed(*records)).lower())
    return 0


if __name__ == "__main__":
    sys.exit(main())
