#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Model spend of the factory, from what each run recorded (ADR 0084 D9). Trusted code; no model in here.

    spend.py month [--repo R] [--month YYYY-MM]     runs and dollars of one calendar month (UTC), heal and
                                                    factory apart
    spend.py check --limit N [--repo R] [--month YYYY-MM]
                                                    exit 1 when the month's dollars are at or over N

The source is the record comment of each run: `tools/factory/run.py record` (factory) and the `record` job of
autoheal.yml (heal) write one `<!-- factory-cost N -->` line, or `<!-- factory-cost unreported -->`. Only
comments written by the Actions bot count, and only a line that is exactly that. The listing, the bot rule and
the sum are tools/factory/run.py's (fetch_comments, month_spend); this file is the command line.

What the figures are, and are not:
  - a recorded cost is the agent's own client-side estimate (tools/factory/cost.py), not the bill;
  - a run that reported no cost is counted, for `check` and for the caps in the workflows, at its per-run
    spend cap: the most it can have spent. It is shown apart and never added as zero;
  - a heal run whose failure had no tracking issue leaves no comment, so it is not in this sum;
  - this is a soft control, written by the workflows it limits. The hard limit is the one on the model key.
"""
import argparse
import datetime
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import run  # noqa: E402


def month_window(month: str = None, now: datetime.datetime = None) -> tuple:
    """(label, since, until) for `YYYY-MM`, or for the current month (UTC). `until` is the first instant of
    the next month: the window is [since, until)."""
    if month is None:
        now = now or datetime.datetime.now(datetime.timezone.utc)
        y, m = now.year, now.month
    else:
        mt = re.fullmatch(r"(\d{4})-(0[1-9]|1[0-2])", month or "")
        if not mt:
            raise ValueError(f"not a month (YYYY-MM): {str(month)[:20]!r}")
        y, m = int(mt.group(1)), int(mt.group(2))
    ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
    return f"{y:04d}-{m:02d}", f"{y:04d}-{m:02d}-01T00:00:00Z", f"{ny:04d}-{nm:02d}-01T00:00:00Z"


def month(repo: str, month_arg: str = None, gh_fn=None, now=None, env=None) -> dict:
    """The month's spend (run.month_spend) plus `month` and `repo`. Raises when it cannot be read."""
    if not run.REPO_RX.match(repo or ""):
        raise ValueError("not a repository name")
    label, since, until = month_window(month_arg, now)
    # the tool-permission probe's runs (factory-probe.yml), counted at their cap as the claim and triage count them
    out = run.month_spend(run.fetch_comments(repo, since, gh_fn), since, until, run.run_caps(env),
                          run.probe_runs(repo, gh_fn))
    out.update(month=label, repo=repo)
    return out


def render(s: dict) -> str:
    lines = [f"factory spend {s['month']} ({s['repo']}): cost as each run reported it (an estimate, not the bill)"]
    for kind in ("heal", "factory"):
        k = s[kind]
        lines.append(f"  {kind:<8} runs {k['runs']:>3}   no reported cost {k['unreported']:>3}   "
                     f"before cost recording {k['legacy']:>3}   ${k['usd']:.4f}")
    p = s.get("probe") or {"runs": 0, "usd_capped": 0.0}
    lines.append(f"  probe    runs {p['runs']:>3}   counted at ${run.PROBE_RUN_USD:g} each (its cap; no cost comment)   "
                 f"${p['usd_capped']:.4f}")
    lines.append(f"  reported total   ${s['usd']:.4f}")
    lines.append(f"  for the cap      ${s['usd_capped']:.4f}   (a run with no reported cost counts at its per-run cap: "
                 f"heal ${s['caps']['heal']:g}, factory ${s['caps']['factory']:g})")
    return "\n".join(lines)


def over(s: dict, limit: float) -> bool:
    """At or over the limit, on the conservative figure (unreported runs at their cap)."""
    return s["usd_capped"] >= limit


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("month", "check"):
        p = sub.add_parser(name)
        p.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""),
                       help="owner/name (default: $GITHUB_REPOSITORY, else the repository of this checkout)")
        p.add_argument("--month", help="YYYY-MM (default: the current month, UTC)")
        if name == "check":
            p.add_argument("--limit", required=True, type=float, help="dollars")
    a = ap.parse_args(argv)
    try:
        repo = a.repo or run.gh("repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner").strip()
        s = month(repo, a.month)
    except Exception as e:  # noqa: BLE001
        print(f"FAIL: the month's spend could not be read: {e}", file=sys.stderr)
        return 2
    print(render(s))
    if a.cmd == "check":
        if not (a.limit == a.limit and 0 < a.limit < float("inf")):
            print("FAIL: --limit must be a positive number", file=sys.stderr)
            return 2
        if over(s, a.limit):
            print(f"OVER: ${s['usd_capped']:.2f} >= limit ${a.limit:.2f}")
            return 1
        print(f"under the limit: ${s['usd_capped']:.2f} < ${a.limit:.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
