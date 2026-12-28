#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""tools/factory/stop.py — the operator's stop: no new agent, and the runs in progress are cancelled.

Operator-run, on the operator's own `gh` login (it needs to write a repository variable and cancel workflow
runs; no workflow holds that permission, on purpose). Two steps, in this order:

  1. the kill switch: repository variable FACTORY_AGENTS=off, so nothing new starts a model
     (docs/factory/execution-policy.md, Kill switch);
  2. every factory, heal and probe run that is queued or in progress is cancelled (`gh run cancel`), which
     ends a model process that is already running. CI, nightly, release and metal runs are never touched.

    tools/factory/stop.py                 the plan: what would be switched and cancelled; changes nothing
    tools/factory/stop.py --yes           do it
    tools/factory/stop.py --resume --yes  FACTORY_AGENTS=on again (cancelled runs are not restarted)

A cancelled run's record job still runs (`if: always()`), so its trace and its comment are written. Exit 0 when
everything asked was done (or planned), 1 when a step failed: the switch is set first, so a failed cancel still
leaves no new agent starting. Standard library only.
"""
import argparse
import json
import subprocess
import sys

WORKFLOWS = ("factory.yml", "autoheal.yml", "factory-probe.yml")   # the workflows that can start a model
LIVE = ("requested", "waiting", "pending", "queued", "in_progress")   # in the order a run passes through them
SWITCH = "FACTORY_AGENTS"


def gh(*args) -> str:
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True, timeout=120).stdout


def live_runs(repo: str, gh_fn=gh) -> list:
    """[{id, workflow, status}] of the runs to cancel, oldest first. Raises when a list cannot be read.

    GitHub is asked for each live status by name. The newest runs of any status would not do: autoheal.yml starts a
    (mostly skipped) run for every completed CI run, and on a busy day those push a long live run off the list."""
    out = {}
    for wf in WORKFLOWS:
        for status in LIVE:
            rows = json.loads(gh_fn("run", "list", "--repo", repo, "--workflow", wf, "--status", status,
                                    "--limit", "500", "--json", "databaseId,status"))
            for r in rows:
                if r.get("status") in LIVE:
                    out[int(r["databaseId"])] = {"id": int(r["databaseId"]), "workflow": wf, "status": r["status"]}
    return sorted(out.values(), key=lambda r: r["id"])


def stop(repo: str, yes: bool, gh_fn=gh, say=print) -> int:
    rc = 0
    say(f"1. kill switch: gh variable set {SWITCH} --body off" + ("" if yes else "   (planned)"))
    if yes:
        try:
            gh_fn("variable", "set", SWITCH, "--repo", repo, "--body", "off")
        except Exception as e:  # noqa: BLE001
            say(f"   FAILED ({type(e).__name__}): the switch is NOT off; set it by hand, then run this again")
            return 1
    try:
        runs = live_runs(repo, gh_fn)
    except Exception as e:  # noqa: BLE001
        say(f"2. the runs in progress could not be listed ({type(e).__name__}): look at the Actions page")
        return 1
    say(f"2. runs to cancel: {len(runs)}" + ("" if runs else " (none queued or in progress)"))
    for r in runs:
        say(f"   {r['workflow']} run {r['id']} ({r['status']})" + ("" if yes else "   (planned)"))
        if yes:
            try:
                gh_fn("run", "cancel", str(r["id"]), "--repo", repo)
            except Exception as e:  # noqa: BLE001  (it may have ended in the meantime: say so, go on)
                say(f"   not cancelled ({type(e).__name__}): it may have ended; check run {r['id']}")
                rc = 1
    say("nothing was changed: add --yes to do it" if not yes else
        f"stopped. To allow agents again: tools/factory/stop.py --resume --yes")
    return rc


def resume(repo: str, yes: bool, gh_fn=gh, say=print) -> int:
    say(f"kill switch: gh variable set {SWITCH} --body on" + ("" if yes else "   (planned; add --yes)"))
    if yes:
        try:
            gh_fn("variable", "set", SWITCH, "--repo", repo, "--body", "on")
        except Exception as e:  # noqa: BLE001
            say(f"FAILED ({type(e).__name__}): the switch was not changed")
            return 1
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", default="hookprobe/hookprobe")
    ap.add_argument("--yes", action="store_true", help="do it (without this, only the plan is printed)")
    ap.add_argument("--resume", action="store_true", help="turn the kill switch back on")
    a = ap.parse_args(argv)
    return (resume if a.resume else stop)(a.repo, a.yes)


if __name__ == "__main__":
    sys.exit(main())
