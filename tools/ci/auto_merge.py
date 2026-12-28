#!/usr/bin/env python3
"""Every pull request into main merges by itself when `ci-ok` passes, unless it is a draft (operator, 2026-12-28).

A draft waits for a person; marking it ready is the decision. This turns GitHub's auto-merge (squash) on for every other
open pull request, whoever opened it. GitHub then does the merge, and only when the required check has passed: nothing
here merges past a red or unfinished check.

Left alone, and named in the output: a draft; a base other than main (nothing is required there, so auto-merge would
merge at once); a fork; canary/* (a test of the guards, never merged); and a pull request whose auto-merge somebody
turned off, which is a decision too. To hold a pull request: make it a draft, or turn its auto-merge off.

    auto_merge.py --repo OWNER/NAME [--dry-run]
"""
import argparse
import json
import subprocess
import sys

QUERY = """query($owner:String!,$name:String!,$after:String){repository(owner:$owner,name:$name){
 defaultBranchRef{name}
 pullRequests(states:OPEN,first:50,after:$after,orderBy:{field:CREATED_AT,direction:ASC}){
  pageInfo{hasNextPage endCursor}
  nodes{number isDraft baseRefName headRefName isCrossRepository autoMergeRequest{enabledAt}
   timelineItems(itemTypes:[AUTO_MERGE_DISABLED_EVENT,READY_FOR_REVIEW_EVENT],last:1){nodes{__typename}}}}}}"""


def gh(*args) -> str:
    r = subprocess.run(["gh", *args], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    if r.returncode:
        raise RuntimeError((r.stderr or r.stdout).strip()[:300])
    return r.stdout


def why_not(pr: dict, default_branch: str) -> str:
    """Pure. "" = turn auto-merge on; else why this pull request is left alone."""
    if pr["isDraft"]:
        return "a draft: a person decides"
    if pr["baseRefName"] != default_branch:
        return f"its base is not {default_branch}"
    if pr["isCrossRepository"]:
        return "it comes from a fork"
    if pr["headRefName"].startswith("canary/"):
        return "a canary is never merged"
    if pr["autoMergeRequest"]:
        return "already on"
    # The newest of the two events decides: a draft marked ready again is a new decision (GitHub turns auto-merge off
    # when a pull request becomes a draft).
    if [n["__typename"] for n in pr["timelineItems"]["nodes"]] == ["AutoMergeDisabledEvent"]:
        return "somebody turned auto-merge off"
    return ""


def open_prs(repo: str, run=gh) -> tuple:
    owner, name = repo.split("/", 1)
    prs, after = [], None
    while True:
        args = ["api", "graphql", "-f", f"query={QUERY}", "-f", f"owner={owner}", "-f", f"name={name}"]
        d = json.loads(run(*args, *(["-f", f"after={after}"] if after else [])))["data"]["repository"]
        prs += d["pullRequests"]["nodes"]
        page = d["pullRequests"]["pageInfo"]
        if not page["hasNextPage"]:
            return d["defaultBranchRef"]["name"], prs
        after = page["endCursor"]


def main(argv=None, run=gh) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    default_branch, prs = open_prs(a.repo, run)
    failed = 0
    for pr in prs:
        n, why = pr["number"], why_not(pr, default_branch)
        if why:
            print(f"#{n}: left alone: {why}")
        elif a.dry_run:
            print(f"#{n}: would turn auto-merge on")
        else:
            try:
                run("pr", "merge", str(n), "--repo", a.repo, "--auto", "--squash")
                print(f"#{n}: auto-merge on")
            except Exception as e:  # noqa: BLE001  (one refusal, such as a token that may not touch workflows, stops no other)
                failed += 1
                print(f"::warning::#{n}: auto-merge could not be turned on: {' '.join(str(e).split())}")
    print(f"{len(prs)} open, {failed} refused")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
