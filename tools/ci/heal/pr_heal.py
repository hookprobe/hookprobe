#!/usr/bin/env python3
"""Repair of red pull requests (ADR 0084 Amendment A3): what triage, the later jobs of autoheal.yml and its `refresh`
job need for a failed `ci` run of a pull request. No model here.

    plan      (called by triage_run.py) may this pull request be repaired, and how:
                repair   its own failure: the heal agent works on it
                update   main was red with the same gate when it was checked and is green now: merge main into it
                wait     main is red with the same gate: nothing to repair here; `refresh` updates it later
                no       left alone (a draft, a fork, Dependabot, canary/*, another base, a newer commit), with the reason
    elsewhere (called by triage_run.py) did only tests fail that are outside what the pull request changes? Then the
              failed jobs run once more before anything else: such a test is more often unsteady than broken by the change.
    base      the commit CI checked: the pull request's head with main merged in. The same inputs give the same commit
              id, so agent, judge, regate and propose each make it for themselves and compare.
    push      in the propose job: puts the repair on the pull request's own branch. Never forced: if somebody pushed in
              the meantime, git refuses and theirs stays.
    refresh   after a green run of main: every red pull request that main itself had broken gets main merged in.
    conflicts the pull requests that conflict with main and that the factory may push to, by number.
    unstack   those that conflict only because another pull request they were built on was squash-merged: main gets
              merged in without a question, see `unstacked`. A real conflict is left to a person.
    nudge     one pull request: `update`, or a second run of its failed jobs when heal found the gate already green.

A repair that changes the kernel or edits an assertion turns the pull request into a draft before it is pushed: a
draft is what a person reviews. Everything else merges by itself when `ci-ok` passes.
"""
import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SHA_RX = re.compile(r"[0-9a-f]{40}")
BRANCH_RX = re.compile(r"(?!-)[A-Za-z0-9._/+-]{1,200}")
WORKFLOW = "ci"                       # the workflow that holds the required check
KERNEL = "os/kernel/"
MAIN_RUNS = 20                        # how far back main's own runs are read
NAME, EMAIL = "homepods", "3350272+homepods@users.noreply.github.com"   # heal.py AUTOFIX_NAME, AUTOFIX_EMAIL
PULL_JQ = ("{number, state, draft, base: .base.ref, ref: .head.ref, sha: .head.sha, repo: (.head.repo.full_name // \"\"), "
           "author: .user.login}")
RUN_JQ = ".workflow_runs[] | {id, created_at, head_sha, status, conclusion, run_attempt}"
JOBS_JQ = ".jobs[] | {name, conclusion}"


def gh(*args) -> str:
    p = subprocess.run(["gh", *args], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    if p.returncode:
        raise RuntimeError(f"gh {' '.join(args[:3])}: {(p.stderr or p.stdout).strip()[:300]}")
    return p.stdout


def stream(out: str) -> list:
    """Pure: the JSON values `gh api --paginate -q` prints one after another."""
    dec, i, vals, out = json.JSONDecoder(), 0, [], out.strip()
    while i < len(out):
        v, i = dec.raw_decode(out, i)
        vals.append(v)
        while i < len(out) and out[i].isspace():
            i += 1
    return vals


def not_eligible(pr: dict, repo: str, default_branch: str, sha: str) -> str:
    """Pure. "" = the factory may push to this pull request; else why it is left alone. Fail closed."""
    if pr.get("state") != "open":
        return "it is not open"
    if pr.get("draft") is not False:
        return "it is a draft: a person works on it"
    if pr.get("base") != default_branch:
        return f"its base is not {default_branch}"
    if pr.get("repo") != repo:
        return "it comes from a fork"
    ref = str(pr.get("ref") or "")
    if ref == default_branch or not BRANCH_RX.fullmatch(ref):
        return "its branch name is not one the factory pushes to"
    if ref.startswith("canary/"):
        return "a canary is never repaired"
    if pr.get("author") == "dependabot[bot]" or ref.startswith("dependabot/"):
        return "it is Dependabot's: new third-party code never runs in the job that holds the model key"
    if pr.get("sha") != sha:
        return "a newer commit replaced the one that failed"
    return ""


def gates_of(jobs: list) -> dict:
    """Pure: {gate: conclusion} of the jobs named `gN · ...` that reached a verdict."""
    out = {}
    for j in jobs:
        m = re.match(r"(g\d+r?)\b", str(j.get("name") or ""))
        if m and j.get("conclusion") in ("success", "failure"):
            out[m[1]] = j["conclusion"]
    return out


class Main:
    """The default branch's own `ci` runs, newest first, read as far as an answer needs."""

    def __init__(self, repo, branch, run=gh):
        self.repo, self.run, self.jobs = repo, run, {}
        self.runs = stream(run("api", f"repos/{repo}/actions/workflows/{WORKFLOW}.yml/runs?branch={branch}&event=push"
                                      f"&status=completed&per_page={MAIN_RUNS}", "-q", RUN_JQ))
        self.runs.sort(key=lambda r: r["created_at"], reverse=True)

    def verdict(self, gate: str, at: str = "~") -> str:
        """The newest verdict for `gate` among runs created at or before `at` (ISO time; default: now), or ""."""
        for r in self.runs:
            if r["created_at"] <= at:
                if r["id"] not in self.jobs:
                    self.jobs[r["id"]] = gates_of(stream(self.run(
                        "api", "--paginate", f"repos/{self.repo}/actions/runs/{r['id']}/jobs?per_page=100", "-q", JOBS_JQ)))
                if gate in self.jobs[r["id"]]:
                    return self.jobs[r["id"]][gate]
        return ""


def blame(gates: list, created_at: str, main: Main) -> tuple:
    """(route, reason): is main the cause of these red gates of a pull request checked at `created_at`?"""
    now = [g for g in gates if main.verdict(g) == "failure"]
    if now:
        return "wait", f"gate(s) {' '.join(now)} are red on main itself: this pull request is updated when main is green"
    then = [g for g in gates if main.verdict(g, created_at) == "failure"]
    if then:
        return "update", f"gate(s) {' '.join(then)} were red on main when this was checked and are green there now"
    return "repair", ""


def plan(repo: str, run: dict, gates: list, default_branch: str, run_fn=gh) -> dict:
    """What to do about a failed run of a pull request. {"route", "why", "pr", "branch", "head", "main"}. Fail closed:
    an answer that cannot be read is `no`."""
    out = {"route": "no", "why": "", "pr": "", "branch": "", "head": "", "main": ""}
    try:
        if run.get("name") != WORKFLOW:
            return dict(out, why=f"only the required workflow `{WORKFLOW}` is repaired on a pull request")
        sha = str(run.get("head_sha") or "")
        if not SHA_RX.fullmatch(sha):
            return dict(out, why="the run's head is not a full commit id")
        # By commit, not from the event: `pull_requests` in a workflow run may be empty
        prs = stream(run_fn("api", f"repos/{repo}/commits/{sha}/pulls?per_page=100", "-q", ".[] | " + PULL_JQ))
        prs = [p for p in prs if p.get("state") == "open" and p.get("sha") == sha]
        if len(prs) != 1:
            return dict(out, why=f"{len(prs)} open pull requests have this commit as their head")
        pr = prs[0]
        why = not_eligible(pr, repo, default_branch, sha)
        if why:
            return dict(out, why=f"#{pr['number']} is left alone: {why}")
        out.update(pr=str(pr["number"]), branch=pr["ref"], head=sha)
        out["route"], out["why"] = blame(gates, str(run.get("created_at") or ""), Main(repo, default_branch, run_fn))
        out["main"] = str(json.loads(run_fn("api", f"repos/{repo}/commits/{default_branch}", "-q", "{sha}"))["sha"])
        if not SHA_RX.fullmatch(out["main"]):
            raise ValueError("main's head is not a full commit id")
        return out
    except Exception as e:  # noqa: BLE001
        return dict(out, route="no", why=f"the pull request could not be read ({type(e).__name__}: {str(e)[:200]})")


# ---------------------------------------------------------------- a test that fails outside the change
FAILED_RX = re.compile(r"^\s*\[FAIL\]\s+(\S.*?)\s*$", re.M)
STEP_RX = re.compile(r'^\s*step "([^"]+)"\s+bash -c "cd ([\w./-]+) ', re.M)
PATH_DEP_RX = re.compile(r'\bpath\s*=\s*"([^"]+)"')


def built_from(root: str, folder: str) -> set:
    """The folder and every folder of a crate it is built from, by the `path` entries of the Cargo.toml files."""
    root, seen, todo = os.path.realpath(root), set(), [folder]
    while todo:
        rel = os.path.normpath(todo.pop())
        if rel in seen or rel.startswith(".."):
            continue
        seen.add(rel)
        for at, dirs, files in os.walk(os.path.join(root, rel)):
            dirs[:] = [d for d in dirs if d != "target" and not d.startswith(".")]
            if "Cargo.toml" in files:
                with open(os.path.join(at, "Cargo.toml"), encoding="utf-8") as f:
                    deps = [os.path.join(at, p) for p in PATH_DEP_RX.findall(f.read())]
                todo += [os.path.relpath(p, root) for p in deps if os.path.isfile(os.path.join(p, "Cargo.toml"))]
    return seen


def elsewhere(decisions: list, changed: list, root: str) -> str:
    """Why the failure is outside the change, or "". Every failed job must be a test failure whose failed steps are all
    known, by name, from tools/ci/gates.sh of the default branch. Anything unknown is "": then nothing changes."""
    failed = [d for d in decisions if d["action"] != "rerun"]
    if not failed or not changed or any(d["category"] != "test_failure" or not d.get("steps") for d in failed):
        return ""
    with open(os.path.join(root, "tools", "ci", "gates.sh"), encoding="utf-8") as f:
        folders = dict(STEP_RX.findall(f.read()))
    steps = sorted({s for d in failed for s in d["steps"]})
    if any(s not in folders for s in steps):
        return ""
    parts = set().union(*(built_from(root, folders[s]) for s in steps))
    if any(c == p or c.startswith(p + "/") for c in changed for p in parts):
        return ""
    return f"the pull request changes nothing that `{'`, `'.join(steps)}` is built from"


def changed_files(repo: str, number: str, run_fn=gh) -> list:
    # both names of a renamed file
    out = run_fn("api", "--paginate", f"repos/{repo}/pulls/{int(number)}/files?per_page=100", "-q", ".[] | .filename, (.previous_filename // empty)")
    return [ln for ln in out.splitlines() if ln]


# ---------------------------------------------------------------- the commit CI checked
def git(*args, env=None) -> str:
    p = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], capture_output=True, text=True, env=env)
    if p.returncode:
        raise RuntimeError(f"git {args[0]}: {(p.stderr or p.stdout).strip()[:400]}")
    return p.stdout.strip()


def merged_base(head: str, main: str) -> str:
    """The pull request's head with `main` merged in, as a commit of this repository. Nothing is checked out. The
    author, dates and message are fixed by the inputs, so every job gets the same commit id."""
    for s in (head, main):
        if not SHA_RX.fullmatch(s or ""):
            raise RuntimeError("not a full commit id")
    if git("merge-base", head, main) == main:
        return head                               # main is already in it
    try:
        tree = git("merge-tree", "--write-tree", head, main).split("\n", 1)[0]
    except RuntimeError:
        raise RuntimeError("the pull request conflicts with main: a person merges it") from None
    return commit(tree, head, main, "Merge main, as the checks of this pull request do")


def commit(tree: str, one: str, two: str, message: str) -> str:
    when = git("show", "-s", "--format=%ct", two) + " +0000"
    env = dict(os.environ, GIT_AUTHOR_NAME=NAME, GIT_AUTHOR_EMAIL=EMAIL, GIT_COMMITTER_NAME=NAME,
               GIT_COMMITTER_EMAIL=EMAIL, GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when)
    return git("commit-tree", tree, "-p", one, "-p", two, "-m", message, env=env)


# ---------------------------------------------------------------- built on a pull request that is merged now
SQUASH_RX = re.compile(r"^([0-9a-f]{40}) .*\(#(\d+)\)$", re.M)


def unstacked(head: str, main: str, heads: dict) -> str:
    """`head` with `main` merged in, when they conflict only because `head` was built on pull requests that were
    squash-merged. Git does not know that such a commit S is what the branch has already, and compares both as strangers.

    It is proven for each S: it is exactly its parent on main with the head of its pull request merged in, and that head is
    part of this branch. So once the parent is merged in as well, the branch has everything S has, and S is
    marked as merged without taking anything from it. `heads`: {number: head commit} of all pull requests.
    Raises when a conflict is left."""
    ours = set(git("rev-list", head, f"^{main}").split())
    at, known = head, []
    for sha, number in SQUASH_RX.findall(git("log", "--first-parent", "--reverse", "--format=%H %s", f"{head}..{main}")):
        tip = heads.get(int(number))
        if tip not in ours:
            continue
        parent = git("rev-parse", f"{sha}^1")
        if tree_of(parent, tip) != git("rev-parse", f"{sha}^{{tree}}"):
            raise RuntimeError(f"#{number} was changed while it was merged: a person merges main")
        at = merged_base(at, parent)
        at = commit(git("rev-parse", f"{at}^{{tree}}"), at, sha, f"Merge #{number}, which this branch has already")
        known.append(number)
    if not known:
        raise RuntimeError("a real conflict: a person merges main")
    return merged_base(at, main)


def tree_of(one: str, two: str) -> str:
    try:
        return git("merge-tree", "--write-tree", one, two).split("\n", 1)[0]
    except RuntimeError:
        return ""


def conflicts(repo: str, default_branch: str, run_fn=gh) -> list:
    """The numbers. GitHub works out `mergeable` in the background: null is "not known yet", and the next run asks again."""
    out = []
    for pr in stream(run_fn("api", "--paginate", f"repos/{repo}/pulls?state=open&per_page=100", "-q", ".[] | " + PULL_JQ)):
        if not not_eligible(pr, repo, default_branch, str(pr.get("sha") or "")):
            if run_fn("api", f"repos/{repo}/pulls/{int(pr['number'])}", "-q", ".mergeable").strip() == "false":
                out.append(int(pr["number"]))
    return out


def unstack(repo: str, default_branch: str, run_fn=gh, git_fn=git) -> int:
    """In a clone with the whole history of main, whose `origin` can be pushed to. Returns how many went wrong."""
    failed = 0
    for n in conflicts(repo, default_branch, run_fn):
        try:
            pr = json.loads(run_fn("api", f"repos/{repo}/pulls/{n}", "-q", PULL_JQ))
            git_fn("fetch", "-q", "origin", pr["sha"], f"+refs/heads/{default_branch}:refs/remotes/origin/{default_branch}")
            heads = {int(r.split("/")[2]): s for s, r in (ln.split("\t") for ln in
                     git_fn("ls-remote", "origin", "refs/pull/*/head").splitlines())}
            new = unstacked(pr["sha"], git_fn("rev-parse", f"refs/remotes/origin/{default_branch}"), heads)
        except RuntimeError as e:
            print(f"#{n}: left alone: {e}")
            continue
        try:
            git_fn("push", "--no-verify", "-q", "origin", f"{new}:refs/heads/{pr['ref']}")    # not forced
            print(f"#{n}: main merged in, nothing was in question")
        except RuntimeError as e:
            failed += 1
            print(f"::warning::#{n}: could not be pushed: {' '.join(str(e).split())}")
    return failed


# ---------------------------------------------------------------- the push
def hold_reasons(paths: list, flags: str) -> list:
    """Pure: why a person must read this repair before it merges."""
    out = []
    if any(p.startswith(KERNEL) for p in paths):
        out.append("it changes the kernel, and the kernel owner decides on every kernel change (ADR 0084 D5)")
    if flags.strip():
        out.append("it edits assertions, and somebody must check that each still tests something")
    return out


def push(repo: str, number: str, branch: str, head: str, base: str, default_branch: str, body: str, flags: str,
         run_fn=gh, git_fn=git) -> str:
    """Put HEAD (base plus the repair) on the pull request's branch. "" = pushed; else why nothing was pushed."""
    pr = json.loads(run_fn("api", f"repos/{repo}/pulls/{int(number)}", "-q", PULL_JQ))
    why = not_eligible(pr, repo, default_branch, head) or ("" if pr.get("ref") == branch else "its branch changed")
    if why:
        return why
    hold = hold_reasons([p for p in git_fn("diff", "--name-only", base, "HEAD").splitlines() if p], flags)
    if hold:                                      # first: a pull request must not merge by itself between the two steps
        run_fn("pr", "ready", str(int(number)), "--repo", repo, "--undo")
        body += ("\n\n**This pull request is a draft now: a person must read the repair**, because " + "; and ".join(hold)
                 + ". Mark it ready when it is right.")
    git_fn("push", "--no-verify", "-q", "origin", f"HEAD:refs/heads/{branch}")    # not forced
    run_fn("api", f"repos/{repo}/issues/{int(number)}/comments", "-f", f"body={body}")
    return ""


# ---------------------------------------------------------------- updates without a model
def update(repo: str, number: str, head: str, run_fn=gh) -> None:
    run_fn("api", "-X", "PUT", f"repos/{repo}/pulls/{int(number)}/update-branch", "-f", f"expected_head_sha={head}")


def refresh(repo: str, default_branch: str, run_fn=gh) -> int:
    """After a green run of main. Returns how many could not be updated."""
    main, failed = Main(repo, default_branch, run_fn), 0
    for pr in stream(run_fn("api", "--paginate", f"repos/{repo}/pulls?state=open&per_page=100", "-q", ".[] | " + PULL_JQ)):
        n, sha = pr.get("number"), str(pr.get("sha") or "")
        why = not_eligible(pr, repo, default_branch, sha)
        if why:
            print(f"#{n}: left alone: {why}")
            continue
        try:
            runs = stream(run_fn("api", f"repos/{repo}/actions/workflows/{WORKFLOW}.yml/runs?head_sha={sha}"
                                        "&event=pull_request&per_page=5", "-q", RUN_JQ))
            r = max(runs, key=lambda x: x["created_at"], default=None)
            if not r or r["status"] != "completed" or r["conclusion"] != "failure":
                print(f"#{n}: nothing to do: its checks did not fail")
                continue
            said = gates_of(stream(run_fn("api", "--paginate", f"repos/{repo}/actions/runs/{r['id']}/jobs?per_page=100",
                                          "-q", JOBS_JQ)))
            route, why = blame([g for g, c in said.items() if c == "failure"], r["created_at"], main)
            if route != "update":
                print(f"#{n}: not updated: {why or 'main did not cause its failure'}")
                continue
            update(repo, n, sha, run_fn)
            print(f"#{n}: main merged in: {why}")
        except Exception as e:  # noqa: BLE001  (one pull request that cannot be updated stops no other)
            failed += 1
            print(f"::warning::#{n}: not updated: {' '.join(str(e).split())}")
    return failed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("base")
    b.add_argument("--head", required=True)
    b.add_argument("--main", required=True)
    p = sub.add_parser("push")
    for k in ("repo", "pr", "branch", "head", "base", "default-branch", "body-file", "flags-file"):
        p.add_argument("--" + k, required=True)
    r = sub.add_parser("refresh")
    r.add_argument("--repo", required=True)
    r.add_argument("--default-branch", required=True)
    for k in ("conflicts", "unstack"):
        c = sub.add_parser(k)
        c.add_argument("--repo", required=True)
        c.add_argument("--default-branch", required=True)
    n = sub.add_parser("nudge")
    for k in ("repo", "pr", "head", "run-id", "run-attempt"):
        n.add_argument("--" + k, required=True)
    n.add_argument("--already-green", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "base":
            print(merged_base(a.head, a.main))
        elif a.cmd == "push":
            with open(a.body_file, encoding="utf-8") as f, open(a.flags_file, encoding="utf-8") as g:
                why = push(a.repo, a.pr, a.branch, a.head, a.base, a.default_branch, f.read(), g.read())
            if why:
                print(f"nothing was pushed to #{a.pr}: {why}")
                return 6
            print(f"the repair is on #{a.pr}")
        elif a.cmd == "refresh":
            return 1 if refresh(a.repo, a.default_branch) else 0
        elif a.cmd == "conflicts":
            print(" ".join(map(str, conflicts(a.repo, a.default_branch))))
        elif a.cmd == "unstack":
            return 1 if unstack(a.repo, a.default_branch) else 0
        elif not a.already_green:
            update(a.repo, a.pr, a.head)
            print(f"main merged into #{a.pr}")
        elif a.run_attempt == "1":
            gh("run", "rerun", a.run_id, "--failed", "--repo", a.repo)
            print(f"the failed jobs of #{a.pr} run once more: the gate passed when heal re-ran it")
        else:
            print(f"#{a.pr}: the gate passes here and failed twice there: a person looks at it")
        return 0
    except Exception as e:  # noqa: BLE001
        print(f"pr_heal {a.cmd}: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
