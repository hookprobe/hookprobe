#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The feature queue (ADR 0084 Amendment A4). Deterministic: no model is started here.

    plan.py check                     docs/factory/backlog.json is valid (gate g0, beside `run.py types check`)
    plan.py next --repo OWNER/NAME    which item is next, and what would be filed (dry run: writes nothing)
    plan.py next --repo ... --file    file that one issue and label it (factory-plan.yml)

docs/factory/backlog.json is the list a person reviews: each item is one small feature with its source in the gap
register, the build plan, the dashboard spec or an ADR, what to build, the acceptance points, the files it may touch
and the device API it reads. Merging an item as `ready` is the decision to build it. The file is a protected path,
so no factory run can add to it or change it.

`check` refuses an item whose source is not in the tree, whose type is unknown, whose files lie outside the type's
scope or under a protected path, whose API the kernel does not serve in the shipping image (the route and every key
are looked up in the kernel source), a duplicate id, and a dependency that is unknown, on hold or in a circle.

`next` reads each item's issues from GitHub. An item's issue is one the workflow token wrote whose text BEGINS with
the item's marker, so nobody can hold back or fake an item by writing the marker. Its state:

    done      a pull request of this repository on a proposal branch for that issue (factory/<type>-<issue>-...) was
              merged; or the issue was closed as completed and a merged pull request of this repository names it
    open      the issue is open and nothing was merged for it
    declined  the issue was closed any other way: the item is never filed again (change the backlog to ask again)
    none      never filed

The next item is the first `ready` one, in the order of the file, that is `none` and whose `after` items are all
done. At most ONE feature is in flight: an item in state `open`, or an open pull request on a proposal branch of a
feature type, stops the planner. A run that ended without a pull request therefore holds the queue until a person
looks at its issue.

With `--file` it also closes the open issue of a feature whose proposal was merged: the proposal says `Refs #N`, so
GitHub leaves the issue open. That changes no item's state (`done` before and after), and a failure holds nothing up.

Before it files, the planner asks run.py's `claim` the question the label event will ask (kill switch, readiness,
monthly and daily caps, concurrency, overlap, a gate that is red on the default branch): an issue whose run would be
refused at once is not filed, and tomorrow's run asks again.

It files only when the repository variable FACTORY_FEATURES is exactly `on`. The issue is written with the workflow
token. The label is set with AUTOFIX_TOKEN (FACTORY_LABEL_TOKEN here), because an event made with the workflow token
starts no workflow; the claim then checks that this token's owner may write. Any answer that cannot be read files
nothing and exits 1.
"""
import argparse
import json
import os
import re
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run  # noqa: E402

BACKLOG = "docs/factory/backlog.json"
FEATURE_TYPES = ("mc-ui-feature",)
SWITCH_VAR = "FACTORY_FEATURES"
LABEL_TOKEN_VAR = "FACTORY_LABEL_TOKEN"
HTTP_RS = "os/kernel/kernel/src/http.rs"
SHIPPING = "tools/ci/shipping-features.txt"
# Where an item may come from: the gap registers, the build plan, the dashboard spec, the ADRs, and the gap
# analyses of the UX discovery documents.
SOURCE_RX = re.compile(r"docs/(?:design/heqk-parity-gaps|roadmap/BuildPlan|architecture/MissionControl|"
                       r"factory/gaps-and-build-plan-\d{4}-\d{2}|adr/\d{4}-[a-z0-9-]+|"
                       r"ux-discovery/\d{4}-\d{2}-\d{2}-[a-z0-9-]+)\.md")
ID_RX = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
MARKER = "<!-- factory-backlog {} -->"
MARKER_RX = re.compile(r"<!-- factory-backlog ([a-z0-9-]{1,60}) -->")
READY_KEYS = {"id", "state", "type", "title", "source", "after", "build", "accept", "paths", "api"}
HOLD_KEYS = {"id", "state", "title", "source", "owner", "reason"}
ISSUES_JQ = ('.[] | select(.pull_request == null) | select((.body // "") | startswith("<!-- factory-backlog ")) | '
             '{number, state, reason: .state_reason, login: .user.login, head: .body[0:120]}')
TIMELINE_JQ = ('.[] | select(.event == "cross-referenced") | .source.issue | '
               'select(.pull_request.merged_at != null) | {number, repo: .repository.full_name}')
EXIT_ERROR = 1


# ---------------------------------------------------------------- the backlog file
def _text_problem(v, cap: int) -> str:
    if not isinstance(v, str) or not v.strip():
        return "must be a sentence"
    if len(v) > cap:
        return f"is longer than {cap} characters"
    if not re.fullmatch(r"[\x20-\x7e]*", v):
        return "must be printable ASCII on one line"
    return "may not hold `<!--`, `@` or a code fence" if re.search(r"<!--|@|```", v) else ""


def ref_exists(text: str, ref: str) -> bool:
    """`ref` starts a heading of the document, or is the first cell of a table row (bold and code marks aside)."""
    for ln in text.splitlines():
        h = re.match(r"#{1,6}\s+(.*)", ln)
        if h and h.group(1).startswith(ref):
            return True
        c = re.match(r"\s*\|([^|]*)\|", ln)
        if c and re.sub(r"[*`]", "", c.group(1)).strip() == ref:
            return True
    return False


def shipping_features(text: str) -> set:
    return {f.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#") for f in ln.split(",")}


def api_problems(api, read, image=SHIPPING) -> list:
    """The device serves this in the image whose features `image` lists: the route is in the kernel's request table, not behind a
    feature that image lacks, and the named kernel file writes every key."""
    if not isinstance(api, list) or not api:
        return ["`api` must name the device API the feature reads"]
    out = []
    for a in api:
        if not isinstance(a, dict) or set(a) != {"path", "file", "keys"} or not isinstance(a["keys"], list) or not a["keys"] \
                or not all(isinstance(k, str) and re.fullmatch(r"[a-z0-9_]+", k) for k in a["keys"]) \
                or not re.fullmatch(r"/api/[a-z0-9/-]+", str(a["path"])) \
                or not re.fullmatch(r"os/kernel/kernel/src/[a-z0-9_/]+\.rs", str(a["file"])):
            out.append("an `api` entry must be {path: /api/..., file: os/kernel/kernel/src/*.rs, keys: [...]}")
            continue
        routes = re.findall(r'(?:#\[cfg\(feature = "([^"]+)"\)\]\s*)?"' + re.escape(a["path"]) + '"', read(HTTP_RS) or "")
        if not routes:
            out.append(f"{HTTP_RS} serves no {a['path']}")
        elif all(f and f not in shipping_features(read(image) or "") for f in routes):
            out.append(f"{a['path']} is only in builds with the feature {routes[0]!r}, which {image} does not list")
        src = read(a["file"])
        if src is None:
            out.append(f"{a['file']} does not exist")
        else:
            out += [f"{a['file']} writes no key {k!r}" for k in a["keys"] if f'\\"{k}\\":' not in src
                    and f'(out, "{k}",' not in src]
    return out


def item_problems(it, types: dict, protected: list, read, is_dir) -> list:
    """Pure but for `read(path)` (a file of the tree, or None) and `is_dir(path)`. Why this item is not valid."""
    if not isinstance(it, dict) or it.get("state") not in ("ready", "hold"):
        return ["`state` must be ready or hold"]
    want = READY_KEYS if it["state"] == "ready" else HOLD_KEYS
    if set(it) != want:
        return [f"a {it['state']} item has exactly the keys {', '.join(sorted(want))}"]
    out = []
    if not isinstance(it["id"], str) or not ID_RX.fullmatch(it["id"]) or len(it["id"]) > 60:
        out.append("`id` must be lower-case words joined by hyphens, at most 60 characters")
    caps = {"title": 100} | ({"build": 1500} if it["state"] == "ready" else {"owner": 60, "reason": 400})
    out += [f"`{k}` {p}" for k, cap in caps.items() if (p := _text_problem(it[k], cap))]
    s = it["source"]
    if not isinstance(s, dict) or set(s) != {"file", "ref"} or not all(isinstance(v, str) and v for v in s.values()):
        out.append("`source` must be {file, ref}")
    elif not SOURCE_RX.fullmatch(s["file"]):
        out.append(f"`source.file` {s['file']} is not a gap register, the build plan, the dashboard spec or an ADR")
    elif (text := read(s["file"])) is None:
        out.append(f"`source.file` {s['file']} does not exist")
    elif not ref_exists(text, s["ref"]):
        out.append(f"{s['file']} has no heading or table row {s['ref']!r}")
    if it["state"] == "hold":
        return out
    if not isinstance(it["accept"], list) or not 2 <= len(it["accept"]) <= 8:
        out.append("`accept` must hold 2 to 8 acceptance points")
    else:
        out += [f"an acceptance point {p}" for a in it["accept"] if (p := _text_problem(a, 300))]
    if not isinstance(it["after"], list) or not all(isinstance(a, str) for a in it["after"]):
        out.append("`after` must be a list of ids")
    out += api_problems(it["api"], read)
    t = types.get(it["type"]) if it["type"] in FEATURE_TYPES else None
    if t is None:
        return out + [f"`type` {it['type']!r} is not a feature type ({', '.join(FEATURE_TYPES)})"]
    if not isinstance(it["paths"], list) or not it["paths"] or not all(isinstance(p, str) for p in it["paths"]):
        return out + ["`paths` must name the files the feature touches"]
    if len(it["paths"]) > t["limits"]["max_files"] or len(set(it["paths"])) != len(it["paths"]):
        out.append(f"`paths` must name each file once, at most {t['limits']['max_files']} (type {t['name']})")
    for p in it["paths"]:
        if not re.fullmatch(r"[A-Za-z0-9._/-]+", p) or any(sg in ("", ".", "..") for sg in p.split("/")):
            out.append(f"`paths`: {p!r} is not a repository path")
        elif not run.in_scope(p, t):
            out.append(f"`paths`: {p} is outside the scope of type {t['name']}")
        elif any(p == g or run.glob_match(p, run._as_glob(g)) for g in protected):
            out.append(f"`paths`: {p} is a protected path")
        elif read(p) is None and not is_dir(os.path.dirname(p)):
            out.append(f"`paths`: {p} would be a new file in a directory that does not exist")
    return out


def backlog_problems(doc, types: dict, protected: list, read, is_dir) -> list:
    if not isinstance(doc, dict) or set(doc) != {"schema", "items"} or doc["schema"] != 1 or not isinstance(doc["items"], list):
        return ["the file must be {schema: 1, items: [...]}"]
    out, by_id = [], {}
    for n, it in enumerate(doc["items"]):
        name = it.get("id") if isinstance(it, dict) and isinstance(it.get("id"), str) else f"item {n + 1}"
        out += [f"{name}: {p}" for p in item_problems(it, types, protected, read, is_dir)]
        if name in by_id:
            out.append(f"{name}: the id is used twice")
        by_id[name] = it
    if out:
        return out
    for name, it in by_id.items():
        for a in it.get("after", []):
            if a not in by_id:
                out.append(f"{name}: `after` names {a!r}, which is not in the backlog")
            elif by_id[a]["state"] == "hold":
                out.append(f"{name}: is ready but waits for {a}, which is on hold")
        if it["state"] == "ready" and len(issue_body(it, 10 ** 9)) > run.BODY_CAP:
            out.append(f"{name}: its issue text is longer than the {run.BODY_CAP} characters the agent is shown")
    if out:
        return out
    left = {n: set(i.get("after", [])) for n, i in by_id.items()}
    while free := [n for n, a in left.items() if not a]:
        for n in free:
            del left[n]
        for a in left.values():
            a.difference_update(free)
    return [f"{', '.join(sorted(left))}: `after` goes in a circle"] if left else []


def read_tree(path: str, root: str = run.ROOT):
    """A file of the tree, or None."""
    try:
        with open(os.path.join(root, path), encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


def load(root: str = run.ROOT) -> tuple:
    """(the backlog document, its problems)."""
    def read(path):
        return read_tree(path, root)
    try:
        doc = json.loads(read(BACKLOG) or "")
    except ValueError as e:
        return None, [f"{BACKLOG} is not JSON: {e}"]
    return doc, backlog_problems(doc, run.check_types()[0], run.load_protected(), read,
                                 lambda d: os.path.isdir(os.path.join(root, d)))


# ---------------------------------------------------------------- the issue
def issue_title(it: dict) -> str:
    return f"feature: {it['title']}"


def issue_body(it: dict, max_lines: int) -> str:
    """The issue text, from the item only: the marker first (the only place it counts)."""
    out = [MARKER.format(it["id"]),
           f"**Backlog item `{it['id']}`**, filed by `tools/factory/plan.py` from `{BACKLOG}` (ADR 0084 A4). No model "
           "wrote this. A person approved the item by merging it as `ready`.", "",
           f"Source: `{it['source']['file']}`, \"{it['source']['ref']}\".", "",
           "**What to build.** " + it["build"], "", "**It is done when:**", ""]
    out += [f"- {a}" for a in it["accept"]]
    out += ["", "**Device API it reads** (check the keys in the kernel source before you use them):", ""]
    out += [f"- `GET {a['path']}`, written by `{a['file']}`: " + ", ".join(f"`{k}`" for k in a["keys"]) for a in it["api"]]
    out += ["", f"**Files it should touch** (at most {max_lines} changed lines in all; a file that does not exist yet is new):", ""]
    out += [f"- `{p}`" for p in it["paths"]]
    return "\n".join(out + ["", "The pull request opens as a draft: a person looks at the screen and decides.", ""])


# ---------------------------------------------------------------- GitHub, read only
def item_issues(repo: str, gh_fn) -> dict:
    """{item id: [issue, ...]}: the issues the workflow token wrote that begin with a backlog marker."""
    out = {}
    for d in run.json_stream(gh_fn("api", "--paginate", f"repos/{repo}/issues?state=all&creator={run.BOT_LOGIN.replace('[', '%5B').replace(']', '%5D')}&per_page=100",
                                   "-q", ISSUES_JQ)):
        if not isinstance(d, dict) or type(d.get("number")) is not int or d.get("state") not in ("open", "closed") \
                or not isinstance(d.get("head"), str):
            raise ValueError("the issue list is not in the expected shape")
        m = MARKER_RX.match(d["head"])
        if m and d.get("login") == run.BOT_LOGIN:
            out.setdefault(m.group(1), []).append(d)
    return out


def merged_for(repo: str, issue: dict, gh_fn) -> int:
    """The merged pull request that finished `issue`, or 0 (see the module text: a draft proposal says `Refs #N`, so
    merging it does not close the issue, and the issue's own state cannot answer this)."""
    done = 0
    for d in run.json_stream(gh_fn("api", "--paginate", f"repos/{repo}/issues/{issue['number']}/timeline?per_page=100",
                                   "-q", TIMELINE_JQ)):
        if not isinstance(d, dict) or type(d.get("number")) is not int:
            raise ValueError("the issue timeline is not in the expected shape")
        if d.get("repo") != repo:
            continue
        pr = json.loads(gh_fn("api", f"repos/{repo}/pulls/{d['number']}"))
        m = run.PROPOSAL_BRANCH_RX.fullmatch(str((pr.get("head") or {}).get("ref")))
        own = ((pr.get("head") or {}).get("repo") or {}).get("full_name") == repo
        if m and own and int(m.group(2)) == issue["number"]:
            return d["number"]
        if issue["state"] == "closed" and issue.get("reason") == "completed":
            done = done or d["number"]
    return done


def states(repo: str, items: list, gh_fn, open_now: dict = None) -> dict:
    """{item id: (state, issue number, pull request number)}, for the items of the backlog. `open_now`, if given,
    is filled with {item id: [numbers of its open issues]}."""
    issues, out = item_issues(repo, gh_fn), {}
    for it in items:
        if open_now is not None:
            open_now[it["id"]] = [i["number"] for i in issues.get(it["id"], []) if i["state"] == "open"]
        best = ("none", 0, 0)
        for i in issues.get(it["id"], []):
            pr = merged_for(repo, i, gh_fn)
            st = "done" if pr else "open" if i["state"] == "open" else "declined"
            if ("none", "declined", "open", "done").index(st) > ("none", "declined", "open", "done").index(best[0]):
                best = (st, i["number"], pr)
        out[it["id"]] = best
    return out


def choose(items: list, st: dict, heads: list) -> tuple:
    """Pure. (the item to file or None, why not)."""
    for it in items:
        if st[it["id"]][0] == "open":
            return None, f"{it['id']} is in flight (issue #{st[it['id']][1]}); one feature at a time"
    for n, ref in heads:
        m = run.PROPOSAL_BRANCH_RX.fullmatch(ref)
        if m and m.group(1) in FEATURE_TYPES:
            return None, f"a feature proposal is open (pull request #{n}); one feature at a time"
    for it in items:
        if it["state"] == "ready" and st[it["id"]][0] == "none" and all(st[a][0] == "done" for a in it["after"]):
            return it, ""
    return None, "no ready item is left whose dependencies are done"


def would_refuse(repo: str, it: dict, body: str, label: str, login: str, env: dict, gh_fn, branch: str = "main") -> str:
    """Why factory.yml's claim would refuse this issue the moment it is labelled ("" = it would start). The issue has
    no number yet, so its comments (an earlier run that hit its limits) are answered as none."""
    def ask(*args):
        return "" if any("/issues/0/comments" in str(a) for a in args) else gh_fn(*args)
    event = {"label": {"name": label}, "sender": {"login": login}, "repository": {"default_branch": branch},
             "issue": {"number": 0, "state": "open", "title": issue_title(it), "body": body}}
    res = run.claim(event, repo, env.get("FACTORY_MAX_RUNS_PER_MONTH") or "", ask, env=env,
                    usd_raw=env.get("FACTORY_MAX_USD_PER_MONTH") or "")
    return "" if res["proceed"] == "true" else res["reason"] or "the claim does not know this label"


# ---------------------------------------------------------------- the planner
def close_built(repo: str, st: dict, open_now: dict, gh_fn, say) -> None:
    """Close the open issue of each item that is done. The issue is the workflow token's own, so is the token."""
    for id_, (state, number, pr) in st.items():
        if state != "done" or number not in open_now.get(id_, ()):
            continue
        try:
            gh_fn("issue", "close", str(number), "--repo", repo, "--reason", "completed", "--comment", f"Built in #{pr}, merged.")
            say(f"closed #{number}: {id_} was built in #{pr}")
        except Exception as e:  # noqa: BLE001  (the next run tries again)
            say(f"#{number} could not be closed: {run.public(str(e), 200)}")


def gh_with(token: str):
    """run.gh, with another token (the label's)."""
    return lambda *args: run.gh(*args, token=token)


def open_issue(repo: str, it: dict, body_file: str, gh_fn, say) -> str:
    """The new issue's address. GitHub sometimes answers "502" to a request that it did carry out, so look for the issue
    before asking again: two for one item would be two features, and one without a label would block the queue."""
    for wait in (*run.GH_WAITS, None):
        try:
            return gh_fn("issue", "create", "--repo", repo, "--title", issue_title(it), "--body-file", body_file).strip()
        except RuntimeError as e:
            if wait is None or not run.GH_DOWN_RX.search(str(e)):
                raise
            say(f"GitHub did not answer: {run.public(str(e), 200)}. Looking again in {wait} s")
        time.sleep(wait)
        state, number, _ = states(repo, [it], gh_fn)[it["id"]]
        if state == "open":
            return f"https://github.com/{repo}/issues/{number}"
    raise AssertionError("not reached")


def plan(repo: str, doc: dict, env: dict, file: bool, gh_fn=None, label_gh=None, say=print) -> int:
    gh_fn = gh_fn or run.gh
    if not run.REPO_RX.match(repo or ""):
        raise ValueError("the repository name could not be read")
    off = run.kill_switch(env)
    if off:
        say(f"nothing filed: {off}")
        return 0
    if file and str(env.get(SWITCH_VAR) or "").strip() != "on":
        say(f"{SWITCH_VAR} is not `on`: this is a dry run")
        file = False
    token = env.get(LABEL_TOKEN_VAR) or ""
    if file and not token:
        say("nothing filed: AUTOFIX_TOKEN is not set, so the label could not start a run")
        return EXIT_ERROR
    items = doc["items"]
    open_now = {}
    st = states(repo, items, gh_fn, open_now)
    for it in items:
        s, n, pr = st[it["id"]]
        extra = {"done": f" (pull request #{pr})", "open": f" (issue #{n})", "declined": f" (issue #{n})"}.get(s, "")
        say(f"  {it['state']:5} {'on hold: ' + it['owner'] if it['state'] == 'hold' else s + extra:30} {it['id']}")
    if file:
        close_built(repo, st, open_now, gh_fn, say)
    it, why = choose(items, st, run.open_heads(repo, gh_fn))
    if it is None:
        say(f"nothing to file: {why}")
        return 0
    t = run.load_type(it["type"])
    body = issue_body(it, t["limits"]["max_lines"])
    label_gh = label_gh or (gh_with(token) if token else None if file else gh_fn)
    refusal = would_refuse(repo, it, body, t["label"], json.loads(label_gh("api", "user"))["login"], env, gh_fn)
    say(f"next: {it['id']} ({t['label']})")
    if refusal:
        say(f"not filed: a run would be refused now: {run.public(refusal, 400)}")
        return 0
    if not file:
        say(f"would file (dry run):\n\n{issue_title(it)}\n\n{body}")
        return 0
    label_gh("api", f"repos/{repo}/labels/{t['label']}")   # a missing label must stop here, not after the issue
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as tf:
        tf.write(body)
    try:
        url = open_issue(repo, it, tf.name, gh_fn, say)
    finally:
        os.unlink(tf.name)
    m = re.fullmatch(r"https://github\.com/" + re.escape(repo) + r"/issues/(\d+)", url)
    if not m:
        raise ValueError(f"the new issue's address could not be read: {run.public(url, 200)}")
    say(f"filed {url}")
    try:
        label_gh("issue", "edit", m.group(1), "--repo", repo, "--add-label", t["label"])
    except Exception as e:  # noqa: BLE001
        say(f"the label could not be set, so no run started: {run.public(str(e), 200)}. "
            f"Add `{t['label']}` to #{m.group(1)} by hand, or close it as not planned")
        return EXIT_ERROR
    say(f"labelled #{m.group(1)} {t['label']}: factory.yml takes it from here")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    n = sub.add_parser("next")
    n.add_argument("--repo", required=True)
    n.add_argument("--file", action="store_true", help=f"file it (only when {SWITCH_VAR} is `on`)")
    a = ap.parse_args(argv)
    doc, bad = load()
    for b in bad:
        print(f"FAIL: {b}")
    if a.cmd == "check" or bad:
        ready = sum(1 for i in (doc or {}).get("items", []) if isinstance(i, dict) and i.get("state") == "ready") if isinstance(doc, dict) else 0
        print(f"factory backlog: {ready} ready item(s), {len(bad)} problem(s)")
        return EXIT_ERROR if bad else 0
    try:
        return plan(a.repo, doc, dict(os.environ), a.file)
    except Exception as e:  # noqa: BLE001  (fail closed: nothing is filed on an answer that cannot be read)
        print(f"ERROR: {run.public(str(e), 300)}; nothing more was done")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
