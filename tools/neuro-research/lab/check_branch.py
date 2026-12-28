#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Check a kernel branch against the lab's attacks: builds the branch's own replay kernel in a throwaway checkout, replays every corpus
through it (tools/detbench/run.sh of that branch) and prints which alerts changed against the kept reports of an earlier kernel.

Usage: check_branch.py REF FOLDER [--keep]   FOLDER holds <name>.img and, if there is one, <name>.md: the report to compare with.
                                             Reports of this run go to FOLDER/<commit>/. --keep leaves the checkout in place
       check_branch.py diff OLD.md NEW.md    only the comparison
       check_branch.py --selftest
A corpus named gap* is also judged by gap_cases.py. Exit 1 if a replay fails, an alert disappears, ordinary traffic (the first label) gets a new
alert, or a gap case is wrong. A new alert on an attack is printed, not judged. Three replays at a time. Needs qemu-system-aarch64 and the pinned nightly."""
import concurrent.futures, glob, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def alerts(text):
    """{(pass, rule, label): count} and the first label of the report"""
    out, labels, way = {}, [], "direct"
    for l in text.splitlines():
        if l.startswith("## AP-path"): way = "router"
        if not l.startswith("|"): continue
        c = [x.strip() for x in l.strip().strip("|").split("|")]
        if c[0] == "rule": labels = c[1:] if len(c) > 1 and c[1] != "class" else []      # the table of dropped frames is another one
        m = re.match(r"(\d+) ", c[0])
        if m and labels and len(c) == len(labels) + 1:
            out.update({(way, int(m[1]), a): int(n) for a, n in zip(labels, c[1:]) if n != "0"})
    first = re.search(r"\*\*False positives on `([^`]*)`", text)
    return out, first[1] if first else ""


def compare(old, new):
    """lines to print, and whether something got worse"""
    (a, _), (b, first), lines, worse = alerts(old), alerts(new), [], False
    for k in sorted(set(a) | set(b)):
        x, y = a.get(k, 0), b.get(k, 0)
        if x == y: continue
        bad = y == 0 or (k[2] == first and y > x); worse |= bad
        lines.append(f"{'WORSE' if bad else 'new  ' if x == 0 else 'count'}  {k[0]:6} rule {k[1]:<5} {k[2]:16} {x} -> {y}")
    return lines, worse


def selftest():
    t = lambda n, extra="": "| rule | benign | scan |\n|---|---|---|\n| 113 Port scan | %s | %s |\n%s**False positives on `benign`:** 0\n| rule | class | benign | scan |\n| drop:113 | 6 | 0 | 9 |\n## AP-path pass\n| rule | benign | scan |\n| 113 Port scan | 0 | 1 |\n" % (*n, extra)
    assert alerts(t((0, 2)))[0] == {("direct", 113, "scan"): 2, ("router", 113, "scan"): 1} and alerts(t((0, 2)))[1] == "benign"
    assert compare(t((0, 2)), t((0, 2))) == ([], False) and compare(t((0, 2)), t((0, 3)))[1] is False
    assert compare(t((0, 2)), t((0, 0)))[1] and compare(t((0, 2)), t((1, 2)))[1]                      # an alert is gone; ordinary traffic alerts
    l, w = compare(t((0, 2)), t((0, 2), "| 117 Lateral | 0 | 1 |\n")); assert not w and l[0].startswith("new")
    print("PASS")


def main(ref, folder, keep):
    folder = os.path.abspath(folder); git = ["git", "-C", HERE]
    commit = subprocess.run(git + ["rev-parse", "--short=9", ref + "^{commit}"], check=True, capture_output=True, text=True).stdout.strip()
    cache = os.path.expanduser("~/.cache/heqk-check"); tree = cache + "/tree"; out = f"{folder}/{commit}"; os.makedirs(out, exist_ok=True)
    chain = glob.glob(os.path.expanduser("~/.rustup/toolchains/nightly-*/bin"))
    env = dict(os.environ, PATH=":".join(sorted(chain, reverse=True)[:1] + [os.environ["PATH"]]))
    if os.path.exists(tree): sys.exit(f"{tree} exists: another check runs, or one was kept. Remove it with: git worktree remove --force {tree}")
    os.makedirs(cache + "/target", exist_ok=True)
    subprocess.run(git + ["worktree", "add", "-q", "--detach", tree, commit], check=True)
    os.symlink(cache + "/target", tree + "/os/kernel/target")                     # same path and same build folder each time: only changes are rebuilt
    bad = False
    try:
        run = tree + "/tools/detbench/run.sh"
        def one(img):
            n = os.path.basename(img)[:-4]; p = subprocess.run(["bash", run, img, f"{out}/{n}.md"], env=env, capture_output=True, text=True); return n, p.returncode, p.stdout + p.stderr
        imgs = sorted(glob.glob(folder + "/*.img"), key=os.path.getsize)
        if not imgs: sys.exit("no corpus in " + folder)
        with concurrent.futures.ThreadPoolExecutor(3) as ex:
            done = [one(imgs[0])] + list(ex.map(one, imgs[1:]))                    # the first one builds the kernel
        for n, rc, text in done:
            print(f"== {n}" + ("" if rc == 0 else f": replay failed ({rc})\n" + text[-1500:]))
            if rc: bad = True; continue
            if os.path.exists(f"{folder}/{n}.md"):
                lines, worse = compare(open(f"{folder}/{n}.md").read(), open(f"{out}/{n}.md").read()); bad |= worse
                print("\n".join(lines) or "no alert changed")
            else: print("nothing to compare with")
            if n.startswith("gap"):
                p = subprocess.run([sys.executable, HERE + "/gap_cases.py", "check", f"{out}/{n}.md"], capture_output=True, text=True); t = p.stdout.splitlines()
                print("\n".join(l for l in t if "WRONG" in l or l == t[-1])); bad |= any("WRONG" in l for l in t)
    finally:
        if keep: print("checkout:", tree)
        else: subprocess.run(git + ["worktree", "remove", "--force", tree])
    print(f"{commit}: " + ("look at the lines above" if bad else "nothing got worse")); return bad


if __name__ == "__main__":
    a = sys.argv[1:]
    if a == ["--selftest"]: selftest()
    elif a[:1] == ["diff"] and len(a) == 3: l, w = compare(open(a[1]).read(), open(a[2]).read()); print("\n".join(l) or "no alert changed"); sys.exit(w)
    elif len(a) - ("--keep" in a) == 2: sys.exit(main(*[x for x in a if x != "--keep"], "--keep" in a))
    else: sys.exit(__doc__)
