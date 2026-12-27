# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 116 section 4: takes one device out of the study and deletes what was written about it. The runner must be stopped first.
Usage: python3 -I takeout.py <device list> <output folder of homestudy run> <device number>

Goes: the device's line in the list, its rows in counts.tsv (C, A, V), questions.tsv and start.tsv, and any unfinished row, which could be its own.
Stays: T and X rows and health.tsv. They are totals of the whole home, hold no device number and cannot be split.
After it, the runner refuses a list that names the device again."""
import os, subprocess, sys


def keep_count(r, n):
    if r[0] == "C": return len(r) == 14 and r[13] in ("v6=placed", "v6=not_measured") and r[3] != n
    if r[0] == "A": return len(r) == 6 and r[5].isdigit() and r[4] != n
    if r[0] == "V": return len(r) == 5 and r[4][:-1] == "also_without_ipv6=" and r[3] != n
    return r[0] in ("T", "X")


def rewrite(path, keep):
    """Whole or not at all: a power cut leaves the old file or the new one, and the program can be run again."""
    if not os.path.exists(path): return 0
    old = open(path).read()
    lines = [l for l in old.split("\n") if l]
    new = [l for l in lines if keep(l)]
    fd = os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("".join(l + "\n" for l in new))
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".new", path)
    d = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    os.fsync(d)
    os.close(d)
    return len(lines) - len(new)


def main(lst, out, n):
    if not n.isdigit() or not 1 <= int(n) <= 200: sys.exit("STOP: a device number from 1 to 200")
    n = str(int(n))
    if not os.path.isdir(out + "/closed") or not os.path.isfile(lst): sys.exit("STOP: the list or the study folder is not there")
    if subprocess.run(["pgrep", "-x", "homestudy"], capture_output=True).returncode != 1: sys.exit("STOP: the runner is still running, or that cannot be seen; stop it first")
    mine = lambda l: l.split()[:2] == ["device", n] or l.split()[:1] == ["device"] and l.split()[1:2] and l.split()[1].isdigit() and int(l.split()[1]) == int(n)
    done = [rewrite(lst, lambda l: not mine(l)),
            rewrite(out + "/closed/counts.tsv", lambda l: keep_count(l.split("\t"), n)),
            rewrite(out + "/closed/questions.tsv", lambda l: l.count("\t") == 8 and f"\tdevice={n}\t" not in l)]
    first = [True]  # the first line of start.tsv is the study's own: first day, days agreed, time zone
    done.append(rewrite(out + "/start.tsv", lambda l: first.pop() if first else l.split("\t")[0] != n))
    if not any(done): sys.exit("nothing was there for this device")
    # how many were taken out, without saying which: the result has to name the count
    if done[3]:
        with open(os.open(out + "/taken-out.tsv", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "w") as f: f.write("one device taken out\n")
    print(f"taken out: {done[0]} line of the list, {done[1]} rows of counts, {done[2]} questions, {done[3]} line of the start file")


if __name__ == "__main__":
    if len(sys.argv) != 4: sys.exit(__doc__)
    main(*sys.argv[1:])
