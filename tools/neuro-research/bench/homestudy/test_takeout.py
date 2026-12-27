# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Tests of takeout.py with the real runner, on made-up traffic. Usage: python3 -I test_takeout.py <folder with the five programs>"""
import os, re, signal, subprocess, sys, tempfile, time

HERE, BIN = os.path.dirname(os.path.abspath(__file__)), os.path.abspath(sys.argv[1])
src = open(HERE + "/test_homestudy.py").read()
exec(src[:src.index("\nFIVE = {")])  # the made-up network and its helpers
fails = 0


def read(d): return {f: open(f"{d}/{f}").read() for f in ("list", "out/start.tsv", "out/health.tsv", "out/closed/counts.tsv", "out/closed/questions.tsv")}
def take(d, n): return subprocess.run([sys.executable, "-I", HERE + "/takeout.py", d + "/list", d + "/out", str(n)], capture_output=True, text=True)
def score(d): return subprocess.run([sys.executable, "-I", HERE + "/score.py", d + "/out"], capture_output=True, text=True)
def start(d, *opt): return subprocess.Popen([BIN + "/homestudy", "run", d + "/list", BIN, d + "/out", *opt, "--", "sh", "-c", f"[ -e {d}/STOP ] || {{ cat {d}/{{n}}.pcap; exec sleep 60; }}"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
def of(text, n): return [l for l in text.splitlines() if (r := l.split("\t")) and (r[0] in "CV" and r[3:4] == [str(n)] or r[0] == "A" and r[4:5] == [str(n)] or f"device={n}" in r)]


# a study is stopped cleanly: the stop file, then the end of the capture
d = tempfile.mkdtemp()
x = all_five(13); x.f += all_five(1 + 13, DAY0 + 1200).f + all_five(11, DAY0 + 2400).f; x.upload(13, 52, six=True)
x.save(d + "/1.pcap"); open(d + "/list", "w").write(LIST)
p = start(d, "--without-loss-figure"); time.sleep(5)
busy = take(d, 13)
ok("refused while the runner runs, nothing changed", busy.returncode == 1 and "still running" in busy.stderr and open(d + "/list").read() == LIST, busy.stderr)
open(d + "/STOP", "w").close()
subprocess.run(["pkill", "-INT", "-g", str(p.pid), "-x", "sleep"]); so, se = p.communicate(timeout=60)
h = open(d + "/out/health.tsv").read()
ok("a clean stop writes the day so far and leaves no cut segment", "gave nothing" in se and h.count("B\t") == h.count("H\t") == 1, (se, h))

old = read(d)
b = tempfile.mkdtemp(); subprocess.run(["cp", "-R", d + "/", b])  # the same folder, for the later tests
ok("before: the device has rows of every kind", all(any(l[0] == k for l in of(old["out/closed/counts.tsv"], 13)) for k in "CAV") and len(of(old["out/closed/questions.tsv"], 13)) == 5, of(old["out/closed/counts.tsv"], 13))
t = take(d, 13); new = read(d)
ok("after: no row of it is left in any file", t.returncode == 0 and not any(of(new[f], 13) for f in new) and "device 13 " not in new["list"] and "\n13\t" not in new["out/start.tsv"], (t.stderr, new))
ok("its address is gone from the list", DEV[13][1] not in new["list"] and DEV[13][2] not in new["list"])
want = {f: "".join(l + "\n" for l in old[f].splitlines() if l not in of(old[f], 13) and not l.startswith("device 13 ") and not (f.endswith("start.tsv") and l.startswith("13\t"))) for f in old}
ok("every other row is unchanged, and so are the totals of the home", new == want, [f for f in new if new[f] != want[f]])
ok("the files stay for the owner only, nothing is left over", all(os.stat(os.path.join(a, f)).st_mode & 0o077 == 0 for a, _, c in os.walk(d + "/out") for f in c) and not [f for _, _, c in os.walk(d) for f in c if f.endswith(".new")])
ok("the count of devices taken out is kept, without a number", open(d + "/out/taken-out.tsv").read() == "one device taken out\n")
s = score(d); s0 = score(b)
ok("the scorer runs, without the device", s.returncode == 0 and "devices 2;" in s.stdout and "devices 3;" in s0.stdout, (s.stdout[:200], s.stderr))
r = take(d, 13)
ok("a second time there is nothing to do", r.returncode == 1 and "nothing was there" in r.stderr and read(d) == new, r.stderr)

os.remove(d + "/STOP"); all_five(14, DAY0 + 86400 + 60).save(d + "/2.pcap")
r = subprocess.run([BIN + "/homestudy", "run", d + "/list", BIN, d + "/out", "--segments", "1", "--resume", "--without-loss-figure", "--", "cat", d + "/2.pcap"], capture_output=True, text=True)
ok("the study goes on without it", r.returncode == 0 and "day=2" in open(d + "/out/health.tsv").read() and not of(open(d + "/out/closed/counts.tsv").read(), 13) and score(d).returncode == 0, r.stderr)
open(d + "/list", "w").write(LIST)
r = subprocess.run([BIN + "/homestudy", "run", d + "/list", BIN, d + "/out", "--segments", "1", "--resume", "--without-loss-figure", "--", "cat", d + "/2.pcap"], capture_output=True, text=True)
ok("the runner refuses the old list that still names it", r.returncode == 1 and "new device" in r.stderr, r.stderr)

# 1 is not 13, and an unfinished row could be anyone's
c = tempfile.mkdtemp(); subprocess.run(["cp", "-R", b + "/", c])
r = take(c, 1); ok("device 1 is not device 11 or 13", r.returncode == 1 and read(c) == old, r.stderr)
with open(c + "/out/closed/counts.tsv", "a") as f: f.write("C\t1\t2\t1")
with open(c + "/out/closed/questions.tsv", "a") as f: f.write("Q\tday=1\trule=117\tdevice=1")
r = take(c, 13); z = read(c)
ok("an unfinished row goes too", r.returncode == 0 and z["out/closed/counts.tsv"] == new["out/closed/counts.tsv"] and z["out/closed/questions.tsv"] == new["out/closed/questions.tsv"], z)
# a power cut in the middle of taking out: some files new, some old
for done in (("list",), ("list", "out/closed/counts.tsv"), ("list", "out/closed/counts.tsv", "out/closed/questions.tsv")):
    e = tempfile.mkdtemp(); subprocess.run(["cp", "-R", b + "/", e])
    for f in done: open(f"{e}/{f}", "w").write(new[f])
    r = take(e, 13)
    ok(f"cut after {len(done)} of 4 files: run again, same result", r.returncode == 0 and read(e) == new and open(e + "/out/taken-out.tsv").read().count("\n") == 1, r.stderr)
for n in DEV: take(b, n)
s = score(b)
ok("everyone taken out: the scorer still runs and gives no verdict", s.returncode == 0 and "devices 0;" in s.stdout and s.stdout.count("NO VERDICT") == 5 and open(b + "/out/taken-out.tsv").read().count("\n") == len(DEV), (s.stdout[:300], s.stderr))
bad = [take(b, z).returncode for z in ("0", "201", "x", "-1")] + [take(b + "/no", 13).returncode]
ok("wrong numbers and folders are refused", bad == [1] * 5, bad)
print("PASS" if not fails else f"{fails} FAILED")
sys.exit(fails > 0)
