# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Host checks of the doc 116 runner, on Linux, in a THROWAWAY machine only: changes kernel.core_pattern and adds swap, then puts both back.
NEVER on the machine of the study. Usage, as a user with sudo: python3 -I test_linux.py <folder with the Linux programs> --throwaway"""
import os, resource, signal, struct, subprocess, sys, tempfile, time

if sys.argv[2:] != ["--throwaway"]: sys.exit("STOP: this changes how the machine handles crashes and swap. Only on a throwaway machine, with --throwaway")
BIN, D = os.path.abspath(sys.argv[1]), tempfile.mkdtemp()
fails = 0
# the shell may already forbid core files; then a crash would prove nothing about the runner
hard = resource.getrlimit(resource.RLIMIT_CORE)[1]
if hard == 0: sys.exit("STOP: this machine allows no core files at all, so the test can prove nothing")
resource.setrlimit(resource.RLIMIT_CORE, (hard, hard))


def ok(name, good, info=""):
    global fails
    fails += not good
    print("ok  " if good else "FAIL", name, "" if good else info)


def sudo(*c): return subprocess.run(["sudo", "-n", *c], capture_output=True, text=True, check=True).stdout
def pattern(p): sudo("sysctl", "-qw", f"kernel.core_pattern={p}")


hw = lambda s: bytes.fromhex(s.replace(":", ""))
def frame(t, n):
    ip = struct.pack(">BBHHHBBH", 69, 0, 40, n, 0, 64, 6, 0) + bytes([192, 168, 77, 13, 93, 184, 216, 34])
    b = hw("0a:11:22:33:44:01") + hw("0a:11:22:33:44:0d") + b"\x08\0" + ip + struct.pack(">HHIIBBHHH", 40000, 443, n, 0, 0x50, 2, 99, 0, 0)
    return struct.pack("<IIII", t, 0, len(b), len(b)) + b


T = 1767585660
with open(D + "/day", "wb") as f: f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1) + b"".join(frame(T + i, i) for i in range(500)))
with open(D + "/two", "wb") as f: f.write(open(D + "/day", "rb").read() + frame(T + 86400, 1))
open(D + "/list", "w").write("router 0a:11:22:33:44:01\ndevice 13 computer 192.168.77.13 0a:11:22:33:44:0d\n")
out = 0


def start(*opt, cap=("cat", D + "/day"), **k):
    global out
    out += 1
    return subprocess.Popen([BIN + "/homestudy", "run", D + "/list", BIN, f"{D}/out{out}", "--segments", "1", "--without-loss-figure", *opt, "--", *cap], cwd=D, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **k)


def run(*opt, **k):
    p = start(*opt, **k)
    return p, p.communicate()[1]


def dead(i):
    try: return open(f'/proc/{i}/stat').read().rsplit(')', 1)[1].split()[0] == 'Z'
    except OSError: return True


old = open("/proc/sys/kernel/core_pattern").read().strip()
try:
    pattern("core")
    p, e = run()
    ok("runs on a host without a crash handler and without swap", p.returncode == 0, e)
    # a handler of dumps gets the memory although the limit is 0
    open(D + "/h", "w").write(f"#!/bin/sh\n/bin/cat > {D}/dump\n"); os.chmod(D + "/h", 0o755); os.chmod(D, 0o755)
    pattern(f"|{D}/h")
    subprocess.run(["sh", "-c", "ulimit -c 0; kill -SEGV $$"]); time.sleep(1)
    seen = os.path.exists(D + "/dump") and int(sudo("stat", "-c", "%s", D + "/dump")) > 0
    ok("shown: with a limit of 0 a crash handler still gets the memory", seen)
    p, e = run()
    ok("the runner refuses such a host, before it writes anything", p.returncode == 1 and "crash dumps" in e and not os.path.exists(f"{D}/out{out}"), e)
    pattern("core")
    sudo("rm", "-f", D + "/dump")
    # the control: without the runner's protection the same crash, here, must leave a core file
    p = subprocess.Popen(["sleep", "9"], cwd=D); time.sleep(.3); p.send_signal(signal.SIGABRT); p.wait(); time.sleep(.5)
    left = [x for x in os.listdir(D) if "core" in x]
    ok("shown: a crash of a program without the protection does leave a core file", left, left)
    for x in left: os.remove(f"{D}/{x}")
    for name in ("homestudy", "bulk", "slowscan", "dropscan", "ctlscan", "side", "keepcheck"):
        p = start("--second", BIN + "/side", "--filter-check", BIN + "/keepcheck", "--patience", "20", cap=("sh", "-c", f"cat {D}/day; exec sleep 6"))
        time.sleep(3)
        who = subprocess.run(["pgrep", "-x", name], capture_output=True, text=True).stdout.split()
        [os.kill(int(i), signal.SIGABRT) for i in who]; time.sleep(.5); gone = all(dead(i) for i in who)
        p.communicate()
        left = [os.path.join(a, x) for a, _, c in os.walk(D) for x in c if "core" in x]
        for x in left: os.remove(x)  # so that the next program is judged by its own
        ok(f"a REAL crash of {name} leaves no core file", who and gone and not left, (who, gone, left))
    sudo("sh", "-c", f"dd if=/dev/zero of={D}/swap bs=1M count=64 status=none; chmod 600 {D}/swap; mkswap -q {D}/swap >/dev/null; swapon {D}/swap")
    p, e = run()
    ok("a host that swaps to disk is refused", p.returncode == 1 and "swap" in e, e)
    ok("unless the operator says it is encrypted", run("--swap-is-encrypted")[0].returncode == 0)
    sudo("swapoff", D + "/swap")
    root = D + "/root"  # a program that is root in every way, so that the runner may not signal it
    sudo("sh", "-c", f"cp $(readlink -f /usr/bin/python3) {root}; chown root {root}; chmod 4755 {root}")
    hold = f"import os, signal, sys, time; os.setresuid(0, 0, 0); signal.signal(2, signal.SIG_IGN); sys.stdout.buffer.write(open({D + '/two'!r}, 'rb').read()); sys.stdout.flush(); time.sleep(30)"
    for name, cap, code, says in (("through sudo is ended, and the study goes on", ("sudo", "-n", "sh", "-c", f"trap '' INT PIPE; cat {D}/two; exec sleep 30"), 0, ""),
                                  ("that may not be signalled: the day is written, then a stop aloud", (root, "-I", "-c", hold), 1, "does not end")):
        t = time.time()
        p, e = run(cap=cap)
        h = [l.split("\t")[0] for l in open(f"{D}/out{out}/health.tsv")]
        ok(f"a capture {name} ({time.time() - t:.0f} s)", p.returncode == code and says in e and h == ["B", "H"] and time.time() - t < 25, (p.returncode, e, h))
finally:
    pattern(old)
    subprocess.run(["sudo", "-n", "swapoff", D + "/swap"], capture_output=True)
    subprocess.run(["sudo", "-n", "rm", "-f", D + "/swap", D + "/dump", D + "/root"])
print("PASS" if not fails else f"{fails} FAILED")
sys.exit(fails > 0)
