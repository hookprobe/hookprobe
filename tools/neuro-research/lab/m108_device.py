#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 108 lab: what one device container does between two times. Runs only inside the lab (m108_lab.sh).

  m108_device.py <kind> <target> <start epoch> <end epoch>

Harmful kinds loop one attack tool; each process slot restarts on its own. Harmless kinds start jobs at a steady
rate with a cap on open jobs. The last line printed is a JSON count of jobs that succeeded and failed.
"""
import collections
import ftplib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

kind, T, start, end = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
U, P, W = "labuser", "labpass", "/w/pw.txt"
OPT = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=20"]
PASS = ["sshpass", "-p", P]
TOOLS = {                                                     # kind -> [(processes, command)]
    "hydra": [(6, ["hydra", "-I", "-l", U, "-P", W, "-t", "32", T, "ssh"]),
              (2, ["hydra", "-I", "-l", U, "-P", W, "-t", "32", T, "ftp"])],
    "medusa": [(4, ["medusa", "-h", T, "-u", U, "-P", W, "-M", "ssh", "-t", "16"]),
               (4, ["medusa", "-h", T, "-u", U, "-P", W, "-M", "ftp", "-t", "16"])],
    "ncrack": [(3, ["ncrack", "-g", "cl=30,CL=60", "--user", U, "-P", W, "ssh://" + T]),
               (1, ["ncrack", "-g", "cl=30,CL=60", "--user", U, "-P", W, "ftp://" + T])],
    "patator": [(3, ["patator", "ssh_login", "host=" + T, "user=" + U, "password=FILE0", "0=" + W, "-t", "16"]),
                (4, ["patator", "ftp_login", "host=" + T, "user=" + U, "password=FILE0", "0=" + W, "-t", "16"])],
}
RATE, OPEN = 5.0, 60                                          # jobs a second per service, and open jobs at most
stats, lock = collections.Counter(), threading.Lock()


def cmd(argv, data=None):
    return subprocess.run(argv, input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60).returncode == 0


def ftp_sync():
    f = ftplib.FTP(T, timeout=30)
    f.login(U, P)
    f.storbinary("STOR sync-%d" % (threading.get_ident() % 64), io.BytesIO(os.urandom(8000)))
    f.retrlines("LIST", lambda _: None)
    f.quit()
    return True


JOBS = {                                                      # kind -> [(name, job)]
    "admin": [("ssh", lambda: cmd(PASS + ["ssh"] + OPT + [U + "@" + T, "uptime; df -h; ls -l /etc"]))],
    "fetch": [("scp", lambda: cmd(PASS + ["scp"] + OPT + [U + "@" + T + ":/srv/lab/report.bin", "/dev/null"]))],
    "backup": [("sftp", lambda: cmd(PASS + ["sftp"] + OPT + [U + "@" + T],
                                    b"put /tmp/f.bin b-%d\n" % (threading.get_ident() % 64)))],
    "ftpsync": [("ftp", ftp_sync)],
    "monitor": [("nc22", lambda: cmd(["nc", "-w2", T, "22"])), ("nc21", lambda: cmd(["nc", "-w2", T, "21"]))],
}


def tool(argv):
    os.makedirs("/tmp/t", exist_ok=True)
    while time.time() < end:
        d = tempfile.mkdtemp(dir="/tmp/t")
        try:
            subprocess.run(argv, cwd=d, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=max(1, end - time.time()))
        except subprocess.TimeoutExpired:
            return
        with lock:
            stats[argv[0] + "_restarts"] += 1
        time.sleep(1)


def pace(name, job):
    sem, nxt = threading.Semaphore(OPEN), time.time()

    def one():
        try:
            ok = job()
        except Exception:
            ok = False
        finally:
            sem.release()
        with lock:
            stats[name + ("_ok" if ok else "_failed")] += 1

    while time.time() < end:
        sem.acquire()
        threading.Thread(target=one, daemon=True).start()
        nxt = max(nxt + 1 / RATE, time.time() - 1)
        time.sleep(max(0, nxt - time.time()))


if kind == "backup":
    open("/tmp/f.bin", "wb").write(os.urandom(200000))
time.sleep(max(0, start - time.time()))
if kind in TOOLS:
    ts = [threading.Thread(target=tool, args=(c,)) for n, c in TOOLS[kind] for _ in range(n)]
else:
    ts = [threading.Thread(target=pace, args=j) for j in JOBS[kind]]
for t in ts:
    t.start()
for t in ts:
    t.join()
time.sleep(5)
print(json.dumps({"kind": kind, "stats": stats}), flush=True)
os._exit(0)
