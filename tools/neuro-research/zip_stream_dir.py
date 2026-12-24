#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Run a tool that takes a directory of captures on members of a zip, without extracting them.

Each named member becomes a named pipe in a new temporary directory; a feeder process streams the member into
it, read-only, and the zip's own CRC-32 is checked at the member's end (zipfile raises on a mismatch). The tool
is run unchanged with that directory in place of `{dir}`. Nothing of the members is written to a disk.

  python3 -I zip_stream_dir.py --member A --member B <zip> -- python3 -I tool.py {dir} --out r.json

Exit status: the tool's, or 3 when a feeder failed (CRC mismatch, short read, a member the tool never read).
"""
import argparse
import multiprocessing as mp
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile


def feed(zip_path, member, fifo, q):
    try:
        n = 0
        with zipfile.ZipFile(zip_path) as z, z.open(member) as src, open(fifo, "wb") as dst:
            size = z.getinfo(member).file_size
            while True:
                b = src.read(1 << 20)               # the CRC is verified by zipfile when the end is read
                if not b:
                    break
                dst.write(b)
                n += len(b)
        q.put((member, n, size, "ok" if n == size else "short"))
    except BrokenPipeError:
        q.put((member, n, -1, "reader closed early"))
    except Exception as e:                           # noqa: BLE001
        q.put((member, -1, -1, "%s: %s" % (type(e).__name__, e)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("zip")
    ap.add_argument("--member", action="append", required=True)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd
    if not cmd or not any("{dir}" in c for c in cmd):
        sys.exit("usage: ... -- <tool command with {dir}>")
    with zipfile.ZipFile(a.zip) as z:
        for m in a.member:
            z.getinfo(m)                             # stops here on a missing member
    d = tempfile.mkdtemp(prefix="zipstream-")
    q = mp.Queue()
    procs = []
    try:
        for m in a.member:
            fifo = os.path.join(d, os.path.basename(m))
            os.mkfifo(fifo, 0o600)
            p = mp.Process(target=feed, args=(a.zip, m, fifo, q))
            p.start()
            procs.append(p)
        rc = subprocess.call([c.replace("{dir}", d) for c in cmd])
        bad = 0
        seen = 0
        while seen < len(procs):                    # the tool has exited: a feeder that has not reported within
            try:                                    # 10 s never had a reader (it is blocked opening its pipe)
                member, n, size, state = q.get(timeout=10)
            except Exception:                       # noqa: BLE001  (queue.Empty)
                print("stream: %d member(s) never read by the tool" % (len(procs) - seen), flush=True)
                bad += len(procs) - seen
                break
            seen += 1
            print("stream %s: %d of %d bytes, %s" % (member, n, size, state), flush=True)
            bad += state != "ok"
        for p in procs:
            p.join(2)
        return 3 if bad else rc
    finally:
        for p in procs:
            if p.is_alive():
                p.terminate()
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
