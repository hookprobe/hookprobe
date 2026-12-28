#!/usr/bin/env python3
"""`cargo test --workspace`, with the test programs side by side (tools/ci/gates.sh, 2026-12-28).

cargo runs a workspace's test programs one after another. The Conductor's took 11 of the 15 minutes of its step in g1,
most of it three programs using one core each. This builds them once with cargo, then runs each program as cargo would
(in its package's folder, with its own threads), several at a time, and the doc tests last. Every program runs, whatever
the others do; a failed one's whole output is printed. Exit 0 only when the build, every program and the doc tests pass.

    cargo_test_parallel.py --jobs 4 -- --workspace --release --locked --target x86_64-unknown-linux-gnu
"""
import argparse
import concurrent.futures as cf
import json
import os
import subprocess
import sys
import time


def programs(lines) -> list:
    """Pure. [(program, package dir)] from `cargo test --no-run --message-format=json`."""
    out = {}
    for ln in lines:
        if not ln.startswith("{"):
            continue
        m = json.loads(ln)
        if m.get("reason") == "compiler-artifact" and m.get("executable") and (m.get("profile") or {}).get("test"):
            out[m["executable"]] = os.path.dirname(m["manifest_path"])
    return sorted(out.items())


def run_one(exe: str, cwd: str):
    t = time.monotonic()
    env = {**os.environ, "CARGO_MANIFEST_DIR": cwd}
    r = subprocess.run([exe], cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, errors="replace")
    return exe, r.returncode, r.stdout, time.monotonic() - t


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--jobs", type=int, default=max(1, os.cpu_count() or 1))
    ap.add_argument("cargo_args", nargs="+")
    a = ap.parse_args(argv)
    b = subprocess.run(["cargo", "test", "--no-run", "--message-format=json-render-diagnostics", *a.cargo_args],
                       stdout=subprocess.PIPE, text=True)
    if b.returncode:
        print("the test build failed")
        return 1
    progs = programs(b.stdout.splitlines())
    if not progs:
        print("cargo built no test program: nothing was tested")      # never a pass
        return 1
    failed, tests = [], 0
    with cf.ThreadPoolExecutor(a.jobs) as pool:
        for f in cf.as_completed([pool.submit(run_one, e, d) for e, d in progs]):
            exe, rc, out, took = f.result()
            results = [ln for ln in out.splitlines() if ln.startswith("test result:")]
            tests += sum(int(ln.split(" passed")[0].split()[-1]) for ln in results)
            print(f"{'ok  ' if rc == 0 else 'FAIL'} {took:6.1f}s {os.path.basename(exe)}: {' '.join(results) or f'exit {rc}'}", flush=True)
            if rc:
                failed.append(os.path.basename(exe))
                print(out, flush=True)
    doc = subprocess.run(["cargo", "test", "--doc", *a.cargo_args], stdin=subprocess.DEVNULL).returncode
    print(f"{len(progs)} test programs, {tests} tests passed; failed: {', '.join(failed) or 'none'}; doc tests "
          f"{'pass' if doc == 0 else 'FAIL'}")
    return 1 if failed or doc else 0


if __name__ == "__main__":
    sys.exit(main())
