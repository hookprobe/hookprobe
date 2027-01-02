#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""The sensor-ingest service (kernel bench `sensorsvc`, backlog I-1 and I-2) in QEMU against a simulated sensor unit.

  python3 tools/build/htp-probe/sensor-ingest-qemu.py KERNEL SENSOR_SIM [--log FILE]

KERNEL is built with `--features plainmc,mcserve,sensorsvc`, SENSOR_SIM is this crate's second program. Datagrams go
through QEMU's user-mode network, the kernel's virtio NIC driver and its IPS gate. Exit 0 = every row held.

I-1: authentic records are taken; replayed, out-of-quota and malformed ones are refused, each counted as what it is.
I-2: the service is stopped by a fault and by a hang, and flooded, while other traffic runs. The kernel counts that traffic
at its gate: as many datagrams have to pass as were sent, none dropped, web requests keep being answered within half a second, and the
machine boots once. The same traffic with the service left alone is the comparison.

This is an emulator and a simulated unit. It says nothing about a CM5, a radio or a real unit.
"""
import argparse, re, socket, subprocess, sys, tempfile, threading, time, urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("kernel")
ap.add_argument("sim")
ap.add_argument("--log")
a = ap.parse_args()
LOG = a.log or tempfile.mkstemp(suffix=".log")[1]
FREE = []
for kind in (socket.SOCK_DGRAM,) * 3 + (socket.SOCK_STREAM,):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    FREE.append(s)
UNIT, BREAK, OTHER, WEB = (s.getsockname()[1] for s in FREE)
for s in FREE:
    s.close()
bad = []


def row(ok, text):
    print(("  ok   " if ok else "  FAIL ") + text, flush=True)
    if not ok:
        bad.append(text)


text, reading, said = "", None, []


def console():
    """Everything the kernel printed so far; only what is new is read."""
    global text, reading
    reading = reading or open(LOG, errors="replace", newline="")
    new = reading.read()
    if new:
        whole = text.rfind("\n") + 1
        text += new
        said.extend(x for x in text[whole : text.rfind("\n") + 1].split("\n") if "[SENSOR] bench, counts only |" in x)
    return text


def lines():
    console()
    return said


def state():
    """The counts once everything handed in so far is settled: a line that began after this call, with nothing waiting."""
    n, until = len(lines()), time.time() + 20
    while time.time() < until:
        got = lines()
        if len(got) > n + 1:
            v = {k: int(x) for k, x in re.findall(r"(\w+)=(\d+)", got[-1])}
            if v["waiting"] == 0:
                return v
        time.sleep(0.1)
    raise SystemExit("FAIL: the kernel stopped reporting\n" + console()[-1500:])


def sim(*args, wait=True):
    global boot
    boot += 1
    p = subprocess.Popen([a.sim, "--node", f"127.0.0.1:{UNIT}", "--boot", str(boot), *map(str, args)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return p.communicate(timeout=120)[0].strip() if wait else p


# A call of the service is stopped after 0.1 s (kernel/src/sensorsvc.rs).
HELD_S = 0.5
NOT_COUNTS = {"conditions", "happened"}


def delta(b, c):
    return {k: c[k] - b[k] for k in c if k not in NOT_COUNTS}


def expect(name, *args):
    """Run the unit; the service must have counted what the unit says, and nothing else."""
    before = state()
    out = sim(*args)
    after = state()
    d = delta(before, after)
    want = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", out.splitlines()[-1])} if "EXPECT" in out else None
    service = list(after)[: list(after).index("conditions")]
    got = {k: d[k] for k in service if d[k]}
    row(want is not None and got == want and d["lost"] == 0 and d["stopped"] == 0, f"{name}: counted {got}" + ("" if got == want else f", wanted {want}: {out}"))
    return after


def web(results, stop):
    while not stop.is_set():
        t = time.time()
        try:
            ok = urllib.request.urlopen(f"http://127.0.0.1:{WEB}/api/health", timeout=10).status == 200
        except urllib.error.HTTPError:
            ok = True  # answered
        except OSError:
            ok = False
        results.append((ok, time.time() - t))
        time.sleep(0.05)


def scene(name, seconds, during):
    """Other traffic for `seconds` (200 datagrams a second and web requests) while `during` runs: what the gate counted."""
    before, results, stop = state(), [], threading.Event()
    w = threading.Thread(target=web, args=(results, stop))
    w.start()
    done = threading.Event()
    side = threading.Thread(target=during, args=(done,))
    side.start()
    s, n, began = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), seconds * 200, time.time()
    for i in range(n):
        s.sendto(b"other traffic", ("127.0.0.1", OTHER))
        time.sleep(max(0, began + (i + 1) / 200 - time.time()))
    done.set()
    side.join()
    stop.set()
    w.join()
    after = state()
    d = delta(before, after)
    slow = sorted(t for _, t in results)
    answered = sum(ok for ok, _ in results)
    print(f"       {name}: other datagrams {d['background']}/{n}, gate seen {d['seen']} passed {d['passed']} dropped {d['dropped']}, web {answered}/{len(results)} "
          f"(median {slow[len(slow) // 2] * 1e3:.0f} ms, longest {slow[-1] * 1e3:.0f} ms) | handed {d['handed']} lost {d['lost']} stopped {d['stopped']} "
          f"started {d['started']}, service busy {100 * d['busy_us'] / d['up_us']:.1f} % of the time", flush=True)
    row(d["background"] == n and d["dropped"] == 0 and d["seen"] == d["passed"] and answered == len(results) > 0, f"{name}: every datagram passed the gate, none was dropped, every web request was answered")
    # The NIC's queue hides a loop that stands still for seconds: no frame is lost by it, so the counters do not show it.
    row(slow[-1] < HELD_S, f"{name}: no web request waited {HELD_S} s (longest {slow[-1]:.3f} s)")
    return d


def breaking(words):
    def run(done):
        s, i = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), 0
        while not done.wait(0.5):
            s.sendto(words[i % len(words)], ("127.0.0.1", BREAK))
            i += 1
    return run


boot = 0
vm = subprocess.Popen(
    ["qemu-system-aarch64", "-M", "virt", "-cpu", "cortex-a72", "-smp", "2", "-m", "512M", "-nographic", "-serial", "mon:stdio", "-semihosting", "-global", "virtio-mmio.force-legacy=false",
     "-netdev", f"user,id=n0,hostfwd=udp:127.0.0.1:{UNIT}-:7661,hostfwd=udp:127.0.0.1:{BREAK}-:7662,hostfwd=udp:127.0.0.1:{OTHER}-:7663,hostfwd=tcp:127.0.0.1:{WEB}-:80",
     "-device", "virtio-net-device,netdev=n0", "-kernel", a.kernel],
    stdin=subprocess.DEVNULL, stdout=open(LOG, "w"), stderr=subprocess.STDOUT)
try:
    until = time.time() + 300
    while "serving on http://10.0.2.15" not in console():
        if time.time() > until or vm.poll() is not None:
            raise SystemExit("FAIL: no Mission Control\n" + console()[-1500:])
        time.sleep(0.5)
    print("I-1")
    expect("an ordinary unit, 5 s", "--first", "ordinary", 5)
    expect("authentic records among replayed, malformed, oversized, misattributed and forged ones", "hostile")
    before = state()
    sim("quota", 400, 2)
    d = delta(before, state())
    span = 400 * 0.002 + 0.5
    row(d["accepted"] + d["over_rate"] + d["lost"] == 400 and 20 <= d["accepted"] <= 20 + 50 * span and d["over_rate"] > 0,
        f"400 good records at once: {d['accepted']} taken, {d['over_rate']} over the unit's rate, {d['lost']} dropped before the service")
    after = expect("the next ordinary spell is taken whole", "ordinary", 2)
    row(after["conditions"] == 0, "no condition stands after it")
    time.sleep(3)
    row(state()["conditions"] == 1 << 1, "the unit is gone: it shows as silent (OP-01) and as nothing else")

    print("I-2")
    last_up = state()["up_us"]
    alone = scene("the service left alone", 5, lambda done: None)
    for name, words in (("the service faults again and again", [b"fault"]), ("the service hangs again and again", [b"hang"])):
        d = scene(name, 5, breaking(words))
        row(d["stopped"] >= 3 and d["started"] >= 3, f"{name}: stopped {d['stopped']} times and started again {d['started']} times")
    flood = lambda done: print("       " + sim("flood", 5, 3000))
    d = scene("the service is flooded", 5, flood)
    row(d["accepted"] == 0 and d["lost"] + d["handed"] >= 5000, f"the flood: {d['handed']} handed over, {d['lost']} dropped at the ring, none taken")
    kept = tempfile.mkstemp()[1]
    expect("a recorded exchange", "--first", "--file", kept, "keep")
    before = state()
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"fault", ("127.0.0.1", BREAK))
    time.sleep(2.5)
    sim("--file", kept, "again")
    d = delta(before, state())
    row(d["stopped"] == 1 and d["accepted"] == 0 and d["not_ours"] == 5, f"the same exchange sent to the service's next life: {d['accepted']} taken, {d['not_ours']} refused")
    expect("the unit opens a new channel and is taken again", "--first", "ordinary", 2)
    row(console().count("heqk Mission Control up") == 1 and vm.poll() is None and state()["up_us"] > last_up, "the machine booted once and is still running")
    last = state()
    print(f"       longest call {last['longest_us']} us in QEMU; the service was stopped {last['stopped']} times")
finally:
    vm.terminate()
    vm.wait()
print(f"{'FAIL' if bad else 'PASS'}: {len(bad)} rows failed (QEMU and a simulated unit; console in {LOG})")
sys.exit(bool(bad))
