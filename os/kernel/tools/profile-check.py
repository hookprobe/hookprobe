#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Build the deployment profile `heqk-only`, check what is in its image, boot it in QEMU and measure it (P-1, P-2).

    tools/profile-check.py                       build (release) and check
    tools/profile-check.py --boot                the same, then boot to the core markers and read the memory in use
    tools/profile-check.py --debug               the debug build
    tools/profile-check.py --features a,b ...    another list, held to the same rules (a list with a plane must fail)
    tools/profile-check.py --measure-only ...    figures without the rules (to set another build beside this one)
    tools/profile-check.py --selftest            the rules on made-up input; builds nothing

Three rules, because none is enough alone:
  1. features: the kernel features that are active, with everything they imply, are the ones named here.
  2. sources:  the compiler's own list of source files (`.d`), of the kernel AND of every EL0 server embedded in it, has
               no file outside the folders named here. The embedded servers carry no symbols, so a symbol check says
               nothing about them, and their crates are not in the kernel's cargo graph.
  3. symbols:  no crate of os/rf, os/neuro or os/conductor has a symbol in the kernel's ELF.
What cannot be read is a failure, never a pass. Needs HEQK_UI_DIST or a built os/mission-control/dist, and the
toolchain of rust-toolchain.toml. Exit: 0 = pass, 1 = a rule or a marker failed, 2 = it could not be checked.

QEMU only: nothing here says anything about a CM5.
"""
import argparse, glob, json, os, re, socket, struct, subprocess, sys, tempfile, time

KERNEL = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OS = os.path.dirname(KERNEL)
TARGET = "aarch64-unknown-none-softfloat"
PROFILE = os.path.join(KERNEL, "profiles/heqk-only.txt")

FEATURES = {"mcserve", "mctls", "netsvc", "securechannel"}
# first-party folders under os/ whose sources may be in the image
SOURCES = {"kernel/" + d for d in ("abi", "arch-aarch64", "boot-abi", "hal", "htp-noise", "kernel", "sae", "tlsprov", "site",
                                   "el0-hsh", "el0-lansvc", "el0-tlshost", "el0-wifi", "el0-wpa")}
SERVERS = {"el0_hsh.elf", "el0_lansvc.elf", "el0_tlshost.elf", "el0_wifi.elf", "el0_wpa.elf"}
# a client stub the kernel's IPC self-test runs, assembled by build.rs from bytes: no crate
FIXTURES = {"fixture_client.elf"}
PLANES = ("rf", "neuro", "conductor")

MARKERS = ["[P0] PASS", "[P7b] W^X PASS", "[P-tlshost-probe] PASS", "[P-lansvc] PASS", "[P-el0srv] PASS", "[P-el0srv-split] PASS",
           "[P-el0srv-keyer] PASS", "[P-hsh] PASS", "[P-mgmtabi] PASS", "[P-superv-complain] PASS", "[P-el0-as] PASS"]
SERVING = re.compile(rb"Mission Control serving on http://\S+ \(DHCP lease\)")
BAD = re.compile(rb"\] FAIL|\bPANIC|panicked")


class Unreadable(Exception):
    pass


def feature_list(path):
    lines = [l.strip() for l in open(path) if l.strip() and not l.lstrip().startswith("#")]
    if len(lines) != 1 or not re.fullmatch(r"[a-z0-9_\-]+(,[a-z0-9_\-]+)*", lines[0]):
        raise Unreadable(f"{path}: want exactly one line of features")
    return lines[0]


# --- the rules -----------------------------------------------------------------------------------------------------

def check_features(active):
    if not active:
        raise Unreadable("no active kernel feature was reported")
    return [f"feature `{f}` is active and not in the profile" for f in sorted(active - FEATURES)]


def first_party(dep_text, os_dir):
    """The os/ folders (two levels) a `.d` file names source files in. It also names folders and manifests that build.rs
    watches to build again (os/kernel/certreq, for a feature that is off): those are no sources."""
    out = set()
    for m in re.finditer(r"(?:\\.|[^\s\\])+", dep_text):
        p = os.path.normpath(m.group(0).replace("\\ ", " ").rstrip(":"))
        if not p.endswith((".rs", ".s", ".S", ".c", ".h")):
            continue
        if p.startswith(os_dir + os.sep) and not p.startswith(os.path.join(os_dir, "kernel", "target") + os.sep):
            out.add("/".join(os.path.relpath(p, os_dir).split(os.sep)[:2]))
    return out


def check_sources(what, dep_text, own, os_dir):
    got = first_party(dep_text, os_dir)
    if own not in got:
        raise Unreadable(f"{what}: its source list does not name os/{own}")
    return [f"{what}: has sources of os/{d}, which is not in the profile" for d in sorted(got - SOURCES)]


def check_servers(elfs):
    return [f"embedded `{e}` is not in the profile" for e in sorted(set(elfs) - SERVERS - FIXTURES)]


def plane_crates(os_dir):
    names = {}
    for plane in PLANES:
        for toml in glob.glob(os.path.join(os_dir, plane, "*", "Cargo.toml")):
            m = re.search(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', open(toml).read(), re.M | re.S)
            if m:
                names[m.group(1).replace("-", "_")] = f"os/{plane}"
    if len(names) < 3 or len(set(names.values())) != len(PLANES):
        raise Unreadable("the crates of os/rf, os/neuro and os/conductor were not found")
    return names


def check_symbols(symbols, planes):
    """Both Rust manglings write a crate as its length and its name."""
    text = "\n".join(symbols)
    mentions = lambda c: re.search(rf"(?<!\d){len(c)}{c}", text) is not None
    if not mentions("kernel"):
        raise Unreadable("the kernel's ELF names no symbol of its own: stripped?")
    return [f"the kernel has symbols of `{c}` ({planes[c]})" for c in sorted(planes) if mentions(c)]


# --- the image -----------------------------------------------------------------------------------------------------

class Elf:
    def __init__(self, path):
        b = self.b = open(path, "rb").read()
        if b[:6] != b"\x7fELF\x02\x01":
            raise Unreadable(f"{path}: not a 64-bit little-endian ELF")
        phoff, shoff = struct.unpack_from("<QQ", b, 32)
        phsize, phnum, shsize, shnum, shstr = struct.unpack_from("<5H", b, 54)
        self.loads = [p for p in (struct.unpack_from("<IIQQQQQQ", b, phoff + i * phsize) for i in range(phnum)) if p[0] == 1 and p[5]]
        raw = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + i * shsize) for i in range(shnum)]
        self.sections = {self._str(raw[shstr][4] + s[0]): s for s in raw}
        self.symbols = {}
        if ".symtab" in self.sections:
            s = self.sections[".symtab"]
            strings = raw[s[6]][4]
            for at in range(s[4], s[4] + s[5], 24):
                name, _, _, _, value, _ = struct.unpack_from("<IBBHQQ", b, at)
                if name:
                    self.symbols[self._str(strings + name)] = value

    def _str(self, at):
        return self.b[at:self.b.index(0, at)].decode()

    def payload(self):
        """Bytes of the flat image a boot loader copies (as `objcopy -O binary`)."""
        return max(p[4] + p[5] for p in self.loads) - min(p[4] for p in self.loads)

    def size(self, section):
        return self.sections[section][5] if section in self.sections else 0

    def symbol(self, tail):
        hits = {v for n, v in self.symbols.items() if re.search(tail, n)}
        if len(hits) != 1:
            raise Unreadable(f"symbol {tail}: {len(hits)} found, want one")
        return hits.pop()


def cargo(args):
    p = subprocess.run(["cargo", *args], cwd=KERNEL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode:
        raise Unreadable(f"cargo {args[0]} failed:\n{p.stderr[-3000:]}")
    return p.stdout


def build(features, release):
    exe = out = active = None
    for line in cargo(["build", "-p", "kernel", "--locked", "--features", features, "--message-format=json"] + ["--release"] * release).splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if d.get("reason") == "build-script-executed" and os.path.basename(os.path.dirname(d["out_dir"])).startswith("kernel-"):
            out = d["out_dir"]
        if d.get("executable") and d["target"]["name"] == "kernel":
            exe, active = d["executable"], set(d["features"])
    if not (exe and out):
        raise Unreadable("cargo named no kernel executable or no build folder")
    return exe, out, active


def check_image(exe, out, active):
    bad = check_features(active)
    bad += check_sources("kernel", open(exe + ".d").read(), "kernel/kernel", OS)
    elfs = [os.path.basename(e) for e in glob.glob(os.path.join(out, "*.elf"))]
    if not SERVERS & set(elfs):
        raise Unreadable("no embedded EL0 server was found")
    bad += check_servers(elfs)
    for e in sorted(set(elfs) - FIXTURES):
        name = e[:-4].replace("_", "-")
        deps = glob.glob(os.path.join(out, "*-target", TARGET, "release", name + ".d"))
        if len(deps) != 1:
            raise Unreadable(f"embedded `{e}`: {len(deps)} source lists found, want one")
        text = open(deps[0]).read()
        home = [d for d in first_party(text, OS) if d.endswith("/" + name)]
        bad += check_sources(f"embedded `{e}`", text, home[0] if home else "kernel/" + name, OS)
    return bad + check_symbols(Elf(exe).symbols, plane_crates(OS))


# --- the boot ------------------------------------------------------------------------------------------------------

def monitor(path, command):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(path)
        f = s.makefile("rw")
        f.readline()  # the greeting
        for m in ({"execute": "qmp_capabilities"}, {"execute": "human-monitor-command", "arguments": {"command-line": command}}):
            f.write(json.dumps(m) + "\n")
            f.flush()
            while True:
                d = json.loads(f.readline())
                if "return" in d or "error" in d:
                    break
        return d.get("return", "")


def boot(exe, limit_s, settle_s, log):
    elf = Elf(exe)
    page_up = lambda v: (v + 4095) & ~4095
    # the kernel's own counters, as `mmu::frame_stats` and `heap::used` read them
    at = {k: elf.symbol(t) for k, t in (("next", r"3mmu10FRAME_NEXT"), ("freed", r"3mmu12FRAMES_FREED"), ("heap", r"4heap9ALLOCATOR"))}
    base = page_up(elf.symbol(r"^__stack_top$"))
    with tempfile.TemporaryDirectory(prefix="hq", dir="/tmp") as tmp, open(log, "wb") as out:
        qmp = os.path.join(tmp, "q")
        # -semihosting as in validate.sh: the QEMU kernel asks for its boot argument that way, and faults without it
        q = subprocess.Popen(["qemu-system-aarch64", "-M", "virt", "-cpu", "cortex-a72", "-smp", "4", "-m", "512M", "-display", "none", "-serial", "stdio", "-semihosting",
                              "-qmp", f"unix:{qmp},server=on,wait=off", "-global", "virtio-mmio.force-legacy=false", "-netdev", "user,id=n0",
                              "-device", "virtio-net-device,netdev=n0", "-kernel", exe], stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        try:
            t0, served = time.time(), None
            while time.time() - t0 < limit_s and q.poll() is None:
                text = open(log, "rb").read()
                if served is None and SERVING.search(text):
                    served = time.time()
                if BAD.search(text) or (served and time.time() - served >= settle_s):
                    break
                time.sleep(0.5)
            mem = {}
            if q.poll() is None and served:
                for k, a in at.items():
                    m = re.search(r":\s*0x([0-9a-f]+)", monitor(qmp, f"xp /1gx {a:#x}"))
                    if not m:
                        raise Unreadable("QEMU did not give the guest's memory")
                    mem[k] = int(m.group(1), 16)
        finally:
            q.kill()
            q.wait()
    text = open(log, "rb").read().replace(b"\0", b"")
    missing = [m for m in MARKERS if m.encode() not in text]
    if not served:
        missing.append("Mission Control serving on a DHCP lease")
    bad = [f"marker missing: {m}" for m in missing] + [f"the log has: {l.decode(errors='replace')[:160]}" for l in text.splitlines() if BAD.search(l)]
    if mem and not (base <= mem["next"] < base + (512 << 20) and mem["heap"] <= 1 << 20):
        raise Unreadable(f"the memory counters read make no sense: {mem}")
    passed = len(set(re.findall(rb"\[P[0-9A-Za-z-]*\](?: W\^X)? PASS", text)))
    return bad, passed, mem and {"frames": mem["next"] - base - 4096 * mem["freed"], "heap": mem["heap"]}


def selftest():
    o = "/r r/os"
    ok = "/t/kernel: /r\\ r/os/kernel/kernel/src/main.rs /r\\ r/os/kernel/hal/src/lib.rs /t/out/el0_hsh.elf.lz4\n"
    planes = {"neuro_dp": "os/neuro", "rid_ingest": "os/rf"}

    def unreadable(f):
        try:
            f()
        except Unreadable:
            return True
        return False
    tests = {
        "a clean source list": check_sources("k", ok, "kernel/kernel", o) == [],
        "a plane's source, with a space in the path": len(check_sources("k", ok + "/r\\ r/os/kernel/el0-hsh/../../neuro/neuro-core/src/lib.rs:\n", "kernel/kernel", o)) == 1,
        "a new folder nobody named": len(check_sources("k", ok + "/r\\ r/os/mesh/x/src/lib.rs", "kernel/kernel", o)) == 1,
        "a folder that is only watched": check_sources("k", ok + "/r\\ r/os/kernel/certreq/src /r\\ r/os/kernel/certreq/Cargo.toml", "kernel/kernel", o) == [],
        "an empty source list is no pass": unreadable(lambda: check_sources("k", "", "kernel/kernel", o)),
        "the servers of the profile": check_servers(list(SERVERS | FIXTURES)) == [],
        "one server more": check_servers(["el0_hsh.elf", "el0_neuro.elf"]) == ["embedded `el0_neuro.elf` is not in the profile"],
        "one feature more": len(check_features(FEATURES | {"neuro"})) == 1 and unreadable(lambda: check_features(set())),
        "clean symbols": check_symbols(["_RNvCs1_6kernel4main", "_RNvCs1_18neuro_dp"], planes) == [],
        "a plane's symbol, old and new mangling": all(len(check_symbols(["_RNvCs1_6kernel4main", s], planes)) == 1 for s in ("_RNvCs12_8neuro_dp3run", "_ZN8neuro_dp3run17h0E")),
        "a stripped kernel is no pass": unreadable(lambda: check_symbols([], planes)),
    }
    for name, good in tests.items():
        print(f"profile-check selftest: {'ok  ' if good else 'FAIL'} {name}")
    return 0 if all(tests.values()) else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--features")
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--boot", action="store_true")
    ap.add_argument("--measure-only", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--limit", type=int, default=240, help="seconds a boot may take")
    ap.add_argument("--settle", type=int, default=20, help="seconds of serving before the memory is read")
    ap.add_argument("--log", help="where the boot log goes (default: beside the kernel)")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    try:
        features = a.features or feature_list(PROFILE)
        exe, out, active = build(features, not a.debug)
        print(f"profile-check: {features} ({'debug' if a.debug else 'release'}); active: {', '.join(sorted(active))}")
        bad = [] if a.measure_only else check_image(exe, out, active)
        elf = Elf(exe)
        print(f"  image payload {elf.payload()} B (.text {elf.size('.text')}, .rodata {elf.size('.rodata')}, .data {elf.size('.data')}); .bss {elf.size('.bss')} B")
        if a.boot:
            wrong, passed, mem = boot(exe, a.limit, a.settle, a.log or exe + ".boot.log")
            bad += wrong
            print(f"  QEMU: {passed} self-tests passed, {len(wrong)} problems")
            if mem:
                fixed = elf.symbol(r"^__stack_top$") - elf.symbol(r"^__text_start$")
                print(f"  memory {a.settle} s after it serves: loaded image with .bss and boot stack {fixed} B + page frames in use {mem['frames']} B = {fixed + mem['frames']} B; kernel heap {mem['heap']} B of 1048576 (inside .bss)")
    except (Unreadable, OSError) as e:
        print(f"profile-check: ERROR {e}")
        return 2
    for b in bad:
        print(f"profile-check: FAIL {b}")
    print("profile-check: " + (f"FAIL ({len(bad)})" if bad else "measured, no rule checked" if a.measure_only else "PASS"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
