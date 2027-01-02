#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Run the built el0-graph (feature `server`, ADR 0089 A8) in a processor emulator and compare its answers with the library's.

By hand, in no gate. Needs the Python package `unicorn`. It maps what the kernel maps: each segment with its own rights, the stack and the
IO region, and nothing else, so a wrong access ends the run. It shows the answers, the stack and the number of instructions. It shows no time.

  cargo build --release --locked --features server          (in os/neuro/el0-graph; or server,cm5)
  (cd ../neuro-core && cargo +stable run -q --release --locked --features graphtab --example srvgraph_trace > /tmp/trace)
  python3 run_server.py target/aarch64-unknown-none-softfloat/release/el0-graph /tmp/trace
"""
import struct
import sys
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR, UC_HOOK_BLOCK, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_X8, UC_ARM64_REG_PC

PAGE = 0x1000
STACK_OFF, STACK, IO, IO_SIZE = 0x10_0000, 0x8000, 0x10_8000, 0x8000  # graphsrv: IMAGE_MAX, STACK_SIZE, IO_OFF
IN_OFF, IN_MAX = 0x40, 0x3000
OUT_OFF, OUT_MAX = IN_OFF + IN_MAX, IO_SIZE - IN_OFF - IN_MAX
MAGIC, ABI, EXIT, PANIC, FAULT = int.from_bytes(b"HQSG", "little"), 1, 6, 6, 99
FILL = b"\xA5"


class Server:
    def __init__(self, elf):
        self.uc = uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.entry, phoff = struct.unpack_from("<QQ", elf, 24)
        size, count = struct.unpack_from("<HH", elf, 54)
        segs = [struct.unpack_from("<IIQQQQQQ", elf, phoff + i * size) for i in range(count)]
        segs = [s for s in segs if s[0] == 1 and s[6]]
        self.base = min(s[3] for s in segs) & ~0x1F_FFFF
        self.memory = 0
        for _, flags, off, va, _, filesz, memsz, _ in segs:
            assert va % PAGE == 0 and va + memsz <= self.base + STACK_OFF and flags & 3 != 3, "a segment the kernel would refuse"
            n = (memsz + PAGE - 1) & -PAGE
            uc.mem_map(va, n, (UC_PROT_READ if flags & 4 else 0) | (UC_PROT_WRITE if flags & 2 else 0) | (UC_PROT_EXEC if flags & 1 else 0))
            uc.mem_write(va, elf[off:off + filesz])
            self.memory += n
        uc.mem_map(self.base + STACK_OFF, STACK, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(self.base + IO, IO_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        uc.hook_add(UC_HOOK_INTR, self.svc)
        uc.hook_add(UC_HOOK_BLOCK, self.block)

    def svc(self, uc, _number, _):
        self.left = uc.reg_read(UC_ARM64_REG_X8)
        uc.emu_stop()

    def block(self, _uc, _address, size, _):
        self.instructions += size // 4

    def call(self, cmd, data, magic=MAGIC, abi=ABI):
        uc, io = self.uc, self.base + IO
        uc.mem_write(self.base + STACK_OFF, FILL * STACK)
        uc.mem_write(io, struct.pack("<6I", magic, cmd, len(data), PANIC, 0, abi))
        uc.mem_write(io + IN_OFF, data)
        uc.mem_write(io + OUT_OFF, FILL * OUT_MAX)
        uc.reg_write(UC_ARM64_REG_SP, self.base + STACK_OFF + STACK)
        self.left, self.instructions = None, 0
        uc.emu_start(self.entry, 0)
        assert self.left == EXIT, f"left with call {self.left} at {uc.reg_read(UC_ARM64_REG_PC):#x}"
        status, n = struct.unpack("<II", uc.mem_read(io + 12, 8))
        stack = bytes(uc.mem_read(self.base + STACK_OFF, STACK))
        out = bytes(uc.mem_read(io + OUT_OFF, OUT_MAX))
        assert out[n:] == FILL * (OUT_MAX - n), "it wrote behind its answer"
        return status, out[:n], STACK - (len(stack) - len(stack.lstrip(FILL)))


def main():
    elf, trace = (open(p, "rb").read() for p in sys.argv[1:3])
    s = Server(elf)
    at = calls = 0
    worst, deepest = {}, 0
    while at < len(trace):
        cmd, n, status, m = struct.unpack_from("<4I", trace, at)
        data, want = trace[at + 16:at + 16 + n], trace[at + 16 + n:at + 16 + n + m]
        at += 16 + n + m
        try:
            got = s.call(cmd, data)
        except UcError as e:
            sys.exit(f"call {calls}, command {cmd}: {e}")
        if got[:2] != (status, want):
            sys.exit(f"call {calls}, command {cmd}: status {got[0]}, {len(got[1])} bytes; the library says {status}, {len(want)} bytes")
        calls += 1
        worst[cmd] = max(worst.get(cmd, 0), s.instructions)
        deepest = max(deepest, got[2])
    # who speaks another protocol or another version, and a fault that is asked for
    others = [s.call(2, bytes(4), magic=int.from_bytes(b"HQGR", "little"))[0], s.call(2, bytes(4), abi=1 << 16)[0], s.call(FAULT, b"")[0]]
    assert others == [2, 4, PANIC], others
    print(f"{calls} commands: every answer is the library's. At {s.base:#x}, {s.memory // 1024} KiB of pages, deepest stack {deepest} of {STACK} bytes")
    print("most instructions of one call:", ", ".join(f"command {c}: {n}" for c, n in sorted(worst.items())))


main()
