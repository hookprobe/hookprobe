#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Every call number of the kernel interface has a decision for bounded excursions.

`abi::EXCURSION_CALLS` (os/kernel/abi) says for each call what EL0 gets inside an excursion. The kernel refuses a number
that is not listed, so a new call without a row fails closed. This test makes the missing row visible: it reads every
`SYS_*` constant of the interface, the kernel and the EL0 programs, and wants each one in the table with one number.
"""
import glob
import os
import re
import unittest

K = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "os", "kernel")


def read(p):
    with open(os.path.join(K, p), encoding="utf-8") as f:
        return f.read()


class SyscallTable(unittest.TestCase):
    def setUp(self):
        src = read("abi/src/lib.rs")
        self.num = {n: int(v) for n, v in re.findall(r"^pub const (SYS_\w+): u64 = (\d+);", src, re.M)}
        body = src.split("pub const EXCURSION_CALLS", 1)[1].split("];", 1)[0]
        self.rows = re.findall(r"^\s*\((SYS_\w+), \"\w+\", (None|Some\([\w:]+\))\),$", body, re.M)

    def test_every_call_has_one_row(self):
        names = [n for n, _ in self.rows]
        self.assertGreaterEqual(len(self.num), 17)
        self.assertEqual(sorted(names), sorted(self.num))
        self.assertEqual(len(set(self.num.values())), len(self.num), "two calls share a number")

    def test_only_calls_without_a_right_are_served(self):
        self.assertEqual({n for n, r in self.rows if r == "None"},
                         {"SYS_GETVAL", "SYS_HELLO", "SYS_PRINTVAL", "SYS_EXIT_USER", "SYS_DRIVER_REPORT"})

    def test_kernel_takes_its_numbers_from_the_interface(self):
        consts = re.findall(r"^const (SYS_\w+): u64 = ([^;]+);", read("kernel/src/main.rs"), re.M)
        self.assertTrue(consts)
        for n, v in consts:
            self.assertEqual(v, f"abi::{n}")

    def test_el0_programs_use_the_same_numbers(self):
        seen = 0
        for p in glob.glob(os.path.join(K, "el0-*", "src", "*.rs")):
            with open(p, encoding="utf-8") as f:
                for n, v in re.findall(r"^const (SYS_\w+): u64 = (\d+);", f.read(), re.M):
                    self.assertEqual(self.num.get(n), int(v), f"{os.path.relpath(p, K)}: {n}")
                    seen += 1
        self.assertGreater(seen, 0)


if __name__ == "__main__":
    unittest.main()
