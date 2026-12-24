#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 107 section 4a: print the column names of a sealed flow CSV and nothing else.

Reads at most the first 8,192 bytes, cuts at the first line break, and prints that line's column names, one per
line, with a count. No data row is read into the output. Run with `python3 -I`.
"""
import sys

CAP = 8192


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: m107_header.py <csv>", file=sys.stderr)
        return 2
    with open(sys.argv[1], "rb") as f:
        head = f.read(CAP)
    cut = head.find(b"\n")
    if cut < 0:
        print(f"STOP: no line break in the first {CAP} bytes", file=sys.stderr)
        return 1
    cols = [c.strip() for c in head[:cut].decode("utf-8", "replace").rstrip("\r").split(",")]
    print(f"columns: {len(cols)}")
    for c in cols:
        print(c)
    return 0


if __name__ == "__main__":
    sys.exit(main())
