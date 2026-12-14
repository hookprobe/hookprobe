#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Wrap a signed HNX model file (prefix || payload) into the HQMODEL1 container the CM5 p3 reader expects.

Layout (tools/build/worker-engine-model): 64-byte header "HQMODEL1", then five LE u64s
(prefix offset, prefix length, bundle offset, bundle length, total); the prefix at 4 KiB; the bundle
(the HNX payload) page-aligned. Nothing is re-signed: the kernel verifies the HNX prefix signature and every
segment of the payload itself, so a wrong split is refused on the device, never trusted.

Usage: hnx-to-container.py <model.hnx> <prefix-length> <out.container>
"""
import hashlib
import struct
import sys


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    src, plen, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    with open(src, "rb") as f:
        hnx = f.read()
    if not 0 < plen < len(hnx):
        sys.exit(f"hnx-to-container: prefix length {plen} does not fit a {len(hnx)}-byte file")
    prefix, bundle = hnx[:plen], hnx[plen:]
    page_up = lambda n: (n + 4095) & ~4095
    p_off, b_off = 4096, page_up(4096 + len(prefix))
    total = b_off + len(bundle)
    head = bytearray(p_off)
    head[0:8] = b"HQMODEL1"
    struct.pack_into("<QQQQQ", head, 8, p_off, len(prefix), b_off, len(bundle), total)
    with open(out, "wb") as f:
        f.write(head)
        f.write(prefix)
        f.write(bytes(b_off - p_off - len(prefix)))
        f.write(bundle)
    h = hashlib.sha256()
    with open(out, "rb") as f:
        for blk in iter(lambda: f.read(1 << 22), b""):
            h.update(blk)
    print(f"container {out}: {total} B (prefix {len(prefix)} B at {p_off}, bundle {len(bundle)} B at {b_off}), "
          f"sha256 {h.hexdigest()}")


if __name__ == "__main__":
    main()
