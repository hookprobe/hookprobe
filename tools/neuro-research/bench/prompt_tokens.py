#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 67: token counts of the explainer prompt and its cacheable prefix, with the model's own tokenizer.

Input: directories written by `promptparts <context> <dir>` (prompt.txt, sys_window.txt, sys_empty.txt).
For each: the whole prompt's tokens; the prefix identical in every prompt (the system text up to the first byte that
depends on the window's ids); the prefix if the whole system prompt were static; projected device minutes from the
metal figures (14.662 s per 16-token prefill pass, 1.205 s per answer token, ANS answer tokens).
Usage: prompt_tokens.py <tokenizer.json> <dir> ...
"""
import os, sys
from tokenizers import Tokenizer

PASS, TOK, ANS = 14.662, 1.205, 184


def common(a, b):
    k = 0
    while k < min(len(a), len(b)) and a[k] == b[k]:
        k += 1
    return k


def minutes(n):
    return (-(-n // 16) * PASS + ANS * TOK) / 60


T = Tokenizer.from_file(sys.argv[1])
enc = lambda s: T.encode(s, add_special_tokens=False).ids
print("%-22s %6s %6s %7s | %6s %6s %6s" % ("window", "tokens", "fixed", "sys_all", "now", "A", "B"))
for d in sys.argv[2:]:
    full = enc(open(os.path.join(d, "prompt.txt")).read())
    sw, se = open(os.path.join(d, "sys_window.txt")).read(), open(os.path.join(d, "sys_empty.txt")).read()
    fixed = common(full, enc("<|im_start|>system\n" + sw[:common(sw, se)]))
    sysall = common(full, enc("<|im_start|>system\n" + sw))
    n = len(full)
    print("%-22s %6d %6d %7d | %6.1f %6.1f %6.1f" % (os.path.basename(os.path.normpath(d)), n, fixed, sysall,
                                                     minutes(n), minutes(n - fixed), minutes(n - sysall)))
