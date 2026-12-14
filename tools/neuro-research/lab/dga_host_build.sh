#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Build the kernel's Shield DGA scorer (os/kernel/kernel/src/dga.rs) UNCHANGED for the host: everything above the
# `[P-dga]` selftest doc comment, plus a stdin main printing "<score>\t<name>" per line. Docs 105 §7 and 106.
# Usage: dga_host_build.sh <repo root> <out dir>   (needs a rustc on PATH; the Neuro private nightly works)
set -euo pipefail
K="$1/os/kernel/kernel/src/dga.rs"; O="$2"; mkdir -p "$O"
n=$(grep -n '^/// `\[P-dga\]`' "$K" | cut -d: -f1)
{ echo '#![allow(dead_code)]'; head -n $((n-1)) "$K"; cat <<'EOF'
use std::io::BufRead;
fn main() {
    // one name per line on stdin -> "<score>\t<name>"
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let l = line.unwrap();
        println!("{}\t{}", score(l.as_bytes()), l);
    }
}
EOF
} > "$O/dga_host.rs"
rustc -O --edition 2021 -o "$O/dga_host" "$O/dga_host.rs"
shasum -a 256 "$K" "$O/dga_host.rs"
