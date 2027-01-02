#!/bin/sh
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Builds the unit's firmware for an emulated Cortex-A9, runs it in QEMU against unit-node and prints what it measured.
#   bench.sh [z|s|2|3]      how the compiler optimises; z (small) unless given
# Needs cargo of the pinned nightly with rust-src, and qemu-system-arm. Bench only: nothing here runs on a board.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
opt=${1:-z}
target=${CARGO_TARGET_DIR:-$here/../target}
cd "$here/.."

cargo build --release --locked --bin unit-node

# a path may hold spaces, so the flags are parted by the character cargo has for that
part=$(printf '\037')
CARGO_ENCODED_RUSTFLAGS="-Ctarget-cpu=cortex-a9${part}-Clink-arg=-T$here/src/zynq/link.ld" \
CARGO_PROFILE_RELEASE_OPT_LEVEL="$opt" CARGO_PROFILE_RELEASE_LTO=fat \
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_PANIC=abort \
CARGO_TARGET_DIR="$target/unit-zynq-$opt" \
    cargo build --release --locked -p unit-firmware --features zynq-bench --bin unit-zynq \
    --target armv7a-none-eabi -Zbuild-std=core -Zbuild-std-features=compiler-builtins-mem

built="$target/unit-zynq-$opt/armv7a-none-eabi/release"
exec "$target/release/unit-node" run "$built/unit-zynq" "$built/console.txt"
