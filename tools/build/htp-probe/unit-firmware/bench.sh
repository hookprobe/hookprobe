#!/bin/sh
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Builds the unit's firmware for an emulated Cortex-A9, runs it in QEMU against unit-node and prints what it measured.
#   bench.sh [z|s|2|3]             how the compiler optimises; z (small) unless given
#   bench.sh [z|s|2|3] update      with slots for an image: a good one is offered and kept, a changed one is refused
# Needs cargo of the pinned nightly with rust-src, and qemu-system-arm. Bench only: nothing here runs on a board.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
opt=${1:-z}
what=run features=zynq-bench
[ "${2:-}" != update ] || what=update features=zynq-update
target=${CARGO_TARGET_DIR:-$here/../target}
cd "$here/.."

cargo build --release --locked --bin unit-node

# a path may hold spaces, so the flags are parted by the character cargo has for that
part=$(printf '\037')
CARGO_ENCODED_RUSTFLAGS="-Ctarget-cpu=cortex-a9${part}-Clink-arg=-T$here/src/zynq/link.ld" \
CARGO_PROFILE_RELEASE_OPT_LEVEL="$opt" CARGO_PROFILE_RELEASE_LTO=fat \
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_PANIC=abort \
CARGO_TARGET_DIR="$target/unit-zynq-$opt-$what" \
    cargo build --release --locked -p unit-firmware --features $features --bin unit-zynq \
    --target armv7a-none-eabi -Zbuild-std=core -Zbuild-std-features=compiler-builtins-mem

built="$target/unit-zynq-$opt-$what/armv7a-none-eabi/release"
exec "$target/release/unit-node" $what "$built/unit-zynq" "$built/console.txt"
