#!/bin/sh
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# What heqk's hybrid signature check costs on an emulated Cortex-A9 (backlog B-2 and B-3). Bench only.
#   bench-sign.sh [z|s|2|3] [none|ed25519|slhdsa]      how the compiler optimises (z), and the part to build in (both)
# Needs what bench.sh needs.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
opt=${1:-z}
[ -z "${2:-}" ] || export PART="$2"
target=${CARGO_TARGET_DIR:-$here/../target}
cd "$here/.."

cargo build --release --locked --bin unit-node

part=$(printf '\037')
CARGO_ENCODED_RUSTFLAGS="-Ctarget-cpu=cortex-a9${part}-Clink-arg=-T$here/src/zynq/link.ld" \
CARGO_PROFILE_RELEASE_OPT_LEVEL="$opt" CARGO_PROFILE_RELEASE_LTO=fat \
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_PANIC=abort \
CARGO_TARGET_DIR="$target/sign-zynq-$opt-${2:-both}" \
    cargo build --release --locked -p unit-firmware --features zynq-sign --bin sign-zynq \
    --target armv7a-none-eabi -Zbuild-std=core -Zbuild-std-features=compiler-builtins-mem

built="$target/sign-zynq-$opt-${2:-both}/armv7a-none-eabi/release"
exec "$target/release/unit-node" measure "$built/sign-zynq" "$built/console.txt"
