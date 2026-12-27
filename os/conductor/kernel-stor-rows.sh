#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#
# Run the kernel's storage rows against a commit, before a change to hsp-core, hpsf or hsp-link goes up.
#
# The kernel's storage service (os/kernel, HomePods') builds these crates unchanged, and its rows are not in
# CI: #2990 renamed a label here and [P-stor-hsp] failed on main unseen. This builds the kernel of the given
# commit with the storage service inside HTP v2 sessions (feature htpstor, which includes storsvc), boots it
# once under QEMU with the command line of os/kernel/validate.sh, and reads the kernel's own lines.
#
# It is not the kernel's gate: no disk rows ([P-stor-disk], [P-stor-nvme]), nothing but the storage and
# session lines read. For the whole gate: HEQK_VALIDATE_FEATX=storsvc os/kernel/validate.sh.
# It changes nothing under os/kernel and nothing in the checkout it is called from: the build runs in a
# worktree of its own, which is removed at the end with its build folder.
#
#   os/conductor/kernel-stor-rows.sh [commit]      default: HEAD
#
# Exit 0: every row says PASS. 1: a row says FAIL or is missing. 2: it could not build or boot.
# Needs: qemu-system-aarch64, and the compiler os/kernel/rust-toolchain.toml names with rust-src,
# aarch64-unknown-none-softfloat and wasm32-wasip1.
set -euo pipefail

ROWS="P-stor-svc P-stor-engine P-stor-reclaim P-stor-v6 P-stor-seed P-stor-hsp P-stor-session P-htp-stor"
FEATURES="netsvc,securechannel,securechannel-selftest,wasmhost,wpa3,smpboot,htpstor"

ref="${1:-HEAD}"
repo="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
commit="$(git -C "$repo" rev-parse --verify "${ref}^{commit}")"

command -v qemu-system-aarch64 >/dev/null || { echo "qemu-system-aarch64 is not installed" >&2; exit 2; }

# Without rustup, cargo does not read rust-toolchain.toml: put the named compiler first on the path.
if ! command -v rustup >/dev/null; then
  channel="$(sed -n 's/^channel *= *"\(.*\)".*/\1/p' "$repo/os/kernel/rust-toolchain.toml")"
  for bin in "$HOME"/.rustup/toolchains/"$channel"-*/bin; do
    [ -x "$bin/cargo" ] && PATH="$bin:$PATH"
  done
  rustc --version | grep -q nightly || { echo "the compiler $channel is not installed under ~/.rustup/toolchains" >&2; exit 2; }
fi

if pgrep -f qemu-system-aarch64 >/dev/null; then
  echo "another QEMU is running on this machine: timed rows can fail for that reason alone" >&2
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/kernel-stor-rows.XXXXXX")"
cleanup() {
  git -C "$repo" worktree remove --force "$work/tree" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

git -C "$repo" worktree add -q --detach "$work/tree" "$commit"
echo "kernel storage rows at $(git -C "$repo" log --oneline -1 "$commit" | cut -c1-72)"

if ! (cd "$work/tree/os/kernel" && CARGO_TARGET_DIR="$work/target" cargo build --features "$FEATURES") >"$work/build.log" 2>&1; then
  tail -n 40 "$work/build.log" >&2
  echo "the kernel did not build" >&2
  exit 2
fi

# The kernel ends the run itself (semihosting exit); the timeout is for a kernel that hangs.
timeout 900 qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 4 -m 6G -nographic -serial mon:stdio -semihosting \
  -global virtio-mmio.force-legacy=false -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
  -kernel "$work/target/aarch64-unknown-none-softfloat/debug/kernel" </dev/null >"$work/boot.log" 2>&1 || {
  tail -n 20 "$work/boot.log" >&2
  echo "the kernel did not boot to its end" >&2
  exit 2
}

bad=0
for row in $ROWS; do
  line="$(grep -a -F "[$row] " "$work/boot.log" | tail -n 1 || true)"
  case "$line" in
    *"[$row] PASS"*) echo "  [$row] PASS" ;;
    "") echo "  [$row] MISSING"; bad=1 ;;
    *)
      echo "  [$row] FAIL"
      # The items of the row that are false, one a line.
      echo "$line" | tr '|' '\n' | grep -F '=false' | sed 's/^ */      /' | cut -c1-300
      bad=1
      ;;
  esac
done
exit "$bad"
