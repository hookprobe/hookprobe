#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# mkbootdir.sh — pack the heqk flash stub (ADR 0070) into an rpiboot boot directory:
#   OUT/bootfiles.bin   Raspberry Pi's 2712 boot firmware (from the bundled usbboot mass-storage-gadget64)
#   OUT/config.txt      boot_ramdisk=1: the firmware boots boot.img
#   OUT/boot.img        FAT ramdisk: config.txt (zero-Linux CM5 boot) + heqk8.img (HBoot + the hybrid-signed stub)
# The same three files the browser flasher serves (tools/flash/web, bootfiles.mjs lays config.txt + boot.img over
# bootfiles.bin). A host can also serve them with the bundled usbboot: `rpiboot -d OUT` (metal step M2, ADR 0070).
#
#   HEQK_KEYDIR=<keydir> os/kernel/flashstub/mkbootdir.sh OUT [SVN]
#   (with development keys in the tree add HOOKPROBE_DEBUG_ACCESS=1: the boot-key gate refuses them in a release build)
#
# Nothing is written to any device here. The stub writes the eMMC only after the host's VERIFY passes and a WRITE
# is sent (ADR 0070 D3); `verifyOnly` on the host side never sends one.
# HEQK_KEYDIR is required (never a silent default, same rule as os/build/make-cm5-heqk-image.sh). A development
# keydir gives a stub that reports release=0, which the host accepts only with allowDebugStub (bench).
set -euo pipefail
OUT="${1:?usage: HEQK_KEYDIR=<keydir> $0 OUT [SVN]}"; SVN="${2:-1}"
HERE="$(cd "$(dirname "$0")" && pwd)"; KROOT="$(cd "$HERE/.." && pwd)"; ROOT="$(cd "$KROOT/../.." && pwd)"
GADGET="$KROOT/tools/usbboot/mass-storage-gadget64"
[ -n "${HEQK_KEYDIR:-}" ] || { echo "FATAL: HEQK_KEYDIR is unset — refusing to pick a signing key for you" >&2; exit 1; }
[ -d "$HEQK_KEYDIR" ] || { echo "FATAL: HEQK_KEYDIR=$HEQK_KEYDIR is not a directory" >&2; exit 1; }
[ -f "$GADGET/bootfiles.bin" ] || { echo "FATAL: $GADGET/bootfiles.bin missing (bundled usbboot)" >&2; exit 1; }
for t in llvm-objcopy mformat mcopy; do command -v $t >/dev/null || { echo "FATAL: $t not on PATH" >&2; exit 1; }; done
SIGNER="${HEQK_SIGNER:-$ROOT/os/build/heqk-sign/target/release/heqk-sign}"
if [ ! -x "$SIGNER" ]; then
  ( cd "$ROOT/os/build/heqk-sign" && CARGO_TARGET_DIR="$ROOT/os/build/heqk-sign/target" cargo build --release )
fi
TGT=aarch64-unknown-none-softfloat
# one boot trust root for HBoot and the stub (os/build/heqk_boot_root.py); mkimage-hboot.sh checks the image
HEQK_BOOT_ROOT="$(python3 -I "$ROOT/os/build/heqk_boot_root.py" select)"; export HEQK_BOOT_ROOT
ROOT_FEATURE=""; HBOOT_ROOT=""  # HBoot has its own feature: it also leaves out the shared attestation key
if [ "$HEQK_BOOT_ROOT" = release ]; then ROOT_FEATURE="boot-abi/release-root"; HBOOT_ROOT=release-root; fi
echo "== boot trust root: $HEQK_BOOT_ROOT"
echo "== HBoot"
( cd "$KROOT" && cargo build -p hboot --release --features "$HBOOT_ROOT" )
HBOOT="${CARGO_TARGET_DIR:-$KROOT/target}/$TGT/release/hboot"
echo "== flash stub (--features flashstub: the whole-eMMC write gate; never in a device image)"
( cd "$HERE" && env -u CARGO_TARGET_DIR cargo build --release --features "flashstub,$ROOT_FEATURE" --target $TGT \
    -Z build-std=core,alloc,compiler_builtins -Z build-std-features=compiler-builtins-mem )
STUB_ELF="$HERE/target/$TGT/release/flashstub"
mkdir -p "$OUT"; W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
llvm-objcopy -O binary "$STUB_ELF" "$W/stub.bin"
echo "== hybrid-sign (ed25519 + SLH-DSA), svn $SVN"
SVN="$SVN" KEYDIR="$HEQK_KEYDIR" SIGNER="$SIGNER" "$KROOT/cm5-boot/mkimage-hboot.sh" "$HBOOT" "$W/stub.bin" "$W/heqk8.img"
# The ramdisk's config.txt: the zero-Linux CM5 boot (cm5-boot/config-nolinux.txt) plus the second-stage UART.
cat > "$W/config.txt" <<'EOF'
arm_64bit=1
enable_uart=1
enable_rp1_uart=1
uart_2ndstage=1
disable_overscan=1
pciex4_reset=0
[cm5]
kernel=heqk8.img
kernel_address=0x80000
os_check=0
EOF
SZ=$(( ( $(stat -c %s "$W/heqk8.img") / 1048576 + 4 ) ))   # MiB, with headroom for FAT metadata
rm -f "$OUT/boot.img"; dd if=/dev/zero of="$OUT/boot.img" bs=1M count="$SZ" status=none
mformat -i "$OUT/boot.img" -F :: 2>/dev/null || mformat -i "$OUT/boot.img" ::
mcopy -i "$OUT/boot.img" "$W/config.txt" "$W/heqk8.img" ::
cp "$GADGET/bootfiles.bin" "$OUT/bootfiles.bin"
printf 'boot_ramdisk=1\nuart_2ndstage=1\n' > "$OUT/config.txt"
echo "== $OUT"
( cd "$OUT" && sha256sum bootfiles.bin config.txt boot.img )
mdir -i "$OUT/boot.img" :: 2>/dev/null | grep -E "heqk8|config" || true
echo "stub payload $(stat -c %s "$W/stub.bin") B, heqk8.img $(stat -c %s "$W/heqk8.img") B, svn $SVN, keydir $(basename "$HEQK_KEYDIR")"
