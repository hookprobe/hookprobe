#!/usr/bin/env bash
# make-cm5-heqk-image.sh — Track C (ADR 0043 / MIGRATION-heqk.md Phase M1) build seam.
#
# Builds the heqk MICROKERNEL substrate image for the CM5 rpi-native tier and stages the
# CM5 boot-partition contents. This is the Amber (operator-reviewed) BUILD step; the FLASH
# is a separate Red step performed by the operator via os/kernel/cm5-boot/flash-now.sh
# (rpiboot mass-storage) — never automated here.
#
# heqk lives at os/kernel as its OWN nightly no_std / build-std / aarch64-none-softfloat
# Cargo workspace (rust-toolchain.toml + .cargo/config scoped to that dir; the root Wasm
# workspace excludes it — see the repo Cargo.toml). We invoke heqk's own proven build+sign
# chain by-reference; nothing about heqk's toolchain leaks into the hookprobe-os workspace.
#
# Scope discipline (ADR 0043): this is a PARALLEL CM5 substrate variant. It does NOT replace
# the shipping Linux rpi-native image (make-pi-image.sh) and must not be wired into the
# default Pi build until the M2 gates (P8 rule-parity + the 0.7 enforcement-separation
# matrix + Gate R) pass on heqk metal.
#
# Signing keys and builds are separated: HEQK_KEYDIR (and KEYDIR / SIGNER) leave the environment before the first
# cargo call, and only the sign step is given them. The key files are still readable by this user, so for custody
# sign ATTESTED payloads on a host that builds nothing from the dependency tree:
#   HEQK_ATTESTED_SUMS=SHA256SUMS HEQK_ATTESTED_HBOOT=heqk-<tag>-hboot.elf HEQK_ATTESTED_KERNEL=heqk-<tag>-ap.elf \
#   HEQK_ATTESTED_INFO=heqk-<tag>-build.txt SVN=<the release's security version>
# (the files of the release workflow; verify SHA256SUMS's provenance with `gh attestation verify` first). Each file
# must hash to the line that names it in the list, or nothing is signed; neither HBoot nor the kernel is rebuilt.
# (heqk-sign is still built here if missing: build it beforehand, or point HEQK_SIGNER at it.)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
HEQK="$ROOT/os/kernel"
OUT="${OUT:-$ROOT/os/build/generated/cm5-heqk}"

# Feature set: hboot (attested EL2 boot) + prod (the running IDS/IPS sensor loop). Add p10bt
# for the Bluetooth LE-scan sensor path; omit for a faster boot.
FEATURES_GIVEN="${FEATURES:+1}"   # an explicit FEATURES must match an attested build (below)
FEATURES="${FEATURES:-prod}"
# FEATURES=shipping = the shipping Wi-Fi AP flavour, read from tools/ci/shipping-features.txt (one source of truth)
if [ "$FEATURES" = shipping ]; then FEATURES=$(grep -v "^#" "$(cd "$(dirname "$0")/../.." && pwd)/tools/ci/shipping-features.txt" | tr -d "[:space:]"); fi
# IMG_DIR: where the signed heqk8.img / heqk8-b.img are assembled. Default = the historical shared
# cm5-boot/ (unchanged for existing flows); concurrent builders (the image factory, other
# sessions) MUST pass a private dir — two builds writing cm5-boot/ race each other's flashes.
IMG_DIR="${IMG_DIR:-$HEQK/cm5-boot}"
# CARGO_TARGET_DIR is honoured as-is; set it per build job for the same reason.
SVN_GIVEN="${SVN:+1}"   # attested signing never falls back to 1 (below)
SVN="${SVN:-1}"
TMPDIRS=()
trap 'rm -rf "${TMPDIRS[@]}"' EXIT

# heqk is flattened into the monorepo (its history was inherited via -s ours merge,
# ADR 0046) — it is a subdir, not a nested repo, so probe for the workspace markers,
# not a $HEQK/.git that no longer exists.
[ -f "$HEQK/Cargo.toml" ] && [ -f "$HEQK/rust-toolchain.toml" ] && [ -d "$HEQK/kernel" ] || {
  echo "FATAL: heqk workspace not found at $HEQK (expected Cargo.toml + rust-toolchain.toml + kernel/)"; exit 1; }
command -v llvm-objcopy >/dev/null || { echo "FATAL: llvm-objcopy not on PATH"; exit 1; }

# ── Fail-closed boot-signing keydir (ADR 0046 / docs/design/heqk-signing-identity.md) ──────
# mkimage-hboot.sh otherwise SILENTLY defaults KEYDIR/SIGNER to ~/heqk-sign — i.e. it would sign
# the CM5 boot ROOT-OF-TRUST with whatever dev key sits in one operator's $HOME, with no
# indication. Require the keydir to be chosen EXPLICITLY; never fall through to $HOME. (The rest
# of the plumbing — an in-tree vendored heqk-sign, os/build/gen-heqk-dev-keys.sh, and the
# release-BLOCKING dev-key-in-prod fingerprint gate — is tracked in the design note.)
if [ -z "${HEQK_KEYDIR:-}" ]; then
  echo "FATAL: HEQK_KEYDIR is unset — refusing to silently sign the CM5 boot root-of-trust" >&2
  echo "       with the dev key in ~/heqk-sign. Set HEQK_KEYDIR to a keydir holding the" >&2
  echo "       ed25519 + slh-dsa-sha2-128s signing keys (dev/CI: a generated dev keydir;" >&2
  echo "       production: an HSM-backed keydir). See docs/design/heqk-signing-identity.md." >&2
  exit 1
fi
[ -d "$HEQK_KEYDIR" ] || { echo "FATAL: HEQK_KEYDIR=$HEQK_KEYDIR is not a directory" >&2; exit 1; }
# Only the sign step below sees the keys: no cargo, rustc or build script inherits them.
unset SIGN_KEYDIR
SIGN_KEYDIR="$HEQK_KEYDIR"
unset HEQK_KEYDIR KEYDIR SIGNER
export -n HEQK_SIGNER 2>/dev/null || true

# A release carries HookProbe's own public settings key, from the source, unless another one is named.
if [ "${HOOKPROBE_DEBUG_ACCESS:-0}" != 1 ] && [ -z "${HEQK_POLICY_PUBKEY:-}" ]; then
  HEQK_POLICY_PUBKEY="$(python3 -I "$ROOT/os/build/heqk_boot_root.py" policy-pubkey)"; export HEQK_POLICY_PUBKEY
fi

# Attested payloads (see the header): private copies are checked, and the copies are what gets signed.
ATTESTED=0
if [ -n "${HEQK_ATTESTED_SUMS:-}${HEQK_ATTESTED_HBOOT:-}${HEQK_ATTESTED_KERNEL:-}${HEQK_ATTESTED_INFO:-}" ]; then
  ATTESTED=1
  AT="$(mktemp -d)"; TMPDIRS+=("$AT")
  [ -f "${HEQK_ATTESTED_SUMS:-}" ] || { echo "FATAL: HEQK_ATTESTED_SUMS (the attested SHA256SUMS) is not a file" >&2; exit 1; }
  cp "$HEQK_ATTESTED_SUMS" "$AT/.sums"
  for v in HEQK_ATTESTED_HBOOT HEQK_ATTESTED_KERNEL HEQK_ATTESTED_INFO; do
    f="${!v:-}"
    [ -f "$f" ] || { echo "FATAL: $v is not a file — attested signing takes all four HEQK_ATTESTED_* files" >&2; exit 1; }
    n="$(basename "$f")"
    cp "$f" "$AT/$n"
    h="$(sha256sum "$AT/$n" | cut -d' ' -f1)"
    grep -Fqx -- "$h  $n" "$AT/.sums" || { echo "FATAL: $n (sha256 $h) is not in the attested digest list — refusing to sign" >&2; exit 1; }
  done
  HBOOT_ELF="$AT/$(basename "$HEQK_ATTESTED_HBOOT")"
  KERNEL_ELF="$AT/$(basename "$HEQK_ATTESTED_KERNEL")"
  info() { sed -n "s/^$1=//p" "$AT/$(basename "$HEQK_ATTESTED_INFO")" | head -1; }
  A_FEATURES="$(info features)"
  [ -n "$A_FEATURES" ] || { echo "FATAL: the attested build info names no features" >&2; exit 1; }
  [ -z "$FEATURES_GIVEN" ] || [ "$FEATURES" = "$A_FEATURES" ] || { echo "FATAL: FEATURES=$FEATURES but the attested kernel was built with $A_FEATURES" >&2; exit 1; }
  FEATURES="$A_FEATURES"
  [ "$(info policy_pubkey)" = "${HEQK_POLICY_PUBKEY:-}" ] || { echo "FATAL: the attested kernel carries another operator policy key than HEQK_POLICY_PUBKEY (or one of the two has none)" >&2; exit 1; }
  [ "$(info policy_gen_floor)" = "${HEQK_POLICY_GEN_FLOOR:-0}" ] || { echo "FATAL: the attested kernel has policy generation floor $(info policy_gen_floor), HEQK_POLICY_GEN_FLOOR is ${HEQK_POLICY_GEN_FLOOR:-0}" >&2; exit 1; }
  # The security version is what the rollback floor compares: a forgotten variable would sign the release as version 1.
  [[ "$(info svn)" =~ ^[1-9][0-9]*$ ]] || { echo "FATAL: the attested build info names no security version (svn=)" >&2; exit 1; }
  [ -n "$SVN_GIVEN" ] || { echo "FATAL: SVN is not set: name the security version to sign (the attested build says $(info svn))" >&2; exit 1; }
  [ "$SVN" = "$(info svn)" ] || { echo "FATAL: SVN=$SVN but the attested build is security version $(info svn)" >&2; exit 1; }
  if [ "${HOOKPROBE_DEBUG_ACCESS:-0}" != 1 ]; then
    # The key gate below reads this checkout's sources: it must be the commit the payloads were built from.
    [ "$(info git)" = "$(git -C "$ROOT" rev-parse HEAD)" ] || { echo "FATAL: this checkout is not the commit of the attested build ($(info git))" >&2; exit 1; }
  fi
  [ -z "${HBOOT_FEATURES:-}" ] || { echo "FATAL: HBOOT_FEATURES has no effect on an attested HBoot" >&2; exit 1; }
fi

# In-tree vendored signer (os/build/heqk-sign) — NOT the external ~/heqk-sign. Build if missing.
HEQK_SIGNER="${HEQK_SIGNER:-$ROOT/os/build/heqk-sign/target/release/heqk-sign}"
if [ ! -x "$HEQK_SIGNER" ] && [ -f "$ROOT/os/build/heqk-sign/Cargo.toml" ]; then
  echo "== building in-tree heqk-sign (os/build/heqk-sign)"
  # Pin the target dir: the factory exports CARGO_TARGET_DIR for heqk, which would otherwise put
  # the signer binary somewhere this check never looks (fresh checkout → "not executable").
  ( cd "$ROOT/os/build/heqk-sign" && CARGO_TARGET_DIR="$ROOT/os/build/heqk-sign/target" cargo build --release )
fi
[ -x "$HEQK_SIGNER" ] || { echo "FATAL: heqk-sign not executable at $HEQK_SIGNER — build os/build/heqk-sign or set HEQK_SIGNER" >&2; exit 1; }

# Release-BLOCKING boot-key gate (ADR 0046 / security-auditor decision #5): a RELEASE build must
# not compile DEV boot/AK keys into hboot. Mode resolves from HOOKPROBE_DEBUG_ACCESS (default
# release → FATAL on dev keys; debug → allowed). Checks the source trusted_keys.rs/attest_keys.rs.
"$ROOT/os/build/heqk-boot-key-check.sh"

# The boot trust root, one for HBoot and the kernel (it verifies a network update with the same keys): the
# development pair in a debug image, the production pair in a release. mkimage-hboot.sh checks the finished image.
HEQK_BOOT_ROOT="$(python3 -I "$ROOT/os/build/heqk_boot_root.py" select)"; export HEQK_BOOT_ROOT
ROOT_FEATURE=""; HBOOT_ROOT=""  # HBoot has its own feature: it also leaves out the shared attestation key
if [ "$HEQK_BOOT_ROOT" = release ]; then ROOT_FEATURE="boot-abi/release-root"; HBOOT_ROOT=release-root; fi
echo "== [M1] boot trust root: $HEQK_BOOT_ROOT"

# Decision record D-RPMB: the irreversible RPMB key write exists only in an explicit manufacturing build. Debug or
# release, a product image never carries it; the operator names the operation to build it at all.
case ",$FEATURES," in
  *,rpmb-provision,*) [ "${HEQK_MANUFACTURING_OP:-}" = rpmb-provision ] || { echo "FATAL: rpmb-provision (irreversible RPMB key write) is a manufacturing-only build — set HEQK_MANUFACTURING_OP=rpmb-provision for that one operation" >&2; exit 1; } ;;
esac

# ADR 0059 step 4a: the shell's development-only extras (hsh-dev) never ship. The production web carrier is the
# separate `hsh` feature (carried by apmc); the UART transport is still the operator's open decision (hsh spec R6).
case ",$FEATURES," in
  *,hsh-dev,*) [ "${HOOKPROBE_DEBUG_ACCESS:-0}" = 1 ] || { echo "FATAL: hsh-dev (development shell transport) in a release build" >&2; exit 1; } ;;
esac
# ADR 0065 S4: Wi-Fi fault injection is a bench feature — never in a release image.
case ",$FEATURES," in
  *,wifi-inject,*) [ "${HOOKPROBE_DEBUG_ACCESS:-0}" = 1 ] || { echo "FATAL: wifi-inject (bench Wi-Fi fault injection) in a release build" >&2; exit 1; } ;;
esac

# Release-BLOCKING config-key gate (ADR 0059 Phase 0.5, C4): a RELEASE build of a device profile (it serves
# Mission Control or the AP) must carry the operator configuration key — without it the device accepts UNSIGNED
# WAN.TXT / WIFI.TXT / POLICY.TXT (anyone with the card reconfigures it). Debug builds may omit it (they boot
# with "CONFIG UNPROTECTED" on the console and in /api/anchor).
case ",$FEATURES," in
  *,prod,*|*,prod-mc,*|*,mcserve,*|*,apmc,*)
    if [ -z "${HEQK_POLICY_PUBKEY:-}" ]; then
      if [ "${HOOKPROBE_DEBUG_ACCESS:-0}" = 1 ]; then
        echo "WARNING: no HEQK_POLICY_PUBKEY — this DEBUG image accepts unsigned configuration (CONFIG UNPROTECTED)" >&2
      else
        echo "FATAL: release build of a device profile ($FEATURES) without HEQK_POLICY_PUBKEY — it would accept unsigned WAN/WIFI/POLICY (ADR 0059 0.5). Pass --policy-key, or HOOKPROBE_DEBUG_ACCESS=1 for a debug image." >&2
        exit 1
      fi
    fi ;;
esac

# A release image: no bench Wi-Fi key (read at compile time), and only release features in the resolved graph.
if [ "${HOOKPROBE_DEBUG_ACCESS:-0}" != 1 ]; then
  [ -z "${HEQK_AP_PSK:-}" ] || { echo "FATAL: HEQK_AP_PSK is set — a release image never carries a bench Wi-Fi key" >&2; exit 1; }
  GUARD_FEATURES="$FEATURES"
  # The one-off manufacturing build (checked above) is allowed its named operation and nothing else.
  if [ "${HEQK_MANUFACTURING_OP:-}" = rpmb-provision ]; then
    GUARD_FEATURES="$(printf '%s' "$FEATURES" | tr ',' '\n' | grep -vx rpmb-provision | paste -sd, -)"
  fi
  python3 -I "$ROOT/tools/ci/shipping_guard.py" --features "$GUARD_FEATURES"
fi

echo "== [M1] building heqk substrate (features=$FEATURES svn=$SVN) at $HEQK"
cd "$HEQK"

# Pre-flight assurance gate (heqk's own always-on V&V): the verifier soundness harness must
# pass before we sign an image (mirrors heqk BUILD_FLASH_PLAN.md §1).
#
# The harness binary is written next to $OUT, so $OUT's parent MUST exist first. It used to
# be created 16 lines BELOW this gate, so on any tree where os/build/generated/ did not
# already exist (a fresh clone, CI, or a git worktree) rustc could not create the output
# file and the gate aborted — and because stderr went to /dev/null, a MISSING DIRECTORY
# reported itself as "verifier harness failed", i.e. as BPF verifier UNSOUNDNESS. That is
# the most alarming false alarm this codebase can raise. Create the directory here, and keep
# a build failure and a real soundness failure clearly distinguishable.
mkdir -p "$(dirname "$OUT")"
if [ -f tools/verifier-harness.rs ]; then
  VH_LOG="$(mktemp)"
  if ! rustc --edition 2021 -O tools/verifier-harness.rs -o "$OUT.vh" 2>"$VH_LOG"; then
    echo "FATAL: could not BUILD the verifier harness (toolchain/path problem, NOT a soundness failure):" >&2
    sed 's/^/    /' "$VH_LOG" >&2
    rm -f "$VH_LOG"; exit 1
  fi
  if ! "$OUT.vh" >/dev/null; then
    echo "FATAL: verifier soundness harness FAILED — the BPF verifier abstract domain is UNSOUND. Do NOT sign this image." >&2
    rm -f "$VH_LOG" "$OUT.vh"; exit 1
  fi
  echo "== [M1] verifier soundness harness PASS"
  rm -f "$VH_LOG" "$OUT.vh"
fi

if [ "$ATTESTED" = 1 ]; then
  echo "== [M1] signing attested payloads (no HBoot or kernel build)"
else
# HBOOT_FEATURES (bench only, e.g. `t0inv` = ADR 0062 T0 read-only inventory): HBoot features are not in the kernel
# graph the shipping guard resolves, so this script refuses them in any release build. Unset = the default HBoot.
if [ -n "${HBOOT_FEATURES:-}" ]; then
  [ "${HOOKPROBE_DEBUG_ACCESS:-0}" = 1 ] || { echo "FATAL: HBOOT_FEATURES=$HBOOT_FEATURES is bench-only — set HOOKPROBE_DEBUG_ACCESS=1 for a debug image" >&2; exit 1; }
  echo "WARNING: HBoot built with bench features: $HBOOT_FEATURES (DEBUG image, never ship)" >&2
  cargo build -p hboot --release --features "$HBOOT_FEATURES,$HBOOT_ROOT"
else
  cargo build -p hboot --release --features "$HBOOT_ROOT"
fi
export HEQK_GIT="${HEQK_GIT:-$(git -C "$(dirname "$0")" rev-parse --short=10 HEAD 2>/dev/null || echo unknown)}"  # [ID] line
cargo build -p kernel --features "$FEATURES,$ROOT_FEATURE" --release
TDIR="${CARGO_TARGET_DIR:-target}"
HBOOT_ELF="$TDIR/aarch64-unknown-none-softfloat/release/hboot"
KERNEL_ELF="$TDIR/aarch64-unknown-none-softfloat/release/kernel"
fi

KBIN="$(mktemp -d)"; TMPDIRS+=("$KBIN"); KBIN="$KBIN/kernel.bin"
llvm-objcopy -O binary "$KERNEL_ELF" "$KBIN"

# Hybrid-sign (ed25519 + SLH-DSA) + assemble the combined hboot image = the CM5 kernel8 drop-in.
SVN="$SVN" KEYDIR="$SIGN_KEYDIR" SIGNER="$HEQK_SIGNER" ./cm5-boot/mkimage-hboot.sh \
  "$HBOOT_ELF" "$KBIN" "$IMG_DIR/heqk8.img"

# Stage the CM5 boot-partition contents (what flash-now.sh copies onto the FAT boot part).
mkdir -p "$OUT"
cp -f "$IMG_DIR/heqk8.img" "$OUT/"
# A/B slot B: seed with the CURRENT image (both slots start identical; OTA later replaces
# B with a new candidate). Previously this copied a STALE leftover cm5-boot/heqk8-b.img,
# so slot B could be an old image lacking the running build's logic (breaks tryboot-confirm).
cp -f "$IMG_DIR/heqk8.img" "$IMG_DIR/heqk8-b.img"
cp -f "$IMG_DIR/heqk8-b.img" "$OUT/"                                        # A/B slot B == slot A (current image)
[ -f cm5-boot/config.txt ] && cp -f cm5-boot/config.txt "$OUT/"          # kernel=heqk8.img + pciex4_reset=0
[ -f cm5-boot/tryboot.txt ] && cp -f cm5-boot/tryboot.txt "$OUT/"        # A/B tryboot
SHA="$(sha256sum "$IMG_DIR/heqk8.img" | cut -d' ' -f1)"

echo "== [M1] staged CM5 heqk boot set -> $OUT"
ls -la "$OUT" | sed 's/^/     /'
echo "== [M1] heqk8.img sha256=$SHA"
echo "== NEXT (Red / operator): put the CM5 in rpiboot, then run:"
echo "     sudo $HEQK/cm5-boot/flash-now.sh   (old layout only; for a disk with heqk8-a.img see tools/flash/README.md)"
echo "   (device_tree=bcm2712-rpi-cm5-cm5io.dtb + the CYW43455 firmware must be present on the"
echo "    boot partition; the WiFi/BT blobs are staged by $HEQK/cm5-boot/stage-wifi-firmware.sh)"
