#!/usr/bin/env bash
# heqk-boot-key-check.sh — RELEASE-BLOCKING gate: no DEV boot/AK signing keys in a RELEASE hboot.
# ADR 0046 / docs/design/heqk-signing-identity.md (security-auditor decision #5, raised to blocker).
#
# heqk's hboot compiles its root-of-trust pubkeys (boot-abi/src/verify.rs since M3.4) and its
# software Attestation Key (attest_keys.rs — INCLUDING the AK PRIVATE keys, AK_*_SK) directly into
# the boot binary. If a RELEASE image ships the DEV keys, the operator's laptop key becomes a
# production boot-RoT / AK master key (the dev *_SK live unencrypted under ~/heqk-sign/keys). This
# gate fingerprints every compiled-in key and FAILS a release build if any matches the known-dev
# block-list (os/build/heqk-dev-key-fingerprints.txt).
#
# Mirrors the house pattern of base/scripts/rbac-os-check.sh (known-dev-credential release gate).
#
# Usage: heqk-boot-key-check.sh [--mode release|debug]
#   MODE resolves: --mode arg  >  $HOOKPROBE_DEBUG_ACCESS (1 => debug)  >  default release.
#   release + a dev-fingerprint match => FATAL (exit 1). debug => WARN, allowed.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
REG="$ROOT/os/build/heqk-dev-key-fingerprints.txt"
# Boot root-of-trust pubkeys live in boot-abi/src/verify.rs since M3.4 (consolidated from the
# now-deleted hboot/src/trusted_keys.rs — one trust root shared by boot-time verify + OTA
# pre-flight). trusted_keys.rs kept in the list for robustness (gracefully skipped if absent).
# attest_keys.rs still carries the software-AK keys (incl. private AK_*_SK) in hboot.
KEYFILES=("$ROOT/os/kernel/boot-abi/src/verify.rs" "$ROOT/os/kernel/hboot/src/trusted_keys.rs" "$ROOT/os/kernel/hboot/src/attest_keys.rs")

# The boot root this build takes (HEQK_BOOT_ROOT, os/build/heqk_boot_root.py). For `release` the pair in
# release_root.rs is checked in place of the development pair in verify.rs, which such a build does not compile.
[ "${1:-}" = "--mode" ] && [ "${2:-}" = debug ] && export HOOKPROBE_DEBUG_ACCESS=1
[ "${1:-}" = "--mode" ] && [ "${2:-}" = release ] && export HOOKPROBE_DEBUG_ACCESS=0
BOOT_ROOT="$(python3 -I "$HERE/heqk_boot_root.py" select)" || exit 1
# Its HBoot does not compile the shared attestation key either (hboot feature `release-root`, F-13), so attest_keys.rs is
# not judged here; heqk_boot_root.py looks for those key bytes in the finished image.
if [ "$BOOT_ROOT" = release ]; then KEYFILES=("$ROOT/os/kernel/boot-abi/src/release_root.rs"); fi

MODE=""
if [ "${1:-}" = "--mode" ]; then MODE="${2:-}"; fi
if [ -z "$MODE" ]; then
  if [ "${HOOKPROBE_DEBUG_ACCESS:-0}" = "1" ]; then MODE=debug; else MODE=release; fi
fi

[ -f "$REG" ] || { echo "FATAL: dev-key registry missing: $REG" >&2; exit 1; }
command -v python3 >/dev/null || { echo "FATAL: python3 required for heqk-boot-key-check" >&2; exit 1; }

python3 - "$REG" "$MODE" "${KEYFILES[@]}" <<'PY'
import sys, re, hashlib, pathlib
reg_path, mode = sys.argv[1], sys.argv[2]
keyfiles = sys.argv[3:]

reg = {}
for line in pathlib.Path(reg_path).read_text().splitlines():
    s = line.strip()
    if not s or s.startswith("#"):
        continue
    fp = s.split()[0].lower()
    reg[fp] = s.partition("#")[2].strip() or "(no note)"

def byte_list(body):
    """The bytes of a Rust array body (0x07, 0x7, 7, 7u8), or None when it is written some other way."""
    try:
        v = [int(re.sub(r"_?u8$", "", t.strip()), 0) for t in re.sub(r"//[^\n]*", "", body).split(",") if t.strip()]
        return bytes(v)
    except ValueError:
        return None

hits, ak_secrets, empty, unread = [], [], [], []
for f in keyfiles:
    p = pathlib.Path(f)
    if not p.exists():
        continue
    txt = p.read_text()
    empty += re.findall(r'^pub const (RELEASE_\w+)\s*:[^=]*=\s*None\s*;', txt, re.M)
    # a key this check cannot read must stop the build: it could be a development key
    declared = set(re.findall(r'^pub (?:const|static mut) (\w+(?:PUBKEY|_SK|_PK))\s*:[^=]*\[u8;[^=]*=(?!\s*(?:None|put_in\())', txt, re.M))
    read = set()
    for m in re.finditer(r'pub (?:const|static mut) (\w+)\s*:\s*(?:Option<)?\[u8;\s*(\d+)\]>?\s*=\s*(?:Some\()?\[(.*?)\]\)?;', txt, re.S):
        name, n = m.group(1), int(m.group(2))
        b = byte_list(m.group(3))
        if b is None or len(b) != n:
            continue
        read.add(name)
        fp = hashlib.sha256(b).hexdigest()
        if fp in reg:
            hits.append((pathlib.Path(f).name, name, fp))
        if name.endswith("_SK") and any(b):
            ak_secrets.append((pathlib.Path(f).name, name))
    unread += [(p.name, name) for name in sorted(declared - read)]

for fn, name, fp in hits:
    print(f"  DEV-KEY MATCH: {name}  ({fn})  sha256={fp[:16]}…")
for fn, name in ak_secrets:
    print(f"  note: software-AK PRIVATE key compiled in: {name} ({fn}) "
          f"— a hardware-bound (OTP-derived) AK is the follow-on (B-1)")

if empty:
    sys.stderr.write("FATAL: the production boot root is empty: no key pair has been put in (boot-abi/src/release_root.rs).\n"
                     "       A bench image uses the development root: HOOKPROBE_DEBUG_ACCESS=1.\n")
    sys.exit(1)

if unread:
    sys.stderr.write("FATAL: key(s) this check cannot read (write them as a list of 32 bytes): " + ", ".join(f"{n} ({f})" for f, n in unread) + "\n")
    sys.exit(1)

if hits and mode != "debug":
    sys.stderr.write(
        f"FATAL: {len(hits)} DEV signing key(s) compiled into a RELEASE hboot — refusing.\n"
        "       Dev keys are for HOOKPROBE_DEBUG_ACCESS builds only. Provision production\n"
        "       keys under HSM custody before a release build. See\n"
        "       docs/design/heqk-signing-identity.md.\n")
    sys.exit(1)

if hits:
    print(f"OK (debug): {len(hits)} dev key(s) present — allowed only because MODE=debug.")
else:
    print("OK: no known-dev signing keys compiled into hboot.")
PY
