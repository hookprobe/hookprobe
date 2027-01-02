#!/usr/bin/env bash
# heqk-boot-key-check.sh — RELEASE-BLOCKING gate: no DEV boot/AK signing keys in a RELEASE hboot.
# ADR 0046 / docs/design/heqk-signing-identity.md (security-auditor decision #5, raised to blocker).
#
# heqk's hboot compiles its root-of-trust pubkeys (boot-abi/src/verify.rs since M3.4) and its
# software Attestation Key (attest_keys.rs — INCLUDING the AK PRIVATE keys, AK_*_SK) directly into
# the boot binary. If a RELEASE image ships the DEV keys, the operator's laptop key becomes a
# production boot-RoT / AK master key (the dev *_SK live unencrypted under ~/heqk-sign/keys).
#
# A RELEASE build fails closed. It is refused when:
#   * an expected key constant cannot be found or parsed;
#   * the production root is empty, or a key is written in a form this check cannot read (a debug build too);
#   * any *_SK constant is non-zero (a private key compiled into the boot binary);
#   * any public key is not on the production allow-list (os/build/heqk-prod-key-fingerprints.txt: one line per key,
#     <sha256 of the public key bytes>  # <constant name>; no such file = an empty list);
#     an all-zero AK_*_PK means "no software AK" and needs no entry;
#   * any key matches the known-dev block-list (os/build/heqk-dev-key-fingerprints.txt);
#   * a key for signed packages (kernel/src/trustkeys.rs: WORKLOAD, MODEL) is missing, is not on the production
#     allow-list, or is a key that something else uses too. An empty slot would verify under the boot root;
#   * the key for the pages of a website (kernel/src/sitepages.rs: KEY) is not on the production allow-list, or is a key that
#     something else uses too, the settings key included. It may be empty: then no website is shown.
#
# Mirrors the house pattern of base/scripts/rbac-os-check.sh (known-dev-credential release gate).
#
# Usage: heqk-boot-key-check.sh [--mode release|debug]
#   MODE resolves: --mode arg  >  $HOOKPROBE_DEBUG_ACCESS (1 => debug)  >  default release.
#   release + any of the above => FATAL (exit 1). debug => WARN, allowed.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
REG="$ROOT/os/build/heqk-dev-key-fingerprints.txt"
ALLOW="$ROOT/os/build/heqk-prod-key-fingerprints.txt"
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

PACKAGES="$ROOT/os/kernel/kernel/src/trustkeys.rs"
PAGES="$ROOT/os/kernel/kernel/src/sitepages.rs"
SETTINGS="$ROOT/os/build/heqk-release-policy-pubkey.txt"
python3 -I - "$REG" "$ALLOW" "$MODE" "$BOOT_ROOT" "$PACKAGES" "$PAGES" "$SETTINGS" "${KEYFILES[@]}" <<'PY'
import sys, re, hashlib, pathlib
reg_path, allow_path, mode, root, packages, pages, settings = sys.argv[1:8]
keyfiles = sys.argv[8:]

# What the boot chain of this root compiles in. Each must be found, with this length.
EXPECTED = {"RELEASE_ED25519_PUBKEY": 32, "RELEASE_SLHDSA_PUBKEY": 32} if root == "release" else {
    "TRUSTED_ED25519_PUBKEY": 32, "TRUSTED_SLHDSA_PUBKEY": 32,
    "AK_ED25519_SK": 64, "AK_SLHDSA_SK": 64, "AK_SLHDSA_PK": 32,
}

def fingerprints(path):
    out = {}
    for line in pathlib.Path(path).read_text().splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out[s.split()[0].lower()] = s.partition("#")[2].strip() or "(no note)"
    return out

def key_bytes(body, n):
    """The n bytes of a Rust array body (0x07, 0x7, 7, 7u8, or `0; N`), or None when it is written some other way."""
    body = re.sub(r"//[^\n]*|/\*.*?\*/", "", body, flags=re.S)
    if re.fullmatch(r"\s*(0|0u8|0x00)\s*;\s*%d\s*" % n, body):
        return bytes(n)
    try:
        b = bytes(int(re.sub(r"_?u8$", "", t.strip()), 0) for t in body.split(",") if t.strip())
    except ValueError:
        return None
    return b if len(b) == n else None

reg, allow = fingerprints(reg_path), fingerprints(allow_path) if pathlib.Path(allow_path).exists() else {}
hits, secrets, unknown, missing, empty, unread, seen = [], [], [], [], [], [], set()
used, twice, no_slot = {}, [], []  # fingerprint -> the use that has it
DECL = r"\b(?:const|static(?:\s+mut)?)\s+"  # wherever it stands on the line: a `#[cfg(..)]` can be before it
for f in keyfiles:
    p = pathlib.Path(f)
    if not p.exists():
        continue
    txt = p.read_text()
    empty += re.findall(DECL + r"(RELEASE_\w+)\s*:[^=]*=\s*None\s*;", txt, re.M)
    # a key this check cannot read must stop the build: it could be a development key. Any name counts, not only the
    # known endings, and so does a slice: these files hold keys and nothing else of that type.
    declared = set(re.findall(DECL + r"(\w+)\s*:[^=;]*\[u8(?:;[^=]*)?\][^=]*=(?!\s*(?:None|put_in\())", txt, re.M))
    read = set()
    for m in re.finditer(DECL + r"(\w+)\s*:\s*(?:Option<)?\[u8;\s*(\d+)\]>?\s*=\s*(?:Some\()?\[(.*?)\]\)?\s*;", txt, re.S | re.M):
        name, n = m.group(1), int(m.group(2))
        b = key_bytes(m.group(3), n)
        if b is None or EXPECTED.get(name, n) != n:
            continue
        read.add(name)
        fp = hashlib.sha256(b).hexdigest()
        used.setdefault(fp, name)
        if fp in reg:
            hits.append((p.name, name, fp))
        if name.endswith("_SK"):
            if any(b):
                secrets.append((p.name, name))
        elif (any(b) or not name.startswith("AK_")) and fp not in allow:
            unknown.append((p.name, name, fp))
    seen |= read
    unread += [(p.name, name) for name in sorted(declared - read)]

# The key of the settings files: heqk_boot_root.py judges it; here it only may not have a second use.
sk = pathlib.Path(settings)
for line in sk.read_text().split("\n") if sk.exists() else ():
    if re.fullmatch(r"\s*[0-9a-fA-F]{64}\s*", line):
        used.setdefault(hashlib.sha256(bytes.fromhex(line.strip())).hexdigest(), "the settings key")

# The keys of signed packages and of a website's pages. Each is declared once, in this one form; anything else cannot be checked.
for path, use in ((packages, "WORKLOAD"), (packages, "MODEL"), (pages, "KEY")):
    pk = pathlib.Path(path)
    code = re.sub(r"//[^\n]*|/\*.*?\*/", "", pk.read_text() if pk.exists() else "", flags=re.S)
    found = re.findall(DECL + use + r"\s*:\s*Option<Pair>\s*=\s*(.*?);", code, re.S | re.M)
    of, use = use, "PAGES" if use == "KEY" else use
    if len(found) == 1 and found[0].strip() == "None":
        if of == "KEY":
            print("  no key for pages: this image shows no website")
        else:
            no_slot.append(use)
        continue
    m = re.fullmatch(r"\s*Some\(Pair\s*\{\s*ed:\s*\[([^\]]*)\]\s*,\s*slh:\s*\[([^\]]*)\]\s*,?\s*\}\)\s*", found[0]) if len(found) == 1 else None
    halves = [key_bytes(h, 32) for h in m.groups()] if m else [None]
    if None in halves:
        unread.append((pk.name, use))
        continue
    for half, b in zip(("ed", "slh"), halves):
        name, fp = f"{use}.{half}", hashlib.sha256(b).hexdigest()
        if fp in reg:
            hits.append((pk.name, name, fp))
        if fp not in allow or not any(b):
            unknown.append((pk.name, name, fp))
        if used.setdefault(fp, name) != name:
            twice.append((name, used[fp]))

missing = [name for name in EXPECTED if name not in seen and name not in empty and name not in [n for _, n in unread]]

for fn, name, fp in hits:
    print(f"  DEV-KEY MATCH: {name}  ({fn})  sha256={fp[:16]}…")
for fn, name in secrets:
    print(f"  software-AK PRIVATE key compiled in: {name} ({fn})")
for fn, name, fp in unknown:
    print(f"  NOT a production key: {name}  ({fn})  sha256={fp[:16]}…")
for use in no_slot:
    print(f"  NO KEY: {use} ({pk.name}): its packages would be checked with the boot root")
for name, other in twice:
    print(f"  ONE KEY FOR TWO USES: {name} is also {other}")
for name in missing:
    print(f"  CANNOT CHECK: {name} not found")

# These two stop a debug build as well: such a build has no usable key.
if empty:
    sys.stderr.write("FATAL: the production boot root is empty: no key pair has been put in (boot-abi/src/release_root.rs).\n"
                     "       A bench image uses the development root: HOOKPROBE_DEBUG_ACCESS=1.\n")
    sys.exit(1)
if unread:
    sys.stderr.write("FATAL: key(s) this check cannot read (write them as a list of bytes): " + ", ".join(f"{n} ({f})" for f, n in unread) + "\n")
    sys.exit(1)

problems = []
if missing:
    problems.append(f"{len(missing)} key constant(s) not found")
if hits:
    problems.append(f"{len(hits)} DEV signing key(s)")
if secrets:
    problems.append(f"{len(secrets)} private key(s)")
if unknown:
    problems.append(f"{len(unknown)} public key(s) not on the production allow-list"
                    + ("" if allow else " (the list is empty)"))

if no_slot:
    problems.append(f"{len(no_slot)} kind(s) of signed package without a key")
if twice:
    problems.append(f"{len(twice)} key(s) with two uses")

if not problems:
    print("OK: every key compiled into the boot chain or used for signed packages and pages is a listed production key.")
elif mode == "debug":
    print(f"OK (debug): {'; '.join(problems)} — allowed only because MODE=debug.")
else:
    sys.stderr.write(
        f"FATAL: refusing a RELEASE build: {'; '.join(problems)}.\n"
        "       Dev keys are for HOOKPROBE_DEBUG_ACCESS builds only. A release needs production keys\n"
        "       under HSM custody, listed in os/build/heqk-prod-key-fingerprints.txt, and no private\n"
        "       key in the boot binary. Do NOT run `heqk-sign akgen` into the source tree to clear this.\n"
        "       See docs/design/heqk-signing-identity.md.\n")
    sys.exit(1)
PY
