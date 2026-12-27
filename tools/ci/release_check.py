#!/usr/bin/env python3
"""Release-identity check (gate g0): every HookProbe version agrees with os/kernel/hal/src/release.rs.

The release identity (display version, codename, SemVer) lives in hal::release and is what the device reports
(boot banner, /api/system, hsh version). This check fails when any of these disagree with its SEMVER:
  - the [package] version of every Cargo.toml in the repository,
  - the "version" of every package.json outside legacy/ (and its package-lock.json root entries),
  - the version of every local (source-less) package in every Cargo.lock,
  - every release the brand sources name in words (brand/rules.json, brand/templates/*.html),
and when the release note docs/releases/v<VERSION>.md is missing.

Usage: python3 -I tools/ci/release_check.py [--root DIR]
"""
import argparse
import json
import os
import re
import sys

SKIP_DIRS = {"target", "node_modules", ".git", ".claude"}

# Boot-loader crates keep a FIXED version, never the release's: a crate version feeds rustc's symbol mangling, so
# bumping it changes HBoot's bytes, and an OTA whose boot loader differs from the installed one is refused ("boot-loader
# updates are USB-only") — the v0.0-26 alignment would have stranded every installed device on USB reflash
# (2026-11-14, bench OTA refused; reverting these two restored a byte-identical HBoot). They must equal BOOT_PIN.
BOOT_PIN = "0.1.0"
BOOT_PINNED = {"hboot", "boot-abi"}


def release_identity(root):
    src = open(os.path.join(root, "os/kernel/hal/src/release.rs"), encoding="utf-8").read()

    def const(name):
        m = re.search(rf'^pub const {name}: &str = "([^"]*)";$', src, re.M)
        if not m:
            raise SystemExit(f"release_check: {name} not found in hal/src/release.rs")
        return m.group(1)

    return const("VERSION"), const("CODENAME"), const("SEMVER")


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        yield dirpath, filenames


def package_version(cargo_toml_text):
    lines = cargo_toml_text.split("\n")
    try:
        s = next(i for i, l in enumerate(lines) if l.strip() == "[package]")
    except StopIteration:
        return None
    for l in lines[s + 1:]:
        if re.match(r"^\s*\[", l):
            return None
        m = re.match(r'^\s*version\s*=\s*"([^"]*)"', l)
        if m:
            return m.group(1)
    return None


def check(root):
    version, codename, semver = release_identity(root)
    problems = []
    for dirpath, filenames in walk(root):
        rel = os.path.relpath(dirpath, root).replace(os.sep, "/")
        if "Cargo.toml" in filenames:
            text_t = open(os.path.join(dirpath, "Cargo.toml"), encoding="utf-8").read()
            v = package_version(text_t)
            nm = re.search(r'^\s*name\s*=\s*"([^"]*)"', text_t, re.M)
            want = BOOT_PIN if nm and nm.group(1) in BOOT_PINNED else semver
            if v is not None and v != want:
                problems.append(f"{rel}/Cargo.toml: version {v} != {want}" + (" (boot-loader crate: pinned, see BOOT_PIN)" if want == BOOT_PIN else ""))
        if "Cargo.lock" in filenames:
            text = open(os.path.join(dirpath, "Cargo.lock"), encoding="utf-8").read()
            for block in text.split("\n[[package]]\n")[1:]:
                if re.search(r"^source = ", block, re.M):
                    continue
                name = re.search(r'^name = "([^"]*)"', block, re.M)
                ver = re.search(r'^version = "([^"]*)"', block, re.M)
                want = BOOT_PIN if name and name.group(1) in BOOT_PINNED else semver
                if name and ver and ver.group(1) != want:
                    problems.append(f"{rel}/Cargo.lock: {name.group(1)} {ver.group(1)} != {want}")
        if "package.json" in filenames and not (rel + "/").startswith("legacy/"):
            pkg = json.load(open(os.path.join(dirpath, "package.json"), encoding="utf-8"))
            if pkg.get("version") != semver:
                problems.append(f"{rel}/package.json: version {pkg.get('version')} != {semver}")
            lock = os.path.join(dirpath, "package-lock.json")
            if os.path.exists(lock):
                lk = json.load(open(lock, encoding="utf-8"))
                for where, v in (("top", lk.get("version")), ('packages[""]', lk.get("packages", {}).get("", {}).get("version"))):
                    if v != semver:
                        problems.append(f"{rel}/package-lock.json {where}: version {v} != {semver}")
    templates = os.path.join(root, "brand", "templates")
    named = ["brand/rules.json"] + sorted("brand/templates/" + f for f in (os.listdir(templates) if os.path.isdir(templates) else []) if f.endswith(".html"))
    for rel in named:
        if not os.path.exists(os.path.join(root, rel)):
            continue
        text = open(os.path.join(root, rel), encoding="utf-8").read()
        for v in sorted(set(re.findall(r"\bv(\d+\.\d+-\d+)\b", text)) - {version}):
            problems.append(f"{rel}: names release v{v} != v{version}")
        for c in sorted(set(re.findall(r'HookProbe OS v[\d.-]+ (?:\\"|"|&quot;)([^"\\&<]+)', text)) - {codename}):
            problems.append(f'{rel}: names codename "{c}" != "{codename}"')
    note = os.path.join(root, "docs", "releases", f"v{version}.md")
    if not os.path.exists(note):
        problems.append(f"docs/releases/v{version}.md: release note missing")
    return (version, codename, semver), problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".")
    a = ap.parse_args(argv)
    (version, codename, semver), problems = check(a.root)
    for p in problems:
        print(f"  {p}")
    print(f"release check: HookProbe OS v{version} \"{codename}\" (SemVer {semver}): {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
