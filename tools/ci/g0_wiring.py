#!/usr/bin/env python3
"""G0 — the CI wiring meta-gate (ADR 0063): "a gate that is not wired is not a gate".

The 2026-11-07 repo merge silently un-wired CI: gate-ladder.yml was parked under
legacy/, and os/kernel/.github/{dependabot.yml,workflows/} kept existing in a place
GitHub never reads. Nothing failed — protection just quietly stopped. This gate makes
that class of regression loud. It checks:

  W1  no live .github/ outside the repo root (GitHub ignores nested ones) unless allow-listed
  W2  every root workflow parses, declares top-level `permissions`, pins every action; a job that runs g2
      (validate.sh) installs device-tree-compiler (W2d: without dtc the firmware tree is missing and the ADR 0061
      memory rows fail, #1678)
      (@vN / @<sha>, never @main/@master/@latest), never uses `pull_request_target`, and
      never lets a `pull_request` reach a self-hosted (metal) runner
  W3  every script a workflow runs from tools/ci, tools/factory or os/ exists
  W4  every live Cargo.lock / package-lock.json is listed in tools/ci/lockfiles.txt (G4 scope)
  W5  the root dependabot.yml covers every listed lockfile dir + github-actions
  W6  every gate of the ladder is wired into at least one workflow
  W7  the autofix protected-path list covers the gate machinery itself, and every script tools/ci/gates.sh
      runs (a `.sh`/`.py`/`.mjs`/`.js` path, or the package.json behind an `npm run`): an agent that may edit
      a script a gate executes can make that gate say anything
  W8  every Cargo workspace in lockfiles.txt is built and tested by a gates.sh step, or is in CARGO_NOT_IN_GATES
      with how it is covered or why it is not yet (the Conductor workspace was green in CI for weeks while CI never
      compiled it: #1617 merged with a failing test, 2026-11-25)

Stdlib + PyYAML (present on GitHub runners and Debian/Ubuntu system python).
"""
import argparse
import fnmatch
import glob
import json
import os
import re
import sys

try:
    import yaml
except ImportError:  # fail-closed: never silently skip the meta-gate
    print("FAIL: PyYAML not importable (python3-yaml)")
    sys.exit(1)

# Nested .github dirs that are deliberately inert. Everything under legacy/ is frozen (ADR 0047).
ALLOWED_NESTED_GITHUB = {
    "os/kernel/tools/usbboot/.github": "vendored upstream raspberrypi/usbboot — inert by design",
}
SKIP_DIRS = {".git", "node_modules", "target", "out", ".claude", "dist"}

# W8: Cargo workspaces no gates.sh step enters, and how each is covered (or why it is not yet). A new workspace must
# get a test step in gates.sh or a line here; a line here that a gates.sh step now covers is stale and fails.
CARGO_NOT_IN_GATES = {
    "os/kernel/el0-hsh": "EL0 server: built by os/kernel/kernel/build.rs, exercised by validate.sh (g2)",
    "os/kernel/el0-lansvc": "EL0 server: built by os/kernel/kernel/build.rs, exercised by validate.sh (g2)",
    "os/kernel/el0-stor": "bench EL0 exerciser (feature storsvc, QEMU only): built by os/kernel/kernel/build.rs, [P-stor-svc] with HEQK_VALIDATE_FEATX=storsvc; its ABI (hal::storabi) is host-tested in gates.sh",
    "os/kernel/el0-apptest": "bench test program (feature apps): built by os/kernel/kernel/build.rs, [P-app-host] with HEQK_VALIDATE_FEATX=apps; its ABI (hal::appabi) is host-tested in gates.sh",
    "os/kernel/el0-pages": "a public website's page server, a program that people install (ADR 0095, bench feature apps): built by os/kernel/kernel/build.rs, [P-app-site] with HEQK_VALIDATE_FEATX=apps; what it decides (os/kernel/site) is host-tested in gates.sh",
    "os/kernel/el0-form": "the reader of one form of a public website (ADR 0097 A2, feature visitors): built by os/kernel/kernel/build.rs, tested with SITE=1 in os/kernel/tools/oci-a1/cert-gate.sh; what it decides (os/kernel/inbox) is host-tested in gates.sh",
    "os/kernel/el0-iam": "bench EL0 server (feature iamsrv, ADR 0092 D1): built by os/kernel/kernel/build.rs, [P-iamsrv] with HEQK_VALIDATE_FEATX=iamsrv; its commands (os/kernel/idsrv) are host-tested in gates.sh",
    "os/kernel/el0-httplens": "bench EL0 server (feature httplens): built by os/kernel/kernel/build.rs, [P-httplens] with HEQK_VALIDATE_FEATX=httplens; its logic (hal::httplens) is host-tested in gates.sh",
    "os/kernel/el0-ridtap": "bench EL0 server (feature ridtap): built by os/kernel/kernel/build.rs, [P-ridtap] with HEQK_VALIDATE_FEATX=ridtap; its ABI and rings (hal::ridtap) and its parser (os/rf/rid-ingest) are host-tested in gates.sh",
    "os/kernel/el0-tlshost": "EL0 server: built by os/kernel/kernel/build.rs, exercised by validate.sh (g2)",
    "os/kernel/el0-wasmhost": "EL0 server: built by os/kernel/kernel/build.rs, exercised by validate.sh (g2)",
    "os/kernel/el0-wifi": "EL0 server: built by os/kernel/kernel/build.rs, exercised by validate.sh (g2)",
    "os/kernel/el0-wpa": "EL0 server: built by os/kernel/kernel/build.rs, exercised by validate.sh (g2)",
    "tools/build/worker-engine-model": "ADR 0060 S2b build-host tool: built and run by os/kernel/kernel/build.rs (feature smpboot) for the [P-smp-engine] gate model (g2)",
    "tools/build/htp-probe": "bench build-host tool (the user device's side of the live HTP v2 node): built and run by os/kernel/tools/htp-live-qemu.sh, by hand; it links the Conductor's hsp-link and htp-wire by path, and is kept out of the gates so that a change there is not held up by a kernel bench tool",
    "os/kernel/worker-hsde": "KR-13 bench: the event store's speed test on a worker core; built by os/kernel/kernel/build.rs (features hsdeprobe,cm5), run on the CM5 only; the test itself has [P-hsdeprobe]",
    "os/kernel/worker-engine": "ADR 0060 S2 worker engine image: built by os/kernel/kernel/build.rs (feature smpboot), exercised by validate.sh [P-smp-simd] (g2)",
    "os/kernel/wasip1-fixture": "signed wasip1 fixture: built by os/kernel/kernel/build.rs (g2)",
    "os/neuro/el0-graph": "evidence graph server (ADR 0089 D4): built by os/kernel/kernel/build.rs (feature graphsrv, in the shipping image), exercised by mc-e2e.sh (g3); its commands (os/neuro/neuro-core) are host-tested in gates.sh",
    "os/neuro/el0-neuro": "EL0 server: built by os/kernel/kernel/build.rs (g2)",
    "os/kernel/efiboot": "arm64-cloud UEFI entry (ADR 0047 item 10), bare-metal target; not yet gated",
    "tools/neuro-research/bench/promptparts": "Neuro doc 67 research tool (writes the explainer prompt parts on the build host); not part of any image, not yet gated",
    "os/kernel/arch-x86_64": "x86_64 port skeleton, out of the MVP (ADR 0068); not yet gated",
    "os/build/kem-diff": "libcrux ML-KEM differential (operator decision 2026-11-08), host tool; not yet gated",
    "os/build/kem-diff/nostd-check": "libcrux no_std build check for the CM5 target; not yet gated",
    "os/conductor/el0-engine": "Conductor engine as an EL0 server, bare-metal target, not wired into os/kernel; not yet gated",
    "os/conductor/el0-harness": "Conductor harness as an EL0 server, bare-metal target, not wired into os/kernel; not yet gated",
    "os/conductor/neon-proof": "bare-metal NEON test program for QEMU virt, build-host tooling; not yet gated",
    "os/conductor/avx-proof": "bare-metal AVX2 test program for QEMU pc, build-host tooling; not yet gated",
    "os/conductor/disk-proof": "bare-metal HPSF-on-NVMe test program for the NanoPi M5 and QEMU virt, bench tooling; not yet gated",
}

# W6: gate -> regex that must match the text of at least one root workflow.
REQUIRED_WIRING = {
    "g0 hygiene/wiring": r"gates\.sh\s+[^\n]*\bg0\b",
    "g1 static+unit": r"gates\.sh\s+[^\n]*\bg1\b",
    "g2 QEMU validate": r"validate\.sh|gates\.sh\s+[^\n]*\bg2\b",
    "g3 mc-e2e": r"gates\.sh\s+[^\n]*\bg3\b|mc-e2e\.sh",
    "g4 supply chain": r"gates\.sh\s+[^\n]*\bg4\b",
    "g4r reproducibility": r"gates\.sh\s+[^\n]*\bg4r\b",
    "g6 metal": r"gates\.sh\s+[^\n]*\bg6\b",
    "secrets scan": r"gitleaks",
    "heal loop (workflow_run on failure)": r"workflow_run",
    "autofix guard": r"autofix_guard\.py",
    "factory run (ADR 0084: claim, scope, record)": r"(?s)factory/run\.py claim.*run\.py\"? scope.*factory/run\.py record",
    "factory cleanup finder (ADR 0084 D8: dead-refs, file-issue)": r"(?s)factory/find\.py dead-refs.*factory/find\.py file-issue",
    "factory trace archive (ADR 0085 A1.1: collect, trusted re-check, install)":
        r"(?s)factory/archive\.py collect.*archive\.py\"? check.*archive\.py\"? install",
}
PROTECTED_MUST_COVER = [".github/workflows/", "tools/ci/", ".gitleaks.toml", "os/kernel/validate.sh"]
PIN_OK = re.compile(r"@(v\d+(\.\d+)*|[0-9a-f]{40})$")
# dtolnay/rust-toolchain encodes the TOOLCHAIN in the ref by design (@stable / @nightly / @1.96.0).
TOOLCHAIN_REF_OK = re.compile(r"^dtolnay/rust-toolchain@(stable|beta|nightly(-\d{4}-\d\d-\d\d)?|\d+\.\d+(\.\d+)?)$")


def walk_nested_github(root):
    found = []
    for dp, dns, _ in os.walk(root):
        rel = os.path.relpath(dp, root)
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        if rel.startswith("legacy"):
            dns[:] = []
            continue
        if ".github" in dns and rel != ".":
            found.append(os.path.normpath(os.path.join(rel, ".github")))
    return found


def live_lockfiles(root):
    out = []
    for dp, dns, fns in os.walk(root):
        rel = os.path.relpath(dp, root)
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        if rel.split(os.sep)[0] in ("legacy", "docs"):
            dns[:] = []
            continue
        for fn in fns:
            if fn in ("Cargo.lock", "package-lock.json"):
                out.append(("cargo" if fn == "Cargo.lock" else "npm", os.path.normpath(rel)))
    return sorted(out)


def read_lockfile_list(path):
    items = []
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                eco, d = line.split()
                items.append((eco, os.path.normpath(d)))
    return items


def workflow_triggers(doc):
    on = doc.get("on", doc.get(True))  # YAML 1.1 parses a bare `on:` key as boolean True
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return set(on)
    if isinstance(on, dict):
        return set(on.keys())
    return set()


SHA_PIN = re.compile(r"@[0-9a-f]{40}$")


def _writes(perms):
    if isinstance(perms, str):
        return perms == "write-all"
    if isinstance(perms, dict):
        return any(v == "write" for v in perms.values())
    return False


def job_is_privileged(doc, job):
    """A job is privileged if it can write (job or inherited workflow permissions) or references a
    secret other than the default GITHUB_TOKEN (W2b, security-auditor M4)."""
    perms = job.get("permissions", doc.get("permissions"))
    blob = json.dumps(job)
    other_secrets = [s for s in re.findall(r"secrets\.(\w+)", blob) if s != "GITHUB_TOKEN"]
    return _writes(perms) or bool(other_secrets)


def check_workflow(name, text):
    """Return list of errors for one workflow. Pure — unit-tested."""
    errs = []
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        return [f"{name}: YAML parse error: {e}"]
    if not isinstance(doc, dict):
        return [f"{name}: not a mapping"]
    trig = workflow_triggers(doc)
    if not trig:
        errs.append(f"{name}: no `on:` triggers")
    if "pull_request_target" in trig:
        errs.append(f"{name}: uses pull_request_target (runs fork code with secrets) — forbidden")
    if "permissions" not in doc:
        errs.append(f"{name}: no top-level `permissions:` (token would default to broad scope)")
    jobs = doc.get("jobs") or {}
    if not jobs:
        errs.append(f"{name}: no jobs")
    for jid, job in jobs.items():
        if not isinstance(job, dict):
            errs.append(f"{name}:{jid}: job is not a mapping")
            continue
        if "runs-on" not in job and "uses" not in job:
            errs.append(f"{name}:{jid}: neither runs-on nor uses")
        ro = job.get("runs-on", "")
        ro_s = " ".join(ro) if isinstance(ro, list) else str(ro)
        if "self-hosted" in ro_s and ({"pull_request", "pull_request_target"} & trig):
            errs.append(f"{name}:{jid}: self-hosted (metal) runner reachable from pull_request — forbidden")
        refs = [job["uses"]] if isinstance(job.get("uses"), str) else []
        for st in job.get("steps") or []:
            if isinstance(st, dict) and isinstance(st.get("uses"), str):
                refs.append(st["uses"])
        # W2c: g1's clippy ratchet lints the git BASE, so any job running g1 needs full history.
        # (2026-11-08: Dependabot's checkout@v7 bumps collided with `with: fetch-depth: 0` in merge
        # conflicts and silently dropped it — the ratchet then fell back to a stale stored count.)
        runs_g1 = any(isinstance(st, dict) and re.search(r"gates\.sh\b[^\n]*\b(g1|pr|full|nightly)\b", str(st.get("run", "")))
                      for st in job.get("steps") or [])
        if runs_g1:
            co = [st for st in job.get("steps") or [] if isinstance(st, dict)
                  and str(st.get("uses", "")).startswith("actions/checkout@")]
            if not co or str((co[0].get("with") or {}).get("fetch-depth")) != "0":
                errs.append(f"{name}:{jid}: runs g1 but checkout lacks `fetch-depth: 0` (W2c — the clippy ratchet needs the base commit)")
        # W2d: g2 (validate.sh) loads the firmware device tree it builds with dtc ([P-mem-discover], [P-mem-model]).
        # 2026-11-29: the nightly g2 job installed QEMU without device-tree-compiler and failed those rows (#1678).
        steps_txt = [str(st.get("run", "")) for st in job.get("steps") or [] if isinstance(st, dict)]
        runs_g2 = any(re.search(r"gates\.sh\b[^\n]*\b(g2|full|nightly)\b", t) or "validate.sh" in t for t in steps_txt)
        if runs_g2 and not any("device-tree-compiler" in t for t in steps_txt):
            errs.append(f"{name}:{jid}: runs g2 (validate.sh) but installs no device-tree-compiler (W2d — no firmware tree, the memory rows fail)")
        privileged = job_is_privileged(doc, job)
        for u in refs:
            if u.startswith("./") or u.startswith("docker://"):
                continue
            if privileged and not SHA_PIN.search(u):
                errs.append(f"{name}:{jid}: holds a secret/write token, so every action must be pinned to a "
                            f"full commit SHA (W2b; a moved tag would run with those privileges): {u}")
            elif not PIN_OK.search(u) and not TOOLCHAIN_REF_OK.match(u):
                errs.append(f"{name}:{jid}: action not pinned to a version/sha: {u}")
    return errs


def script_refs(text):
    return sorted(set(re.findall(r"\b((?:tools/ci|tools/factory|os/kernel/tools|os/build)/[\w./-]+\.(?:sh|py))\b", text)))


def is_protected(path, protected):
    """Same matching as tools/ci/heal/autofix_guard.py:is_protected (`dir/` prefix, exact, fnmatch)."""
    return any(path == p or (p.endswith("/") and path.startswith(p)) or fnmatch.fnmatch(path, p) for p in protected)


_GATES_SCRIPT = re.compile(r"(?<![\w$/.*-])((?:\./)?[\w.*/-]+\.(?:sh|py|mjs|js))(?![\w.-])")
_GATES_CD = re.compile(r"\bcd\s+['\"]?([\w./-]+)")


def gates_script_refs(text, root):
    """Scripts gates.sh executes → (sorted repo-relative paths, unresolved references). A path is taken as written
    or relative to a literal `cd <dir>` earlier on the same line; a glob is expanded; `npm run|ci` and `npx` after a
    `cd <dir>` stand for <dir>/package.json. Comment lines are skipped. A reference that resolves to no file is
    returned as unresolved when it is written as a path (fail-closed: W7 must not pass because it stopped
    understanding gates.sh); a bare file name that matches nothing is a mention in a step label."""
    found, unresolved = set(), []
    for raw in text.splitlines():
        if raw.lstrip().startswith("#"):
            continue
        line = raw.replace('"$ROOT"/', "").replace("$ROOT/", "")
        cds = [(m.end(), m.group(1).rstrip("/")) for m in _GATES_CD.finditer(line)]

        def cd_before(pos):
            prior = [d for end, d in cds if end <= pos]
            return prior[-1] if prior else None

        cands = []
        for m in _GATES_SCRIPT.finditer(line):
            explicit = m.group(1).startswith("./") or "/" in m.group(1)
            tok = m.group(1)[2:] if m.group(1).startswith("./") else m.group(1)
            d = cd_before(m.start())
            cands.append((tok, ([os.path.join(d, tok)] if d else []) + [tok], explicit))
        for m in re.finditer(r"\b(?:npm\s+(?:run|ci)|npx)\b", line):
            d = cd_before(m.start())
            if d:
                cands.append((f"{d}/package.json", [f"{d}/package.json"], True))
        for tok, paths, explicit in cands:
            hits = []
            for p in paths:
                hits = [os.path.relpath(h, root) for h in glob.glob(os.path.join(root, p)) if os.path.isfile(h)]
                if hits:
                    break
            if hits:
                found.update(os.path.normpath(h) for h in hits)
            elif explicit:   # a bare `name.sh` that is no file is prose in a step label, not a command
                unresolved.append(tok)
    return sorted(found), sorted(set(unresolved))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    a = ap.parse_args()
    root = os.path.abspath(a.root)
    errs, notes = [], []

    # W1
    for g in walk_nested_github(root):
        if g in ALLOWED_NESTED_GITHUB:
            notes.append(f"W1 allow-listed nested {g}: {ALLOWED_NESTED_GITHUB[g]}")
        else:
            errs.append(f"W1 nested {g}/ is never read by GitHub — move its workflows/dependabot to the root .github/")

    # W2 + W3
    wdir = os.path.join(root, ".github", "workflows")
    wf_texts = {}
    for fn in sorted(os.listdir(wdir)) if os.path.isdir(wdir) else []:
        if fn.endswith((".yml", ".yaml")):
            with open(os.path.join(wdir, fn)) as f:
                wf_texts[fn] = f.read()
    if not wf_texts:
        errs.append("W2 no workflows in .github/workflows")
    for fn, text in wf_texts.items():
        errs += [f"W2 {e}" for e in check_workflow(fn, text)]
        for ref in script_refs(text):
            if not os.path.exists(os.path.join(root, ref)):
                errs.append(f"W3 {fn} runs {ref} which does not exist")

    # W4
    lf_path = os.path.join(root, "tools/ci/lockfiles.txt")
    listed = read_lockfile_list(lf_path) if os.path.exists(lf_path) else []
    live = live_lockfiles(root)
    for eco, d in live:
        if (eco, d) not in listed:
            errs.append(f"W4 {eco} lockfile in {d} is not in tools/ci/lockfiles.txt — G4 would never scan it")
    for eco, d in listed:
        if (eco, d) not in live:
            errs.append(f"W4 tools/ci/lockfiles.txt lists {eco} {d} but no lockfile exists there")

    # W5
    dpath = os.path.join(root, ".github", "dependabot.yml")
    if not os.path.exists(dpath):
        errs.append("W5 no root .github/dependabot.yml")
    else:
        with open(dpath) as f:
            dep = yaml.safe_load(f) or {}
        covered = set()
        for u in dep.get("updates") or []:
            eco = u.get("package-ecosystem")
            dirs = u.get("directories") or [u.get("directory", "/")]
            for d in dirs:
                covered.add((eco, os.path.normpath(d.strip("/")) if d.strip("/") else "."))
        if not any(e == "github-actions" for e, _ in covered):
            errs.append("W5 dependabot does not cover github-actions")
        for eco, d in listed:
            if (eco, d) not in covered:
                errs.append(f"W5 dependabot does not cover {eco} {d}")

    # W6
    alltext = "\n".join(wf_texts.values())
    for gate, rx in REQUIRED_WIRING.items():
        if not re.search(rx, alltext):
            errs.append(f"W6 gate '{gate}' is not wired into any workflow")

    # W7
    pp = os.path.join(root, "tools/ci/heal/protected-paths.txt")
    if not os.path.exists(pp):
        errs.append("W7 tools/ci/heal/protected-paths.txt missing")
    else:
        with open(pp) as f:
            prot = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        for must in PROTECTED_MUST_COVER:
            if not any(must.startswith(p) or p == must for p in prot):
                errs.append(f"W7 protected-paths.txt does not protect {must}")
    gpath = os.path.join(root, "tools/ci/gates.sh")
    gates = open(gpath).read() if os.path.exists(gpath) else ""
    if os.path.exists(pp):
        refs, unresolved = gates_script_refs(gates, root)
        for ref in refs:
            if not is_protected(ref, prot):
                errs.append(f"W7 gates.sh runs {ref}, which protected-paths.txt does not protect — an autofix could rewrite it")
        for tok in unresolved:
            errs.append(f"W7 gates.sh references {tok}, which resolves to no file — fix the path, or teach gates_script_refs")

    # W8
    for eco, d in listed:
        if eco != "cargo":
            continue
        stepped = d == "os/kernel" or re.search(r"cd\s+" + re.escape(d) + r"(\s|&&|;|\"|$)", gates) is not None
        if stepped and d in CARGO_NOT_IN_GATES:
            errs.append(f"W8 {d} has a gates.sh step and is still in CARGO_NOT_IN_GATES — drop the stale line")
        elif not stepped and d not in CARGO_NOT_IN_GATES:
            errs.append(f"W8 Cargo workspace {d} is never built or tested by gates.sh — add a step, or a CARGO_NOT_IN_GATES line saying why")
        elif not stepped:
            notes.append(f"W8 {d}: {CARGO_NOT_IN_GATES[d]}")
    for d in CARGO_NOT_IN_GATES:
        if ("cargo", d) not in listed:
            errs.append(f"W8 CARGO_NOT_IN_GATES lists {d}, which has no Cargo.lock in tools/ci/lockfiles.txt")

    for n in notes:
        print(f"  note: {n}")
    for e in errs:
        print(f"  FAIL: {e}")
    print(f"G0 wiring: {len(wf_texts)} workflows, {len(listed)} lockfiles, {len(errs)} problem(s)")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
