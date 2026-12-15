#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Signed factory checkpoints (ADR 0085 Amendment A1.2, gap A4). Standard library only.

A checkpoint is one canonical JSON file per month, `docs/factory/traces/checkpoints/<YYYY-MM>.json`, naming every
archived trace of that month (`docs/factory/traces/archive/<YYYY-MM>/<trace id>/`), its head digest (ADR 0085 D7,
computed by trace.py), the sha256 of its `trace.jsonl`, of every file under its `files/` and of any `append.jsonl`,
and the sha256 of the previous checkpoint file, so the checkpoints form a chain. The operator signs it offline with
`heqk-sign checkpoint-sign` (a key and a context of its own, never the boot key); the two signatures sit beside it
as `<YYYY-MM>.ed.sig` and `<YYYY-MM>.pq.sig`.

    checkpoint.py build  --month YYYY-MM --archive DIR --prev FILE|none --out FILE
    checkpoint.py verify --checkpoint FILE --archive DIR [--pubdir D] [--heqk-sign PATH]
    checkpoint.py chain  DIR

verify rebuilds the checkpoint from the archive (with the `prev` the file states) and compares the bytes, then, if
the signatures are present, runs `heqk-sign checkpoint-verify` (Python's standard library has neither Ed25519 nor
SLH-DSA). The `prev` link itself is checked by `chain`. Exit codes:

    0  OK: the archive matches the checkpoint, and both signatures verify (verify) / every link holds (chain)
    1  FAIL: a mismatch, a broken chain, a bad or a half-present signature
    2  error: bad arguments, an unreadable archive, heqk-sign or the public keys not found (never reported as valid)
    3  UNSIGNED (verify only): the archive matches the checkpoint but no signature is present; this is not valid

What a valid checkpoint proves: the archive is what the operator saw and signed that month. It does not prove a trace
was true when emitted, and nothing between a run and the monthly signature is signed (ADR 0085 A1.2).
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SCHEMA = "hookprobe.factory.checkpoint/1"
MONTH_RX = re.compile(r"^[0-9]{4}-(0[1-9]|1[0-2])$")
CHECKPOINT_RX = re.compile(r"^([0-9]{4}-(?:0[1-9]|1[0-2]))\.json$")
TRACE_ID_RX = re.compile(r"^trc_[0-9a-f]{32}$")
TRACE_FILE = "trace.jsonl"
APPEND_FILE = "append.jsonl"
FILES_DIR = "files"
DEFAULT_PUBDIR = os.path.join(ROOT, "docs", "factory", "traces", "checkpoints", "keys")
PUBKEYS = ("checkpoint_ed.pk", "checkpoint_slh.pk")

OK, FAIL, ERROR, UNSIGNED = 0, 1, 2, 3


def _load_trace():
    # Loaded by path under its own name: `trace` is also a standard-library module (as tests/test_trace.py does).
    name = "factory_trace"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, "trace.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class CheckpointError(Exception):
    """The archive or an argument cannot be turned into a checkpoint; the message names why."""


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def encode(doc: dict) -> bytes:
    """Canonical bytes: sorted keys, no optional whitespace, ASCII only, one trailing newline."""
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def _regular(path: str, what: str) -> None:
    if os.path.islink(path):
        raise CheckpointError(f"{what} {path} is a symbolic link; the archive holds regular files only")


def _files_under(base: str) -> dict:
    """{posix path relative to base: sha256} for every regular file under base. Anything else is an error."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(base):
        for d in dirnames:
            _regular(os.path.join(dirpath, d), "directory")
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            _regular(p, "file")
            if not os.path.isfile(p):
                raise CheckpointError(f"{p} is not a regular file")
            out[os.path.relpath(p, base).replace(os.sep, "/")] = sha256_file(p)
    return out


def trace_entry(tdir: str, trace_id: str) -> dict:
    tr = _load_trace()
    tfile = os.path.join(tdir, TRACE_FILE)
    if not os.path.isfile(tfile) or os.path.islink(tfile):
        raise CheckpointError(f"{tdir} has no {TRACE_FILE}")
    allowed = {TRACE_FILE, APPEND_FILE, FILES_DIR}
    extra = sorted(set(os.listdir(tdir)) - allowed)
    if extra:
        raise CheckpointError(f"{tdir} holds entries a trace archive does not have: {', '.join(extra)}")
    files = {}
    fdir = os.path.join(tdir, FILES_DIR)
    if os.path.lexists(fdir):
        _regular(fdir, "directory")
        if not os.path.isdir(fdir):
            raise CheckpointError(f"{fdir} is not a directory")
        files = _files_under(fdir)
    append = None
    apath = os.path.join(tdir, APPEND_FILE)
    if os.path.lexists(apath):
        _regular(apath, "file")
        append = sha256_file(apath)
    return {
        "trace_id": trace_id,
        "head": tr.head_digest(tr.read_lines(tfile)),
        "trace_sha256": sha256_file(tfile),
        "files": files,
        "append_sha256": append,
    }


def build_doc(month: str, archive: str, prev_sha) -> dict:
    if not MONTH_RX.match(month or ""):
        raise CheckpointError(f"month {month!r} is not YYYY-MM")
    if not os.path.isdir(archive):
        raise CheckpointError(f"archive {archive} is not a directory")
    mdir = os.path.join(archive, month)
    traces, month_files = [], {}
    if os.path.lexists(mdir):
        _regular(mdir, "directory")
        for name in sorted(os.listdir(mdir)):
            p = os.path.join(mdir, name)
            _regular(p, "entry")
            if os.path.isdir(p):
                if not TRACE_ID_RX.match(name):
                    raise CheckpointError(f"{p} is a directory whose name is not a trace id")
                traces.append(trace_entry(p, name))
            elif os.path.isfile(p):
                month_files[name] = sha256_file(p)   # an index or any other file of the month is covered too
            else:
                raise CheckpointError(f"{p} is neither a file nor a directory")
    return {
        "schema": SCHEMA,
        "month": month,
        "prev": prev_sha,
        "traces": traces,
        "month_files": month_files,
    }


def read_checkpoint(path: str) -> dict:
    try:
        with open(path, "rb") as f:
            doc = json.loads(f.read().decode("ascii"))
    except (OSError, ValueError) as e:
        raise CheckpointError(f"{path} is not a readable checkpoint: {e}") from e
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise CheckpointError(f"{path} is not a {SCHEMA} file")
    return doc


def prev_of(prev: str, month: str):
    if prev in (None, "", "none"):
        return None
    doc = read_checkpoint(prev)
    if not isinstance(doc.get("month"), str) or not doc["month"] < month:
        raise CheckpointError(f"previous checkpoint {prev} is for {doc.get('month')!r}, not a month before {month}")
    return sha256_file(prev)


def sig_paths(checkpoint: str) -> tuple:
    base = checkpoint[:-len(".json")] if checkpoint.endswith(".json") else checkpoint
    return base + ".ed.sig", base + ".pq.sig"


# ---------------------------------------------------------------- commands
def cmd_build(a) -> int:
    try:
        data = encode(build_doc(a.month, a.archive, prev_of(a.prev, a.month)))
    except CheckpointError as e:
        print(f"checkpoint build: ERROR {e}", file=sys.stderr)
        return ERROR
    with open(a.out, "wb") as f:
        f.write(data)
    print(f"checkpoint build: {a.out} {sha256_file(a.out)} ({len(json.loads(data)['traces'])} traces)")
    return OK


def _find_heqk_sign(given):
    if given:   # a path the caller named is the only one tried
        return given if os.path.isfile(given) and os.access(given, os.X_OK) else None
    for cand in (os.environ.get("HEQK_SIGN"), shutil.which("heqk-sign")):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def cmd_verify(a) -> int:
    try:
        doc = read_checkpoint(a.checkpoint)
        month = doc.get("month")
        prev = doc.get("prev")
        if prev is not None and not (isinstance(prev, str) and re.match(r"^sha256:[0-9a-f]{64}$", prev)):
            print(f"checkpoint verify: FAIL {a.checkpoint}: prev {prev!r} is not a sha256 digest or null")
            return FAIL
        rebuilt = encode(build_doc(month, a.archive, prev))
    except CheckpointError as e:
        print(f"checkpoint verify: ERROR {e}", file=sys.stderr)
        return ERROR
    with open(a.checkpoint, "rb") as f:
        stored = f.read()
    if stored != rebuilt:
        print(f"checkpoint verify: FAIL {a.checkpoint}: the archive does not match the checkpoint")
        for line in _differences(json.loads(stored), json.loads(rebuilt)):
            print(f"  {line}")
        return FAIL
    ed, pq = sig_paths(a.checkpoint)
    have = [os.path.exists(ed), os.path.exists(pq)]
    if not any(have):
        print(f"checkpoint verify: UNSIGNED {a.checkpoint}: the archive matches, but there is no signature "
              f"({os.path.basename(ed)}, {os.path.basename(pq)}); this is not a valid checkpoint")
        return UNSIGNED
    if not all(have):
        missing = ed if not have[0] else pq
        print(f"checkpoint verify: FAIL {a.checkpoint}: only one signature is present ({missing} missing)")
        return FAIL
    tool = _find_heqk_sign(a.heqk_sign)
    if not tool:
        print("checkpoint verify: ERROR heqk-sign not found (--heqk-sign, $HEQK_SIGN or PATH); signature NOT "
              "verified", file=sys.stderr)
        return ERROR
    pubdir = a.pubdir or DEFAULT_PUBDIR
    missing = [k for k in PUBKEYS if not os.path.isfile(os.path.join(pubdir, k))]
    if missing:
        print(f"checkpoint verify: ERROR {pubdir} lacks {', '.join(missing)}; signature NOT verified",
              file=sys.stderr)
        return ERROR
    r = subprocess.run([tool, "checkpoint-verify", pubdir, a.checkpoint, ed, pq],
                       capture_output=True, text=True, check=False)
    if r.returncode == 0:
        print(f"checkpoint verify: OK {a.checkpoint}: the archive matches and both signatures verify")
        return OK
    why = (r.stderr or r.stdout).strip().splitlines()
    print(f"checkpoint verify: FAIL (signature) {why[-1] if why else 'heqk-sign exit ' + str(r.returncode)}")
    return FAIL


def _differences(old: dict, new: dict) -> list:
    out = []
    for k in ("schema", "month", "prev", "month_files"):
        if old.get(k) != new.get(k):
            out.append(f"{k}: checkpoint {old.get(k)!r}, archive {new.get(k)!r}")
    o = {t.get("trace_id"): t for t in old.get("traces") or []}
    n = {t.get("trace_id"): t for t in new.get("traces") or []}
    for tid in sorted(set(o) - set(n)):
        out.append(f"trace {tid}: in the checkpoint, missing from the archive")
    for tid in sorted(set(n) - set(o)):
        out.append(f"trace {tid}: in the archive, not in the checkpoint")
    for tid in sorted(set(o) & set(n)):
        if o[tid] != n[tid]:
            fields = sorted(k for k in set(o[tid]) | set(n[tid]) if o[tid].get(k) != n[tid].get(k))
            out.append(f"trace {tid}: {', '.join(fields)} differ")
    if not out:
        out.append("the bytes differ (not canonical)")
    return out


def cmd_chain(a) -> int:
    if not os.path.isdir(a.dir):
        print(f"checkpoint chain: ERROR {a.dir} is not a directory", file=sys.stderr)
        return ERROR
    names = sorted(n for n in os.listdir(a.dir) if CHECKPOINT_RX.match(n))
    if not names:
        print(f"checkpoint chain: no checkpoints in {a.dir}")
        return OK
    bad, prev_path = [], None
    for n in names:
        path = os.path.join(a.dir, n)
        try:
            doc = read_checkpoint(path)
        except CheckpointError as e:
            bad.append(str(e))
            prev_path = path
            continue
        if doc.get("month") != CHECKPOINT_RX.match(n).group(1):
            bad.append(f"{n}: states month {doc.get('month')!r}")
        want = sha256_file(prev_path) if prev_path else None
        if doc.get("prev") != want:
            where = os.path.basename(prev_path) if prev_path else "nothing (the first checkpoint)"
            bad.append(f"{n}: prev {doc.get('prev')!r}, expected {want!r} ({where})")
        prev_path = path
    if bad:
        print(f"checkpoint chain: FAIL {a.dir}")
        for b in bad:
            print(f"  {b}")
        return FAIL
    print(f"checkpoint chain: OK {len(names)} checkpoints, {names[0]} .. {names[-1]}")
    return OK


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="checkpoint.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--month", required=True)
    b.add_argument("--archive", required=True)
    b.add_argument("--prev", required=True, help="the previous checkpoint file, or none for the first")
    b.add_argument("--out", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--checkpoint", required=True)
    v.add_argument("--archive", required=True)
    v.add_argument("--pubdir")
    v.add_argument("--heqk-sign", dest="heqk_sign")
    c = sub.add_parser("chain")
    c.add_argument("dir")
    a = p.parse_args(argv)
    return {"build": cmd_build, "verify": cmd_verify, "chain": cmd_chain}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
