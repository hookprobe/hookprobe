# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Pack a git-tree or zip advisory database into one NDJSON file, so the existing line-based adapters can
read it and the raw store holds one hashable acquisition (doc 92).

Kinds:
  cve5-tree         CISA Vulnrichment clone: every CVE-*.json (CVE JSON 5 record) under the tree
  osv-zip           vuln.go.dev/vulndb.zip: every ID/*.json (OSV)
  osv-yaml-tree     PyPA advisory-database clone: every *.yaml under vulns/ (OSV in YAML)
  gitlab-yaml-tree  GitLab advisories-community clone: every *.yml (GitLab advisory YAML)

Files are read in sorted relative-path order and written as canonical JSON, one object per line, so the same
tree always gives a byte-identical pack. Symlinks and .git are skipped. A file that fails to parse (or is
not a JSON object) is skipped and counted; YAML goes through heqkdata.yamlsubset, which is strict and is
never widened to win files back (doc 92 amendment: a source with > 5% rejected files is dropped).
"""
import collections
import hashlib
import os
import shutil
import tempfile

from . import canon, safeio, yamlsubset

KINDS = {
    "cve5-tree": (lambda rel: os.path.basename(rel).startswith("CVE-") and rel.endswith(".json"), "json"),
    "osv-zip": (lambda rel: rel.startswith("ID/") and rel.endswith(".json"), "json"),
    "osv-yaml-tree": (lambda rel: rel.endswith(".yaml"), "yaml"),
    "gitlab-yaml-tree": (lambda rel: rel.endswith(".yml"), "yaml"),
}
MAX_FILE = 4 << 20
REJECT_LIMIT = 0.05  # doc 92 amendment


def _tree(root):
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x != ".git" and not os.path.islink(os.path.join(d, x)))
        for f in files:
            p = os.path.join(d, f)
            if not os.path.islink(p):
                yield os.path.relpath(p, root).replace(os.sep, "/"), p


def _load(path, fmt):
    if os.path.getsize(path) > MAX_FILE:
        raise ValueError("file over the size cap")
    if fmt == "json":
        return safeio.load_json(path, max_bytes=MAX_FILE)
    with open(path, "rb") as f:
        return yamlsubset.loads(f.read().decode("utf-8"))


def pack(kind, src, out):
    """Write the NDJSON pack of `src` to `out`; returns the report dict."""
    want, fmt = KINDS[kind]
    tmp = None
    try:
        if kind == "osv-zip":
            tmp = tempfile.mkdtemp(prefix="heqk-pack-")
            safeio.extract_zip(src, tmp, allow=lambda n: want(n))
            root = tmp
        else:
            root = src
        files = sorted((rel, p) for rel, p in _tree(root) if want(rel))
        reasons, examples, packed = collections.Counter(), {}, 0
        with open(out + ".partial", "w", encoding="utf-8") as f:
            for rel, p in files:
                try:
                    obj = _load(p, fmt)
                    if not isinstance(obj, dict):
                        raise ValueError("not a mapping/object")
                except (ValueError, UnicodeDecodeError, safeio.UnsafeContent) as e:
                    why = type(e).__name__ + ": " + _generic(str(e))
                    reasons[why] += 1
                    examples.setdefault(why, rel)
                    continue
                f.write(canon.canonical_json(obj) + "\n")
                packed += 1
        os.replace(out + ".partial", out)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    rejected = sum(reasons.values())
    rate = rejected / len(files) if files else 0.0
    return {"kind": kind, "files": len(files), "packed": packed, "rejected": rejected,
            "reject_rate": round(rate, 6), "over_limit": rate > REJECT_LIMIT,
            "reasons": dict(reasons.most_common()), "examples": examples,
            "sha256": _sha(out), "bytes": os.path.getsize(out)}


def _generic(msg):
    """Drop line numbers so identical reasons count together."""
    return msg.split(": ", 1)[1] if msg.startswith("line ") and ": " in msg else msg


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()
