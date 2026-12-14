# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""GitLab advisories-community (MIT), packed one advisory per line by heqkdata.pack (gitlab-yaml-tree)
-> vulnerability, one record per CVE id (doc 92).

Like osv_advisory: heqk.vulnerability/1 is keyed on a CVE id, so an advisory with no CVE identifier is
rejected. package_slug "<type>/<name>" becomes vendor = package type (pypi, npm, maven, ...) and
product = the rest. cvss_v3 is a vector only; the score is computed with the FIRST v3 formula. CWE-937 and
CWE-1035 are dropped: GitLab adds those two OWASP "known vulnerable components" categories to nearly every
advisory, so they say nothing about the weakness. No advisory text is kept (description = null; doc 92
uses these records for ids, CWE and CVSS fill-in only).
"""
import re

from .. import canon, cvss, safeio

VERSION = "1.0.0"
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
CWE_RE = re.compile(r"CWE-[0-9]+")
GENERIC_CWE = {"CWE-937", "CWE-1035"}


def _str(v, n=256):
    return v.strip()[:n] if isinstance(v, str) and v.strip() else None


def _cvss(vector):
    vector = _str(vector)
    if not vector or not vector.startswith("CVSS:3."):
        return None
    score = cvss.base_score_v3(vector)
    return None if score is None else {"version": vector[5:8], "vector": vector, "base_score": score}


def parse(path, ctx):
    from . import Reject
    with safeio.open_text(path, max_bytes=ctx.acq.get("bytes") or safeio.MAX_TOTAL) as f:
        for n, adv, why in safeio.ndjson(f):
            if adv is None:
                yield Reject(n, why)
                continue
            ident = _str(adv.get("identifier"), 64) or ""
            ids = adv.get("identifiers") if isinstance(adv.get("identifiers"), list) else []
            cves = sorted({x.strip().upper() for x in ids + [ident] if isinstance(x, str)
                           and CVE_RE.fullmatch(x.strip().upper())})
            if not cves:
                yield Reject(n, f"{ident} has no CVE identifier")
                continue
            slug = _str(adv.get("package_slug")) or ""
            ptype, _, pname = slug.partition("/")
            cwes = sorted({c for c in adv.get("cwe_ids") or [] if isinstance(c, str) and CWE_RE.fullmatch(c)}
                          - GENERIC_CWE)
            for cve in cves:
                body = {
                    "schema": "heqk.vulnerability/1",
                    "cve_id": cve,
                    "vendor": ptype or None,
                    "product": pname or None,
                    "description": None,
                    "cwe_ids": cwes,
                    "cvss": _cvss(adv.get("cvss_v3")),
                    "known_exploited": None,
                    "kev_date_added": None,
                    "kev_due_date": None,
                    "ransomware_use": None,
                    "required_action": None,
                    "published": canon.date(adv.get("pubdate")),
                    "attack_mapping": {"framework": "MITRE ATT&CK", "version": None, "techniques": [],
                                       "tactics": [], "mapping_source": "none"},
                }
                yield ctx.record(
                    "vulnerability", body, source_record_id=f"{slug}:{ident}:{cve}",
                    raw_bytes=canon.canonical_json(adv).encode(), observed_at=canon.ts(adv.get("pubdate")),
                    label=None, label_source="knowledge_base", original_label=None, sensor_type="knowledge_base",
                )
