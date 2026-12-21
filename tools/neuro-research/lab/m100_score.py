#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 100: score the bench HTTP lens's day lines against doc 63 criterion 2 (home false-alert bar).

Usage: m100_score.py <days.jsonl> <commitments.tsv> <go day YYYY-MM-DD> [--volume-only]

days.jsonl: one JSON line per UTC day from the bench lens (doc 100 section 4). commitments.tsv: "day<TAB>sha256",
the hash of each day's line as posted on the day (section 4.3). --volume-only reads only the volume fields, to decide
the look day; it never opens the alert fields.
"""
import datetime, hashlib, json, math, sys

# hal::httplens commits a day line may report. fc31f0db passed parity (doc 100 sections 3.1 and 9b). 8dab4da9 is the
# same three files after the 2026-12-14 history rewrite: only line 1 (the SPDX licence comment) differs (section 9h).
LENS = ("fc31f0db", "8dab4da9")
BAR = 0.14                             # doc 30 M2: false alerts per device-day
MIN_DD, MIN_REQ, MAX_DAYS = 28, 1000, 56
RULES = ("H1", "H2", "H3", "H4", "H5", "H6")
VOLUME = ("day", "lens", "device_days", "http_device_days", "requests", "responses", "request_sources",
          "private_request_sources", "private_requests", "cap_dropped", "table_evictions", "lens_restarts")
ALERTS = ("incidents", "incidents_private_src", "incidents_by_rule", "alert_windows")


def day(s):
    return datetime.date.fromisoformat(s)


def load(path, go):
    first, last = go + datetime.timedelta(days=1), go + datetime.timedelta(days=MAX_DAYS)
    rows, excl, seen = [], [], set()
    for ln in open(path, "rb"):
        r = json.loads(ln)
        d = day(r["day"])
        if d < first or d > last:
            continue                   # outside the window: never counted
        if d in seen:
            sys.exit(f"STOP: day {d} twice")
        seen.add(d)
        if r.get("excluded"):          # §9f: a reboot-or-flash day. Audit record only: hash-verified, never scored.
            excl.append((d, ln.rstrip(b"\n"), r))   # the lens check is skipped (the day may have run a trial image)
            continue
        if r["lens"] not in LENS:
            sys.exit(f"STOP: day {d} lens {r['lens']} is not one of {', '.join(LENS)} "
                     f"(section 3: re-run parity, restart the window)")
        rows.append((d, ln.rstrip(b"\n"), r))
    rows.sort(key=lambda x: x[0]); excl.sort(key=lambda x: x[0])
    alld = sorted(seen)
    for a, b in zip(alld, alld[1:]):
        if (b - a).days != 1:
            print(f"note: no line for {a + datetime.timedelta(days=1)}..{b - datetime.timedelta(days=1)}")
    return rows, excl


def look_day(rows):
    """First day on which both minimums hold, from volume only; None if not reached."""
    dd = req = 0
    for d, _, r in rows:
        dd += r["device_days"]; req += r["private_requests"]
        if dd >= MIN_DD and req >= MIN_REQ:
            return d
    return None


def main():
    a = sys.argv[1:]
    vol_only = "--volume-only" in a
    a = [x for x in a if x != "--volume-only"]
    path, comm, go = a[0], a[1], day(a[2])
    rows, excl = load(path, go)
    last = go + datetime.timedelta(days=MAX_DAYS)
    if excl:
        print(f"excluded days (§9f, audit-only, not scored): "
              + ", ".join(f"{d} [{r.get('excluded')}]" for d, _, r in excl))
    ld = look_day(rows)
    dd = sum(r["device_days"] for _, _, r in rows); req = sum(r["private_requests"] for _, _, r in rows)
    print(f"window {go + datetime.timedelta(days=1)}..{last}; {len(rows)} day lines; "
          f"device-days {dd}; private-source requests {req}; minimums {MIN_DD} / {MIN_REQ}")
    print(f"look day: {ld or ('not reached' if (rows and rows[-1][0] < last) else 'cutoff ' + str(last))}")
    if vol_only:
        print("volume-only: alert fields not opened")
        return

    if ld is None and (not rows or rows[-1][0] < last):
        sys.exit("STOP: minimums not met and the window is still open; alert fields stay closed")
    end = ld or last
    use = [x for x in rows if x[0] <= end]
    use_excl = [x for x in excl if x[0] <= end]   # §9f: audit records, hash-checked but not scored
    hashes = dict(l.split("\t")[:2] for l in open(comm).read().split("\n") if l.strip())
    bad = [str(d) for d, ln, _ in use + use_excl if hashes.get(str(d)) != hashlib.sha256(ln).hexdigest()]
    if bad:
        sys.exit(f"STOP: {len(bad)} day lines differ from their posted hashes: {', '.join(bad[:5])}")

    n = sum(r["device_days"] for _, _, r in use)
    preq = sum(r["private_requests"] for _, _, r in use)
    tot = lambda k: sum(r[k] for _, _, r in use)
    byr = {k: sum(r["incidents_by_rule"].get(k, 0) for _, _, r in use) for k in RULES}
    ip = tot("incidents_private_src"); inc = tot("incidents")
    met = n >= MIN_DD and preq >= MIN_REQ
    rate = ip / n if n else float("nan")
    ub = (3.0 if ip == 0 else poisson_ub(ip)) / n if n else float("nan")
    print(f"days scored: {use[0][0] if use else '-'}..{end}; device-days {n}; HTTP device-days {tot('http_device_days')}")
    print(f"requests {tot('requests')} (private-source {preq}); responses {tot('responses')}")
    print(f"cap dropped {tot('cap_dropped')}; table evictions {tot('table_evictions')}; lens restarts {tot('lens_restarts')}")
    print(f"incidents {inc}: private-source {ip}, public-source {inc - ip}; by rule {byr}")
    print(f"C1 private-source incidents per device-day: {rate:.4f} (bar {BAR}); 95% upper bound {ub:.4f}")
    if not met:
        print("Overall: INCONCLUSIVE (minimums not met by the cutoff)")
    elif ip <= math.floor(BAR * n + 1e-9):
        print(f"Overall: PASS ({ip} <= floor({BAR} x {n}) = {math.floor(BAR * n + 1e-9)})")
    else:
        print(f"Overall: FAIL ({ip} > floor({BAR} x {n}) = {math.floor(BAR * n + 1e-9)})")


def poisson_ub(k, conf=0.95):
    """Exact one-sided upper bound on a Poisson mean after k events (bisection on the CDF)."""
    lo, hi = float(k), 10.0 * k + 10
    for _ in range(200):
        m = (lo + hi) / 2
        cdf = sum(math.exp(-m) * m ** i / math.factorial(i) for i in range(k + 1))
        lo, hi = (m, hi) if cdf > 1 - conf else (lo, m)
    return hi


if __name__ == "__main__":
    main()
