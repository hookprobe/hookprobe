#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Blind reading of a web access log, for the held-out test of web rules v6 (docs/research/neuro/117, section 5).

A person decides for each visitor whether it was looking for weaknesses. They see neither the address, nor which rule alerted, nor
why a visitor is on the list. The answers are fixed by a checksum before they are compared with the alerts. Everything stays in DIR on
the machine that holds the log; `score` prints totals only.

  blindread.py pick  DIR ALERTS.json LOG...   choose the visitors, in random order (once)
  blindread.py read  DIR                      read and answer, in a terminal; stop and go on at any time
  blindread.py fix   DIR                      no more changes: write the checksum of the answers
  blindread.py score DIR                      compare with the alerts: totals and the verdict

LOG is in the "combined" or "common" format, plain or .gz. ALERTS.json comes from tools/neuro-research/lab/weblog_alerts.py, run on the same
files in the same order: {"log_sha256", "v5_sha256", "v6_sha256", "runner_sha256", "lines", "unparsed", "sources", "v5": {address: [rules]},
"v6": {...}}; log_sha256 is over the bytes of all LOG files as they lie on the disk."""
import datetime
import gzip
import hashlib
import json
import os
import random
import re
import sys

MIN_REQ, OTHERS, MIN_ATTACKERS, CATCH_PCT, FALSE_PCT, MIN_DAYS = 10, 20, 10, 80, 1, 7      # doc 117 section 5
NOT_BEFORE = datetime.datetime(2026, 12, 28, tzinfo=datetime.timezone.utc)                  # doc 117 merged on 2026-12-27
MAX_BAD_PCT, PAGE = 1, 40
MIN_SOURCES = 100                                     # fewer: the addresses may be a proxy's, and 1% of them is less than one visitor
LINE = re.compile(rb'(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) \S+(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?')
ANSWERS = {"a": "attack", "n": "normal", "u": "not sure"}
HELP = ("For each visitor: was it looking for weaknesses, that is, trying doors that a visitor or customer of this site has no reason to try?\n"
        "  a = attack    n = normal    u = not sure (counts as not attacking)\n"
        "  Enter = show more    b = back to the visitor before    q = stop, and go on later\n")


class Stop(Exception):
    """A reason not to go on, said to the user."""


def plain(b):
    """Printable ASCII only: a log line must not be able to send control codes to the terminal."""
    return "".join(chr(c) if 32 <= c < 127 else "\\x%02x" % c for c in b)


def parse(lines):
    """{address: [(time, method, target, status, agent)]}, number of lines, number of lines not understood."""
    src, n, bad = {}, 0, 0
    for line in lines:
        if not line.strip():
            continue
        n += 1
        m = LINE.match(line)
        try:
            t = datetime.datetime.strptime(m[2].decode(), "%d/%b/%Y:%H:%M:%S %z")
        except (TypeError, ValueError):
            bad += 1
            continue
        p = m[3].split(b" ")
        method, target = (p[0], b" ".join(p[1:-1])) if len(p) >= 3 and p[-1].startswith(b"HTTP/") else (b"(odd)", m[3])
        src.setdefault(m[1].decode("latin-1"), []).append((t, plain(method), plain(target), int(m[4]), plain(m[6] or b"-")))
    return src, n, bad


def put(path, obj):
    tmp = path + ".new"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(obj, f, indent=1)
    os.replace(tmp, path)


def get(d, name):
    try:
        with open(os.path.join(d, name)) as f:
            return json.load(f)
    except FileNotFoundError:
        raise Stop("%s is not in this folder: an earlier step is missing" % name)


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def pick(d, alerts_path, logs):
    if os.path.exists(os.path.join(d, "key.json")):
        raise Stop("the visitors are already chosen; this is done once only")
    h, lines = hashlib.sha256(), []
    for p in logs:
        with open(p, "rb") as f:
            data = f.read()
        h.update(data)
        lines += (gzip.decompress(data) if p.endswith(".gz") else data).split(b"\n")
    with open(alerts_path) as f:
        al = json.load(f)
    if al["log_sha256"] != h.hexdigest():
        raise Stop("the alert file was made from a different log")
    src, n, bad = parse(lines)
    if not n or bad * 100 > n * MAX_BAD_PCT:
        raise Stop("%d of %d lines are not in the expected format" % (bad, n))
    if (n, bad, len(src)) != (al["lines"], al["unparsed"], al["sources"]):
        raise Stop("the two programs do not read the log alike: %d lines, %d not read, %d visitors here; %d, %d, %d in the alert file"
                   % (n, bad, len(src), al["lines"], al["unparsed"], al["sources"]))
    if len(src) < MIN_SOURCES:
        raise Stop("only %d visitors; at least %d are needed (is there a proxy in front of the server?)" % (len(src), MIN_SOURCES))
    times = [r[0] for v in src.values() for r in v]
    first, last = min(times), max(times)
    if first < NOT_BEFORE:
        raise Stop("the log begins before 2026-12-28; only newer days may be used")
    if last - first < datetime.timedelta(days=MIN_DAYS) - datetime.timedelta(hours=1):
        raise Stop("the log covers less than %d days" % MIN_DAYS)
    alerted = {a for v in ("v5", "v6") for a, rules in al[v].items() if rules}
    if alerted - set(src):
        raise Stop("the alert file names addresses that are not in the log")
    must = sorted(a for a, v in src.items() if len(v) >= MIN_REQ or a in alerted)
    rest, seed = sorted(set(src) - set(must)), random.SystemRandom().randrange(2**64)
    rng = random.Random(seed)
    order = must + rng.sample(rest, min(OTHERS, len(rest)))
    rng.shuffle(order)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    items = []
    for a in order:
        v, seen = sorted(src[a], key=lambda r: r[0]), {}
        for t, method, target, status, _ in v:
            e = seen.setdefault((method, target, status), [int((t - v[0][0]).total_seconds()), 0])
            e[1] += 1
        items.append(dict(requests=len(v), seconds=int((v[-1][0] - v[0][0]).total_seconds()), agents=sorted({r[4] for r in v}),
                          lines=[[e[0], e[1], *k] for k, e in seen.items()]))
    put(os.path.join(d, "visitors.json"), items)
    put(os.path.join(d, "answers.json"), [None] * len(items))
    put(os.path.join(d, "key.json"), dict(
        order=order, seed=seed, counts={a: len(v) for a, v in src.items()}, v5=al["v5"], v6=al["v6"], lines=n, lines_not_read=bad,
        first=first.isoformat(), last=last.isoformat(), visitors_sha256=digest(items), log_sha256=al["log_sha256"],
        days_with_requests=len({t.astimezone(datetime.timezone.utc).date() for t in times}),
        v5_sha256=al["v5_sha256"], v6_sha256=al["v6_sha256"], runner_sha256=al["runner_sha256"]))
    print("%d visitors are ready to be read. Go on with: blindread.py read %s" % (len(items), d))


def show(i, total, v, start, out):
    if start == 0:
        out("\n" + "=" * 78 + "\nVisitor %d of %d: %d requests within %s" % (i + 1, total, v["requests"], datetime.timedelta(seconds=v["seconds"])))
        for a in v["agents"][:5]:
            out("  program: " + a[:200])
        if len(v["agents"]) > 5:
            out("  and %d more program names" % (len(v["agents"]) - 5))
        out("  after      times  server  request   (server: its reply code, 200 = given, 404 = no such page)")
    for sec, times, method, target, status in v["lines"][start:start + PAGE]:
        out("  %-9s %6d  %6d  %s %s" % (datetime.timedelta(seconds=sec), times, status, method, target[:300] + (" ..." if len(target) > 300 else "")))
    left = len(v["lines"]) - start - PAGE
    if left > 0:
        out("  ... %d more different requests (Enter shows them)" % left)
    return max(left, 0)


def read(d, ask=input, out=print):
    if os.path.exists(os.path.join(d, "fixed.json")):
        raise Stop("the answers are fixed and can no longer be changed")
    items, ans = get(d, "visitors.json"), get(d, "answers.json")
    out(HELP)
    i = next((k for k, a in enumerate(ans) if a is None), len(items))
    while i < len(items):
        start, left = 0, show(i, len(items), items[i], 0, out)
        while True:
            try:
                k = ask("Visitor %d%s  a / n / u, b, q: " % (i + 1, " (now: %s)" % ans[i] if ans[i] else "")).strip().lower()
            except EOFError:
                k = "q"
            if k in ANSWERS:
                ans[i] = ANSWERS[k]
                put(os.path.join(d, "answers.json"), ans)
                i += 1
                break
            if k == "b" and i > 0:
                i -= 1
                break
            if k == "q":
                out("Stopped. %d of %d answered; nothing is lost." % (sum(a is not None for a in ans), len(ans)))
                return
            if k == "" and left:
                start += PAGE
                left = show(i, len(items), items[i], start, out)
            else:
                out("Please type a, n, u, b or q.")
    open_ = [k + 1 for k, a in enumerate(ans) if a is None]
    out("Still open: visitor %s. Start read again." % ", ".join(map(str, open_)) if open_ else
        "All %d visitors are answered. To finish: blindread.py fix %s" % (len(ans), d))


def fix(d):
    if os.path.exists(os.path.join(d, "fixed.json")):
        raise Stop("the answers are already fixed")
    ans, key = get(d, "answers.json"), get(d, "key.json")
    if None in ans:
        raise Stop("%d visitors have no answer yet" % ans.count(None))
    if digest(get(d, "visitors.json")) != key["visitors_sha256"]:
        raise Stop("the list of visitors was changed after it was made")
    put(os.path.join(d, "fixed.json"), dict(answers_sha256=digest(ans), key_sha256=digest(key)))
    print("Fixed. Checksum of the answers: %s" % digest(ans))


def result(key, ans):
    """Totals only: no address, no request."""
    label = dict(zip(key["order"], ans))
    att = {a for a, x in label.items() if x == "attack"}
    big = {a for a in att if key["counts"][a] >= MIN_REQ}
    rest = len(key["counts"]) - len(att)
    r = dict(log_sha256=key["log_sha256"], v5_sha256=key["v5_sha256"], v6_sha256=key["v6_sha256"], runner_sha256=key["runner_sha256"],
             first=key["first"], last=key["last"], days_with_requests=key["days_with_requests"],
             requests=sum(key["counts"].values()), lines_not_read=key["lines_not_read"], visitors=len(key["counts"]), read=len(ans),
             attack=len(att), attack_10_or_more=len(big), normal=ans.count("normal"), not_sure=ans.count("not sure"), not_attack=rest)
    for v in ("v5", "v6"):
        al = {a: set(x) for a, x in key[v].items() if x}
        r[v] = dict(caught_10_or_more=len(big & set(al)), caught_all=len(att & set(al)), false_alerts=len(set(al) - att),
                    false_alerts_not_sure=sum(label.get(a) == "not sure" for a in al),
                    caught_10_or_more_by_h4_h7_alone=sum(al[a] <= {"H4", "H7"} for a in big & set(al)),
                    false_alerts_by_h4_h7_alone=sum(al[a] <= {"H4", "H7"} for a in set(al) - att))
    c, f = r["v6"]["caught_10_or_more"], r["v6"]["false_alerts"]
    r["verdict"] = ("NO VERDICT" if len(big) < MIN_ATTACKERS else
                    "PASS" if c * 100 >= CATCH_PCT * len(big) and f * 100 <= FALSE_PCT * rest else "FAIL")
    return r


def score(d):
    fixed, ans, key = get(d, "fixed.json"), get(d, "answers.json"), get(d, "key.json")
    if fixed != dict(answers_sha256=digest(ans), key_sha256=digest(key)):
        raise Stop("the answers or the key were changed after they were fixed")
    r = result(key, ans)
    r["answers_sha256"] = fixed["answers_sha256"]
    put(os.path.join(d, "result.json"), r)
    print(json.dumps(r, indent=1))


def main(a):
    try:
        if a[:1] == ["pick"] and len(a) >= 4:
            pick(a[1], a[2], a[3:])
        elif len(a) == 2 and a[0] in ("read", "fix", "score"):
            {"read": read, "fix": fix, "score": score}[a[0]](a[1])
        else:
            sys.exit(__doc__)
    except Stop as e:
        sys.exit("Stopped: %s." % e)
    except KeyboardInterrupt:
        sys.exit("\nStopped; the answers given so far are saved.")


if __name__ == "__main__":
    main(sys.argv[1:])
