# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 114: alerts of seven rules on two phones. Prints counts, rule names and ports, never an address.
Usage: python3 -I score.py <output folder of run.sh> <FRAMES: label, packet count> <DAYS: rule, phone, UTC day>
DAYS holds the days left out: rule `gate` (the phone started a flow labelled malicious) or `seal` (any flow of that
phone-day is labelled malicious, the registered wording)."""
import collections, datetime, os, sys

BAR, BLIND, MIN_DAYS = 0.14, 0.20, 3.0
SIGNS = ["irc", "mirai_hello", "mirai_ping", "gafgyt", "text_ping"]
d = sys.argv[1]
if not os.path.exists(d + "/COMPLETE"): sys.exit("STOP, the run did not complete")
FRAMES = {l.split()[0]: l.split()[1] for l in open(sys.argv[2]) if l.strip()}
LEFT = {"gate": set(), "seal": set()}
for l in open(sys.argv[3]):
    if l.strip():
        r, p, day = l.split()
        LEFT[r].add((p, (datetime.date.fromisoformat(day) - datetime.date(1970, 1, 1)).days))
if not LEFT["gate"] <= LEFT["seal"]: sys.exit("STOP, a day of the gate list is missing from the seal list")


def rows(kind, l):
    r = [x.rstrip("\n").split("\t") for x in open(f"{d}/{kind}-{l}.tsv")]
    s = [dict(x.split("=") for x in p[2].split()) for p in r if p[0] == "S"]
    if len(s) != 1: sys.exit(f"STOP, no single summary line: {kind} {l}")
    return r, s[0]


labels = sorted(f[6:-4] for f in os.listdir(d) if f.startswith("phone-") and f.endswith(".tsv"))
if set(labels) != set(FRAMES): sys.exit("STOP, the files read are not the files listed")
phones = sorted({l.split("-")[0] for l in labels})
slots, share, tot = collections.defaultdict(set), collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
modes, top, other, absent = [collections.Counter() for _ in range(4)]
al = collections.defaultdict(list)  # rule -> (phone, UTC day or None, port)
for l in labels:
    ph = l.split("-")[0]
    data = {k: rows(k, l) for k in ("slow", "drop", "ctl", "phone")}
    if any(s["frames"] != FRAMES[l] or s.get("kept", s["frames"]) != s["frames"] for _, s in data.values()): sys.exit("STOP, packet count differs: " + l)
    r, s = data["phone"]
    own = {p[2] for p in r if p[0] == "A"}
    modes[ph, s["mode"], "link " + s["link"]] += 1
    if int(s["hw_senders"]) > 1: modes[ph, "more than one hardware address sent from its IP", ""] += 1
    slots[ph] |= {int(p[2]) for p in r if p[0] == "T"}
    for k in ("out", "out_hidden", "in", "in_hidden", "syn", "syn_hidden", "unread", "cut"): share[ph][k] += int(s[k])
    absent[ph] += s["mode"] == "absent"
    for k, src in (("http_responses", "drop"), ("elf_http", "drop"), ("syn_out", "slow"), ("to_public", "ctl"), ("from_public", "ctl")): tot[ph][k] += int(data[src][1].get(k, 0))
    for p in data["slow"][0]:
        if p[0] == "R":
            if p[3] not in own: other[p[2]] += 1; continue
            al[p[2]].append((ph, int(float(p[6]) // 86400), p[4]))
            # the scanner names only the first day of a repeated alert: further days count, and are never left out
            al[p[2]] += [(ph, None, f"{p[4]} {l} {i}") for i in range(1, int(p[7]))]
        elif p[0] == "M" and p[3] in own: top[ph, p[4]] = max(top[ph, p[4]], int(p[6]))
    for p in data["drop"][0]:
        if p[0] == "E" and p[3] == "elf_http" and p[8].startswith("out"):
            if p[4] in own: al["elf_http"].append((ph, int(float(p[2]) // 86400), ""))
            else: other["elf_http"] += 1
    for p in data["ctl"][0]:
        if p[0] == "E":
            if p[4] in own: al[p[3]].append((ph, int(float(p[2]) // 86400), p[7]))
            else: other[p[3]] += 1
for k in ("slow", "elf_http", "r133"): al[k] = sorted(set(al[k]), key=str)  # one a phone and day (and port, for slow), across files
verdicts = {}
gone = ", ".join(f"{ph} {absent[ph]}" for ph in phones if absent[ph])
gone = f" [files without the phone's address: {gone}]" if gone else ""


def hidden(ph, k):
    """The share the scanner of rule k cannot see. For the payload rules the worse of the two directions."""
    s = share[ph]
    return max(s[x + "_hidden"] / max(1, s[x]) for x in (("syn",) if k == "slow" else ("out", "in")))


for rule in ("gate", "seal"):
    out = LEFT[rule]
    time = {ph: sum((ph, x // 144) not in out for x in slots[ph]) / 144 for ph in phones}
    T = sum(time.values())
    n = lambda k, ph=None: sum((a[0], a[1]) not in out and ph in (None, a[0]) for a in al[k])
    print(f"\n== days left out by the {rule} rule: " + ", ".join(f"{ph} {sum(1 for x in out if x[0] == ph and any(y // 144 == x[1] for y in slots[ph]))}" for ph in phones))
    print("counted full days: " + ", ".join(f"{ph} {time[ph]:.2f}" for ph in phones) + f", together {T:.2f}")
    def verdict(c, k):
        bad = [ph for ph in phones if hidden(ph, k) > BLIND]
        if T > 0 and c / T > BAR: return "FAIL"
        if T < MIN_DAYS: return "NOT TESTED (too little time)"
        if bad: return "NOT TESTED (blind on " + ", ".join(bad) + ")"
        return "PASS"
    def line(g, k):
        c = n(k)
        v = verdict(c, k)
        ports = collections.Counter(a[2].split(" ")[0] for a in al[k] if (a[0], a[1]) not in out)
        print(f"{g} {k:12} {c} alerts, {c / T if T else 0:.3f} per 24 h ({', '.join(f'{ph} {n(k, ph)}' for ph in phones)}) {v}{gone}" + (f" ports {dict(ports.most_common(5))}" if c and k != "elf_http" else ""))
        verdicts[rule, k] = v
        return v
    line("P1", "slow"); line("P2", "elf_http")
    kept = [k for k in SIGNS if line("P3", k) != "FAIL"]
    while T and sum(map(n, kept)) / T > BAR:
        x = max(kept, key=n); kept.remove(x); verdicts[rule, x] = "FAIL (together)"; print("P3 together above the bar: drop", x)
    print("P3 passed:", [k for k in kept if verdicts[rule, k] == "PASS"], f"| not failed: {len(kept)} of {len(SIGNS)}, together {sum(map(n, kept))} alerts")
print("\nverdict differs between the two rules:", [k for k in ["slow", "elf_http"] + SIGNS if verdicts["gate", k] != verdicts["seal", k]] or "none")
for ph in phones:
    s = share[ph]
    print(f"{ph}: hidden share: payload sent {100 * s['out_hidden'] / max(1, s['out']):.1f}%, received {100 * s['in_hidden'] / max(1, s['in']):.1f}% (P2, P3: the worse), connection attempts {100 * s['syn_hidden'] / max(1, s['syn']):.1f}% (P1); frames nobody reads {s['unread']}; whole captures {dict(tot[ph])}")
print("files:", {" ".join(k).strip(): v for k, v in sorted(modes.items())}, "| cut at the end:", sum(share[ph]["cut"] for ph in phones))
print("P4 highest readings:", {" ".join(k): v for k, v in sorted(top.items())}, "| rule 133:", len(al["r133"]), "| alerts of other clients" + (" (in a file without the phone's address these may be the phone's)" if gone else "") + ":", dict(other))
