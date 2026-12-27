# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 114 §7: the reading of `answered` for both phones. Counts only.
Usage: python3 -I answered.py <folder with answered-<label>.tsv> <FRAMES> <android alert, epoch s> <iphone alert, epoch s>"""
import collections, datetime, statistics, sys

LOW, HIGH, MIN_TCP, MIN_UDP, SLOT_TCP, MIN_SLOTS = 0.10, 0.80, 20, 10, 20, 30
d, want = sys.argv[1], {"android": float(sys.argv[3]), "iphone": float(sys.argv[4])}
frames = {l.split()[0]: l.split()[1] for l in open(sys.argv[2]) if l.strip()}
mins, al = collections.defaultdict(lambda: [0] * 8), collections.defaultdict(list)
for l, n in frames.items():
    ph, rows = l.split("-")[0], [x.rstrip("\n").split("\t") for x in open(f"{d}/answered-{l}.tsv")]
    if [r[2] for r in rows if r[0] == "S"] != ["frames=" + n]: sys.exit("STOP, packet count differs: " + l)
    for r in rows:
        if r[0] == "M": mins[ph, int(r[2])] = [a + int(b) for a, b in zip(mins[ph, int(r[2])], r[3:])]
        if r[0] == "R" and r[2] == "443": al[ph].append(tuple(map(float, r[3:])))
pc = lambda a, b: f"{a}/{b}" + (f" ({100 * a / b:.0f}%)" if b else "")
hm = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%H:%M")
NAMES = "tcp answered refused_rst refused_icmp udp replied dns dns_answered".split()


def total(ph, a, b):
    """Whole minutes from the one that holds a to the one that holds b."""
    return [sum(mins[ph, m][i] for m in range(int(a // 60), int(b // 60) + 1) if (ph, m) in mins) for i in range(8)]


reads = {}
for ph, t in want.items():
    hit = [x for x in al[ph] if abs(x[2] - t) < 1]
    if len(hit) != 1 or hit[0] != min(al[ph], key=lambda x: x[2]): sys.exit(f"STOP, the first alert on {ph} is not the known one")
    start, from8, alert = hit[0]
    day = int(alert // 86400)
    slots = collections.defaultdict(lambda: [0] * 8)
    for (p, m), c in list(mins.items()):
        if p == ph: slots[m // 10] = [a + b for a, b in zip(slots[m // 10], c)]
    base = [c for s, c in slots.items() if s // 144 != day and c[0] >= SLOT_TCP]
    med = statistics.median(c[1] / c[0] for c in base) if base else 0
    c = total(ph, from8, alert)
    print(f"\n== {ph}: window from {hm(start)}, deciding period {hm(from8)} to {hm(alert)} UTC")
    print("deciding period: tcp answered", pc(c[1], c[0]), "| refused", c[2] + c[3], "| udp replied", pc(c[5], c[4]), "| dns answered", pc(c[7], c[6]))
    w = total(ph, start, alert)
    print("whole window:    tcp answered", pc(w[1], w[0]), "| refused", w[2] + w[3], "| udp replied", pc(w[5], w[4]), "| dns answered", pc(w[7], w[6]))
    for s, e, a in al[ph][1:]:
        x = total(ph, e, a)
        print(f"later alert {hm(a)}, from {hm(e)}: tcp answered", pc(x[1], x[0]), "| udp replied", pc(x[5], x[4]))
    print(f"other days: {len(base)} ten-minute slots with {SLOT_TCP} or more attempts, median answered {100 * med:.0f}%, below {100 * LOW:.0f}%: {sum(x[1] / x[0] <= LOW for x in base)}")
    if len(base) < MIN_SLOTS or med < HIGH: r = "NO BASELINE"
    elif c[0] < MIN_TCP: r = "TOO FEW"
    elif c[1] / c[0] > LOW: r = "SOME ANSWER"
    elif c[4] < MIN_UDP: r = "SILENT (tcp only)"
    elif c[5] / c[4] > LOW: r = "SOME ANSWER"
    else: r = "SILENT"
    reads[ph] = r
    print("reading:", r)
    print("by minute, 30 before to 30 after the alert (UTC " + " ".join(NAMES) + ")")
    for m in range(int(alert // 60) - 30, int(alert // 60) + 31):
        if (ph, m) in mins: print(" ", hm(m * 60), *mins[ph, m])
    print("that day by hour (UTC " + " ".join(NAMES) + ")")
    for h in range(24): print(f"  {h:02d}", *total(ph, day * 86400 + h * 3600, day * 86400 + h * 3600 + 3599))
v = list(reads.values())
print("\nreadings:", reads)
print("RESULT:", "OUTAGE-LIKE" if all(x.startswith("SILENT") for x in v) else "SOME SERVERS ANSWER" if v == ["SOME ANSWER"] * 2 else "NOT EXPLAINED")
