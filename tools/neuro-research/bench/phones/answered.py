# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 114 §7: the reading of `answered` for both phones. Counts only.
Usage: python3 -I answered.py <folder with answered-<label>.tsv> <FRAMES> <android alert, epoch s> <iphone alert, epoch s>"""
import collections, datetime, statistics, sys

LOW, HIGH, MIN_TCP, SLOT_TCP, MIN_SLOTS, EDGE, MIN_STEPS, OTHER = 0.10, 0.80, 20, 20, 30, 2, 3, 5
N = 9
d, want = sys.argv[1], {"android": float(sys.argv[3]), "iphone": float(sys.argv[4])}
frames = {l.split()[0]: l.split()[1] for l in open(sys.argv[2]) if l.strip()}
st, al = collections.defaultdict(lambda: [0] * N), collections.defaultdict(list)
for l, n in frames.items():
    ph, rows = l.split("-")[0], [x.rstrip("\n").split("\t") for x in open(f"{d}/answered-{l}.tsv")]
    if [r[2] for r in rows if r[0] == "S"] != ["frames=" + n]: sys.exit("STOP, packet count differs: " + l)
    for r in rows:
        if r[0] == "M": st[ph, int(r[2])] = [a + int(b) for a, b in zip(st[ph, int(r[2])], r[3:])]
        if r[0] == "R" and r[2] == "443": al[ph].append(tuple(map(float, r[3:])))
pc = lambda a, b: f"{a}/{b}" + (f" ({100 * a / b:.0f}%)" if b else "")
hm = lambda t, f="%H:%M": datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime(f)
NAMES = "tcp answered refused_rst refused_icmp udp replied dns dns_answered life_packets"
step = lambda t: int(t // 10)


def total(ph, a, b):
    """The 10 s steps a to b, both included."""
    return [sum(st[ph, x][i] for x in range(a, b + 1) if (ph, x) in st) for i in range(N)]


def life(ph, a, b):
    """(steps with a sign of life, steps looked at): the first EDGE steps are left out, packets may still be under way."""
    r = range(a + EDGE, b + 1)
    return sum((ph, x) in st and st[ph, x][8] > 0 for x in r), len(r)


def show(name, ph, a, b):
    c, (y, n) = total(ph, a, b), life(ph, a, b)
    print(f"{name}: tcp answered {pc(c[1], c[0])} | refused {pc(c[2] + c[3], c[0])} | udp replied {pc(c[5], c[4])} | dns answered {pc(c[7], c[6])} | 10 s steps with a sign of life {pc(y, n)}")
    return c, y, n


reads, cross = {}, {}
for ph, t in want.items():
    hit = [x for x in al[ph] if abs(x[2] - t) < 1]
    if len(hit) != 1 or hit[0] != min(al[ph], key=lambda x: x[2]): sys.exit(f"STOP, the first alert on {ph} is not the known one")
    start, from8, alert = hit[0]
    a, b, day = step(from8), step(alert), int(alert // 86400)
    slots = collections.defaultdict(lambda: [0] * N)
    for (p, x), c in list(st.items()):
        if p == ph: slots[x // 60] = [i + j for i, j in zip(slots[x // 60], c)]
    base = [c for s, c in slots.items() if s // 144 != day and c[0] >= SLOT_TCP]
    med = statistics.median(c[1] / c[0] for c in base) if base else 0
    print(f"\n== {ph}: window from {hm(start, '%H:%M:%S')}, deciding period {hm(from8, '%H:%M:%S')} to {hm(alert, '%H:%M:%S')} UTC")
    c, y, n = show("deciding period", ph, a, b)
    show("whole window", ph, step(start), b)
    print(f"other days: {len(base)} ten-minute slots with {SLOT_TCP} or more attempts, median answered {100 * med:.0f}%, at or below {100 * LOW:.0f}%: {sum(x[1] / x[0] <= LOW for x in base)}")
    if len(base) < MIN_SLOTS or med < HIGH: r = "NO BASELINE"
    elif c[0] < MIN_TCP or n < MIN_STEPS: r = "TOO FEW"
    elif c[1] / c[0] > LOW or y / n > LOW or c[5] > LOW * c[4]: r = "SOME ANSWER"
    elif (c[2] + c[3]) / c[0] > LOW: r = "REFUSED"
    else: r = "SILENT"
    reads[ph] = r
    print("reading:", r)
    other = next(x for x in want if x != ph)
    c, y, n = show(f"the {other} in that period", other, a, b)
    cross[ph] = "UP" if y / max(1, n) > LOW or c[1] > LOW * c[0] or c[5] > LOW * c[4] else "SILENT TOO" if c[0] >= OTHER else "CANNOT TELL"
    print("cross-check:", cross[ph])
    for s, e, x in al[ph][1:]: show(f"later alert {hm(x)}, from {hm(e)}", ph, step(e), step(x))
    print("by minute, 30 before to 30 after the alert (UTC " + NAMES + ")")
    for m in range(int(alert // 60) - 30, int(alert // 60) + 31): print(" ", hm(m * 60), *total(ph, m * 6, m * 6 + 5))
    print("that day by hour (UTC " + NAMES + ")")
    for h in range(24): print(f"  {h:02d}", *total(ph, day * 8640 + h * 360, day * 8640 + h * 360 + 359))
v, w = list(reads.values()), list(cross.values())
print("\nreadings:", reads, "| the other phone:", cross)
print("RESULT:", "OUTAGE-LIKE" if v == ["SILENT"] * 2 and "UP" not in w and "SILENT TOO" in w else "SOME SERVERS ANSWER" if v == ["SOME ANSWER"] * 2 else "NOT EXPLAINED")
