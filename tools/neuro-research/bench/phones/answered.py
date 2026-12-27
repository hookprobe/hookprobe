# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 114 §7: prints what `answered` counted on both phones around the `slow` alerts. A description: no reading, no verdict.
Usage: python3 -I answered.py <folder with answered-<label>.tsv> <FRAMES>"""
import collections, datetime, sys

N, NAMES = 9, "tcp answered rst icmp | udp replied | dns answered | life"
d = sys.argv[1]
frames = {l.split()[0]: l.split()[1] for l in open(sys.argv[2]) if l.strip()}
st, al = collections.defaultdict(lambda: [0] * N), []
for l, n in frames.items():
    ph, rows = l.split("-")[0], [x.rstrip("\n").split("\t") for x in open(f"{d}/answered-{l}.tsv")]
    if [r[2] for r in rows if r[0] == "S"] != ["frames=" + n]: sys.exit("STOP, packet count differs: " + l)
    for r in rows:
        if r[0] == "M": st[ph, int(r[2])] = [a + int(b) for a, b in zip(st[ph, int(r[2])], r[3:])]
        if r[0] == "R": al.append((float(r[4]), float(r[3]), ph, r[2]))
phones = sorted({l.split("-")[0] for l in frames})
at = lambda t, f="%H:%M:%S": datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime(f)


def table(a, b, k, f="%H:%M:%S"):
    """The 10 s steps a to b (b left out), k steps a line, all phones side by side."""
    for x in range(a, b, k):
        c = [[sum(st[ph, y][i] for y in range(x, x + k) if (ph, y) in st) for i in range(N)] for ph in phones]
        print(" ", at(x * 10, f), "   ".join("{:5}{:5}{:4}{:4} |{:4}{:4} |{:4}{:4} |{:6}".format(*v) for v in c))


print("columns for", " and ".join(phones) + ":", NAMES)
print("\n`slow` alerts (UTC):")
for t, s, ph, port in sorted(al): print(f"  {at(t, '%Y-%m-%d %H:%M:%S')} {ph} port {port}, window from {at(s)}")
for ph in phones:
    first = min((x for x in al if x[2] == ph), default=None)
    if not first: continue
    t, s = int(first[0] // 10), int(first[1] // 10)
    print(f"\n== first alert on {ph}: its window and one minute more, by 10 s"); table(s, t + 7, 1)
    print(f"== the same alert, one hour before to one hour after, by minute"); table((t // 6 - 60) * 6, (t // 6 + 61) * 6, 6, "%H:%M")
days = sorted({x // 8640 for _, x in st})
print("\n== by hour"); [(print(at(q * 86400, "%Y-%m-%d")), table(q * 8640, (q + 1) * 8640, 360, "%H")) for q in days]
print("\n== ten-minute slots with 20 or more attempts, by share answered: 0%, up to 10, 20, ... 100%")
for q in days:
    for ph in phones:
        c = [[sum(st[ph, y][i] for y in range(x, x + 60) if (ph, y) in st) for i in (0, 1)] for x in range(q * 8640, (q + 1) * 8640, 60)]
        h = collections.Counter(-(-10 * b // a) for a, b in c if a >= 20)
        print(" ", at(q * 86400, "%Y-%m-%d"), f"{ph:8}", *(h[i] for i in range(11)))
