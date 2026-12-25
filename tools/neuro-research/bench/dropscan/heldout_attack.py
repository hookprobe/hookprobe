# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 110 section 6, gates P1 and P3 (run in the folder with iot-<capture>.tsv). Counts only."""
import sys, glob, os, collections
RAW=os.path.expanduser("~/.cache/hookprobe-intel-data/raw/iot-23"); T=[0,0]
for c in sys.argv[1:]:
    f=max(glob.glob(f"{RAW}/*/CTU-IoT-Malware-Capture-{c}__conn.log.labeled"),key=os.path.getsize)
    ev=collections.defaultdict(set)
    for l in open(f"iot-{c}.tsv"):
        p=l.rstrip("\n").split("\t")
        if p[0]=="E": ev[(p[4],p[5],p[6],p[7])].add(p[3])
    n=h=0; other=collections.Counter(); signs=collections.Counter()
    for l in open(f,errors="replace"):
        if l[0]=="#": continue
        r=l.rstrip("\n").split("\t"); t=r[-1].split()
        if not(len(t)>2 and "FileDownload" in t[2]): continue
        k=(r[2],r[3],r[4],r[5]); s=ev.get(k) or ev.get((k[2],k[3],k[0],k[1])) or set()
        got=int(r[10]) if r[10]!="-" else 0
        if r[7]=="http" and r[11]=="SF" and got>=1000:
            n+=1; h+="elf_http" in s; signs["+".join(sorted(s)) or "none"]+=1
        else: other[(r[5],r[7],r[11],got,"+".join(sorted(s)) or "none")]+=1
    print(c,"units",n,"with elf_http",h,dict(signs)); print("   labelled but not a unit:",dict(other)); T[0]+=n; T[1]+=h
print("P3 enough units:",T[0]>=10,"| P1:",T[1],"/",T[0],"=", "%.3f"%(T[1]/T[0]) if T[0] else "-", "PASS" if T[0]>=10 and T[1]>=.9*T[0] else "no pass")
