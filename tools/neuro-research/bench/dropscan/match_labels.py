# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 110: dropscan events against IoT-23 labels (run in the folder with iot-<capture>.tsv). Counts only."""
# Match scanner events to the capture's Zeek labels; print counts only (no addresses).
import sys, collections, glob, os
RAW=os.path.expanduser("~/.cache/hookprobe-intel-data/raw/iot-23")
def full(c):
    best=None
    for f in glob.glob(f"{RAW}/*/CTU-IoT-Malware-Capture-{c}__conn.log.labeled"):
        if best is None or os.path.getsize(f)>os.path.getsize(best): best=f
    return best
for c in sys.argv[1:]:
    ev=collections.defaultdict(set)
    for l in open(f"iot-{c}.tsv"):
        p=l.rstrip("\n").split("\t")
        if p[0]=="E": ev[(p[4],p[5],p[6],p[7])].add(p[3])
    lab=collections.Counter(); hit=collections.defaultdict(collections.Counter); seen=set(); fd=[]
    for l in open(full(c),errors="replace"):
        if l[0]=="#": continue
        r=l.rstrip("\n").split("\t"); t=r[-1].split(); name=t[2] if len(t)>2 and t[2]!="-" else (t[1] if len(t)>1 else "?")
        k=(r[2],r[3],r[4],r[5])
        filed="FileDownload" in name
        if not (filed or k in ev or (k[2],k[3],k[0],k[1]) in ev): continue
        kk=k if k in ev else (k[2],k[3],k[0],k[1])
        lab[name]+=1
        ks=ev.get(kk,set()); seen.add(kk)
        hit[name]["+".join(sorted(ks)) or "none"]+=1
        if filed: fd.append((name,r[5],r[7],r[11],r[9],r[10],"+".join(sorted(ks)) or "none"))
    print("##",c,"events not in the label file:",len(set(ev)-seen))
    for n in hit: print("  ",n,dict(hit[n]))
    for x in fd: print("     filedl: label=%s port=%s service=%s state=%s sent=%s got=%s signs=%s"%x)
