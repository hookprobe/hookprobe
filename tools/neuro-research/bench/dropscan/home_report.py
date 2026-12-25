# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 110: totals over the unsw-<device>.tsv files of the current folder. Counts only."""
import glob,collections
R=[]
for f in sorted(glob.glob("unsw-*.tsv")):
    ev=[];s=None
    for l in open(f):
        p=l.rstrip("\n").split("\t")
        if p[0]=="E": ev.append(p)
        else: s=dict(x.split("=") for x in p[2].split())
    R.append((f[5:-4],s,ev))
K=["elf_http","script_http","elf_raw","arch_name","sh_name","fetch_tool","fetch_order"]
dd=sum(int(s["active_days"]) for _,s,_ in R)
print("devices",len(R),"device-days",dd,"frames",sum(int(s["kept"]) for _,s,_ in R),"requests",sum(int(s.get("http_requests",0)) for _,s,_ in R),"replies",sum(int(s.get("http_responses",0)) for _,s,_ in R),"bare-ip requests",sum(int(s.get("requests_to_bare_public_ip",0)) for _,s,_ in R))
for k in K:
    n=[(d,{(int(float(e[2])//86400)) for e in ev if e[3]==k},sum(e[3]==k for e in ev),collections.Counter(e[8] for e in ev if e[3]==k)) for d,_,ev in R]
    a=sum(len(x[1]) for x in n)
    print(k,"flows",sum(x[2] for x in n),"device-day alerts",a,"per device-day %.4f"%(a/dd),[(x[0].rsplit("_",1)[0],x[2],len(x[1]),dict(x[3])) for x in n if x[2]])
