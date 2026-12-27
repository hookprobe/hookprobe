import struct,subprocess,random,os,tempfile
b4=lambda a:bytes(map(int,a.split("."))); m=lambda s:bytes.fromhex(s.replace(":",""))
pc=lambda P:struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,65535,1)+b"".join(struct.pack("<IIII",int(t),int(t%1*1e6),len(f),len(f))+f for t,f in P)
tcp=lambda sp,dp,fl:struct.pack(">HHIIBBHHH",sp,dp,1,0,0x50,fl,9,0,0)
c=[0]
def i4(a,b,l=tcp(4000,445,2)): c[0]=c[0]%65000+1; return b"\x08\0"+struct.pack(">BBHHHBBH",0x45,0,20+len(l),c[0],0,64,6,0)+b4(a)+b4(b)+l
i6=lambda a,b,l=tcp(4000,445,2):b"\x86\xdd"+struct.pack(">IHBB",0x60000000,len(l),6,64)+a+b+l
# 1. filter: one frame each, the answer written by hand from the rule in words
R="02:00:00:00:00:fe"; A="02:00:00:00:00:0a"; B="02:00:00:00:00:0b"; X="02:00:00:00:00:77"; LS=f"# list\nrouter {R}\nprefix 2001:db8:1::/64\ndevice 1 phone 192.168.7.10 {A} # one\ndevice 200 tv 192.168.7.11 {B.upper()}\n"
g=b"\x20\x01"+b"\0"*13+b"\5"; ll=b"\xfe\x80"+b"\0"*13+b"\6"; mc=b"\xff\2"+b"\0"*13+b"\1"; O="45.1.1.1"; N="192.168.7.50"; a,b="192.168.7.10","192.168.7.11"
C=[("own to outside",R,A,i4(a,O),1),("router carries it",X,R,i4(a,O),1),("answer by router",A,R,i4(O,a),1),("answer to router",R,X,i4(O,a),1),("stranger takes the address",R,X,i4(a,O),0),
("stranger takes it, other end listed",B,X,i4(a,b),0),("both listed",B,A,i4(a,b),1),("listed address, wrong target hardware",X,A,i4(a,b),0),("guest to listed",A,X,i4(N,a),1),("guest to outside",R,X,i4(N,O),0),
("own hardware, unlisted address",R,A,i4(N,O),0),("broadcast from listed","ff:ff:ff:ff:ff:ff",A,i4(a,"255.255.255.255"),1),("listed by broadcast hardware","ff:ff:ff:ff:ff:ff",X,i4(N,a),0),
("one tag",R,A,b"\x81\0\0\5"+i4(a,O),1),("three tags",R,A,b"\x88\xa8\0\5\x81\0\0\5\x91\0\0\5"+i4(a,O),1),("ARP",R,A,b"\x08\6"+b"\0"*46,0),("IPv6 own",R,A,i6(g,g),1),("IPv6 behind router",X,R,i6(g,g),0),("IPv6 to own",A,R,i6(g,g),1),
("IPv6 multicast from own","33:33:00:00:00:01",A,i6(ll,mc),1),("IPv6 multicast to own hardware",A,X,i6(ll,mc),0),("IPv6 guest",R,X,i6(g,g),0),("short IPv4",R,A,i4(a,O)[:18],0),("short IPv6",R,A,i6(g,g)[:38],0),("empty type",R,A,b"",0)]
T=tempfile.mkdtemp(); open(T+"/l","w").write(LS)
def kc(P,l=T+"/l"): p=subprocess.run(["./keepcheck",l],input=pc(P),capture_output=True,text=False); return p.returncode,[int(x.split()[1]) for x in p.stdout.decode().splitlines()],p.stderr.decode()
w=0
for n,to,fr,rest,want in C:
  q=kc([(1766800000,m(to)+m(fr)+rest)]); ok=q[1]==[want,1-want]; w+=not ok
  if not ok: print("  WRONG",n,q)
print("filter cases",len(C),"wrong",w,"| together",kc([(1766800000+i,m(t)+m(f)+r) for i,(n,t,f,r,x) in enumerate(C)])[1],"want",[sum(x[4] for x in C),sum(1-x[4] for x in C)])
bad=["device 0 phone 192.168.7.9 02:00:00:00:00:01","device 201 phone 192.168.7.9 02:00:00:00:00:01","device 5 phone 45.1.1.1 02:00:00:00:00:01","device 1 phone 192.168.7.9 02:00:00:00:00:01","device 6 phone 192.168.7.10 02:00:00:00:00:01",f"device 6 phone 192.168.7.9 {A}",f"device 6 phone 192.168.7.9 {R}","device 6 fridge 192.168.7.9 02:00:00:00:00:01","prefix 2001:db8::/8","router 1:2:3","nonsense"]; e=0; leak=0
for x in bad:
  open(T+"/b","w").write(LS+x+"\n"); q=kc([],T+"/b"); e+=q[0]!=2; leak+="192." in q[2] or "02:" in q[2]
print("wrong lists",len(bad),"accepted",e,"error text with an address",leak)
# 2. neighbours of rule 117 as the runner numbers them; expected answer by a plain count over numbers
def exp(ev):
  st=None; S=set()
  for t,k in ev:
    if st is None or t-st>=300: st,S=t,set()
    S.add(k)
    if len(S)>5: return True
  return False
mk=lambda k:b"\2\x99\0"+k.to_bytes(3,"big"); v4=lambda k:"10.99.%d.%d"%(k>>8,k&255); v6=lambda k:b"\xfd\x99"+(b"\0"*12 if k<256 else b"\0\1"+b"\0"*10)+struct.pack(">H",k)
bad=al=old=0
for s in range(1500):
  r=random.Random(s); t=1766800000.; ev=[]; P=[]; pool=[r.choice([r.randrange(2,9),256+r.randrange(6),511,512,1000]) for _ in range(9)]
  for _ in range(r.randrange(5,16)):
    t+=r.choice([1,20,40,59,60,75]); k=r.choice(pool); ev.append((t,k)); P.append((t,mk(k)+mk(1)+(i4(v4(1),v4(k)) if r.random()<.5 else i6(v6(1),v6(k)))))
  go=lambda b:subprocess.run([b],input=pc(P),capture_output=True).stdout==b"ALERT\t117\t1\n"
  x=exp(ev); al+=x; bad+=go("./side")!=x
  if s<300: old+=go("./side1")!=x
print("neighbour cases 1500, alerts",al,"wrong",bad,"| the version before, first 300: wrong",old)
