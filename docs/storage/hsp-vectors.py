# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Computes the vectors of docs/storage/hsp-vectors.md without any HookProbe code: ChaCha20-Poly1305 from RFC 8439,
# HKDF from RFC 5869, the record from htp-v2-spec.md section 6, the frames from hsp-v1-spec.md 3a, the sealed
# object from key-management.md 2a. Standard library only. Run: python3 docs/storage/hsp-vectors.py
# Not product code and not constant-time: it exists to disagree with the Rust when one of the two is wrong.
import struct, hmac, hashlib
M=0xffffffff
def rotl(v,c): return ((v<<c)&M)|(v>>(32-c))
def qr(s,a,b,c,d):
    s[a]=(s[a]+s[b])&M; s[d]=rotl(s[d]^s[a],16)
    s[c]=(s[c]+s[d])&M; s[b]=rotl(s[b]^s[c],12)
    s[a]=(s[a]+s[b])&M; s[d]=rotl(s[d]^s[a],8)
    s[c]=(s[c]+s[d])&M; s[b]=rotl(s[b]^s[c],7)
def block(key,ctr,nonce):
    st=list(struct.unpack('<4I',b'expand 32-byte k'))+list(struct.unpack('<8I',key))+[ctr]+list(struct.unpack('<3I',nonce))
    w=st[:]
    for _ in range(10):
        qr(w,0,4,8,12);qr(w,1,5,9,13);qr(w,2,6,10,14);qr(w,3,7,11,15)
        qr(w,0,5,10,15);qr(w,1,6,11,12);qr(w,2,7,8,13);qr(w,3,4,9,14)
    return struct.pack('<16I',*[(a+b)&M for a,b in zip(w,st)])
def chacha(key,ctr,nonce,data):
    out=bytearray()
    for i in range(0,len(data),64):
        ks=block(key,ctr+i//64,nonce)
        out+=bytes(a^b for a,b in zip(data[i:i+64],ks))
    return bytes(out)
def poly(key,msg):
    r=int.from_bytes(key[:16],'little')&0x0ffffffc0ffffffc0ffffffc0fffffff
    s=int.from_bytes(key[16:],'little'); a=0; p=(1<<130)-5
    for i in range(0,len(msg),16):
        n=int.from_bytes(msg[i:i+16]+b'\x01','little'); a=(a+n)*r%p
    return ((a+s)&((1<<128)-1)).to_bytes(16,'little')
def pad(x): return b'\0'*(-len(x)%16)
def aead(key,nonce,aad,pt):
    otk=block(key,0,nonce)[:32]; ct=chacha(key,1,nonce,pt)
    return ct, poly(otk,aad+pad(aad)+ct+pad(ct)+struct.pack('<QQ',len(aad),len(ct)))
# RFC 8439 2.8.2
k=bytes(range(0x80,0xa0)); n=bytes.fromhex('070000004041424344454647'); a=bytes.fromhex('50515253c0c1c2c3c4c5c6c7')
pt=b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
ct,t=aead(k,n,a,pt); assert t.hex()=='1ae10b594f09e26a7e902ecbd0600691' and ct.hex().startswith('d31a8d34648e60db7b86afbc53ef7ec2')
def hkdf(salt,ikm,info,L=32):
    prk=hmac.new(salt if salt is not None else b'\0'*32,ikm,hashlib.sha256).digest()
    return hmac.new(prk,info+b'\x01',hashlib.sha256).digest()[:L]
# RFC 5869 A.1
assert hkdf(bytes(range(13)),b'\x0b'*22,bytes(range(0xf0,0xfa)),32).hex()=='3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf'

# --- HTP v2 transport record (spec section 6) ---
def record(key,index,seq,plain):
    h=bytes([4,0,0,0])+struct.pack('<I',index)
    ct,t=aead(key,b'\0'*4+struct.pack('<Q',seq),h,plain)
    return h+struct.pack('<Q',seq)+ct+t
# --- hsp-link frames (HSP spec 3a) ---
def part(kind,ex,i,count,mlen,data): return struct.pack('<BIBBH',kind,ex,i,count,mlen)+data
def ack(kind,ex,held): return struct.pack('<BIQ',kind,ex,held)
UP=bytes(range(1,33)); DOWN=bytes(range(0x41,0x61)); DEV=0x0d0c0b0a; NODE=0x1d1c1b1a
frames=[('up',part(1,1,0,1,5,b'HELLObulk')),('down',ack(2,1,1)),('down',part(3,1,0,1,2,b'OKdata')),('up',ack(4,1,1))]
seq={'up':0,'down':0}
print('LINK')
for d,f in frames:
    r=record(UP if d=='up' else DOWN, NODE if d=='up' else DEV, seq[d], b'\x03'+f); seq[d]+=1
    print(d,f.hex(),r.hex())

# --- seal (key-management 2a; suite 1) ---
def info(label,ns,obj,gen,index): return b'HookProbe Storage E2E'+bytes([1,1,label,ns])+struct.pack('>IQH',obj,gen,index)+b'\0'
assert len(info(1,1,1,1,1))==40
Z=b'\0'*12
ns_key=bytes((i*7+2)&255 for i in range(32)); obj_key=bytes((i*7+1)&255 for i in range(32)); salt=bytes(range(0xa0,0xc0))
NS,OBJ,GEN=1,42,3
def leaf(c): return hashlib.sha256(b'\0'+c).digest()
def node(l,r): return hashlib.sha256(b'\1'+l+r).digest()
chunks=[b'HookProbe',b'', bytes((i*31+5)&255 for i in range(5000))]
root=node(node(leaf(chunks[0]),leaf(chunks[1])),leaf(chunks[2]))
print('SEAL root',root.hex())
for i,c in enumerate(chunks):
    body=struct.pack('<I',len(c))+c; n=-(-(len(body)+16)//4096)*4096; body+=b'\0'*(n-16-len(body))
    ct,t=aead(hkdf(None,obj_key,info(1,NS,OBJ,GEN,i)),Z,b'',body)
    print('chunk',i,len(ct+t),hashlib.sha256(ct+t).hexdigest())
head=bytes([1,1])+struct.pack('>I',7)
wk,wt=aead(hkdf(salt,ns_key,info(3,NS,OBJ,GEN,0)),Z,head,obj_key)
mb,mt=aead(hkdf(None,obj_key,info(2,NS,OBJ,GEN,0)),Z,b'',struct.pack('>H',3)+root+b'name: notes.txt')
print('manifest',(head+salt+wk+wt+mb+mt).hex())

# --- the roster and the recovery record (key-management 5a; `hsp_client::keys`) ---
# Ed25519 from RFC 8032 section 5.1 and X25519 from RFC 7748 section 5, written here; no library.
P=2**255-19; L=2**252+27742317777372353535851937790883648493; D=-121665*pow(121666,P-2,P)%P; I=pow(2,(P-1)//4,P)
def inv(x): return pow(x,P-2,P)
def xrec(y):
    x=pow((y*y-1)*inv(D*y*y+1)%P,(P+3)//8,P)
    if (x*x-(y*y-1)*inv(D*y*y+1))%P: x=x*I%P
    return P-x if x&1 else x
By=4*inv(5)%P; B=(xrec(By),By)
def add(a,b):
    (x1,y1),(x2,y2)=a,b; t=D*x1*x2*y1*y2%P
    return ((x1*y2+x2*y1)*inv(1+t)%P,(y1*y2+x1*x2)*inv(1-t)%P)
def mul(k,p):
    q=(0,1)
    while k:
        if k&1: q=add(q,p)
        p=add(p,p); k>>=1
    return q
def enc(p): return (p[1]|((p[0]&1)<<255)).to_bytes(32,'little')
def ed_keys(seed):
    h=hashlib.sha512(seed).digest(); a=int.from_bytes(h[:32],'little')&((1<<254)-8)|(1<<254)
    return a,h[32:],enc(mul(a,B))
def ed_sign(seed,m):
    a,prefix,pk=ed_keys(seed); r=int.from_bytes(hashlib.sha512(prefix+m).digest(),'little')%L; R=enc(mul(r,B))
    k=int.from_bytes(hashlib.sha512(R+pk+m).digest(),'little')%L
    return R+((r+k*a)%L).to_bytes(32,'little')
# RFC 8032 section 7.1, test 2 (one byte, 0x72)
T2=bytes.fromhex('4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb')
assert ed_keys(T2)[2].hex()=='3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c'
assert ed_sign(T2,b'\x72').hex()=='92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'
def x25519(k,u):
    k=int.from_bytes(k,'little')&((1<<255)-8)|(1<<254); x1=u; x2,z2,x3,z3,sw=1,0,u,1,0
    for t in range(254,-1,-1):
        b=(k>>t)&1; sw^=b
        if sw: x2,x3,z2,z3=x3,x2,z3,z2
        sw=b; A=(x2+z2)%P; AA=A*A%P; Bq=(x2-z2)%P; BB=Bq*Bq%P; E=(AA-BB)%P; C=(x3+z3)%P; Dq=(x3-z3)%P; DA=Dq*A%P; CB=C*Bq%P
        x3=(DA+CB)**2%P; z3=x1*(DA-CB)**2%P; x2=AA*BB%P; z2=E*(AA+121665*E)%P
    if sw: x2,z2=x3,z3
    return (x2*inv(z2)%P).to_bytes(32,'little')
# RFC 7748 section 6.1: Alice's public key
assert x25519(bytes.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'),9).hex()=='8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'
def member(secret,what):
    seed=hkdf(None,secret,b'hookprobe storage '+what+b' sign v1'); kex=hkdf(None,secret,b'hookprobe storage '+what+b' kex v1')
    return seed,ed_keys(seed)[2],x25519(kex,9)
NODE_ID=bytes([7])*32; RNS=1
dev=member(bytes([1])*32,b'device'); rec=member(bytes([77])*32,b'recovery')
def entry(kind,number,before,subject,signer):
    e=b'HPSR'+bytes([1,1,kind,RNS])+struct.pack('>I',number)+NODE_ID+before+subject[1]+subject[2]+signer[1]
    assert len(e)==172
    return e+ed_sign(signer[0],e)
e0=entry(0,0,b'\0'*32,dev,dev); h0=hashlib.sha256(e0).digest()      # the first device adds itself
e1=entry(2,1,h0,rec,dev); h1=hashlib.sha256(e1).digest()            # it names the recovery key
a=b'HPSA'+bytes([1,1,RNS,0])+NODE_ID+struct.pack('>I',2)+h1+rec[1]; assert len(a)==108
a+=ed_sign(rec[0],a); assert len(a)==172
print('ROSTER device sign',dev[1].hex(),'kex',dev[2].hex())
print('ROSTER recovery sign',rec[1].hex(),'kex',rec[2].hex())
print('ROSTER entry 0',e0.hex()); print('ROSTER entry 1',e1.hex()); print('ROSTER head',h1.hex())
print('ANCHOR',a.hex())
# a checkpoint by the device (epoch 3, root generation 41), its binding (number 5), and an epoch link
c=b'HPSC'+bytes([1,1,RNS,0])+struct.pack('>II',3,2)+NODE_ID+struct.pack('>Q',41)+dev[1]; assert len(c)==88
print('CHECKPOINT',(c+ed_sign(dev[0],c)).hex())
b=b'HPSB'+bytes([1,1,RNS,0])+NODE_ID+struct.pack('>Q',5)+dev[1]; assert len(b)==80
print('BINDING',(b+ed_sign(dev[0],b)).hex())
older=bytes(range(0x10,0x30)); newer=bytes(range(0x50,0x70)); lh=b'HPSL'+bytes([1,1,RNS,0])+struct.pack('>I',3)
lc,lt=aead(hkdf(None,newer,b'hookprobe storage epoch link v1'+lh),Z,lh,older)
print('LINK',(lh+lc+lt).hex())
# an envelope: the namespace key of epoch 3, from the device to the recovery key (HPKE, RFC 9180, base mode,
# DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305)
import hmac
def ext(salt,ikm): return hmac.new(salt or b'\0'*32,ikm,hashlib.sha256).digest()
def exp(prk,inf,n):
    t=b''; o=b''; i=1
    while len(o)<n: t=hmac.new(prk,t+inf+bytes([i]),hashlib.sha256).digest(); o+=t; i+=1
    return o[:n]
# RFC 5869 A.1
assert exp(ext(bytes(range(13)),b'\x0b'*22),bytes(range(0xf0,0xfa)),42).hex()=='3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865'
def lext(suite,salt,label,ikm): return ext(salt,b'HPKE-v1'+suite+label+ikm)
def lexp(suite,prk,label,inf,n): return exp(prk,struct.pack('>H',n)+b'HPKE-v1'+suite+label+inf,n)
KEM=b'KEM\x00\x20'; HP=b'HPKE\x00\x20\x00\x01\x00\x03'
def hpke_seal(eph,pkr,inf,aad,pt):
    encp=x25519(eph,9); dh=x25519(eph,int.from_bytes(pkr,'little')&((1<<255)-1))
    ss=lexp(KEM,lext(KEM,b'',b'eae_prk',dh),b'shared_secret',encp+pkr,32)
    ctx=b'\0'+lext(HP,b'',b'psk_id_hash',b'')+lext(HP,b'',b'info_hash',inf); sec=lext(HP,ss,b'secret',b'')
    ct,tag=aead(lexp(HP,sec,b'key',ctx,32),lexp(HP,sec,b'base_nonce',ctx,12),aad,pt)
    return encp,ct,tag
# RFC 9180 A.2.1 (the same suite): enc and the first ciphertext
_e,_c,_t=hpke_seal(bytes.fromhex('f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600'),bytes.fromhex('4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a'),bytes.fromhex('4f6465206f6e2061204772656369616e2055726e'),bytes.fromhex('436f756e742d30'),bytes.fromhex('4265617574792069732074727574682c20747275746820626561757479'))
assert _e.hex()=='1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a', _e.hex()
assert (_c+_t).hex()=='1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28', (_c+_t).hex()
nskey=bytes([0x42])*32; eph=bytes([0x56])*32
eh=b'HPSE'+bytes([1,1,RNS,0])+struct.pack('>II',3,2)+rec[2]+dev[1]; assert len(eh)==80
encp,ct,tag=hpke_seal(eph,rec[2],b'hookprobe storage namespace key v1',eh,nskey)
env=eh+encp+ct+tag; assert len(env)==160
print('ENVELOPE',(env+ed_sign(dev[0],env)).hex())
