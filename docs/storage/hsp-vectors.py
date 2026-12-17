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
