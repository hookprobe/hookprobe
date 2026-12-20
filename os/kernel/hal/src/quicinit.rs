// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 D7 / K-NIR KN-7: a passive decoder for a client's QUIC Initial packets (RFC 9000, RFC 9001 for
//! version 1, RFC 9369 for version 2), beside `tlshello.rs` and in the same form: pure, allocation-free, no
//! kernel state, every byte from the network, fuzzed (`tools/fuzz/heqk-kernel`, target `quic_initial`).
//!
//! What it reads, and why it can: a client's first flight is protected with keys derived from the Destination
//! Connection ID the client chose and sends in clear (RFC 9001 section 5.2). Any observer on the path can derive
//! them, so this decodes and intercepts nothing. Later packets use keys from the TLS handshake and are never read.
//!
//! What it gives back: the ClientHello, reassembled from CRYPTO frames (in any order, across datagrams: a
//! post-quantum key share puts a ClientHello across two Initials, and Chrome sends its CRYPTO frames out of order),
//! framed as a TLS handshake record (`22, 3, 1, len`) so the kernel's `tlshello::client_hello` reads SNI, ALPN and
//! JA4 from it unchanged (JA4's first letter is then `q`, not `t`).
//!
//! Each packet's AES-128-GCM tag is checked: a datagram that is not a client Initial for this connection ID is
//! refused, never parsed as one.

use crate::aes::{encrypt, key_schedule};
use boot_abi::kdf::{hkdf_expand32, hkdf_extract};

pub const VERSION_1: u32 = 0x0000_0001;
pub const VERSION_2: u32 = 0x6b33_43cf;
/// The longest ClientHello kept (handshake header included). A post-quantum ClientHello is about 1.8 KB.
pub const CH_MAX: usize = 4096;
/// The longest QUIC packet decoded (an Ethernet MTU's UDP payload fits).
pub const PKT_MAX: usize = 2048;
const REC: usize = 5;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

/// What one datagram did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Feed {
    /// No client Initial of version 1 or 2 in it (a short header, another version, another packet type).
    NotInitial,
    /// A header or frame that breaks the rules (RFC 9000 section 17.2, 12.4).
    Malformed,
    /// The tag does not match: not a client Initial for this connection ID.
    AuthFailed,
    /// A client Initial for another connection ID than the one being assembled.
    OtherConnection,
    /// Accepted; the ClientHello is not complete yet.
    Incomplete,
    /// The ClientHello is complete: `record()` holds it.
    Complete,
    /// The ClientHello is longer than `CH_MAX`.
    TooLarge,
}

#[derive(Clone, Copy)]
struct Keys {
    key: [u8; 176],
    iv: [u8; 12],
    hp: [u8; 176],
}

/// The first flight of one connection, assembled. About 7 KB; the caller decides how many it keeps.
pub struct Assembler {
    version: u32,
    dcid: [u8; 20],
    dcid_len: u8,
    keys: Option<Keys>,
    buf: [u8; REC + CH_MAX],
    seen: [u8; CH_MAX / 8],
    scratch: [u8; PKT_MAX],
    hello_len: usize,
    done: bool,
}

impl Default for Assembler {
    fn default() -> Self {
        Self::new()
    }
}

/// A QUIC variable-length integer (RFC 9000 section 16) at `*i`.
pub fn varint(p: &[u8], i: &mut usize) -> Option<u64> {
    let b0 = *p.get(*i)?;
    let n = 1usize << (b0 >> 6);
    let bytes = p.get(*i..i.checked_add(n)?)?;
    let mut v = (b0 & 0x3f) as u64;
    for &b in &bytes[1..] {
        v = (v << 8) | b as u64;
    }
    *i += n;
    Some(v)
}

/// HKDF-Expand-Label (RFC 8446 section 7.1) with an empty context, for an output of at most 32 bytes.
fn expand_label(secret: &[u8; 32], label: &[u8], len: usize) -> [u8; 32] {
    let mut info = [0u8; 32];
    info[0] = 0;
    info[1] = len as u8;
    info[2] = (6 + label.len()) as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    info[9 + label.len()] = 0; // context length
    let mut out = hkdf_expand32(secret, &info[..10 + label.len()]);
    out[len..].fill(0);
    out
}

/// The client's Initial keys for `dcid` (RFC 9001 section 5.2; RFC 9369 section 3.3).
fn derive(version: u32, dcid: &[u8]) -> Keys {
    let (salt, key_l, iv_l, hp_l): (&[u8; 20], &[u8], &[u8], &[u8]) = if version == VERSION_2 {
        (&SALT_V2, b"quicv2 key", b"quicv2 iv", b"quicv2 hp")
    } else {
        (&SALT_V1, b"quic key", b"quic iv", b"quic hp")
    };
    let initial = hkdf_extract(salt, dcid);
    let client = expand_label(&initial, b"client in", 32);
    let k = expand_label(&client, key_l, 16);
    let v = expand_label(&client, iv_l, 12);
    let h = expand_label(&client, hp_l, 16);
    // Taken straight from the 32-byte HKDF outputs: no zeroed buffer, and no fallback key (an all-zero AES key) on a
    // path that cannot fail anyway.
    let iv: [u8; 12] = core::array::from_fn(|i| v[i]);
    let key: [u8; 16] = core::array::from_fn(|i| k[i]);
    let hp: [u8; 16] = core::array::from_fn(|i| h[i]);
    Keys { key: key_schedule(&key), iv, hp: key_schedule(&hp) }
}

/// GF(2^128) multiplication of GCM (NIST SP 800-38D section 6.3), bit 0 the most significant.
fn gmul(x: u128, y: u128) -> u128 {
    let (mut z, mut v) = (0u128, y);
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb == 1 {
            v ^= 0xe1 << 120;
        }
    }
    z
}

fn ghash_update(h: u128, mut s: u128, data: &[u8]) -> u128 {
    for c in data.chunks(16) {
        let mut b = [0u8; 16];
        b[..c.len()].copy_from_slice(c);
        s = gmul(s ^ u128::from_be_bytes(b), h);
    }
    s
}

/// AES-128-GCM open in place (RFC 9001 section 5.3: AEAD_AES_128_GCM). False = the tag does not match; `ct` is
/// then left as it was.
fn gcm_open(rk: &[u8; 176], nonce: &[u8; 12], aad: &[u8], ct: &mut [u8], tag: &[u8]) -> bool {
    let mut hb = [0u8; 16];
    encrypt(rk, &mut hb);
    let h = u128::from_be_bytes(hb);
    let mut s = ghash_update(h, 0, aad);
    s = ghash_update(h, s, ct);
    s = gmul(s ^ ((((aad.len() as u128) * 8) << 64) | ((ct.len() as u128) * 8)), h);
    let mut j = [0u8; 16];
    j[..12].copy_from_slice(nonce);
    j[15] = 1;
    let mut ek = j;
    encrypt(rk, &mut ek);
    let want = (u128::from_be_bytes(ek) ^ s).to_be_bytes();
    if tag.len() != 16 || want.iter().zip(tag).fold(0u8, |a, (x, y)| a | (x ^ y)) != 0 {
        return false;
    }
    let mut ctr = 2u32;
    for c in ct.chunks_mut(16) {
        let mut ks = j;
        ks[12..].copy_from_slice(&ctr.to_be_bytes());
        encrypt(rk, &mut ks);
        for (b, k) in c.iter_mut().zip(ks) {
            *b ^= k;
        }
        ctr = ctr.wrapping_add(1);
    }
    true
}

/// A long header's fields, up to the protected packet number.
struct Long<'a> {
    version: u32,
    initial: bool,
    dcid: &'a [u8],
    pn_off: usize,
    end: usize,
}

fn long_header(d: &[u8]) -> Result<Option<Long<'_>>, Feed> {
    let b0 = *d.first().ok_or(Feed::Malformed)?;
    if b0 & 0x80 == 0 {
        return Ok(None); // a short header: nothing more in this datagram is ours
    }
    let version = u32::from_be_bytes(d.get(1..5).ok_or(Feed::Malformed)?.try_into().map_err(|_| Feed::Malformed)?);
    if version != VERSION_1 && version != VERSION_2 {
        return Ok(None);
    }
    let ty = (b0 >> 4) & 3;
    let initial = if version == VERSION_2 { ty == 1 } else { ty == 0 };
    let retry = if version == VERSION_2 { ty == 0 } else { ty == 3 };
    if retry {
        return Ok(None); // a Retry has no Length field and comes from a server
    }
    let dl = *d.get(5).ok_or(Feed::Malformed)? as usize;
    if dl > 20 {
        return Err(Feed::Malformed);
    }
    let dcid = d.get(6..6 + dl).ok_or(Feed::Malformed)?;
    let mut i = 6 + dl;
    let sl = *d.get(i).ok_or(Feed::Malformed)? as usize;
    if sl > 20 {
        return Err(Feed::Malformed);
    }
    i += 1 + sl;
    if initial {
        let tl = varint(d, &mut i).ok_or(Feed::Malformed)?;
        i = i.checked_add(usize::try_from(tl).map_err(|_| Feed::Malformed)?).ok_or(Feed::Malformed)?;
    }
    let len = varint(d, &mut i).ok_or(Feed::Malformed)?;
    let end = i.checked_add(usize::try_from(len).map_err(|_| Feed::Malformed)?).ok_or(Feed::Malformed)?;
    if end > d.len() {
        return Err(Feed::Malformed);
    }
    Ok(Some(Long { version, initial, dcid, pn_off: i, end }))
}

/// Does the datagram carry a client Initial of version 1 or 2 (headers only: no key, no decryption)? A client's
/// Handshake and 0-RTT packets, which follow its first flight on every connection, do not. Lets a tap skip them
/// before it gives a datagram an assembly slot.
pub fn has_initial(d: &[u8]) -> bool {
    let mut off = 0;
    while off < d.len() {
        match long_header(&d[off..]) {
            Ok(Some(h)) if h.initial => return true,
            Ok(Some(h)) => off += h.end,
            _ => return false,
        }
    }
    false
}

impl Assembler {
    pub const fn new() -> Assembler {
        Assembler {
            version: 0,
            dcid: [0; 20],
            dcid_len: 0,
            keys: None,
            buf: [0; REC + CH_MAX],
            seen: [0; CH_MAX / 8],
            scratch: [0; PKT_MAX],
            hello_len: 0,
            done: false,
        }
    }

    pub fn reset(&mut self) {
        self.version = 0;
        self.dcid_len = 0;
        self.keys = None;
        self.seen.fill(0);
        self.hello_len = 0;
        self.done = false;
    }

    /// The connection ID being assembled (empty before the first accepted Initial).
    pub fn dcid(&self) -> &[u8] {
        &self.dcid[..self.dcid_len as usize]
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    /// The whole ClientHello as one TLS handshake record, once `feed` said `Complete`.
    pub fn record(&self) -> Option<&[u8]> {
        self.done.then(|| &self.buf[..REC + self.hello_len])
    }

    /// One UDP payload from the client. Every coalesced QUIC packet in it is looked at; Initials are opened.
    pub fn feed(&mut self, d: &[u8]) -> Feed {
        let mut off = 0;
        let mut out = Feed::NotInitial;
        while off < d.len() {
            let h = match long_header(&d[off..]) {
                Ok(Some(h)) => h,
                Ok(None) => break,
                Err(e) => return if out == Feed::NotInitial { e } else { out },
            };
            let (pn_off, end) = (off + h.pn_off, off + h.end);
            if !h.initial {
                off = end;
                continue;
            }
            if self.keys.is_some() && (h.version != self.version || h.dcid != self.dcid()) {
                return if out == Feed::NotInitial { Feed::OtherConnection } else { out };
            }
            let keys = match self.keys {
                Some(k) => k,
                None => derive(h.version, h.dcid),
            };
            match self.open(&d[off..end], pn_off - off, &keys) {
                Ok(n) => {
                    if self.keys.is_none() {
                        self.keys = Some(keys);
                        self.version = h.version;
                        self.dcid[..h.dcid.len()].copy_from_slice(h.dcid);
                        self.dcid_len = h.dcid.len() as u8;
                    }
                    out = self.frames(n);
                    if matches!(out, Feed::Malformed | Feed::TooLarge | Feed::Complete) {
                        return out;
                    }
                }
                Err(e) => return if out == Feed::NotInitial { e } else { out },
            }
            off = end;
        }
        out
    }

    /// The fuzz harness's way past the AEAD tag (`tools/fuzz/heqk-kernel`, `quic_initial`): `plain` is walked as an
    /// opened Initial's frames, as `feed` does after a tag matched. Not for anything else.
    #[doc(hidden)]
    pub fn fuzz_frames(&mut self, plain: &[u8]) -> Feed {
        let n = plain.len().min(PKT_MAX);
        self.scratch[..n].copy_from_slice(&plain[..n]);
        self.frames(n)
    }

    /// Remove header protection and open the payload into `scratch`. Ok = the plaintext's length.
    fn open(&mut self, p: &[u8], pn_off: usize, k: &Keys) -> Result<usize, Feed> {
        if p.len() > PKT_MAX || pn_off + 4 + 16 > p.len() {
            return Err(Feed::Malformed);
        }
        let mut mask = [0u8; 16];
        mask.copy_from_slice(&p[pn_off + 4..pn_off + 20]);
        encrypt(&k.hp, &mut mask);
        let s = &mut self.scratch[..p.len()];
        s.copy_from_slice(p);
        s[0] ^= mask[0] & 0x0f;
        let pnl = (s[0] & 3) as usize + 1;
        let mut nonce = k.iv;
        for j in 0..pnl {
            s[pn_off + j] ^= mask[1 + j];
            nonce[12 - pnl + j] ^= s[pn_off + j];
        }
        let body = pn_off + pnl;
        if body + 16 > p.len() {
            return Err(Feed::Malformed);
        }
        let (aad, rest) = s.split_at_mut(body);
        let (ct, tag) = rest.split_at_mut(rest.len() - 16);
        if !gcm_open(&k.key, &nonce, aad, ct, tag) {
            return Err(Feed::AuthFailed);
        }
        // the plaintext moves to the front of `scratch`
        let n = ct.len();
        self.scratch.copy_within(body..body + n, 0);
        Ok(n)
    }

    /// Walk the frames of an opened Initial (RFC 9000 section 12.4: only these are allowed in it).
    fn frames(&mut self, n: usize) -> Feed {
        let mut i = 0;
        while i < n {
            let p = &self.scratch[..n];
            let Some(ty) = varint(p, &mut i) else { return Feed::Malformed };
            match ty {
                0x00 | 0x01 => {} // PADDING, PING
                0x02 | 0x03 => {
                    // ACK: largest, delay, range count, first range, then (gap, length) pairs; ECN counts on 0x03
                    let mut ok = varint(p, &mut i).and(varint(p, &mut i));
                    let count = varint(p, &mut i);
                    ok = ok.and(varint(p, &mut i));
                    let Some(count) = count.filter(|&c| c <= 1024) else { return Feed::Malformed };
                    for _ in 0..count * 2 + if ty == 0x03 { 3 } else { 0 } {
                        ok = ok.and(varint(p, &mut i));
                    }
                    if ok.is_none() {
                        return Feed::Malformed;
                    }
                }
                0x06 => {
                    let (Some(o), Some(l)) = (varint(p, &mut i), varint(p, &mut i)) else { return Feed::Malformed };
                    let Some(data) = p.get(i..i.saturating_add(l as usize)).filter(|_| l <= PKT_MAX as u64) else {
                        return Feed::Malformed;
                    };
                    i += data.len();
                    let o = o as usize;
                    if o < CH_MAX {
                        let take = data.len().min(CH_MAX - o);
                        self.buf[REC + o..REC + o + take].copy_from_slice(&data[..take]);
                        for b in o..o + take {
                            self.seen[b / 8] |= 1 << (b % 8);
                        }
                    }
                }
                0x1c => break, // CONNECTION_CLOSE: the rest of the packet is not read
                _ => return Feed::Malformed,
            }
        }
        self.progress()
    }

    fn progress(&mut self) -> Feed {
        let mut have = 0;
        while have < CH_MAX && self.seen[have / 8] & (1 << (have % 8)) != 0 {
            have += 1;
        }
        if self.hello_len == 0 && have >= 4 {
            let b = &self.buf[REC..REC + 4];
            if b[0] != 1 {
                return Feed::Malformed; // the first handshake message of a client is a ClientHello
            }
            self.hello_len = 4 + ((b[1] as usize) << 16 | (b[2] as usize) << 8 | b[3] as usize);
        }
        if self.hello_len > CH_MAX {
            return Feed::TooLarge;
        }
        if self.hello_len != 0 && have >= self.hello_len {
            let l = self.hello_len as u16;
            self.buf[..REC].copy_from_slice(&[22, 3, 1, (l >> 8) as u8, l as u8]);
            self.done = true;
            return Feed::Complete;
        }
        Feed::Incomplete
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    fn hex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
        s.chunks(2).map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
    }
    const RFC9001_PKT: &str = include_str!("../testdata/quic/rfc9001_pkt.hex");
    const RFC9001_CRYPTO: &str = include_str!("../testdata/quic/rfc9001_crypto.hex");
    const RFC9369_PKT: &str = include_str!("../testdata/quic/rfc9369_pkt.hex");
    const RFC9369_CRYPTO: &str = include_str!("../testdata/quic/rfc9369_crypto.hex");
    const SPLIT_D1: &str = include_str!("../testdata/quic/split_d1.hex");
    const SPLIT_D2: &str = include_str!("../testdata/quic/split_d2.hex");
    const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    fn rk(h: &str) -> [u8; 176] {
        key_schedule(&hex(h).try_into().unwrap())
    }

    #[test]
    fn keys_match_rfc9001_a1_and_rfc9369_a1() {
        let k = derive(VERSION_1, &DCID);
        assert_eq!(k.key, rk("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(k.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(k.hp, rk("9f50449e04a0e810283a1e9933adedd2"));
        let k = derive(VERSION_2, &DCID);
        assert_eq!(k.key, rk("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(k.iv.to_vec(), hex("91f73e2351d8fa91660e909f"));
        assert_eq!(k.hp, rk("45b95e15235d6f45a6b19cbcb0294ba9"));
    }

    #[test]
    fn gcm_matches_the_nist_test_case_2() {
        // SP 800-38D / the GCM specification, test case 2: zero key, zero IV, one zero block
        let mut ct = hex("0388dace60b6a392f328c2b971b2fe78");
        assert!(gcm_open(&key_schedule(&[0; 16]), &[0; 12], &[], &mut ct, &hex("ab6e47d42cec13bdf53a67b21257bddf")));
        assert_eq!(ct, [0u8; 16]);
        let mut ct = hex("0388dace60b6a392f328c2b971b2fe78");
        assert!(!gcm_open(&key_schedule(&[0; 16]), &[0; 12], &[], &mut ct, &hex("ab6e47d42cec13bdf53a67b21257bdde")));
        assert_eq!(ct, hex("0388dace60b6a392f328c2b971b2fe78"), "a refused packet is left as it was");
    }

    fn rfc_packet(pkt: &str, crypto: &str, version: u32) {
        let mut a = Assembler::new();
        assert_eq!(a.feed(&hex(pkt)), Feed::Complete);
        assert_eq!(a.version(), version);
        assert_eq!(a.dcid(), &DCID);
        let ch = &hex(crypto)[4..]; // the CRYPTO frame: 06, offset 00, length 40f1, then 241 bytes
        let rec = a.record().unwrap();
        assert_eq!(&rec[..5], &[22, 3, 1, 0, 241]);
        assert_eq!(&rec[5..], ch);
    }

    #[test]
    fn rfc9001_a2_client_initial() {
        rfc_packet(RFC9001_PKT, RFC9001_CRYPTO, VERSION_1);
    }

    #[test]
    fn rfc9369_a2_client_initial_v2() {
        rfc_packet(RFC9369_PKT, RFC9369_CRYPTO, VERSION_2);
    }

    #[test]
    fn split_across_two_datagrams_out_of_order() {
        let ch = &hex(RFC9001_CRYPTO)[4..];
        let mut a = Assembler::new();
        assert_eq!(a.feed(&hex(SPLIT_D1)), Feed::Incomplete);
        assert_eq!(a.dcid(), &hex("a1b2c3d4e5f60718293a")[..]);
        assert!(a.record().is_none());
        assert_eq!(a.feed(&hex(SPLIT_D2)), Feed::Complete);
        assert_eq!(&a.record().unwrap()[5..], ch);
        // the second datagram alone is a valid Initial, but the first 60 bytes are missing
        let mut b = Assembler::new();
        assert_eq!(b.feed(&hex(SPLIT_D2)), Feed::Incomplete);
    }

    #[test]
    fn has_initial_headers_only() {
        let p = hex(RFC9001_PKT);
        assert!(has_initial(&p));
        // a v1 Handshake packet (type 2: no token field), DCID 8 bytes, no SCID, 20 bytes of payload: not an Initial
        let mut hs: Vec<u8> = [0xe0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x40, 20].to_vec();
        hs.extend_from_slice(&[0xaa; 20]);
        assert!(!has_initial(&hs));
        // a Handshake packet coalesced before an Initial: found
        let mut both = hs.clone();
        both.extend_from_slice(&p);
        assert!(has_initial(&both));
        // a short header, another version, a runt
        assert!(!has_initial(&[0x40, 1, 2, 3]));
        let mut v = p.clone();
        v[1..5].copy_from_slice(&0x0a0a_0a0au32.to_be_bytes());
        assert!(!has_initial(&v));
        assert!(!has_initial(&p[..10]));
        assert!(!has_initial(&[]));
    }

    #[test]
    fn refusals() {
        let pkt = hex(RFC9001_PKT);
        // one flipped ciphertext bit: the tag fails, nothing is assembled
        let mut bad = pkt.clone();
        bad[600] ^= 1;
        let mut a = Assembler::new();
        assert_eq!(a.feed(&bad), Feed::AuthFailed);
        assert!(a.dcid().is_empty());
        // another connection's Initial after this one started
        assert_eq!(a.feed(&hex(SPLIT_D1)), Feed::Incomplete);
        assert_eq!(a.feed(&pkt), Feed::OtherConnection);
        // a short header, another version, a truncated datagram, an over-long connection ID
        let mut b = Assembler::new();
        assert_eq!(b.feed(&[0x40, 1, 2, 3]), Feed::NotInitial);
        assert_eq!(b.feed(&[0xc0, 0xff, 0, 0, 0x1d, 0]), Feed::NotInitial);
        assert_eq!(b.feed(&pkt[..600]), Feed::Malformed);
        let mut long = pkt.clone();
        long[5] = 21;
        assert_eq!(b.feed(&long), Feed::Malformed);
        assert_eq!(b.feed(&[]), Feed::NotInitial);
        // a v1 Initial relabelled as v2 derives other keys: refused
        let mut v2 = pkt.clone();
        v2[1..5].copy_from_slice(&VERSION_2.to_be_bytes());
        v2[0] = (v2[0] & 0xcf) | 0x10;
        assert_eq!(Assembler::new().feed(&v2), Feed::AuthFailed);
    }

    #[test]
    fn varints() {
        for (b, v) in [(&[0x25][..], 37u64), (&[0x7b, 0xbd], 15293), (&[0x9d, 0x7f, 0x3e, 0x7d], 494878333), (&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c], 151288809941952652)] {
            let mut i = 0;
            assert_eq!(varint(b, &mut i), Some(v));
            assert_eq!(i, b.len());
        }
        let mut i = 0;
        assert_eq!(varint(&[0x40], &mut i), None);
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let pkt = hex(RFC9001_PKT);
        let mut x = 0x9e37_79b9u32;
        let mut a = Assembler::new();
        for n in 0..3000 {
            let mut d = if n % 2 == 0 { pkt.clone() } else { std::vec![0u8; (n % 1300) + 1] };
            for _ in 0..(n % 9) + 1 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                let k = x as usize % d.len();
                d[k] = (x >> 8) as u8;
            }
            let _ = a.feed(&d[..(x as usize % d.len()) + 1]);
            if n % 64 == 0 {
                a.reset();
            }
        }
    }
}
