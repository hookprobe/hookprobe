// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The slow check of the owner key: PBKDF2-HMAC-SHA256 (RFC 8018, one 32-byte block), cut into slices so that it never
//! holds the forwarding loop. And the stored form that names it, `HQOWN2`.
//!
//! A plain hash of a key a person chose can be tested very fast by whoever copies the storage; this makes each guess
//! cost `iterations` times two hash blocks. The count for new records is the OWASP Password Storage Cheat Sheet's
//! figure for this function (600,000, read 2026-12-30). A record outside `ITER_MIN..=ITER_MAX` is refused: a changed
//! file can neither switch the work off nor make the sign-in hang.
//!
//! The hash block function comes from the caller (the kernel has one on the SHA2 instructions); `soft` is the portable one.

pub const ITER_NEW: u32 = 600_000;
pub const ITER_MIN: u32 = 100_000;
pub const ITER_MAX: u32 = 2_000_000;

/// The SHA-256 compression function over one 64-byte block.
pub type Block = fn(&mut [u32; 8], &[u8; 64]);

const H0: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

fn bytes(h: &[u32; 8]) -> [u8; 32] {
    let mut o = [0u8; 32];
    for (o, w) in o.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *o = w.to_be_bytes();
    }
    o
}

/// SHA-256 of one 64-byte prefix block (already in `h`) and `msg`.
fn after_prefix(mut h: [u32; 8], msg: &[&[u8]], f: Block) -> [u8; 32] {
    let (mut b, mut n, mut total) = ([0u8; 64], 0usize, 64u64);
    for &x in msg.iter().flat_map(|m| m.iter()) {
        b[n] = x;
        n += 1;
        total += 1;
        if n == 64 {
            f(&mut h, &b);
            n = 0;
        }
    }
    b[n] = 0x80;
    b[n + 1..].fill(0);
    if n >= 56 {
        f(&mut h, &b);
        b.fill(0);
    }
    b[56..].copy_from_slice(&(total * 8).to_be_bytes());
    f(&mut h, &b);
    bytes(&h)
}

/// One stretching job. It holds what stands for the key: `wipe` when it is no longer needed.
pub struct Stretch {
    inner: [u32; 8],
    outer: [u32; 8],
    u: [u8; 32],
    t: [u8; 32],
    left: u32,
}

impl Stretch {
    /// `None`: the count is outside the accepted range, or the key is longer than any key the device takes.
    pub fn start(key: &[u8], salt: &[u8; 16], iterations: u32, f: Block) -> Option<Stretch> {
        if !(ITER_MIN..=ITER_MAX).contains(&iterations) || key.len() > KEY_MAX {
            return None;
        }
        Some(Self::begin(key, salt, iterations, f))
    }

    fn begin(key: &[u8], salt: &[u8], iterations: u32, f: Block) -> Stretch {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            // a key longer than a block is hashed first (RFC 2104)
            let (mut h, mut b, mut n) = (H0, [0u8; 64], 0);
            for c in key.chunks(64) {
                n = c.len();
                b.fill(0);
                b[..n].copy_from_slice(c);
                if n == 64 {
                    f(&mut h, &b);
                }
            }
            if n == 64 {
                n = 0;
                b.fill(0);
            }
            b[n] = 0x80;
            if n >= 56 {
                f(&mut h, &b);
                b.fill(0);
            }
            b[56..].copy_from_slice(&(key.len() as u64 * 8).to_be_bytes());
            f(&mut h, &b);
            k[..32].copy_from_slice(&bytes(&h));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let (mut inner, mut outer) = (H0, H0);
        f(&mut inner, &k.map(|x| x ^ 0x36));
        f(&mut outer, &k.map(|x| x ^ 0x5c));
        crate::wpaauth::wipe(&mut k);
        let u = after_prefix(outer, &[&after_prefix(inner, &[salt, &1u32.to_be_bytes()], f)], f);
        Stretch { inner, outer, u, t: u, left: iterations.saturating_sub(1) }
    }

    /// At most `n` more iterations; the result once the count is reached.
    pub fn run(&mut self, n: u32, f: Block) -> Option<[u8; 32]> {
        // both messages are 32 bytes after a 64-byte prefix: one block, whose tail is always the same
        let mut b = [0u8; 64];
        b[32] = 0x80;
        b[56..].copy_from_slice(&(96u64 * 8).to_be_bytes());
        for _ in 0..n.min(self.left) {
            let mut h = self.inner;
            b[..32].copy_from_slice(&self.u);
            f(&mut h, &b);
            let mut o = self.outer;
            b[..32].copy_from_slice(&bytes(&h));
            f(&mut o, &b);
            self.u = bytes(&o);
            for (t, u) in self.t.iter_mut().zip(&self.u) {
                *t ^= u;
            }
            self.left -= 1;
        }
        (self.left == 0).then_some(self.t)
    }

    pub fn wipe(&mut self) {
        for w in self.inner.iter_mut().chain(self.outer.iter_mut()) {
            unsafe { core::ptr::write_volatile(w, 0) };
        }
        crate::wpaauth::wipe(&mut self.u);
        crate::wpaauth::wipe(&mut self.t);
    }
}

/// The longest owner key the device takes.
pub const KEY_MAX: usize = 128;

/// `HQOWN2 p2 <iterations> <salt: 32 hex> <verifier: 64 hex>`, padded with spaces: the owner file with a stretched
/// verifier. `p2` is this module's function; another name, a count outside the range or anything after the verifier
/// is refused, which leaves the device unclaimed, never with a weaker check.
pub fn parse(file: &[u8]) -> Option<(u32, [u8; 16], [u8; 32])> {
    let mut it = file.split(|&c| c == b' ' || c == b'\n' || c == b'\r').filter(|t| !t.is_empty());
    if it.next()? != b"HQOWN2" || it.next()? != b"p2" {
        return None;
    }
    let n = it.next()?;
    if n.len() > 7 || n[0] == b'0' || !n.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let iterations = n.iter().fold(0u32, |a, c| a * 10 + u32::from(c - b'0'));
    let (salt, verifier) = (unhex::<16>(it.next()?)?, unhex::<32>(it.next()?)?);
    ((ITER_MIN..=ITER_MAX).contains(&iterations) && it.next().is_none()).then_some((iterations, salt, verifier))
}

fn unhex<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    if s.len() != 2 * N {
        return None;
    }
    let mut o = [0u8; N];
    for (o, p) in o.iter_mut().zip(s.as_chunks::<2>().0) {
        let d = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        *o = d(p[0])? << 4 | d(p[1])?;
    }
    Some(o)
}

/// The compression function in plain code (FIPS 180-4), for a processor without the SHA2 instructions.
pub fn soft(state: &mut [u32; 8], block: &[u8; 64]) {
    #[rustfmt::skip]
    static K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut w = [0u32; 64];
    for (w, b) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *w = u32::from_be_bytes(*b);
    }
    for i in 16..64 {
        let (a, b) = (w[i - 15], w[i - 2]);
        let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
        let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let t1 = h
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & b) ^ (a & c) ^ (b & c));
        (h, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::{format, string::String, vec, vec::Vec};
    use super::*;

    fn whole(key: &[u8], salt: &[u8], n: u32, step: u32) -> [u8; 32] {
        let mut s = Stretch::begin(key, salt, n, soft);
        loop {
            if let Some(r) = s.run(step, soft) {
                return r;
            }
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    const VECTORS: &[(&str, &str, u32, &str)] = &[
        ("password", "salt", 1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
        ("password", "salt", 4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"),
        ("some words in a row", "sixteen letters.", 100000, "6abc1b48d6d5fc8852922624ec0331b1aaf3961abdca4eca54b2d8cadeb87051"),
        ("", "NaCl-NaCl-NaCl-0", 1000, "d92794c6b76d77e51b497bca85061130f72cde4c8e15d93c6ee5580f5bbf1122"),
    ];

    /// PBKDF2-HMAC-SHA256 values, computed with Python's hashlib (OpenSSL) on the build host.
    #[test]
    fn vectors() {
        let long = [b'k'; 100];
        for (key, salt, n, want) in VECTORS {
            let key: &[u8] = if key.is_empty() { &long } else { key.as_bytes() };
            assert_eq!(hex(&whole(key, salt.as_bytes(), *n, 1000)), *want);
        }
    }

    #[test]
    fn key_lengths_match_the_two_step_hash() {
        // a key longer than a block is the key's digest: every length around the padding edges
        for n in [65usize, 119, 120, 127, 128] {
            let key = vec![7u8; n];
            assert_eq!(whole(&key, b"salt", 3, 1), whole(&boot_abi::sha256::digest(&key), b"salt", 3, 1), "{n}");
        }
    }

    #[test]
    fn slices_do_not_change_the_result() {
        let one = whole(b"a key a person chose", b"0123456789abcdef", 5000, u32::MAX);
        for step in [1, 7, 64, 4998, 4999, 5000] {
            assert_eq!(whole(b"a key a person chose", b"0123456789abcdef", 5000, step), one);
        }
    }

    #[test]
    fn the_count_has_limits() {
        for n in [0, 1, ITER_MIN - 1, ITER_MAX + 1, u32::MAX] {
            assert!(Stretch::start(b"k", &[0; 16], n, soft).is_none());
        }
        assert!(Stretch::start(&[0; KEY_MAX + 1], &[0; 16], ITER_NEW, soft).is_none());
        assert!(Stretch::start(b"k", &[0; 16], ITER_NEW, soft).is_some());
    }

    #[test]
    fn owner_file() {
        let (s, v) = ("0f".repeat(16), "a5".repeat(32));
        let f = |a: &str, n: &str, tail: &str| parse(format!("HQOWN2 {a} {n} {s} {v}{tail}").as_bytes());
        assert_eq!(f("p2", "600000", "   \n"), Some((600_000, [0x0f; 16], [0xa5; 32])));
        for bad in [f("p3", "600000", ""), f("p2", "99999", ""), f("p2", "2000001", ""), f("p2", "4295567296", ""), f("p2", "0600000", ""),
            f("p2", "+60000", ""), f("p2", "600000", " x"), f("p2", "600000", "a5"), parse(b"HQOWN2"), parse(b""), parse(&[0; 128]),
            parse(format!("HQOWN1 {s} {v}").as_bytes())] {
            assert_eq!(bad, None);
        }
    }
}
