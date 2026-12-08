// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The LZ4 block format, for parts of the signed kernel image that are stored compressed and unpacked at boot (the
//! embedded EL0 server images: the image budget under HBoot's 5 MiB limit). Own code, written from the public block
//! format description; no allocation, no `unsafe`.
//!
//! The compressed bytes are part of the signed image, so [`decompress`] never sees untrusted input. It is fully
//! bounds-checked all the same: any malformed block gives `None`, never a panic or an out-of-range copy.
//!
//! [`compress`] is used by the kernel's build script (this file is included there by path) and by the tests.

/// Unpack one LZ4 block into `dst`. `Some(n)`: the unpacked length. `None`: the block is malformed or does not fit.
pub fn decompress(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let (mut s, mut d) = (0usize, 0usize);
    loop {
        let token = *src.get(s)?;
        s += 1;
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            loop {
                let b = *src.get(s)?;
                s += 1;
                lit = lit.checked_add(b as usize)?;
                if b != 255 {
                    break;
                }
            }
        }
        let from = src.get(s..s.checked_add(lit)?)?;
        dst.get_mut(d..d.checked_add(lit)?)?.copy_from_slice(from);
        s += lit;
        d += lit;
        if s == src.len() {
            return Some(d); // the last sequence is literals only
        }
        let off = u16::from_le_bytes([*src.get(s)?, *src.get(s + 1)?]) as usize;
        s += 2;
        if off == 0 || off > d {
            return None;
        }
        let mut len = (token & 15) as usize;
        if len == 15 {
            loop {
                let b = *src.get(s)?;
                s += 1;
                len = len.checked_add(b as usize)?;
                if b != 255 {
                    break;
                }
            }
        }
        len = len.checked_add(4)?;
        if d.checked_add(len)? > dst.len() {
            return None;
        }
        // byte by byte: a match may overlap its own output (offset < length)
        for i in d..d + len {
            dst[i] = dst[i - off];
        }
        d += len;
    }
}

fn put_len(out: &mut [u8], o: &mut usize, mut n: usize) -> Option<()> {
    while n >= 255 {
        *out.get_mut(*o)? = 255;
        *o += 1;
        n -= 255;
    }
    *out.get_mut(*o)? = n as u8;
    *o += 1;
    Some(())
}

/// Pack `src` as one LZ4 block into `out` (greedy, one candidate per hash). `table`: working memory, a power of two
/// of entries (a larger table finds more matches). `Some(n)`: the packed length. `None`: `out` is too small or
/// `src` is longer than 2 GiB.
pub fn compress(src: &[u8], out: &mut [u8], table: &mut [u32]) -> Option<usize> {
    if !table.len().is_power_of_two() || src.len() > i32::MAX as usize {
        return None;
    }
    let bits = table.len().trailing_zeros();
    table.fill(u32::MAX);
    let n = src.len();
    // the format's end rules: the last 5 bytes are literals, and no match starts in the last 12 bytes
    let match_limit = n.saturating_sub(12);
    let (mut i, mut anchor, mut o) = (0usize, 0usize, 0usize);
    let read4 = |p: usize| u32::from_le_bytes([src[p], src[p + 1], src[p + 2], src[p + 3]]);
    while i < match_limit {
        let v = read4(i);
        let h = if bits == 0 { 0 } else { (v.wrapping_mul(2_654_435_761) >> (32 - bits)) as usize };
        let cand = table[h];
        table[h] = i as u32;
        let c = cand as usize;
        if cand == u32::MAX || i - c > 65_535 || read4(c) != v {
            i += 1;
            continue;
        }
        let mut len = 4;
        while i + len < n - 5 && src[c + len] == src[i + len] {
            len += 1;
        }
        let lit = i - anchor;
        let token_at = o;
        *out.get_mut(o)? = 0;
        o += 1;
        if lit >= 15 {
            put_len(out, &mut o, lit - 15)?;
        }
        out.get_mut(o..o + lit)?.copy_from_slice(&src[anchor..i]);
        o += lit;
        out.get_mut(o..o + 2)?.copy_from_slice(&((i - c) as u16).to_le_bytes());
        o += 2;
        if len - 4 >= 15 {
            put_len(out, &mut o, len - 4 - 15)?;
        }
        out[token_at] = ((lit.min(15) as u8) << 4) | (len - 4).min(15) as u8;
        i += len;
        anchor = i;
    }
    let lit = n - anchor;
    *out.get_mut(o)? = (lit.min(15) as u8) << 4;
    o += 1;
    if lit >= 15 {
        put_len(out, &mut o, lit - 15)?;
    }
    out.get_mut(o..o + lit)?.copy_from_slice(&src[anchor..]);
    Some(o + lit)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    fn round(src: &[u8]) -> usize {
        let mut out = vec![0u8; src.len() + src.len() / 255 + 32];
        let mut table = vec![0u32; 1 << 12];
        let n = compress(src, &mut out, &mut table).expect("compress");
        let mut back = vec![0u8; src.len()];
        assert_eq!(decompress(&out[..n], &mut back), Some(src.len()));
        assert_eq!(back, src);
        n
    }

    #[test]
    fn round_trips() {
        assert_eq!(round(b""), 1);
        round(b"a");
        round(b"abcdefghijklm");
        // long literal runs and long, overlapping matches (lengths over 15 and over 270)
        let zeros = vec![0u8; 70_000];
        assert!(round(&zeros) < 400);
        let mut x = 0x1234_5678u32;
        let noise: Vec<u8> = (0..5000).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
        round(&noise);
        let mut mixed = noise.clone();
        mixed.extend_from_slice(&zeros[..3000]);
        mixed.extend_from_slice(&noise[100..2100]);
        mixed.extend_from_slice(b"the same words, the same words, the same words, and an end");
        assert!(round(&mixed) < mixed.len());
        // a match further back than 65,535 bytes cannot be used: still correct
        let mut far = noise[..300].to_vec();
        far.extend(vec![7u8; 70_000]);
        far.extend_from_slice(&noise[..300]);
        round(&far);
    }

    #[test]
    fn a_known_block() {
        // 4 literals "abcd", then a match of 8 at offset 4, then the 5 literal bytes "abcde" that end the block
        let block = [0x44, b'a', b'b', b'c', b'd', 4, 0, 0x50, b'a', b'b', b'c', b'd', b'e'];
        let mut dst = [0u8; 17];
        assert_eq!(decompress(&block, &mut dst), Some(17));
        assert_eq!(&dst, b"abcdabcdabcdabcde");
    }

    #[test]
    fn malformed_blocks_are_refused() {
        let mut dst = [0u8; 64];
        assert_eq!(decompress(&[], &mut dst), None);
        // a match before the start of the output, and offset 0
        assert_eq!(decompress(&[0x10, b'a', 9, 0, 0x00], &mut dst), None);
        assert_eq!(decompress(&[0x10, b'a', 0, 0, 0x00], &mut dst), None);
        // literals past the end of the input; a block that stops inside an offset
        assert_eq!(decompress(&[0x50, b'a', b'b'], &mut dst), None);
        assert_eq!(decompress(&[0x10, b'a', 1], &mut dst), None);
        // output that does not fit (literals, then a match)
        assert_eq!(decompress(&[0x30, 1, 2, 3], &mut dst[..2]), None);
        assert_eq!(decompress(&[0x1F, b'a', 1, 0, 200, 0x00], &mut dst), None);
        // every truncation of a good block is refused or shorter, never a panic
        let src: Vec<u8> = (0..600u32).map(|i| (i % 7) as u8).collect();
        let mut out = vec![0u8; 700];
        let mut table = vec![0u32; 1 << 10];
        let n = compress(&src, &mut out, &mut table).unwrap();
        let mut back = vec![0u8; 600];
        for cut in 0..n {
            let _ = decompress(&out[..cut], &mut back);
        }
    }
}
