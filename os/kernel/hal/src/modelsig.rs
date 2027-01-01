// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P4 phase 2 (design note heqk-model-from-emmc-2026-11-30 (b)/(c)): the signed model package `HQMSIG1`, the eMMC
//! write-gate decision for a model upload, and the streamed chunk route's header parser. Pure (no device access,
//! no kernel state): the kernel's eMMC driver, the kernel's upload path, `heqk-sign model` and the host tests all use
//! this one definition. Behind the `modelsig` feature (the host tests always build it); bench only (`modelup`).
//!
//! ## The package (what one p3 half holds)
//!
//! | Sectors | What |
//! |---|---|
//! | 0..16 (8 KiB) | the `HQMSIG1` block (below), zero-padded |
//! | 16.. | the model container exactly as `tools/build/worker-engine-model` writes it (`HQMODEL1`) |
//!
//! `HQMSIG1` block (little-endian): magic `HQMSIG1\0` @0, `gen` u64 @8, `len` u64 @16 (container bytes),
//! `sha256(container)` @24..56, 8 reserved zero bytes @56..64, Ed25519 signature @64..128, SLH-DSA-SHA2-128s signature
//! @128..7,984, zero to 8,192.
//!
//! Signed: `sha256("HQ-model-v1" ‖ LE64(gen) ‖ sha256(HNX prefix))`, both schemes over the same 32 bytes, with the
//! models' own key (`trustkeys.rs`; QEMU: the boot root). The HNX prefix is the container's `[p_off, p_off + p_len)`, which binds
//! the Merkle root of every bundle segment, so one signature over it covers the whole model. The 51-byte preimage can
//! never equal the 40-byte boot-image preimage or the 54-byte HQW1 one, so no signature is accepted for another kind.

use boot_abi::sha256;

pub const MAGIC: &[u8; 8] = b"HQMSIG1\0";
pub const TAG: &[u8; 11] = b"HQ-model-v1";
pub const CONTAINER_MAGIC: &[u8; 8] = b"HQMODEL1";
/// Sectors of the HQMSIG1 block in front of the container.
pub const SIG_SECT: u64 = 16;
pub const SIG_BYTES: usize = SIG_SECT as usize * 512;
pub const HEADER_LEN: usize = 64;
pub const ED25519_SIG_LEN: usize = 64;
pub const SLHDSA_SIG_LEN: usize = 7856;
pub const SIGS_LEN: usize = ED25519_SIG_LEN + SLHDSA_SIG_LEN;
/// Sectors in one p3 half (2 GiB; `tools/flash/add-model-volume.py` MODEL_HALF).
pub const MODEL_HALF: u64 = 4 * 1024 * 1024;
/// Manifest sectors at the start of p3 (`boot_abi::modelvol::MAN_SECT`).
pub const MAN_SECT: u64 = 64;
/// The streamed chunk route's body cap (one request = at most 64 KiB, design note Q2).
pub const MAX_CHUNK: usize = 64 * 1024;
/// The route that streams a model chunk to the eMMC (and the only one with the 64 KiB cap).
pub const CHUNK_PATH: &str = "/api/upload/model-chunk";

const _: () = assert!(HEADER_LEN + SIGS_LEN <= SIG_BYTES);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Magic,
    /// A reserved byte is not zero.
    Reserved,
    /// Zero or longer than a half minus the signature block.
    Length,
    /// The container header is malformed (magic, offsets, total).
    Container,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub gen: u64,
    pub len: u64,
    pub sha: [u8; 32],
}

/// Largest container a half holds.
pub const fn max_container() -> u64 {
    MODEL_HALF * 512 - SIG_BYTES as u64
}

/// The 64-byte HQMSIG1 header (the signer writes it; the signatures follow).
pub fn encode_header(h: &Header) -> [u8; HEADER_LEN] {
    let mut s = [0u8; HEADER_LEN];
    s[..8].copy_from_slice(MAGIC);
    s[8..16].copy_from_slice(&h.gen.to_le_bytes());
    s[16..24].copy_from_slice(&h.len.to_le_bytes());
    s[24..56].copy_from_slice(&h.sha);
    s
}

/// Parse the first sector of an HQMSIG1 block (the header; the signatures start at byte 64).
pub fn parse_header(s: &[u8]) -> Result<Header, Refusal> {
    if s.len() < HEADER_LEN || &s[..8] != MAGIC {
        return Err(Refusal::Magic);
    }
    if s[56..64].iter().any(|&b| b != 0) {
        return Err(Refusal::Reserved);
    }
    let gen = u64::from_le_bytes(s[8..16].try_into().unwrap_or([0; 8]));
    let len = u64::from_le_bytes(s[16..24].try_into().unwrap_or([0; 8]));
    if len < 48 || len > max_container() {
        return Err(Refusal::Length);
    }
    Ok(Header { gen, len, sha: s[24..56].try_into().unwrap_or([0; 32]) })
}

/// The digest both signatures are over, from the HNX prefix's SHA-256.
pub fn signed_digest_of_hash(gen: u64, prefix_hash: &[u8; 32]) -> [u8; 32] {
    let mut pre = [0u8; 11 + 8 + 32];
    pre[..11].copy_from_slice(TAG);
    pre[11..19].copy_from_slice(&gen.to_le_bytes());
    pre[19..].copy_from_slice(prefix_hash);
    sha256::digest(&pre)
}

/// [`signed_digest_of_hash`] over the prefix bytes.
pub fn signed_digest(gen: u64, prefix: &[u8]) -> [u8; 32] {
    signed_digest_of_hash(gen, &sha256::digest(prefix))
}

/// The container's signed HNX prefix `(p_off, p_len)` from its first 48 bytes (`HQMODEL1`: p_off @8, p_len @16,
/// b_off @24, b_len @32, total @40), checked against the container length `len`.
pub fn container_prefix(c: &[u8], len: u64) -> Result<(u64, u64), Refusal> {
    if c.len() < 48 || &c[..8] != CONTAINER_MAGIC {
        return Err(Refusal::Container);
    }
    let w = |o: usize| u64::from_le_bytes(c[o..o + 8].try_into().unwrap_or([0; 8]));
    let (p_off, p_len, b_off, b_len, total) = (w(8), w(16), w(24), w(32), w(40));
    let inside = |o: u64, l: u64| l != 0 && o.checked_add(l).is_some_and(|e| e <= len);
    if total != len || p_off < 64 || !inside(p_off, p_len) || !inside(b_off, b_len) {
        return Err(Refusal::Container);
    }
    Ok((p_off, p_len))
}

/// A whole package in memory (the signer's self-check and `heqk-sign model-verify`).
pub struct Package<'a> {
    pub header: Header,
    pub ed25519: &'a [u8; ED25519_SIG_LEN],
    pub slhdsa: &'a [u8; SLHDSA_SIG_LEN],
    pub container: &'a [u8],
    pub prefix: &'a [u8],
}

impl Package<'_> {
    pub fn digest(&self) -> [u8; 32] {
        signed_digest(self.header.gen, self.prefix)
    }
}

/// Parse a package: the header, the padding (zero), the container's length and digest, its prefix.
pub fn parse(pkg: &[u8]) -> Result<Package<'_>, Refusal> {
    if pkg.len() < SIG_BYTES {
        return Err(Refusal::Length);
    }
    let header = parse_header(&pkg[..HEADER_LEN])?;
    if pkg[HEADER_LEN + SIGS_LEN..SIG_BYTES].iter().any(|&b| b != 0) {
        return Err(Refusal::Reserved);
    }
    let container = &pkg[SIG_BYTES..];
    if container.len() as u64 != header.len {
        return Err(Refusal::Length);
    }
    if sha256::digest(container) != header.sha {
        return Err(Refusal::Container);
    }
    let (p_off, p_len) = container_prefix(container, header.len)?;
    let ed25519 = pkg[HEADER_LEN..HEADER_LEN + ED25519_SIG_LEN].try_into().map_err(|_| Refusal::Length)?;
    let slhdsa = pkg[HEADER_LEN + ED25519_SIG_LEN..HEADER_LEN + SIGS_LEN].try_into().map_err(|_| Refusal::Length)?;
    Ok(Package { header, ed25519, slhdsa, container, prefix: &container[p_off as usize..(p_off + p_len) as usize] })
}

// ---- the HQMVOL1 manifest (the same layout as add-model-volume.py and boot_abi::modelvol) ----

/// One manifest copy naming `half` (1 = A, 2 = B) active at `gen`, the container `len` bytes long.
pub fn encode_manifest(half: u32, gen: u64, len: u64) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[..8].copy_from_slice(boot_abi::modelvol::MAGIC);
    s[8..12].copy_from_slice(&1u32.to_le_bytes());
    s[12..16].copy_from_slice(&half.to_le_bytes());
    s[16..24].copy_from_slice(&gen.to_le_bytes());
    s[24..32].copy_from_slice(&MODEL_HALF.to_le_bytes());
    s[32..40].copy_from_slice(&MAN_SECT.to_le_bytes());
    s[40..48].copy_from_slice(&len.to_le_bytes());
    s
}

/// The half a manifest copy names (0 none, 1 A, 2 B); None = not a well-formed HQMVOL1 v1 copy of this layout.
pub fn manifest_half(s: &[u8; 512]) -> Option<u32> {
    let w32 = |o: usize| u32::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]);
    let w64 = |o: usize| u64::from_le_bytes(s[o..o + 8].try_into().unwrap_or([0; 8]));
    if &s[..8] != boot_abi::modelvol::MAGIC || w32(8) != 1 || w64(24) != MODEL_HALF || w64(32) != MAN_SECT || w32(12) > 2 {
        return None;
    }
    Some(w32(12))
}

/// The absolute `[lo, hi)` of half `n` (1 = A, 2 = B) of p3.
pub fn half_range(p3: (u64, u64), n: u32) -> (u64, u64) {
    let lo = p3.0 + MAN_SECT + (n as u64 - 1) * MODEL_HALF;
    (lo, lo + MODEL_HALF)
}

// ---- the eMMC write gate for a model upload ----

/// The model-upload write gate (one per eMMC handle). Nothing is admitted until `admit_half`; the manifest sectors
/// only by the one-shot `admit_manifest`, each sector once. The driver checks `allows` per written LBA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelGate {
    half: Option<(u64, u64)>,
    /// The two manifest sectors (p3 sectors 0 and 1), each admitted for ONE write.
    man: [Option<u64>; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateRefusal {
    /// The device could not be read (MBR / manifest).
    Io,
    /// No readable model volume (boot_abi::modelvol::find refused).
    NoVolume,
    /// p3 is not the 64 + 2 x MODEL_HALF layout.
    Layout,
    /// Neither manifest copy is well-formed (copy 0 decides; copy 1 is read only when copy 0 is not well-formed).
    Manifest,
    /// The range is not exactly one half.
    NotAHalf,
    /// The range is the half the manifest names active.
    Active,
}

impl ModelGate {
    pub const NONE: ModelGate = ModelGate { half: None, man: [None, None] };

    /// p3 from the medium itself: the MBR (LBA 0) through `boot_abi::modelvol::find`, then the layout check.
    fn p3(read: &mut dyn FnMut(u64, &mut [u8; 512]) -> bool, sec_count: u64) -> Result<(u64, u64), GateRefusal> {
        let mut mbr = [0u8; 512];
        if !read(0, &mut mbr) {
            return Err(GateRefusal::Io);
        }
        let p3 = boot_abi::modelvol::find(&mbr, sec_count).map_err(|_| GateRefusal::NoVolume)?;
        if p3.1 - p3.0 < MAN_SECT + 2 * MODEL_HALF {
            return Err(GateRefusal::Layout);
        }
        Ok(p3)
    }

    /// Admit `[lo, hi)` for writing: it must be exactly one half of the p3 the MBR names, after the 64 manifest sectors,
    /// and NOT the half the manifest names active (both copies are read from the medium by the caller's `read`, never
    /// taken from the caller). Replaces any earlier admission; on refusal nothing stays admitted.
    pub fn admit_half(&mut self, read: &mut dyn FnMut(u64, &mut [u8; 512]) -> bool, sec_count: u64, lo: u64, hi: u64) -> Result<(), GateRefusal> {
        *self = ModelGate::NONE;
        let p3 = Self::p3(read, sec_count)?;
        let n = if (lo, hi) == half_range(p3, 1) {
            1
        } else if (lo, hi) == half_range(p3, 2) {
            2
        } else {
            return Err(GateRefusal::NotAHalf);
        };
        let (mut m0, mut m1) = ([0u8; 512], [0u8; 512]);
        if !read(p3.0, &mut m0) || !read(p3.0 + 1, &mut m1) {
            return Err(GateRefusal::Io);
        }
        // the boot rule (boot_abi::modelvol::active): copy 0 decides, copy 1 only when copy 0 is not well-formed
        let a = manifest_half(&m0).or_else(|| manifest_half(&m1)).ok_or(GateRefusal::Manifest)?;
        if a == n {
            return Err(GateRefusal::Active);
        }
        self.half = Some((lo, hi));
        Ok(())
    }

    /// One-shot: p3 sectors 0 and 1 (the two manifest copies), each for one write. Used only by activate.
    pub fn admit_manifest(&mut self, read: &mut dyn FnMut(u64, &mut [u8; 512]) -> bool, sec_count: u64) -> Result<(), GateRefusal> {
        let p3 = Self::p3(read, sec_count)?;
        self.man = [Some(p3.0), Some(p3.0 + 1)];
        Ok(())
    }

    /// Drop every admission.
    pub fn revoke(&mut self) {
        *self = ModelGate::NONE;
    }

    /// The per-write decision: inside the admitted half, or a still-unused manifest admission (consumed now).
    pub fn allows(&mut self, lba: u64) -> bool {
        if let Some(m) = self.man.iter_mut().find(|m| **m == Some(lba)) {
            *m = None;
            return true;
        }
        self.half.is_some_and(|(lo, hi)| lba >= lo && lba < hi)
    }

    /// Anything admitted (for the gate rows: nothing may stay armed outside an upload).
    pub fn armed(&self) -> bool {
        self.half.is_some() || self.man.iter().any(Option::is_some)
    }
}

// ---- the streamed chunk route's header block ----

/// The header block of a `POST /api/upload/model-chunk` request (borrowed from the receive buffer).
#[derive(Debug, PartialEq, Eq)]
pub struct ChunkHead<'a> {
    /// Bytes of the header block including the blank line: the body starts here.
    pub head_len: usize,
    pub clen: usize,
    pub query: &'a str,
    pub session: Option<&'a str>,
    pub origin: &'a str,
    pub host: &'a str,
    pub csrf: &'a str,
    pub keep_alive: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Head<'a> {
    /// Not this route: the generic parser handles it (and its caps stay).
    Other,
    /// This route, header block not complete yet.
    Incomplete,
    /// This route, malformed: answer 400 and close, consume nothing.
    Bad,
    Chunk(ChunkHead<'a>),
}

/// Parse the header block of a model-chunk request. Only `POST /api/upload/model-chunk` (HTTP/1.1) with exactly one
/// `Content-Length` of 1..=MAX_CHUNK and no `Transfer-Encoding` is accepted; the body is NOT looked at. `cookie` is the
/// session cookie's name.
pub fn chunk_head<'a>(buf: &'a [u8], cookie: &str) -> Head<'a> {
    const LINE: &[u8] = b"POST /api/upload/model-chunk";
    let pre = buf.len().min(LINE.len());
    if buf[..pre] != LINE[..pre] {
        return Head::Other;
    }
    if buf.len() > LINE.len() && !matches!(buf[LINE.len()], b'?' | b' ') {
        return Head::Other;
    }
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() >= 4096 { Head::Bad } else { Head::Incomplete };
    };
    let Ok(head) = core::str::from_utf8(&buf[..end]) else { return Head::Bad };
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap_or("").split(' ');
    let (Some("POST"), Some(target), Some("HTTP/1.1"), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Head::Bad;
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != CHUNK_PATH {
        return Head::Bad;
    }
    let (mut clen, mut session, mut origin, mut host, mut csrf, mut close) = (None, None, "", "", "", false);
    for h in lines {
        let Some((k, v)) = h.split_once(':') else { return Head::Bad };
        let v = v.trim();
        if k.eq_ignore_ascii_case("content-length") {
            if clen.is_some() || v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) || v.len() > 6 {
                return Head::Bad;
            }
            clen = v.parse::<usize>().ok();
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            return Head::Bad;
        } else if k.eq_ignore_ascii_case("cookie") {
            for c in v.split(';') {
                if let Some((ck, cv)) = c.trim().split_once('=') {
                    if ck == cookie {
                        session = Some(cv);
                    }
                }
            }
        } else if k.eq_ignore_ascii_case("host") {
            if !v.is_empty() && v.len() <= 255 && v.bytes().all(|c| c.is_ascii_alphanumeric() || b".-:[]".contains(&c)) {
                host = v;
            }
        } else if k.eq_ignore_ascii_case("origin") {
            origin = v;
        } else if k.eq_ignore_ascii_case("x-hq-csrf") {
            csrf = v;
        } else if k.eq_ignore_ascii_case("connection") {
            close = v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"));
        }
    }
    match clen {
        Some(n) if (1..=MAX_CHUNK).contains(&n) => Head::Chunk(ChunkHead { head_len: end + 4, clen: n, query, session, origin, host, csrf, keep_alive: !close }),
        _ => Head::Bad,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{vec, vec::Vec};

    const P3: (u64, u64) = (2_097_152, 2_097_152 + 8_388_672);

    fn mbr() -> [u8; 512] {
        let mut m = [0u8; 512];
        for (i, &(t, s, n)) in [(0x0Cu8, 8192u32, 131_072u32), (0xDA, 139_264, 909_312), (0xDB, 2_097_152, 8_388_672)].iter().enumerate() {
            let o = 446 + 16 * i;
            m[o + 4] = t;
            m[o + 8..o + 12].copy_from_slice(&s.to_le_bytes());
            m[o + 12..o + 16].copy_from_slice(&n.to_le_bytes());
        }
        m[510] = 0x55;
        m[511] = 0xAA;
        m
    }

    struct Disk {
        mbr: [u8; 512],
        m0: [u8; 512],
        m1: [u8; 512],
    }
    impl Disk {
        fn read(&self) -> impl FnMut(u64, &mut [u8; 512]) -> bool + '_ {
            move |lba, b| {
                *b = match lba {
                    0 => self.mbr,
                    l if l == P3.0 => self.m0,
                    l if l == P3.0 + 1 => self.m1,
                    _ => [0; 512],
                };
                true
            }
        }
    }
    const SEC: u64 = 122_142_720;

    fn container(len: usize) -> Vec<u8> {
        let mut c = vec![0x11u8; len];
        c[..8].copy_from_slice(CONTAINER_MAGIC);
        for (o, v) in [(8usize, 64u64), (16, 100), (24, 164), (32, len as u64 - 164), (40, len as u64)] {
            c[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        c
    }

    #[test]
    fn header_roundtrip_and_refusals() {
        let h = Header { gen: 7, len: 1000, sha: [3; 32] };
        let e = encode_header(&h);
        assert_eq!(parse_header(&e), Ok(h));
        let mut bad = e;
        bad[0] = b'X';
        assert_eq!(parse_header(&bad), Err(Refusal::Magic));
        let mut bad = e;
        bad[60] = 1;
        assert_eq!(parse_header(&bad), Err(Refusal::Reserved));
        let mut bad = e;
        bad[16..24].copy_from_slice(&(max_container() + 1).to_le_bytes());
        assert_eq!(parse_header(&bad), Err(Refusal::Length));
    }

    #[test]
    fn digest_is_domain_separated_and_binds_gen_and_prefix() {
        let p = [5u8; 100];
        let d = signed_digest(3, &p);
        assert_ne!(d, signed_digest(4, &p));
        let mut q = p;
        q[50] ^= 1;
        assert_ne!(d, signed_digest(3, &q));
        // the HQW1 digest over the same svn and body hash differs (another tag, another preimage length)
        let mut pre = [0u8; 14 + 8 + 32];
        pre[..14].copy_from_slice(b"HQ-workload-v1");
        pre[14..22].copy_from_slice(&3u64.to_le_bytes());
        pre[22..].copy_from_slice(&sha256::digest(&p));
        assert_ne!(d, sha256::digest(&pre));
    }

    #[test]
    fn package_parse() {
        let c = container(4000);
        let mut pkg = vec![0u8; SIG_BYTES];
        pkg[..64].copy_from_slice(&encode_header(&Header { gen: 2, len: c.len() as u64, sha: sha256::digest(&c) }));
        pkg[64..64 + SIGS_LEN].fill(0x5A);
        pkg.extend_from_slice(&c);
        let p = parse(&pkg).unwrap();
        assert_eq!(p.prefix.len(), 100);
        assert_eq!(p.digest(), signed_digest(2, &c[64..164]));
        let mut t = pkg.clone();
        t[SIG_BYTES + 3000] ^= 1;
        assert_eq!(parse(&t).err(), Some(Refusal::Container)); // sha256(container) differs
        let mut t = pkg.clone();
        t[8000] = 1;
        assert_eq!(parse(&t).err(), Some(Refusal::Reserved)); // the padding is not zero
        assert_eq!(parse(&pkg[..pkg.len() - 1]).err(), Some(Refusal::Length));
        assert_eq!(container_prefix(&c, 3999), Err(Refusal::Container)); // total != len
    }

    #[test]
    fn manifest_roundtrip() {
        let m = encode_manifest(2, 9, 1234);
        assert_eq!(manifest_half(&m), Some(2));
        let vol = boot_abi::modelvol::active(P3, &m, &m).unwrap();
        assert_eq!(vol, (half_range(P3, 2).0, 1234, 9));
        assert_eq!(manifest_half(&[0; 512]), None);
    }

    #[test]
    fn gate_admits_only_the_inactive_half() {
        let empty = encode_manifest(0, 0, 0);
        let d = Disk { mbr: mbr(), m0: empty, m1: empty };
        let mut g = ModelGate::NONE;
        let (a, b) = (half_range(P3, 1), half_range(P3, 2));
        // empty manifest: either half
        assert_eq!(g.admit_half(&mut d.read(), SEC, a.0, a.1), Ok(()));
        assert!(g.allows(a.0) && g.allows(a.1 - 1) && !g.allows(a.1) && !g.allows(a.0 - 1) && !g.allows(P3.0) && !g.allows(0));
        // A active: A refused (and the earlier admission dropped), B admitted
        let act = encode_manifest(1, 3, 100);
        let d = Disk { mbr: mbr(), m0: act, m1: act };
        assert_eq!(g.admit_half(&mut d.read(), SEC, a.0, a.1), Err(GateRefusal::Active));
        assert!(!g.armed() && !g.allows(a.0));
        assert_eq!(g.admit_half(&mut d.read(), SEC, b.0, b.1), Ok(()));
        assert!(g.allows(b.0) && !g.allows(a.0) && !g.allows(P3.0) && !g.allows(P3.0 + 1));
        // not exactly a half
        assert_eq!(g.admit_half(&mut d.read(), SEC, b.0, b.1 - 1), Err(GateRefusal::NotAHalf));
        assert_eq!(g.admit_half(&mut d.read(), SEC, P3.0, P3.0 + MODEL_HALF), Err(GateRefusal::NotAHalf));
        assert_eq!(g.admit_half(&mut d.read(), SEC, 139_264, 139_264 + MODEL_HALF), Err(GateRefusal::NotAHalf));
        // copies that differ (a crash between the two activate writes): copy 0 decides; a torn copy 0: copy 1
        let d2 = Disk { mbr: mbr(), m0: act, m1: encode_manifest(2, 3, 100) };
        assert_eq!(g.admit_half(&mut d2.read(), SEC, a.0, a.1), Err(GateRefusal::Active));
        assert_eq!(g.admit_half(&mut d2.read(), SEC, b.0, b.1), Ok(()));
        let d4 = Disk { mbr: mbr(), m0: [0; 512], m1: encode_manifest(2, 3, 100) };
        assert_eq!(g.admit_half(&mut d4.read(), SEC, b.0, b.1), Err(GateRefusal::Active));
        // garbage in both: nothing admitted
        let d3 = Disk { mbr: mbr(), m0: [0; 512], m1: [0; 512] };
        assert_eq!(g.admit_half(&mut d3.read(), SEC, b.0, b.1), Err(GateRefusal::Manifest));
        // no p3 / a device too small for it
        let mut nomodel = mbr();
        nomodel[446 + 32 + 4] = 0;
        let d4 = Disk { mbr: nomodel, m0: act, m1: act };
        assert_eq!(g.admit_half(&mut d4.read(), SEC, b.0, b.1), Err(GateRefusal::NoVolume));
        assert_eq!(g.admit_half(&mut d.read(), 8_000_000, b.0, b.1), Err(GateRefusal::NoVolume));
        assert!(!g.armed());
    }

    #[test]
    fn manifest_admission_is_one_shot() {
        let act = encode_manifest(1, 3, 100);
        let d = Disk { mbr: mbr(), m0: act, m1: act };
        let mut g = ModelGate::NONE;
        assert!(!g.allows(P3.0));
        assert_eq!(g.admit_manifest(&mut d.read(), SEC), Ok(()));
        assert!(!g.allows(P3.0 + 2)); // only sectors 0 and 1
        assert!(g.allows(P3.0) && !g.allows(P3.0));
        assert!(g.allows(P3.0 + 1) && !g.allows(P3.0 + 1));
        assert!(!g.armed());
        g.admit_manifest(&mut d.read(), SEC).unwrap();
        g.revoke();
        assert!(!g.allows(P3.0) && !g.armed());
    }

    #[test]
    fn chunk_head_parse() {
        let ok = b"POST /api/upload/model-chunk?id=00000000000000ab&off=0&seq=3 HTTP/1.1\r\nHost: 10.0.0.1\r\nCookie: a=b; hq_session=abc\r\nOrigin: https://10.0.0.1\r\nX-HQ-CSRF: tok\r\nContent-Length: 65536\r\n\r\nBODY";
        let Head::Chunk(h) = chunk_head(ok, "hq_session") else { panic!() };
        assert_eq!((h.clen, h.query, h.session, h.origin, h.host, h.csrf, h.keep_alive), (65536, "id=00000000000000ab&off=0&seq=3", Some("abc"), "https://10.0.0.1", "10.0.0.1", "tok", true));
        assert_eq!(&ok[h.head_len..], b"BODY");
        // the body is never needed for the header decision
        assert!(matches!(chunk_head(&ok[..ok.len() - 4], "hq_session"), Head::Chunk(_)));
        assert_eq!(chunk_head(&ok[..40], "hq_session"), Head::Incomplete);
        assert_eq!(chunk_head(b"POST /api/upload/chunk?id=1 HTTP/1.1\r\n\r\n", "hq_session"), Head::Other);
        assert_eq!(chunk_head(b"POST /api/upload/model-chunkX HTTP/1.1\r\n\r\n", "hq_session"), Head::Other);
        assert_eq!(chunk_head(b"GET /", "hq_session"), Head::Other);
        let bad = |s: &str| chunk_head(s.as_bytes(), "hq_session") == Head::Bad;
        assert!(bad("POST /api/upload/model-chunk HTTP/1.1\r\nContent-Length: 65537\r\n\r\n"));
        assert!(bad("POST /api/upload/model-chunk HTTP/1.1\r\nContent-Length: 0\r\n\r\n"));
        assert!(bad("POST /api/upload/model-chunk HTTP/1.1\r\n\r\n"));
        assert!(bad("POST /api/upload/model-chunk HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"));
        assert!(bad("POST /api/upload/model-chunk HTTP/1.1\r\nContent-Length: +5\r\n\r\n"));
        assert!(bad("POST /api/upload/model-chunk HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"));
        assert!(bad("POST /api/upload/model-chunk HTTP/1.0\r\nContent-Length: 5\r\n\r\n"));
        assert_eq!(chunk_head(b"POST /api/upload/model-chunk/x HTTP/1.1\r\nContent-Length: 5\r\n\r\n", "hq_session"), Head::Other);
        assert!(bad("POST /api/upload/model-chunk HTTP/1.1\r\nnocolon\r\nContent-Length: 5\r\n\r\n"));
        let big = [b'a'; 4096];
        let mut b = b"POST /api/upload/model-chunk HTTP/1.1\r\nX: ".to_vec();
        b.extend_from_slice(&big);
        assert_eq!(chunk_head(&b, "hq_session"), Head::Bad);
    }
}
