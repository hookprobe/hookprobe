// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0074 D1: the `HQW1` signed workload package (pure; parse, validate, the signed digest, the header encoder
//! the signer uses). Kernel admission (D3) and the store type (D2) build on it in later PRs.
//!
//! Layout (little-endian, fixed offsets):
//!
//! | Bytes | Field |
//! |---|---|
//! | 0..8 | magic `HQW1\0\0\0\0` |
//! | 8..264 | manifest, 256 B (below) |
//! | 264..264+elf_len | the ELF (static, position-fixed) |
//! | then 64 | Ed25519 signature |
//! | then 7,856 | SLH-DSA-SHA2-128s signature |
//!
//! Manifest (offsets inside the 256 B; every byte not listed is reserved and must be 0):
//!
//! | Off | Size | Field |
//! |---|---|---|
//! | 0 | 1 | `kind`: 1 = EL0 server, 2 = worker-core engine image |
//! | 4 | 16 | `name`, ASCII `[a-z0-9-]`, NUL-padded, at least one byte |
//! | 20 | 4 | `version` |
//! | 24 | 8 | `svn` (the per-name rollback floor) |
//! | 32 | 1 | `target`: 1 = CM5 A76, 3 = QEMU virt (the HNX numbering) |
//! | 36 | 4 | `abi` (the IO-page ABI the kernel host speaks for this name) |
//! | 40 | 8 | `window_lo` |
//! | 48 | 8 | `window_hi` |
//! | 56 | 8 | `mem_max` (text + rodata + data + bss bound) |
//! | 64 | 4 | `budget_us` (kind 1: per-excursion budget, > 0; kind 2: 0) |
//! | 68 | 4 | `elf_len` |
//! | 72 | 136 | an installed program's rights (ADR 0095). Zero in every other package: [`parse_header`] refuses anything else, and only `hal::apps` reads it |
//!
//! Signed: `sha256("HQ-workload-v1" ‖ LE64(svn) ‖ sha256(magic ‖ manifest ‖ ELF))`, the same 32-byte digest under
//! both schemes and the same trust root as the OS image (interim, operator decision 2026-11-30; kind 2 is fixed to
//! the boot root). The 54-byte preimage can never equal the 40-byte boot-image preimage, so neither signature is
//! accepted for the other.

use boot_abi::sha256;

pub const MAGIC: &[u8; 8] = b"HQW1\0\0\0\0";
pub const TAG: &[u8; 14] = b"HQ-workload-v1";
pub const MANIFEST_LEN: usize = 256;
pub const HEADER_LEN: usize = 8 + MANIFEST_LEN;
/// Where an installed program's rights stand inside the manifest (ADR 0095).
pub const RIGHTS_AT: usize = 72;
pub const RIGHTS_LEN: usize = 136;
pub const ED25519_SIG_LEN: usize = 64;
pub const SLHDSA_SIG_LEN: usize = 7856;
pub const SIGS_LEN: usize = ED25519_SIG_LEN + SLHDSA_SIG_LEN;
/// ADR 0074 D2: one store slot holds at most 1 MiB.
pub const MAX_PACKAGE: usize = 1 << 20;
pub const KIND_EL0: u8 = 1;
pub const KIND_ENGINE: u8 = 2;
pub const TARGET_CM5_A76: u8 = 1;
pub const TARGET_QEMU_VIRT: u8 = 3;
const PAGE: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Shorter than a header plus the signatures, longer than a slot, or the declared ELF length does not match.
    Length,
    Magic,
    /// A reserved manifest byte is not zero.
    Reserved,
    Kind,
    Name,
    Target,
    /// The window is empty, inverted, or not page-aligned.
    Window,
    /// `mem_max` is zero or larger than the window.
    MemMax,
    /// Kind 1 needs a non-zero budget; kind 2 must declare none.
    Budget,
}

/// The manifest's fields (what the signer writes and the kernel checks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub kind: u8,
    pub name: [u8; 16],
    pub version: u32,
    pub svn: u64,
    pub target: u8,
    pub abi: u32,
    pub window_lo: u64,
    pub window_hi: u64,
    pub mem_max: u64,
    pub budget_us: u32,
}

/// A parsed package: the manifest, the ELF, the two signatures, and the signed body (`magic ‖ manifest ‖ ELF`).
#[derive(Clone, Copy, Debug)]
pub struct Workload<'a> {
    pub manifest: Manifest,
    pub elf: &'a [u8],
    pub body: &'a [u8],
    pub ed25519: &'a [u8; ED25519_SIG_LEN],
    pub slhdsa: &'a [u8; SLHDSA_SIG_LEN],
}

impl Manifest {
    /// The name as text (up to the first NUL).
    pub fn name_str(&self) -> &str {
        let n = self.name.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.name[..n]).unwrap_or("")
    }
}

fn name_ok(n: &[u8; 16]) -> bool {
    let len = n.iter().position(|&b| b == 0).unwrap_or(16);
    len > 0
        && n[..len].iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && n[len..].iter().all(|&b| b == 0)
}

fn check(m: &Manifest) -> Result<(), Refusal> {
    if m.kind != KIND_EL0 && m.kind != KIND_ENGINE {
        return Err(Refusal::Kind);
    }
    if !name_ok(&m.name) {
        return Err(Refusal::Name);
    }
    if m.target != TARGET_CM5_A76 && m.target != TARGET_QEMU_VIRT {
        return Err(Refusal::Target);
    }
    if m.window_lo >= m.window_hi || !m.window_lo.is_multiple_of(PAGE) || !m.window_hi.is_multiple_of(PAGE) {
        return Err(Refusal::Window);
    }
    if m.mem_max == 0 || m.mem_max > m.window_hi - m.window_lo {
        return Err(Refusal::MemMax);
    }
    if (m.kind == KIND_EL0) != (m.budget_us != 0) {
        return Err(Refusal::Budget);
    }
    Ok(())
}

/// Parse and validate the header alone (`magic ‖ manifest`): the manifest and the declared ELF length. The kernel's
/// store verifier uses it on the first sector, then streams the rest (a package can be 1 MiB). A package with rights is
/// refused here: whoever admits one has to give them, and that is `hal::apps`.
pub fn parse_header(h: &[u8]) -> Result<(Manifest, usize), Refusal> {
    let (m, elf_len, rights) = parse_with_rights(h)?;
    if rights.iter().any(|&x| x != 0) {
        return Err(Refusal::Reserved);
    }
    Ok((m, elf_len))
}

/// [`parse_header`] without the check of the rights' area, which is given back as it stands.
pub(crate) fn parse_with_rights(h: &[u8]) -> Result<(Manifest, usize, &[u8; RIGHTS_LEN]), Refusal> {
    if h.len() < HEADER_LEN {
        return Err(Refusal::Length);
    }
    if &h[..8] != MAGIC {
        return Err(Refusal::Magic);
    }
    let m = &h[8..HEADER_LEN];
    let u32_at = |o: usize| u32::from_le_bytes([m[o], m[o + 1], m[o + 2], m[o + 3]]);
    let u64_at = |o: usize| {
        let mut x = [0u8; 8];
        x.copy_from_slice(&m[o..o + 8]);
        u64::from_le_bytes(x)
    };
    let reserved = m[1..4].iter().chain(&m[33..36]).chain(&m[RIGHTS_AT + RIGHTS_LEN..]);
    if reserved.into_iter().any(|&x| x != 0) {
        return Err(Refusal::Reserved);
    }
    let mut name = [0u8; 16];
    name.copy_from_slice(&m[4..20]);
    let manifest = Manifest {
        kind: m[0],
        name,
        version: u32_at(20),
        svn: u64_at(24),
        target: m[32],
        abi: u32_at(36),
        window_lo: u64_at(40),
        window_hi: u64_at(48),
        mem_max: u64_at(56),
        budget_us: u32_at(64),
    };
    let elf_len = u32_at(68) as usize;
    if elf_len == 0 || HEADER_LEN + elf_len + SIGS_LEN > MAX_PACKAGE {
        return Err(Refusal::Length);
    }
    check(&manifest)?;
    let rights = m[RIGHTS_AT..].first_chunk().ok_or(Refusal::Length)?;
    Ok((manifest, elf_len, rights))
}

/// The total package length a header declares.
pub fn package_len(elf_len: usize) -> usize {
    HEADER_LEN + elf_len + SIGS_LEN
}

/// Parse and validate a package's layout and manifest. Signatures are NOT checked here (see [`signed_digest`]).
pub fn parse(b: &[u8]) -> Result<Workload<'_>, Refusal> {
    let (manifest, elf_len) = parse_header(b)?;
    split(b, manifest, elf_len)
}

/// A package's parts, once its header is read.
pub(crate) fn split(b: &[u8], manifest: Manifest, elf_len: usize) -> Result<Workload<'_>, Refusal> {
    if package_len(elf_len) != b.len() {
        return Err(Refusal::Length);
    }
    let body_end = HEADER_LEN + elf_len;
    let ed25519 = b[body_end..body_end + ED25519_SIG_LEN].try_into().map_err(|_| Refusal::Length)?;
    let slhdsa = b[body_end + ED25519_SIG_LEN..].try_into().map_err(|_| Refusal::Length)?;
    Ok(Workload { manifest, elf: &b[HEADER_LEN..body_end], body: &b[..body_end], ed25519, slhdsa })
}

/// The 32-byte digest both signatures are over: `sha256(TAG ‖ LE64(svn) ‖ sha256(body))`.
pub fn signed_digest(svn: u64, body: &[u8]) -> [u8; 32] {
    signed_digest_of_hash(svn, &sha256::digest(body))
}

/// [`signed_digest`] from the body's hash (a verifier that streamed the body).
pub fn signed_digest_of_hash(svn: u64, body_hash: &[u8; 32]) -> [u8; 32] {
    let mut pre = [0u8; 14 + 8 + 32];
    pre[..14].copy_from_slice(TAG);
    pre[14..22].copy_from_slice(&svn.to_le_bytes());
    pre[22..].copy_from_slice(body_hash);
    sha256::digest(&pre)
}

impl Workload<'_> {
    /// The digest this package's signatures must verify over.
    pub fn digest(&self) -> [u8; 32] {
        signed_digest(self.manifest.svn, self.body)
    }
}

/// The signer's half: `magic ‖ manifest` for an ELF of `elf_len` bytes (refuses a manifest `parse` would refuse).
pub fn header(m: &Manifest, elf_len: usize) -> Result<[u8; HEADER_LEN], Refusal> {
    check(m)?;
    if elf_len == 0 || HEADER_LEN + elf_len + SIGS_LEN > MAX_PACKAGE {
        return Err(Refusal::Length);
    }
    let mut h = [0u8; HEADER_LEN];
    h[..8].copy_from_slice(MAGIC);
    let o = &mut h[8..];
    o[0] = m.kind;
    o[4..20].copy_from_slice(&m.name);
    o[20..24].copy_from_slice(&m.version.to_le_bytes());
    o[24..32].copy_from_slice(&m.svn.to_le_bytes());
    o[32] = m.target;
    o[36..40].copy_from_slice(&m.abi.to_le_bytes());
    o[40..48].copy_from_slice(&m.window_lo.to_le_bytes());
    o[48..56].copy_from_slice(&m.window_hi.to_le_bytes());
    o[56..64].copy_from_slice(&m.mem_max.to_le_bytes());
    o[64..68].copy_from_slice(&m.budget_us.to_le_bytes());
    o[68..72].copy_from_slice(&(elf_len as u32).to_le_bytes());
    Ok(h)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn name(s: &str) -> [u8; 16] {
        let mut n = [0u8; 16];
        n[..s.len()].copy_from_slice(s.as_bytes());
        n
    }
    fn harness() -> Manifest {
        Manifest { kind: KIND_EL0, name: name("el0-harness"), version: 3, svn: 7, target: TARGET_CM5_A76, abi: 1, window_lo: 0x1_4000_0000, window_hi: 0x1_4040_0000, mem_max: 0x30_0000, budget_us: 20_000 }
    }
    fn engine() -> Manifest {
        Manifest { kind: KIND_ENGINE, name: name("engine"), version: 1, svn: 1, target: TARGET_CM5_A76, abi: 1, window_lo: 0xB000_0000, window_hi: 0xB020_0000, mem_max: 0x20_0000, budget_us: 0 }
    }
    fn package(m: &Manifest, elf: &[u8]) -> Vec<u8> {
        let mut v = header(m, elf.len()).unwrap().to_vec();
        v.extend_from_slice(elf);
        v.extend_from_slice(&[0xE5; ED25519_SIG_LEN]);
        v.extend_from_slice(&[0x5A; SLHDSA_SIG_LEN]);
        v
    }

    #[test]
    fn round_trip_both_kinds() {
        for m in [harness(), engine()] {
            let p = package(&m, b"\x7fELF-not-really");
            let w = parse(&p).unwrap();
            assert_eq!(w.manifest, m);
            assert_eq!(w.elf, b"\x7fELF-not-really");
            assert_eq!(w.body.len(), HEADER_LEN + 15);
            assert_eq!(w.ed25519[0], 0xE5);
            assert_eq!(w.slhdsa[SLHDSA_SIG_LEN - 1], 0x5A);
        }
        assert_eq!(harness().name_str(), "el0-harness");
    }

    #[test]
    fn layout_refusals() {
        let p = package(&harness(), b"ELF");
        assert_eq!(parse(&p[..p.len() - 1]).err(), Some(Refusal::Length));
        assert_eq!(parse(&[0u8; 10]).err(), Some(Refusal::Length));
        let mut q = p.clone();
        q[0] = b'X';
        assert_eq!(parse(&q).err(), Some(Refusal::Magic));
        let mut q = p.clone();
        q[8 + 2] = 1; // reserved after kind
        assert_eq!(parse(&q).err(), Some(Refusal::Reserved));
        let mut q = p.clone();
        q[8 + 200] = 1; // reserved tail
        assert_eq!(parse(&q).err(), Some(Refusal::Reserved));
        let mut q = p.clone();
        q[8 + 68] = 4; // elf_len says 4, the package holds 3
        assert_eq!(parse(&q).err(), Some(Refusal::Length));
        let mut big = package(&harness(), b"E");
        big.resize(MAX_PACKAGE + 1, 0);
        assert_eq!(parse(&big).err(), Some(Refusal::Length));
    }

    #[test]
    fn manifest_refusals() {
        let bad = |f: &dyn Fn(&mut Manifest)| {
            let mut m = harness();
            f(&mut m);
            header(&m, 3).err()
        };
        assert_eq!(bad(&|m| m.kind = 3), Some(Refusal::Kind));
        assert_eq!(bad(&|m| m.name = [0; 16]), Some(Refusal::Name));
        assert_eq!(bad(&|m| m.name = name("Harness")), Some(Refusal::Name));
        assert_eq!(bad(&|m| m.name[12] = b'x'), Some(Refusal::Name)); // a byte after the NUL
        assert_eq!(bad(&|m| m.target = 2), Some(Refusal::Target));
        assert_eq!(bad(&|m| m.window_hi = m.window_lo), Some(Refusal::Window));
        assert_eq!(bad(&|m| m.window_lo += 1), Some(Refusal::Window));
        assert_eq!(bad(&|m| m.mem_max = 0), Some(Refusal::MemMax));
        assert_eq!(bad(&|m| m.mem_max = 0x40_0001), Some(Refusal::MemMax));
        assert_eq!(bad(&|m| m.budget_us = 0), Some(Refusal::Budget));
        let mut e = engine();
        e.budget_us = 5;
        assert_eq!(header(&e, 3).err(), Some(Refusal::Budget));
        // A refused manifest in a package is refused by parse too.
        let mut p = package(&harness(), b"ELF");
        p[8] = 9;
        assert_eq!(parse(&p).err(), Some(Refusal::Kind));
    }

    #[test]
    fn the_digest_binds_svn_body_and_tag() {
        let p = package(&harness(), b"ELF");
        let w = parse(&p).unwrap();
        let d = w.digest();
        assert_eq!(d, signed_digest(7, w.body));
        assert_ne!(d, signed_digest(8, w.body), "svn bound");
        let mut q = p.clone();
        q[HEADER_LEN] ^= 1;
        assert_ne!(d, parse(&q).unwrap().digest(), "ELF bound");
        // Never the boot image's digest for the same svn and body hash (different, longer preimage).
        let boot = sha256::digest(&boot_abi::signed_message_input(7, &sha256::digest(w.body)));
        assert_ne!(d, boot);
        // The signatures are not part of the signed body.
        let mut q = p.clone();
        let n = q.len();
        q[n - 1] ^= 1;
        assert_eq!(parse(&q).unwrap().digest(), d);
    }

    #[test]
    fn the_signed_svn_is_the_manifests() {
        // Architect review of #1806: the svn is read from the manifest, never supplied at verify time. Editing the
        // manifest's svn after signing changes the digest, so the signatures over the old digest no longer verify.
        let p = package(&harness(), b"ELF");
        let signed = parse(&p).unwrap().digest();
        let mut q = p.clone();
        q[8 + 24..8 + 32].copy_from_slice(&8u64.to_le_bytes()); // svn 7 -> 8, everything else unchanged
        let w = parse(&q).unwrap();
        assert_eq!(w.manifest.svn, 8);
        assert_ne!(w.digest(), signed);
        // and the streaming form agrees with the whole-buffer form
        assert_eq!(signed_digest_of_hash(7, &sha256::digest(parse(&p).unwrap().body)), signed);
    }

    #[test]
    fn header_alone_parses_like_the_package() {
        let p = package(&engine(), &[0x41; 300]);
        let (m, elf_len) = parse_header(&p[..HEADER_LEN]).unwrap();
        assert_eq!(m, parse(&p).unwrap().manifest);
        assert_eq!(package_len(elf_len), p.len());
        assert_eq!(parse_header(&p[..HEADER_LEN - 1]).err(), Some(Refusal::Length));
    }

    #[test]
    fn no_panic_on_truncations_and_flips() {
        let p = package(&engine(), &[0x41; 300]);
        for n in 0..p.len() {
            let _ = parse(&p[..n]);
        }
        for i in 0..HEADER_LEN + 8 {
            let mut q = p.clone();
            q[i] ^= 0xFF;
            let _ = parse(&q).map(|w| w.digest());
        }
    }
}
