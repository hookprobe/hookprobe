// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P4 / design note C1: the model volume (p3, MBR type 0xDB) and its HQMVOL1 manifest, parsed (pure).
//!
//! The kernel never writes the MBR (`tools/flash/add-model-volume.py` adds p3 once, attended). Here it only decides
//! whether a p3 entry may be READ: it must not overlap any other entry or the keystore window, must start at or
//! after the end of every other entry (so it can never alias p1/p2/DataVolume), and must lie inside the device.
//! The manifest only says which half to try; nothing in it is trusted for integrity (the model verifies on its own).

/// MBR partition type of the model volume.
pub const PTYPE_MODEL: u8 = 0xDB;
/// KR-6 (two resident models): MBR partition type of the SECOND model volume (the investigation model), with the
/// same layout as the first (HQMVOL1 manifest, two halves). Added by the same attended tool, after the first.
pub const PTYPE_MODEL2: u8 = 0xDC;
/// The CM5 storage volume (operator 2026-12-16: the bench's fourth MBR entry, in place of the second model volume):
/// the storage service's own partition, an `HQSTORV1` label in its sector 0. Like a model volume it lies after every
/// fixed entry and never over another late volume; it is found by its type, in any of the four entries.
pub const PTYPE_STORE: u8 = 0xDD;
/// The keystore window ends here (LBA 2016..2047, outside every partition).
pub const KEYSTORE_END: u64 = 2048;
/// Manifest sectors at the start of p3 (two copies of the manifest, the rest reserved).
pub const MAN_SECT: u64 = 64;
pub const MAGIC: &[u8; 8] = b"HQMVOL1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoSignature,
    /// No 0xDB entry.
    NoVolume,
    /// More than one 0xDB entry.
    Ambiguous,
    /// p3 overlaps another entry or the keystore window, or starts before another entry ends.
    Overlap,
    /// p3 runs past the device.
    OutOfCapacity,
    /// The manifest copies are missing, differ, or are malformed.
    BadManifest,
    /// The manifest names no active half.
    Empty,
}

/// p3's absolute `[lo, hi)` LBA range, if the MBR has exactly one model volume that may be read.
pub fn find(mbr: &[u8; 512], sec_count: u64) -> Result<(u64, u64), Refusal> {
    find_type(mbr, sec_count, PTYPE_MODEL)
}

/// KR-6: the second model volume's absolute `[lo, hi)` LBA range, under the same rules.
pub fn find2(mbr: &[u8; 512], sec_count: u64) -> Result<(u64, u64), Refusal> {
    find_type(mbr, sec_count, PTYPE_MODEL2)
}

/// The storage volume's absolute `[lo, hi)` LBA range, under the same rules (its HQSTORV1 label is read by the caller).
pub fn find_store(mbr: &[u8; 512], sec_count: u64) -> Result<(u64, u64), Refusal> {
    find_type(mbr, sec_count, PTYPE_STORE)
}

/// The one volume of type `ptype` (a late volume type: a model volume or the storage volume), if it may be read: it
/// starts at or after the end of every fixed entry (not a late volume) and of the keystore window, does not overlap
/// another late volume, and lies inside the device.
fn find_type(mbr: &[u8; 512], sec_count: u64, ptype: u8) -> Result<(u64, u64), Refusal> {
    let is_model = |t: u8| t == PTYPE_MODEL || t == PTYPE_MODEL2 || t == PTYPE_STORE;
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        return Err(Refusal::NoSignature);
    }
    let mut ents = [(0u8, 0u64, 0u64); 4];
    for (i, e) in ents.iter_mut().enumerate() {
        let o = 446 + 16 * i;
        let start = u32::from_le_bytes([mbr[o + 8], mbr[o + 9], mbr[o + 10], mbr[o + 11]]) as u64;
        let count = u32::from_le_bytes([mbr[o + 12], mbr[o + 13], mbr[o + 14], mbr[o + 15]]) as u64;
        *e = (mbr[o + 4], start, count);
    }
    let mut vol = None;
    for &(t, s, n) in &ents {
        if t == ptype && n != 0 {
            if vol.is_some() {
                return Err(Refusal::Ambiguous);
            }
            vol = Some((s, s + n));
        }
    }
    let (lo, hi) = vol.ok_or(Refusal::NoVolume)?;
    let others_end = ents
        .iter()
        .filter(|e| e.0 != 0 && !is_model(e.0) && e.2 != 0)
        .map(|e| e.1 + e.2)
        .fold(KEYSTORE_END, u64::max);
    if lo < others_end {
        return Err(Refusal::Overlap);
    }
    // Another late volume (the other model volume, KR-6, or the storage volume) may lie before or after this one, never over it.
    if ents.iter().any(|e| is_model(e.0) && e.0 != ptype && e.2 != 0 && lo < e.1 + e.2 && e.1 < hi) {
        return Err(Refusal::Overlap);
    }
    if hi > sec_count {
        return Err(Refusal::OutOfCapacity);
    }
    Ok((lo, hi))
}

/// The label the storage volume carries in its sector 0 (`kernel/src/storsvc.rs` `DISK_LABEL`), written once by
/// `tools/flash/add-storage-volume.py`; the kernel never writes it.
pub const STORE_LABEL: &[u8; 8] = b"HQSTORV1";

/// The storage volume's label read against its partition `[lo, hi)`: `(id, first absolute sector, blocks of 4096 B)`.
/// The label's `first` counts from the partition's start and must be at least 1 (sector 0 is the label, never
/// written); the blocks must end inside the partition. None = not a storage volume this kernel may write.
pub fn store_label(s: &[u8; 512], lo: u64, hi: u64) -> Option<(u64, u64, u64)> {
    if &s[..8] != STORE_LABEL {
        return None;
    }
    let le = |o: usize| u64::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3], s[o + 4], s[o + 5], s[o + 6], s[o + 7]]);
    let (id, first, blocks) = (le(8), le(24), le(32));
    let start = lo.checked_add(first)?;
    let end = blocks.checked_mul(8).and_then(|n| start.checked_add(n))?;
    (first >= 1 && blocks != 0 && end <= hi).then_some((id, start, blocks))
}

/// The active half named by the manifest: `(first sector of the container, its length in bytes, generation)`,
/// absolute LBA. Both copies (p3 sectors 0 and 1) must be identical and well-formed, and the half must lie inside
/// p3 after the manifest area.
pub fn active(vol: (u64, u64), copy0: &[u8; 512], copy1: &[u8; 512]) -> Result<(u64, u64, u64), Refusal> {
    // Copy 0 is authoritative; copy 1 is read only when copy 0 is not a well-formed manifest (a torn first write).
    // Activate writes copy 0 first, after the new half was read back in full, so a crash between the two writes
    // leaves copy 0 naming a complete half (boot verifies it again) and never blocks the volume (review 2026-12-02).
    match parse(vol, copy0) {
        Err(Refusal::BadManifest) => parse(vol, copy1),
        r => r,
    }
}

fn parse(vol: (u64, u64), copy0: &[u8; 512]) -> Result<(u64, u64, u64), Refusal> {
    if &copy0[..8] != MAGIC {
        return Err(Refusal::BadManifest);
    }
    let w32 = |o: usize| u32::from_le_bytes([copy0[o], copy0[o + 1], copy0[o + 2], copy0[o + 3]]);
    let w64 = |o: usize| u64::from_le_bytes(copy0[o..o + 8].try_into().unwrap_or([0; 8]));
    let (version, half, gen, half_sect, first, len) = (w32(8), w32(12), w64(16), w64(24), w64(32), w64(40));
    if version != 1 || first < MAN_SECT || half_sect == 0 {
        return Err(Refusal::BadManifest);
    }
    if half == 0 {
        return Err(Refusal::Empty);
    }
    if half > 2 || len == 0 || len > half_sect.saturating_mul(512) {
        return Err(Refusal::BadManifest);
    }
    let start = first
        .checked_add((half as u64 - 1).checked_mul(half_sect).ok_or(Refusal::BadManifest)?)
        .and_then(|o| vol.0.checked_add(o))
        .ok_or(Refusal::BadManifest)?;
    let end = start.checked_add(half_sect).ok_or(Refusal::BadManifest)?;
    if end > vol.1 {
        return Err(Refusal::BadManifest);
    }
    Ok((start, len, gen))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mbr(ents: &[(u8, u32, u32)]) -> [u8; 512] {
        let mut m = [0u8; 512];
        for (i, &(t, s, n)) in ents.iter().enumerate() {
            let o = 446 + 16 * i;
            m[o + 4] = t;
            m[o + 8..o + 12].copy_from_slice(&s.to_le_bytes());
            m[o + 12..o + 16].copy_from_slice(&n.to_le_bytes());
        }
        m[510] = 0x55;
        m[511] = 0xAA;
        m
    }
    const BENCH: u64 = 122_142_720;
    const P3: (u8, u32, u32) = (0xDB, 2_097_152, 8_388_672);
    const FACTORY: [(u8, u32, u32); 3] = [(0x0C, 8192, 131_072), (0xDA, 139_264, 909_312), P3];

    /// KR-6: a second model volume after the first. Each is found by its own type, the first is still found with the
    /// second present, and an overlap of the two refuses both.
    #[test]
    fn two_model_volumes() {
        const P4: (u8, u32, u32) = (0xDC, 12_582_912, 8_388_672);
        let m = mbr(&[FACTORY[0], FACTORY[1], P3, P4]);
        assert_eq!(find(&m, BENCH), Ok((2_097_152, 2_097_152 + 8_388_672)));
        assert_eq!(find2(&m, BENCH), Ok((12_582_912, 12_582_912 + 8_388_672)));
        assert_eq!(find2(&mbr(&FACTORY), BENCH), Err(Refusal::NoVolume));
        let over = mbr(&[FACTORY[0], FACTORY[1], P3, (0xDC, 4_194_304, 8_388_672)]);
        assert_eq!(find(&over, BENCH), Err(Refusal::Overlap));
        assert_eq!(find2(&over, BENCH), Err(Refusal::Overlap));
        // The second volume may not start before a non-model entry ends, nor run past the device.
        assert_eq!(find2(&mbr(&[FACTORY[0], FACTORY[1], (0xDC, 8192, 8_388_672)]), BENCH), Err(Refusal::Overlap));
        assert_eq!(find2(&mbr(&[FACTORY[0], FACTORY[1], P3, (0xDC, 120_000_000, 8_388_672)]), BENCH), Err(Refusal::OutOfCapacity));
    }

    /// Operator 2026-12-16: the storage volume in the fourth entry, in place of the second model volume. p3 is still
    /// found with it present (a late volume after p3 is not a fixed entry p3 must follow), the storage volume is
    /// found by its type in any entry, and it never overlaps p3, starts inside p2, or runs past the device.
    #[test]
    fn the_storage_volume() {
        const P4S: (u8, u32, u32) = (0xDD, 12_582_912, 8_388_672);
        let m = mbr(&[FACTORY[0], FACTORY[1], P3, P4S]);
        assert_eq!(find(&m, BENCH), Ok((2_097_152, 2_097_152 + 8_388_672)));
        assert_eq!(find_store(&m, BENCH), Ok((12_582_912, 12_582_912 + 8_388_672)));
        assert_eq!(find2(&m, BENCH), Err(Refusal::NoVolume));
        assert_eq!(find_store(&mbr(&FACTORY), BENCH), Err(Refusal::NoVolume));
        // any entry: the storage volume in the third entry, p3 in the fourth
        assert_eq!(find_store(&mbr(&[FACTORY[0], FACTORY[1], P4S, P3]), BENCH), Ok((12_582_912, 12_582_912 + 8_388_672)));
        let over = mbr(&[FACTORY[0], FACTORY[1], P3, (0xDD, 4_194_304, 8_388_672)]);
        assert_eq!(find(&over, BENCH), Err(Refusal::Overlap));
        assert_eq!(find_store(&over, BENCH), Err(Refusal::Overlap));
        assert_eq!(find_store(&mbr(&[FACTORY[0], FACTORY[1], (0xDD, 8192, 8_388_672)]), BENCH), Err(Refusal::Overlap));
        assert_eq!(find_store(&mbr(&[FACTORY[0], FACTORY[1], P3, (0xDD, 120_000_000, 8_388_672)]), BENCH), Err(Refusal::OutOfCapacity));
        assert_eq!(find_store(&mbr(&[FACTORY[0], P4S, P4S]), BENCH), Err(Refusal::Ambiguous));
    }

    #[test]
    fn the_storage_label() {
        let lab = |id: u64, first: u64, blocks: u64| {
            let mut s = [0u8; 512];
            s[..8].copy_from_slice(STORE_LABEL);
            s[8..16].copy_from_slice(&id.to_le_bytes());
            s[24..32].copy_from_slice(&first.to_le_bytes());
            s[32..40].copy_from_slice(&blocks.to_le_bytes());
            s
        };
        let (lo, hi) = (12_582_912u64, 12_582_912 + 8_388_672);
        assert_eq!(store_label(&lab(7, 8, (8_388_672 - 8) / 8), lo, hi), Some((7, lo + 8, (8_388_672 - 8) / 8)));
        assert_eq!(store_label(&lab(7, 0, 16), lo, hi), None, "sector 0 is the label");
        assert_eq!(store_label(&lab(7, 8, 0), lo, hi), None);
        assert_eq!(store_label(&lab(7, 8, 8_388_672 / 8), lo, hi), None, "one block past the partition");
        assert_eq!(store_label(&lab(7, u64::MAX, 1), lo, hi), None);
        assert_eq!(store_label(&lab(7, 8, u64::MAX / 4), lo, hi), None);
        let mut bad = lab(7, 8, 16);
        bad[0] = b'X';
        assert_eq!(store_label(&bad, lo, hi), None);
    }

    fn man(half: u32, gen: u64, len: u64) -> [u8; 512] {
        let mut s = [0u8; 512];
        s[..8].copy_from_slice(MAGIC);
        s[8..12].copy_from_slice(&1u32.to_le_bytes());
        s[12..16].copy_from_slice(&half.to_le_bytes());
        s[16..24].copy_from_slice(&gen.to_le_bytes());
        s[24..32].copy_from_slice(&4_194_304u64.to_le_bytes());
        s[32..40].copy_from_slice(&64u64.to_le_bytes());
        s[40..48].copy_from_slice(&len.to_le_bytes());
        s
    }

    #[test]
    fn the_tools_layout_is_found() {
        assert_eq!(find(&mbr(&FACTORY), BENCH), Ok((2_097_152, 2_097_152 + 8_388_672)));
    }

    #[test]
    fn overlap_or_before_p2_end_is_refused() {
        // p3 starting inside p2 (Evidence) must never be read.
        assert_eq!(find(&mbr(&[(0x0C, 8192, 131_072), (0xDA, 139_264, 3_000_000), P3]), BENCH), Err(Refusal::Overlap));
        // p3 inside the keystore window.
        assert_eq!(find(&mbr(&[(0xDB, 2016, 100)]), BENCH), Err(Refusal::Overlap));
    }

    #[test]
    fn capacity_signature_absence_and_duplicates() {
        assert_eq!(find(&mbr(&FACTORY), 8_388_608), Err(Refusal::OutOfCapacity));
        let mut m = mbr(&FACTORY);
        m[510] = 0;
        assert_eq!(find(&m, BENCH), Err(Refusal::NoSignature));
        assert_eq!(find(&mbr(&FACTORY[..2]), BENCH), Err(Refusal::NoVolume));
        assert_eq!(find(&mbr(&[FACTORY[0], FACTORY[1], P3, (0xDB, 20_000_000, 10)]), BENCH), Err(Refusal::Ambiguous));
    }

    #[test]
    fn the_active_half_is_located_inside_p3() {
        let vol = (2_097_152, 2_097_152 + 8_388_672);
        let m = man(1, 1, 614_336);
        assert_eq!(active(vol, &m, &m), Ok((2_097_152 + 64, 614_336, 1)));
        let m = man(2, 7, 1000);
        assert_eq!(active(vol, &m, &m), Ok((2_097_152 + 64 + 4_194_304, 1000, 7)));
    }

    #[test]
    fn bad_manifests_refuse() {
        let vol = (2_097_152, 2_097_152 + 8_388_672);
        let e = man(0, 0, 0);
        assert_eq!(active(vol, &e, &e), Err(Refusal::Empty));
        let (a, mut b) = (man(1, 1, 10), man(1, 1, 10));
        b[16] = 2; // the copies differ: copy 0 decides (a crash between the two activate writes)
        assert_eq!(active(vol, &a, &b), active(vol, &a, &a));
        assert_eq!(active(vol, &b, &a), active(vol, &b, &b));
        assert_eq!(active(vol, &[0; 512], &a), active(vol, &a, &a)); // a torn copy 0: copy 1
        assert_eq!(active(vol, &[0; 512], &[0; 512]), Err(Refusal::BadManifest));
        let m = man(3, 1, 10);
        assert_eq!(active(vol, &m, &m), Err(Refusal::BadManifest));
        let m = man(1, 1, 4_194_304 * 512 + 1); // longer than a half
        assert_eq!(active(vol, &m, &m), Err(Refusal::BadManifest));
        let small = (2_097_152, 2_097_152 + 100); // a half would run past p3
        let m = man(1, 1, 10);
        assert_eq!(active(small, &m, &m), Err(Refusal::BadManifest));
        let mut m = man(1, 1, 10);
        m[0] = b'X';
        assert_eq!(active(vol, &m, &m), Err(Refusal::BadManifest));
    }
}
