// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! #54 — the DataVolume region registry: ONE fixed layout for the raw p2 partition (MBR type 0xDA, created by
//! the image factory over the rest of the eMMC), so every writer has its own named, bounded region instead of
//! picking LBAs ad hoc (BOI adversarial review A3.2) — and the 16 KiB keystore window stops being the only
//! durable home on metal.
//!
//! The eMMC driver's gates are unchanged: Gate 1 admits the reserved keystore window or the registered
//! DataVolume, Gate 2 is a one-shot NARROWING window. Each consumer arms Gate 2 with `region()` of ITS region
//! only, so a bug in one consumer cannot write another's region.
//!
//! Layout (sectors, relative to the partition start):
//!
//! | Region | Offset | Size | Writer |
//! |---|---|---|---|
//! | `ReachFloor` | 0 | 16 | segmentation reach-floor log (existing, M4.5) |
//! | (reserved) | 16 | 2032 | bench self-tests (offset 1024, p15-bench) — never a product writer |
//! | `Header` | 2048 | 8 | layout magic + version (format-on-first-use) |
//! | `G19Ctr` | 2056 | 2 | ADR 0069 G19 msg1 counter (two records written alternately); then KR-3 `CondCtr` 2058+2, `CondEpoch` 2060+2, `CondAnchor` 2062+2 (`kr3`, end of file) |
//! | `P0Replay` | 2064 | 4 | ADR 0071 P0 node replay state: capability high-water + revocation epoch (ADR 0069 records, 2 sectors each) |
//! | `AriLog` | 2068 | 16 | #160 ARI calibration history: HMAC'd ring, one record per sector (kernel/src/arilog.rs) |
//! | `Journal` | 4096 | 512 | ADR 0055 owner policy journal (append area + A/B checkpoints), 256 KiB |
//! | `Store` | 8192 | 2 x 56 MiB | ADR 0056 artifact store: A/B slot per artifact type + manifest |
//! | `Staging` | after Store | 20 MiB | ADR 0056 upload staging |
//! | `Evidence` | after Staging | the rest (>= 64 MiB) | M3 evidence log (fslog) |

/// Sector offsets / sizes inside the partition. `const` so the layout is reviewable in one place.
pub const REACH_FLOOR: (u64, u64) = (0, 16);
pub const HEADER: (u64, u64) = (2048, 8);
pub const G19_CTR: (u64, u64) = (2056, 2);
/// The P0 node's replay record (kernel/src/p0node.rs): `conductor_worker::Layout { high_water_lo: 0, epoch_lo: 2 }` inside.
pub const P0_REPLAY: (u64, u64) = (2064, 4);
/// The ARI calibration ring (kernel/src/arilog.rs): one record per sector, slot = seq % 16.
pub const ARI_LOG: (u64, u64) = (2068, 16);
pub const JOURNAL: (u64, u64) = (4096, 512);
pub const STORE_SLOT_SECT: u64 = 56 * 2048; // 56 MiB per A/B half: every ADR 0056 type at its cap, with room
pub const STORE: (u64, u64) = (8192, 2 * STORE_SLOT_SECT);
pub const STAGING: (u64, u64) = (STORE.0 + STORE.1, 20 * 2048);
pub const EVIDENCE_OFF: u64 = STAGING.0 + STAGING.1;
pub const EVIDENCE_MIN: u64 = 64 * 2048;
/// Smallest DataVolume the registry accepts (a CM5 eMMC is >= 8 GB; the factory gives p2 the rest of it).
pub const MIN_SECT: u64 = EVIDENCE_OFF + EVIDENCE_MIN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Region {
    ReachFloor,
    Header,
    G19Ctr, #[cfg(feature = "kr3")] CondCtr, #[cfg(feature = "kr3")] CondEpoch, #[cfg(feature = "kr3")] CondAnchor,
    P0Replay,
    AriLog, #[cfg(feature = "modelup-core")] ModelFloor,
    Journal,
    Store,
    Staging,
    Evidence,
}

/// The DataVolume partition as found in the MBR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataVol {
    start: u64,
    sect: u64,
}

impl DataVol {
    /// From the MBR sector: the 0xDA partition, if it exists and is big enough for the whole layout.
    pub fn from_mbr(mbr: &[u8; 512]) -> Option<DataVol> {
        let (lo, hi) = crate::store::datavolume_from_mbr(mbr)?;
        let sect = hi - lo;
        (sect >= MIN_SECT).then_some(DataVol { start: lo, sect })
    }

    /// The ABSOLUTE `[lo, hi)` LBA range of a region (always inside the partition).
    pub fn region(&self, r: Region) -> (u64, u64) {
        let (off, len) = match r {
            Region::ReachFloor => REACH_FLOOR,
            Region::Header => HEADER,
            Region::G19Ctr => G19_CTR, #[cfg(feature = "kr3")] Region::CondCtr => COND_CTR, #[cfg(feature = "kr3")] Region::CondEpoch => COND_EPOCH, #[cfg(feature = "kr3")] Region::CondAnchor => COND_ANCHOR,
            Region::P0Replay => P0_REPLAY,
            Region::AriLog => ARI_LOG, #[cfg(feature = "modelup-core")] Region::ModelFloor => MODEL_FLOOR,
            Region::Journal => JOURNAL,
            Region::Store => STORE,
            Region::Staging => STAGING,
            Region::Evidence => (EVIDENCE_OFF, self.sect - EVIDENCE_OFF),
        };
        (self.start + off, self.start + off + len)
    }

    /// The whole partition (what `emmc::set_data_volume` registers as Gate-1's second region).
    pub fn bounds(&self) -> (u64, u64) {
        (self.start, self.start + self.sect)
    }

    /// Remember the partition size for `usage` (the AP image's evidence-log mount calls this once at boot).
    pub fn note(&self) {
        unsafe { SECT = self.sect }
    }
}

/// The DataVolume size in sectors as mounted this boot; 0 = none found (QEMU, no 0xDA partition).
static mut SECT: u64 = 0;

/// `GET /api/system` `storage`: (used, total) bytes of the DataVolume, None without one. Used = the evidence ring's
/// superblock + written record slots + the owner journal's written records + the active artifact-store payloads
/// (manifest read at most once a minute). All from RAM except that cached manifest read: no scan per request.
#[cfg(feature = "appersist")]
pub fn usage(now_ms: u64) -> Option<(u64, u64)> {
    let total = unsafe { SECT } * 512;
    if total == 0 {
        return None;
    }
    let mut ev = 0;
    crate::evlog::with(&mut |l, _| ev = (l.log.count() + 1) * 512);
    Some((ev + crate::ownerapi::journal_used() + crate::upload::store_used(now_ms), total))
}

/// `[P-datavol]`
pub fn selftest() -> bool {
    let mut mbr = [0u8; 512];
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    let part = |m: &mut [u8; 512], i: usize, ptype: u8, start: u32, count: u32| {
        let e = 446 + 16 * i;
        m[e + 4] = ptype;
        m[e + 8..e + 12].copy_from_slice(&start.to_le_bytes());
        m[e + 12..e + 16].copy_from_slice(&count.to_le_bytes());
    };
    // p1 FAT32 64 MiB @8192, p2 0xDA = the rest of an 8 GB eMMC
    part(&mut mbr, 0, 0x0c, 8192, 131_072);
    let p2 = 8192 + 131_072;
    part(&mut mbr, 1, 0xDA, p2, 15_000_000);
    let dv = DataVol::from_mbr(&mbr);
    let found = dv.map(|d| d.bounds()) == Some((p2 as u64, p2 as u64 + 15_000_000));
    let regions = [Region::ReachFloor, Region::Header, Region::G19Ctr, Region::P0Replay, Region::AriLog, Region::Journal, Region::Store, Region::Staging, Region::Evidence]; #[cfg(feature = "kr3")] let regions = [regions[0], regions[1], regions[2], Region::CondCtr, Region::CondEpoch, Region::CondAnchor, regions[3], regions[4], regions[5], regions[6], regions[7], regions[8]];
    let (mut inside, mut disjoint) = (true, true);
    if let Some(d) = dv {
        let (blo, bhi) = d.bounds();
        for (i, a) in regions.iter().enumerate() {
            let (alo, ahi) = d.region(*a);
            inside &= alo >= blo && ahi <= bhi && alo < ahi;
            for b in &regions[i + 1..] {
                let (clo, chi) = d.region(*b);
                disjoint &= ahi <= clo || chi <= alo;
            }
        }
        // the existing reach-floor home is unchanged: the first 16 sectors of the partition
        inside &= d.region(Region::ReachFloor) == (blo, blo + 16); #[cfg(feature = "modelup-core")] { let (ok_in, ok_dis) = model_floor_check(&d, &regions); inside &= ok_in; disjoint &= ok_dis; }
    }
    // too small, wrong type, no partition: refused
    let mut small = mbr;
    part(&mut small, 1, 0xDA, p2, (MIN_SECT - 1) as u32);
    let mut wrong = mbr;
    part(&mut wrong, 1, 0x83, p2, 15_000_000);
    let refused = DataVol::from_mbr(&small).is_none() && DataVol::from_mbr(&wrong).is_none();
    let pass = found && inside && disjoint && refused;
    arch_aarch64::_print(format_args!(
        " [P-datavol] {} — #54 DataVolume region registry (one fixed layout in the 0xDA partition: reach-floor, header, owner journal, artifact store A/B, upload staging, evidence log): found from the MBR={} every region inside the partition={} regions disjoint={} too-small / wrong-type refused={} (min {} MiB)\n",
        if pass { "PASS" } else { "FAIL" }, found, inside, disjoint, refused, MIN_SECT / 2048
    ));
    pass
}

/// KR-3 (1), ADR 0071 C1: the Conductor's sealed delegation counter and revocation epoch, two ADR 0069 records each
/// (`g19ctr::{load, advance}` with `MAGIC_COND_CTR` / `MAGIC_COND_EPOCH`), in the free space between `G19Ctr` and
/// `P0Replay`. Each writer arms Gate 2 with its own region only. Bench/QEMU only (`kr3`) until the signer lands.
#[cfg(feature = "kr3")]
pub const COND_CTR: (u64, u64) = (2058, 2);
#[cfg(feature = "kr3")]
pub const COND_EPOCH: (u64, u64) = (2060, 2);

/// P4 phase 2 (K2, bench `modelup`): the model anti-rollback floor, a sealed 2-sector record (kernel/src/modelup.rs)
/// right after `AriLog` (2068 + 16). 2058..2063 belong to KR-3.
#[cfg(feature = "modelup-core")]
pub const MODEL_FLOOR: (u64, u64) = (ARI_LOG.0 + ARI_LOG.1, 2);

/// `[P-datavol]` with `modelup`: `ModelFloor` lies inside the partition and is disjoint from every other region.
#[cfg(feature = "modelup-core")]
#[cfg_attr(feature = "cm5", allow(dead_code))] // like selftest(): run by the QEMU boot only
fn model_floor_check(d: &DataVol, others: &[Region]) -> (bool, bool) {
    let (blo, bhi) = d.bounds();
    let (lo, hi) = d.region(Region::ModelFloor);
    let disjoint = others.iter().all(|r| {
        let (a, b) = d.region(*r);
        hi <= a || b <= lo
    });
    (lo >= blo && hi <= bhi && lo < hi && MODEL_FLOOR == (2084, 2), disjoint)
}

/// KR-3 (6), ADR 0071 C1: the Conductor ledger's sealed anchor (head seq + MAC, the head's evidence-log seq and the
/// record budget), two alternating records keyed by the ledger key, in the last free pair before `P0Replay`.
/// `CondCtr`, `CondEpoch` and `CondAnchor` are contiguous (2058..2064): one Gate-2 window of six sectors.
#[cfg(feature = "kr3")]
pub const COND_ANCHOR: (u64, u64) = (2062, 2);

/// ADR 0092 D8 (bench `actlog`): the lasting record of who did what (kernel/src/lastrec.rs), in the free space between
/// `Journal` and `Store`: two rings, 1 MiB and 512 KiB.
#[cfg(feature = "actlog")]
pub const LASTING: (u64, u64) = (4608, 3072);
#[cfg(feature = "actlog")]
const _: () = assert!(LASTING.0 >= JOURNAL.0 + JOURNAL.1 && LASTING.0 + LASTING.1 <= STORE.0);
#[cfg(feature = "actlog")]
impl DataVol {
    /// The absolute `[lo, hi)` range of `LASTING`.
    #[cfg_attr(not(feature = "appersist"), allow(dead_code))]
    pub fn lasting(&self) -> (u64, u64) {
        (self.start + LASTING.0, self.start + LASTING.0 + LASTING.1)
    }
}

/// KR-15 (bench `devnum`): the lasting device numbers (kernel/src/devnums.rs), behind `LASTING`: two copies, 128 KiB apart.
#[cfg(feature = "devnum")]
pub const DEV_NUMBERS: (u64, u64) = (7680, 512);
#[cfg(feature = "devnum")]
const _: () = assert!(DEV_NUMBERS.0 >= JOURNAL.0 + JOURNAL.1 && DEV_NUMBERS.0 + DEV_NUMBERS.1 <= STORE.0);
#[cfg(all(feature = "devnum", feature = "actlog"))]
const _: () = assert!(DEV_NUMBERS.0 >= LASTING.0 + LASTING.1);
#[cfg(feature = "devnum")]
impl DataVol {
    /// The absolute `[lo, hi)` range of `DEV_NUMBERS`.
    #[cfg_attr(not(feature = "appersist"), allow(dead_code))]
    pub fn dev_numbers(&self) -> (u64, u64) {
        (self.start + DEV_NUMBERS.0, self.start + DEV_NUMBERS.0 + DEV_NUMBERS.1)
    }
}

/// ADR 0095 D4 (bench `apps`): the installed programs (`hal::appstore`), at the end of the partition. The evidence log has a
/// fixed size and ends long before, on the smallest partition too; `None` would mean no room for both.
#[cfg(feature = "apps")]
pub const EVIDENCE_USED: u64 = 4097;
#[cfg(all(feature = "apps", feature = "securechannel"))]
const _: () = assert!(EVIDENCE_USED == crate::evlog::EVLOG_SECT);
#[cfg(feature = "apps")]
impl DataVol {
    pub fn programs(&self) -> Option<(u64, u64)> {
        let at = self.sect.checked_sub(hal::appstore::SECTORS)? & !7;
        (at >= EVIDENCE_OFF + EVIDENCE_USED).then_some((self.start + at, self.start + at + hal::appstore::SECTORS))
    }
    /// What they keep (`hal::appdata`), right before them. `None`: the partition is too small.
    pub fn program_data(&self) -> Option<(u64, u64)> {
        let hi = self.programs()?.0;
        let lo = hi.checked_sub(hal::appdata::SECTORS)?;
        (lo >= self.start + EVIDENCE_OFF + EVIDENCE_USED).then_some((lo, hi))
    }
}

/// KR-16 (bench `hsdekeys`): the keys of the event store (hal::pagekeys), in the free space before `Journal`: two copies, 128 KiB
/// apart. `factoryreset` erases all of it.
#[cfg(feature = "hsdekeys")]
pub const PAGE_KEYS: (u64, u64) = (2560, 512);
#[cfg(feature = "hsdekeys")]
const _: () = assert!(PAGE_KEYS.0 >= ARI_LOG.0 + ARI_LOG.1 + 2 && PAGE_KEYS.0 + PAGE_KEYS.1 <= JOURNAL.0);
#[cfg(feature = "hsdekeys")]
impl DataVol {
    /// The absolute `[lo, hi)` range of `PAGE_KEYS`.
    #[cfg_attr(not(feature = "appersist"), allow(dead_code))]
    pub fn page_keys(&self) -> (u64, u64) {
        (self.start + PAGE_KEYS.0, self.start + PAGE_KEYS.0 + PAGE_KEYS.1)
    }
}
